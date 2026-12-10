// emulator-sweep の SNS マッパー（scripts/emulator/sns-topic.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  attrView, endpointFor, generatedTopicName, mapSubscription, mapTopic, mapTopicPolicy, plan, snsTopic, substitute,
  targetSubscription, targetTopic, topicArnToken, topicNameToken, withHelpers,
} from '../scripts/emulator/sns-topic';
import { ACCOUNT_TOKEN, arnToken, urlToken } from '../scripts/emulator/sqs-queue';

const resources = {
  T: { Type: 'AWS::SNS::Topic' },
  Q: { Type: 'AWS::SQS::Queue' },
};

describe('emulator-sweep SNS mapper', () => {
  test('topic properties become string attributes; FifoTopic false is not sent; logging gets the protocol prefix', () => {
    expect(mapTopic({
      TopicName: 't.fifo',
      FifoTopic: true,
      ContentBasedDeduplication: false,
      DisplayName: 'd',
      MaximumMessageSize: 262144,
      ArchivePolicy: { MessageRetentionPeriod: 30 },
      DeliveryStatusLogging: [{ Protocol: 'http/s', SuccessFeedbackSampleRate: '50', FailureFeedbackRoleArn: 'arn:aws:iam::1:role/r' }],
      Tags: [{ Key: 'k', Value: 'v' }],
      DataProtectionPolicy: { Name: 'p' },
      Subscription: [{ Protocol: 'sqs', Endpoint: { 'Fn::GetAtt': ['Q', 'Arn'] } }],
    }, resources)).toEqual({
      Name: 't.fifo',
      fifo: true,
      Attributes: {
        FifoTopic: 'true',
        ContentBasedDeduplication: 'false',
        DisplayName: 'd',
        MaximumMessageSize: '262144',
        ArchivePolicy: '{"MessageRetentionPeriod":30}',
        HTTPSuccessFeedbackSampleRate: '50',
        HTTPFailureFeedbackRoleArn: 'arn:aws:iam::1:role/r',
      },
      Tags: [{ Key: 'k', Value: 'v' }],
      DataProtectionPolicy: '{"Name":"p"}',
      subscriptions: [{ Protocol: 'sqs', Endpoint: arnToken('Q'), Attributes: {} }],
    });
    expect(mapTopic({ FifoTopic: false })).toEqual({ fifo: false, Attributes: {}, subscriptions: [] });
    expect(mapTopic(undefined)).toEqual({ fifo: false, Attributes: {}, subscriptions: [] });
  });

  test('subscription attributes are compact JSON or strings; Region is where the request goes', () => {
    expect(mapSubscription({
      TopicArn: { Ref: 'T' },
      Protocol: 'sqs',
      Endpoint: { 'Fn::GetAtt': ['Q', 'Arn'] },
      FilterPolicy: '{ "a": ["1"] }',
      FilterPolicyScope: 'MessageBody',
      RedrivePolicy: { deadLetterTargetArn: { 'Fn::Sub': 'arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:d' } },
      RawMessageDelivery: 'true',
      Region: { Ref: 'AWS::Region' },
    }, resources, 'S')).toEqual({
      TopicArn: topicArnToken('T'),
      Protocol: 'sqs',
      Endpoint: arnToken('Q'),
      Attributes: {
        FilterPolicy: '{"a":["1"]}',
        FilterPolicyScope: 'MessageBody',
        RedrivePolicy: `{"deadLetterTargetArn":"arn:aws:sqs:us-east-1:${ACCOUNT_TOKEN}:d"}`,
        RawMessageDelivery: 'true',
      },
      region: 'us-east-1',
    });
    // 壊れた JSON 文字列はそのまま送る（拒否するのはサービス）
    expect(mapSubscription({ TopicArn: 'a', Protocol: 'sqs', FilterPolicy: '{"a":' }, {}, 'S').Attributes.FilterPolicy).toBe('{"a":');
  });

  test('a topic policy maps Ref to the ARN and GetAtt TopicName to the name', () => {
    const p = mapTopicPolicy({ Topics: [{ Ref: 'T' }, { 'Fn::GetAtt': ['T', 'TopicName'] }], PolicyDocument: { Statement: [{ Resource: { Ref: 'T' } }] } }, resources, 'P');
    expect(p.Topics).toEqual([topicArnToken('T'), topicNameToken('T')]);
    expect(p.Policy).toBe(`{"Statement":[{"Resource":"${topicArnToken('T')}"}]}`);
  });

  test('unknown fields, other intrinsics, other resource types and unexpressible inputs are mapper errors', () => {
    expect(() => mapTopic({ Nope: 1 })).toThrow(MapperError);
    expect(() => mapTopic({ KmsMasterKeyId: { Ref: 'Key' } })).toThrow(MapperError);
    expect(() => mapTopic({ MaximumMessageSize: 1.5 })).toThrow(MapperError);
    expect(() => mapTopic({ DeliveryStatusLogging: [{ Protocol: 'sqs' }, { Protocol: 'sqs' }] })).toThrow(MapperError);
    expect(() => mapTopic({ DeliveryStatusLogging: [{ Protocol: 'email' }] })).toThrow(MapperError);
    expect(() => mapSubscription({ TopicArn: 'a', Protocol: 'sqs', Region: '' }, {}, 'S')).toThrow(MapperError);
    expect(() => mapSubscription({ Protocol: 'sqs' }, {}, 'S')).toThrow(MapperError);
    expect(() => mapTopicPolicy({ Topics: [], PolicyDocument: {} }, {}, 'P')).toThrow(MapperError);
    expect(() => plan({ Resources: { F: { Type: 'AWS::Lambda::Function', Properties: {} } } })).toThrow(MapperError);
    expect(() => plan({ Resources: { Q: { Type: 'AWS::SQS::Queue', Properties: {} } } })).toThrow(MapperError);
  });

  test('queues are created dead-letter first', () => {
    const t = {
      Resources: {
        A: { Type: 'AWS::SQS::Queue', Properties: { RedrivePolicy: { deadLetterTargetArn: { 'Fn::GetAtt': ['Z', 'Arn'] }, maxReceiveCount: 1 } } },
        Z: { Type: 'AWS::SQS::Queue', Properties: {} },
        T: { Type: 'AWS::SNS::Topic', Properties: {} },
      },
    };
    expect(plan(t).queueOrder).toEqual(['Z', 'A']);
  });

  test('tokens are substituted with what the emulator made', () => {
    const queues = { Q: { name: 'n', url: 'https://h/1/n', arn: 'arn:aws:sqs:us-east-1:1:n' } };
    const topics = { T: { name: 't', arn: 'arn:aws:sns:us-east-1:1:t' } };
    expect(substitute(`${arnToken('Q')} ${urlToken('Q')} ${topicArnToken('T')} ${topicNameToken('T')} ${ACCOUNT_TOKEN}`, '000000000000', queues, topics))
      .toBe('arn:aws:sqs:us-east-1:1:n https://h/1/n arn:aws:sns:us-east-1:1:t t 000000000000');
  });

  test('generated names fit 256 characters and FIFO topics get .fifo', () => {
    const n = generatedTopicName('X'.repeat(300), true);
    expect(n.length).toBeLessThanOrEqual(256);
    expect(n.endsWith('.fifo')).toBe(true);
    expect(generatedTopicName('T', false)).toMatch(/^cdkpf-T-[0-9A-F]{12}$/);
  });

  test('the round-trip view parses JSON attributes and numbers in retention / delivery policies', () => {
    expect(attrView({ ArchivePolicy: '{"MessageRetentionPeriod":"30"}', FilterPolicy: '{"a":["1"]}', DisplayName: '1' }))
      .toEqual({ ArchivePolicy: { MessageRetentionPeriod: 30 }, FilterPolicy: { a: ['1'] }, DisplayName: '1' });
  });

  test('helpers are added when referenced and dropped when not; targets are T / S or the first of the type', () => {
    const base = {
      Resources: {
        T: { Type: 'AWS::SNS::Topic', Properties: {} },
        S: { Type: 'AWS::SNS::Subscription', Properties: { TopicArn: { Ref: 'T' }, Protocol: 'sqs', ...endpointFor('sqs', true) } },
      },
    };
    const t = withHelpers(base);
    expect(t.Resources.CdkpfQFifo).toEqual({ Type: 'AWS::SQS::Queue', Properties: { FifoQueue: true } });
    t.Resources.S.Properties.Endpoint = 'https://example.com/';
    expect(withHelpers(t).Resources.CdkpfQFifo).toBeUndefined();
    expect(targetTopic(base)).toBe('T');
    expect(targetSubscription(base)).toBe('S');
    expect(targetTopic({ Resources: { B: { Type: 'AWS::SNS::Topic' }, A: { Type: 'AWS::SNS::Topic' } } })).toBe('A');
  });

  test('every applicable rule template maps, and mutants map or fail with MapperError only', () => {
    const dir = path.join(__dirname, '..', 'rules', 'sns');
    for (const id of fs.readdirSync(dir)) {
      if (snsTopic.notApplicable?.[id]) continue;
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      const pass = read('pass');
      const fail = read('fail');
      expect(() => snsTopic.toApiInput(pass)).not.toThrow();
      expect(() => snsTopic.toApiInput(fail)).not.toThrow();
      for (const [, m] of snsTopic.mutants(id, pass, fail)) {
        try {
          snsTopic.toApiInput(m);
        } catch (e) {
          expect(e).toBeInstanceOf(MapperError);
        }
      }
    }
  });
});
