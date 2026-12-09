// emulator-sweep の SQS キュー マッパー（scripts/emulator/sqs-queue.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  ACCOUNT_TOKEN, arnToken, attrView, DLQ, generatedName, mapPolicy, mapQueue, plan, renameArns, renameLiteral, sqsQueue, substitute,
  targetOf, urlToken, withProps,
} from '../scripts/emulator/sqs-queue';

const queue = (props: Record<string, unknown>) => ({ Resources: { Q: { Type: 'AWS::SQS::Queue', Properties: props } } });

describe('emulator-sweep SQS queue mapper', () => {
  test('properties become string attributes, FifoQueue false is not sent, tags become a map', () => {
    expect(mapQueue({
      QueueName: 'q.fifo',
      FifoQueue: true,
      DelaySeconds: 5,
      VisibilityTimeout: '30',
      ContentBasedDeduplication: false,
      SqsManagedSseEnabled: 'true',
      DeduplicationScope: 'messageGroup',
      Tags: [{ Key: 'k', Value: 'v' }],
    })).toEqual({
      QueueName: 'q.fifo',
      fifo: true,
      Attributes: {
        FifoQueue: 'true',
        DelaySeconds: '5',
        VisibilityTimeout: '30',
        ContentBasedDeduplication: 'false',
        SqsManagedSseEnabled: 'true',
        DeduplicationScope: 'messageGroup',
      },
      tags: { k: 'v' },
    });
    expect(mapQueue({ FifoQueue: false })).toEqual({ fifo: false, Attributes: {} });
    expect(mapQueue(undefined)).toEqual({ fifo: false, Attributes: {} });
  });

  test('redrive policies are compact JSON with queue references as tokens', () => {
    const resources = { DLQ: { Type: 'AWS::SQS::Queue' } };
    const m = mapQueue({
      RedrivePolicy: { deadLetterTargetArn: { 'Fn::GetAtt': ['DLQ', 'Arn'] }, maxReceiveCount: 5 },
      RedriveAllowPolicy: { redrivePermission: 'byQueue', sourceQueueArns: [{ 'Fn::Sub': 'arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:src' }] },
    }, resources);
    expect(m.Attributes.RedrivePolicy).toBe(`{"deadLetterTargetArn":"${arnToken('DLQ')}","maxReceiveCount":5}`);
    expect(m.Attributes.RedriveAllowPolicy).toBe(`{"redrivePermission":"byQueue","sourceQueueArns":["arn:aws:sqs:us-east-1:${ACCOUNT_TOKEN}:src"]}`);
    expect(mapQueue({ RedrivePolicy: '{ "maxReceiveCount": 5 }' }).Attributes.RedrivePolicy).toBe('{"maxReceiveCount":5}');
  });

  test('unknown fields, other intrinsics, duplicate tag keys and other resource types are mapper errors', () => {
    expect(() => mapQueue({ Nope: 1 })).toThrow(MapperError);
    expect(() => mapQueue({ KmsMasterKeyId: { Ref: 'Key' } })).toThrow(MapperError);
    expect(() => mapQueue({ Tags: [{ Key: 'k', Value: 'a' }, { Key: 'k', Value: 'b' }] })).toThrow(MapperError);
    expect(() => mapQueue({ DelaySeconds: 1.5 })).toThrow(MapperError);
    expect(() => plan({ Resources: { T: { Type: 'AWS::SNS::Topic' } } })).toThrow(MapperError);
    expect(() => mapPolicy({ Queues: [], PolicyDocument: {} }, {}, 'P')).toThrow(MapperError);
  });

  test('queues are created dead-letter first, by GetAtt, by a Fn::Sub ARN that names a template queue, and by DependsOn', () => {
    const t = {
      Resources: {
        A: { Type: 'AWS::SQS::Queue', Properties: { RedrivePolicy: { deadLetterTargetArn: { 'Fn::GetAtt': ['Z', 'Arn'] }, maxReceiveCount: 1 } } },
        B: { Type: 'AWS::SQS::Queue', Properties: { RedrivePolicy: { deadLetterTargetArn: { 'Fn::Sub': 'arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:named' }, maxReceiveCount: 1 } } },
        C: { Type: 'AWS::SQS::Queue', DependsOn: 'D', Properties: {} },
        D: { Type: 'AWS::SQS::Queue', Properties: {} },
        Y: { Type: 'AWS::SQS::Queue', Properties: { QueueName: 'named' } },
        Z: { Type: 'AWS::SQS::Queue', Properties: {} },
      },
    };
    const order = plan(t).order;
    expect(order.indexOf('Z')).toBeLessThan(order.indexOf('A'));
    expect(order.indexOf('Y')).toBeLessThan(order.indexOf('B'));
    expect(order.indexOf('D')).toBeLessThan(order.indexOf('C'));
    const cyc = { Resources: { A: { Type: 'AWS::SQS::Queue', DependsOn: 'B' }, B: { Type: 'AWS::SQS::Queue', DependsOn: 'A' } } };
    expect(() => plan(cyc)).toThrow(MapperError);
  });

  test('a queue policy maps Ref to the queue URL and GetAtt Arn inside the document', () => {
    const resources = { Q: { Type: 'AWS::SQS::Queue' } };
    const p = mapPolicy({
      Queues: [{ Ref: 'Q' }, 'https://example/q'],
      PolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Resource: { 'Fn::GetAtt': ['Q', 'Arn'] } }] },
    }, resources, 'P');
    expect(p.Queues).toEqual([urlToken('Q'), 'https://example/q']);
    expect(p.Policy).toBe(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Resource":"${arnToken('Q')}"}]}`);
  });

  test('tokens are substituted with what the emulator made', () => {
    const made = { Q: { name: 'n', url: 'https://h/1/n', arn: 'arn:aws:sqs:us-east-1:1:n' } };
    expect(substitute(`${arnToken('Q')} ${urlToken('Q')} ${ACCOUNT_TOKEN}`, '000000000000', made)).toBe('arn:aws:sqs:us-east-1:1:n https://h/1/n 000000000000');
  });

  test('generated names fit 80 characters and FIFO queues get .fifo', () => {
    const n = generatedName('X'.repeat(100), true);
    expect(n.length).toBeLessThanOrEqual(80);
    expect(n.endsWith('.fifo')).toBe(true);
    expect(generatedName('Q', false)).toMatch(/^cdkpf-Q-[0-9A-F]{12}$/);
  });

  test('literal names are renamed keeping length, non-alphanumerics and the suffix, and ARNs naming them follow', () => {
    const n = renameLiteral('cdkpf-dlq_x.fifo');
    expect(n).toMatch(/^[A-Za-z0-9]{5}-[A-Za-z0-9]{3}_[A-Za-z0-9]\.fifo$/);
    expect(renameLiteral('テスト用')).toBe('テスト用');
    expect(renameLiteral('q.FIFO').endsWith('.FIFO')).toBe(true);
    const queues = { D: { QueueName: 'd.fifo', fifo: true, Attributes: {} } };
    expect(renameArns('{"deadLetterTargetArn":"arn:aws:sqs:us-east-1:1:d.fifo","x":"arn:aws:sqs:us-east-1:1:d.fifox"}', queues, { D: 'Z.fifo' }))
      .toBe('{"deadLetterTargetArn":"arn:aws:sqs:us-east-1:1:Z.fifo","x":"arn:aws:sqs:us-east-1:1:d.fifox"}');
  });

  test('the round-trip view parses JSON attributes and treats maxReceiveCount "5" as 5', () => {
    expect(attrView({ RedrivePolicy: '{"deadLetterTargetArn":"a","maxReceiveCount":"5"}', DelaySeconds: '1' }))
      .toEqual({ RedrivePolicy: { deadLetterTargetArn: 'a', maxReceiveCount: 5 }, DelaySeconds: '1' });
  });

  test('withProps adds and drops the helper dead-letter queue; the target is Q or the unreferenced queue', () => {
    const t = withProps(queue({}), { RedrivePolicy: { deadLetterTargetArn: { 'Fn::GetAtt': [DLQ, 'Arn'] }, maxReceiveCount: 1 } });
    expect(t.Resources[DLQ]).toEqual({ Type: 'AWS::SQS::Queue', Properties: {} });
    expect(withProps(t, {}).Resources[DLQ]).toBeUndefined();
    expect(targetOf(t)).toBe('Q');
    const t2 = { Resources: { A: { Type: 'AWS::SQS::Queue', Properties: { RedrivePolicy: { deadLetterTargetArn: { 'Fn::GetAtt': ['B', 'Arn'] } } } }, B: { Type: 'AWS::SQS::Queue' } } };
    expect(targetOf(t2)).toBe('A');
  });

  test('every qualified rule template maps, and mutants map or fail with MapperError only', () => {
    const dir = path.join(__dirname, '..', 'rules', 'sqs');
    for (const id of fs.readdirSync(dir)) {
      if (sqsQueue.notApplicable?.[id]) continue;
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      const pass = read('pass');
      const fail = read('fail');
      expect(() => sqsQueue.toApiInput(pass)).not.toThrow();
      expect(() => sqsQueue.toApiInput(fail)).not.toThrow();
      for (const [, m] of sqsQueue.mutants(id, pass, fail)) {
        try {
          sqsQueue.toApiInput(m);
        } catch (e) {
          expect(e).toBeInstanceOf(MapperError);
        }
      }
    }
  });
});
