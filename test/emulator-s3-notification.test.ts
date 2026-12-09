// emulator-sweep の S3 通知マッパー（scripts/emulator/s3-notification.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { canonicalJson, MapperError } from '../scripts/emulator/family';
import {
  mapNotification, normalizeGet, removeResource, retarget, s3Notification, VALID_EVENTS, zipOne,
} from '../scripts/emulator/s3-notification';

const bucket = (nc: unknown, extra: Record<string, unknown> = {}) => ({
  Resources: { B: { Type: 'AWS::S3::Bucket', Properties: { NotificationConfiguration: nc } }, ...extra },
});
const queue = (props?: Record<string, unknown>) => ({ Type: 'AWS::SQS::Queue', ...(props ? { Properties: props } : {}) });
const queuePolicy = (id: string, statement: Record<string, unknown> = {}) => ({
  Type: 'AWS::SQS::QueuePolicy',
  Properties: {
    Queues: [{ Ref: id }],
    PolicyDocument: {
      Version: '2012-10-17',
      Statement: [{
        Effect: 'Allow',
        Principal: { Service: 's3.amazonaws.com' },
        Action: 'sqs:SendMessage',
        Resource: { 'Fn::GetAtt': [id, 'Arn'] },
        Condition: { StringEquals: { 'aws:SourceAccount': { Ref: 'AWS::AccountId' } } },
        ...statement,
      }],
    },
  },
});
const q0 = (extra: Record<string, unknown> = {}) => ({ Event: 's3:ObjectCreated:*', Queue: { 'Fn::GetAtt': ['Q', 'Arn'] }, ...extra });

describe('emulator-sweep S3 notification mapper', () => {
  test('a template queue becomes a {{dest:n}} ARN with its own policy, tokens in place of account and self', () => {
    const out = mapNotification(bucket({ QueueConfigurations: [q0()] }, { Q: queue(), QP: queuePolicy('Q') }));
    expect(out.NotificationConfiguration).toEqual({ QueueConfigurations: [{ QueueArn: '{{dest:0}}', Events: ['s3:ObjectCreated:*'] }] });
    expect(out.Destinations).toHaveLength(1);
    const d = out.Destinations[0];
    expect(d).toMatchObject({ kind: 'queue', origin: 'resource:Q', fifo: false, region: 'us-east-1' });
    const st = (d.policy as any).Statement[0];
    expect(st.Resource).toBe('{{dest:0}}');
    expect(st.Condition.StringEquals['aws:SourceAccount']).toBe('{{account}}');
  });

  test('no policy resource means no policy (S3 validation then fails, as on AWS)', () => {
    expect(mapNotification(bucket({ QueueConfigurations: [q0()] }, { Q: queue() })).Destinations[0].policy).toBeNull();
  });

  test('FifoQueue / FifoTopic on template resources mark the destination FIFO', () => {
    expect(mapNotification(bucket({ QueueConfigurations: [q0()] }, { Q: queue({ FifoQueue: true }) })).Destinations[0].fifo).toBe(true);
    const topic = mapNotification(bucket(
      { TopicConfigurations: [{ Event: 's3:ObjectCreated:*', Topic: { Ref: 'T' } }] },
      { T: { Type: 'AWS::SNS::Topic', Properties: { FifoTopic: 'true' } } },
    ));
    expect(topic.NotificationConfiguration).toEqual({ TopicConfigurations: [{ TopicArn: '{{dest:0}}', Events: ['s3:ObjectCreated:*'] }] });
    expect(topic.Destinations[0]).toMatchObject({ kind: 'topic', fifo: true });
  });

  test('a literal ARN in the deploy account is an existing destination that allows S3, in the ARN region, name kept', () => {
    const out = mapNotification(bucket({
      QueueConfigurations: [
        { Event: 's3:ObjectCreated:*', Queue: 'arn:aws:sqs:us-east-1:123456789012:my-queue.fifo' },
        { Event: 's3:ObjectRemoved:*', Queue: 'arn:aws:sqs:eu-west-1:123456789012:q' },
      ],
      LambdaConfigurations: [{ Event: 's3:ObjectRestore:*', Function: 'arn:aws:lambda:us-east-1:123456789012:function:f' }],
    }));
    expect(out.Destinations).toEqual([
      { kind: 'queue', origin: 'literal', name: 'my-queue.fifo', fifo: true, region: 'us-east-1', policy: 'assumed-allow-s3' },
      { kind: 'queue', origin: 'literal', name: 'q', fifo: false, region: 'eu-west-1', policy: 'assumed-allow-s3' },
      { kind: 'function', origin: 'literal', name: 'f', fifo: false, region: 'us-east-1', policy: 'assumed-allow-s3' },
    ]);
    expect(Object.keys(out.NotificationConfiguration)).toEqual(['QueueConfigurations', 'LambdaFunctionConfigurations']);
  });

  test('two configurations on one queue share one destination', () => {
    const out = mapNotification(bucket({ QueueConfigurations: [q0(), q0({ Event: 's3:ObjectRemoved:*' })] }, { Q: queue(), QP: queuePolicy('Q') }));
    expect(out.Destinations).toHaveLength(1);
    expect((out.NotificationConfiguration.QueueConfigurations as any[]).map((c) => c.QueueArn)).toEqual(['{{dest:0}}', '{{dest:0}}']);
  });

  test('S3Key.Rules become Filter.Key.FilterRules, order and case kept', () => {
    const out = mapNotification(bucket({
      QueueConfigurations: [q0({ Filter: { S3Key: { Rules: [{ Name: 'Suffix', Value: '.jpg' }, { Name: 'prefix', Value: 'a/' }] } } })],
    }, { Q: queue() }));
    expect((out.NotificationConfiguration.QueueConfigurations as any[])[0].Filter)
      .toEqual({ Key: { FilterRules: [{ Name: 'Suffix', Value: '.jpg' }, { Name: 'prefix', Value: 'a/' }] } });
  });

  test('a Lambda destination carries its Lambda::Permission statements', () => {
    const out = mapNotification(bucket({ LambdaConfigurations: [{ Event: 's3:ObjectCreated:*', Function: { 'Fn::GetAtt': ['F', 'Arn'] } }] }, {
      F: { Type: 'AWS::Lambda::Function', Properties: { Runtime: 'python3.12', Handler: 'index.handler', Code: { ZipFile: 'x' }, Role: 'r' } },
      P: {
        Type: 'AWS::Lambda::Permission',
        Properties: { Action: 'lambda:InvokeFunction', FunctionName: { Ref: 'F' }, Principal: 's3.amazonaws.com', SourceArn: { 'Fn::GetAtt': ['B', 'Arn'] } },
      },
    }));
    expect(out.NotificationConfiguration).toEqual({ LambdaFunctionConfigurations: [{ LambdaFunctionArn: '{{dest:0}}', Events: ['s3:ObjectCreated:*'] }] });
    expect(out.Destinations[0].policy).toEqual([{ Action: 'lambda:InvokeFunction', Principal: 's3.amazonaws.com', SourceArn: '{{bucket-arn}}' }]);
  });

  test('EventBridgeEnabled true is an empty EventBridgeConfiguration, false sends nothing', () => {
    expect(mapNotification(bucket({ EventBridgeConfiguration: { EventBridgeEnabled: true } })).NotificationConfiguration)
      .toEqual({ EventBridgeConfiguration: {} });
    expect(mapNotification(bucket({ EventBridgeConfiguration: { EventBridgeEnabled: false } })).NotificationConfiguration).toEqual({});
  });

  test('unknown fields, unmapped intrinsics and inexpressible destinations are errors, never dropped', () => {
    const extra = { Q: queue(), QP: queuePolicy('Q') };
    const bad: unknown[] = [
      bucket({ QueueConfigurations: [q0({ Foo: 1 })] }, extra),
      bucket({ QueueConfigurations: [q0()], Foo: [] }, extra),
      bucket({ QueueConfigurations: [q0({ Filter: { S3Key: { Rules: [] }, X: 1 } })] }, extra),
      bucket({ QueueConfigurations: [q0({ Filter: { S3Key: { Rules: [{ Name: 'prefix', Value: 'a/', X: 1 }] } } })] }, extra),
      bucket({ QueueConfigurations: [q0()] }, { Q: queue({ VisibilityTimeout: 30 }) }),
      bucket({ QueueConfigurations: [q0()] }, { Q: queue(), QP: queuePolicy('Q', { NotAction: 'x' }) }),
      bucket({ QueueConfigurations: [q0({ Event: { Ref: 'E' } })] }, extra),
      // キューの Ref は URL であって ARN ではない
      bucket({ QueueConfigurations: [q0({ Queue: { Ref: 'Q' } })] }, extra),
      bucket({ QueueConfigurations: [q0({ Queue: { 'Fn::Sub': 'arn:aws:sqs:${AWS::Region}:${AWS::AccountId}:q' } })] }, extra),
      // 単一アカウントのエミュレータでは別アカウントの通知先を表せない
      bucket({ QueueConfigurations: [q0({ Queue: 'arn:aws:sqs:us-east-1:111122223333:q' })] }),
      bucket({ QueueConfigurations: [q0({ Queue: 'arn:aws:sns:us-east-1:123456789012:t' })] }),
      bucket({ LambdaConfigurations: [{ Event: 's3:ObjectCreated:*', Function: 'arn:aws:lambda:us-east-1:123456789012:function:f:live' }] }),
      bucket({ QueueConfigurations: [q0()] }, { Q: queue(), QP: queuePolicy('Q'), QP2: queuePolicy('Q') }),
      { Resources: { B: { Type: 'AWS::S3::Bucket', Properties: { BucketName: 'x', NotificationConfiguration: {} } } } },
    ];
    for (const t of bad) expect(() => mapNotification(t)).toThrow(MapperError);
  });

  test('every target rule fixture maps, and the fail/pass pair differs in the API input or the destinations', () => {
    const ids = s3Notification.selectRules(fs.readdirSync(path.join(__dirname, '..', 'rules', 's3')));
    expect(ids.length).toBeGreaterThanOrEqual(6);
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'rules', 's3', id, 'templates', `${k}.template.json`), 'utf8'));
      const [fail, pass] = [read('fail'), read('pass')];
      expect(JSON.stringify(canonicalJson(mapNotification(fail)))).not.toBe(JSON.stringify(canonicalJson(mapNotification(pass))));
    }
  });

  test('the Get response is compared without Id and with lower-case filter rule names', () => {
    expect(normalizeGet({
      QueueConfigurations: [{ Id: 'abc', QueueArn: 'arn', Events: ['s3:ObjectCreated:*'], Filter: { Key: { FilterRules: [{ Name: 'Prefix', Value: 'a/' }] } } }],
      EventBridgeConfiguration: {},
    })).toEqual({
      QueueConfigurations: [{ QueueArn: 'arn', Events: ['s3:ObjectCreated:*'], Filter: { Key: { FilterRules: [{ Name: 'prefix', Value: 'a/' }] } } }],
      EventBridgeConfiguration: {},
    });
  });

  test('removing a resource also drops it from DependsOn (a dangling DependsOn would be an engine error)', () => {
    const t = bucket({ QueueConfigurations: [q0()] }, { Q: queue(), QP: queuePolicy('Q') }) as any;
    t.Resources.B.DependsOn = ['QP'];
    const r = removeResource(t, 'QP');
    expect(r.Resources.QP).toBeUndefined();
    expect(r.Resources.B.DependsOn).toBeUndefined();
    expect(mapNotification(r).Destinations[0].policy).toBeNull();
  });

  test('retarget moves a configuration to another destination kind with its filter and event', () => {
    const t = bucket({ QueueConfigurations: [q0({ Filter: { S3Key: { Rules: [{ Name: 'prefix', Value: 'a/' }] } } })] }, { Q: queue() });
    const out = mapNotification(retarget(t, 'queue', 0, { kind: 'topic', fifo: true }, 'X'));
    expect(out.NotificationConfiguration).toEqual({
      TopicConfigurations: [{ TopicArn: '{{dest:0}}', Events: ['s3:ObjectCreated:*'], Filter: { Key: { FilterRules: [{ Name: 'prefix', Value: 'a/' }] } } }],
    });
    expect(out.Destinations[0]).toMatchObject({ kind: 'topic', fifo: true });
    expect((out.Destinations[0].policy as any).Statement[0].Action).toBe('sns:Publish');
  });

  test('valid events come from the S3 API model', () => {
    expect(VALID_EVENTS).toContain('s3:ObjectCreated:Put');
    expect(VALID_EVENTS).not.toContain('s3:ObjectCreated:Uploaded');
  });

  test('the minimal Lambda zip is a one-entry stored archive', () => {
    const z = zipOne('index.py', 'x');
    expect(z.readUInt32LE(0)).toBe(0x04034b50);
    expect(z.readUInt32LE(z.length - 22)).toBe(0x06054b50);
    expect(z.readUInt16LE(z.length - 22 + 10)).toBe(1);
  });
});
