// emulator-sweep の Kinesis Data Streams マッパー（scripts/emulator/kinesis-stream.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { canonicalJson, MapperError, subsetMismatches } from '../scripts/emulator/family';
import {
  ACCOUNT_TOKEN, ALL_METRICS, arnToken, consumerToken, expectedSummary, generatedName, kinesisStream, mapConsumer, mapPolicy, mapStream,
  nameToken, plan, renameLiteral, renameStreamRefs, streamOf, substitute, summaryView,
} from '../scripts/emulator/kinesis-stream';

describe('emulator-sweep Kinesis stream mapper', () => {
  test('CreateStream inputs are split from the follow-up calls, and nothing absent is invented', () => {
    expect(mapStream({
      Name: 's',
      ShardCount: '2',
      StreamModeDetails: { StreamMode: 'PROVISIONED' },
      RetentionPeriodHours: 48,
      DesiredShardLevelMetrics: ['IncomingBytes'],
      StreamEncryption: { EncryptionType: 'KMS', KeyId: 'alias/aws/kinesis' },
      Tags: [{ Key: 'k', Value: 'v' }],
      MaxRecordSizeInKiB: 2048,
    })).toEqual({
      StreamName: 's',
      create: { ShardCount: 2, StreamModeDetails: { StreamMode: 'PROVISIONED' }, MaxRecordSizeInKiB: 2048 },
      retention: 48,
      metrics: ['IncomingBytes'],
      encryption: { EncryptionType: 'KMS', KeyId: 'alias/aws/kinesis' },
      tags: { k: 'v' },
    });
    const PROV = { StreamModeDetails: { StreamMode: 'PROVISIONED' } };
    expect(mapStream(undefined)).toEqual({ create: PROV }); // CloudFormation's default mode, measured on real AWS
    expect(mapStream({ StreamModeDetails: { StreamMode: 'ON_DEMAND' }, WarmThroughputMiBps: 100, RecordDistributionStrategy: 'AUTO' }))
      .toEqual({ create: { StreamModeDetails: { StreamMode: 'ON_DEMAND' }, WarmThroughputMiBps: 100, RecordDistributionStrategy: 'AUTO' } });
    expect(mapStream({ StreamEncryption: { EncryptionType: 'KMS' } })).toEqual({ create: PROV, encryption: { EncryptionType: 'KMS' } });
  });

  test('unknown fields, other intrinsics, non-integers and duplicate tag keys are mapper errors', () => {
    expect(() => mapStream({ Nope: 1 })).toThrow(MapperError);
    expect(() => mapStream({ WarmThroughputObject: { TargetMiBps: 1 } })).toThrow(MapperError);
    expect(() => mapStream({ ShardCount: 1.5 })).toThrow(MapperError);
    expect(() => mapStream({ StreamEncryption: { EncryptionType: 'KMS', KeyId: { Ref: 'Key' } } })).toThrow(MapperError);
    expect(() => mapStream({ StreamModeDetails: { StreamMode: 'ON_DEMAND', Extra: 1 } })).toThrow(MapperError);
    expect(() => mapStream({ Tags: [{ Key: 'k', Value: 'a' }, { Key: 'k', Value: 'b' }] })).toThrow(MapperError);
    expect(() => mapConsumer({ ConsumerName: 'c' })).toThrow(MapperError);
    expect(() => mapPolicy({ ResourceArn: 'arn' })).toThrow(MapperError);
    expect(() => plan({ Resources: { T: { Type: 'AWS::SNS::Topic' } } })).toThrow(MapperError);
    expect(() => plan({ Resources: { C: { Type: 'AWS::Kinesis::Channel', Properties: {} } } })).toThrow(MapperError);
  });

  test('references become tokens: stream Ref is the name, GetAtt Arn the ARN, consumer ARN for policies', () => {
    const t = {
      Resources: {
        S: { Type: 'AWS::Kinesis::Stream', Properties: { ShardCount: 1 } },
        C: { Type: 'AWS::Kinesis::StreamConsumer', Properties: { ConsumerName: 'c', StreamARN: { 'Fn::GetAtt': ['S', 'Arn'] } } },
        P: {
          Type: 'AWS::Kinesis::ResourcePolicy',
          Properties: {
            ResourceArn: { 'Fn::GetAtt': ['C', 'ConsumerARN'] },
            ResourcePolicy: { Statement: [{ Principal: { AWS: { 'Fn::Sub': 'arn:aws:iam::${AWS::AccountId}:root' } }, Resource: { 'Fn::Sub': '${S.Arn}/x/${S}' } }] },
          },
        },
      },
    };
    const p = plan(t);
    expect(p.consumers.C.StreamARN).toBe(arnToken('S'));
    expect(p.policies.P.ResourceARN).toBe(consumerToken('C'));
    expect(JSON.parse(p.policies.P.Policy)).toEqual({ Statement: [{ Principal: { AWS: `arn:aws:iam::${ACCOUNT_TOKEN}:root` }, Resource: `${arnToken('S')}/x/${nameToken('S')}` }] });
    // a stream cannot reference a consumer, a consumer cannot reference another consumer
    expect(() => plan({ Resources: { ...t.Resources, C2: { Type: 'AWS::Kinesis::StreamConsumer', Properties: { ConsumerName: 'x', StreamARN: { Ref: 'C' } } } } }))
      .toThrow(MapperError);
    expect(() => plan({ Resources: { C: { Type: 'AWS::Kinesis::StreamConsumer', Properties: { ConsumerName: 'c', StreamARN: { 'Fn::GetAtt': ['S', 'Arn'] } } } } }))
      .toThrow(MapperError);
  });

  test('substitution and renaming', () => {
    const made = { S: { name: 'real', arn: 'arn:aws:kinesis:us-east-1:000000000000:stream/real' } };
    expect(substitute(`${arnToken('S')}|${nameToken('S')}|${consumerToken('C')}|${ACCOUNT_TOKEN}`, '000000000000', made, { C: 'carn' }))
      .toBe('arn:aws:kinesis:us-east-1:000000000000:stream/real|real|carn|000000000000');
    expect(renameStreamRefs('"arn:aws:kinesis:us-east-1:1:stream/my-s" "stream/my-s2"', { S: ['my-s', 'xx-y'] }))
      .toBe('"arn:aws:kinesis:us-east-1:1:stream/xx-y" "stream/my-s2"');
    const r = renameLiteral('my-stream_1.x');
    expect(r).toHaveLength(13);
    expect(r).toMatch(/^[A-Za-z0-9]{2}-[A-Za-z0-9]{6}_[A-Za-z0-9]\.[A-Za-z0-9]$/);
    expect(generatedName('S'.repeat(200)).length).toBeLessThanOrEqual(128);
  });

  test('round trip: DescribeStreamSummary view, ALL expands to every metric', () => {
    const s = mapStream({ ShardCount: 2, RetentionPeriodHours: 48, DesiredShardLevelMetrics: ['ALL'], StreamEncryption: { EncryptionType: 'KMS', KeyId: 'alias/aws/kinesis' } });
    const got = summaryView({
      StreamName: 'x',
      StreamModeDetails: { StreamMode: 'PROVISIONED' },
      OpenShardCount: 2,
      RetentionPeriodHours: 48,
      EncryptionType: 'KMS',
      KeyId: 'alias/aws/kinesis',
      EnhancedMonitoring: [{ ShardLevelMetrics: [...ALL_METRICS].reverse() }],
    });
    expect(subsetMismatches(canonicalJson(expectedSummary(s)), canonicalJson(got))).toEqual([]);
    expect(subsetMismatches(canonicalJson(expectedSummary(mapStream({ ShardCount: 3 }))), canonicalJson(got))).toEqual(['OpenShardCount.: submitted 3 != returned 2']);
  });

  test('selects Kinesis stream, consumer and policy rules, not channel rules', () => {
    const ids = ['pf-kinesis-on-demand-shard-count', 'pf-kinesis-channel-kms-aws-managed-alias', 'pf-kinesis-resource-policy-action', 'pf-kinesisanalytics-x', 'pf-sqs-x'];
    expect(kinesisStream.selectRules(ids)).toEqual(['pf-kinesis-on-demand-shard-count', 'pf-kinesis-resource-policy-action']);
  });

  test('every target rule maps, and its mutants map or fail only as mapper errors and cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'kinesis');
    const ids = kinesisStream.selectRules(fs.readdirSync(dir));
    expect(ids.length).toBeGreaterThanOrEqual(12);
    const seen: any[] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => kinesisStream.toApiInput(read(k))).not.toThrow();
      expect(() => streamOf(read('pass'))).not.toThrow();
      for (const [, t] of kinesisStream.mutants(id, read('pass'), read('fail'))) {
        try {
          seen.push(kinesisStream.toApiInput(t));
        } catch (e) {
          expect(e).toBeInstanceOf(MapperError);
        }
      }
      for (const [, t] of kinesisStream.removalCandidates(read('fail'))) {
        try { kinesisStream.toApiInput(t); } catch (e) { expect(e).toBeInstanceOf(MapperError); }
      }
    }
    const streams = seen.flatMap((x) => Object.values<any>(x.streams));
    const has = (pred: (s: any) => boolean) => streams.some(pred);
    expect(has((s) => s.create.StreamModeDetails?.StreamMode === 'ON_DEMAND' && s.create.ShardCount !== undefined)).toBe(true);
    expect(has((s) => s.create.StreamModeDetails?.StreamMode === 'PROVISIONED' && s.create.WarmThroughputMiBps !== undefined)).toBe(true);
    expect(has((s) => s.metrics?.includes('ALL') && s.metrics.length > 1)).toBe(true);
    expect(has((s) => s.retention === 23)).toBe(true);
    expect(seen.some((x) => Object.keys(x.consumers ?? {}).length === 21)).toBe(true);
    expect(seen.some((x) => Object.values<any>(x.policies ?? {}).some((p) => p.Policy.includes('"Resource":"*"')))).toBe(true);
  });
});
