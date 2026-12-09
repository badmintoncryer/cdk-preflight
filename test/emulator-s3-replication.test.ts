// emulator-sweep の S3 レプリケーション マッパー（scripts/emulator/s3-replication.ts）。エミュレータは要らない。
import { canonicalJson, MapperError, subsetMismatches } from '../scripts/emulator/family';
import { ACCOUNT_IN_POLICY, mapTemplate, resolveTokens, s3Replication, TOKEN } from '../scripts/emulator/s3-replication';

const TRUST = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 's3.amazonaws.com' }, Action: 'sts:AssumeRole' }] };
const arn = (id: string) => ({ 'Fn::GetAtt': [id, 'Arn'] });

/** 版管理つきの元バケット B、宛先 D、ロール R。rule0 / props / extra で差し替える。 */
function tpl(rule0: Record<string, unknown>, props: Record<string, unknown> = {}, extra: Record<string, unknown> = {}): any {
  return {
    Resources: {
      B: {
        Type: 'AWS::S3::Bucket',
        Properties: {
          VersioningConfiguration: { Status: 'Enabled' },
          ReplicationConfiguration: { Role: arn('R'), Rules: [{ Status: 'Enabled', Destination: { Bucket: arn('D') }, ...rule0 }] },
          ...props,
        },
      },
      D: { Type: 'AWS::S3::Bucket', Properties: { VersioningConfiguration: { Status: 'Enabled' } } },
      R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: TRUST } },
      ...extra,
    },
  };
}
const rule0 = (r: Record<string, unknown>) => mapTemplate(tpl(r)).replication.Rules[0] as any;

describe('emulator-sweep S3 replication mapper', () => {
  test('GetAtt Arn of in-template resources becomes tokens plus prerequisites (role, destination bucket with its versioning)', () => {
    const plan = mapTemplate(tpl({ Prefix: '' }));
    expect(plan.sourceVersioning).toBe('Enabled');
    expect(plan.buckets).toEqual({ D: { versioning: 'Enabled' } });
    expect(plan.roles).toEqual({ R: { assumeRolePolicyDocument: TRUST } });
    expect(plan.replication).toEqual({ Role: TOKEN.role('R'), Rules: [{ Status: 'Enabled', Prefix: '', Destination: { Bucket: TOKEN.bucket('D') } }] });
  });

  test('an omitted VersioningConfiguration stays omitted on both ends (no PutBucketVersioning)', () => {
    const t = tpl({ Prefix: '' });
    delete t.Resources.B.Properties.VersioningConfiguration;
    t.Resources.D.Properties = {};
    const plan = mapTemplate(t);
    expect(plan).not.toHaveProperty('sourceVersioning');
    expect(plan.buckets.D).toEqual({ versioning: undefined });
  });

  test('V2 fields map to the API names: Id -> ID, Filter.TagFilter -> Tag, And.TagFilters -> And.Tags', () => {
    expect(rule0({ Id: 'r1', Priority: 1, DeleteMarkerReplication: { Status: 'Disabled' }, Filter: { TagFilter: { Key: 'env', Value: 'prod' } } }))
      .toMatchObject({ ID: 'r1', Priority: 1, DeleteMarkerReplication: { Status: 'Disabled' }, Filter: { Tag: { Key: 'env', Value: 'prod' } } });
    expect(rule0({ Filter: { And: { Prefix: 'p/', TagFilters: [{ Key: 'a', Value: '1' }, { Key: 'b', Value: '2' }] } } }).Filter)
      .toEqual({ And: { Prefix: 'p/', Tags: [{ Key: 'a', Value: '1' }, { Key: 'b', Value: '2' }] } });
  });

  test('V1 Prefix and V2 Filter side by side are both sent (the API judges the mix, the mapper does not repair it)', () => {
    expect(rule0({ Prefix: 'logs/', Filter: { Prefix: 'logs/' } })).toMatchObject({ Prefix: 'logs/', Filter: { Prefix: 'logs/' } });
    expect(rule0({ Filter: { Prefix: 'a/', TagFilter: { Key: 'k', Value: 'v' } } }).Filter).toEqual({ Prefix: 'a/', Tag: { Key: 'k', Value: 'v' } });
  });

  test('Destination: literal bucket name passes as is, Account Ref becomes the account token, RTC/metrics minutes are integers', () => {
    const r = rule0({
      Destination: {
        Bucket: 'dest-bucket',
        Account: { Ref: 'AWS::AccountId' },
        AccessControlTranslation: { Owner: 'Destination' },
        ReplicationTime: { Status: 'Enabled', Time: { Minutes: '15' } },
        Metrics: { Status: 'Enabled', EventThreshold: { Minutes: 15 } },
        StorageClass: 'STANDARD_IA',
      },
    });
    expect(r.Destination).toEqual({
      Bucket: 'dest-bucket',
      Account: TOKEN.account,
      AccessControlTranslation: { Owner: 'Destination' },
      ReplicationTime: { Status: 'Enabled', Time: { Minutes: 15 } },
      Metrics: { Status: 'Enabled', EventThreshold: { Minutes: 15 } },
      StorageClass: 'STANDARD_IA',
    });
  });

  test('a KMS key referenced by ReplicaKmsKeyID is a prerequisite, with pseudo parameters in its policy resolved', () => {
    const plan = mapTemplate(tpl(
      { Destination: { Bucket: arn('D'), EncryptionConfiguration: { ReplicaKmsKeyID: arn('K') } }, SourceSelectionCriteria: { SseKmsEncryptedObjects: { Status: 'Enabled' } } },
      {},
      {
        K: {
          Type: 'AWS::KMS::Key',
          Properties: {
            PendingWindowInDays: 7,
            KeyPolicy: { Statement: [{ Effect: 'Allow', Principal: { AWS: { 'Fn::Sub': 'arn:${AWS::Partition}:iam::${AWS::AccountId}:root' } }, Action: 'kms:*', Resource: '*' }] },
          },
        },
      },
    ));
    expect((plan.replication.Rules[0] as any).Destination.EncryptionConfiguration).toEqual({ ReplicaKmsKeyID: TOKEN.key('K') });
    expect((plan.keys.K.keyPolicy as any).Statement[0].Principal.AWS).toBe(`arn:aws:iam::${ACCOUNT_IN_POLICY}:root`);
  });

  test('a destination pointing at the source itself is the source token', () => {
    expect(rule0({ Destination: { Bucket: arn('B') } }).Destination.Bucket).toBe(TOKEN.source);
  });

  test('unknown fields, unknown resources and unresolvable intrinsics are errors, never dropped', () => {
    expect(() => rule0({ Foo: 1 })).toThrow(MapperError);
    expect(() => rule0({ ExistingObjectReplication: { Status: 'Enabled' } })).toThrow(MapperError);
    expect(() => rule0({ Destination: { Bucket: arn('D'), ReplicaKmsKeyID: 'x' } })).toThrow(MapperError);
    expect(() => rule0({ Filter: { Tag: { Key: 'k', Value: 'v' } } })).toThrow(MapperError); // API name, not the CFn one
    expect(() => rule0({ Priority: { Ref: 'P' } })).toThrow(MapperError);
    expect(() => rule0({ Destination: { Bucket: { 'Fn::Sub': 'arn:aws:s3:::${D}' } } })).toThrow(MapperError);
    expect(() => rule0({ Destination: { Bucket: arn('R') } })).toThrow(MapperError); // GetAtt to a role as a bucket
    expect(() => mapTemplate(tpl({}, { NotificationConfiguration: {} }))).toThrow(MapperError);
    expect(() => mapTemplate(tpl({}, {}, { Q: { Type: 'AWS::SQS::Queue', Properties: {} } }))).toThrow(MapperError);
    const t = tpl({});
    t.Resources.R.Properties.Policies = [];
    expect(() => mapTemplate(t)).toThrow(MapperError);
    const u = tpl({});
    u.Resources.R.Properties.AssumeRolePolicyDocument = { Statement: [{ Principal: { AWS: { 'Fn::GetAtt': ['X', 'Arn'] } } }] };
    expect(() => mapTemplate(u)).toThrow(MapperError);
  });

  test('tokens resolve to emulator ARNs; the round-trip check compares the resolved input', () => {
    const input = resolveTokens(mapTemplate(tpl({ Prefix: '' })).replication, {
      [TOKEN.role('R')]: 'arn:aws:iam::000000000000:role/r',
      [TOKEN.bucket('D')]: 'arn:aws:s3:::d',
    });
    expect(input).toEqual({ Role: 'arn:aws:iam::000000000000:role/r', Rules: [{ Status: 'Enabled', Prefix: '', Destination: { Bucket: 'arn:aws:s3:::d' } }] });
    expect(subsetMismatches(canonicalJson(input), canonicalJson({ ...(input as any), Extra: 1 }))).toEqual([]);
  });

  test('every target rule is either mapped on both templates or declared not applicable', () => {
    const ids = ['pf-s3-replication-dest-versioning', 'pf-s3-replication-role-trust', 'pf-s3-versioning-suspended-with-replication', 'pf-s3-lifecycle-days-order'];
    expect(s3Replication.selectRules(ids)).toEqual(ids.slice(0, 3));
    expect(Object.keys(s3Replication.notApplicable ?? {})).toEqual(['pf-s3-replication-role-trust']);
  });

  test('mutants change one aspect of the pass template and stay mappable', () => {
    const pass = tpl({ Priority: 1, DeleteMarkerReplication: { Status: 'Disabled' }, Filter: { Prefix: 'logs/' } });
    const ms = [...s3Replication.mutants('pf-s3-replication-tag-filter-delete-marker', pass, pass)];
    expect(ms.length).toBeGreaterThan(50);
    const kinds = new Set(ms.map(([k]) => k));
    for (const k of ['omission', 'versioning', 'status-flip', 'numeric-boundary', 'schema-form', 'filter-shape', 'duplication', 'destination', 'role']) {
      expect(kinds).toContain(k);
    }
    const unmappable = ms.filter(([, t]) => { try { mapTemplate(t); return false; } catch { return true; } });
    expect(unmappable.map(([k]) => k)).toEqual([]);
  });
});
