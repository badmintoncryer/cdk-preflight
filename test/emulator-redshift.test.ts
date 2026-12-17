// emulator-sweep の Redshift マッパー（scripts/emulator/redshift.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  arnToken, mapResource, nameMap, nameToken, redshift, refToken, replaceTokens, rerandomize, roundTrip, SHARED_KEY, standIn, targetOf, toApiInput,
} from '../scripts/emulator/redshift';

const CLUSTER = 'AWS::Redshift::Cluster';
const NS = 'AWS::RedshiftServerless::Namespace';
const WG = 'AWS::RedshiftServerless::Workgroup';
const BASE = { ClusterType: 'single-node', NodeType: 'ra3.large', DBName: 'dev', MasterUsername: 'pfadmin', MasterUserPassword: 'Pf66bench1' };

describe('emulator-sweep Redshift mapper', () => {
  test('provisioned names are the API names, numbers and booleans are typed, an omitted identifier is generated', () => {
    expect(mapResource(CLUSTER, { ...BASE, Port: '5439', Encrypted: 'true', Tags: [{ Key: 'k', Value: 'v' }] }, 'C').input).toEqual({
      ...BASE, Port: 5439, Encrypted: true, Tags: [{ Key: 'k', Value: 'v' }], ClusterIdentifier: nameToken('C'),
    });
    expect(mapResource('AWS::Redshift::ClusterSubnetGroup', { Description: 'd', SubnetIds: ['subnet-1'] }, 'S').input)
      .toEqual({ Description: 'd', SubnetIds: ['subnet-1'], ClusterSubnetGroupName: nameToken('S') });
    // 使用制限は名前を持たない（Ref は作成の答えの UsageLimitId）
    expect(mapResource('AWS::Redshift::UsageLimit', { ClusterIdentifier: 'c', FeatureType: 'spectrum', LimitType: 'data-scanned', Amount: '1' }, 'U').input)
      .toEqual({ ClusterIdentifier: 'c', FeatureType: 'spectrum', LimitType: 'data-scanned', Amount: 1 });
  });

  test('timestamps become dates, scheduled-action targets keep their names', () => {
    const sa = mapResource('AWS::Redshift::ScheduledAction', {
      ScheduledActionName: 'a',
      IamRole: 'arn:aws:iam::000000000000:role/r',
      Schedule: 'cron(0 10 ? * MON *)',
      TargetAction: { PauseCluster: { ClusterIdentifier: 'c' } },
      StartTime: '2031-01-01T00:00:00Z',
    }, 'S').input;
    expect(sa.StartTime).toEqual(new Date('2031-01-01T00:00:00Z'));
    expect(sa.TargetAction).toEqual({ PauseCluster: { ClusterIdentifier: 'c' } });
    expect(() => mapResource('AWS::Redshift::ScheduledAction', { StartTime: 'tomorrow' }, 'S')).toThrow(/timestamp/);
  });

  test('the handler follow-up calls: parameters, maintenance deferral, logging, snapshot copy', () => {
    const pg = mapResource('AWS::Redshift::ClusterParameterGroup', {
      ParameterGroupFamily: 'redshift-1.0', Description: 'd', Parameters: [{ ParameterName: 'require_ssl', ParameterValue: 'true' }],
    }, 'PG');
    expect(pg.input).toEqual({ ParameterGroupFamily: 'redshift-1.0', Description: 'd', ParameterGroupName: nameToken('PG') });
    expect(pg.after).toEqual([{ op: 'parameters', input: { Parameters: [{ ParameterName: 'require_ssl', ParameterValue: 'true' }] } }]);
    const c = mapResource(CLUSTER, {
      ...BASE,
      DeferMaintenance: true,
      DeferMaintenanceDuration: 30,
      LoggingProperties: { LogDestinationType: 'cloudwatch', LogExports: ['userlog'] },
      DestinationRegion: 'us-west-2',
      SnapshotCopyRetentionPeriod: 7,
      SnapshotCopyManual: true,
    }, 'C');
    expect(c.input).toEqual({ ...BASE, ClusterIdentifier: nameToken('C') });
    expect(c.after).toEqual([
      { op: 'maintenance', input: { DeferMaintenance: true, DeferMaintenanceDuration: 30 } },
      { op: 'logging', input: { LogDestinationType: 'cloudwatch', LogExports: ['userlog'] } },
      { op: 'snapshotCopy', input: { DestinationRegion: 'us-west-2', ManualSnapshotRetentionPeriod: 7 } },
    ]);
    expect(() => mapResource(CLUSTER, { ...BASE, SnapshotCopyRetentionPeriod: 7 }, 'C')).toThrow(/DestinationRegion/);
  });

  test('serverless names start lower-case, nested ones too; delete-only fields are dropped, snapshot copies are follow-ups', () => {
    const ns = mapResource(NS, {
      NamespaceName: 'n', AdminUsername: 'a', DbName: 'dev', Tags: [{ Key: 'k', Value: 'v' }], FinalSnapshotName: 'f', SnapshotCopyConfigurations: [{ DestinationRegion: 'us-west-2' }],
    }, 'N');
    expect(ns.input).toEqual({ namespaceName: 'n', adminUsername: 'a', dbName: 'dev', tags: [{ key: 'k', value: 'v' }] });
    expect(ns.after).toEqual([{ op: 'nsSnapshotCopy', input: { destinationRegion: 'us-west-2' } }]);
    expect(mapResource(WG, {
      WorkgroupName: 'w',
      NamespaceName: 'n',
      BaseCapacity: 8,
      PricePerformanceTarget: { Status: 'ENABLED', Level: 50 },
      ConfigParameters: [{ ParameterKey: 'k', ParameterValue: 'v' }],
    }, 'W').input).toEqual({
      workgroupName: 'w',
      namespaceName: 'n',
      baseCapacity: 8,
      pricePerformanceTarget: { status: 'ENABLED', level: 50 },
      configParameters: [{ parameterKey: 'k', parameterValue: 'v' }],
    });
  });

  test('unknown fields, API-only spellings and handler-only properties are mapper errors, never dropped', () => {
    expect(() => mapResource(CLUSTER, { ...BASE, Bogus: 1 }, 'C')).toThrow(MapperError);
    expect(() => mapResource(CLUSTER, { ...BASE, LoadSampleData: 'tickit' }, 'C')).toThrow(/unhandled fields/);
    expect(() => mapResource(CLUSTER, { ...BASE, SnapshotIdentifier: 's' }, 'C')).toThrow(/unhandled fields/);
    expect(() => mapResource(CLUSTER, { ...BASE, RotateEncryptionKey: true }, 'C')).toThrow(/unhandled fields/);
    expect(() => mapResource('AWS::Redshift::ClusterSubnetGroup', { ClusterSubnetGroupName: 'x', Description: 'd' }, 'S')).toThrow(/unhandled fields/);
    expect(() => mapResource(NS, { namespaceName: 'n' }, 'N')).toThrow(/unhandled fields/);
    expect(() => mapResource(NS, { NamespaceName: 'n', NamespaceResourcePolicy: {} }, 'N')).toThrow(/unhandled fields/);
    expect(() => mapResource(WG, { WorkgroupName: 'w', SnapshotArn: 'x' }, 'W')).toThrow(/unhandled fields/);
    expect(() => mapResource(WG, { WorkgroupName: 'w', PricePerformanceTarget: { Status: 'ENABLED', level: 1 } }, 'W')).toThrow(/unhandled fields/);
    expect(() => toApiInput({ Resources: { L: { Type: 'AWS::Lambda::Function', Properties: {} }, C: { Type: CLUSTER, Properties: BASE } } })).toThrow(/not mapped/);
    expect(() => toApiInput({ Resources: { C: { Type: CLUSTER, Condition: 'X', Properties: BASE } } })).toThrow(/Condition/);
    expect(() => toApiInput({ Resources: { R: { Type: 'AWS::IAM::Role', Properties: { Bogus: 1 } }, C: { Type: CLUSTER, Properties: BASE } } })).toThrow(/unhandled fields/);
  });

  test('references: Redshift resources and prerequisites become tokens, the KMS key is the shared one, AWS::StackId splits', () => {
    const api = toApiInput({
      Resources: {
        K: { Type: 'AWS::KMS::Key', Properties: {} },
        R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: {} } },
        Q: { Type: 'AWS::SQS::Queue', Properties: {} },
        T: { Type: 'AWS::SNS::Topic', Properties: {} },
        C: { Type: CLUSTER, Properties: { ...BASE, KmsKeyId: { 'Fn::GetAtt': ['K', 'Arn'] }, IamRoles: [{ 'Fn::GetAtt': ['R', 'Arn'] }] } },
        E: { Type: 'AWS::Redshift::EventSubscription', Properties: { SnsTopicArn: { Ref: 'T' }, SourceType: 'cluster', SourceIds: [{ Ref: 'C' }] } },
        N: { Type: NS, Properties: { NamespaceName: { 'Fn::Join': ['-', ['n', { 'Fn::Select': [2, { 'Fn::Split': ['/', { Ref: 'AWS::StackId' }] }] }]] } } },
      },
    });
    expect(api.prereqs.map((p) => p.logicalId)).toEqual(['R', 'T']);
    expect(api.calls.map((c) => c.logicalId)).toEqual(['C', 'E', 'N']);
    expect(api.calls[0].input.KmsKeyId).toBe(arnToken(SHARED_KEY));
    expect(api.calls[0].input.IamRoles).toEqual([arnToken('R')]);
    expect(api.calls[1].input).toMatchObject({ SnsTopicArn: refToken('T'), SourceIds: [refToken('C')] });
    expect(api.calls[2].input.namespaceName).toBe('n-5f3c9a10-1111-2222-3333-444455556666');
    expect(standIn('AWS::SQS::Queue', 'Q', 'Arn')).toBe('arn:aws:sqs:us-east-1:000000000000:cdkpf-Q');
  });

  test('names are re-randomized per call, keeping length, classes and the default spelling; user names and passwords are left alone', () => {
    expect(rerandomize('default.redshift-1.0')).toMatch(/^default\.[a-z]{8}-\d\.\d$/);
    const api = toApiInput({ Resources: { C: { Type: CLUSTER, Properties: { ...BASE, ClusterIdentifier: 'pfadmin', MasterUsername: 'pfadmin' } } } });
    const sent = replaceTokens(api.calls[0].input, {}, {}, nameMap(api));
    expect(sent.ClusterIdentifier).toHaveLength(7);
    expect(sent.ClusterIdentifier).not.toBe('pfadmin');
    expect(sent.MasterUsername).toBe('pfadmin');
  });

  test('round trip reads the Describe spellings', () => {
    expect(roundTrip('cluster', { ClusterIdentifier: 'ABC', Port: 5439, MultiAZ: false, VpcSecurityGroupIds: ['b', 'a'] },
      { ClusterIdentifier: 'abc', Endpoint: { Port: 5439 }, MultiAZ: 'Disabled', VpcSecurityGroups: [{ VpcSecurityGroupId: 'a' }, { VpcSecurityGroupId: 'b' }] })).toEqual([]);
    expect(roundTrip('cluster', { Port: 5431 }, { Endpoint: { Port: 45899 } })).toEqual(['Port: submitted 5431 != returned 45899']);
    expect(roundTrip('es', { SubscriptionName: 's', SourceIds: ['x'] }, { CustSubscriptionId: 's', SourceIdsList: ['x'] })).toEqual([]);
    expect(roundTrip('sa', { StartTime: new Date('2031-01-01T00:00:00Z') }, { StartTime: new Date('2031-01-01T00:00:00Z') })).toEqual([]);
  });

  test('every pass and fail template of the Redshift and Redshift Serverless rules maps', () => {
    const errors: string[] = [];
    for (const svc of ['redshift', 'redshiftserverless']) {
      const dir = path.join(__dirname, '..', 'rules', svc);
      for (const id of fs.readdirSync(dir)) {
        for (const f of fs.readdirSync(path.join(dir, id, 'templates'))) {
          try {
            toApiInput(JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', f), 'utf8')));
          } catch (e) {
            errors.push(`${id}/${f}: ${(e as Error).message}`);
          }
        }
      }
    }
    expect(errors).toEqual([]);
  });

  test('selects both services, and mutants change the resource that differs between pass and fail', () => {
    expect(redshift.selectRules(['pf-redshift-a', 'pf-redshiftserverless-b', 'pf-rds-c'])).toEqual(['pf-redshift-a', 'pf-redshiftserverless-b']);
    const pass = { Resources: { C: { Type: CLUSTER, Properties: BASE }, U: { Type: 'AWS::Redshift::UsageLimit', Properties: { Amount: 1 } } } };
    const fail = { Resources: { C: { Type: CLUSTER, Properties: BASE }, U: { Type: 'AWS::Redshift::UsageLimit', Properties: { Amount: 0 } } } };
    expect(targetOf(pass, fail)).toBe('U');
    expect(targetOf(pass)).toBe('U');
    const kinds = new Set([...redshift.mutants('x', pass, fail)].map(([k]) => k));
    expect(kinds).toEqual(new Set(['base-pass', 'base-fail', 'fail-diff', 'omission', 'number', 'added']));
  });
});
