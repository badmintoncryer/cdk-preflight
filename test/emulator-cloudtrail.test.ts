// emulator-sweep の CloudTrail マッパー（scripts/emulator/cloudtrail.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  arnToken, cloudtrail, edsView, keyIdToken, mapResource, nameToken, probeIds, replaceTokens, rerandomize, toApiInput, trailView,
} from '../scripts/emulator/cloudtrail';
import { MapperError } from '../scripts/emulator/family';

const NS = 'AWS::CloudTrail::';
const POLICY = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'cloudtrail.amazonaws.com' }, Action: 's3:GetBucketAcl', Resource: '*' }] };

describe('emulator-sweep CloudTrail mapper', () => {
  test('a trail becomes CreateTrail, then PutEventSelectors / PutInsightSelectors / PutEventConfiguration / StartLogging', () => {
    const steps = mapResource(`${NS}Trail`, {
      TrailName: 'my-trail',
      S3BucketName: 'b',
      S3KeyPrefix: 'p',
      KMSKeyId: 'alias/k',
      IsMultiRegionTrail: 'true',
      EnableLogFileValidation: true,
      Tags: [{ Key: 'k', Value: 'v' }],
      IsLogging: true,
      AdvancedEventSelectors: [{ Name: 'n', FieldSelectors: [{ Field: 'eventCategory', Equals: ['Management'] }] }],
      InsightSelectors: [{ InsightType: 'ApiCallRateInsight' }],
      AggregationConfigurations: [{ EventCategory: 'Data', Templates: ['API_ACTIVITY'] }],
    }, 'Trail').steps;
    expect(steps.map((s) => s.op)).toEqual(['CreateTrail', 'PutEventSelectors', 'PutInsightSelectors', 'PutEventConfiguration', 'StartLogging']);
    expect(steps[0].input).toEqual({
      Name: 'my-trail',
      S3BucketName: 'b',
      S3KeyPrefix: 'p',
      KmsKeyId: 'alias/k',
      IsMultiRegionTrail: true,
      EnableLogFileValidation: true,
      TagsList: [{ Key: 'k', Value: 'v' }],
    });
    expect(steps[1].input).toEqual({ TrailName: 'my-trail', AdvancedEventSelectors: [{ Name: 'n', FieldSelectors: [{ Field: 'eventCategory', Equals: ['Management'] }] }] });
    expect(steps[4].input).toEqual({ Name: 'my-trail' });
    // IsLogging false は作るだけ、名前の省略は生成名のトークン
    const off = mapResource(`${NS}Trail`, { S3BucketName: 'b', IsLogging: false }, 'Trail').steps;
    expect(off).toEqual([{ op: 'CreateTrail', input: { Name: nameToken('Trail'), S3BucketName: 'b' } }]);
    expect(trailView({ Name: 'n', EnableLogFileValidation: true, KmsKeyId: 'k', TagsList: [] })).toEqual({ Name: 'n', LogFileValidationEnabled: true });
  });

  test('an event data store sends MaxEventSize / ContextKeySelectors with PutEventConfiguration on its own ARN', () => {
    const r = mapResource(`${NS}EventDataStore`, {
      Name: 'eds',
      RetentionPeriod: '7',
      TerminationProtectionEnabled: false,
      IngestionEnabled: false,
      ContextKeySelectors: [{ Type: 'RequestContext', Equals: ['eventName'] }],
      MaxEventSize: 'Large',
      InsightSelectors: [{ InsightType: 'ApiCallRateInsight' }],
      InsightsDestination: 'arn:x',
      FederationEnabled: true,
      FederationRoleArn: 'arn:role',
    }, 'Eds');
    expect(r.rerandomizeName).toBe(true);
    expect(r.steps).toEqual([
      { op: 'CreateEventDataStore', input: { Name: 'eds', RetentionPeriod: 7, TerminationProtectionEnabled: false, StartIngestion: false } },
      { op: 'PutEventConfiguration', input: { EventDataStore: arnToken('Eds'), MaxEventSize: 'Large', ContextKeySelectors: [{ Type: 'RequestContext', Equals: ['eventName'] }] } },
      { op: 'PutInsightSelectors', input: { EventDataStore: arnToken('Eds'), InsightSelectors: [{ InsightType: 'ApiCallRateInsight' }], InsightsDestination: 'arn:x' } },
      { op: 'EnableFederation', input: { EventDataStore: arnToken('Eds'), FederationRoleArn: 'arn:role' } },
    ]);
    expect(edsView({ Name: 'e', StartIngestion: true, TagsList: [], RetentionPeriod: 7 })).toEqual({ Name: 'e', RetentionPeriod: 7 });
  });

  test('channel, resource policy and dashboard map one call each', () => {
    expect(mapResource(`${NS}Channel`, { Source: 'Custom', Destinations: [{ Type: 'EVENT_DATA_STORE', Location: 'arn:e' }], Tags: [{ Key: 'a', Value: 'b' }] }, 'Ch').steps)
      .toEqual([{ op: 'CreateChannel', input: { Name: nameToken('Ch'), Source: 'Custom', Destinations: [{ Type: 'EVENT_DATA_STORE', Location: 'arn:e' }], Tags: [{ Key: 'a', Value: 'b' }] } }]);
    expect(mapResource(`${NS}ResourcePolicy`, { ResourceArn: 'arn:c', ResourcePolicy: POLICY }, 'Rp').steps)
      .toEqual([{ op: 'PutResourcePolicy', input: { ResourceArn: 'arn:c', ResourcePolicy: JSON.stringify(POLICY) } }]);
    expect(mapResource(`${NS}Dashboard`, {
      Name: 'd',
      TerminationProtectionEnabled: false,
      RefreshSchedule: { Frequency: { Unit: 'HOURS', Value: '6' }, Status: 'ENABLED' },
      Widgets: [{ QueryStatement: 'SELECT 1', ViewProperties: { View: 'Table' } }],
    }, 'D').steps[0].input).toEqual({
      Name: 'd',
      TerminationProtectionEnabled: false,
      RefreshSchedule: { Frequency: { Unit: 'HOURS', Value: 6 }, Status: 'ENABLED' },
      Widgets: [{ QueryStatement: 'SELECT 1', ViewProperties: { View: 'Table' } }],
    });
  });

  test('unknown fields, missing IsLogging, other resource types and unsupported intrinsics are errors, never dropped', () => {
    expect(() => mapResource(`${NS}Trail`, { S3BucketName: 'b', IsLogging: false, Foo: 1 }, 'T')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Trail`, { S3BucketName: 'b' }, 'T')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Trail`, { S3BucketName: 'b', IsLogging: false, KmsKeyId: 'k' }, 'T')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Trail`, { S3BucketName: 'b', IsLogging: false, EventSelectors: [{ ReadWriteType: 'All', X: 1 }] }, 'T')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Trail`, { S3BucketName: 'b', IsLogging: false, AdvancedEventSelectors: [{ FieldSelectors: [{ Field: 'x', Like: ['a'] }] }] }, 'T')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Trail`, { S3BucketName: { 'Fn::ImportValue': 'x' }, IsLogging: false }, 'T')).toThrow(MapperError);
    expect(() => mapResource(`${NS}EventDataStore`, { Name: 'e', Foo: 1 }, 'E')).toThrow(MapperError);
    expect(() => mapResource('AWS::S3::Bucket', { BucketName: 'x' }, 'B')).toThrow(MapperError);
    expect(() => mapResource('AWS::EC2::VPC', {}, 'V')).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket' } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { T: { Type: `${NS}Trail`, Properties: { S3BucketName: 'b', IsLogging: false }, Condition: 'C' } } })).toThrow(MapperError);
  });

  test('references become tokens; prerequisites are created before the trail even without DependsOn', () => {
    const tpl = {
      Resources: {
        Bucket: { Type: 'AWS::S3::Bucket' },
        BucketPolicy: { Type: 'AWS::S3::BucketPolicy', Properties: { Bucket: { Ref: 'Bucket' }, PolicyDocument: { Statement: [{ Resource: { 'Fn::Sub': '${Bucket.Arn}/AWSLogs/${AWS::AccountId}/*' } }] } } },
        Key: { Type: 'AWS::KMS::Key', Properties: { KeyPolicy: POLICY } },
        Trail: { Type: `${NS}Trail`, Properties: { S3BucketName: { Ref: 'Bucket' }, IsLogging: false, KMSKeyId: { 'Fn::GetAtt': ['Key', 'Arn'] } } },
      },
    };
    const { calls } = toApiInput(tpl);
    // DependsOn が無くても前提リソースが先（実機の CloudFormation もそう振る舞った）
    expect(calls.map((c) => c.logicalId)).toEqual(['Bucket', 'BucketPolicy', 'Key', 'Trail']);
    expect(calls[3].steps[0].input).toEqual({ Name: nameToken('Trail'), S3BucketName: nameToken('Bucket'), KmsKeyId: arnToken('Key') });
    expect(JSON.parse(String(calls[1].steps[0].input.Policy)).Statement[0].Resource).toBe(`arn:aws:s3:::${nameToken('Bucket')}/AWSLogs/000000000000/*`);
    const dep = toApiInput({ ...tpl, Resources: { ...tpl.Resources, Trail: { ...tpl.Resources.Trail, DependsOn: 'BucketPolicy' } } });
    expect(dep.calls.map((c) => c.logicalId)).toEqual(['Bucket', 'BucketPolicy', 'Key', 'Trail']);
    expect(replaceTokens({ a: nameToken('B'), b: `x/${keyIdToken('K')}` }, { name: { B: 'bb' }, arn: {}, keyid: { K: 'kk' } })).toEqual({ a: 'bb', b: 'x/kk' });
    expect(() => replaceTokens(arnToken('X'), { name: {}, arn: {}, keyid: {} })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { T: { Type: `${NS}Trail`, Properties: { S3BucketName: { Ref: 'Missing' }, IsLogging: false } } } })).toThrow(MapperError);
  });

  test('re-randomized names keep length, case, digits and separators', () => {
    for (const n of ['abc', 'a..b', '1.2.3.4', 'Ab_9-x']) {
      const r = rerandomize(n);
      expect(r).toHaveLength(n.length);
      expect(r.replace(/[a-z]/g, 'a').replace(/[A-Z]/g, 'A').replace(/[0-9]/g, '0')).toBe(n.replace(/[a-z]/g, 'a').replace(/[A-Z]/g, 'A').replace(/[0-9]/g, '0'));
    }
  });

  test('the bench probe (custom resource, its function and the role only it uses) is left out', () => {
    const resources = {
      Bucket: { Type: 'AWS::S3::Bucket' },
      ProbeRole: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: POLICY } },
      ProbeFn: { Type: 'AWS::Lambda::Function', Properties: { Role: { 'Fn::GetAtt': ['ProbeRole', 'Arn'] } } },
      Emptier: { Type: 'Custom::CdkpfProbe', Properties: { ServiceToken: { 'Fn::GetAtt': ['ProbeFn', 'Arn'] }, Bucket: { Ref: 'Bucket' } } },
      Trail: { Type: `${NS}Trail`, DependsOn: ['Emptier'], Properties: { S3BucketName: { Ref: 'Bucket' }, IsLogging: false } },
    };
    expect([...probeIds(resources)].sort()).toEqual(['Emptier', 'ProbeFn', 'ProbeRole']);
    expect(toApiInput({ Resources: resources }).calls.map((c) => c.logicalId)).toEqual(['Bucket', 'Trail']);
  });

  test('every rule fixture maps, and the mutants stay mappable or fail with MapperError only', () => {
    const dir = path.join(__dirname, '..', 'rules', 'cloudtrail');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-cloudtrail-'));
    expect(cloudtrail.selectRules(ids)).toEqual([...ids].sort());
    for (const id of ids) {
      const tdir = path.join(dir, id, 'templates');
      const pass = JSON.parse(fs.readFileSync(path.join(tdir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(tdir, 'fail.template.json'), 'utf8'));
      for (const f of fs.readdirSync(tdir)) expect(() => toApiInput(JSON.parse(fs.readFileSync(path.join(tdir, f), 'utf8')))).not.toThrow();
      let n = 0;
      for (const [, m] of cloudtrail.mutants(id, pass, fail)) {
        n++;
        try { toApiInput(m); } catch (e) { expect(e).toBeInstanceOf(MapperError); }
      }
      expect(n).toBeGreaterThan(20);
    }
  });
});
