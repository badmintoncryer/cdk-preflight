// emulator-sweep の Managed Service for Apache Flink マッパー（scripts/emulator/kinesisanalytics.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { canonicalJson, MapperError, subsetMismatches } from '../scripts/emulator/family';
import {
  applicationView, generatedName, kinesisanalytics, mapResource, readView, replaceTokens, roleArnToken, roleNameToken, toApiInput,
} from '../scripts/emulator/kinesisanalytics';

const NS = 'AWS::KinesisAnalyticsV2::';
const ROLE = { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [] } } };

describe('emulator-sweep Managed Service for Apache Flink mapper', () => {
  test('an application keeps every setting under the API names, a generated name when omitted', () => {
    const input = mapResource(`${NS}Application`, {
      RuntimeEnvironment: 'FLINK-1_20',
      ServiceExecutionRole: 'arn:aws:iam::000000000000:role/r',
      ApplicationDescription: 'd',
      ApplicationConfiguration: {
        ApplicationCodeConfiguration: { CodeContentType: 'ZIPFILE', CodeContent: { S3ContentLocation: { BucketARN: 'arn:aws:s3:::b', FileKey: 'k' } } },
        FlinkApplicationConfiguration: { ParallelismConfiguration: { ConfigurationType: 'CUSTOM', Parallelism: '2', ParallelismPerKPU: 1, AutoScalingEnabled: 'true' } },
        EnvironmentProperties: { PropertyGroups: [{ PropertyGroupId: 'g', PropertyMap: { k: 'v' } }] },
        ApplicationSnapshotConfiguration: { SnapshotsEnabled: false },
        ApplicationEncryptionConfiguration: { KeyType: 'AWS_OWNED_KEY' },
      },
      Tags: [{ Key: 'k', Value: 'v' }],
    }, 'App').input;
    expect(input).toEqual({
      ApplicationName: generatedName('App'),
      RuntimeEnvironment: 'FLINK-1_20',
      ServiceExecutionRole: 'arn:aws:iam::000000000000:role/r',
      ApplicationDescription: 'd',
      ApplicationConfiguration: {
        ApplicationCodeConfiguration: { CodeContentType: 'ZIPFILE', CodeContent: { S3ContentLocation: { BucketARN: 'arn:aws:s3:::b', FileKey: 'k' } } },
        FlinkApplicationConfiguration: { ParallelismConfiguration: { ConfigurationType: 'CUSTOM', Parallelism: 2, ParallelismPerKPU: 1, AutoScalingEnabled: true } },
        EnvironmentProperties: { PropertyGroups: [{ PropertyGroupId: 'g', PropertyMap: { k: 'v' } }] },
        ApplicationSnapshotConfiguration: { SnapshotsEnabled: false },
        ApplicationEncryptionConfiguration: { KeyType: 'AWS_OWNED_KEY' },
      },
      Tags: [{ Key: 'k', Value: 'v' }],
    });
    expect(generatedName('App')).toMatch(/^[a-zA-Z0-9_.-]{1,128}$/);
  });

  test('RunConfiguration is dropped, the maintenance window becomes its own call', () => {
    const c = mapResource(`${NS}Application`, {
      ApplicationName: 'a',
      RuntimeEnvironment: 'FLINK-1_20',
      ServiceExecutionRole: 'r',
      RunConfiguration: { FlinkRunConfiguration: { AllowNonRestoredState: true } },
      ApplicationMaintenanceConfiguration: { ApplicationMaintenanceWindowStartTime: '03:00' },
    }, 'App');
    expect(c.input).toEqual({ ApplicationName: 'a', RuntimeEnvironment: 'FLINK-1_20', ServiceExecutionRole: 'r' });
    expect(c.maintenanceStart).toBe('03:00');
  });

  test('unknown fields, API-only fields, read-only ids and wrong types are errors, never dropped', () => {
    const app = (p: any) => () => mapResource(`${NS}Application`, { RuntimeEnvironment: 'FLINK-1_20', ServiceExecutionRole: 'r', ...p }, 'App');
    expect(app({ Foo: 1 })).toThrow(MapperError);
    expect(app({ CloudWatchLoggingOptions: [] })).toThrow(MapperError);
    expect(app({ ApplicationConfiguration: { SqlApplicationConfiguration: { Inputs: [] } } })).toThrow(MapperError);
    expect(app({ ApplicationConfiguration: { FlinkApplicationConfiguration: { ParallelismConfiguration: { Parallelism: 'x' } } } })).toThrow(MapperError);
    expect(app({ ApplicationConfiguration: { ApplicationSnapshotConfiguration: { SnapshotsEnabled: 'yes' } } })).toThrow(MapperError);
    expect(app({ ApplicationMaintenanceConfiguration: { ApplicationMaintenanceWindowStartTime: '03:00', X: 1 } })).toThrow(MapperError);
    expect(app({ RuntimeEnvironment: { Ref: 'P' } })).toThrow(MapperError);
    expect(() => mapResource(`${NS}ApplicationOutput`, { ApplicationName: 'a', Output: { Name: 'o' }, Id: 'x' }, 'O')).toThrow(MapperError);
    expect(() => mapResource(`${NS}ApplicationOutput`, { ApplicationName: 'a', CurrentApplicationVersionId: 1, Output: { Name: 'o' } }, 'O')).toThrow(MapperError);
    expect(() => mapResource(`${NS}ApplicationCloudWatchLoggingOption`, { CloudWatchLoggingOption: { LogStreamARN: 'x' } }, 'L')).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { A: { Type: `${NS}Application`, Properties: {}, Condition: 'C' } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket', Properties: {} } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { Q: { Type: 'AWS::SQS::Queue' }, A: { Type: `${NS}Application`, Properties: { RuntimeEnvironment: 'FLINK-1_20', ServiceExecutionRole: 'r' } } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { R: { ...ROLE, Properties: { ...ROLE.Properties, Policies: [] } }, A: { Type: `${NS}Application`, Properties: { RuntimeEnvironment: 'FLINK-1_20', ServiceExecutionRole: 'r' } } } })).toThrow(MapperError);
  });

  test('references: role Arn is a token, application Ref is its name, stand-ins are shaped ARNs, add-ons come after the application', () => {
    const { roles, calls, glueDatabases } = toApiInput({
      Resources: {
        Out: { Type: `${NS}ApplicationOutput`, Properties: { ApplicationName: { Ref: 'App' }, Output: { Name: 'o', DestinationSchema: { RecordFormatType: 'JSON' }, KinesisStreamsOutput: { ResourceARN: { 'Fn::GetAtt': ['S', 'Arn'] } } } } },
        Log: { Type: `${NS}ApplicationCloudWatchLoggingOption`, Properties: { ApplicationName: { Ref: 'App' }, CloudWatchLoggingOption: { LogStreamARN: { 'Fn::Sub': 'arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:g:log-stream:s' } } } },
        App: {
          Type: `${NS}Application`,
          Properties: {
            ApplicationName: 'app1',
            RuntimeEnvironment: 'ZEPPELIN-FLINK-3_0',
            ApplicationMode: 'INTERACTIVE',
            ServiceExecutionRole: { 'Fn::GetAtt': ['Role', 'Arn'] },
            ApplicationConfiguration: { ZeppelinApplicationConfiguration: { CatalogConfiguration: { GlueDataCatalogConfiguration: { DatabaseARN: { 'Fn::Sub': 'arn:aws:glue:${AWS::Region}:${AWS::AccountId}:database/db1' } } } } },
          },
        },
        Role: ROLE,
        S: { Type: 'AWS::Kinesis::Stream', Properties: { ShardCount: 1 } },
      },
    });
    expect(roles).toEqual([{ logicalId: 'Role', input: { AssumeRolePolicyDocument: '{"Version":"2012-10-17","Statement":[]}' } }]);
    expect(calls.map((c) => c.logicalId)).toEqual(['App', 'Log', 'Out']);
    expect(calls[0].input.ServiceExecutionRole).toBe(roleArnToken('Role'));
    expect(calls[1].input).toEqual({ ApplicationName: 'app1', CloudWatchLoggingOption: { LogStreamARN: 'arn:aws:logs:us-east-1:000000000000:log-group:g:log-stream:s' } });
    expect(calls[2].input.Output.KinesisStreamsOutput.ResourceARN).toMatch(/^arn:aws:kinesis:us-east-1:000000000000:stream\//);
    expect(glueDatabases).toEqual(['db1']);
    expect(replaceTokens({ a: roleArnToken('Role'), b: roleNameToken('Role') }, { rolearn: { Role: 'arn1' }, rolename: { Role: 'n1' } })).toEqual({ a: 'arn1', b: 'n1' });
    expect(() => replaceTokens(roleArnToken('X'), { rolearn: {}, rolename: {} })).toThrow(MapperError);
  });

  test('round-trip view follows the DescribeApplication shape', () => {
    const sent = {
      ApplicationName: 'a',
      RuntimeEnvironment: 'FLINK-1_20',
      ServiceExecutionRole: 'r',
      ApplicationConfiguration: {
        ApplicationCodeConfiguration: { CodeContentType: 'ZIPFILE', CodeContent: { S3ContentLocation: { BucketARN: 'b', FileKey: 'k' } } },
        FlinkApplicationConfiguration: { CheckpointConfiguration: { ConfigurationType: 'DEFAULT' }, ParallelismConfiguration: { ConfigurationType: 'CUSTOM', Parallelism: 2 } },
        EnvironmentProperties: { PropertyGroups: [{ PropertyGroupId: 'z', PropertyMap: {} }, { PropertyGroupId: 'a', PropertyMap: { k: 'v' } }] },
      },
    };
    const got = {
      ApplicationName: 'a',
      RuntimeEnvironment: 'FLINK-1_20',
      ServiceExecutionRole: 'r',
      ApplicationStatus: 'READY',
      ApplicationConfigurationDescription: {
        ApplicationCodeConfigurationDescription: { CodeContentType: 'ZIPFILE', CodeContentDescription: { S3ApplicationCodeLocationDescription: { BucketARN: 'b', FileKey: 'k' } } },
        FlinkApplicationConfigurationDescription: {
          CheckpointConfigurationDescription: { ConfigurationType: 'DEFAULT', CheckpointInterval: 60000 },
          ParallelismConfigurationDescription: { ConfigurationType: 'CUSTOM', Parallelism: 2, CurrentParallelism: 2 },
        },
        EnvironmentPropertyDescriptions: { PropertyGroupDescriptions: [{ PropertyGroupId: 'a', PropertyMap: { k: 'v' } }, { PropertyGroupId: 'z', PropertyMap: {} }] },
      },
    };
    expect(subsetMismatches(canonicalJson(applicationView(sent)), canonicalJson(readView(got)))).toEqual([]);
    expect(applicationView({ ApplicationName: 'a' }, '03:00').ApplicationMaintenanceConfigurationDescription).toEqual({ ApplicationMaintenanceWindowStartTime: '03:00' });
  });

  test('every rule fixture maps, and the mutants stay mappable or fail with MapperError only', () => {
    const dir = path.join(__dirname, '..', 'rules', 'kinesisanalytics');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-kinesisanalytics-'));
    expect(kinesisanalytics.selectRules(ids)).toEqual([...ids].sort());
    for (const id of ids) {
      const tdir = path.join(dir, id, 'templates');
      const pass = JSON.parse(fs.readFileSync(path.join(tdir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(tdir, 'fail.template.json'), 'utf8'));
      for (const f of fs.readdirSync(tdir)) {
        const t = JSON.parse(fs.readFileSync(path.join(tdir, f), 'utf8'));
        if (kinesisanalytics.notApplicable?.[id] && f.startsWith('fail')) continue;
        expect(() => toApiInput(t)).not.toThrow();
      }
      let n = 0;
      for (const [, m] of kinesisanalytics.mutants(id, pass, fail)) {
        n++;
        try { toApiInput(m); } catch (e) { expect(e).toBeInstanceOf(MapperError); }
      }
      expect(n).toBeGreaterThan(20);
    }
  });
});
