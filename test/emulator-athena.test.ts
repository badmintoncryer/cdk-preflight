// emulator-sweep の Athena マッパー（scripts/emulator/athena.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { athena, expectedCatalog, mapResource, resolveValue, shape, toApiInput, token } from '../scripts/emulator/athena';
import { MapperError } from '../scripts/emulator/family';

const NS = 'AWS::Athena::';

describe('emulator-sweep Athena mapper', () => {
  test('a workgroup maps to CreateWorkGroup, with State as a follow-up update', () => {
    const c = mapResource(`${NS}WorkGroup`, {
      Name: 'wg',
      Description: 'd',
      State: 'DISABLED',
      RecursiveDeleteOption: true,
      Tags: [{ Key: 'k', Value: 'v' }],
      WorkGroupConfiguration: {
        BytesScannedCutoffPerQuery: '10000000',
        EnforceWorkGroupConfiguration: 'true',
        ResultConfiguration: { OutputLocation: 's3://b/p/', ExpectedBucketOwner: { Ref: 'AWS::AccountId' }, EncryptionConfiguration: { EncryptionOption: 'SSE_KMS', KmsKey: 'k' } },
        EngineVersion: { SelectedEngineVersion: 'AUTO' },
        EngineConfiguration: { MaxConcurrentDpus: 4, SparkProperties: { a: 'b' }, Classifications: [{ Name: 'n', Properties: { x: 'y' } }] },
        MonitoringConfiguration: { CloudWatchLoggingConfiguration: { Enabled: true, LogTypes: { SPARK_DRIVER: ['STDOUT'] } } },
      },
    }, 'Wg') as any;
    expect(c.kind).toBe('workgroup');
    expect(c.input.state).toBe('DISABLED');
    expect(c.input.create).toEqual({
      Name: 'wg',
      Description: 'd',
      Tags: [{ Key: 'k', Value: 'v' }],
      Configuration: {
        BytesScannedCutoffPerQuery: 10000000,
        EnforceWorkGroupConfiguration: true,
        ResultConfiguration: { OutputLocation: 's3://b/p/', ExpectedBucketOwner: '000000000000', EncryptionConfiguration: { EncryptionOption: 'SSE_KMS', KmsKey: 'k' } },
        EngineVersion: { SelectedEngineVersion: 'AUTO' },
        EngineConfiguration: { MaxConcurrentDpus: 4, SparkProperties: { a: 'b' }, Classifications: [{ Name: 'n', Properties: { x: 'y' } }] },
        MonitoringConfiguration: { CloudWatchLoggingConfiguration: { Enabled: true, LogTypes: { SPARK_DRIVER: ['STDOUT'] } } },
      },
    });
  });

  test('fields the create call has no place for are mapper errors', () => {
    expect(() => mapResource(`${NS}WorkGroup`, { Name: 'w', Bogus: 1 }, 'W')).toThrow(MapperError);
    expect(() => mapResource(`${NS}WorkGroup`, { Name: 'w', WorkGroupConfigurationUpdates: {} }, 'W')).toThrow(/only used on update/);
    expect(() => mapResource(`${NS}WorkGroup`, { Name: 'w', WorkGroupConfiguration: { MonitoringConfiguration: { S3LoggingConfiguration: { Enabled: true } } } }, 'W'))
      .toThrow(/unhandled fields in W\.WorkGroupConfiguration\.MonitoringConfiguration: S3LoggingConfiguration/);
    expect(() => mapResource(`${NS}DataCatalog`, { Name: 'c', Type: 'FEDERATED', ConnectionType: 'DYNAMODB' }, 'C')).toThrow(/not an input of CreateDataCatalog/);
    expect(() => mapResource(`${NS}DataCatalog`, { Name: 'c' }, 'C')).toThrow(/no Type/);
    expect(() => toApiInput({ Resources: { T: { Type: `${NS}SystemTables`, Properties: {} } } })).toThrow(/unsupported resources/);
    expect(() => shape({ a: { b: 1 } }, 'map', 'x')).toThrow(/not a string/);
  });

  test('a Lambda catalog with one function reads back as the metadata/record pair', () => {
    expect(expectedCatalog({ Name: 'c', Type: 'LAMBDA', Parameters: { function: 'f' } }))
      .toEqual({ Name: 'c', Type: 'LAMBDA', Parameters: { 'metadata-function': 'f', 'record-function': 'f' } });
    expect(expectedCatalog({ Name: 'c', Type: 'GLUE', Parameters: { 'catalog-id': '1' } })).toEqual({ Name: 'c', Type: 'GLUE', Parameters: { 'catalog-id': '1' } });
  });

  test('references: workgroup Ref is its name, a role becomes a token, a named query without a name gets one', () => {
    const resources = {
      Role: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Statement: [] } } },
      Wg: { Type: `${NS}WorkGroup`, Properties: { Name: 'wg', WorkGroupConfiguration: { ExecutionRole: { 'Fn::GetAtt': ['Role', 'Arn'] } } } },
      Q: { Type: `${NS}NamedQuery`, Properties: { Database: 'db', QueryString: 'SELECT 1', WorkGroup: { Ref: 'Wg' } } },
      S: { Type: `${NS}PreparedStatement`, Properties: { StatementName: 's', WorkGroup: { Ref: 'Wg' }, QueryStatement: 'SELECT ?' } },
      Cr: { Type: `${NS}CapacityReservation`, Properties: { Name: 'cr', TargetDpus: 24, CapacityAssignmentConfiguration: { CapacityAssignments: [{ WorkgroupNames: [{ Ref: 'Wg' }] }] } } },
    };
    expect(resolveValue({ 'Fn::Sub': 'arn:${AWS::Partition}:x:${AWS::Region}:${AWS::AccountId}' }, resources, 'x')).toBe('arn:aws:x:us-east-1:000000000000');
    const api = toApiInput({ Resources: resources });
    expect(api.calls.map((c) => c.logicalId)).toEqual(['Role', 'Wg', 'Cr', 'Q', 'S']);
    expect(api.calls[1].input.create.Configuration.ExecutionRole).toBe(token('Role', 'Arn'));
    expect(api.calls[2].input).toEqual({ create: { Name: 'cr', TargetDpus: 24 }, assignments: [{ WorkGroupNames: ['wg'] }] });
    expect(api.calls[3].input).toEqual({ Name: 'cdkpf-q', Database: 'db', QueryString: 'SELECT 1', WorkGroup: 'wg' });
    expect(api.calls[4].input).toEqual({ StatementName: 's', WorkGroup: 'wg', QueryStatement: 'SELECT ?' });
  });

  test('every athena rule template maps, and mutants change one aspect at a time', () => {
    const root = path.join(__dirname, '..', 'rules', 'athena');
    const ids = fs.readdirSync(root).filter((d) => d.startsWith('pf-athena-'));
    expect(athena.selectRules(ids)).toEqual([...ids].sort());
    for (const id of ids) {
      for (const f of fs.readdirSync(path.join(root, id, 'templates'))) {
        const t = JSON.parse(fs.readFileSync(path.join(root, id, 'templates', f), 'utf8'));
        expect(() => toApiInput(t)).not.toThrow();
      }
    }
    const pass = JSON.parse(fs.readFileSync(path.join(root, 'pf-athena-dc-glue-requires-catalog-id', 'templates', 'pass.template.json'), 'utf8'));
    const fail = JSON.parse(fs.readFileSync(path.join(root, 'pf-athena-dc-glue-requires-catalog-id', 'templates', 'fail.template.json'), 'utf8'));
    const ms = [...athena.mutants('pf-athena-dc-glue-requires-catalog-id', pass, fail)];
    expect(ms.length).toBeGreaterThan(20);
    expect(ms.some(([k, t]) => k === 'catalog-type' && t.Resources.R.Properties.Type === 'HIVE')).toBe(true);
  });
});
