// emulator-sweep の Glue マッパー（scripts/emulator/glue.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  arnToken, EMULATOR_ACCOUNT, glue, mapResource, nameToken, replaceTokens, returnedView, roundTripView, STACK_NAME, standIn,
  targetOf, toApiInput,
} from '../scripts/emulator/glue';

describe('emulator-sweep Glue mapper', () => {
  test('PascalCase properties pass through, numbers and booleans are typed, a missing name is generated', () => {
    expect(mapResource('AWS::Glue::Job', {
      Role: 'arn:aws:iam::1:role/r',
      Command: { Name: 'glueetl', ScriptLocation: 's3://b/s.py', PythonVersion: 3 },
      DefaultArguments: { '--x': 'y' },
      NumberOfWorkers: '2',
      WorkerType: 'G.1X',
      JobRunQueuingEnabled: 'true',
      Tags: { k: 'v' },
    }, 'Main').input).toEqual({
      Role: 'arn:aws:iam::1:role/r',
      Command: { Name: 'glueetl', ScriptLocation: 's3://b/s.py', PythonVersion: '3' },
      DefaultArguments: { '--x': 'y' },
      NumberOfWorkers: 2,
      WorkerType: 'G.1X',
      JobRunQueuingEnabled: true,
      Tags: { k: 'v' },
      Name: nameToken('Main'),
    });
  });

  test('the renamed and reshaped fields: crawler Schedule and DynamoDB scan keys, CSV custom types, ML transform tables, schema registry and tags', () => {
    expect(mapResource('AWS::Glue::Crawler', {
      Role: 'r',
      Schedule: { ScheduleExpression: 'cron(0 1 * * ? *)' },
      Targets: { DynamoDBTargets: [{ Path: 't', ScanAll: false, ScanRate: 0.5 }] },
    }, 'C').input).toEqual({
      Role: 'r', Schedule: 'cron(0 1 * * ? *)', Targets: { DynamoDBTargets: [{ Path: 't', scanAll: false, scanRate: 0.5 }] }, Name: nameToken('C'),
    });
    expect(mapResource('AWS::Glue::Classifier', { CsvClassifier: { ContainsCustomDatatype: ['INT'], CustomDatatypeConfigured: true } }, 'K').input)
      .toEqual({ CsvClassifier: { CustomDatatypes: ['INT'], CustomDatatypeConfigured: true, Name: nameToken('K') } });
    expect(mapResource('AWS::Glue::MLTransform', {
      Role: 'r',
      InputRecordTables: { GlueTables: [{ DatabaseName: 'd', TableName: 't' }] },
      TransformParameters: { TransformType: 'FIND_MATCHES' },
      TransformEncryption: { MLUserDataEncryption: { MLUserDataEncryptionMode: 'DISABLED' } },
    }, 'M').input).toEqual({
      Role: 'r',
      InputRecordTables: [{ DatabaseName: 'd', TableName: 't' }],
      Parameters: { TransformType: 'FIND_MATCHES' },
      TransformEncryption: { MlUserDataEncryption: { MlUserDataEncryptionMode: 'DISABLED' } },
      Name: nameToken('M'),
    });
    expect(mapResource('AWS::Glue::Schema', {
      Name: 's', Registry: { Name: 'reg' }, DataFormat: 'AVRO', Compatibility: 'NONE', SchemaDefinition: '{}', Tags: [{ Key: 'a', Value: 'b' }],
    }, 'S').input).toEqual({
      SchemaName: 's', RegistryId: { RegistryName: 'reg' }, DataFormat: 'AVRO', Compatibility: 'NONE', SchemaDefinition: '{}', Tags: { a: 'b' },
    });
    expect(mapResource('AWS::Glue::SecurityConfiguration', { Name: 'n', EncryptionConfiguration: { S3Encryptions: [{ S3EncryptionMode: 'SSE-S3' }] } }, 'E').input)
      .toEqual({ Name: 'n', EncryptionConfiguration: { S3Encryption: [{ S3EncryptionMode: 'SSE-S3' }] } });
    expect(mapResource('AWS::Glue::Table', {
      DatabaseName: 'd',
      CatalogId: '1',
      TableInput: { Name: 't' },
      OpenTableFormatInput: { IcebergInput: { MetadataOperation: 'CREATE', IcebergTableInput: { Location: 's3://b/' } } },
    }, 'T').input).toEqual({
      DatabaseName: 'd',
      CatalogId: '1',
      TableInput: { Name: 't' },
      OpenTableFormatInput: { IcebergInput: { MetadataOperation: 'CREATE', CreateIcebergTableInput: { Location: 's3://b/' } } },
    });
  });

  test('read-only and identifier-only properties are dropped when they agree with the input, and errors when they do not', () => {
    expect(mapResource('AWS::Glue::Database', { CatalogId: '1', DatabaseName: 'd', DatabaseInput: { Name: 'd' } }, 'D').input)
      .toEqual({ CatalogId: '1', DatabaseInput: { Name: 'd' } });
    expect(mapResource('AWS::Glue::Database', { CatalogId: '1', DatabaseInput: {}, DatabaseName: 'x' }, 'D').input)
      .toEqual({ CatalogId: '1', DatabaseInput: { Name: 'x' } });
    expect(() => mapResource('AWS::Glue::Database', { CatalogId: '1', DatabaseName: 'a', DatabaseInput: { Name: 'b' } }, 'D')).toThrow(MapperError);
    expect(() => mapResource('AWS::Glue::Schema', { Name: 's', DataFormat: 'AVRO', Compatibility: 'NONE', CheckpointVersion: { VersionNumber: 1 } }, 'S')).toThrow(MapperError);
  });

  test('unknown fields, API spellings, unimplemented types and wrong types are errors, never dropped', () => {
    const bad = (p: unknown, type = 'AWS::Glue::Job') => () => mapResource(type, p, 'Main');
    expect(bad({ Foo: 1 })).toThrow(MapperError);
    expect(bad({ NumberOfWorkers: 'two' })).toThrow(MapperError);
    expect(bad({ Command: 'glueetl' })).toThrow(MapperError);
    expect(bad({ SchemaName: 's', DataFormat: 'AVRO' }, 'AWS::Glue::Schema')).toThrow(MapperError);
    expect(bad({ Role: 'r', Targets: {}, Schedule: { ScheduleExpression: 'x', State: 'y' } }, 'AWS::Glue::Crawler')).toThrow(MapperError);
    expect(bad({ DatabaseName: 'd', FunctionName: 'f' }, 'AWS::Glue::UserDefinedFunction')).toThrow(MapperError);
    expect(bad({}, 'AWS::Glue::Nope')).toThrow(MapperError);
  });

  test('references: database and table Refs are names, registry and schema Refs are ARN tokens, stack pseudo parameters are tokens', () => {
    const input = toApiInput({
      Resources: {
        Db: { Type: 'AWS::Glue::Database', Properties: { CatalogId: { Ref: 'AWS::AccountId' }, DatabaseInput: { Name: { 'Fn::Sub': '${AWS::StackName}' } } } },
        Tbl: { Type: 'AWS::Glue::Table', Properties: { CatalogId: { Ref: 'AWS::AccountId' }, DatabaseName: { Ref: 'Db' }, TableInput: {} } },
        Reg: { Type: 'AWS::Glue::Registry', Properties: { Name: 'r' } },
        Sch: { Type: 'AWS::Glue::Schema', Properties: { Name: 's', DataFormat: 'AVRO', Compatibility: 'NONE', SchemaDefinition: '{}', Registry: { Arn: { Ref: 'Reg' } } } },
        Sub: { Type: 'AWS::EC2::Subnet', Properties: {} },
        Conn: {
          Type: 'AWS::Glue::Connection',
          Properties: {
            CatalogId: '1',
            ConnectionInput: { ConnectionType: 'NETWORK', PhysicalConnectionRequirements: { SubnetId: { Ref: 'Sub' }, AvailabilityZone: { 'Fn::GetAtt': ['Sub', 'AvailabilityZone'] } } },
          },
        },
        Role: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Statement: [] } } },
        Main: { Type: 'AWS::Glue::Session', Properties: { Id: { 'Fn::Select': [0, { 'Fn::Split': ['/', { Ref: 'AWS::StackId' }] }] }, Role: { 'Fn::GetAtt': ['Role', 'Arn'] }, Command: { Name: 'glueetl' } } },
      },
    });
    expect(input.roles.map((r) => r.logicalId)).toEqual(['Role']);
    expect(input.calls.map((c) => [c.kind, c.logicalId])).toEqual([
      ['connection', 'Conn'], ['database', 'Db'], ['table', 'Tbl'], ['registry', 'Reg'], ['schema', 'Sch'], ['session', 'Main'],
    ]);
    const by = Object.fromEntries(input.calls.map((c) => [c.logicalId, c.input as any]));
    expect(by.Db.CatalogId).toBe(EMULATOR_ACCOUNT);
    expect(by.Db.DatabaseInput.Name).toBe(STACK_NAME);
    expect(by.Tbl.DatabaseName).toBe(STACK_NAME);
    expect(by.Tbl.TableInput.Name).toBe(nameToken('Tbl'));
    expect(by.Sch.RegistryId).toEqual({ RegistryArn: arnToken('Reg') });
    expect(by.Conn.ConnectionInput.PhysicalConnectionRequirements).toEqual({ SubnetId: standIn('AWS::EC2::Subnet', 'Sub'), AvailabilityZone: 'us-east-1a' });
    expect(by.Main.Role).toBe(arnToken('Role'));
    expect(by.Main.Id).toBe('arn:aws:cloudformation:us-east-1:000000000000:stack');
    expect(() => toApiInput({ Resources: { Main: { Type: 'AWS::Glue::Job', Properties: { Role: { Ref: 'Nope' } } } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket' }, Main: { Type: 'AWS::Glue::Workflow' } } })).toThrow(MapperError);
    expect(() => toApiInput({ Parameters: {}, Resources: {} })).toThrow(MapperError);
  });

  test('tokens are replaced with what the call created', () => {
    const v = { a: arnToken('Reg'), b: nameToken('Main'), c: `${STACK_NAME}-t` };
    expect(replaceTokens(v, { Reg: 'arn:reg' }, { [nameToken('Main')]: 'cdkpf-main-1', [STACK_NAME]: 'cdkpf1' }))
      .toEqual({ a: 'arn:reg', b: 'cdkpf-main-1', c: 'cdkpf1-t' });
    expect(() => replaceTokens({ a: arnToken('X') }, {}, {})).toThrow(MapperError);
  });

  test('round trip view: no tags, write-only connection fields and empty lists; a crawler role compares by name', () => {
    expect(roundTripView('job', { Name: 'j', Tags: { a: 'b' }, Connections: { Connections: [] } })).toEqual({ Name: 'j', Connections: {} });
    expect(roundTripView('connection', { CatalogId: '1', ConnectionInput: { Name: 'c', ValidateCredentials: true, AuthenticationConfiguration: {} } }))
      .toEqual({ Name: 'c' });
    expect(roundTripView('crawler', { Name: 'c', Role: 'arn:aws:iam::1:role/p/r', Schedule: 'cron(1)' })).toEqual({ Name: 'c', Role: 'r', Schedule: { ScheduleExpression: 'cron(1)' } });
    expect(returnedView('crawler', { Role: 'r', Name: 'c' })).toEqual({ Name: 'c', Role: 'r' });
  });

  test('the mutated resource is the one pass and fail disagree on', () => {
    const pass = { Resources: { A: { Type: 'AWS::Glue::Workflow', Properties: { MaxConcurrentRuns: 1 } }, B: { Type: 'AWS::Glue::Workflow', Properties: {} } } };
    const fail = { Resources: { A: { Type: 'AWS::Glue::Workflow', Properties: { MaxConcurrentRuns: 1 } }, B: { Type: 'AWS::Glue::Workflow', Properties: { MaxConcurrentRuns: 0 } } } };
    expect(targetOf(pass, fail)).toBe('B');
    expect(targetOf(pass)).toBe('A');
  });

  test('selects every Glue rule', () => {
    expect(glue.selectRules(['pf-glue-job-timeout-max', 'pf-batch-ce-name', 'pf-glue-trigger-type-enum'])).toEqual(['pf-glue-job-timeout-max', 'pf-glue-trigger-type-enum']);
  });

  test('every pass and fail template of the Glue rules maps (but user-defined functions), and their mutants stay single-aspect', () => {
    const root = path.join(__dirname, '..', 'rules', 'glue');
    for (const id of fs.readdirSync(root).filter((x) => x.startsWith('pf-glue-'))) {
      const dir = path.join(root, id, 'templates');
      const pass = JSON.parse(fs.readFileSync(path.join(dir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(dir, 'fail.template.json'), 'utf8'));
      if (id.startsWith('pf-glue-user-defined-function-')) {
        expect(() => toApiInput(pass)).toThrow(/not implemented/);
        continue;
      }
      expect(() => toApiInput(pass)).not.toThrow();
      expect(() => toApiInput(fail)).not.toThrow();
      const ms = [...glue.mutants(id, pass, fail)];
      expect(ms[0][0]).toBe('base-pass');
      expect(ms.length).toBeGreaterThan(2);
    }
  });
});
