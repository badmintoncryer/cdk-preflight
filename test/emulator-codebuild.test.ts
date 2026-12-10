// emulator-sweep の CodeBuild マッパー（scripts/emulator/codebuild.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  arnToken, codebuild, EMULATOR_ACCOUNT, mapResource, nameToken, replaceTokens, roundTripView, standIn, toApiInput,
} from '../scripts/emulator/codebuild';
import { MapperError } from '../scripts/emulator/family';

const PROJECT = 'AWS::CodeBuild::Project';
const RG = 'AWS::CodeBuild::ReportGroup';
const SC = 'AWS::CodeBuild::SourceCredential';

describe('emulator-sweep CodeBuild mapper', () => {
  test('PascalCase names become the API camelCase, BuildSpec becomes buildspec, numbers and booleans are typed, tags keep their values', () => {
    expect(mapResource(PROJECT, {
      Name: 'p',
      ServiceRole: 'arn:aws:iam::1:role/r',
      Source: { Type: 'NO_SOURCE', BuildSpec: 'version: 0.2', GitCloneDepth: '1' },
      Artifacts: { Type: 'S3', Location: 'b', EncryptionDisabled: 'true' },
      Environment: {
        Type: 'LINUX_CONTAINER',
        ComputeType: 'BUILD_GENERAL1_SMALL',
        Image: 'i',
        EnvironmentVariables: [{ Name: 'A', Value: 1 }],
      },
      Cache: { Type: 'LOCAL', Modes: ['LOCAL_SOURCE_CACHE'] },
      LogsConfig: { CloudWatchLogs: { Status: 'ENABLED' }, S3Logs: { Status: 'DISABLED' } },
      TimeoutInMinutes: '60',
      Tags: [{ Key: 'Team', Value: 'x' }],
    }, 'Main').input).toEqual({
      name: 'p',
      serviceRole: 'arn:aws:iam::1:role/r',
      source: { type: 'NO_SOURCE', buildspec: 'version: 0.2', gitCloneDepth: 1 },
      artifacts: { type: 'S3', location: 'b', encryptionDisabled: true },
      environment: { type: 'LINUX_CONTAINER', computeType: 'BUILD_GENERAL1_SMALL', image: 'i', environmentVariables: [{ name: 'A', value: '1' }] },
      cache: { type: 'LOCAL', modes: ['LOCAL_SOURCE_CACHE'] },
      logsConfig: { cloudWatchLogs: { status: 'ENABLED' }, s3Logs: { status: 'DISABLED' } },
      timeoutInMinutes: 60,
      tags: [{ key: 'Team', value: 'x' }],
    });
  });

  test('a generated name stands in for an omitted name; DeleteReports is CloudFormation-only and dropped', () => {
    expect(mapResource(PROJECT, { Source: { Type: 'NO_SOURCE' } }, 'P').input.name).toBe(nameToken('P'));
    expect(mapResource(RG, { Type: 'TEST', DeleteReports: true, ExportConfig: { ExportConfigType: 'NO_EXPORT' } }, 'R').input)
      .toEqual({ type: 'TEST', exportConfig: { exportConfigType: 'NO_EXPORT' }, name: nameToken('R') });
    expect(mapResource(SC, { ServerType: 'GITHUB', AuthType: 'PERSONAL_ACCESS_TOKEN', Token: 't' }, 'S').input)
      .toEqual({ serverType: 'GITHUB', authType: 'PERSONAL_ACCESS_TOKEN', token: 't' });
  });

  test('unknown fields, API spellings, separate-call properties, the inverse of a rename and wrong types are errors, never dropped', () => {
    const bad = (p: unknown, type = PROJECT) => () => mapResource(type, p, 'Main');
    expect(bad({ Foo: 1 })).toThrow(MapperError);
    expect(bad({ name: 'x' })).toThrow(MapperError);
    expect(bad({ Arn: 'arn' })).toThrow(MapperError);
    expect(bad({ Triggers: { Webhook: true } })).toThrow(MapperError);
    expect(bad({ Visibility: 'PUBLIC_READ' })).toThrow(MapperError);
    expect(bad({ ResourceAccessRole: 'arn' })).toThrow(MapperError);
    expect(bad({ Source: { Type: 'NO_SOURCE', Buildspec: 'x' } })).toThrow(MapperError);
    expect(bad({ TimeoutInMinutes: 'long' })).toThrow(MapperError);
    expect(bad({ BadgeEnabled: 'yes' })).toThrow(MapperError);
    expect(bad({ Cache: { Type: 'LOCAL', Modes: 'LOCAL_SOURCE_CACHE' } })).toThrow(MapperError);
    expect(bad({}, 'AWS::CodeBuild::Fleet')).toThrow(MapperError);
  });

  test('stand-ins: EC2 references become well-formed ids, template roles become ARN tokens created first', () => {
    const input = toApiInput({
      Resources: {
        Vpc: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        Sub0: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'Vpc' }, CidrBlock: '10.0.0.0/24' } },
        Sg0: { Type: 'AWS::EC2::SecurityGroup', Properties: { GroupDescription: 'd', VpcId: { Ref: 'Vpc' } } },
        Role: {
          Type: 'AWS::IAM::Role',
          Properties: { AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [] }, Policies: [{ PolicyName: 'p', PolicyDocument: { Statement: [] } }] },
        },
        Main: {
          Type: PROJECT,
          Properties: {
            ServiceRole: { 'Fn::GetAtt': ['Role', 'Arn'] },
            EncryptionKey: { 'Fn::Sub': 'arn:aws:kms:us-east-1:${AWS::AccountId}:alias/aws/s3' },
            VpcConfig: { VpcId: { Ref: 'Vpc' }, Subnets: [{ Ref: 'Sub0' }], SecurityGroupIds: [{ Ref: 'Sg0' }] },
          },
        },
      },
    });
    expect(input.roles.map((r) => r.logicalId)).toEqual(['Role']);
    expect(input.roles[0].policies).toEqual([{ name: 'p', document: '{"Statement":[]}' }]);
    const p = input.calls[0].input as any;
    expect(p.serviceRole).toBe(arnToken('Role'));
    expect(p.encryptionKey).toBe(`arn:aws:kms:us-east-1:${EMULATOR_ACCOUNT}:alias/aws/s3`);
    expect(p.vpcConfig).toEqual({ vpcId: standIn('AWS::EC2::VPC', 'Vpc'), subnets: [standIn('AWS::EC2::Subnet', 'Sub0')], securityGroupIds: [standIn('AWS::EC2::SecurityGroup', 'Sg0')] });
    expect(p.vpcConfig.subnets[0]).toMatch(/^subnet-[0-9a-f]{17}$/);
    expect(() => toApiInput({ Resources: { Main: { Type: PROJECT, Properties: { ServiceRole: { Ref: 'Nope' } } } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket' }, Main: { Type: PROJECT, Properties: {} } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { Vpc: { Type: 'AWS::EC2::VPC' } } })).toThrow(MapperError);
    expect(() => toApiInput({ Parameters: {}, Resources: {} })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: {}, Path: '/' } }, Main: { Type: PROJECT } } })).toThrow(MapperError);
  });

  test('source credentials come first, then report groups, then projects', () => {
    const input = toApiInput({
      Resources: {
        A: { Type: PROJECT, Properties: {} },
        B: { Type: RG, Properties: { Type: 'TEST' } },
        C: { Type: SC, Properties: { ServerType: 'GITHUB', AuthType: 'PERSONAL_ACCESS_TOKEN', Token: 't' } },
      },
    });
    expect(input.calls.map((c) => [c.kind, c.logicalId])).toEqual([['sc', 'C'], ['rg', 'B'], ['project', 'A']]);
  });

  test('tokens are replaced with what the call created', () => {
    const v = { a: arnToken('Role'), b: nameToken('Main') };
    expect(replaceTokens(v, { Role: 'arn:role' }, { [nameToken('Main')]: 'cdkpf-Main-1' })).toEqual({ a: 'arn:role', b: 'cdkpf-Main-1' });
    expect(() => replaceTokens({ a: arnToken('X') }, {}, {})).toThrow(MapperError);
  });

  test('round trip view drops empty lists, and a source credential compares only its server and auth types', () => {
    expect(roundTripView('project', { name: 'p', secondarySources: [], environment: { environmentVariables: [] } })).toEqual({ name: 'p', environment: {} });
    expect(roundTripView('sc', { serverType: 'GITHUB', authType: 'PERSONAL_ACCESS_TOKEN', token: 't' })).toEqual({ serverType: 'GITHUB', authType: 'PERSONAL_ACCESS_TOKEN' });
  });

  test('selects every CodeBuild rule', () => {
    expect(codebuild.selectRules(['pf-codebuild-project-name-length', 'pf-batch-ce-name', 'pf-codebuild-badge-not-supported-for-s3-source']))
      .toEqual(['pf-codebuild-badge-not-supported-for-s3-source', 'pf-codebuild-project-name-length']);
  });

  test('every pass and fail template of the CodeBuild rules maps, and their mutants stay single-aspect', () => {
    const root = path.join(__dirname, '..', 'rules', 'codebuild');
    for (const id of fs.readdirSync(root).filter((x) => x.startsWith('pf-codebuild-'))) {
      const dir = path.join(root, id, 'templates');
      const pass = JSON.parse(fs.readFileSync(path.join(dir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(dir, 'fail.template.json'), 'utf8'));
      expect(() => toApiInput(pass)).not.toThrow();
      expect(() => toApiInput(fail)).not.toThrow();
      const ms = [...codebuild.mutants(id, pass, fail)];
      expect(ms[0][0]).toBe('base-pass');
      expect(ms.length).toBeGreaterThan(2);
    }
  });
});
