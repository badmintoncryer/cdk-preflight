// emulator-sweep の Batch マッパー（scripts/emulator/batch.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  arnToken, batch, EMULATOR_ACCOUNT, mapResource, nameToken, replaceTokens, roundTripView, standIn, toApiInput,
} from '../scripts/emulator/batch';
import { MapperError } from '../scripts/emulator/family';

const JD = 'AWS::Batch::JobDefinition';
const CE = 'AWS::Batch::ComputeEnvironment';
const JQ = 'AWS::Batch::JobQueue';

describe('emulator-sweep Batch mapper', () => {
  test('PascalCase names become the API camelCase, numbers are typed, map keys are kept', () => {
    expect(mapResource(JD, {
      JobDefinitionName: 'jd',
      Type: 'container',
      Parameters: { InputKey: 'v' },
      Timeout: { AttemptDurationSeconds: '60' },
      ContainerProperties: {
        Image: 'busybox',
        ResourceRequirements: [{ Type: 'VCPU', Value: 1 }, { Type: 'MEMORY', Value: '512' }],
        LinuxParameters: { InitProcessEnabled: 'true' },
      },
      Tags: { Team: 'x' },
    }, 'Main').input).toEqual({
      jobDefinitionName: 'jd',
      type: 'container',
      parameters: { InputKey: 'v' },
      timeout: { attemptDurationSeconds: 60 },
      containerProperties: {
        image: 'busybox',
        resourceRequirements: [{ type: 'VCPU', value: '1' }, { type: 'MEMORY', value: '512' }],
        linuxParameters: { initProcessEnabled: true },
      },
      tags: { Team: 'x' },
    });
  });

  test('the renamed field maps to its API name and the CloudFormation-only fields are dropped', () => {
    const jd = mapResource(JD, {
      Type: 'container',
      ResourceRetentionPolicy: { SkipDeregisterOnUpdate: true },
      ContainerProperties: { Image: 'i', Volumes: [{ Name: 'v', S3FilesVolumeConfiguration: { FileSystemArn: 'arn:x' } }] },
    }, 'Main').input as any;
    expect(jd.containerProperties.volumes).toEqual([{ name: 'v', s3filesVolumeConfiguration: { fileSystemArn: 'arn:x' } }]);
    expect(jd.resourceRetentionPolicy).toBeUndefined();
    const ce = mapResource(CE, {
      Type: 'MANAGED',
      ReplaceComputeEnvironment: false,
      UpdatePolicy: { TerminateJobsOnUpdate: false },
      ComputeResources: { Type: 'FARGATE', MaxvCpus: 4, Subnets: ['subnet-1'], UpdateToLatestImageVersion: true },
    }, 'Main').input;
    expect(ce).toEqual({ type: 'MANAGED', computeResources: { type: 'FARGATE', maxvCpus: 4, subnets: ['subnet-1'] }, computeEnvironmentName: nameToken('Main') });
  });

  test('a generated name stands in for an omitted name of every kind, as CloudFormation generates one', () => {
    expect(mapResource(JQ, { Priority: 1 }, 'Q').input.jobQueueName).toBe(nameToken('Q'));
    expect(mapResource('AWS::Batch::SchedulingPolicy', undefined, 'S').input).toEqual({ name: nameToken('S') });
    expect(mapResource('AWS::Batch::ConsumableResource', { TotalQuantity: 1, ResourceType: 'REPLENISHABLE' }, 'R').input.consumableResourceName).toBe(nameToken('R'));
  });

  test('unknown fields, API spellings, read-only attributes, the inverse of a rename and wrong types are errors, never dropped', () => {
    const bad = (p: unknown, type = JD) => () => mapResource(type, p, 'Main');
    expect(bad({ Type: 'container', Foo: 1 })).toThrow(MapperError);
    expect(bad({ type: 'container' })).toThrow(MapperError);
    expect(bad({ Type: 'container', JobDefinitionArn: 'arn' })).toThrow(MapperError);
    expect(bad({ Type: 'container', ContainerProperties: { Image: 'i', Volumes: [{ S3filesVolumeConfiguration: {} }] } })).toThrow(MapperError);
    expect(bad({ Type: 'container', SchedulingPriority: 'high' })).toThrow(MapperError);
    expect(bad({ Type: 'container', PropagateTags: 'yes' })).toThrow(MapperError);
    expect(bad({ Type: 'container', PlatformCapabilities: 'EC2' })).toThrow(MapperError);
    expect(bad({ Type: 'MANAGED', UpdateToLatestImageVersion: true }, CE)).toThrow(MapperError);
    expect(bad({}, 'AWS::Batch::QuotaShare')).toThrow(MapperError);
  });

  test('stand-ins: EC2 and IAM references become well-formed ids, Batch references become ARN tokens', () => {
    const input = toApiInput({
      Resources: {
        Vpc: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        Subnet: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'Vpc' }, CidrBlock: '10.0.0.0/24' } },
        Sg: { Type: 'AWS::EC2::SecurityGroup', Properties: { GroupDescription: 'd', VpcId: { Ref: 'Vpc' } } },
        Lt: { Type: 'AWS::EC2::LaunchTemplate', Properties: {} },
        Role: { Type: 'AWS::IAM::Role', Properties: {} },
        Ce: {
          Type: CE,
          Properties: {
            Type: 'MANAGED',
            ServiceRole: { 'Fn::GetAtt': ['Role', 'Arn'] },
            ComputeResources: {
              Type: 'EC2',
              MaxvCpus: 4,
              Subnets: [{ Ref: 'Subnet' }],
              SecurityGroupIds: [{ 'Fn::GetAtt': ['Sg', 'GroupId'] }],
              InstanceRole: { 'Fn::Sub': 'arn:aws:iam::${AWS::AccountId}:instance-profile/p' },
              LaunchTemplate: { LaunchTemplateId: { 'Fn::GetAtt': ['Lt', 'LaunchTemplateId'] }, Version: { 'Fn::GetAtt': ['Lt', 'LatestVersionNumber'] } },
            },
          },
        },
        Main: { Type: JQ, Properties: { Priority: 1, ComputeEnvironmentOrder: [{ Order: 1, ComputeEnvironment: { Ref: 'Ce' } }] } },
      },
    });
    expect(input.calls.map((c) => [c.kind, c.logicalId])).toEqual([['ce', 'Ce'], ['jq', 'Main']]);
    const ce = input.calls[0].input as any;
    expect(ce.serviceRole).toBe(`arn:aws:iam::${EMULATOR_ACCOUNT}:role/cdkpf-Role`);
    expect(ce.computeResources.subnets).toEqual([standIn('AWS::EC2::Subnet', 'Subnet')]);
    expect(ce.computeResources.securityGroupIds[0]).toMatch(/^sg-[0-9a-f]{17}$/);
    expect(ce.computeResources.instanceRole).toBe(`arn:aws:iam::${EMULATOR_ACCOUNT}:instance-profile/p`);
    expect(ce.computeResources.launchTemplate).toEqual({ launchTemplateId: standIn('AWS::EC2::LaunchTemplate', 'Lt'), version: '1' });
    expect((input.calls[1].input as any).computeEnvironmentOrder).toEqual([{ order: 1, computeEnvironment: arnToken('Ce') }]);
    expect(input.accountState).toEqual([]);
    expect(() => toApiInput({ Resources: { Main: { Type: JQ, Properties: { SchedulingPolicyArn: { Ref: 'Nope' } } } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { Main: { Type: CE, Properties: { ServiceRole: { 'Fn::GetAtt': ['Lt', 'Arn'] } } }, Lt: { Type: 'AWS::EC2::LaunchTemplate' } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket' }, Main: { Type: JQ, Properties: {} } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { Vpc: { Type: 'AWS::EC2::VPC' } } })).toThrow(MapperError);
    expect(() => toApiInput({ Parameters: {}, Resources: {} })).toThrow(MapperError);
  });

  test('us-east-1 ARNs a job queue names outside the template are account state, created first; other Regions are left alone', () => {
    const arn = (k: string, n: string, r = 'us-east-1') => ({ 'Fn::Sub': `arn:aws:batch:${r}:\${AWS::AccountId}:${k}/${n}` });
    const input = toApiInput({
      Resources: {
        Main: {
          Type: JQ,
          Properties: {
            Priority: 1,
            SchedulingPolicyArn: arn('scheduling-policy', 'sp'),
            ComputeEnvironmentOrder: [{ Order: 1, ComputeEnvironment: arn('compute-environment', 'pf-a') },
              { Order: 2, ComputeEnvironment: arn('compute-environment', 'pf-b', 'eu-west-1') }],
          },
        },
      },
    });
    expect(input.accountState).toEqual([{ kind: 'sp', name: 'sp' }, { kind: 'ce', name: 'pf-a' }]);
  });

  test('tokens are replaced with what the call created', () => {
    const v = { a: arnToken('Ce'), b: nameToken('Main') };
    expect(replaceTokens(v, { Ce: 'arn:ce' }, { [nameToken('Main')]: 'cdkpf-Main-1' })).toEqual({ a: 'arn:ce', b: 'cdkpf-Main-1' });
    expect(() => replaceTokens({ a: arnToken('X') }, {}, {})).toThrow(MapperError);
  });

  test('round trip view drops empty lists and compares compute environments named by name as ARNs', () => {
    expect(roundTripView('jq', { jobQueueName: 'q', computeEnvironmentOrder: [{ order: 1, computeEnvironment: 'ce' }], tags: {}, jobStateTimeLimitActions: [] }))
      .toEqual({ jobQueueName: 'q', computeEnvironmentOrder: [{ order: 1, computeEnvironment: `arn:aws:batch:us-east-1:${EMULATOR_ACCOUNT}:compute-environment/ce` }], tags: {} });
  });

  test('selects every Batch rule', () => {
    expect(batch.selectRules(['pf-batch-jd-name', 'pf-batch-ce-name', 'pf-ecs-cluster-name'])).toEqual(['pf-batch-ce-name', 'pf-batch-jd-name']);
  });

  test('every rule template maps, and its mutants map', () => {
    const dir = path.join(__dirname, '..', 'rules', 'batch');
    const ids = batch.selectRules(fs.readdirSync(dir));
    expect(ids.length).toBeGreaterThan(150);
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      const pass = read('pass');
      const fail = read('fail');
      expect(() => batch.toApiInput(pass)).not.toThrow();
      expect(() => batch.toApiInput(fail)).not.toThrow();
      let mapped = 0;
      for (const [, t] of batch.mutants(id, pass, fail)) {
        try {
          batch.toApiInput(t);
          mapped++;
        } catch (e) {
          if (!(e instanceof MapperError)) throw e;
        }
      }
      expect(mapped).toBeGreaterThan(3);
    }
  });
});
