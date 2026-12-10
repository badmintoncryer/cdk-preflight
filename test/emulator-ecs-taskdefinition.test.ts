// emulator-sweep の ECS タスク定義・クラスター マッパー（scripts/emulator/ecs-taskdefinition.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  arnToken, ecsTaskDefinition, mapCluster, mapTaskDefinition, nameToken, refToken, replaceTokens, roundTripView, toApiInput,
} from '../scripts/emulator/ecs-taskdefinition';
import { MapperError } from '../scripts/emulator/family';

const td = (props: unknown, extra: Record<string, unknown> = {}) => ({ Resources: { TD: { Type: 'AWS::ECS::TaskDefinition', Properties: props }, ...extra } });
const container = { Name: 'app', Image: 'nginx', Memory: 512, Essential: true };

describe('emulator-sweep ECS task definition mapper', () => {
  test('PascalCase names become the API camelCase, map keys are kept', () => {
    expect(mapTaskDefinition({
      Family: 'f',
      Cpu: 256,
      Memory: '512',
      RequiresCompatibilities: ['FARGATE'],
      ContainerDefinitions: [{
        ...container,
        Cpu: '128',
        DockerLabels: { 'com.Example.Key': 'v' },
        LogConfiguration: { LogDriver: 'awslogs', Options: { 'awslogs-group': 'g', 'awslogs-stream-prefix': 'p' } },
        PortMappings: [{ ContainerPort: 80, Protocol: 'tcp' }],
        HealthCheck: { Command: ['CMD', 'true'], Interval: '30' },
      }],
      Tags: [{ Key: 'k', Value: 'v' }],
    }, 'TD')).toEqual({
      family: 'f',
      cpu: '256',
      memory: '512',
      requiresCompatibilities: ['FARGATE'],
      containerDefinitions: [{
        name: 'app',
        image: 'nginx',
        memory: 512,
        essential: true,
        cpu: 128,
        dockerLabels: { 'com.Example.Key': 'v' },
        logConfiguration: { logDriver: 'awslogs', options: { 'awslogs-group': 'g', 'awslogs-stream-prefix': 'p' } },
        portMappings: [{ containerPort: 80, protocol: 'tcp' }],
        healthCheck: { command: ['CMD', 'true'], interval: 30 },
      }],
      tags: [{ key: 'k', value: 'v' }],
    });
  });

  test('the renamed fields (measured against the registry schema) map to their API names', () => {
    expect(mapTaskDefinition({
      Family: 'f',
      ContainerDefinitions: [container],
      ProxyConfiguration: { Type: 'APPMESH', ContainerName: 'app', ProxyConfigurationProperties: [{ Name: 'AppPorts', Value: '80' }] },
      Volumes: [{ Name: 'v', EFSVolumeConfiguration: { FilesystemId: 'fs-1', AuthorizationConfig: { IAM: 'ENABLED', AccessPointId: 'fsap-1' } } }],
    }, 'TD')).toEqual({
      family: 'f',
      containerDefinitions: [{ name: 'app', image: 'nginx', memory: 512, essential: true }],
      proxyConfiguration: { type: 'APPMESH', containerName: 'app', properties: [{ name: 'AppPorts', value: '80' }] },
      volumes: [{ name: 'v', efsVolumeConfiguration: { fileSystemId: 'fs-1', authorizationConfig: { iam: 'ENABLED', accessPointId: 'fsap-1' } } }],
    });
    expect(mapCluster({ ClusterName: 'c', ClusterSettings: [{ Name: 'containerInsights', Value: 'enabled' }] }, 'C'))
      .toEqual({ clusterName: 'c', settings: [{ name: 'containerInsights', value: 'enabled' }] });
  });

  test('a union (SharingStrategy) is walked like a structure', () => {
    const out = mapTaskDefinition({
      Family: 'f',
      ContainerDefinitions: [{ ...container, ResourceRequirements: [{ Type: 'GPU', Value: '1', SharingStrategy: { NvidiaMps: { Memory: 10 } } }] }],
    }, 'TD') as any;
    expect(out.containerDefinitions[0].resourceRequirements).toEqual([{ type: 'GPU', value: '1', sharingStrategy: { nvidiaMps: { memory: 10 } } }]);
  });

  test('a generated name stands in for an omitted Family / ClusterName, as CloudFormation generates one', () => {
    expect(mapTaskDefinition({ ContainerDefinitions: [container] }, 'TD').family).toBe(nameToken('TD'));
    expect(mapCluster({}, 'C').clusterName).toBe(nameToken('C'));
    expect(mapCluster(undefined, 'C')).toEqual({ clusterName: nameToken('C') });
  });

  test('unknown fields, API spellings, the inverse of a rename and wrong types are errors, never dropped', () => {
    const bad = (p: unknown) => () => mapTaskDefinition(p, 'TD');
    expect(bad({ ContainerDefinitions: [container], Foo: 1 })).toThrow(MapperError);
    expect(bad({ containerDefinitions: [container] })).toThrow(MapperError);
    expect(bad({ ContainerDefinitions: [{ ...container, image: 'x' }] })).toThrow(MapperError);
    expect(bad({ ContainerDefinitions: [container], TaskDefinitionArn: 'arn' })).toThrow(MapperError);
    expect(bad({ ContainerDefinitions: [container], ProxyConfiguration: { Type: 'APPMESH', ContainerName: 'app', Properties: [] } })).toThrow(MapperError);
    expect(bad({ ContainerDefinitions: [container], Volumes: [{ Name: 'v', EFSVolumeConfiguration: { FileSystemId: 'fs-1' } }] })).toThrow(MapperError);
    expect(bad({ ContainerDefinitions: [{ ...container, Memory: 'lots' }] })).toThrow(MapperError);
    expect(bad({ ContainerDefinitions: [{ ...container, Essential: 'yes' }] })).toThrow(MapperError);
    expect(bad({ ContainerDefinitions: container })).toThrow(MapperError);
    expect(bad({ ContainerDefinitions: [container], Family: { Ref: 'P' } })).toThrow(MapperError);
    expect(() => mapCluster({ Settings: [] }, 'C')).toThrow(MapperError);
  });

  test('prerequisites: roles, log groups and secrets are mapped, anything else is an error', () => {
    const input = toApiInput(td({ Family: 'f', ExecutionRoleArn: { 'Fn::GetAtt': ['R', 'Arn'] }, ContainerDefinitions: [container] }, {
      R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Statement: [] }, ManagedPolicyArns: ['arn:aws:iam::aws:policy/x'] } },
      L: { Type: 'AWS::Logs::LogGroup', Properties: { LogGroupName: 'g' } },
      S: { Type: 'AWS::SecretsManager::Secret', Properties: { GenerateSecretString: {} } },
    }));
    expect(input.taskDefinitions[0].input.executionRoleArn).toBe(arnToken('R'));
    expect(Object.keys(input.prerequisites).sort()).toEqual(['L', 'R', 'S']);
    expect(input.prerequisites.R).toEqual({ kind: 'role', assume: '{"Statement":[]}', policies: [], managed: ['arn:aws:iam::aws:policy/x'] });
    expect(() => toApiInput(td({ ContainerDefinitions: [container] }, { Svc: { Type: 'AWS::ECS::Service', Properties: {} } }))).toThrow(MapperError);
    expect(() => toApiInput(td({ ContainerDefinitions: [container], ExecutionRoleArn: { 'Fn::GetAtt': ['Nope', 'Arn'] } }))).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: {} } } } })).toThrow(MapperError);
    expect(() => toApiInput({ Parameters: {}, Resources: {} })).toThrow(MapperError);
  });

  test('tokens are replaced with what the call created', () => {
    const v = { a: arnToken('R'), b: `x-${refToken('L')}`, c: nameToken('C') };
    expect(replaceTokens(v, { L: 'grp' }, { R: 'arn:r' }, { [nameToken('C')]: 'cdkpf-C-1' })).toEqual({ a: 'arn:r', b: 'x-grp', c: 'cdkpf-C-1' });
    expect(() => replaceTokens({ a: refToken('X') }, {}, {}, {})).toThrow(MapperError);
  });

  test('round trip view drops tags and empty lists only', () => {
    expect(roundTripView({ family: 'f', tags: [{ key: 'k', value: 'v' }], volumes: [], containerDefinitions: [{ name: 'a', links: [] }] }))
      .toEqual({ family: 'f', containerDefinitions: [{ name: 'a' }] });
  });

  test('selects task definition and cluster rules only', () => {
    const ids = ['pf-ecs-fargate-links', 'pf-ecs-cluster-name', 'pf-ecs-service-name', 'pf-ecs-svc-binpack-field', 'pf-ecs-cp-name-reserved-prefix',
      'pf-ecs-taskset-lb-container-missing', 'pf-ecr-repo-name'];
    expect(ecsTaskDefinition.selectRules(ids)).toEqual(['pf-ecs-cluster-name', 'pf-ecs-fargate-links']);
  });

  test('every target rule template maps or fails as a MapperError, and its mutants map', () => {
    const dir = path.join(__dirname, '..', 'rules', 'ecs');
    const ids = ecsTaskDefinition.selectRules(fs.readdirSync(dir));
    expect(ids.length).toBeGreaterThan(60);
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      const pass = read('pass');
      const fail = read('fail');
      expect(() => ecsTaskDefinition.toApiInput(pass)).not.toThrow();
      expect(() => ecsTaskDefinition.toApiInput(fail)).not.toThrow();
      let mapped = 0;
      for (const [, t] of ecsTaskDefinition.mutants(id, pass, fail)) {
        try {
          ecsTaskDefinition.toApiInput(t);
          mapped++;
        } catch (e) {
          if (!(e instanceof MapperError)) throw e;
        }
      }
      expect(mapped).toBeGreaterThan(3);
    }
  });
});
