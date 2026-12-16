// emulator-sweep の CodeDeploy マッパー（scripts/emulator/codedeploy.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  codedeploy, EMULATOR_ACCOUNT, isEcsLookup, mapResource, nameToken, replaceTokens, roundTripView, standIn, targetsOf, toApiInput,
} from '../scripts/emulator/codedeploy';
import { MapperError } from '../scripts/emulator/family';

const APP = 'AWS::CodeDeploy::Application';
const CONFIG = 'AWS::CodeDeploy::DeploymentConfig';
const GROUP = 'AWS::CodeDeploy::DeploymentGroup';
const ROLE = { 'Fn::Sub': 'arn:${AWS::Partition}:iam::${AWS::AccountId}:role/cdkpf-codesuite-probe' };

describe('emulator-sweep CodeDeploy mapper', () => {
  test('PascalCase names become the API camelCase, tag and tag-filter members keep their case, numbers and booleans are typed', () => {
    expect(mapResource(GROUP, {
      ApplicationName: 'a',
      DeploymentGroupName: 'g',
      ServiceRoleArn: 'arn:aws:iam::1:role/r',
      Ec2TagFilters: [{ Key: 'k', Value: 'v', Type: 'KEY_AND_VALUE' }],
      AutoRollbackConfiguration: { Enabled: 'true', Events: ['DEPLOYMENT_FAILURE'] },
      AlarmConfiguration: { Enabled: true, Alarms: [{ Name: 'x' }] },
      BlueGreenDeploymentConfiguration: { TerminateBlueInstancesOnDeploymentSuccess: { Action: 'TERMINATE', TerminationWaitTimeInMinutes: '5' } },
      LoadBalancerInfo: { TargetGroupPairInfoList: [{ TargetGroups: [{ Name: 't' }], ProdTrafficRoute: { ListenerArns: ['l'] } }] },
      ECSServices: [{ ClusterName: 'c', ServiceName: 's' }],
      Tags: [{ Key: 'Team', Value: 'x' }],
    }, 'G').input).toEqual({
      applicationName: 'a',
      deploymentGroupName: 'g',
      serviceRoleArn: 'arn:aws:iam::1:role/r',
      ec2TagFilters: [{ Key: 'k', Value: 'v', Type: 'KEY_AND_VALUE' }],
      autoRollbackConfiguration: { enabled: true, events: ['DEPLOYMENT_FAILURE'] },
      alarmConfiguration: { enabled: true, alarms: [{ name: 'x' }] },
      blueGreenDeploymentConfiguration: { terminateBlueInstancesOnDeploymentSuccess: { action: 'TERMINATE', terminationWaitTimeInMinutes: 5 } },
      loadBalancerInfo: { targetGroupPairInfoList: [{ targetGroups: [{ name: 't' }], prodTrafficRoute: { listenerArns: ['l'] } }] },
      ecsServices: [{ clusterName: 'c', serviceName: 's' }],
      tags: [{ Key: 'Team', Value: 'x' }],
    });
    expect(mapResource(CONFIG, {
      ComputePlatform: 'Lambda',
      TrafficRoutingConfig: { Type: 'TimeBasedCanary', TimeBasedCanary: { CanaryPercentage: 10, CanaryInterval: '5' } },
      ZonalConfig: { MinimumHealthyHostsPerZone: { Type: 'HOST_COUNT', Value: 1 } },
    }, 'C').input).toEqual({
      computePlatform: 'Lambda',
      trafficRoutingConfig: { type: 'TimeBasedCanary', timeBasedCanary: { canaryPercentage: 10, canaryInterval: 5 } },
      zonalConfig: { minimumHealthyHostsPerZone: { type: 'HOST_COUNT', value: 1 } },
      deploymentConfigName: nameToken('C'),
    });
  });

  test('tag sets become lists of lists', () => {
    const g = [{ Key: 'k', Value: 'v', Type: 'KEY_AND_VALUE' }];
    expect(mapResource(GROUP, { ServiceRoleArn: 'r', Ec2TagSet: { Ec2TagSetList: [{ Ec2TagGroup: g }, {}] } }, 'G').input.ec2TagSet)
      .toEqual({ ec2TagSetList: [g, []] });
    expect(mapResource(GROUP, { ServiceRoleArn: 'r', OnPremisesTagSet: { OnPremisesTagSetList: [{ OnPremisesTagGroup: g }] } }, 'G').input.onPremisesTagSet)
      .toEqual({ onPremisesTagSetList: [g] });
    expect(() => mapResource(GROUP, { Ec2TagSet: { Ec2TagSetList: [{ Ec2TagGroup: g, X: 1 }] } }, 'G')).toThrow(MapperError);
    expect(() => mapResource(GROUP, { Ec2TagSet: { Ec2TagSetList: [g] } }, 'G')).toThrow(MapperError);
  });

  test('generated names stand in for omitted names', () => {
    expect(mapResource(APP, {}, 'A').input).toEqual({ applicationName: nameToken('A') });
    expect(mapResource(APP, {}, 'A').namedInTemplate).toBe(false);
    expect(mapResource(APP, { ApplicationName: 'x', ComputePlatform: 'Server' }, 'A').namedInTemplate).toBe(true);
    expect(mapResource(GROUP, { ApplicationName: 'a' }, 'G').input.deploymentGroupName).toBe(nameToken('G'));
  });

  test('unknown fields, API spellings, the Deployment property, the inverse of a rename and wrong types are errors, never dropped', () => {
    const bad = (p: unknown, type = GROUP) => () => mapResource(type, p, 'G');
    expect(bad({ Foo: 1 })).toThrow(MapperError);
    expect(bad({ applicationName: 'x' })).toThrow(MapperError);
    expect(bad({ EcsServices: [] })).toThrow(MapperError);
    expect(bad({ Deployment: { Revision: { RevisionType: 'S3' } } })).toThrow(/Deployment is not sent/);
    expect(bad({ TerminationHookEnabled: 'yes' })).toThrow(MapperError);
    expect(bad({ AutoScalingGroups: 'a' })).toThrow(MapperError);
    expect(bad({ MinimumHealthyHosts: { Type: 'HOST_COUNT', Value: 'one' } }, CONFIG)).toThrow(MapperError);
    expect(bad({}, 'AWS::CodeDeploy::Nope')).toThrow(MapperError);
  });

  test('references: CodeDeploy resources by name token, topics and Auto Scaling groups as stand-ins, the account is the emulator\'s', () => {
    const input = toApiInput({
      Resources: {
        G: {
          Type: GROUP,
          Properties: {
            ApplicationName: { Ref: 'A' },
            DeploymentConfigName: { Ref: 'C' },
            ServiceRoleArn: ROLE,
            AutoScalingGroups: [{ Ref: 'Asg' }],
            TriggerConfigurations: [{ TriggerName: 't', TriggerTargetArn: { Ref: 'T' }, TriggerEvents: ['DeploymentSuccess'] }],
          },
        },
        C: { Type: CONFIG, Properties: { MinimumHealthyHosts: { Type: 'HOST_COUNT', Value: 1 } } },
        A: { Type: APP, Properties: { ComputePlatform: 'Server' } },
        T: { Type: 'AWS::SNS::Topic' },
        Lt: { Type: 'AWS::EC2::LaunchTemplate', Properties: { LaunchTemplateData: {} } },
        Asg: { Type: 'AWS::AutoScaling::AutoScalingGroup', Properties: { AvailabilityZones: [{ 'Fn::Select': [0, { 'Fn::GetAZs': '' }] }] } },
      },
    });
    expect(input.calls.map((c) => [c.kind, c.logicalId])).toEqual([['app', 'A'], ['config', 'C'], ['group', 'G']]);
    const g = input.calls[2].input as any;
    expect(g.applicationName).toBe(nameToken('A'));
    expect(g.deploymentConfigName).toBe(nameToken('C'));
    expect(g.serviceRoleArn).toBe(`arn:aws:iam::${EMULATOR_ACCOUNT}:role/cdkpf-codesuite-probe`);
    expect(g.autoScalingGroups).toEqual([standIn('AWS::AutoScaling::AutoScalingGroup', 'Asg')]);
    expect(g.triggerConfigurations[0].triggerTargetArn).toMatch(/^arn:aws:sns:us-east-1:000000000000:/);
    expect(() => toApiInput({ Resources: { G: { Type: GROUP, Properties: { ApplicationName: { Ref: 'Nope' } } } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { G: { Type: GROUP, Properties: { ApplicationName: { 'Fn::GetAtt': ['A', 'Arn'] } } }, A: { Type: APP } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket' }, A: { Type: APP } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { T: { Type: 'AWS::SNS::Topic' } } })).toThrow(MapperError);
    expect(() => toApiInput({ Parameters: {}, Resources: {} })).toThrow(MapperError);
  });

  test('tokens are replaced with the names of the call', () => {
    expect(replaceTokens({ a: nameToken('A'), b: [nameToken('R1'), nameToken('R10')] }, { [nameToken('A')]: 'x', [nameToken('R1')]: 'y', [nameToken('R10')]: 'z' }))
      .toEqual({ a: 'x', b: ['y', 'z'] });
  });

  test('round trip view drops empty lists and tags', () => {
    expect(roundTripView({ applicationName: 'a', ec2TagFilters: [], tags: [{ Key: 'k', Value: 'v' }], alarmConfiguration: { alarms: [] } }))
      .toEqual({ applicationName: 'a', alarmConfiguration: {} });
    expect(roundTripView({ autoScalingGroups: ['a'] })).toEqual({ autoScalingGroups: [{ name: 'a' }] });
  });

  test('an ECS service lookup is account state, not a rejection', () => {
    expect(isEcsLookup('InvalidECSServiceException', 'Could not load ECS service information for cluster: c, service: s. Cause: Cluster not found.')).toBe(true);
    expect(isEcsLookup('InvalidECSServiceException', "Deployment group's ECS service must be configured for a CODE_DEPLOY deployment controller.")).toBe(true);
    expect(isEcsLookup('InvalidECSServiceException', 'Server Deployment Groups should not define a value for ecsServices')).toBe(false);
  });

  test('the mutated resource is the one pass and fail differ in, then groups, configs, applications', () => {
    const pass = { Resources: { R1: { Type: APP, Properties: { ComputePlatform: 'Server' } }, R2: { Type: GROUP, Properties: { ServiceRoleArn: 'r' } } } };
    expect(targetsOf(pass)).toEqual(['R2', 'R1']);
    const fail = { Resources: { R1: { Type: APP, Properties: { ComputePlatform: 'Lambda' } }, R2: { Type: GROUP, Properties: { ServiceRoleArn: 'r' } } } };
    expect(targetsOf(pass, fail)).toEqual(['R1', 'R2']);
  });

  test('selects every CodeDeploy rule', () => {
    expect(codedeploy.selectRules(['pf-codedeploy-dg-triggers-max-10', 'pf-codebuild-x', 'pf-codedeploy-app-compute-platform-value']))
      .toEqual(['pf-codedeploy-app-compute-platform-value', 'pf-codedeploy-dg-triggers-max-10']);
  });

  test('every pass and fail template of the CodeDeploy rules maps (the Deployment ones are notApplicable), and mutants start from the pass', () => {
    const root = path.join(__dirname, '..', 'rules', 'codedeploy');
    for (const id of fs.readdirSync(root).filter((x) => x.startsWith('pf-codedeploy-'))) {
      const dir = path.join(root, id, 'templates');
      const pass = JSON.parse(fs.readFileSync(path.join(dir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(dir, 'fail.template.json'), 'utf8'));
      expect(() => toApiInput(pass)).not.toThrow();
      if (codedeploy.notApplicable?.[id] === undefined) expect(() => toApiInput(fail)).not.toThrow();
      const ms = [...codedeploy.mutants(id, pass, fail)];
      expect(ms[0][0]).toBe('base-pass');
      expect(ms.length).toBeGreaterThan(2);
    }
  });
});
