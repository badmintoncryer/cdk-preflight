// emulator-sweep の MSK マッパー（scripts/emulator/msk.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  clusterView, mapCluster, mapConfiguration, mapPolicy, mapReplicator, mapScram, mapServerless, msk,
  replaceTokens, standIns, standInsOf, TOKEN, toApiInput,
} from '../scripts/emulator/msk';

const CLUSTER = 'AWS::MSK::Cluster';
const ARN = 'arn:aws:kafka:us-east-1:000000000000:cluster/src/11111111-2222-3333-4444-555555555555-1';

describe('emulator-sweep MSK mapper', () => {
  test('cluster: names follow the SDK model, EBSStorageInfo is renamed, strings are typed, TopicReassignment is dropped', () => {
    expect(mapCluster('C', {
      ClusterName: 'c',
      KafkaVersion: '3.9.x',
      NumberOfBrokerNodes: '2',
      BrokerNodeGroupInfo: {
        InstanceType: 'kafka.m5.large',
        ClientSubnets: ['subnet-1', 'subnet-2'],
        StorageInfo: { EBSStorageInfo: { VolumeSize: 100, ProvisionedThroughput: { Enabled: 'true', VolumeThroughput: 250 } } },
        TopicReassignment: 'x',
      },
      ClientAuthentication: { Sasl: { Iam: { Enabled: true } } },
      Tags: { k: 'v' },
    })).toEqual({
      ClusterName: 'c',
      KafkaVersion: '3.9.x',
      NumberOfBrokerNodes: 2,
      BrokerNodeGroupInfo: {
        InstanceType: 'kafka.m5.large',
        ClientSubnets: ['subnet-1', 'subnet-2'],
        StorageInfo: { EbsStorageInfo: { VolumeSize: 100, ProvisionedThroughput: { Enabled: true, VolumeThroughput: 250 } } },
      },
      ClientAuthentication: { Sasl: { Iam: { Enabled: true } } },
      Tags: { k: 'v' },
    });
    expect(clusterView({ ClusterName: 'c', KafkaVersion: 'v', NumberOfBrokerNodes: 2, BrokerNodeGroupInfo: { ClientSubnets: ['s'], StorageInfo: {} } }))
      .toEqual({ NumberOfBrokerNodes: 2, BrokerNodeGroupInfo: { ClientSubnets: ['s'] } });
  });

  test('serverless, configuration, replicator, policy and SCRAM secrets', () => {
    expect(mapServerless('S', { ClusterName: 's', VpcConfigs: [{ SubnetIds: ['a', 'b'], SecurityGroups: ['g'] }], ClientAuthentication: { Sasl: { Iam: { Enabled: true } } } }))
      .toEqual({ ClusterName: 's', Serverless: { VpcConfigs: [{ SubnetIds: ['a', 'b'], SecurityGroupIds: ['g'] }], ClientAuthentication: { Sasl: { Iam: { Enabled: true } } } } });
    expect(mapConfiguration('Cfg', { Name: 'n', KafkaVersionsList: ['3.9.x'], ServerProperties: 'a=b' })).toEqual({ Name: 'n', KafkaVersions: ['3.9.x'], ServerProperties: 'a=b' });
    expect(mapReplicator('R', {
      ReplicatorName: 'r',
      ServiceExecutionRoleArn: 'role',
      KafkaClusters: [{ AmazonMskCluster: { MskClusterArn: ARN } }],
      ReplicationInfoList: [{ SourceKafkaClusterArn: ARN, TargetCompressionType: 'NONE', TopicReplication: { TopicsToReplicate: ['.*'] } }],
      Tags: [{ Key: 'k', Value: 'v' }],
    })).toEqual({
      ReplicatorName: 'r',
      ServiceExecutionRoleArn: 'role',
      KafkaClusters: [{ AmazonMskCluster: { MskClusterArn: ARN } }],
      ReplicationInfoList: [{ SourceKafkaClusterArn: ARN, TargetCompressionType: 'NONE', TopicReplication: { TopicsToReplicate: ['.*'] } }],
      Tags: { k: 'v' },
    });
    const policy = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: '*', Action: 'kafka:*', Resource: ARN }] };
    expect(mapPolicy('P', { ClusterArn: ARN, Policy: policy })).toEqual({ ClusterArn: ARN, Policy: JSON.stringify(policy) });
    expect(mapScram('X', { ClusterArn: ARN, SecretArnList: ['s1'] })).toEqual({ ClusterArn: ARN, SecretArnList: ['s1'] });
  });

  test('unknown fields, read-only fields, wrong types and unmapped resources are errors, never dropped', () => {
    expect(() => mapCluster('C', { Foo: 1 })).toThrow(MapperError);
    expect(() => mapCluster('C', { BrokerNodeGroupInfo: { StorageInfo: { EbsStorageInfo: {} } } })).toThrow(MapperError);
    expect(() => mapCluster('C', { ZookeeperAccess: { Enabled: true } })).toThrow(MapperError);
    expect(() => mapCluster('C', { CurrentVersion: 'K1' })).toThrow(MapperError);
    expect(() => mapCluster('C', { NumberOfBrokerNodes: 'two' })).toThrow(MapperError);
    expect(() => mapServerless('S', { VpcConfigs: [{ SubnetIds: ['a'], SecurityGroupIds: ['g'] }] })).toThrow(MapperError);
    expect(() => mapConfiguration('Cfg', { Name: 'n', KafkaVersions: ['3.9.x'] })).toThrow(MapperError);
    expect(() => mapConfiguration('Cfg', { Name: 'n', LatestRevision: { Revision: 1 } })).toThrow(MapperError);
    expect(() => mapReplicator('R', { Tags: { k: 'v' } })).toThrow(MapperError);
    expect(() => mapPolicy('P', { ClusterArn: ARN, Policy: 1 })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { R: { Type: 'AWS::MSK::VpcConnection', Properties: {} } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { V: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { C: { Type: CLUSTER, Properties: { ClusterName: { Ref: 'Missing' } } } } })).toThrow(MapperError);
  });

  test('literal subnets, groups, same-account cluster ARNs and secrets become stand-ins, consistently everywhere they appear', () => {
    const secret = 'arn:aws:secretsmanager:us-east-1:000000000000:secret:AmazonMSK_x-abcdef';
    const other = 'arn:aws:kafka:eu-west-1:000000000000:cluster/x/1-1';
    expect(standIns({ a: 'subnet-2e0a500f', b: ['sg-7d699f61'], c: secret, d: `{"Resource":"${ARN}"}`, e: other })).toEqual({
      a: TOKEN.subnet('subnet-2e0a500f'),
      b: [TOKEN.sg('sg-7d699f61')],
      c: TOKEN.secret(secret),
      d: `{"Resource":"${TOKEN.cluster(ARN)}"}`,
      e: other,
    });
    const api = toApiInput({
      Resources: {
        P: { Type: 'AWS::MSK::ClusterPolicy', Properties: { ClusterArn: ARN, Policy: { Statement: [{ Resource: ARN }] } } },
        C: {
          Type: CLUSTER,
          Properties: {
            ClusterName: 'c',
            BrokerNodeGroupInfo: { ClientSubnets: [{ Ref: 'A' }, { Ref: 'B' }], SecurityGroups: ['sg-11111111'] },
          },
        },
        A: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'V' }, CidrBlock: '10.0.0.0/24', AvailabilityZone: { 'Fn::Select': [0, { 'Fn::GetAZs': '' }] } } },
        B: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'V' }, CidrBlock: '10.0.1.0/24', AvailabilityZone: { 'Fn::Select': [1, { 'Fn::GetAZs': '' }] } } },
        V: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
      },
    });
    expect(api.steps.map((s) => s.id)).toEqual(['V', 'A', 'B', 'C', 'P']);
    expect(api.steps[1].input.AvailabilityZone).toBe('us-east-1a');
    expect(api.steps[3].input.BrokerNodeGroupInfo).toEqual({ ClientSubnets: [TOKEN.ref('A'), TOKEN.ref('B')], SecurityGroups: [TOKEN.sg('sg-11111111')] });
    expect(standInsOf(api.steps)).toEqual({ subnet: [], sg: ['sg-11111111'], cluster: [ARN], secret: [] });
    const sent = replaceTokens(api.steps[4].input, (kind, body) => (kind === 'cluster' && body === ARN ? 'arn:new' : undefined));
    expect(sent).toEqual({ ClusterArn: 'arn:new', Policy: JSON.stringify({ Statement: [{ Resource: 'arn:new' }] }) });
    expect(() => replaceTokens({ x: TOKEN.ref('Nope') }, () => undefined)).toThrow(MapperError);
  });

  test('every MSK rule template maps (or fails with a MapperError for the not-applicable rule), and mutants keep the other resources', () => {
    const dir = path.join(__dirname, '..', 'rules', 'msk');
    for (const id of fs.readdirSync(dir)) {
      const t = path.join(dir, id, 'templates');
      for (const f of fs.readdirSync(t)) {
        const tpl = JSON.parse(fs.readFileSync(path.join(t, f), 'utf8'));
        if (msk.notApplicable?.[id] !== undefined && f.startsWith('fail')) expect(() => toApiInput(tpl)).toThrow(MapperError);
        else expect(() => toApiInput(tpl)).not.toThrow();
      }
      const pass = JSON.parse(fs.readFileSync(path.join(t, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(t, 'fail.template.json'), 'utf8'));
      const ms = [...msk.mutants(id, pass, fail)];
      expect(ms.length).toBeGreaterThan(2);
      for (const [, m] of ms.slice(2)) expect(Object.keys(m.Resources).sort()).toEqual(Object.keys(pass.Resources).sort());
    }
    expect(msk.selectRules(['pf-msk-cluster-name-pattern', 'pf-lambda-esm-msk'])).toEqual(['pf-msk-cluster-name-pattern']);
  });
});
