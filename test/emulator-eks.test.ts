// emulator-sweep の EKS マッパー（scripts/emulator/eks.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  ACCESS_ENTRY, CLUSTER, eks, EMULATOR_ACCOUNT, FARGATE, IDP, mapEks, NODEGROUP, replaceTokens, roundTripView, scrambleName, toApiInput, TOKEN,
} from '../scripts/emulator/eks';
import { MapperError } from '../scripts/emulator/family';

const network = {
  Vpc: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
  SubnetA: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'Vpc' }, CidrBlock: '10.0.0.0/24', AvailabilityZoneId: 'use1-az2' } },
  SubnetB: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'Vpc' }, CidrBlock: '10.0.1.0/24', AvailabilityZoneId: 'use1-az4' } },
  ClusterRole: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [] }, ManagedPolicyArns: ['arn:aws:iam::aws:policy/AmazonEKSClusterPolicy'] } },
};
const cluster = (props: Record<string, unknown> = {}) => ({
  Type: CLUSTER,
  Properties: { RoleArn: { 'Fn::GetAtt': ['ClusterRole', 'Arn'] }, ResourcesVpcConfig: { SubnetIds: [{ Ref: 'SubnetA' }, { Ref: 'SubnetB' }] }, ...props },
});

describe('emulator-sweep EKS mapper', () => {
  test('PascalCase names become the API camelCase, numbers are typed, Key/Value lists become maps', () => {
    const ng = mapEks('Main', NODEGROUP, {
      ClusterName: 'c',
      NodeRole: 'arn:aws:iam::123456789012:role/n',
      Subnets: ['subnet-1'],
      ScalingConfig: { MinSize: '0', MaxSize: 1, DesiredSize: 0 },
      Labels: { team: 'x' },
      Taints: [{ Key: 'k', Value: 'v', Effect: 'NO_SCHEDULE' }],
      UpdateConfig: { MaxUnavailable: 1 },
      ForceUpdateEnabled: true,
    }).input;
    expect(ng).toEqual({
      clusterName: 'c',
      nodeRole: `arn:aws:iam::${EMULATOR_ACCOUNT}:role/n`,
      subnets: ['subnet-1'],
      scalingConfig: { minSize: 0, maxSize: 1, desiredSize: 0 },
      labels: { team: 'x' },
      taints: [{ key: 'k', value: 'v', effect: 'NO_SCHEDULE' }],
      updateConfig: { maxUnavailable: 1 },
      nodegroupName: TOKEN.name('Main'),
    });
    const fp = mapEks('Fp', FARGATE, {
      ClusterName: 'c',
      PodExecutionRoleArn: 'arn:aws:iam::999999999999:role/p',
      Selectors: [{ Namespace: 'default', Labels: [{ Key: 'a', Value: 'b' }] }],
      Tags: [{ Key: 't', Value: 'v' }],
    }).input;
    expect(fp).toEqual({
      clusterName: 'c',
      podExecutionRoleArn: 'arn:aws:iam::999999999999:role/p',
      selectors: [{ namespace: 'default', labels: { a: 'b' } }],
      tags: { t: 'v' },
      fargateProfileName: TOKEN.name('Fp'),
    });
  });

  test('the special shapes: cluster logging, access policies, and the OIDC provider name', () => {
    const c = mapEks('C', CLUSTER, {
      Logging: { ClusterLogging: { EnabledTypes: [{ Type: 'api' }, { Type: 'audit' }] } },
      Force: true,
      AccessConfig: { AuthenticationMode: 'API' },
    }).input;
    expect(c).toEqual({ name: TOKEN.cluster('cdkpf-C'), logging: { clusterLogging: [{ types: ['api', 'audit'], enabled: true }] }, accessConfig: { authenticationMode: 'API' } });
    expect(mapEks('C', CLUSTER, { Logging: { ClusterLogging: { EnabledTypes: [] } } }).input.logging).toBeUndefined();
    const ae = mapEks('E', ACCESS_ENTRY, {
      ClusterName: 'c',
      PrincipalArn: 'arn:aws:iam::123456789012:role/r',
      Type: 'STANDARD',
      AccessPolicies: [{ PolicyArn: 'arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy', AccessScope: { Type: 'namespace', Namespaces: ['a'] } }],
    });
    expect(ae.input).toEqual({ clusterName: 'c', principalArn: `arn:aws:iam::${EMULATOR_ACCOUNT}:role/r`, type: 'STANDARD' });
    expect(ae.accessPolicies).toEqual([{ policyArn: 'arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy', accessScope: { type: 'namespace', namespaces: ['a'] } }]);
    const idp = mapEks('I', IDP, {
      ClusterName: 'c',
      Type: 'oidc',
      IdentityProviderConfigName: 'p',
      Oidc: { ClientId: 'id', IssuerUrl: 'https://x', RequiredClaims: [{ Key: 'k', Value: 'v' }] },
    }).input;
    expect(idp).toEqual({ clusterName: 'c', oidc: { clientId: 'id', issuerUrl: 'https://x', requiredClaims: { k: 'v' }, identityProviderConfigName: 'p' } });
  });

  test('unknown fields, API spellings, read-only attributes, duplicated map keys and wrong types are errors, never dropped', () => {
    const bad = (type: string, p: unknown) => () => mapEks('Main', type, p);
    expect(bad(CLUSTER, { Foo: 1 })).toThrow(MapperError);
    expect(bad(CLUSTER, { name: 'x' })).toThrow(MapperError);
    expect(bad(CLUSTER, { KubernetesNetworkConfig: { ServiceIpv6Cidr: 'fd00::/108' } })).toThrow(MapperError);
    expect(bad(CLUSTER, { Logging: { ClusterLogging: { EnabledTypes: [{ Type: 'api', Enabled: true }] } } })).toThrow(MapperError);
    expect(bad(NODEGROUP, { ScalingConfig: { MinSize: 'zero' } })).toThrow(MapperError);
    expect(bad(FARGATE, { Selectors: [{ Namespace: 'a', Labels: [{ Key: 'k', Value: '1' }, { Key: 'k', Value: '2' }] }] })).toThrow(MapperError);
    expect(bad(IDP, { ClusterName: 'c', Type: 'saml', Oidc: {} })).toThrow(MapperError);
    expect(bad(ACCESS_ENTRY, { AccessPolicies: [{ PolicyArn: 'a', Foo: 1 }] })).toThrow(MapperError);
    expect(bad('AWS::EKS::Capability', {})).toThrow(MapperError);
  });

  test('references become tokens; prerequisites come first; literal cluster names outside the template are account state', () => {
    const input = toApiInput({
      Resources: {
        ...network,
        Cluster: cluster({ Name: 'cdkpf-c1' }),
        Lt: { Type: 'AWS::EC2::LaunchTemplate', Properties: { LaunchTemplateData: { ImageId: '{{resolve:ssm:/aws/service/ami/x}}', MetadataOptions: { HttpTokens: 'required' } } } },
        Main: {
          Type: NODEGROUP,
          Properties: {
            ClusterName: { Ref: 'Cluster' },
            NodeRole: { 'Fn::GetAtt': ['ClusterRole', 'Arn'] },
            Subnets: [{ Ref: 'SubnetA' }],
            LaunchTemplate: { Id: { Ref: 'Lt' }, Version: { 'Fn::GetAtt': ['Lt', 'LatestVersionNumber'] } },
          },
        },
        Other: { Type: ACCESS_ENTRY, Properties: { ClusterName: 'cdkpf-imported', PrincipalArn: { 'Fn::Sub': 'arn:aws:iam::${AWS::AccountId}:role/x' } } },
      },
    });
    expect(input.steps.map((s) => s.id)).toEqual(['ClusterRole', 'Vpc', 'SubnetA', 'SubnetB', 'Lt', 'Cluster', 'Main', 'Other']);
    const ng = input.steps.find((s) => s.id === 'Main')!.input;
    expect(ng.clusterName).toBe(TOKEN.cluster('cdkpf-c1'));
    expect(ng.nodeRole).toBe(TOKEN.att('ClusterRole', 'Arn'));
    expect(ng.launchTemplate).toEqual({ id: TOKEN.ref('Lt'), version: TOKEN.att('Lt', 'LatestVersionNumber') });
    expect(input.steps.find((s) => s.id === 'Lt')!.input.LaunchTemplateData).toEqual({ ImageId: TOKEN.ssm('/aws/service/ami/x'), MetadataOptions: { HttpTokens: 'required' } });
    expect(input.steps.find((s) => s.id === 'Other')!.input).toEqual({ clusterName: TOKEN.cluster('cdkpf-imported'), principalArn: `arn:aws:iam::${EMULATOR_ACCOUNT}:role/x` });
    expect(input.accountClusters).toEqual([TOKEN.cluster('cdkpf-imported')]);
    expect(() => toApiInput({ Resources: { ...network } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket' }, Cluster: cluster() } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { Main: { ...cluster(), Condition: 'C' } } })).toThrow(MapperError);
    expect(() => toApiInput({ Parameters: {}, Resources: { Cluster: cluster() } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { Main: { Type: NODEGROUP, Properties: { ClusterName: { Ref: 'Nope' } } } } })).toThrow(MapperError);
  });

  test('tokens are replaced with what the call created; scrambled names keep length and symbols', () => {
    const v = { a: TOKEN.ref('Vpc'), b: [`x/${TOKEN.cluster('c-1')}`], n: TOKEN.name('Main') };
    expect(replaceTokens(v, { [TOKEN.ref('Vpc')]: 'vpc-1', [TOKEN.cluster('c-1')]: 'q-7' }, { [TOKEN.name('Main')]: 'cdkpf-Main-1' }))
      .toEqual({ a: 'vpc-1', b: ['x/q-7'], n: 'cdkpf-Main-1' });
    expect(() => replaceTokens({ a: TOKEN.ref('X') }, {}, {})).toThrow(MapperError);
    const s = scrambleName('cdkpf-C1_x');
    expect(s).toMatch(/^[a-z]{5}-[A-Z][0-9]_[a-z]$/);
  });

  test('round trip view drops what the Describe calls do not return', () => {
    expect(roundTripView(CLUSTER, { name: 'c', bootstrapSelfManagedAddons: false, accessConfig: { authenticationMode: 'API', bootstrapClusterCreatorAdminPermissions: true }, logging: {}, tags: {} }))
      .toEqual({ name: 'c', accessConfig: { authenticationMode: 'API' }, tags: {} });
    expect(roundTripView(NODEGROUP, { launchTemplate: { id: 'lt-1', version: '1' }, taints: [] })).toEqual({ launchTemplate: { id: 'lt-1' } });
  });

  test('selects every EKS rule', () => {
    expect(eks.selectRules(['pf-eks-cluster-subnets-two-azs', 'pf-ecs-cluster-name', 'pf-eks-addon-version-format'])).toEqual(['pf-eks-addon-version-format', 'pf-eks-cluster-subnets-two-azs']);
  });

  test('every rule template maps, and its mutants map', () => {
    const dir = path.join(__dirname, '..', 'rules', 'eks');
    const ids = eks.selectRules(fs.readdirSync(dir));
    expect(ids.length).toBeGreaterThan(70);
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      const pass = read('pass');
      const fail = read('fail');
      expect(() => eks.toApiInput(pass)).not.toThrow();
      expect(() => eks.toApiInput(fail)).not.toThrow();
      let mapped = 0;
      for (const [, t] of eks.mutants(id, pass, fail)) {
        try {
          eks.toApiInput(t);
          mapped++;
        } catch (e) {
          if (!(e instanceof MapperError)) throw e;
        }
      }
      expect(mapped).toBeGreaterThan(3);
    }
  });
});
