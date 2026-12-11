// emulator-sweep の EFS マッパー（scripts/emulator/efs.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { efs, fsView, ipv6Subnet, mapAccessPoint, mapFileSystem, mapMountTarget, replaceTokens, TOKEN, toApiInput } from '../scripts/emulator/efs';
import { MapperError } from '../scripts/emulator/family';

const FS = 'AWS::EFS::FileSystem';

describe('emulator-sweep EFS mapper', () => {
  test('file system: create fields, tags, and the calls CloudFormation sends after the create', () => {
    const policy = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: '*' }, Action: 'elasticfilesystem:ClientMount', Resource: '*' }] };
    expect(mapFileSystem('FS', {
      PerformanceMode: 'generalPurpose',
      ThroughputMode: 'provisioned',
      ProvisionedThroughputInMibps: '10',
      Encrypted: 'true',
      AvailabilityZoneName: 'us-east-1a',
      FileSystemTags: [{ Key: 'k', Value: 'v' }],
      BackupPolicy: { Status: 'ENABLED' },
      FileSystemPolicy: policy,
      BypassPolicyLockoutSafetyCheck: true,
      LifecyclePolicies: [{ TransitionToIA: 'AFTER_30_DAYS' }, { TransitionToArchive: 'AFTER_90_DAYS' }],
      FileSystemProtection: { ReplicationOverwriteProtection: 'DISABLED' },
      ReplicationConfiguration: { Destinations: [{ Region: 'us-west-2', AvailabilityZoneName: 'us-west-2a' }] },
    })).toEqual({
      create: {
        CreationToken: TOKEN.name('FS'),
        PerformanceMode: 'generalPurpose',
        ThroughputMode: 'provisioned',
        ProvisionedThroughputInMibps: 10,
        Encrypted: true,
        AvailabilityZoneName: 'us-east-1a',
        Tags: [{ Key: 'k', Value: 'v' }],
      },
      backupPolicy: { Status: 'ENABLED' },
      policy: { Policy: JSON.stringify(policy), BypassPolicyLockoutSafetyCheck: true },
      lifecyclePolicies: [{ TransitionToIA: 'AFTER_30_DAYS' }, { TransitionToArchive: 'AFTER_90_DAYS' }],
      protection: { ReplicationOverwriteProtection: 'DISABLED' },
      replication: { Destinations: [{ Region: 'us-west-2', AvailabilityZoneName: 'us-west-2a' }] },
    });
    expect(fsView({ CreationToken: 't', KmsKeyId: 'k', Tags: [], Encrypted: true })).toEqual({ Encrypted: true });
  });

  test('mount target and access point: tags renamed, POSIX ids typed, ClientToken left to CloudFormation', () => {
    expect(mapMountTarget('MT', { FileSystemId: 'fs-1', SubnetId: 'subnet-1', SecurityGroups: ['sg-1'], IpAddress: '10.0.1.5', IpAddressType: 'IPV4_ONLY' }))
      .toEqual({ FileSystemId: 'fs-1', SubnetId: 'subnet-1', SecurityGroups: ['sg-1'], IpAddress: '10.0.1.5', IpAddressType: 'IPV4_ONLY' });
    expect(mapAccessPoint('AP', {
      FileSystemId: 'fs-1',
      ClientToken: 'tok',
      AccessPointTags: [{ Key: 'k', Value: 'v' }],
      PosixUser: { Uid: '1000', Gid: '1000', SecondaryGids: ['1', '2'] },
      RootDirectory: { Path: '/export', CreationInfo: { OwnerUid: '1000', OwnerGid: '1000', Permissions: '755' } },
    })).toEqual({
      FileSystemId: 'fs-1',
      Tags: [{ Key: 'k', Value: 'v' }],
      PosixUser: { Uid: 1000, Gid: 1000, SecondaryGids: [1, 2] },
      RootDirectory: { Path: '/export', CreationInfo: { OwnerUid: 1000, OwnerGid: 1000, Permissions: '755' } },
    });
  });

  test('unknown fields, read-only fields, wrong types and unmapped resources are errors, never dropped', () => {
    expect(() => mapFileSystem('FS', { Foo: 1 })).toThrow(MapperError);
    expect(() => mapFileSystem('FS', { Tags: [] })).toThrow(MapperError);
    expect(() => mapFileSystem('FS', { LifecyclePolicies: [{ TransitionToIa: 'AFTER_30_DAYS' }] })).toThrow(MapperError);
    expect(() => mapFileSystem('FS', { ReplicationConfiguration: { Destinations: [{ Region: 'us-west-2', Status: 'ENABLED' }] } })).toThrow(MapperError);
    expect(() => mapFileSystem('FS', { Encrypted: 'yes' })).toThrow(MapperError);
    expect(() => mapMountTarget('MT', { SecurityGroups: 'sg-1' })).toThrow(MapperError);
    expect(() => mapAccessPoint('AP', { PosixUser: { Uid: 'root' } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { R: { Type: 'AWS::IAM::Role', Properties: {} }, F: { Type: FS } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { V: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { F: { Type: FS, Properties: { KmsKeyId: { Ref: 'Missing' } } } } })).toThrow(MapperError);
  });

  test('prerequisites come first and references become tokens; Fn::Cidr of the VPC IPv6 block is cut at call time', () => {
    const api = toApiInput({
      Resources: {
        MT: { Type: 'AWS::EFS::MountTarget', Properties: { FileSystemId: { Ref: 'FS' }, SubnetId: { Ref: 'Sub' }, SecurityGroups: [{ 'Fn::GetAtt': ['SG', 'GroupId'] }] } },
        FS: { Type: FS, Properties: { AvailabilityZoneName: { 'Fn::Sub': '${AWS::Region}a' } } },
        Sub: {
          Type: 'AWS::EC2::Subnet',
          Properties: {
            VpcId: { Ref: 'VPC' },
            CidrBlock: '10.0.1.0/24',
            Ipv6CidrBlock: { 'Fn::Select': [1, { 'Fn::Cidr': [{ 'Fn::Select': [0, { 'Fn::GetAtt': ['VPC', 'Ipv6CidrBlocks'] }] }, 2, 64] }] },
          },
        },
        SG: { Type: 'AWS::EC2::SecurityGroup', Properties: { GroupDescription: 'd', VpcId: { Ref: 'VPC' } } },
        VPC: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        V6: { Type: 'AWS::EC2::VPCCidrBlock', Properties: { VpcId: { Ref: 'VPC' }, AmazonProvidedIpv6CidrBlock: true } },
      },
    });
    expect(api.steps.map((s) => s.id)).toEqual(['VPC', 'V6', 'Sub', 'SG', 'FS', 'MT']);
    expect(api.steps[4].input.create.AvailabilityZoneName).toBe('us-east-1a');
    expect(api.steps[5].input).toEqual({ FileSystemId: TOKEN.ref('FS'), SubnetId: TOKEN.ref('Sub'), SecurityGroups: [TOKEN.att('SG', 'GroupId')] });
    const sub = replaceTokens(api.steps[2].input, { [TOKEN.ref('VPC')]: 'vpc-1', [TOKEN.att('VPC', 'Ipv6CidrBlock')]: '2600:1f00:0:8d00::/56' }, {});
    expect(sub).toEqual({ VpcId: 'vpc-1', CidrBlock: '10.0.1.0/24', Ipv6CidrBlock: '2600:1f00:0:8d01:0:0:0:0/64' });
    expect(ipv6Subnet('2600:1f00:0:8d00::/56', 0, 64)).toBe('2600:1f00:0:8d00:0:0:0:0/64');
    expect(() => replaceTokens({ x: TOKEN.ref('Nope') }, {}, {})).toThrow(MapperError);
  });

  test('every EFS rule template maps (or fails with a MapperError), and mutants keep the other resources', () => {
    const dir = path.join(__dirname, '..', 'rules', 'efs');
    for (const id of fs.readdirSync(dir)) {
      const t = path.join(dir, id, 'templates');
      for (const f of fs.readdirSync(t)) {
        const tpl = JSON.parse(fs.readFileSync(path.join(t, f), 'utf8'));
        expect(() => toApiInput(tpl)).not.toThrow();
      }
      const pass = JSON.parse(fs.readFileSync(path.join(t, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(t, 'fail.template.json'), 'utf8'));
      const ms = [...efs.mutants(id, pass, fail)];
      expect(ms.length).toBeGreaterThan(2);
      for (const [, m] of ms.slice(2)) expect(Object.keys(m.Resources).sort()).toEqual(Object.keys(pass.Resources).sort());
    }
    expect(efs.selectRules(['pf-efs-kms-key', 'pf-lambda-efs-requires-vpc'])).toEqual(['pf-efs-kms-key']);
  });
});
