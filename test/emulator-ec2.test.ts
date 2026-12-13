// emulator-sweep の EC2 マッパー（scripts/emulator/ec2.ts、セキュリティグループ以外）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  ec2Family, echoedView, ipv6Subnet, mapDhcpOptions, mapInstance, mapKeyPair, mapLaunchTemplate, mapResource, mapVpcEndpoint, maskIds,
  replaceTokens, rotateTunnelCidrs, targetsOf, TOKEN, toApiInput,
} from '../scripts/emulator/ec2';
import { MapperError } from '../scripts/emulator/family';

const VOL = 'AWS::EC2::Volume';

describe('emulator-sweep EC2 mapper', () => {
  test('flat types follow the SDK model: names kept, numbers typed, tags become TagSpecifications, after-create fields split off', () => {
    expect(mapResource(VOL, 'V', { AvailabilityZone: 'us-east-1a', VolumeType: 'gp3', Size: '10', Iops: 3000, Encrypted: 'true', AutoEnableIO: true, Tags: [{ Key: 'k', Value: 'v' }] }))
      .toEqual({
        create: { AvailabilityZone: 'us-east-1a', VolumeType: 'gp3', Size: 10, Iops: 3000, Encrypted: true, TagSpecifications: [{ ResourceType: 'volume', Tags: [{ Key: 'k', Value: 'v' }] }] },
        after: { AutoEnableIO: true },
      });
    expect(mapResource('AWS::EC2::NetworkAclEntry', 'E', { NetworkAclId: 'acl-1', RuleNumber: 100, Protocol: -1, RuleAction: 'allow', Egress: false, CidrBlock: '0.0.0.0/0', Icmp: { Code: -1, Type: -1 } }).create)
      .toEqual({ NetworkAclId: 'acl-1', RuleNumber: 100, Protocol: '-1', RuleAction: 'allow', Egress: false, CidrBlock: '0.0.0.0/0', IcmpTypeCode: { Code: -1, Type: -1 } });
    expect(mapResource('AWS::EC2::NatGateway', 'N', { SubnetId: 's', MaxDrainDurationSeconds: 350 }).create).toEqual({ SubnetId: 's' });
    expect(mapResource('AWS::EC2::SecurityGroup', 'G', { GroupDescription: 'd', VpcId: 'v' }).create).toEqual({ Description: 'd', VpcId: 'v', GroupName: TOKEN.name('G') });
    expect(mapResource('AWS::EC2::EIPAssociation', 'A', { AllocationId: 'a', EIP: '1.2.3.4' }).create).toEqual({ AllocationId: 'a', PublicIp: '1.2.3.4' });
  });

  test('instance: placement fields move into Placement, Monitoring and the profile become objects, CPUCredits and GroupSet are renamed', () => {
    const c = mapInstance('I', {
      ImageId: 'ami-1',
      InstanceType: 't3.micro',
      Tenancy: 'dedicated',
      PlacementGroupName: 'pg',
      AvailabilityZone: 'us-east-1a',
      Monitoring: true,
      IamInstanceProfile: 'prof',
      CreditSpecification: { CPUCredits: 'unlimited' },
      SourceDestCheck: false,
      NetworkInterfaces: [{ DeviceIndex: '0', SubnetId: 's', GroupSet: ['sg-1'], AssociatePublicIpAddress: true }],
      BlockDeviceMappings: [{ DeviceName: '/dev/sdb', NoDevice: {} }],
      Tags: [{ Key: 'k', Value: 'v' }],
    });
    expect(c.create).toEqual({
      MinCount: 1,
      MaxCount: 1,
      ImageId: 'ami-1',
      InstanceType: 't3.micro',
      Placement: { Tenancy: 'dedicated', GroupName: 'pg', AvailabilityZone: 'us-east-1a' },
      Monitoring: { Enabled: true },
      IamInstanceProfile: { Name: 'prof' },
      CreditSpecification: { CpuCredits: 'unlimited' },
      NetworkInterfaces: [{ DeviceIndex: 0, SubnetId: 's', Groups: ['sg-1'], AssociatePublicIpAddress: true }],
      BlockDeviceMappings: [{ DeviceName: '/dev/sdb', NoDevice: '' }],
      TagSpecifications: [{ ResourceType: 'instance', Tags: [{ Key: 'k', Value: 'v' }] }],
    });
    expect(c.after).toEqual({ SourceDestCheck: false });
  });

  test('launch template, VPC endpoint, DHCP options and key pair have their own shapes', () => {
    expect(mapLaunchTemplate('L', { LaunchTemplateData: { InstanceType: 't3.micro', CreditSpecification: { CpuCredits: 'standard' } } }).create)
      .toEqual({ LaunchTemplateName: TOKEN.name('L'), LaunchTemplateData: { InstanceType: 't3.micro', CreditSpecification: { CpuCredits: 'standard' } } });
    const policy = { Version: '2012-10-17', Statement: [] };
    expect(mapVpcEndpoint('E', { VpcId: 'v', ServiceName: 's', VpcEndpointType: 'Interface', PolicyDocument: policy, DnsOptions: { PrivateDnsOnlyForInboundResolverEndpoint: 'NotSpecified' } }).create)
      .toEqual({ VpcId: 'v', ServiceName: 's', VpcEndpointType: 'Interface', PolicyDocument: JSON.stringify(policy), DnsOptions: {}, PrivateDnsEnabled: false });
    expect(mapVpcEndpoint('E', { VpcId: 'v', ServiceName: 's', VpcEndpointType: 'Gateway' }).create).toEqual({ VpcId: 'v', ServiceName: 's', VpcEndpointType: 'Gateway' });
    expect(mapDhcpOptions('D', { DomainName: 'example.com', NtpServers: ['1.1.1.1'], NetbiosNodeType: 2 }).create)
      .toEqual({ DhcpConfigurations: [{ Key: 'domain-name', Values: ['example.com'] }, { Key: 'ntp-servers', Values: ['1.1.1.1'] }, { Key: 'netbios-node-type', Values: ['2'] }] });
    expect(mapKeyPair('K', { KeyName: 'k', KeyType: 'ed25519' }).create).toEqual({ KeyName: 'k', KeyType: 'ed25519' });
    expect(mapKeyPair('K', { KeyName: 'k', KeyType: 'rsa', PublicKeyMaterial: 'ssh-rsa AAA' }).create).toEqual({ KeyName: 'k', PublicKeyMaterial: 'ssh-rsa AAA' });
  });

  test('unknown fields, wrong types, API-only names and unmapped resources are errors, never dropped', () => {
    expect(() => mapResource(VOL, 'V', { Foo: 1 })).toThrow(MapperError);
    expect(() => mapResource(VOL, 'V', { Size: 'ten' })).toThrow(MapperError);
    expect(() => mapResource(VOL, 'V', { DryRun: true })).toThrow(MapperError);
    expect(() => mapResource(VOL, 'V', { TagSpecifications: [] })).toThrow(MapperError);
    expect(() => mapInstance('I', { ImageId: 'a', SsmAssociations: [] })).toThrow(MapperError);
    expect(() => mapInstance('I', { ImageId: 'a', CreditSpecification: { Foo: 'x' } })).toThrow(MapperError);
    expect(() => mapResource('AWS::EC2::SecurityGroup', 'G', { GroupDescription: 'd', SecurityGroupIngress: [] })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { R: { Type: 'AWS::IAM::Role', Properties: {} }, V: { Type: VOL, Properties: { Size: 1 } } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket', Properties: {} } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { V: { Type: VOL, Properties: { KmsKeyId: { Ref: 'Missing' } } } } })).toThrow(MapperError);
    expect(() => toApiInput({ Parameters: { P: { Type: 'String' } }, Resources: { V: { Type: VOL, Properties: { KmsKeyId: { Ref: 'P' } } } } })).toThrow(MapperError);
  });

  test('references order the calls; parameters, public SSM AMIs, literal ids and certificates become tokens', () => {
    const api = toApiInput({
      Parameters: { Ami: { Type: 'AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>', Default: '/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64' } },
      Resources: {
        Inst: { Type: 'AWS::EC2::Instance', Properties: { ImageId: { Ref: 'Ami' }, InstanceType: 't3.micro', SubnetId: { Ref: 'Sub' } } },
        Sub: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'Vpc' }, CidrBlock: '10.0.1.0/24', AvailabilityZone: { 'Fn::Select': [1, { 'Fn::GetAZs': '' }] } } },
        Vpc: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        Ep: { Type: 'AWS::EC2::VPCEndpoint', Properties: { VpcId: 'vpc-11112222', ServiceName: 'com.amazonaws.us-east-1.s3', VpcEndpointType: 'Gateway', RouteTableIds: ['rtb-11112222'] } },
        Cvpn: {
          Type: 'AWS::EC2::ClientVpnEndpoint',
          Properties: {
            ClientCidrBlock: '10.100.0.0/22',
            ConnectionLogOptions: { Enabled: false },
            ServerCertificateArn: { 'Fn::Sub': 'arn:${AWS::Partition}:acm:${AWS::Region}:${AWS::AccountId}:certificate/00000000-0000-0000-0000-000000000000' },
            AuthenticationOptions: [{ Type: 'certificate-authentication', MutualAuthentication: { ClientRootCertificateChainArn: '{{resolve:ssm:/cdkpf/fixtures/acm/x}}' } }],
          },
        },
      },
    });
    expect(api.steps.map((s) => s.id)).toEqual(['Vpc', 'Sub', 'Ep', 'Inst', 'Cvpn']);
    expect(api.literals).toEqual(['rtb-11112222', 'vpc-11112222']);
    const inst = api.steps.find((s) => s.id === 'Inst')!;
    expect(inst.call.create.ImageId).toBe(TOKEN.ssm('/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64'));
    expect(inst.deps).toEqual(['Sub']);
    expect(api.steps.find((s) => s.id === 'Sub')!.call.create.AvailabilityZone).toBe('us-east-1b');
    expect(api.steps.find((s) => s.id === 'Ep')!.call.create.VpcId).toBe(TOKEN.lit('vpc-11112222'));
    const cvpn = api.steps.find((s) => s.id === 'Cvpn')!.call.create;
    expect(cvpn.ServerCertificateArn).toBe(TOKEN.cert('00'));
    expect(cvpn.AuthenticationOptions[0].MutualAuthentication.ClientRootCertificateChainArn).toBe(TOKEN.cert('fixture'));
  });

  test('tokens are replaced at call time, IPv6 blocks are cut, and error texts are masked back', () => {
    expect(ipv6Subnet('2600:1f18:abcd:1200::/56', 1, 64)).toBe('2600:1f18:abcd:1201:0:0:0:0/64');
    const values = { [TOKEN.ref('Vpc')]: 'vpc-0000000000000abcd', [TOKEN.att('Vpc', 'Ipv6CidrBlock')]: '2600:1f18:abcd:1200::/56', [TOKEN.lit('vpc-11112222')]: 'vpc-00000000000000077' };
    const names = { [TOKEN.name('Pg')]: 'cdkpf-Pg-12345678' };
    expect(replaceTokens({ a: TOKEN.ref('Vpc'), b: TOKEN.cidr6('Vpc', 2, 64), c: TOKEN.name('Pg'), d: TOKEN.lit('vpc-11112222') }, values, names))
      .toEqual({ a: 'vpc-0000000000000abcd', b: '2600:1f18:abcd:1202:0:0:0:0/64', c: 'cdkpf-Pg-12345678', d: 'vpc-00000000000000077' });
    expect(() => replaceTokens({ a: TOKEN.ref('Nope') }, values, names)).toThrow(MapperError);
    expect(maskIds('vpc vpc-0000000000000abcd, vpc-00000000000000077 and cdkpf-Pg-12345678', values, names)).toBe('vpc <Vpc>, vpc-11112222 and <name:Pg>');
  });

  test('tunnel inside CIDRs are moved per call only when the move keeps size, alignment and the reserved ranges', () => {
    const values: Record<string, string> = {};
    const sent = rotateTunnelCidrs({ create: { Options: { TunnelOptions: [{ TunnelInsideCidr: '169.254.100.0/30' }, { TunnelInsideCidr: '169.254.169.252/30' }, { TunnelInsideCidr: '169.254.100.0/29' }] } }, after: {} }, values);
    const t = (sent.create as any).Options.TunnelOptions;
    expect(t[0].TunnelInsideCidr).toMatch(/^169\.254\.(\d+)\.(\d+)\/30$/);
    expect(t.slice(1)).toEqual([{ TunnelInsideCidr: '169.254.169.252/30' }, { TunnelInsideCidr: '169.254.100.0/29' }]);
    expect(maskIds(`Value (${t[0].TunnelInsideCidr}) is invalid`, values, {})).toBe('Value (169.254.100.0/30) is invalid');
  });

  test('round trip compares only the fields Describe echoes under the same name', () => {
    expect(echoedView(VOL, { AvailabilityZone: 'us-east-1a', Size: 10, KmsKeyId: 'k', TagSpecifications: [] })).toEqual({ AvailabilityZone: 'us-east-1a', Size: 10 });
    expect(echoedView('AWS::EC2::Route', { RouteTableId: 'r' })).toEqual({});
  });

  test('mutations target the resource types the fail template changes', () => {
    const pass = { Resources: { Vpc: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } }, V: { Type: VOL, Properties: { Size: 10 } } } };
    const fail = { Resources: { Vpc: pass.Resources.Vpc, V: { Type: VOL, Properties: { Size: 0 } } } };
    expect(targetsOf(pass, fail)).toEqual(['V']);
    expect(targetsOf(pass)).toEqual(['V', 'Vpc']);
    const kinds = [...ec2Family.mutants('r', pass, fail)].map(([k]) => k);
    expect(kinds.slice(0, 2)).toEqual(['base-pass', 'base-fail']);
    expect(kinds).toContain('fail-diff');
  });

  test('every pass/fail template of the family maps, apart from the not-applicable rules', () => {
    const root = path.join(__dirname, '..', 'rules', 'ec2');
    const ids = ec2Family.selectRules(fs.readdirSync(root));
    expect(ids.length).toBeGreaterThan(60);
    expect(ids.some((id) => id.startsWith('pf-ec2-sg-'))).toBe(false);
    for (const id of ids) {
      for (const kind of ['pass', 'fail']) {
        const t = JSON.parse(fs.readFileSync(path.join(root, id, 'templates', `${kind}.template.json`), 'utf8'));
        expect(() => ec2Family.toApiInput(t)).not.toThrow();
      }
    }
  });
});
