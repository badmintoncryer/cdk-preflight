// emulator-sweep の EC2 セキュリティグループ マッパー（scripts/emulator/ec2-securitygroup.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  CALL_VPC, describedRow, ec2SecurityGroup, KNOWN_GAPS, mapRule, maskIds, normProto, permissionRows, plan, ruleMismatches, substitute, toApiInput,
} from '../scripts/emulator/ec2-securitygroup';
import { MapperError } from '../scripts/emulator/family';

const vpc = { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } };
const sg = (props: Record<string, unknown>) => ({ Type: 'AWS::EC2::SecurityGroup', Properties: { GroupDescription: 'd', VpcId: { Ref: 'V' }, ...props } });

describe('emulator-sweep EC2 security group mapper', () => {
  test('one CloudFormation rule becomes one IpPermission, each source in its own list', () => {
    expect(mapRule({ IpProtocol: 'tcp', FromPort: 80, ToPort: 80, CidrIp: '10.0.0.0/8', Description: 'web' }, false, false, {}, 'r'))
      .toEqual({ IpProtocol: 'tcp', FromPort: 80, ToPort: 80, IpRanges: [{ CidrIp: '10.0.0.0/8', Description: 'web' }] });
    expect(mapRule({ IpProtocol: 'tcp', FromPort: 1, ToPort: 2, CidrIpv6: '::/0' }, false, false, {}, 'r'))
      .toEqual({ IpProtocol: 'tcp', FromPort: 1, ToPort: 2, Ipv6Ranges: [{ CidrIpv6: '::/0' }] });
    expect(mapRule({ IpProtocol: '-1', SourcePrefixListId: 'pl-1234' }, false, false, {}, 'r'))
      .toEqual({ IpProtocol: '-1', PrefixListIds: [{ PrefixListId: 'pl-1234' }] });
    expect(mapRule({ IpProtocol: '-1', SourceSecurityGroupId: 'sg-1', SourceSecurityGroupOwnerId: '123456789012' }, false, false, {}, 'r'))
      .toEqual({ IpProtocol: '-1', UserIdGroupPairs: [{ GroupId: 'sg-1', UserId: '123456789012' }] });
    expect(mapRule({ IpProtocol: '-1', SourceSecurityGroupName: 'web' }, false, false, {}, 'r'))
      .toEqual({ IpProtocol: '-1', UserIdGroupPairs: [{ GroupName: 'web' }] });
    expect(mapRule({ IpProtocol: '-1', DestinationSecurityGroupId: 'sg-2' }, true, false, {}, 'r'))
      .toEqual({ IpProtocol: '-1', UserIdGroupPairs: [{ GroupId: 'sg-2' }] });
  });

  test('an integer protocol becomes a string; ports are sent as integers and only when written', () => {
    expect(mapRule({ IpProtocol: 6, FromPort: 22, ToPort: 22, CidrIp: '1.2.3.4/32' }, false, false, {}, 'r').IpProtocol).toBe('6');
    expect(mapRule({ IpProtocol: 'icmpv6', CidrIp: '1.2.3.4/32' }, false, false, {}, 'r')).toEqual({ IpProtocol: 'icmpv6', IpRanges: [{ CidrIp: '1.2.3.4/32' }] });
  });

  test('an embedded ingress rule without a source is sent as is; the handler-side checks are mapper errors', () => {
    expect(mapRule({ IpProtocol: 'tcp', FromPort: 1, ToPort: 1 }, false, false, {}, 'r')).toEqual({ IpProtocol: 'tcp', FromPort: 1, ToPort: 1 });
    expect(() => mapRule({ IpProtocol: 'tcp', FromPort: 1, ToPort: 1 }, true, false, {}, 'r')).toThrow(MapperError);
    expect(() => mapRule({ IpProtocol: 'tcp', FromPort: 1, ToPort: 1 }, false, true, {}, 'r')).toThrow(MapperError);
    expect(() => mapRule({ IpProtocol: 'tcp', CidrIp: '1.2.3.4/32', CidrIpv6: '::/0' }, false, false, {}, 'r')).toThrow(MapperError);
    expect(() => mapRule({ IpProtocol: 'tcp', Description: 'x' }, false, false, {}, 'r')).toThrow(MapperError);
    expect(() => mapRule({ IpProtocol: 'tcp', CidrIp: '1.2.3.4/32', SourceSecurityGroupOwnerId: '1' }, false, false, {}, 'r')).toThrow(MapperError);
    expect(() => mapRule({ CidrIp: '1.2.3.4/32' }, false, false, {}, 'r')).toThrow(MapperError);
  });

  test('unknown fields, API names, intrinsics and wrong types are errors, never dropped', () => {
    expect(() => mapRule({ IpProtocol: 'tcp', CidrIp: '1.2.3.4/32', Foo: 1 }, false, false, {}, 'r')).toThrow(MapperError);
    expect(() => mapRule({ IpProtocol: 'tcp', IpRanges: [{ CidrIp: '1.2.3.4/32' }] }, false, false, {}, 'r')).toThrow(MapperError);
    expect(() => mapRule({ IpProtocol: 'tcp', DestinationPrefixListId: 'pl-1' }, false, false, {}, 'r')).toThrow(MapperError);
    expect(() => mapRule({ IpProtocol: 'tcp', SourcePrefixListId: 'pl-1' }, true, false, {}, 'r')).toThrow(MapperError);
    expect(() => mapRule({ IpProtocol: 'tcp', CidrIp: { 'Fn::Sub': 'x' } }, false, false, {}, 'r')).toThrow(MapperError);
    expect(() => mapRule({ IpProtocol: 'tcp', FromPort: 1.5, ToPort: 2, CidrIp: '1.2.3.4/32' }, false, false, {}, 'r')).toThrow(MapperError);
    expect(() => plan({ Resources: { V: vpc, G: sg({ Foo: 1 }) } })).toThrow(MapperError);
    expect(() => plan({ Resources: { V: vpc, G: sg({}), X: { Type: 'AWS::EC2::Instance', Properties: {} } } })).toThrow(MapperError);
    expect(() => plan({ Parameters: {}, Resources: { V: vpc, G: sg({}) } })).toThrow(MapperError);
    expect(() => plan({ Resources: { V: vpc } })).toThrow(MapperError);
  });

  test('a group is created in its VPC, SecurityGroupEgress revokes the default egress, rules go in one call per list', () => {
    const input = toApiInput({
      Resources: {
        V: vpc,
        G: sg({
          SecurityGroupIngress: [{ IpProtocol: 'tcp', FromPort: 80, ToPort: 80, CidrIp: '10.0.0.0/8' }, { IpProtocol: 'tcp', FromPort: 443, ToPort: 443, CidrIp: '10.0.0.0/8' }],
          SecurityGroupEgress: [{ IpProtocol: '-1', DestinationSecurityGroupId: { 'Fn::GetAtt': ['H', 'GroupId'] } }],
          Tags: [{ Key: 'k', Value: 'v' }],
        }),
        H: sg({ GroupName: 'named' }),
      },
    }) as any;
    expect(input.Vpcs).toEqual({ V: { CidrBlock: '10.0.0.0/16' } });
    // 参照先の H が先
    expect(input.SecurityGroups.map((g: any) => g.CreateSecurityGroup.GroupName)).toEqual(['named', '<<name:G>>']);
    const g = input.SecurityGroups[1];
    expect(g.CreateSecurityGroup).toEqual({ GroupName: '<<name:G>>', Description: 'd', VpcId: '<<ref:V>>', TagSpecifications: [{ ResourceType: 'security-group', Tags: [{ Key: 'k', Value: 'v' }] }] });
    expect(g.RevokeDefaultEgress).toBe(true);
    expect(g.AuthorizeSecurityGroupEgress).toEqual([{ IpProtocol: '-1', UserIdGroupPairs: [{ GroupId: '<<ref:H>>' }] }]);
    expect(g.AuthorizeSecurityGroupIngress).toHaveLength(2);
    expect(input.SecurityGroups[0].RevokeDefaultEgress).toBeUndefined();
  });

  test('a literal or omitted VpcId becomes the VPC made for the call; standalone rules follow the groups', () => {
    const p = plan({
      Resources: {
        G: { Type: 'AWS::EC2::SecurityGroup', Properties: { GroupDescription: 'd', VpcId: 'vpc-11112222' } },
        In: { Type: 'AWS::EC2::SecurityGroupIngress', Properties: { GroupId: { Ref: 'G' }, IpProtocol: 'tcp', FromPort: 1, ToPort: 1, CidrIp: '1.2.3.4/32' } },
        Eg: { Type: 'AWS::EC2::SecurityGroupEgress', Properties: { GroupId: { 'Fn::GetAtt': ['G', 'GroupId'] }, IpProtocol: '-1', CidrIp: '0.0.0.0/0' } },
      },
    });
    expect(p.groups[0].input.VpcId).toBe(CALL_VPC);
    expect(p.standalone.map((s) => [s.id, s.egress, s.GroupId])).toEqual([['In', false, '<<ref:G>>'], ['Eg', true, '<<ref:G>>']]);
    expect(() => plan({ Resources: { In: { Type: 'AWS::EC2::SecurityGroupIngress', Properties: { GroupName: 'x', IpProtocol: '-1', CidrIp: '1.2.3.4/32' } } } })).toThrow(MapperError);
    expect(() => plan({ Resources: { V: vpc, In: { Type: 'AWS::EC2::SecurityGroupIngress', Properties: { GroupId: { Ref: 'V' }, IpProtocol: '-1', CidrIp: '1.2.3.4/32' } } } })).toThrow(MapperError);
  });

  test('a reference cycle between groups is a mapper error', () => {
    expect(() => plan({
      Resources: {
        V: vpc,
        A: sg({ SecurityGroupIngress: [{ IpProtocol: '-1', SourceSecurityGroupId: { Ref: 'B' } }] }),
        B: sg({ SecurityGroupIngress: [{ IpProtocol: '-1', SourceSecurityGroupId: { Ref: 'A' } }] }),
      },
    })).toThrow(MapperError);
  });

  test('placeholders are substituted with the ids made for the call, and masked back in messages', () => {
    const ids = { [CALL_VPC]: 'vpc-0abc1234', 'G': 'sg-0def5678', '<<name:G>>': 'cdkpf-G-1' };
    expect(substitute({ a: '<<ref:G>>', b: CALL_VPC, c: '<<name:G>>', d: 'x' }, ids)).toEqual({ a: 'sg-0def5678', b: 'vpc-0abc1234', c: 'cdkpf-G-1', d: 'x' });
    expect(() => substitute('<<ref:H>>', ids)).toThrow();
    expect(maskIds("The security group 'sg-0def5678' in vpc-0abc1234", ids)).toBe("The security group '<G>' in <vpc>");
  });

  test('round trip compares protocol by name, ports only where they mean something, and Description', () => {
    expect(normProto('6')).toBe('tcp');
    expect(normProto('TCP')).toBe('tcp');
    expect(normProto(58)).toBe('icmpv6');
    const sent = permissionRows({ IpProtocol: '6', FromPort: 80, ToPort: 80, IpRanges: [{ CidrIp: '10.0.0.0/8', Description: 'a' }] }, false);
    const got = [describedRow({ IsEgress: false, IpProtocol: 'tcp', FromPort: 80, ToPort: 80, CidrIpv4: '10.0.0.0/8', Description: 'a' })];
    expect(ruleMismatches(sent, got, 'G')).toEqual([]);
    expect(ruleMismatches(sent, [{ ...got[0], Description: 'b' }], 'G')).toHaveLength(1);
    expect(ruleMismatches(sent, [], 'G')).toHaveLength(1);
    // -1 と 50 ではポートを比べない
    expect(permissionRows({ IpProtocol: '50', FromPort: 80, ToPort: 79, IpRanges: [{ CidrIp: '1.2.3.4/32' }] }, true))
      .toEqual([{ IsEgress: true, IpProtocol: '50', source: 'cidr:1.2.3.4/32' }]);
    // GroupName で送った参照は GroupId で戻る
    const byName = permissionRows({ IpProtocol: '-1', UserIdGroupPairs: [{ GroupName: 'web' }] }, false);
    expect(ruleMismatches(byName, [describedRow({ IsEgress: false, IpProtocol: '-1', ReferencedGroupInfo: { GroupId: 'sg-9' } })], 'G', { web: 'sg-9' })).toEqual([]);
  });

  test('the duplicate-rule known gap matches only the duplicate answers', () => {
    const gap = KNOWN_GAPS.find((g) => g.id === 'duplicate-rule-tolerated')!;
    expect(gap.matches({}, { outcome: 'rejected', errorCode: 'InvalidPermission.Duplicate', errorMessage: 'x' })).toBe(true);
    expect(gap.matches({}, { outcome: 'rejected', errorCode: 'InvalidParameterValue', errorMessage: 'The same permission must not appear multiple times' })).toBe(true);
    expect(gap.matches({}, { outcome: 'rejected', errorCode: 'InvalidParameterValue', errorMessage: 'CIDR block abc is malformed' })).toBe(false);
  });

  test('every qualified rule of the family maps its own templates', () => {
    const ids = ec2SecurityGroup.selectRules(fs.readdirSync(path.join(__dirname, '..', 'rules', 'ec2')));
    expect(ids.length).toBeGreaterThan(5);
    for (const id of ids) {
      if (ec2SecurityGroup.notApplicable[id]) continue;
      const dir = path.join(__dirname, '..', 'rules', 'ec2', id, 'templates');
      for (const f of fs.readdirSync(dir)) {
        const t = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
        expect(() => ec2SecurityGroup.toApiInput(t)).not.toThrow();
      }
    }
  });
});
