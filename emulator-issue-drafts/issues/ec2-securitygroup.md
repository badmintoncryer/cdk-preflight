# EC2 security groups: Authorize*/CreateSecurityGroup accept tcp/udp port -1 and IPv4-mapped/space-padded values that AWS rejects, and reject ICMPv6 rules and ignored port ranges that AWS accepts

## What happened

The emulator's validation of `CreateSecurityGroup` and `AuthorizeSecurityGroupIngress` / `AuthorizeSecurityGroupEgress` differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, the reverse, or the same outcome with another error code or message). All `IpPermissions` below are sent to one fresh group in one fresh VPC (`10.77.0.0/16`), one call per row.

### Different outcome

| Request (AuthorizeSecurityGroupIngress `--ip-permissions`) | AWS | Emulator 1.0.1111 |
|---|---|---|
| `IpProtocol=tcp,FromPort=-1,ToPort=-1,IpRanges=[{CidrIp=10.1.0.0/16}]` (also `udp`, and `FromPort=80,ToPort=-1`) | InvalidParameterValue `TCP/UDP (from) port (-1) out of range` (`(to) port (-1)` for the second) | accepted |
| `IpProtocol=-1,FromPort=80,ToPort=79,IpRanges=[{CidrIp=10.3.0.0/16}]` (also `IpProtocol=50`) | accepted (ports are ignored for these protocols) | InvalidParameterValue `Invalid TCP/UDP port range(80:79)` |
| `IpProtocol=50,FromPort=22,IpRanges=[{CidrIp=10.1.0.0/16}]` (only one port; also `ToPort` alone, and `IpProtocol=-1`) | accepted | InvalidParameterValue `ipPermissions.1 carries one end of a port range: fromPort and toPort are given together or not at all` |
| `IpProtocol=icmpv6,FromPort=128,ToPort=0,Ipv6Ranges=[{CidrIpv6=2001:db8::/32}]` (an ordinary ICMPv6 echo-request rule) | accepted | InvalidParameterValue `When protocol is 58 and remote-ip-range is specified, port range must either not be specified or must be specified as from=-1 and to=-1.` (AWS gives this only for an IPv4 `CidrIp`) |
| `IpProtocol=" tcp"` (leading space), ports 1016/1016, IPv4 range | InvalidParameterValue `Invalid value ' tcp' for IP protocol. Unknown protocol.` | accepted |
| `IpProtocol=tcp,FromPort=92,ToPort=92,Ipv6Ranges=[{CidrIpv6=::ffff:10.0.0.0/104}]` | InvalidParameterValue `CIDR block 10.0.0.0/104 is malformed` | accepted |
| `CreateSecurityGroup --group-name Default` (or `DEFAULT`) in a VPC | InvalidParameterValue `Cannot use reserved security group name: Default` | InvalidGroup.Duplicate `The security group 'Default' already exists for VPC 'vpc-...'` |
| two identical permissions in one call (`IpRanges=[{CidrIp=10.9.0.0/16},{CidrIp=10.9.0.0/16}]`, or the same `IpPermission` twice) | InvalidParameterValue `The same permission must not appear multiple times` | InvalidPermission.Duplicate `the specified rule "peer: 10.9.0.0/16, TCP, from port: 95, to port: 95, ALLOW" already exists` |
| `PrefixListIds=[{PrefixListId=""}]` | InvalidPrefixListID.NotFound `The prefix list ID '' does not exist` | InvalidParameterValue `Invalid prefix list id '' for ipPermissions.1` |

### Same outcome, different message

| Request | AWS message | Emulator message |
|---|---|---|
| `tcp`, `FromPort=81`, no `ToPort` (or neither) | `Invalid value for portRange. Must specify both from and to ports with TCP/UDP.` | `ipPermissions.1 must specify both fromPort and toPort for protocol 'tcp'` |
| `icmp`, `FromPort=8`, no `ToPort` | `Invalid value for portRange. Must specify both from and to ports with ICMP.` | `ipPermissions.1 must specify both fromPort and toPort for protocol 'icmp'` |
| `icmpv6`, `FromPort=128`, no `ToPort`, IPv6 range | `Invalid value for portRange. Must specify both from and to ports with ICMPv6.` | `ipPermissions.1 carries one end of a port range: fromPort and toPort are given together or not at all` |
| `icmp`, `FromPort=-1,ToPort=0` | InvalidParameterValue `Wildcard ICMP type MUST have wildcard ICMP code` | InvalidPermission.Malformed `ipPermissions.1 starts at -1 (all values), so toPort must be -1 too` |
| `icmpv6`, `FromPort=-1,ToPort=0`, IPv6 range | InvalidParameterValue `Wildcard ICMPv6 type MUST have wildcard ICMPv6 code` | InvalidPermission.Malformed `ipPermissions.1 starts at -1 (all values), so toPort must be -1 too` |
| `icmp`, `FromPort=8,ToPort=256` / `FromPort=256` | `ICMP code (256) out of range` / `ICMP type (256) out of range` (`ICMPv6 type (256) out of range` for icmpv6) | `Invalid value '256' for toPort. Value must be between -1 and 255.` / `... for fromPort ...` |
| `IpProtocol=""` | `Invalid value 'null' for protocol. VPC security group rules must specify protocols explicitly.` | MissingParameter `The request must contain the parameter ipPermissions.1.ipProtocol` |
| `Ipv6Ranges=[{CidrIpv6=2001:db8::/0129}]` | `CIDR block 2001:db8::/129 is malformed` | `CIDR block 2001:db8::/0129 is malformed` |
| `CreateSecurityGroup` with a 256-character `GroupName` | `Value (nnn...) for parameter GroupName is invalid. Length exceeds maximum of 255.` | `Value (nnn...) for parameter groupName is invalid. Group name accepts at most 255 characters` |
| `CreateSecurityGroup --group-name café` / `a<b` | `Value (café) for parameter GroupName is invalid. Character sets beyond ASCII are not supported.` / `Invalid security group name. Valid names are non-empty strings less than 256 characters from the following set:  a-zA-Z0-9. _-:/()#,@[]+=&;{}!$*` | `Value (café) for parameter groupName is invalid. Valid characters: a-z, A-Z, 0-9, spaces, and ._-:/()#,@[]+=&;{}!$*` (both) |
| `CreateSecurityGroup` with a 256-character `--description` | `Invalid security group description. Valid descriptions are strings less than 256 characters from the following set:  a-zA-Z0-9. _-:/()#,@[]+=&;{}!$*` | `Value (ddd...) for parameter groupDescription is invalid. Group description accepts at most 255 characters` |

## What you expected

The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message. In particular, ports should be validated only for tcp/udp/icmp/icmpv6 (AWS ignores the range for `-1` and other protocol numbers), tcp/udp ports should be 0-65535 without `-1`, and the ICMPv6 "remote-ip-range" check should apply only to an IPv4 range.

## Steps to reproduce

Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: the same requests with the AWS CLI against EC2 in us-east-1 on 2026-12-10 (several also confirmed through CloudFormation `AWS::EC2::SecurityGroup` deploys that rolled back with the same message).

```bash
V=$(aws ec2 create-vpc --cidr-block 10.77.0.0/16 --query Vpc.VpcId --output text)
G=$(aws ec2 create-security-group --group-name repro --description d --vpc-id $V --query GroupId --output text)
# accepted by the emulator, rejected by AWS
aws ec2 authorize-security-group-ingress --group-id $G --ip-permissions 'IpProtocol=tcp,FromPort=-1,ToPort=-1,IpRanges=[{CidrIp=10.1.0.0/16}]'
aws ec2 authorize-security-group-ingress --group-id $G --ip-permissions '[{"IpProtocol":" tcp","FromPort":1016,"ToPort":1016,"IpRanges":[{"CidrIp":"10.16.0.0/16"}]}]'
aws ec2 authorize-security-group-ingress --group-id $G --ip-permissions '[{"IpProtocol":"tcp","FromPort":92,"ToPort":92,"Ipv6Ranges":[{"CidrIpv6":"::ffff:10.0.0.0/104"}]}]'
# rejected by the emulator, accepted by AWS
aws ec2 authorize-security-group-ingress --group-id $G --ip-permissions 'IpProtocol=-1,FromPort=80,ToPort=79,IpRanges=[{CidrIp=10.3.0.0/16}]'
aws ec2 authorize-security-group-ingress --group-id $G --ip-permissions 'IpProtocol=50,FromPort=80,ToPort=79,IpRanges=[{CidrIp=10.4.0.0/16}]'
aws ec2 authorize-security-group-ingress --group-id $G --ip-permissions 'IpProtocol=50,FromPort=22,IpRanges=[{CidrIp=10.6.0.0/16}]'
aws ec2 authorize-security-group-ingress --group-id $G --ip-permissions '[{"IpProtocol":"icmpv6","FromPort":128,"ToPort":0,"Ipv6Ranges":[{"CidrIpv6":"2001:db8::/32"}]}]'
# different error
aws ec2 create-security-group --group-name Default --description d --vpc-id $V
aws ec2 authorize-security-group-ingress --group-id $G --ip-permissions 'IpProtocol=icmp,FromPort=-1,ToPort=0,IpRanges=[{CidrIp=10.5.0.0/16}]'
aws ec2 authorize-security-group-ingress --group-id $G --ip-permissions 'IpProtocol=tcp,FromPort=95,ToPort=95,IpRanges=[{CidrIp=10.9.0.0/16},{CidrIp=10.9.0.0/16}]'
```

## Emulator version

```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Related

#46 (RevokeSecurityGroupEgress compares ports for `-1` rules) is the revoke side of the same root cause as the `IpProtocol=-1` / `50` row: AWS ignores the port range for protocols that have no ports. That issue does not cover Authorize rejecting an inverted range for those protocols, nor the one-port row, the tcp/udp `-1` port, ICMPv6 or name-validation rows here.

## Impact and workaround

We use the emulator as a first-pass oracle to screen EC2 security group validation rules before confirming them on AWS. Each difference either hides a real AWS rejection or reports one AWS does not make; the ICMPv6 row in particular rejects an ordinary ICMPv6 echo-request rule. Workaround: we confirm these cases on AWS directly.
