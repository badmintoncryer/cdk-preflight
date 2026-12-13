// emulator-sweep の Route 53 Resolver マッパー（scripts/emulator/route53resolver.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  ipv6Subnet, mapResolver, replaceTokens, roundTripView, route53resolver, STACK_TOKEN, toApiInput, TOKEN,
} from '../scripts/emulator/route53resolver';

const NS = 'AWS::Route53Resolver::';

describe('emulator-sweep Route 53 Resolver mapper', () => {
  test('names are the CloudFormation names, booleans and numbers are typed', () => {
    expect(mapResolver(`${NS}ResolverEndpoint`, 'E', {
      Direction: 'INBOUND', SecurityGroupIds: ['sg-1'], IpAddresses: [{ SubnetId: 's-1', Ip: '10.0.0.5' }], Protocols: ['Do53'], Dns64Enabled: 'true',
    }).input).toEqual({ Direction: 'INBOUND', SecurityGroupIds: ['sg-1'], IpAddresses: [{ SubnetId: 's-1', Ip: '10.0.0.5' }], Protocols: ['Do53'], Dns64Enabled: true });
    // TargetIps の Port は CloudFormation では文字列
    expect(mapResolver(`${NS}ResolverRule`, 'R', { RuleType: 'FORWARD', DomainName: 'a.com', TargetIps: [{ Ip: '10.0.0.1', Port: '53' }] }).input)
      .toEqual({ RuleType: 'FORWARD', DomainName: 'a.com', TargetIps: [{ Ip: '10.0.0.1', Port: 53 }] });
  });

  test('firewall rules, domains and DNSSEC become their own calls; API-required names are generated', () => {
    const g = mapResolver(`${NS}FirewallRuleGroup`, 'Rg', { Name: 'g', FirewallRules: [{ Priority: 101, Action: 'ALERT', FirewallDomainListId: 'd-1' }] });
    expect(g.input).toEqual({ Name: 'g' });
    expect(g.rules).toEqual([{ Priority: 101, Action: 'ALERT', FirewallDomainListId: 'd-1', Name: `${TOKEN.name('Rg')}-0` }]);
    const d = mapResolver(`${NS}FirewallDomainList`, 'Dl', { Domains: ['a.com'], DomainFileUrl: 's3://b/k' });
    expect(d.input).toEqual({ Name: TOKEN.name('Dl') });
    expect(d.domains).toEqual(['a.com']);
    expect(d.domainFileUrl).toBe('s3://b/k');
    expect(mapResolver(`${NS}FirewallDomainList`, 'Dl', { Name: 'n', Domains: [] }).domains).toBeUndefined();
    expect(mapResolver(`${NS}ResolverDNSSECConfig`, 'D', { ResourceId: 'vpc-1' }).input).toEqual({ ResourceId: 'vpc-1', Validation: 'ENABLE' });
    expect(mapResolver(`${NS}FirewallRuleGroupAssociation`, 'A', { FirewallRuleGroupId: 'g', VpcId: 'v', Priority: 101 }).input)
      .toEqual({ FirewallRuleGroupId: 'g', VpcId: 'v', Priority: 101, Name: TOKEN.name('A') });
  });

  test('unknown fields, read-only fields and API-only fields are errors, never dropped', () => {
    expect(() => mapResolver(`${NS}ResolverEndpoint`, 'E', { Direction: 'INBOUND', Foo: 1 })).toThrow(MapperError);
    expect(() => mapResolver(`${NS}ResolverEndpoint`, 'E', { Direction: 'INBOUND', CreatorRequestId: 'x' })).toThrow(MapperError);
    expect(() => mapResolver(`${NS}FirewallRuleGroup`, 'G', { FirewallRules: [{ Priority: 1, Action: 'ALLOW', Name: 'x' }] })).toThrow(MapperError);
    expect(() => mapResolver(`${NS}FirewallRuleGroup`, 'G', { FirewallRules: [{ Priority: 1, Action: 'ALLOW', Status: 'x' }] })).toThrow(MapperError);
    expect(() => mapResolver(`${NS}ResolverDNSSECConfig`, 'D', { ResourceId: 'v', Validation: 'ENABLE' })).toThrow(MapperError);
    expect(() => mapResolver(`${NS}ResolverRule`, 'R', { TargetIps: [{ Ip: '1.1.1.1', Port: 'x' }] })).toThrow(MapperError);
    expect(() => mapResolver(`${NS}ResolverConfig`, 'C', {})).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { V: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { R: { Type: `${NS}ResolverRule`, Properties: {}, Condition: 'C' } } })).toThrow(MapperError);
  });

  test('references become tokens, prerequisites come first, AZs and the stack id resolve', () => {
    const { steps } = toApiInput({
      Resources: {
        Rule: { Type: `${NS}ResolverRule`, Properties: { RuleType: 'FORWARD', DomainName: 'a.com', ResolverEndpointId: { 'Fn::GetAtt': ['Ep', 'ResolverEndpointId'] }, TargetIps: [{ Ip: '10.0.0.1' }] } },
        Ep: { Type: `${NS}ResolverEndpoint`, Properties: { Direction: 'OUTBOUND', SecurityGroupIds: [{ Ref: 'Sg' }], IpAddresses: [{ SubnetId: { Ref: 'Sn' } }] } },
        Sg: { Type: 'AWS::EC2::SecurityGroup', Properties: { GroupDescription: 'd', VpcId: { Ref: 'Vpc' } } },
        Sn: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'Vpc' }, CidrBlock: '10.0.0.0/24', AvailabilityZone: { 'Fn::Select': [1, { 'Fn::GetAZs': '' }] } } },
        Vpc: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        Lg: { Type: 'AWS::Logs::LogGroup', Properties: { LogGroupName: { 'Fn::Join': ['', ['/x/', { 'Fn::Select': [2, { 'Fn::Split': ['/', { Ref: 'AWS::StackId' }] }] }]] } } },
        Q: { Type: `${NS}ResolverQueryLoggingConfig`, Properties: { DestinationArn: { 'Fn::GetAtt': ['Lg', 'Arn'] } } },
      },
    });
    expect(steps.map((s) => s.id)).toEqual(['Vpc', 'Sn', 'Sg', 'Lg', 'Q', 'Ep', 'Rule']);
    expect(steps[1].input.AvailabilityZone).toBe('us-east-1b');
    expect(steps[3].input.logGroupName).toBe(`/x/${STACK_TOKEN}`);
    expect(steps[4].input).toEqual({ DestinationArn: TOKEN.att('Lg', 'Arn'), Name: TOKEN.name('Q') });
    expect(steps[5].input.IpAddresses).toEqual([{ SubnetId: TOKEN.ref('Sn') }]);
    expect(steps[6].input.ResolverEndpointId).toBe(TOKEN.att('Ep', 'ResolverEndpointId'));
    expect(() => toApiInput({ Resources: { R: { Type: `${NS}ResolverRule`, Properties: { ResolverEndpointId: { Ref: 'Missing' } } } } })).toThrow(MapperError);
  });

  test('tokens are replaced with what the call created; IPv6 /64 subnets are cut from the VPC block', () => {
    const s = { a: TOKEN.ref('V'), b: `${TOKEN.name('G')}-0`, c: `/x/${STACK_TOKEN}`, d: TOKEN.cidr6('V', 1, 64) };
    expect(replaceTokens(s, { [TOKEN.ref('V')]: 'vpc-1', [TOKEN.att('V', 'Ipv6CidrBlock')]: '2600:1f18:1:100::/56' }, { [TOKEN.name('G')]: 'g' }, 'u'))
      .toEqual({ a: 'vpc-1', b: 'g-0', c: '/x/u', d: '2600:1f18:1:101:0:0:0:0/64' });
    expect(() => replaceTokens({ a: TOKEN.ref('X') }, {}, {}, 'u')).toThrow(MapperError);
    expect(ipv6Subnet('2600:1f18:1:100::/56', 0, 64)).toBe('2600:1f18:1:100:0:0:0:0/64');
  });

  test('round trip view drops what Get does not echo', () => {
    expect(roundTripView('endpoint', { Direction: 'INBOUND', IpAddresses: [], SecurityGroupIds: [], Protocols: [], Tags: [] })).toEqual({ Direction: 'INBOUND' });
    expect(roundTripView('rule', { RuleType: 'FORWARD', DomainName: 'a.com', DelegationRecord: 'b.com.' })).toEqual({ RuleType: 'FORWARD', DomainName: 'a.com.', DelegationRecord: 'b.com.' });
    expect(roundTripView('qlc', { Name: 'n', DestinationArn: 'arn:aws:logs:us-east-1:1:log-group:/a:*' })).toEqual({ Name: 'n', DestinationArn: 'arn:aws:logs:us-east-1:1:log-group:/a' });
  });

  test('selects every Route 53 Resolver rule', () => {
    expect(route53resolver.selectRules(['pf-route53resolver-rule-ruletype-enum', 'pf-route53-x'])).toEqual(['pf-route53resolver-rule-ruletype-enum']);
  });

  test('every template of the Route 53 Resolver rules maps, and mutants start with the base pass', () => {
    const root = path.join(__dirname, '..', 'rules', 'route53resolver');
    for (const id of fs.readdirSync(root).filter((x) => x.startsWith('pf-route53resolver-'))) {
      const dir = path.join(root, id, 'templates');
      for (const f of fs.readdirSync(dir)) expect(() => toApiInput(JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')))).not.toThrow();
      const pass = JSON.parse(fs.readFileSync(path.join(dir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(dir, 'fail.template.json'), 'utf8'));
      const ms = [...route53resolver.mutants(id, pass, fail)];
      expect(ms[0][0]).toBe('base-pass');
      expect(ms.length).toBeGreaterThan(2);
    }
  });
});
