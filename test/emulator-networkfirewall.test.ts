// emulator-sweep の Network Firewall マッパー（scripts/emulator/networkfirewall.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  acmStandIn, attToken, mapResource, nameToken, networkfirewall, replaceTokens, roundTripView, suricataVariants, toApiInput,
} from '../scripts/emulator/networkfirewall';

const RG = 'AWS::NetworkFirewall::RuleGroup';
const FP = 'AWS::NetworkFirewall::FirewallPolicy';
const stackName = { 'Fn::Join': ['-', ['n', { 'Fn::Select': [2, { 'Fn::Split': ['/', { Ref: 'AWS::StackId' }] }] }]] };
const statefulRg = {
  Type: RG,
  Properties: {
    RuleGroupName: stackName,
    Type: 'STATEFUL',
    Capacity: 100,
    RuleGroup: { RulesSource: { RulesString: 'pass tcp any any -> any any (msg:"a"; sid:1;)' }, StatefulRuleOptions: { RuleOrder: 'STRICT_ORDER' } },
  },
};

describe('emulator-sweep Network Firewall mapper', () => {
  test('rule group properties keep their CloudFormation names; the name becomes a per-call token', () => {
    const c = mapResource(RG, statefulRg.Properties, 'G');
    expect(c.kind).toBe('rg');
    expect(c.input).toEqual({
      RuleGroupName: nameToken('G'),
      Type: 'STATEFUL',
      Capacity: 100,
      RuleGroup: statefulRg.Properties.RuleGroup,
    });
  });

  test('stateless rules, custom actions, variables and reference sets map one to one', () => {
    const rg = {
      RulesSource: {
        StatelessRulesAndCustomActions: {
          StatelessRules: [{ Priority: 1, RuleDefinition: { Actions: ['aws:pass', 'ca'], MatchAttributes: { Sources: [{ AddressDefinition: '10.0.0.0/16' }], Protocols: [6], TCPFlags: [{ Flags: ['SYN'], Masks: ['SYN', 'ACK'] }], SourcePorts: [{ FromPort: 1, ToPort: 2 }] } } }],
          CustomActions: [{ ActionName: 'ca', ActionDefinition: { PublishMetricAction: { Dimensions: [{ Value: 'v' }] } } }],
        },
      },
      RuleVariables: { IPSets: { HOME_NET: { Definition: ['10.0.0.0/16'] } }, PortSets: { P: { Definition: ['80'] } } },
    };
    expect(mapResource(RG, { RuleGroupName: 'x', Type: 'STATELESS', Capacity: '10', RuleGroup: rg, Tags: [{ Key: 'k', Value: 'v' }] }, 'R').input)
      .toEqual({ RuleGroupName: nameToken('R'), Type: 'STATELESS', Capacity: 10, RuleGroup: rg, Tags: [{ Key: 'k', Value: 'v' }] });
  });

  test('references become tokens, the policy is created after its rule groups, prefix lists first', () => {
    const t = {
      Resources: {
        A: { Type: FP, Properties: { FirewallPolicyName: stackName, FirewallPolicy: { StatelessDefaultActions: ['aws:forward_to_sfe'], StatelessFragmentDefaultActions: ['aws:forward_to_sfe'], StatefulRuleGroupReferences: [{ ResourceArn: { 'Fn::GetAtt': ['G', 'RuleGroupArn'] }, Priority: 1 }, { ResourceArn: { Ref: 'G' } }] } } },
        G: { ...statefulRg, Properties: { ...statefulRg.Properties, RuleGroup: { ...statefulRg.Properties.RuleGroup, ReferenceSets: { IPSetReferences: { r: { ReferenceArn: { 'Fn::GetAtt': ['PL', 'Arn'] } } } } } } },
        PL: { Type: 'AWS::EC2::PrefixList', Properties: { PrefixListName: 'pl', AddressFamily: 'IPv4', MaxEntries: 1, Entries: [{ Cidr: '10.0.0.0/16' }] } },
      },
    };
    const calls = toApiInput(t);
    expect(calls.map((c) => c.logicalId)).toEqual(['PL', 'G', 'A']);
    expect(calls[0].input).toEqual({ PrefixListName: 'pl', AddressFamily: 'IPv4', MaxEntries: 1, Entries: [{ Cidr: '10.0.0.0/16' }] });
    const refs = (calls[2].input.FirewallPolicy as any).StatefulRuleGroupReferences;
    expect(refs[0].ResourceArn).toBe(attToken('G', 'RuleGroupArn'));
    expect(refs[1].ResourceArn).toBe(attToken('G', 'RuleGroupArn'));
    expect((calls[1].input.RuleGroup as any).ReferenceSets.IPSetReferences.r.ReferenceArn).toBe(attToken('PL', 'Arn'));
    const sent = replaceTokens(calls[2].input, { G: { RuleGroupArn: 'arn:g' } }, { [nameToken('A')]: 'cdkpf-A-1' });
    expect(sent.FirewallPolicyName).toBe('cdkpf-A-1');
    expect((sent.FirewallPolicy as any).StatefulRuleGroupReferences[0].ResourceArn).toBe('arn:g');
  });

  test('pseudo parameters in Fn::Sub and the bench certificate reference are resolved', () => {
    const c = mapResource(FP, { FirewallPolicy: { StatelessDefaultActions: ['aws:pass'], StatelessFragmentDefaultActions: ['aws:pass'], StatefulRuleGroupReferences: [{ ResourceArn: { 'Fn::Sub': 'arn:aws:network-firewall:${AWS::Region}:aws-managed:stateful-rulegroup/X' } }] } }, 'P');
    expect((c.input.FirewallPolicy as any).StatefulRuleGroupReferences[0].ResourceArn).toBe('arn:aws:network-firewall:us-east-1:aws-managed:stateful-rulegroup/X');
    const tls = mapResource('AWS::NetworkFirewall::TLSInspectionConfiguration', { TLSInspectionConfigurationName: 'n', TLSInspectionConfiguration: { ServerCertificateConfigurations: [{ ServerCertificates: [{ ResourceArn: '{{resolve:ssm:/cdkpf/fixtures/acm/wildcard}}' }] }] } }, 'T');
    expect((tls.input.TLSInspectionConfiguration as any).ServerCertificateConfigurations[0].ServerCertificates[0].ResourceArn).toBe(acmStandIn('wildcard'));
    expect(acmStandIn('wildcard')).toMatch(/^arn:aws:acm:us-east-1:000000000000:certificate\/[0-9a-f-]{36}$/);
  });

  test('unknown fields, API-only fields, other types and unresolvable references are errors, never dropped', () => {
    expect(() => mapResource(RG, { ...statefulRg.Properties, Foo: 1 }, 'G')).toThrow(MapperError);
    expect(() => mapResource(RG, { ...statefulRg.Properties, RuleGroup: { RulesSource: { RulesString: 'x', Extra: 1 } } }, 'G')).toThrow(MapperError);
    expect(() => mapResource(RG, { ...statefulRg.Properties, DryRun: true }, 'G')).toThrow(MapperError);
    expect(() => mapResource(RG, { ...statefulRg.Properties, Rules: 'x' }, 'G')).toThrow(MapperError);
    expect(() => mapResource(FP, { FirewallPolicy: { StatelessDefaultActions: 'aws:pass' } }, 'P')).toThrow(MapperError);
    expect(() => mapResource('AWS::NetworkFirewall::ContainerAssociation', {}, 'C')).toThrow(MapperError);
    expect(() => mapResource(FP, { FirewallPolicy: { StatefulRuleGroupReferences: [{ ResourceArn: { Ref: 'Nope' } }] } }, 'P')).toThrow(MapperError);
    expect(() => mapResource(RG, { ...statefulRg.Properties, Capacity: { 'Fn::If': ['C', 1, 2] } }, 'G')).toThrow(MapperError);
    expect(() => mapResource('AWS::EC2::PrefixList', { PrefixListName: 'p', Foo: 1 }, 'PL')).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { PL: { Type: 'AWS::EC2::PrefixList', Properties: {} } } })).toThrow(MapperError);
  });

  test('round trip view splits the body from the top-level fields as Describe returns them', () => {
    const c = mapResource(RG, { ...statefulRg.Properties, Description: 'd' }, 'G');
    expect(roundTripView('rg', c.input)).toEqual({
      RuleGroup: statefulRg.Properties.RuleGroup,
      RuleGroupResponse: { Type: 'STATEFUL', Capacity: 100, Description: 'd' },
    });
  });

  test('Suricata variants change one thing per line', () => {
    const v = suricataVariants('pass tcp any any -> any any (msg:"a"; sid:1;)');
    expect(v).toContain('pass tcp any any -> any any (msg:"a";)');
    expect(v).toContain('pass tcp any any -> any any (msg:"a"; sid:1; gid:1;)');
    expect(v).toContain('reject tcp any any -> any any (msg:"a"; sid:1;)');
    expect(v).toContain('pass udp any any -> any any (msg:"a"; sid:1;)');
    expect(v).toContain('pass tcp any any -> any any (msg:"a"; sid:1;)\npass tcp any any -> any any (msg:"a"; sid:1;)');
    expect(v).not.toContain('pass tcp any any -> any any (msg:"a"; sid:1;)');
  });

  test('selects only Network Firewall rules', () => {
    expect(networkfirewall.selectRules(['pf-networkfirewall-rulegroup-capacity-max', 'pf-efs-x', 'pf-networkfirewall-tls-ca-max-one']))
      .toEqual(['pf-networkfirewall-rulegroup-capacity-max', 'pf-networkfirewall-tls-ca-max-one']);
  });

  test('every pass and fail template maps (except the container association), and mutants cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'networkfirewall');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-networkfirewall-'));
    expect(ids.length).toBeGreaterThanOrEqual(50);
    const seen: any[] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      if (networkfirewall.notApplicable?.[id] !== undefined) {
        expect(() => networkfirewall.toApiInput(read('pass'))).toThrow(MapperError);
        continue;
      }
      for (const k of ['pass', 'fail']) expect(() => networkfirewall.toApiInput(read(k))).not.toThrow();
      for (const [, t] of networkfirewall.mutants(id, read('pass'), read('fail'))) {
        try { seen.push(networkfirewall.toApiInput(t)); } catch (e) { expect(e).toBeInstanceOf(MapperError); }
      }
    }
    const inputs = seen.flat().map((c: any) => c.input);
    const has = (pred: (i: any) => boolean) => inputs.some(pred);
    const acts = (i: any): string[] => i.RuleGroup?.RulesSource?.StatelessRulesAndCustomActions?.StatelessRules?.[0]?.RuleDefinition?.Actions ?? [];
    expect(has((i) => i.RuleGroupName !== undefined && i.RuleGroup === undefined)).toBe(true);
    expect(has((i) => i.Type === 'stateful')).toBe(true);
    expect(has((i) => acts(i).length === 2 && acts(i)[0] === acts(i)[1])).toBe(true);
    expect(has((i) => i.FirewallPolicy?.StatefulDefaultActions?.includes('aws:pass'))).toBe(true);
    expect(has((i) => i.FirewallPolicy?.StatelessDefaultActions?.includes('aws:alert_strict'))).toBe(true);
    expect(has((i) => /gid:1;/.test(i.RuleGroup?.RulesSource?.RulesString ?? ''))).toBe(true);
    expect(has((i) => i.Capacity === 30001)).toBe(true);
    expect(has((i) => i.Tags?.some((t: any) => t.Key === 'aws:x'))).toBe(true);
  });
});
