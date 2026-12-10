// emulator-sweep の ELBv2 マッパー（scripts/emulator/elbv2.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  actionsView, attributeMismatches, attributeValueVariants, BENCH_SG, BENCH_SUBNETS, BENCH_VPC, elbv2, harvestAttributes, LB, LISTENER,
  order, primaryType, RULE, Step, TG, toApiInput, TOKEN,
} from '../scripts/emulator/elbv2';
import { MapperError } from '../scripts/emulator/family';

const stepOf = (steps: Step[], id: string) => steps.find((s) => s.id === id)!;
const tg = (props: Record<string, unknown> = { Protocol: 'HTTP', Port: 80, VpcId: BENCH_VPC, TargetType: 'ip' }) => ({ Type: TG, Properties: props });
const lb = (props: Record<string, unknown> = { Type: 'application', Subnets: [BENCH_SUBNETS[0], BENCH_SUBNETS[1]], SecurityGroups: [BENCH_SG] }) => ({ Type: LB, Properties: props });
const listener = (props: Record<string, unknown> = {}) => ({
  Type: LISTENER,
  Properties: { LoadBalancerArn: { Ref: 'LB' }, Protocol: 'HTTP', Port: 80, DefaultActions: [{ Type: 'forward', TargetGroupArn: { Ref: 'TG' } }], ...props },
});

describe('emulator-sweep ELBv2 mapper', () => {
  test('resources are created in dependency order; the bench default VPC literals become stand-in tokens', () => {
    const t = {
      Resources: {
        Rule: {
          Type: RULE,
          Properties: { ListenerArn: { Ref: 'L' }, Priority: '10', Conditions: [{ Field: 'path-pattern', Values: ['/a'] }], Actions: [{ Type: 'forward', TargetGroupArn: { Ref: 'TG' } }] },
        },
        L: listener(),
        LB: lb(),
        TG: tg(),
      },
    };
    expect(order(t.Resources)).toEqual(['LB', 'TG', 'L', 'Rule']);
    const steps = toApiInput(t);
    expect(stepOf(steps, 'LB').input).toEqual({
      Name: TOKEN.name('LB'), Type: 'application', Subnets: [TOKEN.subnet(BENCH_SUBNETS[0]), TOKEN.subnet(BENCH_SUBNETS[1])], SecurityGroups: [TOKEN.sg(BENCH_SG)],
    });
    expect(stepOf(steps, 'TG').input).toEqual({ Name: TOKEN.name('TG'), Protocol: 'HTTP', Port: 80, VpcId: TOKEN.vpc, TargetType: 'ip' });
    expect(stepOf(steps, 'Rule').input.Priority).toBe(10);
    expect(steps.every((s) => s.judged)).toBe(true);
  });

  test('attribute lists go to Modify*Attributes as strings; SessionTimeout and booleans are converted', () => {
    const steps = toApiInput({
      Resources: {
        LB: lb({ Type: 'application', Subnets: ['subnet-0123456789abcdef0'], LoadBalancerAttributes: [{ Key: 'idle_timeout.timeout_seconds', Value: 60 }] }),
        TG: tg({ Protocol: 'HTTP', Port: 80, VpcId: 'vpc-12345678', TargetGroupAttributes: [{ Key: 'stickiness.enabled', Value: 'true' }], Targets: [{ Id: '10.0.0.1', Port: '80' }] }),
        L: listener({
          ListenerAttributes: [{ Key: 'routing.http.response.server.enabled', Value: 'false' }],
          DefaultActions: [{
            Type: 'authenticate-cognito',
            Order: '1',
            AuthenticateCognitoConfig: { UserPoolArn: 'arn', UserPoolClientId: 'c', UserPoolDomain: 'd', SessionTimeout: '3600' },
          }],
          MutualAuthentication: { Mode: 'verify', IgnoreClientCertificateExpiry: 'true' },
        }),
      },
    });
    expect(stepOf(steps, 'LB')).toMatchObject({ input: { Subnets: ['subnet-0123456789abcdef0'] }, attributes: [{ Key: 'idle_timeout.timeout_seconds', Value: '60' }] });
    expect(stepOf(steps, 'TG')).toMatchObject({ input: { VpcId: 'vpc-12345678' }, attributes: [{ Key: 'stickiness.enabled', Value: 'true' }], targets: [{ Id: '10.0.0.1', Port: 80 }] });
    const l = stepOf(steps, 'L');
    expect(l.input.DefaultActions[0]).toEqual({ Type: 'authenticate-cognito', Order: 1, AuthenticateCognitoConfig: { UserPoolArn: 'arn', UserPoolClientId: 'c', UserPoolDomain: 'd', SessionTimeout: 3600 } });
    expect(l.input.MutualAuthentication).toEqual({ Mode: 'verify', IgnoreClientCertificateExpiry: true });
    expect(l.attributes).toEqual([{ Key: 'routing.http.response.server.enabled', Value: 'false' }]);
    expect(l.input.ListenerAttributes).toBeUndefined();
  });

  test('EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic becomes SetSecurityGroups with the template security groups', () => {
    const s = stepOf(toApiInput({ Resources: { LB: lb({ Type: 'network', Subnets: [BENCH_SUBNETS[0]], EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic: 'on' }) } }), 'LB');
    expect(s.setSecurityGroups).toEqual({ LoadBalancerArn: TOKEN.ref('LB'), SecurityGroups: [], EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic: 'on' });
    expect(s.input.EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic).toBeUndefined();
  });

  test('the bench certificate parameter becomes the imported certificate; AZ selection, Sub and GetAtt become tokens', () => {
    const steps = toApiInput({
      Resources: {
        Vpc: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        Sn: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'Vpc' }, CidrBlock: '10.0.0.0/24', AvailabilityZone: { 'Fn::Select': [1, { 'Fn::GetAZs': '' }] } } },
        Eip: { Type: 'AWS::EC2::EIP', Properties: { Domain: 'vpc' } },
        LB: lb({ Type: 'network', SubnetMappings: [{ SubnetId: { Ref: 'Sn' }, AllocationId: { 'Fn::GetAtt': ['Eip', 'AllocationId'] } }] }),
        TG: tg(),
        L: listener({ Protocol: 'HTTPS', Port: 443, Certificates: [{ CertificateArn: '{{resolve:ssm:/cdkpf/fixtures/acm/wildcard-appnao-com}}' }] }),
        C: { Type: `${'AWS::ElasticLoadBalancingV2::'}ListenerCertificate`, Properties: { ListenerArn: { Ref: 'L' }, Certificates: [{ CertificateArn: { 'Fn::Sub': 'arn:aws:acm:${AWS::Region}:${AWS::AccountId}:certificate/x' } }] } },
      },
    });
    expect(stepOf(steps, 'Sn')).toMatchObject({ judged: false, input: { VpcId: TOKEN.ref('Vpc'), AvailabilityZone: `${TOKEN.region}b` } });
    expect(stepOf(steps, 'LB').input.SubnetMappings).toEqual([{ SubnetId: TOKEN.ref('Sn'), AllocationId: TOKEN.att('Eip', 'AllocationId') }]);
    expect(stepOf(steps, 'L').input.Certificates).toEqual([{ CertificateArn: TOKEN.cert }]);
    expect(stepOf(steps, 'C').input.Certificates).toEqual([{ CertificateArn: `arn:aws:acm:${TOKEN.region}:${TOKEN.account}:certificate/x` }]);
  });

  test('unknown fields, unmapped intrinsics, resources and template sections are errors, never dropped', () => {
    const base = { LB: lb(), TG: tg() };
    expect(() => toApiInput({ Resources: { ...base, TG: tg({ Protocol: 'HTTP', Foo: 1 }) } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { ...base, L: listener({ DefaultActions: [{ Type: 'forward', Extra: 1 }] }) } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { ...base, L: listener({ Port: { 'Fn::Join': ['', ['80']] } }) } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { ...base, L: listener({ Port: 'eighty' }) } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { ...base, L: listener({ LoadBalancerArn: { Ref: 'Nope' } }) } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { ...base, L: listener({ Certificates: [{ CertificateArn: '{{resolve:ssm:/cdkpf/fixtures/xregion/acm}}' }] }) } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { ...base, TS: { Type: 'AWS::ElasticLoadBalancingV2::TrustStore', Properties: {} } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { ...base, LB: lb({ Type: 'application', MinimumLoadBalancerCapacity: { CapacityUnits: 100 } }) } })).toThrow(MapperError);
    expect(() => toApiInput({ Parameters: {}, Resources: base })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { Vpc: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } } } })).toThrow(MapperError);
  });

  test('round-trip helpers: attributes compare the last value per key; actions are compared in Order', () => {
    expect(attributeMismatches([{ Key: 'a', Value: '1' }, { Key: 'a', Value: '2' }], [{ Key: 'a', Value: '2' }], 'X')).toEqual([]);
    expect(attributeMismatches([{ Key: 'a', Value: '1' }], [{ Key: 'a', Value: '2' }], 'X')).toHaveLength(1);
    expect(attributeMismatches([{ Key: 'b', Value: '1' }], [], 'X')).toHaveLength(1);
    expect(actionsView([{ Type: 'forward', Order: 2 }, { Type: 'authenticate-oidc', Order: 1 }]).map((x: any) => x.Type)).toEqual(['authenticate-oidc', 'forward']);
  });

  test('selects only ELBv2 rules and picks the primary type from the rule id', () => {
    expect(elbv2.selectRules(['pf-elbv2-tg-name', 'pf-elb-x', 'pf-ec2-sg-port-range'])).toEqual(['pf-elbv2-tg-name']);
    expect(primaryType('pf-elbv2-tg-slow-start-range')).toBe(TG);
    expect(primaryType('pf-elbv2-lb-name')).toBe(LB);
    expect(primaryType('pf-elbv2-rule-source-ip-cidr')).toBe(RULE);
    expect(primaryType('pf-elbv2-action-redirect-status-code')).toBe(LISTENER);
  });

  test('attribute values are varied around their boundaries', () => {
    expect(attributeValueVariants('30')).toEqual(expect.arrayContaining(['29', '31', '0', '-1', '']));
    expect(attributeValueVariants('true')).toEqual(expect.arrayContaining(['TRUE', '1', 'false']));
    const h = harvestAttributes();
    expect(h[TG].some((a) => a.Key === 'slow_start.duration_seconds' && a.Value === '901')).toBe(true);
    expect(h[LB].some((a) => a.Key === 'idle_timeout.timeout_seconds')).toBe(true);
  });

  test('every target fixture maps (or is declared not applicable / needs a trust store or bucket), and the mutants cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'elbv2');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-elbv2-'));
    expect(ids.length).toBeGreaterThanOrEqual(150);
    const seen: Step[][] = [];
    let unmapped = 0;
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      if (elbv2.notApplicable?.[id]) continue;
      try {
        for (const k of ['pass', 'fail']) toApiInput(read(k));
      } catch (e) {
        if (!(e instanceof MapperError) || !/TrustStore|AWS::S3::/.test(e.message)) throw e;
        unmapped++;
        continue;
      }
      for (const [, t] of elbv2.mutants(id, read('pass'), read('fail'))) {
        try { seen.push(toApiInput(t)); } catch (e) { if (!(e instanceof MapperError)) throw e; }
      }
    }
    expect(unmapped).toBeLessThanOrEqual(4);
    const has = (type: string, pred: (s: Step) => boolean) => seen.some((steps) => steps.some((s) => s.type === type && pred(s)));
    expect(has(TG, (s) => !!s.attributes?.some((a) => a.Key === 'slow_start.duration_seconds' && a.Value === '29'))).toBe(true);
    expect(has(LB, (s) => s.input.Type === 'gateway')).toBe(true);
    expect(has(LB, (s) => s.input.IpAddressType === 'dualstack-without-public-ipv4')).toBe(true);
    expect(has(LISTENER, (s) => s.input.DefaultActions?.some((x: any) => x.RedirectConfig?.Port === '65536'))).toBe(true);
    expect(has(LISTENER, (s) => s.input.DefaultActions?.some((x: any) => x.ForwardConfig?.TargetGroups?.[0]?.Weight === 1000))).toBe(true);
    expect(has(RULE, (s) => s.input.Conditions?.some((c: any) => c.SourceIpConfig?.Values?.[0] === '10.0.0.1'))).toBe(true);
    expect(seen.some((steps) => steps.filter((s) => s.type === RULE).length >= 2)).toBe(true);
    expect(seen.some((steps) => steps.filter((s) => s.type === LB).length >= 2)).toBe(true);
  });
});
