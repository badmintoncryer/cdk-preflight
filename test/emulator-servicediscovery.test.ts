// emulator-sweep の Cloud Map マッパー（scripts/emulator/servicediscovery.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  arnToken, genToken, idToken, mapResource, replaceTokens, roundTripView, servicediscovery, standIn, toApiInput, VPC_TOKEN, zoneToken,
} from '../scripts/emulator/servicediscovery';

const NS = 'AWS::ServiceDiscovery::';

describe('emulator-sweep Cloud Map mapper', () => {
  test('names are the CloudFormation names, numbers are typed, tags stay a Key/Value list', () => {
    expect(mapResource(`${NS}PrivateDnsNamespace`, {
      Name: 'a.local', Vpc: 'vpc-1', Description: 'd', Properties: { DnsProperties: { SOA: { TTL: '60' } } }, Tags: [{ Key: 'k', Value: 'v' }],
    }, 'Ns').input).toEqual({ Name: 'a.local', Vpc: 'vpc-1', Description: 'd', Properties: { DnsProperties: { SOA: { TTL: 60 } } }, Tags: [{ Key: 'k', Value: 'v' }] });
    expect(mapResource(`${NS}Service`, {
      Name: 'svc',
      NamespaceId: 'ns-1',
      Type: 'HTTP',
      DnsConfig: { RoutingPolicy: 'WEIGHTED', DnsRecords: [{ Type: 'CNAME', TTL: 60 }] },
      HealthCheckConfig: { Type: 'HTTP', ResourcePath: '/', FailureThreshold: 1 },
      HealthCheckCustomConfig: { FailureThreshold: 1 },
    }, 'Svc').input).toEqual({
      Name: 'svc',
      NamespaceId: 'ns-1',
      Type: 'HTTP',
      DnsConfig: { RoutingPolicy: 'WEIGHTED', DnsRecords: [{ Type: 'CNAME', TTL: 60 }] },
      HealthCheckConfig: { Type: 'HTTP', ResourcePath: '/', FailureThreshold: 1 },
      HealthCheckCustomConfig: { FailureThreshold: 1 },
    });
  });

  test('InstanceAttributes become Attributes, ServiceAttributes a separate call, omitted names are generated', () => {
    expect(mapResource(`${NS}Instance`, { ServiceId: 'srv-1', InstanceAttributes: { AWS_INSTANCE_IPV4: '10.0.0.1' } }, 'Inst').input)
      .toEqual({ ServiceId: 'srv-1', InstanceId: genToken('Inst'), Attributes: { AWS_INSTANCE_IPV4: '10.0.0.1' } });
    const s = mapResource(`${NS}Service`, { NamespaceId: 'ns-1', ServiceAttributes: { k: 'v' } }, 'Svc');
    expect(s.input).toEqual({ NamespaceId: 'ns-1', Name: genToken('Svc') });
    expect(s.attributes).toEqual({ k: 'v' });
    // 空の ServiceAttributes は CloudFormation が送らない（実機で CREATE_COMPLETE）
    expect(mapResource(`${NS}Service`, { NamespaceId: 'ns-1', ServiceAttributes: {} }, 'Svc').attributes).toBeUndefined();
  });

  test('unknown fields, API spellings and non-string attribute values are errors, never dropped', () => {
    expect(() => mapResource(`${NS}HttpNamespace`, { Name: 'n', Foo: 1 }, 'N')).toThrow(MapperError);
    expect(() => mapResource(`${NS}HttpNamespace`, { Name: 'n', CreatorRequestId: 'x' }, 'N')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Instance`, { ServiceId: 's', Attributes: { a: 'b' } }, 'I')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Instance`, { ServiceId: 's', InstanceAttributes: { AWS_INSTANCE_PORT: 80 } }, 'I')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Service`, { Name: 's', DnsConfig: { DnsRecords: [{ Type: 'A', TTL: 60, Weight: 1 }] } }, 'S')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Service`, { Name: 's', DnsConfig: { DnsRecords: [{ Type: 'A', TTL: 'x' }] } }, 'S')).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { N: { Type: `${NS}HttpNamespace`, Properties: { Name: 'n' }, Condition: 'C' } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { V: { Type: 'AWS::EC2::VPC', Properties: {} } } })).toThrow(MapperError);
  });

  test('references become tokens, VPCs the shared emulator VPC, EC2 instances and load balancers stand-ins', () => {
    const t = {
      Resources: {
        Vpc: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        Ec2: { Type: 'AWS::EC2::Instance', Properties: { ImageId: 'ami-1' } },
        Ns: { Type: `${NS}PrivateDnsNamespace`, Properties: { Name: 'a.local', Vpc: { Ref: 'Vpc' } } },
        Svc: { Type: `${NS}Service`, Properties: { Name: 's', NamespaceId: { 'Fn::GetAtt': ['Ns', 'Id'] }, Description: { 'Fn::GetAtt': ['Ns', 'HostedZoneId'] } } },
        Inst: { Type: `${NS}Instance`, Properties: { ServiceId: { Ref: 'Svc' }, InstanceAttributes: { AWS_EC2_INSTANCE_ID: { Ref: 'Ec2' }, a: { 'Fn::GetAtt': ['Svc', 'Arn'] } } } },
      },
    };
    const { calls } = toApiInput(t);
    expect(calls.map((c) => c.logicalId)).toEqual(['Ns', 'Svc', 'Inst']);
    expect(calls[0].input.Vpc).toBe(VPC_TOKEN);
    expect(calls[1].input).toEqual({ Name: 's', NamespaceId: idToken('Ns'), Description: zoneToken('Ns') });
    expect(calls[2].input.Attributes).toEqual({ AWS_EC2_INSTANCE_ID: standIn('AWS::EC2::Instance', 'Ec2'), a: arnToken('Svc') });
    expect(calls[2].deps).toEqual(['Svc']);
    expect(standIn('AWS::ElasticLoadBalancingV2::LoadBalancer', 'Alb', 'DNSName')).toMatch(/\.us-east-1\.elb\.amazonaws\.com$/);
    expect(() => toApiInput({ Resources: { S: { Type: `${NS}Service`, Properties: { NamespaceId: { Ref: 'Missing' } } } } })).toThrow(MapperError);
  });

  test('creation follows DependsOn too', () => {
    const { calls } = toApiInput({
      Resources: {
        A: { Type: `${NS}Service`, Properties: { Name: 'a', NamespaceId: { Ref: 'N' } }, DependsOn: 'B' },
        B: { Type: `${NS}Service`, Properties: { Name: 'b', NamespaceId: { Ref: 'N' } } },
        N: { Type: `${NS}HttpNamespace`, Properties: { Name: 'n' } },
      },
    });
    expect(calls.map((c) => c.logicalId)).toEqual(['N', 'B', 'A']);
  });

  test('tokens are replaced with what the call created', () => {
    const v = { a: idToken('N'), b: arnToken('N'), c: zoneToken('N'), d: genToken('S'), e: VPC_TOKEN };
    expect(replaceTokens(v, { id: { N: 'ns-1' }, arn: { N: 'arn:x' }, zone: { N: 'Z1' }, gen: { S: 'g' }, vpc: 'vpc-9' }))
      .toEqual({ a: 'ns-1', b: 'arn:x', c: 'Z1', d: 'g', e: 'vpc-9' });
    expect(() => replaceTokens({ a: idToken('X') }, { id: {}, arn: {}, zone: {}, gen: {}, vpc: '' })).toThrow(MapperError);
  });

  test('round trip view drops what Get does not echo', () => {
    expect(roundTripView('private', { Name: 'a', Vpc: 'v', Tags: [], CreatorRequestId: 'c' })).toEqual({ Name: 'a' });
    expect(roundTripView('instance', { ServiceId: 's', InstanceId: 'i', Attributes: { a: 'b' } })).toEqual({ Id: 'i', Attributes: { a: 'b' } });
  });

  test('selects every Cloud Map rule', () => {
    expect(servicediscovery.selectRules(['pf-servicediscovery-service-namespace-required', 'pf-route53-x'])).toEqual(['pf-servicediscovery-service-namespace-required']);
  });

  test('every pass and fail template of the Cloud Map rules maps, and mutants start with the base pass', () => {
    const root = path.join(__dirname, '..', 'rules', 'servicediscovery');
    for (const id of fs.readdirSync(root).filter((x) => x.startsWith('pf-servicediscovery-'))) {
      const dir = path.join(root, id, 'templates');
      const pass = JSON.parse(fs.readFileSync(path.join(dir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(dir, 'fail.template.json'), 'utf8'));
      expect(() => toApiInput(pass)).not.toThrow();
      expect(() => toApiInput(fail)).not.toThrow();
      const ms = [...servicediscovery.mutants(id, pass, fail)];
      expect(ms[0][0]).toBe('base-pass');
      expect(ms.length).toBeGreaterThan(2);
    }
  });
});
