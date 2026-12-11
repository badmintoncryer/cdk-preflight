// emulator-sweep の VPC Lattice マッパー（scripts/emulator/vpclattice.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  arnToken, bucketToken, EMULATOR_ACCOUNT, genToken, idToken, mapResource, replaceTokens, rerandomizeName, roundTripView, standIn,
  toApiInput, vpclattice,
} from '../scripts/emulator/vpclattice';

const NS = 'AWS::VpcLattice::';

describe('emulator-sweep VPC Lattice mapper', () => {
  test('PascalCase names become the API camelCase, numbers and booleans are typed, tags become a map', () => {
    expect(mapResource(`${NS}TargetGroup`, {
      Name: 'tg',
      Type: 'INSTANCE',
      Config: { Port: '80', Protocol: 'HTTP', VpcIdentifier: 'vpc-1', HealthCheck: { Enabled: 'true', HealthCheckIntervalSeconds: 30, Matcher: { HttpCode: '200' } } },
      Tags: [{ Key: 'Team', Value: 'x' }],
    }, 'TG').input).toEqual({
      name: 'tg',
      type: 'INSTANCE',
      config: { port: 80, protocol: 'HTTP', vpcIdentifier: 'vpc-1', healthCheck: { enabled: true, healthCheckIntervalSeconds: 30, matcher: { httpCode: '200' } } },
      tags: { Team: 'x' },
    });
    expect(mapResource(`${NS}ServiceNetwork`, { Name: 'sn', SharingConfig: { enabled: false } }, 'Sn').input).toEqual({ name: 'sn', sharingConfig: { enabled: false } });
  });

  test('resource configuration renames, string IpResource / ArnResource become the API structures, policies are serialized', () => {
    expect(mapResource(`${NS}ResourceConfiguration`, {
      Name: 'r',
      ResourceConfigurationType: 'SINGLE',
      ProtocolType: 'TCP',
      ResourceGatewayId: 'rgw-1',
      PortRanges: ['443'],
      AllowAssociationToSharableServiceNetwork: true,
      ResourceConfigurationDefinition: { IpResource: '10.0.0.1' },
    }, 'R').input).toEqual({
      name: 'r',
      type: 'SINGLE',
      protocol: 'TCP',
      resourceGatewayIdentifier: 'rgw-1',
      portRanges: ['443'],
      allowAssociationToShareableServiceNetwork: true,
      resourceConfigurationDefinition: { ipResource: { ipAddress: '10.0.0.1' } },
    });
    expect(mapResource(`${NS}ResourceConfiguration`, { Name: 'r', ResourceConfigurationType: 'ARN', ResourceConfigurationDefinition: { ArnResource: 'arn:aws:rds:x' } }, 'R').input)
      .toEqual({ name: 'r', type: 'ARN', resourceConfigurationDefinition: { arnResource: { arn: 'arn:aws:rds:x' } } });
    expect(mapResource(`${NS}ServiceNetworkResourceAssociation`, { ResourceConfigurationId: 'rcfg-1', ServiceNetworkId: 'sn-1' }, 'A').input)
      .toEqual({ resourceConfigurationIdentifier: 'rcfg-1', serviceNetworkIdentifier: 'sn-1' });
    expect(mapResource(`${NS}AuthPolicy`, { ResourceIdentifier: 'sn-1', Policy: { Version: '2012-10-17', Statement: [] } }, 'P').input)
      .toEqual({ resourceIdentifier: 'sn-1', policy: '{"Version":"2012-10-17","Statement":[]}' });
  });

  test('a generated name stands in for an omitted name; Targets become a separate RegisterTargets input', () => {
    const c = mapResource(`${NS}TargetGroup`, { Type: 'LAMBDA', Targets: [{ Id: 'arn:aws:lambda:us-east-1:1:function:f' }] }, 'TG');
    expect(c.input).toEqual({ type: 'LAMBDA', name: genToken('TG') });
    expect(c.targets).toEqual([{ id: 'arn:aws:lambda:us-east-1:1:function:f' }]);
    expect(mapResource(`${NS}Service`, {}, 'Svc').input.name).toBe(genToken('Svc'));
    expect(mapResource(`${NS}AccessLogSubscription`, { ResourceIdentifier: 'sn-1', DestinationArn: 'arn:aws:s3:::b' }, 'A').input.name).toBeUndefined();
  });

  test('unknown fields, API spellings, read-only or CloudFormation-only fields and wrong types are errors, never dropped', () => {
    const bad = (p: unknown, type = `${NS}TargetGroup`) => () => mapResource(type, p, 'Main');
    expect(bad({ Foo: 1 })).toThrow(MapperError);
    expect(bad({ name: 'x' })).toThrow(MapperError);
    expect(bad({ Config: { Port: 'eighty' } })).toThrow(MapperError);
    expect(bad({ Targets: { Id: 'x' } })).toThrow(MapperError);
    expect(bad({ Tags: { Team: 'x' } })).toThrow(MapperError);
    expect(bad({ DnsEntry: {} }, `${NS}Service`)).toThrow(MapperError);
    expect(bad({ ResourceConfigurationAuthType: 'NONE' }, `${NS}ResourceConfiguration`)).toThrow(MapperError);
    expect(bad({ Type: 'SINGLE' }, `${NS}ResourceConfiguration`)).toThrow(MapperError);
    expect(bad({ SharingConfig: { Enabled: true } }, `${NS}ServiceNetwork`)).toThrow(MapperError);
    expect(bad({}, `${NS}ServiceNetworkEndpointAssociation`)).toThrow(MapperError);
  });

  test('references: Lattice resources become ARN / id tokens, buckets are created, other resources are stand-ins', () => {
    const input = toApiInput({
      Resources: {
        V: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        Sg: { Type: 'AWS::EC2::SecurityGroup', Properties: { GroupDescription: 'd', VpcId: { Ref: 'V' } } },
        Bk: { Type: 'AWS::S3::Bucket' },
        Fn: { Type: 'AWS::Lambda::Function', Properties: { Runtime: 'python3.13' } },
        Sn: { Type: `${NS}ServiceNetwork`, Properties: { Name: 'sn' } },
        A: { Type: `${NS}ServiceNetworkVpcAssociation`, Properties: { ServiceNetworkIdentifier: { 'Fn::GetAtt': ['Sn', 'Id'] }, VpcIdentifier: { Ref: 'V' }, SecurityGroupIds: [{ 'Fn::GetAtt': ['Sg', 'GroupId'] }] } },
        L: { Type: `${NS}AccessLogSubscription`, Properties: { ResourceIdentifier: { Ref: 'Sn' }, DestinationArn: { 'Fn::GetAtt': ['Bk', 'Arn'] } } },
        TG: { Type: `${NS}TargetGroup`, Properties: { Type: 'LAMBDA', Targets: [{ Id: { 'Fn::GetAtt': ['Fn', 'Arn'] } }] } },
      },
    });
    expect(input.buckets).toEqual(['Bk']);
    expect(input.calls.map((c) => c.logicalId)).toEqual(['Sn', 'TG', 'A', 'L']);
    const a = input.calls.find((c) => c.logicalId === 'A')!;
    expect(a.input).toEqual({ serviceNetworkIdentifier: idToken('Sn'), vpcIdentifier: standIn('AWS::EC2::VPC', 'V'), securityGroupIds: [standIn('AWS::EC2::SecurityGroup', 'Sg')] });
    expect(a.deps).toEqual(['Sn']);
    expect(input.calls.find((c) => c.logicalId === 'L')!.input).toEqual({ resourceIdentifier: arnToken('Sn'), destinationArn: `arn:aws:s3:::${bucketToken('Bk')}` });
    expect(input.calls.find((c) => c.logicalId === 'TG')!.targets).toEqual([{ id: `arn:aws:lambda:us-east-1:${EMULATOR_ACCOUNT}:function:cdkpf-fn` }]);
    expect(() => toApiInput({ Resources: { Main: { Type: `${NS}Service`, Properties: { CustomDomainName: { Ref: 'Nope' } } } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { V: { Type: 'AWS::EC2::VPC' } } })).toThrow(MapperError);
    expect(() => toApiInput({ Parameters: {}, Resources: {} })).toThrow(MapperError);
  });

  test('creation follows references and DependsOn, ties broken by kind and logical id', () => {
    const input = toApiInput({
      Resources: {
        Z: { Type: `${NS}Listener`, Properties: { ServiceIdentifier: { Ref: 'B' }, Protocol: 'HTTP', DefaultAction: { FixedResponse: { StatusCode: 404 } } } },
        B: { Type: `${NS}Service`, Properties: {} },
        C: { Type: `${NS}ServiceNetwork`, Properties: {}, DependsOn: 'D' },
        D: { Type: `${NS}TargetGroup`, Properties: { Type: 'LAMBDA' } },
      },
    });
    expect(input.calls.map((c) => c.logicalId)).toEqual(['B', 'D', 'C', 'Z']);
  });

  test('tokens are replaced with what the call created; names keep length, case class and duplicates', () => {
    expect(replaceTokens({ a: arnToken('X'), b: idToken('X'), c: genToken('Y'), d: `arn:aws:s3:::${bucketToken('Bk')}` },
      { X: 'arn:x' }, { X: 'x-1' }, { Y: 'cdkpf-y-1' }, { [bucketToken('Bk')]: 'b-1' }))
      .toEqual({ a: 'arn:x', b: 'x-1', c: 'cdkpf-y-1', d: 'arn:aws:s3:::b-1' });
    expect(() => replaceTokens({ a: arnToken('X') }, {}, {}, {}, {})).toThrow(MapperError);
    const n = rerandomizeName('cdkpf-363-r09-P', 's');
    expect(n).toMatch(/^cdk[a-z]{2}-\d{3}-[a-z]\d{2}-[A-Z]$/);
    expect(rerandomizeName('cdkpf-363-r09-P', 's')).toBe(n);
    expect(rerandomizeName('cdkpf-363-r09-P', 't')).not.toBe(n);
    expect(rerandomizeName('tg-a', 's')).toMatch(/^tg-[a-z]$/);
  });

  test('round trip view drops identifiers, tags and empty lists, and parses policies', () => {
    expect(roundTripView('listener', { serviceIdentifier: 'svc-1', name: 'l', protocol: 'HTTP', tags: { a: 'b' }, defaultAction: { forward: { targetGroups: [] } } }))
      .toEqual({ name: 'l', protocol: 'HTTP', defaultAction: { forward: {} } });
    expect(roundTripView('auth', { resourceIdentifier: 'sn-1', policy: '{"a":1}' })).toEqual({ policy: { a: 1 } });
  });

  test('selects every VPC Lattice rule', () => {
    expect(vpclattice.selectRules(['pf-vpclattice-tg-vpc-required', 'pf-elbv2-x', 'pf-vpclattice-als-arn-region']))
      .toEqual(['pf-vpclattice-als-arn-region', 'pf-vpclattice-tg-vpc-required']);
  });

  test('every pass and fail template of the VPC Lattice rules maps, and their mutants stay single-aspect', () => {
    const root = path.join(__dirname, '..', 'rules', 'vpclattice');
    for (const id of fs.readdirSync(root).filter((x) => x.startsWith('pf-vpclattice-'))) {
      const dir = path.join(root, id, 'templates');
      const pass = JSON.parse(fs.readFileSync(path.join(dir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(dir, 'fail.template.json'), 'utf8'));
      expect(() => toApiInput(pass)).not.toThrow();
      expect(() => toApiInput(fail)).not.toThrow();
      const ms = [...vpclattice.mutants(id, pass, fail)];
      expect(ms[0][0]).toBe('base-pass');
      expect(ms.length).toBeGreaterThan(2);
    }
  });
});
