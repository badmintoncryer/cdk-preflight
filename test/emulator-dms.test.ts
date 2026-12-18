// emulator-sweep の AWS DMS マッパー（scripts/emulator/dms.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  availabilityZone, dms, endpointRoundTrip, fillNames, generatedName, mapCertificate, mapEndpoint, mapEventSubscription,
  mapSubnetGroup, replaceTokens, subnetGroupRoundTrip, targetOf, toApiInput,
} from '../scripts/emulator/dms';

const ENDPOINT = 'AWS::DMS::Endpoint';
const SUBNET_GROUP = 'AWS::DMS::ReplicationSubnetGroup';
const BASE = { EndpointType: 'source', EngineName: 'mysql', ServerName: 'db.example.com', Port: 3306, Username: 'admin', Password: 'p' };

describe('emulator-sweep DMS mapper', () => {
  test('CloudFormation names are the API names, Port is a number and a missing identifier is generated', () => {
    expect(mapEndpoint({ ...BASE, Port: '3306', EndpointIdentifier: 'src', Tags: [{ Key: 'k', Value: 'v' }] }, 'E')).toEqual({
      logicalId: 'E',
      input: { ...BASE, EndpointIdentifier: 'src', Tags: [{ Key: 'k', Value: 'v' }] },
    });
    expect(mapEndpoint(BASE, 'E').input.EndpointIdentifier).toBe(generatedName('E'));
    expect(mapEndpoint({ ...BASE, EndpointIdentifier: '' }, 'E').input.EndpointIdentifier).toBe(generatedName('E'));
    expect(fillNames(mapEndpoint(BASE, 'Endpoint').input, 'EndpointIdentifier', 'Endpoint', 'abcd').EndpointIdentifier).toBe('cdkpf-endpoint-abcd');
    expect(mapSubnetGroup({ ReplicationSubnetGroupDescription: 'd', SubnetIds: ['subnet-1'] }, 'G').input).toEqual({
      ReplicationSubnetGroupDescription: 'd', SubnetIds: ['subnet-1'], ReplicationSubnetGroupIdentifier: generatedName('G'),
    });
    expect(mapSubnetGroup({ ReplicationSubnetGroupIdentifier: '', SubnetIds: ['subnet-1'] }, 'G').input.ReplicationSubnetGroupIdentifier).toBe(generatedName('G'));
    expect(mapCertificate({ CertificatePem: 'pem' }, 'C').input).toEqual({ CertificatePem: 'pem', CertificateIdentifier: generatedName('C') });
    expect(mapEventSubscription({ SnsTopicArn: 'arn:aws:sns:us-east-1:1:t', Enabled: 'true', EventCategories: ['failure'] }, 'S').input).toEqual({
      SnsTopicArn: 'arn:aws:sns:us-east-1:1:t', Enabled: true, EventCategories: ['failure'], SubscriptionName: generatedName('S'),
    });
  });

  test('unknown fields, engine settings, unsupported intrinsics, billed resource types and conditions are mapper errors', () => {
    expect(() => mapEndpoint({ ...BASE, Bogus: 1 }, 'E')).toThrow(/unhandled fields/);
    expect(() => mapEndpoint({ ...BASE, EndpointArn: 'x' }, 'E')).toThrow(/unhandled fields/);
    expect(() => mapEndpoint({ ...BASE, MySqlSettings: { ServerTimezone: 'UTC' } }, 'E')).toThrow(/engine settings/);
    expect(() => mapEndpoint({ ...BASE, EngineName: { 'Fn::Sub': 'x' } }, 'E')).toThrow(/intrinsic/);
    expect(() => mapEndpoint({ ...BASE, CertificateArn: { Ref: 'Nope' } }, 'E')).toThrow(/Ref to Nope/);
    expect(() => mapEndpoint({ ...BASE, Port: 'x' }, 'E')).toThrow(/not an integer/);
    expect(() => toApiInput({ Resources: { I: { Type: 'AWS::DMS::ReplicationInstance', Properties: {} } } })).toThrow(/not mapped/);
    expect(() => toApiInput({ Resources: { R: { Type: 'AWS::DMS::ReplicationConfig', Properties: {} } } })).toThrow(/not mapped/);
    expect(() => toApiInput({ Resources: { E: { Type: ENDPOINT, Condition: 'X', Properties: BASE } } })).toThrow(/Condition/);
    expect(() => toApiInput({ Resources: { V: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } } } })).toThrow(/no AWS::DMS/);
    expect(() => availabilityZone({ 'Fn::Select': [9, { 'Fn::GetAZs': '' }] }, 'S')).toThrow(/Fn::GetAZs/);
  });

  test('subnets, the VPC, topics and certificates become tokens; Fn::Select over Fn::GetAZs becomes a zone name; roles are not sent', () => {
    const input = toApiInput({
      Resources: {
        V: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        S1: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'V' }, CidrBlock: '10.0.0.0/24', AvailabilityZone: { 'Fn::Select': [1, { 'Fn::GetAZs': '' }] } } },
        R: { Type: 'AWS::IAM::Role', Properties: { RoleName: 'dms-vpc-role', AssumeRolePolicyDocument: {} } },
        G: { Type: SUBNET_GROUP, DependsOn: 'R', Properties: { ReplicationSubnetGroupDescription: 'd', SubnetIds: [{ Ref: 'S1' }] } },
        C: { Type: 'AWS::DMS::Certificate', Properties: { CertificatePem: 'pem' } },
        E: { Type: ENDPOINT, Properties: { ...BASE, SslMode: 'verify-full', CertificateArn: { Ref: 'C' } } },
      },
    });
    expect(input.prereqs.map((p) => p.logicalId)).toEqual(['V', 'S1', 'R']);
    expect(input.prereqs[1].input.AvailabilityZone).toBe('us-east-1b');
    expect(input.prereqs[2].input).toEqual({});
    expect(replaceTokens(input.subnetGroups[0].input, { S1: 'subnet-1' }).SubnetIds).toEqual(['subnet-1']);
    expect(replaceTokens(input.endpoints[0].input, { C: 'arn:cert' }).CertificateArn).toBe('arn:cert');
    expect(() => replaceTokens(input.endpoints[0].input, {})).toThrow(/unresolved/);
  });

  test('round trip ignores the case DMS changes and the fields it never returns', () => {
    expect(endpointRoundTrip({ ...BASE, EndpointIdentifier: 'Src' }, { ...BASE, EndpointIdentifier: 'src', EndpointType: 'SOURCE', Password: undefined })).toEqual([]);
    expect(endpointRoundTrip({ ...BASE, EndpointIdentifier: 'src', SslMode: 'require' }, { ...BASE, EndpointIdentifier: 'src', SslMode: 'none' }))
      .toEqual(['SslMode: submitted "require" != returned "none"']);
    expect(subnetGroupRoundTrip({ ReplicationSubnetGroupIdentifier: 'G', SubnetIds: ['b', 'a', 'a'] },
      { ReplicationSubnetGroupIdentifier: 'g', Subnets: [{ SubnetIdentifier: 'a' }, { SubnetIdentifier: 'b' }] })).toEqual([]);
  });

  test('every DMS rule template maps, and mutants come from the resource the fail template changes', () => {
    const dir = path.join(__dirname, '..', 'rules', 'dms');
    for (const id of fs.readdirSync(dir)) {
      for (const f of fs.readdirSync(path.join(dir, id, 'templates'))) {
        expect(() => toApiInput(JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', f), 'utf8')))).not.toThrow();
      }
    }
    const read = (id: string, k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
    const pass = read('pf-dms-subnet-group-az-coverage', 'pass');
    expect(targetOf(pass, read('pf-dms-subnet-group-az-coverage', 'fail'))).toBe('SubnetGroup');
    const kinds = [...dms.mutants('pf-dms-subnet-group-az-coverage', pass, read('pf-dms-subnet-group-az-coverage', 'fail'))].map(([k]) => k);
    expect(kinds).toEqual(expect.arrayContaining(['base-pass', 'base-fail', 'omission', 'name', 'duplication', 'subnet-az-same']));
    const ep = [...dms.mutants('pf-dms-endpoint-type-enum', read('pf-dms-endpoint-type-enum', 'pass'), read('pf-dms-endpoint-type-enum', 'fail'))].map(([k]) => k);
    expect(ep).toEqual(expect.arrayContaining(['enum-EndpointType', 'enum-EngineName', 'enum-SslMode', 'added', 'number']));
    expect(dms.selectRules(['pf-dms-endpoint-type-enum', 'pf-docdb-x'])).toEqual(['pf-dms-endpoint-type-enum']);
  });
});
