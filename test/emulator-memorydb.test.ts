// emulator-sweep の MemoryDB マッパー（scripts/emulator/memorydb.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  arnToken, mapResource, memorydb, nameMap, nameToken, refToken, replaceTokens, roundTrip, targetOf, toApiInput,
} from '../scripts/emulator/memorydb';

const CLUSTER = 'AWS::MemoryDB::Cluster';

describe('emulator-sweep MemoryDB mapper', () => {
  test('CloudFormation names are the API names; numbers and booleans are typed, DataTiering becomes a boolean', () => {
    expect(mapResource(CLUSTER, {
      ClusterName: 'c',
      NodeType: 'db.t4g.small',
      ACLName: 'open-access',
      NumShards: '1',
      Port: '6379',
      DataTiering: 'true',
      TLSEnabled: 'false',
      Tags: [{ Key: 'k', Value: 'v' }],
    }, 'C').input).toEqual({
      ClusterName: 'c',
      NodeType: 'db.t4g.small',
      ACLName: 'open-access',
      NumShards: 1,
      Port: 6379,
      DataTiering: true,
      TLSEnabled: false,
      Tags: [{ Key: 'k', Value: 'v' }],
    });
  });

  test('CloudFormation-only fields are dropped, Parameters become UpdateParameterGroup calls, a multi-Region suffix is generated', () => {
    expect(mapResource(CLUSTER, { ClusterName: 'c', NodeType: 'n', ACLName: 'a', FinalSnapshotName: 'f' }, 'C').input).toEqual({ ClusterName: 'c', NodeType: 'n', ACLName: 'a' });
    const pg = mapResource('AWS::MemoryDB::ParameterGroup', { ParameterGroupName: 'p', Family: 'memorydb_redis7', Parameters: { 'maxmemory-policy': 'allkeys-lru' } }, 'PG');
    expect(pg.input).toEqual({ ParameterGroupName: 'p', Family: 'memorydb_redis7' });
    expect(pg.after).toEqual([{ ParameterNameValues: [{ ParameterName: 'maxmemory-policy', ParameterValue: 'allkeys-lru' }] }]);
    expect(mapResource('AWS::MemoryDB::MultiRegionCluster', { NodeType: 'db.r7g.xlarge', UpdateStrategy: 'coordinated' }, 'M').input)
      .toEqual({ NodeType: 'db.r7g.xlarge', MultiRegionClusterNameSuffix: nameToken('M') });
  });

  test('unknown and read-only fields are mapper errors, never dropped', () => {
    expect(() => mapResource(CLUSTER, { ClusterName: 'c', Bogus: 1 }, 'C')).toThrow(MapperError);
    expect(() => mapResource(CLUSTER, { ClusterName: 'c', ClusterEndpoint: { Port: 1 } }, 'C')).toThrow(/unhandled fields/);
    expect(() => mapResource(CLUSTER, { ClusterName: 'c', SnsTopicStatus: 'active' }, 'C')).toThrow(/unhandled fields/);
    expect(() => mapResource('AWS::MemoryDB::SubnetGroup', { SubnetGroupName: 's', SupportedNetworkTypes: ['ipv4'] }, 'S')).toThrow(/unhandled fields/);
    expect(() => mapResource('AWS::MemoryDB::User', { UserName: 'u', AuthenticationMode: { Type: 'password', Bogus: 1 } }, 'U')).toThrow(/unhandled fields/);
    expect(() => toApiInput({ Resources: { L: { Type: 'AWS::Lambda::Function', Properties: {} }, C: { Type: CLUSTER, Properties: {} } } })).toThrow(/not mapped/);
    expect(() => toApiInput({ Resources: { C: { Type: CLUSTER, Condition: 'X', Properties: {} } } })).toThrow(/Condition/);
  });

  test('references become tokens in dependency order; KMS keys and topics are stand-ins; names are re-randomized keeping their shape', () => {
    const tpl = {
      Resources: {
        Vpc: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        Sub: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'Vpc' }, CidrBlock: '10.0.1.0/24', AvailabilityZone: { 'Fn::Select': [0, { 'Fn::GetAZs': '' }] } } },
        Sng: { Type: 'AWS::MemoryDB::SubnetGroup', Properties: { SubnetGroupName: 'my-sng', SubnetIds: [{ Ref: 'Sub' }] } },
        Key: { Type: 'AWS::KMS::Key', Properties: {} },
        U: { Type: 'AWS::MemoryDB::User', Properties: { UserName: 'app-user', AccessString: 'on ~* +@all', AuthenticationMode: { Type: 'iam' } } },
        A: { Type: 'AWS::MemoryDB::ACL', Properties: { ACLName: 'my-acl', UserNames: [{ Ref: 'U' }] } },
        C: {
          Type: CLUSTER,
          Properties: { ClusterName: 'my-cluster', NodeType: 'db.t4g.small', ACLName: { Ref: 'A' }, SubnetGroupName: { Ref: 'Sng' }, KmsKeyId: { 'Fn::GetAtt': ['Key', 'Arn'] } },
        },
      },
    };
    const input = toApiInput(tpl);
    expect(input.prereqs.map((p) => p.logicalId)).toEqual(['Vpc', 'Sub']);
    expect(input.calls.map((c) => c.logicalId)).toEqual(['U', 'A', 'Sng', 'C']);
    const c = input.calls[3].input;
    expect(c.ACLName).toBe(refToken('A'));
    expect(c.KmsKeyId).toMatch(/^arn:aws:kms:us-east-1:000000000000:key\//);
    const names = nameMap(input);
    const real = replaceTokens(input.calls[1].input, { U: 'app-user' }, {}, names) as any;
    expect(real.ACLName).toMatch(/^[a-z]{2}-[a-z]{3}$/);
    expect(real.UserNames[0]).toMatch(/^[a-z]{3}-[a-z]{4}$/);
    expect(real.UserNames[0]).toBe(names.get('app-user'));
    expect(replaceTokens({ ACLName: 'open-access', UserNames: ['default'] }, {}, {}, names)).toEqual({ ACLName: 'open-access', UserNames: ['default'] });
    expect(replaceTokens({ x: arnToken('A') }, {}, { A: 'arn:x' }, names)).toEqual({ x: 'arn:x' });
  });

  test('the round trip reads the Describe shapes', () => {
    expect(roundTrip('cluster', { ClusterName: 'c', NumShards: 1, Port: 7000, DataTiering: true, NodeType: 'db.r6gd.xlarge' },
      { Name: 'c', NumberOfShards: 1, ClusterEndpoint: { Port: 7000 }, DataTiering: 'true', NodeType: 'db.r6gd.xlarge' })).toEqual([]);
    expect(roundTrip('cluster', { Port: 7000 }, { ClusterEndpoint: { Port: 6379 } })).toEqual(['Port: submitted 7000 != returned 6379']);
    expect(roundTrip('user', { UserName: 'u', AuthenticationMode: { Type: 'iam' } }, { Name: 'u', Authentication: { Type: 'password' } }))
      .toEqual(['AuthenticationType: submitted "iam" != returned "password"']);
  });

  test('every rule template of the pack maps, and mutants change the differing resource', () => {
    const root = path.join(__dirname, '..', 'rules', 'memorydb');
    for (const rule of fs.readdirSync(root)) {
      const dir = path.join(root, rule, 'templates');
      const read = (f: string) => JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
      for (const f of fs.readdirSync(dir)) expect(() => toApiInput(read(f))).not.toThrow();
      const pass = read('pass.template.json');
      const fail = read('fail.template.json');
      expect(targetOf(pass, fail)).toBeDefined();
      const ms = [...memorydb.mutants(rule, pass, fail)];
      expect(ms.length).toBeGreaterThan(10);
    }
  });
});
