// emulator-sweep の ElastiCache マッパー（scripts/emulator/elasticache.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  arnToken, elasticache, mapResource, nameMap, nameToken, refToken, replaceTokens, rerandomize, roundTrip, standIn, targetOf, toApiInput,
} from '../scripts/emulator/elasticache';
import { MapperError } from '../scripts/emulator/family';

const RG = 'AWS::ElastiCache::ReplicationGroup';
const CC = 'AWS::ElastiCache::CacheCluster';
const SLC = 'AWS::ElastiCache::ServerlessCache';

describe('emulator-sweep ElastiCache mapper', () => {
  test('CloudFormation names are the API names, numbers and booleans are typed, failover defaults on, an omitted id is generated', () => {
    expect(mapResource(RG, {
      ReplicationGroupDescription: 'd',
      CacheNodeType: 'cache.t4g.micro',
      Engine: 'redis',
      NumCacheClusters: '2',
      Port: '6379',
      TransitEncryptionEnabled: 'true',
      Tags: [{ Key: 'k', Value: 'v' }],
    }, 'Rg').input).toEqual({
      ReplicationGroupDescription: 'd',
      CacheNodeType: 'cache.t4g.micro',
      Engine: 'redis',
      NumCacheClusters: 2,
      Port: 6379,
      TransitEncryptionEnabled: true,
      Tags: [{ Key: 'k', Value: 'v' }],
      AutomaticFailoverEnabled: true,
      ReplicationGroupId: nameToken('Rg'),
    });
    expect(mapResource(RG, { ReplicationGroupDescription: 'd', AutomaticFailoverEnabled: false }, 'Rg').input.AutomaticFailoverEnabled).toBe(false);
  });

  test('the renamed fields map to their API names, the CloudFormation-only fields are dropped or become follow-up calls', () => {
    expect(mapResource(CC, { ClusterName: 'c', VpcSecurityGroupIds: ['sg-1'], Engine: 'redis', NumCacheNodes: 1, CacheNodeType: 'cache.t4g.micro' }, 'C').input)
      .toEqual({ CacheClusterId: 'c', SecurityGroupIds: ['sg-1'], Engine: 'redis', NumCacheNodes: 1, CacheNodeType: 'cache.t4g.micro' });
    expect(mapResource('AWS::ElastiCache::SubnetGroup', { Description: 'd', SubnetIds: ['subnet-1'] }, 'S').input)
      .toEqual({ CacheSubnetGroupDescription: 'd', SubnetIds: ['subnet-1'], CacheSubnetGroupName: nameToken('S') });
    expect(mapResource(SLC, { ServerlessCacheName: 's', Engine: 'valkey', FinalSnapshotName: 'f', Endpoint: { Address: 'x' } }, 'E').input)
      .toEqual({ ServerlessCacheName: 's', Engine: 'valkey' });
    const pg = mapResource('AWS::ElastiCache::ParameterGroup', { CacheParameterGroupFamily: 'redis7', Description: 'd', Properties: { 'cluster-enabled': 'yes' } }, 'PG');
    expect(pg.input).toEqual({ CacheParameterGroupFamily: 'redis7', Description: 'd', CacheParameterGroupName: nameToken('PG') });
    expect(pg.after).toEqual([{ ParameterNameValues: [{ ParameterName: 'cluster-enabled', ParameterValue: 'yes' }] }]);
    const rg = mapResource(RG, { ReplicationGroupDescription: 'd', NumNodeGroups: 2, SnapshottingClusterId: 'x-0001-001' }, 'Rg');
    expect(rg.input.SnapshottingClusterId).toBeUndefined();
    expect(rg.after).toEqual([{ SnapshottingClusterId: 'x-0001-001', ApplyImmediately: true }]);
  });

  test('unknown fields, the API-only spelling and handler-only checks are mapper errors, never dropped', () => {
    expect(() => mapResource(RG, { ReplicationGroupDescription: 'd', Bogus: 1 }, 'Rg')).toThrow(MapperError);
    expect(() => mapResource(CC, { CacheClusterId: 'c' }, 'C')).toThrow(/unhandled fields/);
    expect(() => mapResource(CC, { SecurityGroupIds: ['sg-1'] }, 'C')).toThrow(/unhandled fields/);
    expect(() => mapResource('AWS::ElastiCache::SubnetGroup', { CacheSubnetGroupDescription: 'd' }, 'S')).toThrow(/unhandled fields/);
    expect(() => mapResource(SLC, { Integrations: [] }, 'E')).toThrow(/unhandled fields/);
    expect(() => mapResource(RG, { ReplicationGroupDescription: 'd', NumCacheClusters: 2, NumNodeGroups: 2 }, 'Rg')).toThrow(/CloudFormation handler/);
    expect(() => toApiInput({ Resources: { L: { Type: 'AWS::Lambda::Function', Properties: {} }, Rg: { Type: RG, Properties: {} } } })).toThrow(/not mapped/);
    expect(() => toApiInput({ Resources: { Rg: { Type: RG, Condition: 'C', Properties: {} } } })).toThrow(/Condition/);
  });

  test('references: ElastiCache resources and EC2 prerequisites become tokens, KMS keys and topics stand-ins, AWS::StackId splits', () => {
    const tpl = {
      Resources: {
        Vpc: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        Sub: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'Vpc' }, CidrBlock: '10.0.1.0/24', AvailabilityZone: { 'Fn::Select': [0, { 'Fn::GetAZs': '' }] } } },
        Sng: { Type: 'AWS::ElastiCache::SubnetGroup', Properties: { Description: 'd', SubnetIds: [{ Ref: 'Sub' }] } },
        Key: { Type: 'AWS::KMS::Key', Properties: {} },
        U: { Type: 'AWS::ElastiCache::User', Properties: { Engine: 'redis', UserId: 'u1', UserName: 'default', NoPasswordRequired: true, AccessString: 'on ~* +@all' } },
        Ug: { Type: 'AWS::ElastiCache::UserGroup', Properties: { Engine: 'redis', UserGroupId: 'g1', UserIds: [{ Ref: 'U' }] } },
        Rg: {
          Type: RG,
          Properties: {
            ReplicationGroupDescription: 'd', CacheSubnetGroupName: { Ref: 'Sng' }, KmsKeyId: { 'Fn::GetAtt': ['Key', 'Arn'] }, UserGroupIds: [{ Ref: 'Ug' }, 'outside'],
          },
        },
        E: {
          Type: SLC,
          Properties: { ServerlessCacheName: { 'Fn::Join': ['', ['cv', { 'Fn::Select': [0, { 'Fn::Split': ['-', { 'Fn::Select': [2, { 'Fn::Split': ['/', { Ref: 'AWS::StackId' }] }] }] }] }]] } },
        },
      },
    };
    const api = toApiInput(tpl);
    expect(api.prereqs.map((p) => p.logicalId)).toEqual(['Vpc', 'Sub']);
    expect(api.prereqs[1].input).toEqual({ VpcId: refToken('Vpc'), CidrBlock: '10.0.1.0/24', AvailabilityZone: 'us-east-1a' });
    expect(api.calls.map((c) => c.logicalId)).toEqual(['U', 'Ug', 'Sng', 'Rg', 'E']);
    const rg = api.calls.find((c) => c.logicalId === 'Rg')!;
    expect(rg.input.CacheSubnetGroupName).toBe(refToken('Sng'));
    expect(rg.input.KmsKeyId).toBe(standIn('AWS::KMS::Key', 'Key', 'Arn'));
    expect(rg.input.UserGroupIds).toEqual([refToken('Ug'), 'outside']);
    expect(api.accountState).toEqual([{ userGroup: 'outside' }]);
    expect(api.calls.find((c) => c.logicalId === 'E')!.input.ServerlessCacheName).toBe('cv5f3c9a10');
    expect(arnToken('Ug')).toBe('${cdkpf:arn:Ug}');
  });

  test('names are re-randomized per call, keeping length, character classes and the default spelling; user names and secrets are left alone', () => {
    const n = rerandomize('cdkpf-Rg-9');
    expect(n).toHaveLength(10);
    expect(n).toMatch(/^[a-z]{5}-[A-Z][a-z]-\d$/);
    expect(rerandomize('default')).toBe('default');
    const api = toApiInput({
      Resources: {
        U: { Type: 'AWS::ElastiCache::User', Properties: { Engine: 'redis', UserId: 'cdkpfu', UserName: 'cdkpfu', AccessString: 'on ~* +@all', NoPasswordRequired: true } },
      },
    });
    const names = nameMap(api);
    const sent = replaceTokens(api.calls[0].input, {}, {}, names);
    expect(sent.UserId).not.toBe('cdkpfu');
    expect(sent.UserName).toBe('cdkpfu');
  });

  test('round trip reads the Describe spellings', () => {
    expect(roundTrip('rg', { ReplicationGroupDescription: 'd', AutomaticFailoverEnabled: true, MultiAZEnabled: false, ReplicationGroupId: 'ABC' },
      { Description: 'd', AutomaticFailover: 'enabled', MultiAZ: 'disabled', ReplicationGroupId: 'abc' })).toEqual([]);
    expect(roundTrip('rg', { SnapshotRetentionLimit: 3 }, { SnapshotRetentionLimit: 0 })).toEqual(['SnapshotRetentionLimit: submitted 3 != returned 0']);
    expect(roundTrip('sng', { SubnetIds: ['b', 'a'] }, { Subnets: [{ SubnetIdentifier: 'a' }, { SubnetIdentifier: 'b' }] })).toEqual([]);
  });

  test('every pass and fail template of the ElastiCache rules maps, except the handler-only branch', () => {
    const dir = path.join(__dirname, '..', 'rules', 'elasticache');
    const errors: string[] = [];
    for (const id of fs.readdirSync(dir)) {
      for (const f of fs.readdirSync(path.join(dir, id, 'templates'))) {
        try {
          toApiInput(JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', f), 'utf8')));
        } catch (e) {
          errors.push(`${id}/${f}: ${(e as Error).message}`);
        }
      }
    }
    expect(errors).toEqual([expect.stringMatching(/^pf-elasticache-replication-group-clusters\/fail\.clusters-and-node-groups.*CloudFormation handler/)]);
  });

  test('mutants change the resource that differs between pass and fail', () => {
    const pass = { Resources: { U: { Type: 'AWS::ElastiCache::User', Properties: { UserName: 'default' } }, Ug: { Type: 'AWS::ElastiCache::UserGroup', Properties: { Engine: 'redis' } } } };
    const fail = { Resources: { U: { Type: 'AWS::ElastiCache::User', Properties: { UserName: 'default' } }, Ug: { Type: 'AWS::ElastiCache::UserGroup', Properties: { Engine: 'valkey' } } } };
    expect(targetOf(pass, fail)).toBe('Ug');
    const kinds = new Set([...elasticache.mutants('x', pass, fail)].map(([k]) => k));
    expect(kinds).toEqual(new Set(['base-pass', 'base-fail', 'fail-diff', 'omission', 'enum']));
  });
});
