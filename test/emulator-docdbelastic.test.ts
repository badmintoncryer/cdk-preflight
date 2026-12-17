// emulator-sweep の DocumentDB Elastic Clusters マッパー（scripts/emulator/docdbelastic.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { docdbelastic, mapCluster, nameMap, roundTrip, secretArn, targetOf, toApiInput } from '../scripts/emulator/docdbelastic';

const CLUSTER = 'AWS::DocDBElastic::Cluster';
const BASE = { AdminUserName: 'pfadmin', AdminUserPassword: 'pfpassword1234', AuthType: 'PLAIN_TEXT', ShardCapacity: 2, ShardCount: 1, ClusterName: 'cdkpf-a' };

describe('emulator-sweep DocumentDB Elastic Clusters mapper', () => {
  test('CloudFormation names become camelCase API names, values are typed and Tags become a map', () => {
    expect(mapCluster({ ...BASE, ShardCount: '2', SubnetIds: ['subnet-1'], Tags: [{ Key: 'k', Value: 'v' }] }, 'C')).toEqual({
      logicalId: 'C',
      input: {
        adminUserName: 'pfadmin',
        adminUserPassword: 'pfpassword1234',
        authType: 'PLAIN_TEXT',
        shardCapacity: 2,
        shardCount: 2,
        clusterName: 'cdkpf-a',
        subnetIds: ['subnet-1'],
        tags: { k: 'v' },
      },
    });
  });

  test('unknown fields, read-only fields, intrinsics, duplicate tag keys, other types and conditions are mapper errors', () => {
    expect(() => mapCluster({ ...BASE, Bogus: 1 }, 'C')).toThrow(/unhandled fields/);
    expect(() => mapCluster({ ...BASE, ClusterArn: 'x' }, 'C')).toThrow(/unhandled fields/);
    expect(() => mapCluster({ ...BASE, KmsKeyId: { Ref: 'K' } }, 'C')).toThrow(/intrinsic/);
    expect(() => mapCluster({ ...BASE, Tags: [{ Key: 'k', Value: 'a' }, { Key: 'k', Value: 'b' }] }, 'C')).toThrow(/duplicate tag key/);
    expect(() => toApiInput({ Resources: { K: { Type: 'AWS::KMS::Key', Properties: {} } } })).toThrow(/not mapped/);
    expect(() => toApiInput({ Resources: { C: { Type: CLUSTER, Condition: 'X', Properties: BASE } } })).toThrow(/Condition/);
  });

  test('a Ref to a Secrets Manager secret in AdminUserPassword becomes a secret ARN; elsewhere it is a mapper error', () => {
    const calls = toApiInput({
      Resources: {
        S: { Type: 'AWS::SecretsManager::Secret', Properties: { GenerateSecretString: { PasswordLength: 16 } } },
        C: { Type: CLUSTER, Properties: { ...BASE, AuthType: 'SECRET_ARN', AdminUserPassword: { Ref: 'S' } }, DependsOn: 'S' },
      },
    });
    expect(calls.map((c) => c.logicalId)).toEqual(['C']);
    expect(calls[0].input.adminUserPassword).toBe(secretArn('S'));
    expect(() => toApiInput({ Resources: { S: { Type: 'AWS::SecretsManager::Secret' }, C: { Type: CLUSTER, Properties: { ...BASE, KmsKeyId: { Ref: 'S' } } } } })).toThrow(/intrinsic/);
    expect(() => toApiInput({ Resources: { S: { Type: 'AWS::SecretsManager::Secret', Properties: { Bogus: 1 } }, C: { Type: CLUSTER, Properties: BASE } } })).toThrow(/unhandled fields/);
  });

  test('clusters are created in DependsOn order and written names are re-randomized', () => {
    const calls = toApiInput({
      Resources: {
        A: { Type: CLUSTER, Properties: { ...BASE, ClusterName: 'cdkpf-x1' }, DependsOn: 'B' },
        B: { Type: CLUSTER, Properties: { ...BASE, ClusterName: 'cdkpf-y2' } },
      },
    });
    expect(calls.map((c) => c.logicalId)).toEqual(['B', 'A']);
    const m = nameMap(calls);
    expect(m.get('cdkpf-x1')).toMatch(/^[a-z]{5}-[a-z]\d$/);
    expect(m.get('cdkpf-x1')).not.toBe('cdkpf-x1');
  });

  test('round trip skips the password and tags, ignores window case and list order, and checks tags separately', () => {
    expect(roundTrip(
      { clusterName: 'a', adminUserPassword: 'p', preferredMaintenanceWindow: 'sun:23:00-sun:23:30', subnetIds: ['s2', 's1'], shardCount: 2, tags: { k: 'v' } },
      { clusterName: 'a', preferredMaintenanceWindow: 'Sun:23:00-Sun:23:30', subnetIds: ['s1', 's2'], shardCount: 1 },
      { k: 'w' },
    )).toEqual(['shardCount: submitted 2 != returned 1', 'tags.k: submitted "v" != returned "w"']);
  });

  test('every DocumentDB Elastic fixture maps', () => {
    const dir = path.join(__dirname, '..', 'rules', 'docdbelastic');
    const errors: string[] = [];
    for (const r of fs.readdirSync(dir)) {
      for (const f of fs.readdirSync(path.join(dir, r, 'templates'))) {
        try {
          toApiInput(JSON.parse(fs.readFileSync(path.join(dir, r, 'templates', f), 'utf8')));
        } catch (e) {
          errors.push(`${r}/${f}: ${(e as Error).message}`);
        }
      }
    }
    expect(errors).toEqual([]);
  });

  test('mutants target the cluster the fail template changes and keep the rest of the template', () => {
    const pass = { Resources: { A: { Type: CLUSTER, Properties: BASE }, B: { Type: CLUSTER, Properties: { ...BASE, ClusterName: 'cdkpf-b' } } } };
    const fail = { Resources: { A: pass.Resources.A, B: { Type: CLUSTER, Properties: { ...pass.Resources.B.Properties, ShardCount: 33 } } } };
    expect(targetOf(pass, fail)).toBe('B');
    expect(targetOf(pass)).toBe('A');
    const ms = [...docdbelastic.mutants('pf-docdbelastic-x', pass, fail)];
    expect(ms[0]).toEqual(['base-pass', pass]);
    expect(ms.some(([k, t]) => k === 'fail-diff' && t.Resources.B.Properties.ShardCount === 33)).toBe(true);
    for (const [, t] of ms) expect(t.Resources.A).toEqual(pass.Resources.A);
  });
});
