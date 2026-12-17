// emulator-sweep の Amazon Keyspaces マッパー（scripts/emulator/cassandra.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  cassandra, generatedName, kmsArnToken, kmsIdToken, mapResource, replaceTokens, roundTripView, toApiInput,
} from '../scripts/emulator/cassandra';
import { canonicalJson, MapperError, subsetMismatches } from '../scripts/emulator/family';

const NS = 'AWS::Cassandra::';

describe('emulator-sweep Keyspaces mapper', () => {
  test('a keyspace keeps its replication, client-side timestamps and tags in API spelling', () => {
    expect(mapResource(`${NS}Keyspace`, {
      KeyspaceName: 'ks',
      ReplicationSpecification: { ReplicationStrategy: 'MULTI_REGION', RegionList: ['us-east-1', 'us-west-2'] },
      ClientSideTimestampsEnabled: true,
      Tags: [{ Key: 'k', Value: 'v' }],
    }, 'Ks').input).toEqual({
      keyspaceName: 'ks',
      replicationSpecification: { replicationStrategy: 'MULTI_REGION', regionList: ['us-east-1', 'us-west-2'] },
      clientSideTimestamps: { status: 'ENABLED' },
      tags: [{ key: 'k', value: 'v' }],
    });
    // false は API に値が無い（ENABLED だけ）ので送らない。名前の省略は生成
    expect(mapResource(`${NS}Keyspace`, { ClientSideTimestampsEnabled: false }, 'Ks').input).toEqual({ keyspaceName: generatedName('Ks') });
    expect(generatedName('Ks')).toMatch(/^[a-zA-Z0-9][a-zA-Z0-9_]{0,47}$/);
  });

  test('a table becomes one schemaDefinition, ON_DEMAND becomes PAY_PER_REQUEST, every setting is kept', () => {
    expect(mapResource(`${NS}Table`, {
      KeyspaceName: 'ks',
      TableName: 'tt',
      PartitionKeyColumns: [{ ColumnName: 'id', ColumnType: 'text' }],
      ClusteringKeyColumns: [{ Column: { ColumnName: 'ck', ColumnType: 'int' }, OrderBy: 'DESC' }, { Column: { ColumnName: 'c2', ColumnType: 'int' } }],
      RegularColumns: [{ ColumnName: 'nm', ColumnType: 'text' }],
      BillingMode: { Mode: 'ON_DEMAND' },
      PointInTimeRecoveryEnabled: false,
      ClientSideTimestampsEnabled: true,
      DefaultTimeToLive: 60,
      EncryptionSpecification: { EncryptionType: 'CUSTOMER_MANAGED_KMS_KEY', KmsKeyIdentifier: 'arn:k' },
      CdcSpecification: { Status: 'ENABLED', ViewType: 'KEYS_ONLY', Tags: [{ Key: 'a', Value: 'b' }] },
      WarmThroughput: { ReadUnitsPerSecond: 12000, WriteUnitsPerSecond: 4000 },
      ReplicaSpecifications: [{ Region: 'us-west-2', ReadCapacityUnits: 1, ReadCapacityAutoScaling: { MinimumUnits: 1, MaximumUnits: 2 } }],
      Tags: [{ Key: 'k', Value: 'v' }],
    }, 'T').input).toEqual({
      keyspaceName: 'ks',
      tableName: 'tt',
      schemaDefinition: {
        allColumns: [{ name: 'id', type: 'text' }, { name: 'ck', type: 'int' }, { name: 'c2', type: 'int' }, { name: 'nm', type: 'text' }],
        partitionKeys: [{ name: 'id' }],
        clusteringKeys: [{ name: 'ck', orderBy: 'DESC' }, { name: 'c2', orderBy: 'ASC' }],
      },
      capacitySpecification: { throughputMode: 'PAY_PER_REQUEST' },
      pointInTimeRecovery: { status: 'DISABLED' },
      clientSideTimestamps: { status: 'ENABLED' },
      defaultTimeToLive: 60,
      encryptionSpecification: { type: 'CUSTOMER_MANAGED_KMS_KEY', kmsKeyIdentifier: 'arn:k' },
      cdcSpecification: { status: 'ENABLED', viewType: 'KEYS_ONLY', tags: [{ key: 'a', value: 'b' }] },
      warmThroughputSpecification: { readUnitsPerSecond: 12000, writeUnitsPerSecond: 4000 },
      replicaSpecifications: [{ region: 'us-west-2', readCapacityUnits: 1, readCapacityAutoScaling: { minimumUnits: 1, maximumUnits: 2 } }],
      tags: [{ key: 'k', value: 'v' }],
    });
  });

  test('provisioned capacity and auto scaling are typed, unknown modes are sent as written', () => {
    const t = mapResource(`${NS}Table`, {
      KeyspaceName: 'ks',
      PartitionKeyColumns: [{ ColumnName: 'id', ColumnType: 'text' }],
      BillingMode: { Mode: 'PROVISIONED', ProvisionedThroughput: { ReadCapacityUnits: '1', WriteCapacityUnits: 2 } },
      AutoScalingSpecifications: {
        WriteCapacityAutoScaling: {
          AutoScalingDisabled: false,
          MinimumUnits: 1,
          MaximumUnits: 5,
          ScalingPolicy: {
            TargetTrackingScalingPolicyConfiguration: { TargetValue: 50, DisableScaleIn: true, ScaleInCooldown: 60, ScaleOutCooldown: 0 },
          },
        },
      },
    }, 'T').input;
    expect(t.tableName).toBe(generatedName('T'));
    expect(t.capacitySpecification).toEqual({ throughputMode: 'PROVISIONED', readCapacityUnits: 1, writeCapacityUnits: 2 });
    expect(t.autoScalingSpecification).toEqual({
      writeCapacityAutoScaling: {
        autoScalingDisabled: false,
        minimumUnits: 1,
        maximumUnits: 5,
        scalingPolicy: {
          targetTrackingScalingPolicyConfiguration: { targetValue: 50, disableScaleIn: true, scaleInCooldown: 60, scaleOutCooldown: 0 },
        },
      },
    });
    expect(mapResource(`${NS}Table`, { KeyspaceName: 'ks', BillingMode: { Mode: 'on_demand' } }, 'T').input.capacitySpecification).toEqual({ throughputMode: 'on_demand' });
  });

  test('a type becomes fieldDefinitions', () => {
    expect(mapResource(`${NS}Type`, { KeyspaceName: 'ks', TypeName: 'addr', Fields: [{ FieldName: 'f', FieldType: 'text' }] }, 'Ty').input)
      .toEqual({ keyspaceName: 'ks', typeName: 'addr', fieldDefinitions: [{ name: 'f', type: 'text' }] });
    expect(mapResource(`${NS}Type`, { KeyspaceName: 'ks', TypeName: 'addr', Fields: [] }, 'Ty').input.fieldDefinitions).toEqual([]);
  });

  test('unknown fields, API spellings, intrinsics it cannot resolve and wrong types are errors, never dropped', () => {
    expect(() => mapResource(`${NS}Keyspace`, { KeyspaceName: 'k', Foo: 1 }, 'K')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Keyspace`, { keyspaceName: 'k' }, 'K')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Keyspace`, { ReplicationSpecification: { ReplicationStrategy: 'MULTI_REGION', Regions: [] } }, 'K')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Table`, { KeyspaceName: 'k', PartitionKeyColumns: [{ ColumnName: 'id', ColumnType: 'text', Static: true }] }, 'T')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Table`, { KeyspaceName: 'k', ClusteringKeyColumns: [{ ColumnName: 'c', ColumnType: 'int' }] }, 'T')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Table`, { KeyspaceName: 'k', BillingMode: { Mode: 'PROVISIONED', ProvisionedThroughput: { ReadCapacityUnits: 'x', WriteCapacityUnits: 1 } } }, 'T')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Table`, { KeyspaceName: 'k', DefaultTimeToLive: { Ref: 'P' } }, 'T')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Table`, { KeyspaceName: 'k', PointInTimeRecoveryEnabled: 'yes' }, 'T')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Table`, { KeyspaceName: 'k', Comment: 'x' }, 'T')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Type`, { KeyspaceName: 'k', TypeName: 't', Fields: [{ FieldName: 'f', FieldType: 'text', X: 1 }] }, 'Ty')).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { K: { Type: `${NS}Keyspace`, Properties: {}, Condition: 'C' } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket', Properties: {} } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { K: { Type: 'AWS::KMS::Key', Properties: { EnableKeyRotation: true } }, Ks: { Type: `${NS}Keyspace` } } })).toThrow(MapperError);
  });

  test('references: keyspace Ref is its name, Type Ref is keyspace|type, KMS keys become tokens; creation follows references', () => {
    const { calls, kmsKeys } = toApiInput({
      Resources: {
        T: {
          Type: `${NS}Table`,
          Properties: {
            KeyspaceName: { Ref: 'Ks' },
            PartitionKeyColumns: [{ ColumnName: 'id', ColumnType: 'text' }],
            RegularColumns: [{ ColumnName: 'a', ColumnType: { Ref: 'Ty' } }],
            EncryptionSpecification: { EncryptionType: 'CUSTOMER_MANAGED_KMS_KEY', KmsKeyIdentifier: { 'Fn::GetAtt': ['Key', 'Arn'] } },
          },
        },
        Ty: { Type: `${NS}Type`, Properties: { KeyspaceName: { Ref: 'Ks' }, TypeName: 'addr', Fields: [{ FieldName: 'f', FieldType: 'text' }] } },
        Ks: { Type: `${NS}Keyspace`, Properties: { KeyspaceName: 'ks1' } },
        Key: { Type: 'AWS::KMS::Key', Properties: { KeySpec: 'RSA_2048', KeyUsage: 'ENCRYPT_DECRYPT', PendingWindowInDays: 7 } },
      },
    });
    expect(calls.map((c) => c.logicalId)).toEqual(['Ks', 'Ty', 'T']);
    expect(calls[2].input.keyspaceName).toBe('ks1');
    expect((calls[2].input.schemaDefinition as any).allColumns[1]).toEqual({ name: 'a', type: 'ks1|addr' });
    expect((calls[2].input.encryptionSpecification as any).kmsKeyIdentifier).toBe(kmsArnToken('Key'));
    expect(kmsKeys).toEqual([{ logicalId: 'Key', input: { KeySpec: 'RSA_2048', KeyUsage: 'ENCRYPT_DECRYPT' }, pendingWindowInDays: 7 }]);
    expect(replaceTokens({ a: kmsArnToken('Key'), b: kmsIdToken('Key') }, { kmsid: { Key: 'id1' }, kmsarn: { Key: 'arn1' } })).toEqual({ a: 'arn1', b: 'id1' });
    expect(() => replaceTokens(kmsIdToken('X'), { kmsid: {}, kmsarn: {} })).toThrow(MapperError);
    // Fn::Sub の擬似パラメータはエミュレータのアカウントとリージョンに
    const sub = toApiInput({
      Resources: {
        Ks: { Type: `${NS}Keyspace`, Properties: { KeyspaceName: 'k' } },
        T: { Type: `${NS}Table`, Properties: { KeyspaceName: { Ref: 'Ks' }, EncryptionSpecification: { EncryptionType: 'CUSTOMER_MANAGED_KMS_KEY', KmsKeyIdentifier: { 'Fn::Sub': 'arn:aws:kms:${AWS::Region}:${AWS::AccountId}:key/x' } } } },
      },
    });
    expect((sub.calls[1].input.encryptionSpecification as any).kmsKeyIdentifier).toBe('arn:aws:kms:us-east-1:000000000000:key/x');
    expect(() => toApiInput({ Resources: { T: { Type: `${NS}Table`, Properties: { KeyspaceName: { Ref: 'Missing' } } } } })).toThrow(MapperError);
    // DependsOn も順に効く
    const dep = toApiInput({
      Resources: {
        A: { Type: `${NS}Type`, Properties: { KeyspaceName: 'k', TypeName: 'a', Fields: [{ FieldName: 'x', FieldType: 'frozen<b>' }] }, DependsOn: 'B' },
        B: { Type: `${NS}Type`, Properties: { KeyspaceName: 'k', TypeName: 'b', Fields: [{ FieldName: 'x', FieldType: 'text' }] } },
      },
    });
    expect(dep.calls.map((c) => c.logicalId)).toEqual(['B', 'A']);
  });

  test('round-trip view compares what GetTable / GetKeyspace return, columns in name order', () => {
    const sent = {
      keyspaceName: 'ks',
      tableName: 't',
      schemaDefinition: { allColumns: [{ name: 'z', type: 'text' }, { name: 'a', type: 'int' }], partitionKeys: [{ name: 'z' }] },
      autoScalingSpecification: {},
      tags: [{ key: 'k', value: 'v' }],
    };
    const got = {
      keyspaceName: 'ks',
      tableName: 't',
      status: 'ACTIVE',
      schemaDefinition: { allColumns: [{ name: 'a', type: 'int' }, { name: 'z', type: 'text' }], partitionKeys: [{ name: 'z' }], clusteringKeys: [], staticColumns: [] },
    };
    const byName = (x: any, y: any) => x.name.localeCompare(y.name);
    const sortCols = (g: any) => ({ ...g, schemaDefinition: { ...g.schemaDefinition, allColumns: [...g.schemaDefinition.allColumns].sort(byName) } });
    expect(subsetMismatches(canonicalJson(roundTripView('table', sent)), canonicalJson(sortCols(got)))).toEqual([]);
    expect(roundTripView('keyspace', { keyspaceName: 'k', replicationSpecification: { replicationStrategy: 'MULTI_REGION', regionList: ['us-west-2', 'us-east-1'] } }))
      .toEqual({ keyspaceName: 'k', replicationStrategy: 'MULTI_REGION', replicationRegions: ['us-east-1', 'us-west-2'] });
  });

  test('every rule fixture maps, and the mutants stay mappable or fail with MapperError only', () => {
    const dir = path.join(__dirname, '..', 'rules', 'cassandra');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-cassandra-'));
    expect(cassandra.selectRules(ids)).toEqual([...ids].sort());
    for (const id of ids) {
      const tdir = path.join(dir, id, 'templates');
      const pass = JSON.parse(fs.readFileSync(path.join(tdir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(tdir, 'fail.template.json'), 'utf8'));
      for (const f of fs.readdirSync(tdir)) expect(() => toApiInput(JSON.parse(fs.readFileSync(path.join(tdir, f), 'utf8')))).not.toThrow();
      let n = 0;
      for (const [, m] of cassandra.mutants(id, pass, fail)) {
        n++;
        try { toApiInput(m); } catch (e) { expect(e).toBeInstanceOf(MapperError); }
      }
      expect(n).toBeGreaterThan(20);
    }
  });
});
