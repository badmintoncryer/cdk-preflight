// emulator-sweep の DynamoDB テーブル マッパー（scripts/emulator/dynamodb-table.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  ACCOUNT_TOKEN, describeView, dynamodbTable, expectedView, generatorsFor, mapTable, resolvePolicy, tableOf,
} from '../scripts/emulator/dynamodb-table';
import { canonicalJson, MapperError, subsetMismatches } from '../scripts/emulator/family';

const KEYS = {
  AttributeDefinitions: [{ AttributeName: 'pk', AttributeType: 'S' }],
  KeySchema: [{ AttributeName: 'pk', KeyType: 'HASH' }],
};
const table = (props: Record<string, unknown>) => ({ Resources: { T: { Type: 'AWS::DynamoDB::Table', Properties: { ...KEYS, ...props } } } });

describe('emulator-sweep DynamoDB table mapper', () => {
  test('CreateTable fields keep their names, and absent ones are not invented', () => {
    expect(mapTable({ ...KEYS, BillingMode: 'PAY_PER_REQUEST', TableClass: 'STANDARD', WarmThroughput: { ReadUnitsPerSecond: 12000 } })).toEqual({
      create: { ...KEYS, BillingMode: 'PAY_PER_REQUEST', TableClass: 'STANDARD', WarmThroughput: { ReadUnitsPerSecond: 12000 } },
    });
    expect(mapTable({ ...KEYS })).toEqual({ create: { ...KEYS } });
    expect(dynamodbTable.toApiInput(table({ TableName: 'abc' }))).toEqual({ create: { ...KEYS, TableName: 'abc' } });
  });

  test('SSE and stream specifications are renamed to the API shape', () => {
    expect(mapTable({ ...KEYS, SSESpecification: { SSEEnabled: false, SSEType: 'KMS', KMSMasterKeyId: 'alias/aws/dynamodb' } }).create.SSESpecification)
      .toEqual({ Enabled: false, SSEType: 'KMS', KMSMasterKeyId: 'alias/aws/dynamodb' });
    expect(mapTable({ ...KEYS, StreamSpecification: { StreamViewType: 'NEW_IMAGE' } }).create.StreamSpecification)
      .toEqual({ StreamEnabled: true, StreamViewType: 'NEW_IMAGE' });
  });

  test('TTL, PITR and Contributor Insights become follow-up calls; disabled TTL and insights are not sent', () => {
    const plan = mapTable({
      ...KEYS,
      TimeToLiveSpecification: { Enabled: true },
      PointInTimeRecoverySpecification: { PointInTimeRecoveryEnabled: 'false', RecoveryPeriodInDays: '10' },
      ContributorInsightsSpecification: { Enabled: true, Mode: 'THROTTLED_KEYS' },
      GlobalSecondaryIndexes: [{
        IndexName: 'g',
        KeySchema: [{ AttributeName: 'pk', KeyType: 'HASH' }],
        Projection: { ProjectionType: 'KEYS_ONLY' },
        ContributorInsightsSpecification: { Enabled: true },
      }],
    });
    expect(plan.ttl).toEqual({ Enabled: true });
    expect(plan.pitr).toEqual({ PointInTimeRecoveryEnabled: false, RecoveryPeriodInDays: 10 });
    expect(plan.contributorInsights).toEqual([
      { ContributorInsightsAction: 'ENABLE', ContributorInsightsMode: 'THROTTLED_KEYS' },
      { IndexName: 'g', ContributorInsightsAction: 'ENABLE' },
    ]);
    expect(plan.create.GlobalSecondaryIndexes[0]).not.toHaveProperty('ContributorInsightsSpecification');
    const off = mapTable({ ...KEYS, TimeToLiveSpecification: { Enabled: false, AttributeName: 'x' }, ContributorInsightsSpecification: { Enabled: false } });
    expect(off).toEqual({ create: { ...KEYS } });
  });

  test('the resource policy is sent as compact JSON with pseudo parameters resolved', () => {
    const doc = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: { 'Fn::Sub': 'arn:${AWS::Partition}:iam::${AWS::AccountId}:root' } }, Action: 'dynamodb:GetItem', Resource: '*' }] };
    const sent = mapTable({ ...KEYS, ResourcePolicy: { PolicyDocument: doc } }).create.ResourcePolicy;
    expect(sent).toBe(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::${ACCOUNT_TOKEN}:root"},"Action":"dynamodb:GetItem","Resource":"*"}]}`);
    expect(resolvePolicy({ Ref: 'AWS::Region' }, 'x')).toBe('us-east-1');
    expect(() => resolvePolicy({ Ref: 'Other' }, 'x')).toThrow(MapperError);
    expect(() => resolvePolicy({ 'Fn::Sub': '${Other}' }, 'x')).toThrow(MapperError);
    expect(() => resolvePolicy({ 'Fn::GetAtt': ['R', 'Arn'] }, 'x')).toThrow(MapperError);
  });

  test('unknown fields, intrinsics, other resources and the non-CreateTable specifications are errors, never dropped', () => {
    expect(() => mapTable({ ...KEYS, Foo: 1 })).toThrow(MapperError);
    expect(() => mapTable({ ...KEYS, SSESpecification: { Enabled: true } })).toThrow(MapperError);
    expect(() => mapTable({ ...KEYS, TableName: { Ref: 'P' } })).toThrow(MapperError);
    expect(() => mapTable({ ...KEYS, KinesisStreamSpecification: { StreamArn: 'arn' } })).toThrow(MapperError);
    expect(() => mapTable({ ...KEYS, ImportSourceSpecification: {} })).toThrow(MapperError);
    expect(() => mapTable({ ...KEYS, StreamSpecification: { StreamViewType: 'KEYS_ONLY', ResourcePolicy: {} } })).toThrow(MapperError);
    expect(() => mapTable({ ...KEYS, ProvisionedThroughput: { ReadCapacityUnits: 1.5, WriteCapacityUnits: 1 } })).toThrow(MapperError);
    expect(() => mapTable({ ...KEYS, TimeToLiveSpecification: { AttributeName: 'x' } })).toThrow(MapperError);
    expect(() => tableOf({ Resources: { T: { Type: 'AWS::DynamoDB::Table' }, S: { Type: 'AWS::Kinesis::Stream' } } })).toThrow(MapperError);
    expect(() => tableOf({ Resources: {} })).toThrow(MapperError);
  });

  test('round trip: Describe* is read back in the CreateTable shape; KMS key id and index order are not compared', () => {
    const plan = mapTable({
      ...KEYS,
      BillingMode: 'PAY_PER_REQUEST',
      SSESpecification: { SSEEnabled: true, SSEType: 'KMS', KMSMasterKeyId: 'alias/aws/dynamodb' },
      GlobalSecondaryIndexes: ['b', 'a'].map((n) => ({ IndexName: n, KeySchema: [{ AttributeName: 'pk', KeyType: 'HASH' }], Projection: { ProjectionType: 'KEYS_ONLY' } })),
    });
    const described = describeView({
      TableName: 'tbl',
      AttributeDefinitions: KEYS.AttributeDefinitions,
      KeySchema: KEYS.KeySchema,
      BillingModeSummary: { BillingMode: 'PAY_PER_REQUEST' },
      ProvisionedThroughput: { ReadCapacityUnits: 0, WriteCapacityUnits: 0, NumberOfDecreasesToday: 0 },
      SSEDescription: { Status: 'ENABLED', SSEType: 'KMS', KMSMasterKeyArn: 'arn:aws:kms:us-east-1:000000000000:key/x' },
      GlobalSecondaryIndexes: ['a', 'b'].map((n) => ({ IndexName: n, KeySchema: KEYS.KeySchema, Projection: { ProjectionType: 'KEYS_ONLY' }, IndexStatus: 'ACTIVE' })),
    });
    expect(subsetMismatches(canonicalJson(expectedView(plan, 'tbl', '000000000000')), canonicalJson({ create: described }))).toEqual([]);
    expect(describeView({ TableName: 't' })).toMatchObject({ BillingMode: 'PROVISIONED', TableClass: 'STANDARD', SSESpecification: { Enabled: false } });
    // PITR の期間が戻らなければ不一致
    const pitr = mapTable({ ...KEYS, PointInTimeRecoverySpecification: { PointInTimeRecoveryEnabled: true, RecoveryPeriodInDays: 10 } });
    expect(subsetMismatches(canonicalJson(expectedView(pitr, 't', '0')), canonicalJson({ create: { TableName: 't', ...KEYS }, pitr: { PointInTimeRecoveryEnabled: true } })))
      .toEqual(['pitr.RecoveryPeriodInDays: missing in Get response']);
  });

  test('selects Table rules only, not GlobalTable ones', () => {
    const ids = ['pf-dynamodb-lsi-count', 'pf-dynamodb-global-table-lsi-count', 'pf-s3-website-empty-condition'];
    expect(dynamodbTable.selectRules(ids)).toEqual(['pf-dynamodb-lsi-count']);
  });

  test('every target rule maps (or is declared not applicable), and its mutants cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'dynamodb');
    const ids = dynamodbTable.selectRules(fs.readdirSync(dir));
    expect(ids.length).toBeGreaterThanOrEqual(25);
    const seen: any[] = [];
    for (const id of ids) {
      if (dynamodbTable.notApplicable?.[id]) continue;
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => dynamodbTable.toApiInput(read(k))).not.toThrow();
      expect(generatorsFor(id).length).toBeGreaterThan(1);
      for (const [, t] of dynamodbTable.mutants(id, read('pass'), read('fail'))) {
        try {
          seen.push(dynamodbTable.toApiInput(t));
        } catch (e) {
          if (!(e instanceof MapperError)) throw e;
        }
      }
    }
    const has = (pred: (p: any) => boolean) => seen.some(pred);
    expect(has((p) => p.create.LocalSecondaryIndexes?.length === 6)).toBe(true);
    expect(has((p) => p.create.KeySchema?.length === 3)).toBe(true);
    expect(has((p) => p.create.TableName?.length === 256)).toBe(true);
    expect(has((p) => p.create.WarmThroughput?.ReadUnitsPerSecond === 11999)).toBe(true);
    expect(has((p) => p.pitr?.RecoveryPeriodInDays === 36)).toBe(true);
    expect(has((p) => p.ttl && p.ttl.AttributeName === undefined)).toBe(true);
    expect(has((p) => p.create.SSESpecification?.Enabled === false && p.create.SSESpecification?.SSEType !== undefined)).toBe(true);
    expect(has((p) => p.create.VectorIndexes && p.create.BillingMode === 'PROVISIONED')).toBe(true);
    expect(has((p) => p.contributorInsights?.some((c: any) => c.ContributorInsightsMode === 'ALL_KEYS'))).toBe(true);
    const projected = (p: any) => (p.create.GlobalSecondaryIndexes ?? [])
      .reduce((n: number, g: any) => n + (g.Projection?.NonKeyAttributes?.length ?? 0), 0);
    expect(has((p) => projected(p) === 101)).toBe(true);
  });
});
