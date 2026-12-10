// emulator-sweep の Firehose 配信ストリーム マッパー（scripts/emulator/firehose-deliverystream.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { canonicalJson, MapperError, subsetMismatches } from '../scripts/emulator/family';
import {
  ACCOUNT_TOKEN, arnToken, byParameterName, expectedDescription, firehoseDeliveryStream, mapDeliveryStream, mapPrereq, placeholdersIn,
  plan, refToken, renameLiteral, streamOf, substitute, toApiInput,
} from '../scripts/emulator/firehose-deliverystream';

const ROLE = { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Statement: [] } } };
const BUCKET = { Type: 'AWS::S3::Bucket', Properties: {} };
const s3 = { RoleARN: { 'Fn::GetAtt': ['R', 'Arn'] }, BucketARN: { 'Fn::GetAtt': ['B', 'Arn'] } };
const tpl = (props: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({
  Resources: { B: BUCKET, R: ROLE, DS: { Type: 'AWS::KinesisFirehose::DeliveryStream', Properties: props }, ...extra },
});

describe('emulator-sweep Firehose delivery stream mapper', () => {
  test('CloudFormation properties follow the SDK model: same names, numbers and booleans from strings, nothing invented', () => {
    const m = mapDeliveryStream({
      DeliveryStreamName: 'n',
      DeliveryStreamType: 'DirectPut',
      ExtendedS3DestinationConfiguration: {
        ...s3,
        BufferingHints: { SizeInMBs: '64', IntervalInSeconds: 60 },
        DynamicPartitioningConfiguration: { Enabled: 'true' },
        ProcessingConfiguration: { Enabled: true, Processors: [{ Type: 'Lambda', Parameters: [{ ParameterName: 'NumberOfRetries', ParameterValue: 3 }] }] },
      },
      Tags: [{ Key: 'k', Value: 'v' }],
    }, tpl({}).Resources);
    expect(m.DeliveryStreamName).toBe('n');
    expect(m.input).toEqual({
      DeliveryStreamType: 'DirectPut',
      ExtendedS3DestinationConfiguration: {
        RoleARN: arnToken('R'),
        BucketARN: arnToken('B'),
        BufferingHints: { SizeInMBs: 64, IntervalInSeconds: 60 },
        DynamicPartitioningConfiguration: { Enabled: true },
        ProcessingConfiguration: { Enabled: true, Processors: [{ Type: 'Lambda', Parameters: [{ ParameterName: 'NumberOfRetries', ParameterValue: '3' }] }] },
      },
      Tags: [{ Key: 'k', Value: 'v' }],
    });
    expect(mapDeliveryStream(undefined).input).toEqual({});
  });

  test('the two names CloudFormation spells differently are renamed', () => {
    const m = mapDeliveryStream({
      IcebergDestinationConfiguration: { CatalogConfiguration: { CatalogArn: 'arn:aws:glue:us-east-1:123456789012:catalog' }, s3BackupMode: 'FailedDataOnly' },
    });
    expect(m.input).toEqual({
      IcebergDestinationConfiguration: { CatalogConfiguration: { CatalogARN: 'arn:aws:glue:us-east-1:123456789012:catalog' }, S3BackupMode: 'FailedDataOnly' },
    });
  });

  test('unknown fields, API-only spellings, wrong types and unsupported resources are mapper errors', () => {
    expect(() => mapDeliveryStream({ Nope: 1 })).toThrow(MapperError);
    expect(() => mapDeliveryStream({ ExtendedS3DestinationConfiguration: { Nope: 1 } })).toThrow(MapperError);
    // the API spelling in a CloudFormation template is not what CloudFormation sends
    expect(() => mapDeliveryStream({ IcebergDestinationConfiguration: { CatalogConfiguration: { CatalogARN: 'x' } } })).toThrow(MapperError);
    expect(() => mapDeliveryStream({ DatabaseSourceConfiguration: { Digest: 'x' } })).toThrow(MapperError);
    expect(() => mapDeliveryStream({ ExtendedS3DestinationConfiguration: { BufferingHints: { SizeInMBs: 'many' } } })).toThrow(MapperError);
    expect(() => mapDeliveryStream({ ExtendedS3DestinationConfiguration: { DynamicPartitioningConfiguration: { Enabled: 'yes' } } })).toThrow(MapperError);
    expect(() => mapDeliveryStream({ ExtendedS3DestinationConfiguration: { RoleARN: { 'Fn::GetAtt': ['Nope', 'Arn'] } } })).toThrow(MapperError);
    expect(() => mapDeliveryStream({ ExtendedS3DestinationConfiguration: { RoleARN: { 'Fn::If': ['c', 'a', 'b'] } } })).toThrow(MapperError);
    expect(() => plan({ Resources: { B: BUCKET } })).toThrow(MapperError);
    expect(() => plan(tpl({}, { Dom: { Type: 'AWS::OpenSearchService::Domain', Properties: {} } }))).toThrow(MapperError);
    expect(() => mapPrereq('AWS::S3::Bucket', { VersioningConfiguration: {} }, {}, 'B')).toThrow(MapperError);
    expect(() => mapPrereq('AWS::IAM::Role', {}, {}, 'R')).toThrow(MapperError);
    expect(() => mapPrereq('AWS::Lambda::Function', { Code: { S3Bucket: 'b' } }, {}, 'F')).toThrow(MapperError);
  });

  test('prerequisites: Kinesis streams default to PROVISIONED, keys to ENCRYPT_DECRYPT, Glue inputs follow the Glue model', () => {
    expect(mapPrereq('AWS::Kinesis::Stream', {}, {}, 'S')).toEqual({ kind: 'stream', name: undefined, input: { StreamModeDetails: { StreamMode: 'PROVISIONED' }, ShardCount: 1 } });
    expect(mapPrereq('AWS::KMS::Key', {}, {}, 'K')).toEqual({ kind: 'key', input: { KeyUsage: 'ENCRYPT_DECRYPT' } });
    const resources = { Db: { Type: 'AWS::Glue::Database' } };
    expect(mapPrereq('AWS::Glue::Table', { CatalogId: { Ref: 'AWS::AccountId' }, DatabaseName: { Ref: 'Db' }, TableInput: { Name: 't', StorageDescriptor: { Columns: [{ Name: 'c', Type: 'string' }] } } }, resources, 'T'))
      .toEqual({ kind: 'glueTable', catalogId: ACCOUNT_TOKEN, database: refToken('Db'), input: { Name: 't', StorageDescriptor: { Columns: [{ Name: 'c', Type: 'string' }] } } });
    expect(() => mapPrereq('AWS::Glue::Table', { DatabaseName: 'd', TableInput: { Name: 't', Nope: 1 } }, {}, 'T')).toThrow(MapperError);
  });

  test('Fn::Join / Select / Split over AWS::StackId give a deterministic name', () => {
    const name = {
      'Fn::Join': ['_', ['cdkpf_fh', { 'Fn::Select': [0, { 'Fn::Split': ['-', { 'Fn::Select': [2, { 'Fn::Split': ['/', { Ref: 'AWS::StackId' }] }] }] }] }]],
    };
    const p = mapPrereq('AWS::Glue::Database', { DatabaseInput: { Name: name } }, {}, 'Db');
    expect(p).toEqual({ kind: 'glueDatabase', catalogId: undefined, input: { Name: 'cdkpf_fh_0f1e2d3c' } });
  });

  test('localization: tokens, the template account and placeholders for resources the template does not define', () => {
    const made = { R: { ref: 'cdkpf-R-1', arn: 'arn:aws:iam::000000000000:role/cdkpf-R-1' } };
    expect(substitute(`${arnToken('R')} ${ACCOUNT_TOKEN} arn:aws:kinesis:us-east-1:123456789012:stream/src arn:aws:iam::999988887777:role/o`, '000000000000', made))
      .toBe('arn:aws:iam::000000000000:role/cdkpf-R-1 000000000000 arn:aws:kinesis:us-east-1:000000000000:stream/src arn:aws:iam::999988887777:role/o');
    const s = JSON.stringify({
      a: 'arn:aws:iam::000000000000:role/firehose-role',
      b: 'arn:aws:kinesis:us-east-1:000000000000:stream/src',
      c: 'arn:aws:s3:::my-backup-bucket',
      d: 'arn:aws:iam::999988887777:role/other',
      e: 'arn:aws:kinesis:us-west-2:000000000000:stream/x',
    });
    expect(placeholdersIn(s, '000000000000')).toEqual({ roles: ['firehose-role'], streams: ['src'], buckets: ['my-backup-bucket'] });
    const r = renameLiteral('my-stream_1.x');
    expect(r).toHaveLength(13);
    expect(r).toMatch(/^[A-Za-z0-9]{2}-[A-Za-z0-9]{6}_[A-Za-z0-9]\.[A-Za-z0-9]$/);
  });

  test('round trip: Describe names, secrets left out, processor parameters compared by name', () => {
    const input = {
      DeliveryStreamType: 'KinesisStreamAsSource',
      KinesisStreamSourceConfiguration: { KinesisStreamARN: 'k', RoleARN: 'r' },
      HttpEndpointDestinationConfiguration: { EndpointConfiguration: { Url: 'https://x', AccessKey: 'secret' }, S3Configuration: { RoleARN: 'r', BucketARN: 'b' } },
    };
    expect(expectedDescription(input)).toEqual({
      DeliveryStreamType: 'KinesisStreamAsSource',
      Source: { KinesisStreamSourceDescription: { KinesisStreamARN: 'k', RoleARN: 'r' } },
      Destinations: [{ HttpEndpointDestinationDescription: { EndpointConfiguration: { Url: 'https://x' }, S3DestinationDescription: { RoleARN: 'r', BucketARN: 'b' } } }],
    });
    const sent = { P: { Parameters: [{ ParameterName: 'LambdaArn', ParameterValue: 'a' }] } };
    const got = { P: { Parameters: [{ ParameterName: 'NumberOfRetries', ParameterValue: '3' }, { ParameterName: 'LambdaArn', ParameterValue: 'a' }] } };
    expect(subsetMismatches(canonicalJson(byParameterName(sent)), canonicalJson(byParameterName(got)))).toEqual([]);
  });

  test('mutants change one aspect of the first delivery stream and add only the prerequisites they reference', () => {
    const pass = tpl({ DeliveryStreamType: 'DirectPut', ExtendedS3DestinationConfiguration: s3 });
    const ms = [...firehoseDeliveryStream.mutants('pf-firehose-x', pass, pass)];
    expect(ms[0][0]).toBe('base-pass');
    const kinds = new Set(ms.map(([k]) => k));
    for (const k of ['type', 'kinesis-source', 'stream-encryption', 'prefix', 'processing', 'dynamic-partitioning', 'tags', 'name', 'destinations']) expect(kinds).toContain(k);
    for (const [kind, t] of ms) {
      expect(streamOf(t)).toBe('DS');
      const extra = Object.keys(t.Resources).filter((id) => !['B', 'R', 'DS'].includes(id));
      for (const id of extra) expect(JSON.stringify(t.Resources.DS.Properties)).toContain(id === 'CdkpfLogs' ? 'CdkpfLogStream' : id);
      if (kind !== 'base-pass') expect(() => toApiInput(t)).not.toThrow();
    }
  });

  test('every pass template of the selected rules either maps or fails with a MapperError', () => {
    const dir = path.join(__dirname, '..', 'rules', 'firehose');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-firehose-'));
    expect(firehoseDeliveryStream.selectRules(ids)).toEqual([...ids].sort());
    let mapped = 0;
    for (const id of ids) {
      for (const kind of ['pass', 'fail']) {
        const t = JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${kind}.template.json`), 'utf8'));
        try {
          toApiInput(t);
          mapped++;
        } catch (e) {
          expect(e).toBeInstanceOf(MapperError);
        }
      }
    }
    expect(mapped).toBeGreaterThan(100);
  });
});
