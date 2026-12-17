// emulator-sweep の CloudWatch Synthetics マッパー（scripts/emulator/synthetics.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  canaryView, kvMap, localizeAccounts, mapResource, rerandomize, resolveValue, runtimeStandIn, scriptFileName, synthetics, toApiInput,
} from '../scripts/emulator/synthetics';

const NS = 'AWS::Synthetics::';
const ROLE = { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: {} } };
const CANARY = {
  Name: 'cdkpf-c',
  ArtifactS3Location: { 'Fn::Sub': 's3://cdkpf-fixtures-${AWS::AccountId}/a' },
  ExecutionRoleArn: { 'Fn::GetAtt': ['Role', 'Arn'] },
  RuntimeVersion: 'syn-nodejs-puppeteer-17.0',
  StartCanaryAfterCreation: false,
  Schedule: { Expression: 'rate(60 minutes)', DurationInSeconds: '0', RetryConfig: { MaxRetries: 1 } },
  Code: { Handler: 'index.handler', Script: 'exports.handler = async () => {};' },
};

describe('emulator-sweep Synthetics mapper', () => {
  test('a canary maps to CreateCanary with the API names, the script zipped where the handler puts it', () => {
    const c = mapResource(`${NS}Canary`, {
      ...CANARY,
      SuccessRetentionPeriod: 7,
      FailureRetentionPeriod: '14',
      VPCConfig: { VpcId: 'vpc-1', SubnetIds: ['subnet-1'], SecurityGroupIds: ['sg-1'] },
      RunConfig: { TimeoutInSeconds: 60, ActiveTracing: 'true', EnvironmentVariables: { K: 'v' } },
      Tags: [{ Key: 'k', Value: 'v' }],
      ArtifactConfig: { S3Encryption: { EncryptionMode: 'SSE_S3' } },
      DeleteLambdaResourcesOnCanaryDeletion: true,
      Replicas: [{ Location: 'us-west-2' }],
    }, 'Canary', { Role: ROLE }) as any;
    expect(c.kind).toBe('canary');
    expect(c.input.start).toBe(false);
    expect(c.input.create).toEqual({
      Name: 'cdkpf-c',
      Code: { Handler: 'index.handler', ZipFile: { name: 'nodejs/node_modules/index.js', text: 'exports.handler = async () => {};' } },
      ArtifactS3Location: 's3://cdkpf-fixtures-000000000000/a',
      ExecutionRoleArn: 'arn:aws:iam::000000000000:role/Role',
      RuntimeVersion: 'syn-nodejs-puppeteer-11.0',
      Schedule: { Expression: 'rate(60 minutes)', DurationInSeconds: 0, RetryConfig: { MaxRetries: 1 } },
      SuccessRetentionPeriodInDays: 7,
      FailureRetentionPeriodInDays: 14,
      VpcConfig: { SubnetIds: ['subnet-1'], SecurityGroupIds: ['sg-1'] },
      RunConfig: { TimeoutInSeconds: 60, ActiveTracing: true, EnvironmentVariables: { K: 'v' } },
      Tags: { k: 'v' },
      ArtifactConfig: { S3Encryption: { EncryptionMode: 'SSE_S3' } },
      AddReplicaLocations: [{ Location: 'us-west-2' }],
    });
    // GetCanary が返さない書き込み専用の項目は往復比較から外す
    const v = canaryView(c.input.create) as any;
    expect(v.Code).toEqual({ Handler: 'index.handler' });
    expect(v.RunConfig).toEqual({ ActiveTracing: true, TimeoutInSeconds: 60 });
    expect(v.AddReplicaLocations).toBeUndefined();
  });

  test('runtimes the emulator does not list are replaced by its newest of the same line', () => {
    expect(runtimeStandIn('syn-nodejs-puppeteer-17.0', 'x')).toBe('syn-nodejs-puppeteer-11.0');
    expect(runtimeStandIn('syn-nodejs-playwright-9.1', 'x')).toBe('syn-nodejs-playwright-3.0');
    expect(runtimeStandIn('syn-python-selenium-12.0', 'x')).toBe('syn-python-selenium-5.1');
    expect(runtimeStandIn('syn-nodejs-puppeteer-7.0', 'x')).toBe('syn-nodejs-puppeteer-7.0');
    expect(runtimeStandIn('syn-nodejs-puppeteer-99.0', 'x')).toBe('syn-nodejs-puppeteer-99.0');
    expect(runtimeStandIn('syn-nodejs-2.2', 'x')).toBe('syn-nodejs-2.2');
    expect(() => runtimeStandIn('syn-java-3.0', 'x')).toThrow(MapperError);
    expect(() => runtimeStandIn('syn-nodejs-5.5', 'x')).toThrow(MapperError);
    expect(scriptFileName('syn-python-selenium-5.1', 'canary.handler')).toBe('python/canary.py');
    expect(scriptFileName('syn-nodejs-playwright-3.0', 'index.handler')).toBe('index.js');
  });

  test('unknown, read-only and update-only fields are mapper errors', () => {
    expect(() => mapResource(`${NS}Canary`, { ...CANARY, Bogus: 1 }, 'C', { Role: ROLE })).toThrow(/unhandled fields in C: Bogus/);
    expect(() => mapResource(`${NS}Canary`, { ...CANARY, VisualReference: { BaseCanaryRunId: 'x' } }, 'C', { Role: ROLE })).toThrow(MapperError);
    expect(() => mapResource(`${NS}Canary`, { ...CANARY, Code: { SourceLocationArn: 'x' } }, 'C', { Role: ROLE })).toThrow(/SourceLocationArn/);
    expect(() => mapResource(`${NS}Canary`, { ...CANARY, Replicas: [{ Location: 'x', Tags: [] }] }, 'C', { Role: ROLE })).toThrow(/Tags/);
    expect(() => kvMap([{ Key: 'a', Value: '1' }, { Key: 'a', Value: '2' }], 'Tags')).toThrow(/duplicate Key/);
    expect(() => toApiInput({ Resources: { Q: { Type: 'AWS::SQS::Queue', Properties: {} }, C: { Type: `${NS}Canary`, Properties: CANARY } } })).toThrow(/unsupported resources/);
  });

  test('stand-ins for references, account rewriting, groups after canaries', () => {
    const resources = { Layer: { Type: 'AWS::Lambda::LayerVersion', Properties: { LayerName: 'l' } }, Canary: { Type: `${NS}Canary`, Properties: CANARY } };
    expect(resolveValue({ Ref: 'Layer' }, resources, 'x')).toBe('arn:aws:lambda:us-east-1:000000000000:layer:l:1');
    expect(resolveValue({ 'Fn::Sub': 'arn:aws:synthetics:${AWS::Region}:${AWS::AccountId}:canary:${Canary}' }, resources, 'x'))
      .toBe('arn:aws:synthetics:us-east-1:000000000000:canary:cdkpf-c');
    expect(localizeAccounts('arn:aws:iam::000000000000:role/a arn:aws:iam::123456789012:role/b')).toBe('arn:aws:iam::999999999999:role/a arn:aws:iam::000000000000:role/b');
    const api = toApiInput({
      Resources: {
        Role: ROLE,
        A: { Type: `${NS}Group`, Properties: { Name: 'g', ResourceArns: [{ 'Fn::Sub': 'arn:aws:synthetics:us-east-1:${AWS::AccountId}:canary:${Z}' }] } },
        Z: { Type: `${NS}Canary`, Properties: CANARY },
      },
    });
    expect(api.calls.map((c) => c.logicalId)).toEqual(['Z', 'A']);
    expect((api.calls[1].input as any).resourceArns).toEqual(['arn:aws:synthetics:us-east-1:000000000000:canary:cdkpf-c']);
    const r = rerandomize('cdkpf-C_9');
    expect(r).toMatch(/^[a-z]{5}-[A-Z]_[0-9]$/);
  });

  test('every template of the Synthetics rules maps', () => {
    const root = path.join(__dirname, '..', 'rules', 'synthetics');
    let n = 0;
    for (const r of fs.readdirSync(root)) {
      for (const f of fs.readdirSync(path.join(root, r, 'templates'))) {
        expect(() => toApiInput(JSON.parse(fs.readFileSync(path.join(root, r, 'templates', f), 'utf8')))).not.toThrow();
        n++;
      }
    }
    expect(n).toBeGreaterThan(30);
  });

  test('mutants change one aspect and start with the two controls', () => {
    const pass = { Resources: { Role: ROLE, C: { Type: `${NS}Canary`, Properties: CANARY } } };
    const fail = { Resources: { Role: ROLE, C: { Type: `${NS}Canary`, Properties: { ...CANARY, Code: { Handler: 'index.handler' } } } } };
    const ms = [...synthetics.mutants('r', pass, fail)];
    expect(ms[0][0]).toBe('base-pass');
    expect(ms[1][0]).toBe('base-fail');
    expect(ms.some(([k, t]) => k === 'schedule' && t.Resources.C.Properties.Schedule.Expression === 'rate(61 minutes)')).toBe(true);
    expect(ms.some(([k, t]) => k === 'name' && t.Resources.C.Properties.Name === 'a'.repeat(256))).toBe(true);
    expect(ms.some(([k]) => k === 'fail-diff')).toBe(true);
  });
});
