// emulator-sweep の Secrets Manager マッパー（scripts/emulator/secretsmanager-secret.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  order, rotationRoundTrip, secretRoundTrip, secretsmanagerSecret, SecretStep, substitute, TOKEN, toApiInput,
} from '../scripts/emulator/secretsmanager-secret';

const ST = 'AWS::SecretsManager::Secret';
const tpl = (resources: Record<string, unknown>) => ({ Resources: resources });
const secret = (props: unknown) => ({ Type: ST, Properties: props });

describe('emulator-sweep Secrets Manager mapper', () => {
  test('a secret maps to CreateSecret; ReplicaRegions become AddReplicaRegions and pseudo parameters become tokens', () => {
    const [s] = toApiInput(tpl({
      S: secret({
        Name: 'n',
        Description: 'd',
        KmsKeyId: { 'Fn::Sub': 'arn:${AWS::Partition}:kms:${AWS::Region}:${AWS::AccountId}:key/k' },
        SecretString: 'v',
        ReplicaRegions: [{ Region: 'us-west-2', KmsKeyId: 'alias/aws/secretsmanager' }, { Region: { Ref: 'AWS::Region' } }],
        Tags: [{ Key: 'k', Value: 'v' }],
      }),
    })) as SecretStep[];
    expect(s.input).toEqual({
      Name: 'n',
      Description: 'd',
      KmsKeyId: `arn:aws:kms:${TOKEN.region}:${TOKEN.account}:key/k`,
      SecretString: 'v',
      AddReplicaRegions: [{ Region: 'us-west-2', KmsKeyId: 'alias/aws/secretsmanager' }, { Region: TOKEN.region }],
      Tags: [{ Key: 'k', Value: 'v' }],
    });
    expect(substitute(String(s.input.KmsKeyId), '000000000000', 'us-east-1', { secrets: {}, functions: {} })).toBe('arn:aws:kms:us-east-1:000000000000:key/k');
  });

  test('GenerateSecretString becomes a GetRandomPassword input plus the template; handler-side checks are mapper errors', () => {
    const [s] = toApiInput(tpl({
      S: secret({ GenerateSecretString: { PasswordLength: '32', ExcludeNumbers: 'true', SecretStringTemplate: '{"u":"a"}', GenerateStringKey: 'p' } }),
    })) as SecretStep[];
    expect(s.input.Name).toBe(TOKEN.generated);
    expect(s.generate).toEqual({ PasswordLength: 32, ExcludeNumbers: true });
    expect(s.template).toEqual({ json: { u: 'a' }, key: 'p' });
    expect(() => toApiInput(tpl({ S: secret({ SecretString: 'x', GenerateSecretString: {} }) }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ S: secret({ GenerateSecretString: { SecretStringTemplate: '{}' } }) }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ S: secret({ GenerateSecretString: { SecretStringTemplate: 'x', GenerateStringKey: 'p' } }) }))).toThrow(MapperError);
  });

  test('unknown fields, other resources, the transform and HostedRotationLambda are errors, never dropped', () => {
    expect(() => toApiInput(tpl({ S: secret({ Foo: 1 }) }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ S: secret({}), Q: { Type: 'AWS::SQS::Queue' } }))).toThrow(MapperError);
    expect(() => toApiInput({ Transform: 'AWS::SecretsManager-2024-09-16', Resources: { S: secret({}) } })).toThrow(MapperError);
    expect(() => toApiInput(tpl({
      S: secret({}),
      R: { Type: 'AWS::SecretsManager::RotationSchedule', Properties: { SecretId: { Ref: 'S' }, HostedRotationLambda: { RotationType: 'MySQLSingleUser' } } },
    }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ S: secret({ Name: { Ref: 'Other' } }) }))).toThrow(MapperError);
  });

  test('resources are sent in dependency order; a resource policy object is sent as JSON with the secret ARN token', () => {
    const t = tpl({
      A: { Type: 'AWS::SecretsManager::ResourcePolicy', Properties: { SecretId: { Ref: 'Z' }, ResourcePolicy: { Version: '2012-10-17', Statement: [] }, BlockPublicPolicy: 'true' } },
      Z: secret({}),
    });
    expect(order(t.Resources)).toEqual(['Z', 'A']);
    const [, p] = toApiInput(t);
    expect(p.kind).toBe('policy');
    expect((p as any).input).toEqual({ SecretId: TOKEN.secretArn('Z'), ResourcePolicy: '{"Version":"2012-10-17","Statement":[]}', BlockPublicPolicy: true });
  });

  test('round trips compare names, tags as a set, generated templates and rotation rules', () => {
    const step: SecretStep = { kind: 'secret', id: 'S', input: { Name: 'n' }, generate: {}, template: { json: { u: 'a' }, key: 'p' } };
    const sent = { Name: 'n', SecretString: '{"u":"a","p":"x"}', Tags: [{ Key: 'a', Value: '1' }, { Key: 'b', Value: '2' }] };
    const desc = { Name: 'n', Tags: [{ Key: 'b', Value: '2' }, { Key: 'a', Value: '1' }] };
    expect(secretRoundTrip(sent, step, desc, '{"p":"y","u":"a"}')).toEqual([]);
    expect(secretRoundTrip(sent, step, desc, '{"u":"a"}')).toHaveLength(1);
    expect(rotationRoundTrip({ RotationLambdaARN: 'a', RotationRules: { ScheduleExpression: 'rate(4 hours)' } },
      { RotationEnabled: true, RotationLambdaARN: 'a', RotationRules: { ScheduleExpression: 'rate(4 hours)' } })).toEqual([]);
    expect(rotationRoundTrip({ RotationRules: { AutomaticallyAfterDays: 30 } }, { RotationEnabled: true, RotationRules: {} })).toHaveLength(1);
  });

  test('templates of every applicable rule map, and mutants reach the boundaries', () => {
    const dir = path.join(__dirname, '..', 'rules', 'secretsmanager');
    const fam = secretsmanagerSecret;
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-secretsmanager-'));
    expect(ids.length).toBeGreaterThanOrEqual(10);
    const seen: any[] = [];
    for (const id of ids) {
      if (fam.notApplicable?.[id]) continue;
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => toApiInput(read(k))).not.toThrow();
      for (const [, t] of fam.mutants(id, read('pass'), read('fail'))) {
        try { seen.push(...toApiInput(t)); } catch (e) { if (!(e instanceof MapperError)) throw e; }
      }
    }
    const has = (pred: (s: any) => boolean) => seen.some(pred);
    expect(has((s) => s.kind === 'secret' && s.generate?.PasswordLength === 4097)).toBe(true);
    expect(has((s) => s.kind === 'secret' && typeof s.input.Name === 'string' && s.input.Name.length === 513)).toBe(true);
    expect(has((s) => s.kind === 'policy' && s.input.BlockPublicPolicy === true && s.input.ResourcePolicy.includes('"Principal":"*"'))).toBe(true);
    expect(has((s) => s.kind === 'rotation' && s.input.RotationRules?.ScheduleExpression === 'rate(3 hours)')).toBe(true);
    expect(has((s) => s.kind === 'rotation' && s.input.RotationRules?.Duration === '25h')).toBe(true);
  });
});
