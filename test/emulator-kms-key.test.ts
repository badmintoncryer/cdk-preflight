// emulator-sweep の KMS キー マッパー（scripts/emulator/kms-key.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  ACCOUNT_TOKEN, arnToken, collapseSingletons, EMULATOR_KEY_QUOTA, keyIdToken, kmsKey, mapAlias, mapKey, mapReplica, plan, policyString,
  regionOfKey, substitute,
} from '../scripts/emulator/kms-key';

const ROOT = { 'Fn::Sub': 'arn:${AWS::Partition}:iam::${AWS::AccountId}:root' };

describe('emulator-sweep KMS key mapper', () => {
  test('key properties become CreateKey input, rotation and Enabled false become extra calls', () => {
    expect(mapKey({
      KeySpec: 'RSA_2048',
      KeyUsage: 'SIGN_VERIFY',
      Origin: 'AWS_KMS',
      MultiRegion: 'true',
      Description: 'd',
      BypassPolicyLockoutSafetyCheck: false,
      KeyPolicy: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: ROOT }, Action: 'kms:*', Resource: '*' }] },
      Tags: [{ Key: 'k', Value: 'v' }],
      PendingWindowInDays: 7,
      Enabled: false,
    })).toEqual({
      create: {
        KeySpec: 'RSA_2048',
        KeyUsage: 'SIGN_VERIFY',
        Origin: 'AWS_KMS',
        MultiRegion: true,
        Description: 'd',
        BypassPolicyLockoutSafetyCheck: false,
        Policy: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::${ACCOUNT_TOKEN}:root"},"Action":"kms:*","Resource":"*"}]}`,
        Tags: [{ TagKey: 'k', TagValue: 'v' }],
      },
      disable: true,
    });
    // KeyUsage omitted: CloudFormation sends its default ENCRYPT_DECRYPT
    const D = { KeyUsage: 'ENCRYPT_DECRYPT' };
    expect(mapKey({ EnableKeyRotation: true, RotationPeriodInDays: '180' })).toEqual({ create: D, rotation: { RotationPeriodInDays: 180 } });
    expect(mapKey({ EnableKeyRotation: true })).toEqual({ create: D, rotation: {} });
    expect(mapKey({ EnableKeyRotation: false, Enabled: true })).toEqual({ create: D });
    expect(mapKey({ KeySpec: 'RSA_2048' })).toEqual({ create: { KeySpec: 'RSA_2048', ...D } });
    expect(mapKey(undefined)).toEqual({ create: D });
  });

  test('a KeyPolicy string is re-serialized when it is JSON and sent as is when it is not', () => {
    expect(policyString('{ "Version": "2012-10-17" }', {}, 'P')).toBe('{"Version":"2012-10-17"}');
    expect(policyString('{"Statement":[', {}, 'P')).toBe('{"Statement":[');
  });

  test('unknown fields, other intrinsics, rotation period without rotation and other resource types are mapper errors', () => {
    expect(() => mapKey({ Nope: 1 })).toThrow(MapperError);
    expect(() => mapKey({ Description: { Ref: 'Param' } })).toThrow(MapperError);
    expect(() => mapKey({ RotationPeriodInDays: 90 })).toThrow(MapperError);
    expect(() => mapKey({ KeyPolicy: { Statement: [{ Principal: { AWS: { 'Fn::GetAtt': ['Role', 'Arn'] } } }] } })).toThrow(MapperError);
    expect(() => mapKey({ Enabled: 'yes' })).toThrow(MapperError);
    expect(() => mapAlias({ AliasName: 'alias/x' })).toThrow(MapperError);
    expect(() => mapReplica({ KeyPolicy: {} })).toThrow(MapperError);
    expect(() => plan({ Resources: { T: { Type: 'AWS::SNS::Topic' } } })).toThrow(MapperError);
    expect(() => plan({ Resources: { K: { Type: 'AWS::KMS::Key', Condition: 'C' } } })).toThrow(MapperError);
  });

  test('a policy Condition block is not taken for an intrinsic', () => {
    const m = mapKey({ KeyPolicy: { Statement: [{ Condition: { StringEquals: { 'kms:CallerAccount': { Ref: 'AWS::AccountId' } } } }] } });
    expect(m.create.Policy).toBe(`{"Statement":[{"Condition":{"StringEquals":{"kms:CallerAccount":"${ACCOUNT_TOKEN}"}}}]}`);
  });

  test('aliases and replicas refer to template keys by token', () => {
    const t = {
      Resources: {
        Key: { Type: 'AWS::KMS::Key', Properties: { MultiRegion: true } },
        Replica: { Type: 'AWS::KMS::ReplicaKey', Properties: { PrimaryKeyArn: { 'Fn::GetAtt': ['Key', 'Arn'] }, Enabled: false, Description: 'r' } },
        A1: { Type: 'AWS::KMS::Alias', Properties: { AliasName: 'alias/a', TargetKeyId: { Ref: 'Key' } } },
        A2: { Type: 'AWS::KMS::Alias', Properties: { AliasName: 'alias/b', TargetKeyId: { 'Fn::GetAtt': ['Replica', 'KeyId'] } } },
        A3: { Type: 'AWS::KMS::Alias', Properties: { AliasName: 'alias/c', TargetKeyId: { 'Fn::Sub': 'arn:${AWS::Partition}:kms:eu-west-1:${AWS::AccountId}:key/x' } } },
      },
    };
    const p = plan(t);
    expect(p.replicas.Replica).toEqual({ primary: arnToken('Key'), replicate: { Description: 'r' }, disable: true });
    expect(p.aliases.A1.TargetKeyId).toBe(keyIdToken('Key'));
    expect(p.aliases.A2.TargetKeyId).toBe(keyIdToken('Replica'));
    expect(p.aliases.A3.TargetKeyId).toBe(`arn:aws:kms:eu-west-1:${ACCOUNT_TOKEN}:key/x`);
    // キーはレプリカを指せない
    const bad = { Resources: { ...t.Resources, Key: { Type: 'AWS::KMS::Key', Properties: { Description: { 'Fn::GetAtt': ['Replica', 'Arn'] } } } } };
    expect(() => plan(bad)).toThrow(MapperError);
  });

  test('tokens are substituted with what the call made', () => {
    const made = { Key: { keyId: 'k-1', arn: 'arn:aws:kms:us-east-1:000000000000:key/k-1', region: 'us-east-1' } };
    expect(substitute(`${arnToken('Key')} ${keyIdToken('Key')} ${ACCOUNT_TOKEN} ${keyIdToken('Other')}`, '000000000000', made))
      .toBe(`arn:aws:kms:us-east-1:000000000000:key/k-1 k-1 000000000000 ${keyIdToken('Other')}`);
    expect(regionOfKey('arn:aws:kms:us-west-2:1:key/mrk-1')).toBe('us-west-2');
    expect(regionOfKey('mrk-1')).toBe('us-east-1');
    expect(collapseSingletons({ Statement: [{ Resource: ['*'], Action: ['a', 'b'] }] })).toEqual({ Statement: { Resource: '*', Action: ['a', 'b'] } });
    expect(EMULATOR_KEY_QUOTA.test('The request was rejected because a quota was exceeded: this emulator holds at most 500 KMS keys.')).toBe(true);
  });

  test('every fixture of the KMS rules maps, and every mutant either maps or is a mapper error', () => {
    const dir = path.join(__dirname, '..', 'rules', 'kms');
    for (const id of kmsKey.selectRules(fs.readdirSync(dir))) {
      const tdir = path.join(dir, id, 'templates');
      const read = (f: string) => JSON.parse(fs.readFileSync(path.join(tdir, f), 'utf8'));
      for (const f of fs.readdirSync(tdir)) expect(() => kmsKey.toApiInput(read(f))).not.toThrow();
      let n = 0;
      for (const [, t] of kmsKey.mutants(id, read('pass.template.json'), read('fail.template.json'))) {
        try {
          kmsKey.toApiInput(t);
        } catch (e) {
          if (!(e instanceof MapperError)) throw e;
        }
        n++;
      }
      expect(n).toBeGreaterThan(50);
      for (const [, t] of kmsKey.removalCandidates(read('pass.template.json'))) {
        try {
          kmsKey.toApiInput(t);
        } catch (e) {
          expect(e).toBeInstanceOf(MapperError); // AliasName を外すなど
        }
      }
    }
  });
});
