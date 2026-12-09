// emulator-sweep の Cognito ユーザープール マッパー（scripts/emulator/cognito-userpool.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  cognitoUserPool, GENERATED_NAME, literal, mapUserPool, roundTripMismatches, selectUserPoolRules, toApiInput, userPoolOf, withProps,
} from '../scripts/emulator/cognito-userpool';
import { MapperError } from '../scripts/emulator/family';

const pool = (props: unknown) => ({ Resources: { UP: { Type: 'AWS::Cognito::UserPool', Properties: props } } });

describe('emulator-sweep Cognito user pool mapper', () => {
  test('UserPoolName becomes PoolName, a missing name is generated, other properties keep their names', () => {
    expect(mapUserPool({ UserPoolName: 'p', AutoVerifiedAttributes: ['email'], Policies: { PasswordPolicy: { MinimumLength: 8 } } }))
      .toEqual({ create: { PoolName: 'p', AutoVerifiedAttributes: ['email'], Policies: { PasswordPolicy: { MinimumLength: 8 } } } });
    expect(mapUserPool({})).toEqual({ create: { PoolName: GENERATED_NAME } });
    expect(mapUserPool({ Schema: [{ Name: 'n', AttributeDataType: 'Number', NumberAttributeConstraints: { MinValue: 1, MaxValue: '9' } }] }).create.Schema)
      .toEqual([{ Name: 'n', AttributeDataType: 'Number', NumberAttributeConstraints: { MinValue: '1', MaxValue: '9' } }]);
  });

  test('integer and boolean strings are converted as CloudFormation does', () => {
    expect(mapUserPool({ Policies: { PasswordPolicy: { MinimumLength: '8', RequireNumbers: 'true' } } }).create.Policies)
      .toEqual({ PasswordPolicy: { MinimumLength: 8, RequireNumbers: true } });
  });

  test('MfaConfiguration alone goes to CreateUserPool; with EnabledMfas everything goes to SetUserPoolMfaConfig', () => {
    expect(mapUserPool({ UserPoolName: 'p', MfaConfiguration: 'ON' })).toEqual({ create: { PoolName: 'p', MfaConfiguration: 'ON' } });
    expect(mapUserPool({ UserPoolName: 'p', MfaConfiguration: 'ON', EnabledMfas: ['SOFTWARE_TOKEN_MFA'] })).toEqual({
      create: { PoolName: 'p' },
      mfa: { MfaConfiguration: 'ON', SoftwareTokenMfaConfiguration: { Enabled: true } },
    });
    const sms = { SnsCallerArn: 'arn:aws:iam::1:role/r', ExternalId: 'x' };
    expect(mapUserPool({ MfaConfiguration: 'OPTIONAL', EnabledMfas: ['SMS_MFA', 'EMAIL_OTP'], SmsConfiguration: sms, SmsAuthenticationMessage: '{####}', EmailAuthenticationSubject: 's' }).mfa)
      .toEqual({
        MfaConfiguration: 'OPTIONAL',
        SmsMfaConfiguration: { SmsAuthenticationMessage: '{####}', SmsConfiguration: sms },
        EmailMfaConfiguration: { Subject: 's' },
      });
    expect(mapUserPool({ WebAuthnRelyingPartyID: 'example.com' })).toEqual({
      create: { PoolName: GENERATED_NAME }, mfa: { MfaConfiguration: 'OFF', WebAuthnConfiguration: { RelyingPartyId: 'example.com' } },
    });
  });

  test('Fn::Sub with pseudo parameters only is expanded with the emulator account and Region', () => {
    expect(literal({ 'Fn::Sub': 'arn:${AWS::Partition}:ses:${AWS::Region}:${AWS::AccountId}:identity/x' }, 'w'))
      .toBe('arn:aws:ses:us-east-1:000000000000:identity/x');
    expect(() => literal({ 'Fn::Sub': '${Other}' }, 'w')).toThrow(MapperError);
  });

  test('unknown fields, intrinsics, wrong types and other resources are errors, never dropped', () => {
    expect(() => mapUserPool({ KeyConfiguration: { KeyType: 'AWS_OWNED_KEY' } })).toThrow(MapperError);
    expect(() => mapUserPool({ Policies: { PasswordPolicy: { MinLength: 8 } } })).toThrow(MapperError);
    expect(() => mapUserPool({ SmsConfiguration: { EumsSms: {} } })).toThrow(MapperError);
    expect(() => mapUserPool({ UserPoolName: { Ref: 'P' } })).toThrow(MapperError);
    expect(() => mapUserPool({ LambdaConfig: { PreSignUp: { 'Fn::GetAtt': ['F', 'Arn'] } } })).toThrow(MapperError);
    expect(() => mapUserPool({ Policies: { PasswordPolicy: { MinimumLength: 8.5 } } })).toThrow(MapperError);
    expect(() => mapUserPool({ AutoVerifiedAttributes: 'email' })).toThrow(MapperError);
    expect(() => mapUserPool({ EnabledMfas: ['FOO'] })).toThrow(MapperError);
    expect(() => mapUserPool({ EmailAuthenticationMessage: '{####}' })).toThrow(MapperError);
    expect(() => userPoolOf({ Resources: { F: { Type: 'AWS::Lambda::Function', Properties: {} }, ...pool({}).Resources } })).toThrow(MapperError);
    expect(() => userPoolOf({ Resources: {} })).toThrow(MapperError);
  });

  test('several pools are all mapped in logical-id order; mutants keep only the first', () => {
    const t = { Resources: { B: pool({ UserPoolName: 'b' }).Resources.UP, A: pool({ UserPoolName: 'a' }).Resources.UP } };
    expect(toApiInput(t).map((i) => i.create.PoolName)).toEqual(['a', 'b']);
    expect(Object.keys(withProps(t, { UserPoolName: 'x' }).Resources)).toEqual(['A']);
  });

  test('round trip: PoolName is Name, Schema is matched in SchemaAttributes with custom: for non-standard names', () => {
    const sent = mapUserPool({ UserPoolName: 'p', Schema: [{ Name: 'email', Required: true }, { Name: 't', AttributeDataType: 'String' }] }).create;
    expect(roundTripMismatches(sent, {
      Name: 'p',
      SchemaAttributes: [{ Name: 'email', Required: true, Mutable: true }, { Name: 'custom:t', AttributeDataType: 'String' }],
    })).toEqual([]);
    expect(roundTripMismatches(sent, { Name: 'p', SchemaAttributes: [{ Name: 'email', Required: true }] }))
      .toEqual(['Schema[1] custom:t: missing in SchemaAttributes']);
  });

  test('selects only rules whose only resource type is the user pool', () => {
    const ids = ['pf-cognito-user-pool-name', 'pf-cognito-client-name', 'pf-cognito-trigger-lambda-permission', 'pf-cognito-read-attributes-exists', 'pf-s3-bucket-name'];
    expect(selectUserPoolRules(ids)).toEqual(['pf-cognito-user-pool-name']);
  });

  test('mutants of every target rule map, and cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'cognito');
    const ids = selectUserPoolRules(fs.readdirSync(dir));
    expect(ids.length).toBeGreaterThanOrEqual(45);
    const seen: any[] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => cognitoUserPool.toApiInput(read(k))).not.toThrow();
      for (const [, t] of cognitoUserPool.mutants(id, read('pass'), read('fail'))) {
        try { seen.push(...toApiInput(t)); } catch (e) { if (!(e instanceof MapperError)) throw e; }
      }
    }
    const has = (pred: (i: any) => boolean) => seen.some(pred);
    for (const n of [5, 6, 99, 100]) expect(has((i) => i.create.Policies?.PasswordPolicy?.MinimumLength === n)).toBe(true);
    expect(has((i) => i.mfa?.MfaConfiguration === 'OFF' && i.mfa?.SoftwareTokenMfaConfiguration)).toBe(true);
    expect(has((i) => i.create.MfaConfiguration === 'ON' && !i.create.SmsConfiguration)).toBe(true);
    expect(has((i) => i.create.UserPoolTier === 'LITE' && i.create.Policies?.PasswordPolicy?.PasswordHistorySize === 5)).toBe(true);
    expect(has((i) => i.create.Schema?.length === 51)).toBe(true);
    expect(has((i) => i.create.AliasAttributes && i.create.UsernameAttributes)).toBe(true);
    expect(has((i) => i.mfa?.WebAuthnConfiguration?.RelyingPartyId === 'https://example.com')).toBe(true);
  });
});
