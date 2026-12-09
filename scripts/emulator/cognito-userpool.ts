/**
 * emulator-sweep の Cognito ユーザープール ファミリー（AWS::Cognito::UserPool -> CreateUserPool [+ SetUserPoolMfaConfig]）。
 *
 * マッパーは手書き。CloudFormation と Cognito API はほぼ同じ名前で書くが、次だけが違う:
 *   UserPoolName                       -> PoolName（無ければ CloudFormation と同じく名前を作って送る）
 *   EnabledMfas / EmailAuthenticationMessage / EmailAuthenticationSubject / WebAuthnRelyingPartyID / WebAuthnUserVerification
 *                                      -> CreateUserPool には無い。作成後の SetUserPoolMfaConfig に送る:
 *        MfaConfiguration                                         -> MfaConfiguration（無ければ OFF）
 *        EnabledMfas に SOFTWARE_TOKEN_MFA                         -> SoftwareTokenMfaConfiguration { Enabled: true }
 *        EnabledMfas に SMS_MFA                                    -> SmsMfaConfiguration { SmsAuthenticationMessage, SmsConfiguration }
 *        EnabledMfas に EMAIL_OTP                                  -> EmailMfaConfiguration { Message, Subject }
 *        WebAuthnRelyingPartyID / WebAuthnUserVerification         -> WebAuthnConfiguration { RelyingPartyId, UserVerification }
 *   MfaConfiguration は、EnabledMfas が無ければ CreateUserPool に、あれば SetUserPoolMfaConfig だけに送る。
 *      根拠（本物の AWS、us-east-1、2026-12-09 に API を直叩き）: CreateUserPool --mfa-configuration ON は
 *      "SMS configuration and Auto verification for phone_number are required when MFA is required/optional" で拒否され、
 *      これは CloudFormation で ON だけを書いたとき（pf-cognito-mfa-sms-config の evidence）と同じ文面。一方 ON +
 *      EnabledMfas [SOFTWARE_TOKEN_MFA] は CloudFormation で CREATE_COMPLETE になり（同ルールの対照ベンチ c05b）、
 *      SetUserPoolMfaConfig ON + SoftwareTokenMfaConfiguration は受理される。OFF + EnabledMfas の CloudFormation の文面
 *      "can't turn off MFA and configure an MFA together"（pf-cognito-mfa-off-with-enabled-mfas）も SetUserPoolMfaConfig の文面。
 * Fn::Sub は擬似パラメータ（AWS::AccountId、AWS::Region、AWS::Partition、AWS::URLSuffix）だけなら展開する。アカウントは
 * エミュレータの固定アカウント 000000000000、リージョンは us-east-1（emulator-sweep の REGION）。それ以外の組み込み関数は MapperError。
 * テンプレートにユーザープールが複数あれば（両側の境界を 1 枚に書いた fail など）、論理 ID 順にすべて作り、1 つでも
 * 拒否されれば拒否（CloudFormation のスタックと同じ）。変異体は最初の 1 つだけを持つ。
 * それ以外のプロパティは同名・同形で CreateUserPool に送る（Policies、Schema、LambdaConfig、EmailConfiguration など）。
 * 写像表に無い項目（KeyConfiguration、DcrConfiguration、SmsConfiguration.EumsSms など新しいもの）は MapperError
 * （黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる）。組み込み関数（Ref など）も MapperError。
 * 整数・真偽値の項目に文字列リテラル（"8"、"true"）が書かれていれば、CloudFormation と同じく型を直して送る。
 *
 * 往復: DescribeUserPool（Name、SchemaAttributes の名前は標準属性以外に custom: が付く）と GetUserPoolMfaConfig で読み戻す。
 */
import * as fs from 'fs';
import * as path from 'path';
// scripts/ は開発時だけ走る（client-cognito-identity-provider は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CognitoIdentityProviderClient,
  CreateUserPoolCommand,
  DeleteUserPoolCommand,
  DescribeUserPoolCommand,
  GetUserPoolMfaConfigCommand,
  SetUserPoolMfaConfigCommand,
} from '@aws-sdk/client-cognito-identity-provider';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- mapper

export const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

export function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

export function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
}

export function int(v: unknown, where: string): number {
  if (typeof v === 'number' && Number.isInteger(v)) return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not an integer literal: ${JSON.stringify(v)}`);
}

export function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean literal: ${JSON.stringify(v)}`);
}

export function strList(v: unknown, where: string): string[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((x, i) => str(x, `${where}[${i}]`));
}

type Kind = 's' | 'i' | 'b' | 'sl' | Shape | ['list', Shape] | 'map';
interface Shape { readonly [k: string]: Kind }

const LAMBDA_VERSIONED: Shape = { LambdaArn: 's', LambdaVersion: 's' };

/** CloudFormation の形（= CreateUserPool の形）。ここに無い項目は MapperError。 */
const SHAPES: Shape = {
  Policies: {
    PasswordPolicy: {
      MinimumLength: 'i', RequireLowercase: 'b', RequireNumbers: 'b', RequireSymbols: 'b', RequireUppercase: 'b',
      TemporaryPasswordValidityDays: 'i', PasswordHistorySize: 'i',
    },
    SignInPolicy: { AllowedFirstAuthFactors: 'sl' },
  },
  AccountRecoverySetting: { RecoveryMechanisms: ['list', { Name: 's', Priority: 'i' }] },
  AdminCreateUserConfig: {
    AllowAdminCreateUserOnly: 'b',
    InviteMessageTemplate: { EmailMessage: 's', EmailSubject: 's', SMSMessage: 's' },
    UnusedAccountValidityDays: 'i',
  },
  AliasAttributes: 'sl',
  UsernameAttributes: 'sl',
  AutoVerifiedAttributes: 'sl',
  DeviceConfiguration: { ChallengeRequiredOnNewDevice: 'b', DeviceOnlyRememberedOnUserPrompt: 'b' },
  EmailConfiguration: { ReplyToEmailAddress: 's', SourceArn: 's', From: 's', ConfigurationSet: 's', EmailSendingAccount: 's' },
  EmailVerificationMessage: 's',
  EmailVerificationSubject: 's',
  DeletionProtection: 's',
  LambdaConfig: {
    CreateAuthChallenge: 's', CustomMessage: 's', DefineAuthChallenge: 's', PostAuthentication: 's', PostConfirmation: 's',
    PreAuthentication: 's', PreSignUp: 's', VerifyAuthChallengeResponse: 's', UserMigration: 's', PreTokenGeneration: 's',
    KMSKeyID: 's', CustomEmailSender: LAMBDA_VERSIONED, CustomSMSSender: LAMBDA_VERSIONED,
    PreTokenGenerationConfig: LAMBDA_VERSIONED, InboundFederation: LAMBDA_VERSIONED,
  },
  SmsAuthenticationMessage: 's',
  SmsConfiguration: { ExternalId: 's', SnsCallerArn: 's', SnsRegion: 's' },
  SmsVerificationMessage: 's',
  Schema: ['list', {
    AttributeDataType: 's', DeveloperOnlyAttribute: 'b', Mutable: 'b', Name: 's', Required: 'b',
    NumberAttributeConstraints: { MaxValue: 's', MinValue: 's' },
    StringAttributeConstraints: { MaxLength: 's', MinLength: 's' },
  }],
  UsernameConfiguration: { CaseSensitive: 'b' },
  UserAttributeUpdateSettings: { AttributesRequireVerificationBeforeUpdate: 'sl' },
  UserPoolTags: 'map',
  VerificationMessageTemplate: {
    DefaultEmailOption: 's', EmailMessage: 's', EmailMessageByLink: 's', EmailSubject: 's', EmailSubjectByLink: 's', SmsMessage: 's',
  },
  UserPoolAddOns: { AdvancedSecurityMode: 's', AdvancedSecurityAdditionalFlows: { CustomAuthMode: 's' } },
  UserPoolTier: 's',
};

/** CreateUserPool には送らず SetUserPoolMfaConfig に回す項目。 */
const MFA_FIELDS: Shape = {
  MfaConfiguration: 's', EnabledMfas: 'sl', EmailAuthenticationMessage: 's', EmailAuthenticationSubject: 's',
  WebAuthnRelyingPartyID: 's', WebAuthnUserVerification: 's',
};

/** エミュレータのアカウント（sts get-caller-identity、1.0.1111 で実測）とリージョン。 */
export const EMULATOR_ACCOUNT = '000000000000';
export const EMULATOR_REGION = 'us-east-1';
const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT, 'AWS::Region': EMULATOR_REGION, 'AWS::Partition': 'aws', 'AWS::URLSuffix': 'amazonaws.com',
};

/** 擬似パラメータだけの Fn::Sub（文字列 1 つの形）を展開する。それ以外の組み込み関数は MapperError。 */
export function literal(v: unknown, where: string): unknown {
  if (!isObj(v) || Object.keys(v).length !== 1 || !/^(Ref|Fn::)/.test(Object.keys(v)[0])) return v;
  const [fn] = Object.keys(v);
  if (fn === 'Fn::Sub' && typeof v[fn] === 'string') {
    return (v[fn] as string).replace(/\$\{([^}]*)\}/g, (_m, name: string) => {
      const x = PSEUDO[name];
      if (x === undefined) throw new MapperError(`${where}: Fn::Sub references \${${name}}, not a pseudo parameter`);
      return x;
    });
  }
  throw new MapperError(`${where}: intrinsic function ${fn} is not a literal`);
}

function mapValue(kind: Kind, raw: unknown, where: string): unknown {
  const v = literal(raw, where);
  if (kind === 's') return str(v, where);
  if (kind === 'i') return int(v, where);
  if (kind === 'b') return bool(v, where);
  if (kind === 'sl') return strList(v, where);
  if (kind === 'map') {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, str(x, `${where}.${k}`)]));
  }
  if (Array.isArray(kind)) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => mapValue(kind[1], x, `${where}[${i}]`));
  }
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  only(v, Object.keys(kind), where);
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) out[k] = mapValue(kind[k], x, `${where}.${k}`);
  return out;
}

export interface UserPoolInput {
  /** CreateUserPool の入力。 */
  readonly create: Record<string, any>;
  /** SetUserPoolMfaConfig の入力（UserPoolId を除く）。MFA 系の項目が 1 つも無ければ undefined。 */
  readonly mfa?: Record<string, any>;
}

/** UserPoolName が無いときに送る名前（CloudFormation もスタック名などから作る）。決定的にしておく（重複排除のため）。 */
export const GENERATED_NAME = 'pfcfn-generated';

/** CloudFormation の UserPool プロパティ -> CreateUserPool + SetUserPoolMfaConfig の入力。 */
export function mapUserPool(props: unknown): UserPoolInput {
  if (props === undefined) props = {};
  if (!isObj(props)) throw new MapperError('Properties: not an object');
  only(props, ['UserPoolName', ...Object.keys(SHAPES), ...Object.keys(MFA_FIELDS)], 'Properties');
  const create: Record<string, any> = {
    PoolName: props.UserPoolName === undefined ? GENERATED_NAME : str(literal(props.UserPoolName, 'UserPoolName'), 'UserPoolName'),
  };
  for (const k of Object.keys(SHAPES)) if (props[k] !== undefined) create[k] = mapValue(SHAPES[k], props[k], k);
  const m: Record<string, any> = {};
  for (const k of Object.keys(MFA_FIELDS)) if (props[k] !== undefined) m[k] = mapValue(MFA_FIELDS[k], props[k], k);
  if (m.MfaConfiguration !== undefined && m.EnabledMfas === undefined) create.MfaConfiguration = m.MfaConfiguration;
  if (Object.keys(m).length === 0 || (Object.keys(m).length === 1 && create.MfaConfiguration !== undefined)) return { create };
  const enabled: string[] = m.EnabledMfas ?? [];
  const known = ['SOFTWARE_TOKEN_MFA', 'SMS_MFA', 'EMAIL_OTP'];
  const unknownMfa = enabled.filter((x) => !known.includes(x));
  // EnabledMfas の未知の値は SetUserPoolMfaConfig に書きようがない（API の入力モデルに無い）
  if (unknownMfa.length) throw new MapperError(`EnabledMfas: no SetUserPoolMfaConfig field for ${unknownMfa.join(', ')}`);
  const mfa: Record<string, any> = { MfaConfiguration: m.MfaConfiguration ?? 'OFF' };
  if (enabled.includes('SOFTWARE_TOKEN_MFA')) mfa.SoftwareTokenMfaConfiguration = { Enabled: true };
  if (enabled.includes('SMS_MFA')) {
    const sms: Record<string, any> = {};
    if (create.SmsAuthenticationMessage !== undefined) sms.SmsAuthenticationMessage = create.SmsAuthenticationMessage;
    if (create.SmsConfiguration !== undefined) sms.SmsConfiguration = create.SmsConfiguration;
    mfa.SmsMfaConfiguration = sms;
  }
  if (enabled.includes('EMAIL_OTP')) {
    const em: Record<string, any> = {};
    if (m.EmailAuthenticationMessage !== undefined) em.Message = m.EmailAuthenticationMessage;
    if (m.EmailAuthenticationSubject !== undefined) em.Subject = m.EmailAuthenticationSubject;
    mfa.EmailMfaConfiguration = em;
  } else if (m.EmailAuthenticationMessage !== undefined || m.EmailAuthenticationSubject !== undefined) {
    throw new MapperError('EmailAuthenticationMessage/Subject without EMAIL_OTP in EnabledMfas: no SetUserPoolMfaConfig field for it');
  }
  if (m.WebAuthnRelyingPartyID !== undefined || m.WebAuthnUserVerification !== undefined) {
    const wa: Record<string, any> = {};
    if (m.WebAuthnRelyingPartyID !== undefined) wa.RelyingPartyId = m.WebAuthnRelyingPartyID;
    if (m.WebAuthnUserVerification !== undefined) wa.UserVerification = m.WebAuthnUserVerification;
    mfa.WebAuthnConfiguration = wa;
  }
  return { create, mfa };
}

// ---------------------------------------------------------------- template helpers

/** テンプレートのユーザープール（論理 ID 順）。他のリソースがあれば MapperError（写さずに捨てることになる）。 */
export function userPoolsOf(template: any): { id: string; props: any }[] {
  const res = Object.entries<any>(template?.Resources ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const others = res.filter(([, r]) => r?.Type !== 'AWS::Cognito::UserPool');
  if (others.length) throw new MapperError(`resources other than AWS::Cognito::UserPool: ${others.map(([, r]) => r?.Type).join(', ')}`);
  if (res.length === 0) throw new MapperError('no AWS::Cognito::UserPool');
  return res.map(([id, r]) => ({ id, props: r.Properties ?? {} }));
}

/** 最初のユーザープール。変異はこれだけに掛ける。 */
export const userPoolOf = (template: any) => userPoolsOf(template)[0];

/** 最初のユーザープールのプロパティを差し替えた、ユーザープール 1 つだけのテンプレート。 */
export function withProps(template: any, props: any): any {
  const { id } = userPoolOf(template);
  const t = clone(template);
  t.Resources = { [id]: { ...clone(t.Resources[id]), Properties: clone(props) } };
  return t;
}

export const toApiInput = (template: any): UserPoolInput[] => userPoolsOf(template).map((p) => mapUserPool(p.props));

/** Cognito の標準属性（SchemaAttributes では custom: が付かない）。 */
export const STANDARD_ATTRIBUTES = new Set([
  'sub', 'name', 'given_name', 'family_name', 'middle_name', 'nickname', 'preferred_username', 'profile', 'picture', 'website',
  'email', 'email_verified', 'gender', 'birthdate', 'zoneinfo', 'locale', 'phone_number', 'phone_number_verified', 'address', 'updated_at',
]);

/**
 * 往復比較: 送った CreateUserPool の入力が DescribeUserPool の UserPool に入っているか。
 * PoolName は Name、Schema は SchemaAttributes に名前で突き合わせる（標準属性以外は custom: 付き）。
 */
export function roundTripMismatches(sent: Record<string, any>, described: Record<string, any>): string[] {
  const view = clone(sent);
  const out: string[] = [];
  view.Name = view.PoolName;
  delete view.PoolName;
  const schema: any[] | undefined = view.Schema;
  delete view.Schema;
  out.push(...subsetMismatches(canonicalJson(view), canonicalJson(described)));
  if (schema) {
    const attrs: any[] = Array.isArray(described.SchemaAttributes) ? described.SchemaAttributes : [];
    for (const [i, a] of schema.entries()) {
      const name = STANDARD_ATTRIBUTES.has(a.Name) ? a.Name : `custom:${a.Name}`;
      const got = attrs.find((x) => x?.Name === name);
      if (!got) { out.push(`Schema[${i}] ${name}: missing in SchemaAttributes`); continue; }
      out.push(...subsetMismatches(canonicalJson({ ...a, Name: name }), canonicalJson(got), `Schema[${i}].`));
    }
  }
  return out;
}

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type Gen = Iterable<readonly [string, P]>;

function setAt(o: P, p: readonly string[], v: unknown): P {
  const w = clone(o);
  let x: any = w;
  for (const k of p.slice(0, -1)) { if (!isObj(x[k])) x[k] = {}; x = x[k]; }
  if (v === undefined) delete x[p[p.length - 1]]; else x[p[p.length - 1]] = clone(v);
  return w;
}

const long = (n: number, c = 'a') => c.repeat(n);
const CODE = '{####}';
/** 経路 -> 値域の代表（境界の両側、列挙の外、大小文字、空）。 */
export const VALUES: Record<string, readonly unknown[]> = {
  'UserPoolName': ['p', 'pool name', 'a+b=c,d.e@f-g', 'テスト用', 'a/b', long(128), long(129)],
  'AliasAttributes': [[], ['email'], ['phone_number'], ['preferred_username'], ['email', 'phone_number'], ['email', 'email'], ['username'], ['EMAIL']],
  'UsernameAttributes': [[], ['email'], ['phone_number'], ['email', 'phone_number'], ['preferred_username'], ['EMAIL']],
  'AutoVerifiedAttributes': [[], ['email'], ['phone_number'], ['email', 'phone_number'], ['email', 'email'], ['name'], ['EMAIL']],
  'DeletionProtection': ['ACTIVE', 'INACTIVE', 'active'],
  'UserPoolTier': ['LITE', 'ESSENTIALS', 'PLUS', 'lite'],
  'MfaConfiguration': ['OFF', 'ON', 'OPTIONAL', 'on'],
  'EnabledMfas': [[], ['SOFTWARE_TOKEN_MFA'], ['SMS_MFA'], ['EMAIL_OTP'], ['SOFTWARE_TOKEN_MFA', 'SMS_MFA'], ['SOFTWARE_TOKEN_MFA', 'EMAIL_OTP'],
    ['SOFTWARE_TOKEN_MFA', 'SOFTWARE_TOKEN_MFA']],
  'WebAuthnRelyingPartyID': ['example.com', 'sub.example.com', 'localhost', 'https://example.com', 'example.com/path', 'example.com:443', ''],
  'WebAuthnUserVerification': ['preferred', 'required', 'REQUIRED'],
  'Policies.PasswordPolicy.MinimumLength': [0, 5, 6, 7, 8, 99, 100],
  'Policies.PasswordPolicy.TemporaryPasswordValidityDays': [0, 1, 365, 366],
  'Policies.PasswordPolicy.PasswordHistorySize': [0, 1, 24, 25],
  'Policies.SignInPolicy.AllowedFirstAuthFactors': [[], ['PASSWORD'], ['EMAIL_OTP'], ['PASSWORD', 'EMAIL_OTP'], ['PASSWORD', 'SMS_OTP'],
    ['PASSWORD', 'WEB_AUTHN'], ['PASSWORD', 'PASSWORD'], ['password']],
  'AdminCreateUserConfig.UnusedAccountValidityDays': [0, 1, 365, 366],
  'AdminCreateUserConfig.InviteMessageTemplate.EmailMessage': [`Hi {username}, code ${CODE}`, `Hi {username}`, `code ${CODE}`, 'nothing', ''],
  'AdminCreateUserConfig.InviteMessageTemplate.SMSMessage': [`{username} ${CODE}`, '{username}', CODE, 'nothing', ''],
  'AdminCreateUserConfig.InviteMessageTemplate.EmailSubject': ['s', long(140), long(141), ''],
  'EmailVerificationMessage': [`code ${CODE}`, 'no code', '{##Click##}', ''],
  'EmailVerificationSubject': ['s', long(140), long(141), ''],
  'SmsVerificationMessage': [`code ${CODE}`, CODE, 'no code', `${long(134)}${CODE}`, `${long(135)}${CODE}`, ''],
  'SmsAuthenticationMessage': [`code ${CODE}`, 'no code', ''],
  'EmailAuthenticationMessage': [`code ${CODE}`, 'no code'],
  'EmailAuthenticationSubject': ['s', long(140), long(141)],
  'VerificationMessageTemplate.DefaultEmailOption': ['CONFIRM_WITH_CODE', 'CONFIRM_WITH_LINK', 'confirm_with_link'],
  'VerificationMessageTemplate.EmailMessage': [`code ${CODE}`, 'no code', ''],
  'VerificationMessageTemplate.EmailMessageByLink': ['{##Click##}', 'no link', CODE, ''],
  'VerificationMessageTemplate.EmailSubject': ['s', long(140), long(141), ''],
  'VerificationMessageTemplate.EmailSubjectByLink': ['s', long(140), long(141), ''],
  'VerificationMessageTemplate.SmsMessage': [`code ${CODE}`, 'no code', ''],
  'EmailConfiguration.EmailSendingAccount': ['COGNITO_DEFAULT', 'DEVELOPER', 'developer'],
  'EmailConfiguration.From': ['a@example.com', 'Name <a@example.com>', 'not-an-email', ''],
  'EmailConfiguration.ReplyToEmailAddress': ['a@example.com', 'Name <a@example.com>', 'not-an-email', ''],
  'EmailConfiguration.SourceArn': ['arn:aws:ses:us-east-1:123456789012:identity/example.com', 'arn:aws:ses:us-west-2:123456789012:identity/example.com',
    'arn:aws:ses:eu-west-1:123456789012:identity/example.com', 'not-an-arn'],
  'SmsConfiguration.SnsCallerArn': ['arn:aws:iam::123456789012:role/r', 'arn:aws:iam::210987654321:role/r', 'not-an-arn'],
  'SmsConfiguration.SnsRegion': ['us-east-1', 'us-west-2', 'eu-west-1', 'mars-1'],
  'UserAttributeUpdateSettings.AttributesRequireVerificationBeforeUpdate': [[], ['email'], ['phone_number'], ['email', 'phone_number'], ['name']],
  'AccountRecoverySetting.RecoveryMechanisms': [
    [], [{ Name: 'verified_email', Priority: 1 }], [{ Name: 'admin_only', Priority: 1 }],
    [{ Name: 'admin_only', Priority: 1 }, { Name: 'verified_email', Priority: 2 }],
    [{ Name: 'verified_email', Priority: 1 }, { Name: 'verified_phone_number', Priority: 2 }],
    [{ Name: 'verified_email', Priority: 1 }, { Name: 'verified_email', Priority: 2 }],
    [{ Name: 'verified_email', Priority: 1 }, { Name: 'verified_phone_number', Priority: 1 }],
    [{ Name: 'verified_email', Priority: 0 }], [{ Name: 'verified_email', Priority: 3 }],
    [{ Name: 'verified_email', Priority: 1 }, { Name: 'verified_phone_number', Priority: 2 }, { Name: 'admin_only', Priority: 3 }],
  ],
};

const lam = (region: string) => `arn:aws:lambda:${region}:123456789012:function:pfprobe`;
const KMS = 'arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555';
const LAMBDA_CONFIGS: P[] = [
  {}, { PreSignUp: lam('us-east-1') }, { PreSignUp: lam('us-west-2') },
  { CustomEmailSender: { LambdaArn: lam('us-east-1'), LambdaVersion: 'V1_0' } },
  { CustomEmailSender: { LambdaArn: lam('us-east-1'), LambdaVersion: 'V1_0' }, KMSKeyID: KMS },
  { CustomSMSSender: { LambdaArn: lam('us-east-1'), LambdaVersion: 'V1_0' }, KMSKeyID: KMS },
  { CustomSMSSender: { LambdaArn: lam('us-east-1'), LambdaVersion: 'V1_0' } },
  { CustomEmailSender: { LambdaArn: lam('us-east-1'), LambdaVersion: 'V1_0' }, KMSKeyID: KMS.replace('us-east-1', 'us-west-2') },
  { KMSKeyID: KMS },
  { PreTokenGeneration: lam('us-east-1') },
  { PreTokenGenerationConfig: { LambdaArn: lam('us-east-1'), LambdaVersion: 'V1_0' } },
  { PreTokenGenerationConfig: { LambdaArn: lam('us-east-1'), LambdaVersion: 'V2_0' } },
  { PreTokenGenerationConfig: { LambdaArn: lam('us-east-1'), LambdaVersion: 'V3_0' } },
  { PreTokenGeneration: lam('us-east-1'), PreTokenGenerationConfig: { LambdaArn: lam('us-east-1'), LambdaVersion: 'V1_0' } },
  { PreTokenGeneration: lam('us-east-1'), PreTokenGenerationConfig: { LambdaArn: lam('us-west-2'), LambdaVersion: 'V2_0' } },
];

const attr = (o: P) => ({ AttributeDataType: 'String', Mutable: true, ...o });
const SCHEMAS: P[][] = [
  [attr({ Name: 'email', Required: true })],
  [attr({ Name: 'email', AttributeDataType: 'Number' })],
  [attr({ Name: 'birthdate', StringAttributeConstraints: { MinLength: '10', MaxLength: '10' } })],
  [attr({ Name: 'tenant' })], [attr({ Name: 'tenant', Required: true })], [attr({ Name: 'tenant', Mutable: false })],
  [attr({ Name: long(20) })], [attr({ Name: long(21) })], [attr({ Name: long(32) })],
  [attr({ Name: 'tenant' }), attr({ Name: 'tenant' })],
  [attr({ Name: 'tenant', StringAttributeConstraints: { MinLength: '1', MaxLength: '2048' } })],
  [attr({ Name: 'tenant', StringAttributeConstraints: { MinLength: '0', MaxLength: '2049' } })],
  [attr({ Name: 'tenant', StringAttributeConstraints: { MinLength: '5', MaxLength: '4' } })],
  [attr({ Name: 'tenant', StringAttributeConstraints: { MinLength: '5', MaxLength: '5' } })],
  [attr({ Name: 'n', AttributeDataType: 'Number', NumberAttributeConstraints: { MinValue: '1', MaxValue: '10' } })],
  [attr({ Name: 'n', AttributeDataType: 'Number', NumberAttributeConstraints: { MinValue: '10', MaxValue: '1' } })],
  [attr({ Name: 'n', AttributeDataType: 'Number', NumberAttributeConstraints: { MinValue: '-5', MaxValue: '-5' } })],
  [attr({ Name: 'n', AttributeDataType: 'Number', StringAttributeConstraints: { MinLength: '1', MaxLength: '2' } })],
  [attr({ Name: 'b', AttributeDataType: 'Boolean' })], [attr({ Name: 'd', AttributeDataType: 'DateTime' })],
  [attr({ Name: 'x', AttributeDataType: 'Json' })],
  [attr({ Name: 'updated_at', AttributeDataType: 'Number' })], [attr({ Name: 'updated_at', AttributeDataType: 'String' })],
  [attr({ Name: 'email_verified', AttributeDataType: 'Boolean' })], [attr({ Name: 'email_verified', AttributeDataType: 'String' })],
  Array.from({ length: 50 }, (_, i) => attr({ Name: `c${i}` })),
  Array.from({ length: 51 }, (_, i) => attr({ Name: `c${i}` })),
];

/** 値を入れ替える経路: テンプレートが触る最上位キー（UserPoolName は pass と fail で違うときだけ）。 */
function relevantTops(pass: P, fail: P): Set<string> {
  const tops = new Set([...Object.keys(pass), ...Object.keys(fail)]);
  if (JSON.stringify(pass.UserPoolName) === JSON.stringify(fail.UserPoolName)) tops.delete('UserPoolName');
  // MFA は Sms/Email 系と組で効く
  if (tops.has('MfaConfiguration') || tops.has('EnabledMfas')) { tops.add('MfaConfiguration'); tops.add('EnabledMfas'); }
  if (tops.has('UserPoolTier')) { for (const t of ['Policies', 'LambdaConfig', 'UserPoolAddOns']) if (tops.has(t)) tops.add(t); }
  return tops;
}

function* gOmission(base: P): Gen {
  const walk = function* (o: any, p: string[]): Generator<readonly [string, P]> {
    if (!isObj(o)) return;
    for (const k of Object.keys(o)) {
      yield ['omission', setAt(base, [...p, k], undefined)];
      if (isObj(o[k])) yield* walk(o[k], [...p, k]);
    }
  };
  yield* walk(base, []);
}

function* gValues(base: P, tops: Set<string>): Gen {
  for (const [p, vs] of Object.entries(VALUES)) {
    const ks = p.split('.');
    if (!tops.has(ks[0])) continue;
    for (const v of vs) yield [`value:${p}`, setAt(base, ks, v)];
  }
  if (tops.has('LambdaConfig')) for (const lc of LAMBDA_CONFIGS) yield ['lambda-config', setAt(base, ['LambdaConfig'], lc)];
  if (tops.has('Schema')) {
    for (const s of SCHEMAS) yield ['schema', setAt(base, ['Schema'], s)];
    if (Array.isArray(base.Schema) && base.Schema.length) yield ['duplication', setAt(base, ['Schema'], [...base.Schema, base.Schema[0]])];
  }
}

/** 層（UserPoolTier）と機能の組み合わせ。層の上下で受理が変わる機能を、層を全部回して見る。 */
function* gTierCombos(base: P, tops: Set<string>): Gen {
  if (!tops.has('UserPoolTier')) return;
  for (const tier of [undefined, 'LITE', 'ESSENTIALS', 'PLUS']) {
    const b = setAt(base, ['UserPoolTier'], tier);
    yield ['tier', b];
    yield ['tier-feature', setAt(b, ['Policies', 'PasswordPolicy', 'PasswordHistorySize'], 5)];
    yield ['tier-feature', setAt(b, ['Policies', 'SignInPolicy', 'AllowedFirstAuthFactors'], ['PASSWORD', 'EMAIL_OTP'])];
    yield ['tier-feature', setAt(b, ['LambdaConfig'], { PreTokenGenerationConfig: { LambdaArn: lam('us-east-1'), LambdaVersion: 'V2_0' } })];
    yield ['tier-feature', setAt(b, ['UserPoolAddOns'], { AdvancedSecurityMode: 'ENFORCED' })];
    yield ['tier-feature', setAt(b, ['WebAuthnRelyingPartyID'], 'example.com')];
  }
}

/** MFA と SMS / メール設定の組み合わせ。 */
function* gMfaCombos(base: P, tops: Set<string>): Gen {
  if (!tops.has('MfaConfiguration')) return;
  const sms = { SnsCallerArn: 'arn:aws:iam::123456789012:role/pfprobe-sns', ExternalId: 'pfprobe' };
  for (const mc of [undefined, 'OFF', 'ON', 'OPTIONAL']) {
    for (const en of [undefined, ['SOFTWARE_TOKEN_MFA'], ['SMS_MFA'], ['EMAIL_OTP']]) {
      let b = setAt(setAt(base, ['MfaConfiguration'], mc), ['EnabledMfas'], en);
      yield ['mfa-combo', b];
      if (en?.[0] === 'SMS_MFA' || en === undefined) yield ['mfa-combo', setAt(b, ['SmsConfiguration'], sms)];
      if (en?.[0] === 'EMAIL_OTP') {
        b = setAt(b, ['EmailConfiguration'], { EmailSendingAccount: 'DEVELOPER', SourceArn: 'arn:aws:ses:us-east-1:123456789012:identity/example.com' });
        yield ['mfa-combo', b];
      }
    }
  }
}

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, CognitoIdentityProviderClient>();
function idp(conn: EmulatorConnection): CognitoIdentityProviderClient {
  let c = clients.get(conn);
  if (!c) {
    c = new CognitoIdentityProviderClient(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clients.set(conn, c);
  }
  return c;
}

export const inconclusive = (stage: string, e: any): EmulatorOutcome => {
  const se = serviceError(e);
  return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
};

/** サービスの拒否なら rejected、501 は emulator-501、答えが無ければ inconclusive。 */
export function rejection(stage: string, e: any): EmulatorOutcome {
  const se = serviceError(e);
  if (!se) return inconclusive(stage, e);
  if (se.status === 501 || se.code === 'NotImplemented' || se.code === 'UnknownOperationException') {
    return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
  }
  return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
}

/** 作ったユーザープールの id を渡して後始末まで面倒を見る（ユーザープール クライアントのファミリーも使う）。 */
export async function withUserPool<T>(
  conn: EmulatorConnection, input: UserPoolInput,
  onCreated: (client: CognitoIdentityProviderClient, poolId: string) => Promise<T>,
  onRejected: (o: EmulatorOutcome) => T,
): Promise<T> {
  const client = idp(conn);
  let poolId: string | undefined;
  try {
    try {
      const r = await client.send(new CreateUserPoolCommand(input.create as any));
      poolId = r.UserPool?.Id;
    } catch (e) {
      return onRejected(rejection('create', e));
    }
    if (!poolId) return onRejected(inconclusive('create', new Error('CreateUserPool returned no Id')));
    if (input.mfa) {
      try {
        await client.send(new SetUserPoolMfaConfigCommand({ UserPoolId: poolId, ...input.mfa } as any));
      } catch (e) {
        return onRejected(rejection('set_mfa', e));
      }
    }
    return await onCreated(client, poolId);
  } finally {
    if (poolId) await client.send(new DeleteUserPoolCommand({ UserPoolId: poolId })).catch(() => undefined);
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let inputs: UserPoolInput[];
  try {
    inputs = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const mismatches: string[] = [];
  for (const [i, input] of inputs.entries()) {
    const o = await callOne(conn, input);
    if (o.outcome !== 'accepted') return o;
    mismatches.push(...(o.roundTripMismatches ?? []).map((m) => (inputs.length > 1 ? `pool[${i}].${m}` : m)));
  }
  return { outcome: 'accepted', roundTripMismatches: mismatches };
}

async function callOne(conn: EmulatorConnection, input: UserPoolInput): Promise<EmulatorOutcome> {
  return withUserPool<EmulatorOutcome>(conn, input, async (client, poolId) => {
    let described: any;
    let mfa: any;
    try {
      described = (await client.send(new DescribeUserPoolCommand({ UserPoolId: poolId }))).UserPool ?? {};
    } catch (e) {
      return inconclusive('describe', e);
    }
    const mismatches = roundTripMismatches(input.create, described);
    if (input.mfa) {
      try {
        const { $metadata: _m, ...got } = await client.send(new GetUserPoolMfaConfigCommand({ UserPoolId: poolId }));
        mfa = got;
      } catch (e) {
        return inconclusive('get_mfa', e);
      }
      mismatches.push(...subsetMismatches(canonicalJson(input.mfa), canonicalJson(mfa), 'mfa.'));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  }, (o) => o);
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- rule selection

const RULES_DIR = path.join(__dirname, '..', '..', 'rules', 'cognito');
const typesCache = new Map<string, string[]>();
/** meta.yaml の resourceTypes（1 行の [..] 形式）。読めなければ空。 */
export function ruleResourceTypes(id: string, dir = RULES_DIR): string[] {
  const key = `${dir}/${id}`;
  let v = typesCache.get(key);
  if (!v) {
    const f = path.join(dir, id, 'meta.yaml');
    const m = fs.existsSync(f) ? /^resourceTypes:\s*\[([^\]]*)\]/m.exec(fs.readFileSync(f, 'utf8')) : null;
    v = m ? m[1].split(',').map((s) => s.trim()).filter(Boolean) : [];
    typesCache.set(key, v);
  }
  return v;
}

/** resourceTypes が AWS::Cognito::UserPool だけのルール。 */
export function selectUserPoolRules(ids: readonly string[]): string[] {
  return ids.filter((id) => id.startsWith('pf-cognito-')
    && JSON.stringify(ruleResourceTypes(id)) === JSON.stringify(['AWS::Cognito::UserPool'])).sort();
}

// ---------------------------------------------------------------- family

export const cognitoUserPool: ApiFamily = {
  name: 'cognito-userpool',
  resourceTypes: ['AWS::Cognito::UserPool'],
  selectRules: selectUserPoolRules,
  // 対象ルールの区別はどれも CreateUserPool / SetUserPoolMfaConfig の入力で書ける。
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail) {
    const p = userPoolOf(pass).props;
    const f = userPoolOf(fail).props;
    const tops = relevantTops(p, f);
    yield ['base-pass', pass];
    yield ['base-fail', withProps(pass, f)];
    for (const base of [p, f]) {
      for (const g of [gOmission(base), gValues(base, tops), gTierCombos(base, tops), gMfaCombos(base, tops)]) {
        for (const [kind, props] of g) yield [kind, withProps(pass, props)];
      }
    }
    void ruleId;
  },
  *removalCandidates(template): Iterable<Mutant> {
    const props = userPoolOf(template).props;
    if (!isObj(props)) return;
    const walk = function* (o: any, p: string[]): Generator<Mutant> {
      if (!isObj(o)) {
        if (Array.isArray(o) && o.length > 1) {
          for (let i = 0; i < o.length; i++) {
            const n = clone(o); n.splice(i, 1);
            yield [`remove ${p.join('.')}[${i}]`, withProps(template, setAt(props, p, n))];
          }
        }
        return;
      }
      for (const k of Object.keys(o)) {
        if (p.length === 0 && k === 'UserPoolName') continue;
        yield [`remove ${[...p, k].join('.')}`, withProps(template, setAt(props, [...p, k], undefined))];
        yield* walk(o[k], [...p, k]);
      }
    };
    yield* walk(props, []);
  },
  focus: (template) => userPoolOf(template).props,
};

