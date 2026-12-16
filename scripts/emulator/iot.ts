/**
 * emulator-sweep の IoT Core ファミリー（AWS::IoT::*）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの IoT リソースを参照される側から順に API で作る:
 *   TopicRule                 -> CreateTopicRule（Tags は API の `k=v&k=v` 文字列）、GetTopicRule
 *   Policy                    -> CreatePolicy（オブジェクトの PolicyDocument は JSON にする）、GetPolicy
 *   Thing                     -> CreateThing、DescribeThing
 *   ThingType                 -> CreateThingType（+ DeprecateThingType）、DescribeThingType
 *   ThingGroup                -> CreateThingGroup、QueryString があれば CreateDynamicThingGroup、DescribeThingGroup
 *   Authorizer                -> CreateAuthorizer、DescribeAuthorizer
 *   DomainConfiguration       -> CreateDomainConfiguration（+ DomainConfigurationStatus を UpdateDomainConfiguration）、
 *                                DescribeDomainConfiguration
 *   RoleAlias                 -> CreateRoleAlias、DescribeRoleAlias
 *   Job / JobTemplate         -> CreateJob / CreateJobTemplate、DescribeJob / DescribeJobTemplate
 *   MitigationAction          -> CreateMitigationAction、DescribeMitigationAction
 *   ProvisioningTemplate      -> CreateProvisioningTemplate、DescribeProvisioningTemplate
 *   ScheduledAudit            -> CreateScheduledAudit、DescribeScheduledAudit
 *   TopicRuleDestination      -> CreateTopicRuleDestination（HttpUrlProperties / VpcProperties / InfluxDBProperties は
 *                                API の destinationConfiguration の *Configuration、+ Status を UpdateTopicRuleDestination）、
 *                                GetTopicRuleDestination
 *   CertificateProvider       -> CreateCertificateProvider、DescribeCertificateProvider
 *   Command                   -> CreateCommand（Payload.Content は base64 として復号したバイト列、仮定）、GetCommand
 *   Certificate               -> CertificateSigningRequest なら CreateCertificateFromCsr、CertificateMode SNI_ONLY +
 *                                CertificatePem なら RegisterCertificateWithoutCA、DEFAULT（省略）+ CertificatePem なら
 *                                RegisterCertificate（CACertificatePem つき可）。それ以外の組み合わせはハンドラー自身の検査で、
 *                                API の入力にならないので MapperError。DescribeCertificate
 *   PolicyPrincipalAttachment -> AttachPrincipalPolicy、ListPrincipalPolicies
 * プロパティは SDK（client-iot）のモデルに沿って歩く: CloudFormation の名前の先頭を小文字にしたもの（CommandParameterValue の
 * S / B / I / L / D / BIN / UL のように SDK でも大文字のものは同じ名前）。違うのは、名前の項目、JobTemplate の
 * `JobExecutionsRetryConfig.RetryCriteriaList` -> `criteriaList` と
 * `JobExecutionsRolloutConfig.ExponentialRolloutRate` -> `exponentialRate`（Job は CloudFormation でも ExponentialRate）、ProvisioningTemplate の `TemplateType` -> `type`、
 * TopicRuleDestination の 3 つ、Tags（TopicRule だけ文字列）。スキーマに無い項目と読み取り専用の項目は MapperError
 * （黙って捨てない）。2026-12-16 に CloudFormation のレジストリスキーマ（aws-iot-*.json）と client-iot 3.1191.0 を突き合わせた。
 *
 * 前提リソース: `AWS::IAM::Role` はエミュレータの IAM に作る（CreateProvisioningTemplate は役割が IoT を信頼するかを引く:
 * 「The provisioning role cannot be assumed by AWS IoT」、2026-12-16 実測）。`AWS::Lambda::Function` /
 * `AWS::Lambda::Permission` もエミュレータに作る（CreateCertificateProvider は関数と iot.amazonaws.com の呼び出し許可を
 * 引く: 「Access denied during lambda validation」、実測）。`AWS::SQS::Queue` と `AWS::S3::Bucket` は値の形だけ合わせた
 * 代役（CreateTopicRule も CreateJob も引かない、実測）。`AWS::IoT::AccountAuditConfiguration` は下の監査設定で
 * 置き換える（呼び出しはしない）。カスタムリソース（`Custom::CdkpfProbe`）とその他の型は MapperError。
 * アカウントの状態も接続ごとに 1 回作る: Fleet Indexing（REGISTRY。無いと CreateDynamicThingGroup が ResourceNotFound）と
 * Device Defender の監査設定（全チェック有効 + IoT を信頼する役割。無いと CreateScheduledAudit が「Account Audit
 * Configuration ... have not been set up yet」）。証明書プロバイダーは操作ごとにアカウントで 1 つしか既定にできないので、
 * 呼び出しの前に残っているものを全部消す。
 *
 * テンプレートに書かれた名前は呼び出しごとに英数字だけ同じ字種の乱数に替える（長さとそれ以外の文字は残すので名前の
 * 書式の検査はそのまま効く）。書かれていない名前は CloudFormation と同じく生成する。`AWS::StackName` は呼び出しごとの乱数。
 * 後片付けは逆順（Authorizer は INACTIVE、DomainConfiguration は DISABLED にしてから、Job は force、ThingType は 5 分
 * 待たないと消せないので非推奨にするだけ）。変異は IoT のリソースに 1 つずつ掛ける（前提リソースは変えない）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as iamSdk from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as iot from '@aws-sdk/client-iot';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as lambdaSdk from '@aws-sdk/client-lambda';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import { zipFileName } from './lambda-function';
import { zipOne } from './s3-notification';

// ---------------------------------------------------------------- constants

const NS = 'AWS::IoT::';
const ROLE = 'AWS::IAM::Role';
const FN = 'AWS::Lambda::Function';
const PERM = 'AWS::Lambda::Permission';
const QUEUE = 'AWS::SQS::Queue';
const BUCKET = 'AWS::S3::Bucket';
const AUDIT = 'AWS::IoT::AccountAuditConfiguration';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];

export type Kind = 'topicrule' | 'policy' | 'thing' | 'thingtype' | 'thinggroup' | 'authorizer' | 'domainconfig' | 'rolealias'
| 'job' | 'jobtemplate' | 'mitigation' | 'provtemplate' | 'scheduledaudit' | 'trd' | 'certprovider' | 'command' | 'certificate' | 'ppa';
type Prereq = 'role' | 'function' | 'permission' | 'queue' | 'bucket' | 'audit';

interface Spec {
  readonly kind: Kind;
  /** CloudFormation の名前の項目と API の名前の項目（無ければ名前を持たない）。 */
  readonly name?: readonly [cfn: string, api: string];
  /** SDK の入力の形（`<name>$`）。 */
  readonly request?: string;
  /** Ref の値（name = 名前、arn = ARN、id = ID）。 */
  readonly ref: 'name' | 'arn' | 'id';
  /** GetAtt で返せる属性 -> 値（name / arn / id）。 */
  readonly atts: Readonly<Record<string, 'name' | 'arn' | 'id'>>;
}

export const SPECS: Readonly<Record<string, Spec>> = {
  [`${NS}TopicRule`]: { kind: 'topicrule', name: ['RuleName', 'ruleName'], request: 'CreateTopicRuleRequest', ref: 'name', atts: { Arn: 'arn' } },
  [`${NS}Policy`]: { kind: 'policy', name: ['PolicyName', 'policyName'], request: 'CreatePolicyRequest', ref: 'name', atts: { Arn: 'arn', Id: 'name' } },
  [`${NS}Thing`]: { kind: 'thing', name: ['ThingName', 'thingName'], request: 'CreateThingRequest', ref: 'name', atts: { Arn: 'arn', Id: 'id' } },
  [`${NS}ThingType`]: { kind: 'thingtype', name: ['ThingTypeName', 'thingTypeName'], request: 'CreateThingTypeRequest', ref: 'name', atts: { Arn: 'arn', Id: 'id' } },
  [`${NS}ThingGroup`]: { kind: 'thinggroup', name: ['ThingGroupName', 'thingGroupName'], request: 'CreateThingGroupRequest', ref: 'name', atts: { Arn: 'arn', Id: 'id' } },
  [`${NS}Authorizer`]: { kind: 'authorizer', name: ['AuthorizerName', 'authorizerName'], request: 'CreateAuthorizerRequest', ref: 'name', atts: { Arn: 'arn' } },
  [`${NS}DomainConfiguration`]: {
    kind: 'domainconfig', name: ['DomainConfigurationName', 'domainConfigurationName'], request: 'CreateDomainConfigurationRequest', ref: 'name', atts: { Arn: 'arn' },
  },
  [`${NS}RoleAlias`]: { kind: 'rolealias', name: ['RoleAlias', 'roleAlias'], request: 'CreateRoleAliasRequest', ref: 'name', atts: { RoleAliasArn: 'arn' } },
  [`${NS}Job`]: { kind: 'job', name: ['JobId', 'jobId'], request: 'CreateJobRequest', ref: 'name', atts: { Arn: 'arn' } },
  [`${NS}JobTemplate`]: { kind: 'jobtemplate', name: ['JobTemplateId', 'jobTemplateId'], request: 'CreateJobTemplateRequest', ref: 'name', atts: { Arn: 'arn' } },
  [`${NS}MitigationAction`]: {
    kind: 'mitigation', name: ['ActionName', 'actionName'], request: 'CreateMitigationActionRequest', ref: 'name',
    atts: { MitigationActionArn: 'arn', MitigationActionId: 'id' },
  },
  [`${NS}ProvisioningTemplate`]: {
    kind: 'provtemplate', name: ['TemplateName', 'templateName'], request: 'CreateProvisioningTemplateRequest', ref: 'name', atts: { TemplateArn: 'arn' },
  },
  [`${NS}ScheduledAudit`]: {
    kind: 'scheduledaudit', name: ['ScheduledAuditName', 'scheduledAuditName'], request: 'CreateScheduledAuditRequest', ref: 'name', atts: { ScheduledAuditArn: 'arn' },
  },
  [`${NS}TopicRuleDestination`]: { kind: 'trd', request: 'CreateTopicRuleDestinationRequest', ref: 'arn', atts: { Arn: 'arn' } },
  [`${NS}CertificateProvider`]: {
    kind: 'certprovider', name: ['CertificateProviderName', 'certificateProviderName'], request: 'CreateCertificateProviderRequest', ref: 'name', atts: { Arn: 'arn' },
  },
  [`${NS}Command`]: { kind: 'command', name: ['CommandId', 'commandId'], request: 'CreateCommandRequest', ref: 'name', atts: { CommandArn: 'arn' } },
  [`${NS}Certificate`]: { kind: 'certificate', ref: 'id', atts: { Arn: 'arn', Id: 'id' } },
  [`${NS}PolicyPrincipalAttachment`]: { kind: 'ppa', ref: 'id', atts: {} },
};
export const KIND_OF: Readonly<Record<string, Kind>> = Object.fromEntries(Object.entries(SPECS).map(([t, s]) => [t, s.kind]));

const PREREQ_OF: Readonly<Record<string, Prereq>> = {
  [ROLE]: 'role', [FN]: 'function', [PERM]: 'permission', [QUEUE]: 'queue', [BUCKET]: 'bucket', [AUDIT]: 'audit',
};
const PREREQ_ATTS: Readonly<Record<Prereq, readonly string[]>> = {
  role: ['Arn', 'RoleId'],
  function: ['Arn'],
  permission: [],
  queue: ['Arn', 'QueueName', 'QueueUrl'],
  bucket: ['Arn', 'DomainName', 'RegionalDomainName'],
  audit: [],
};
/** 同じ深さで並んだときに作る順（前提リソースが先、参照されやすい IoT の型が先）。 */
const ORDER: readonly string[] = [ROLE, QUEUE, BUCKET, FN, PERM, AUDIT, ...Object.keys(SPECS)];

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- tokens

/** 呼び出しのときにしか決まらない値はトークンにしておく（API 入力は決定的、call が置き換える）。 */
export const TOKEN = {
  ref: (id: string) => `\${cdkpf:ref:${id}}`,
  att: (id: string, attr: string) => `\${cdkpf:att:${id}.${attr}}`,
  /** CloudFormation が生成する名前（呼び出しごとの乱数）。 */
  gen: (id: string) => `\${cdkpf:gen:${id}}`,
};
/** AWS::StackName（呼び出しごとの乱数）。 */
export const STACK_TOKEN = '${cdkpf:stack}';
const TOKEN_RE = /\$\{cdkpf:(ref|att|gen):([^}.]+)(?:\.([^}]+))?\}/g;

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': STACK_TOKEN,
  'AWS::StackId': `arn:aws:cloudformation:${REGION}:${EMULATOR_ACCOUNT}:stack/${STACK_TOKEN}/00000000-0000-0000-0000-000000000000`,
};

type Resources = Record<string, any>;

function refValue(id: string, res: Resources, where: string): string {
  const t = res[id]?.Type;
  if (t !== undefined && ORDER.includes(t)) return TOKEN.ref(id);
  throw new MapperError(`${where}: Ref to ${JSON.stringify(id)} cannot be resolved`);
}

function attValue(id: string, attr: string, res: Resources, where: string): string {
  const t = res[id]?.Type;
  const ok = SPECS[t]?.atts[attr] !== undefined || (PREREQ_OF[t] !== undefined && PREREQ_ATTS[PREREQ_OF[t]].includes(attr));
  if (ok) return TOKEN.att(id, attr);
  throw new MapperError(`${where}: Fn::GetAtt ${id}.${attr} cannot be resolved`);
}

/** 値の中の組み込み関数を解決する（擬似パラメータと、作るリソースのトークン）。 */
export function resolveValue(v: unknown, res: Resources, where: string): unknown {
  if (typeof v === 'string') {
    if (v.includes('{{resolve:')) throw new MapperError(`${where}: dynamic reference ${v} is not mapped`);
    return v;
  }
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, res, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const one = keys.length === 1 ? keys[0] : undefined;
  if (one === 'Ref') {
    if (typeof v.Ref !== 'string') throw new MapperError(`${where}: malformed Ref`);
    if (PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    return refValue(v.Ref, res, where);
  }
  if (one === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    if (typeof id !== 'string' || typeof attr !== 'string') throw new MapperError(`${where}: malformed Fn::GetAtt`);
    return attValue(id, attr, res, where);
  }
  if (one === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, attr] = name.split('.');
      return attr === undefined ? refValue(id, res, where) : attValue(id, attr, res, where);
    });
  }
  if (one === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = resolveValue(j[1], res, `${where}.Fn::Join`);
    if (!Array.isArray(parts)) throw new MapperError(`${where}: Fn::Join of a non-list`);
    return parts.map((p, i) => { if (typeof p !== 'string') throw new MapperError(`${where}.Fn::Join[${i}]: not a string`); return p; }).join(j[0]);
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], res, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

const lowerFirst = (k: string) => k.charAt(0).toLowerCase() + k.slice(1);

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'number') return x[0];
  return x;
};

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

function scalar(v: unknown, s: number, where: string): unknown {
  if (s === 0) return str(v, where);
  if (s === 1) {
    if (typeof v === 'number') return v;
    if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
    throw new MapperError(`${where}: not a number: ${JSON.stringify(v)}`);
  }
  if (s === 2) {
    if (typeof v === 'boolean') return v;
    if (v === 'true' || v === 'false') return v === 'true';
    throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
  }
  if (s === 21) {
    // blob: CloudFormation の文字列を base64 として読む（読めなければ写せない）
    const t = str(v, where);
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(t) || t.length % 4 !== 0) throw new MapperError(`${where}: blob is not base64: ${JSON.stringify(t).slice(0, 60)}`);
    return { $blob: t };
  }
  throw new MapperError(`${where}: unsupported schema type ${s}`);
}

/**
 * CloudFormation の値を SDK スキーマの型に写す（名前は先頭を小文字に。SDK でも大文字で始まる名前はそのまま）。
 * 知らない項目は MapperError。blob は `{ $blob: base64 }` にしておき、送る直前にバイト列にする（canonical を素の JSON に保つ）。
 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s & 128) {
      if (!isObj(v)) throw new MapperError(`${where}: not an object`);
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, s & ~128, `${where}.${k}`)]));
    }
    return scalar(v, s, where);
  }
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (k === lowerFirst(k)) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      let i = names.indexOf(lowerFirst(k));
      if (i < 0) i = names.indexOf(k);
      if (i < 0) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      out[names[i]] = toShape(x, types[i], `${where}.${k}`);
    }
    // union の「メンバーちょうど 1 つ」は API（とエミュレータ）が判定するので、0 個や 2 個もそのまま送る
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, s[5], `${where}.${k}`)]));
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SCHEMA = (n: string) => {
  const s = (iot as any)[`${n}$`];
  if (s === undefined) throw new Error(`client-iot has no schema ${n}`);
  return s;
};

/** CloudFormation のリスト Tags（Key / Value）。 */
function tagList(v: unknown, where: string): { Key: string; Value: string }[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((t, i) => {
    if (!isObj(t)) throw new MapperError(`${where}[${i}]: not an object`);
    only(t, ['Key', 'Value'], `${where}[${i}]`);
    return { Key: str(t.Key, `${where}[${i}].Key`), Value: str(t.Value ?? '', `${where}[${i}].Value`) };
  });
}

const policyDoc = (v: unknown, where: string): string => {
  if (typeof v === 'string') return v;
  if (isObj(v)) return JSON.stringify(v);
  throw new MapperError(`${where}: not a policy document`);
};

// ---------------------------------------------------------------- mapper

/** リソース 1 つの呼び出し。 */
export interface Step {
  readonly id: string;
  readonly type: string;
  readonly kind: Kind | Prereq;
  /** 作成の呼び出しの入力。 */
  readonly input: Record<string, any>;
  /** Certificate: どの API か。ThingGroup: static / dynamic。 */
  readonly op?: string;
  /** DomainConfiguration / TopicRuleDestination の Status（作成の後の Update*）。 */
  readonly status?: string;
  /** ThingType の DeprecateThingType。 */
  readonly deprecate?: boolean;
  /** 先に作るもの（参照と DependsOn）。 */
  readonly deps: string[];
}

function withName(spec: Spec, id: string, p: Record<string, any>, where: string): Record<string, any> {
  if (!spec.name) return {};
  const [cfn, api] = spec.name;
  return { [api]: p[cfn] === undefined ? TOKEN.gen(id) : str(p[cfn], `${where}.${cfn}`) };
}

/** IoT のリソース 1 つを API 入力に（値は解決済み）。 */
export function mapIot(type: string, id: string, p: Record<string, any>): Omit<Step, 'deps'> {
  const spec = SPECS[type];
  if (!spec) throw new MapperError(`${id}: resource type ${type} is not mapped`);
  const w = `${id}.Properties`;
  const kind = spec.kind;
  const named = withName(spec, id, p, w);
  const rest: Record<string, any> = { ...p };
  if (spec.name) delete rest[spec.name[0]];
  const walk = (o: Record<string, any>) => toShape(o, SCHEMA(spec.request!), w) as Record<string, any>;
  switch (kind) {
    case 'topicrule': {
      only(rest, ['TopicRulePayload', 'Tags'], w);
      const input: Record<string, any> = { ...named };
      if (rest.TopicRulePayload !== undefined) input.topicRulePayload = toShape(rest.TopicRulePayload, SCHEMA('TopicRulePayload'), `${w}.TopicRulePayload`);
      if (rest.Tags !== undefined) {
        input.tags = tagList(rest.Tags, `${w}.Tags`).map((t) => `${encodeURIComponent(t.Key)}=${encodeURIComponent(t.Value)}`).join('&');
      }
      return { id, type, kind, input };
    }
    case 'policy': {
      only(rest, ['PolicyDocument', 'Tags'], w);
      const input: Record<string, any> = { ...named };
      if (rest.PolicyDocument !== undefined) input.policyDocument = policyDoc(rest.PolicyDocument, `${w}.PolicyDocument`);
      if (rest.Tags !== undefined) input.tags = tagList(rest.Tags, `${w}.Tags`);
      return { id, type, kind, input };
    }
    case 'thingtype': {
      only(rest, ['ThingTypeProperties', 'DeprecateThingType', 'Tags'], w);
      const { DeprecateThingType, Tags, ...props } = rest;
      const input = { ...named, ...walk(props) };
      if (Tags !== undefined) input.tags = tagList(Tags, `${w}.Tags`);
      const deprecate = DeprecateThingType === undefined ? undefined : scalar(DeprecateThingType, 2, `${w}.DeprecateThingType`) as boolean;
      return { id, type, kind, input, ...(deprecate === undefined ? {} : { deprecate }) };
    }
    case 'thinggroup': {
      only(rest, ['ParentGroupName', 'QueryString', 'ThingGroupProperties', 'Tags'], w);
      const { Tags, QueryString, ...props } = rest;
      if (QueryString === undefined) {
        const input = { ...named, ...walk(props) };
        if (Tags !== undefined) input.tags = tagList(Tags, `${w}.Tags`);
        return { id, type, kind, input, op: 'static' };
      }
      // 親と QueryString の両方はハンドラー自身が断る組み合わせで、CreateDynamicThingGroup には親が無い
      if (props.ParentGroupName !== undefined) throw new MapperError(`${w}: ParentGroupName with QueryString has no API input (CreateDynamicThingGroup has no parent)`);
      const input: Record<string, any> = { ...named, queryString: str(QueryString, `${w}.QueryString`), ...toShape(props, SCHEMA('CreateDynamicThingGroupRequest'), w) as Record<string, any> };
      if (Tags !== undefined) input.tags = tagList(Tags, `${w}.Tags`);
      return { id, type, kind, input, op: 'dynamic' };
    }
    case 'domainconfig': {
      const { DomainConfigurationStatus, Tags, ...props } = rest;
      for (const ro of ['Arn', 'DomainType', 'ServerCertificates']) if (ro in props) throw new MapperError(`${w}.${ro}: read-only`);
      const input = { ...named, ...walk(props) };
      if (Tags !== undefined) input.tags = tagList(Tags, `${w}.Tags`);
      const status = DomainConfigurationStatus === undefined ? undefined : str(DomainConfigurationStatus, `${w}.DomainConfigurationStatus`);
      return { id, type, kind, input, ...(status === undefined ? {} : { status }) };
    }
    case 'jobtemplate': {
      const props = clone(rest);
      const { Tags } = props;
      delete props.Tags;
      if (isObj(props.JobExecutionsRetryConfig)) {
        const r = props.JobExecutionsRetryConfig;
        only(r, ['RetryCriteriaList'], `${w}.JobExecutionsRetryConfig`);
        if ('RetryCriteriaList' in r) { r.CriteriaList = r.RetryCriteriaList; delete r.RetryCriteriaList; }
      }
      if (isObj(props.JobExecutionsRolloutConfig) && 'ExponentialRolloutRate' in props.JobExecutionsRolloutConfig) {
        const r = props.JobExecutionsRolloutConfig;
        if ('ExponentialRate' in r) throw new MapperError(`${w}.JobExecutionsRolloutConfig: unhandled fields ExponentialRate`);
        r.ExponentialRate = r.ExponentialRolloutRate;
        delete r.ExponentialRolloutRate;
      }
      if ('Arn' in props) throw new MapperError(`${w}.Arn: read-only`);
      const input = { ...named, ...walk(props) };
      if (Tags !== undefined) input.tags = tagList(Tags, `${w}.Tags`);
      return { id, type, kind, input };
    }
    case 'provtemplate': {
      const props = clone(rest);
      const { Tags, TemplateType } = props;
      delete props.Tags;
      delete props.TemplateType;
      if ('TemplateArn' in props) throw new MapperError(`${w}.TemplateArn: read-only`);
      const input = { ...named, ...walk(props) };
      if (TemplateType !== undefined) input.type = str(TemplateType, `${w}.TemplateType`);
      if (Tags !== undefined) input.tags = tagList(Tags, `${w}.Tags`);
      return { id, type, kind, input };
    }
    case 'trd': {
      only(rest, ['HttpUrlProperties', 'VpcProperties', 'InfluxDBProperties', 'Status'], w);
      const dest: Record<string, any> = {};
      const DC = SCHEMA('TopicRuleDestinationConfiguration');
      if (rest.HttpUrlProperties !== undefined) Object.assign(dest, toShape({ HttpUrlConfiguration: rest.HttpUrlProperties }, DC, `${w}.HttpUrlProperties`));
      if (rest.VpcProperties !== undefined) Object.assign(dest, toShape({ VpcConfiguration: rest.VpcProperties }, DC, `${w}.VpcProperties`));
      if (rest.InfluxDBProperties !== undefined) Object.assign(dest, toShape({ InfluxDBConfiguration: rest.InfluxDBProperties }, DC, `${w}.InfluxDBProperties`));
      const status = rest.Status === undefined ? undefined : str(rest.Status, `${w}.Status`);
      return { id, type, kind, input: { destinationConfiguration: dest }, ...(status === undefined ? {} : { status }) };
    }
    case 'command': {
      for (const ro of ['CommandArn', 'CreatedAt', 'LastUpdatedAt', 'PendingDeletion', 'Deprecated']) if (ro in rest) throw new MapperError(`${w}.${ro}: not a create input`);
      const { Tags, ...props } = rest;
      const input = { ...named, ...walk(props) };
      if (Tags !== undefined) input.tags = tagList(Tags, `${w}.Tags`);
      return { id, type, kind, input };
    }
    case 'certificate': {
      only(rest, ['CACertificatePem', 'CertificateMode', 'CertificatePem', 'CertificateSigningRequest', 'Status'], w);
      const status = rest.Status === undefined ? undefined : str(rest.Status, `${w}.Status`);
      const mode = rest.CertificateMode === undefined ? 'DEFAULT' : str(rest.CertificateMode, `${w}.CertificateMode`);
      const has = (k: string) => rest[k] !== undefined;
      // ハンドラーは 3 つの組み合わせだけを 3 つの API に振り分ける。それ以外はハンドラー自身の検査
      if (has('CertificateSigningRequest') && !has('CertificatePem') && !has('CACertificatePem') && mode === 'DEFAULT') {
        return {
          id, type, kind, op: 'csr',
          input: { certificateSigningRequest: str(rest.CertificateSigningRequest, `${w}.CertificateSigningRequest`), setAsActive: status === 'ACTIVE' },
        };
      }
      if (has('CertificatePem') && !has('CertificateSigningRequest') && mode === 'SNI_ONLY' && !has('CACertificatePem')) {
        return { id, type, kind, op: 'withoutca', input: { certificatePem: str(rest.CertificatePem, `${w}.CertificatePem`), ...(status ? { status } : {}) } };
      }
      if (has('CertificatePem') && !has('CertificateSigningRequest') && mode === 'DEFAULT') {
        const input: Record<string, any> = { certificatePem: str(rest.CertificatePem, `${w}.CertificatePem`) };
        if (has('CACertificatePem')) input.caCertificatePem = str(rest.CACertificatePem, `${w}.CACertificatePem`);
        if (status) input.status = status;
        return { id, type, kind, op: 'register', input };
      }
      throw new MapperError(`${w}: the property combination is the CloudFormation handler's own check (CertificateMode ${mode}: ${Object.keys(rest).sort().join(', ')}), not an API input`);
    }
    case 'ppa': {
      only(rest, ['PolicyName', 'Principal'], w);
      return { id, type, kind, input: { policyName: str(rest.PolicyName, `${w}.PolicyName`), principal: str(rest.Principal, `${w}.Principal`) } };
    }
    default: {
      // thing / authorizer / rolealias / job / mitigation / scheduledaudit / certprovider: SDK の入力にそのまま沿う
      const { Tags, ...props } = rest;
      for (const [ro, v] of Object.entries(spec.atts)) if (ro in props && v !== undefined) throw new MapperError(`${w}.${ro}: read-only`);
      if ('CreatedAt' in props) throw new MapperError(`${w}.CreatedAt: read-only`);
      const input = { ...named, ...walk(props) };
      if (Tags !== undefined) {
        if (kind === 'thing') throw new MapperError(`${w}.Tags: AWS::IoT::Thing has no Tags`);
        input.tags = tagList(Tags, `${w}.Tags`);
      }
      return { id, type, kind, input };
    }
  }
}

/** 前提リソース（IAM の役割、Lambda の関数と許可、キューとバケットの代役）。 */
function mapPrereq(type: string, id: string, p: Record<string, any>): Omit<Step, 'deps'> {
  const kind = PREREQ_OF[type];
  const w = `${id}.Properties`;
  switch (kind) {
    case 'role': {
      only(p, ['RoleName', 'AssumeRolePolicyDocument', 'Policies', 'ManagedPolicyArns', 'Path', 'Description'], w);
      const input: Record<string, any> = {
        RoleName: p.RoleName === undefined ? TOKEN.gen(id) : str(p.RoleName, `${w}.RoleName`),
        AssumeRolePolicyDocument: policyDoc(p.AssumeRolePolicyDocument, `${w}.AssumeRolePolicyDocument`),
      };
      if (p.Path !== undefined) input.Path = str(p.Path, `${w}.Path`);
      if (p.Description !== undefined) input.Description = str(p.Description, `${w}.Description`);
      if (p.Policies !== undefined) {
        if (!Array.isArray(p.Policies)) throw new MapperError(`${w}.Policies: not a list`);
        input.Policies = p.Policies.map((x: any, i: number) => {
          if (!isObj(x)) throw new MapperError(`${w}.Policies[${i}]: not an object`);
          only(x, ['PolicyName', 'PolicyDocument'], `${w}.Policies[${i}]`);
          return { PolicyName: str(x.PolicyName, `${w}.Policies[${i}].PolicyName`), PolicyDocument: policyDoc(x.PolicyDocument, `${w}.Policies[${i}].PolicyDocument`) };
        });
      }
      if (p.ManagedPolicyArns !== undefined) {
        if (!Array.isArray(p.ManagedPolicyArns)) throw new MapperError(`${w}.ManagedPolicyArns: not a list`);
        input.ManagedPolicyArns = p.ManagedPolicyArns.map((x: unknown, i: number) => str(x, `${w}.ManagedPolicyArns[${i}]`));
      }
      return { id, type, kind, input };
    }
    case 'function': {
      only(p, ['FunctionName', 'Runtime', 'Handler', 'Role', 'Code', 'Timeout', 'MemorySize', 'Description', 'Environment'], w);
      if (!isObj(p.Code)) throw new MapperError(`${w}.Code: not an object`);
      only(p.Code, ['ZipFile'], `${w}.Code`);
      const runtime = str(p.Runtime, `${w}.Runtime`);
      const input: Record<string, any> = {
        FunctionName: p.FunctionName === undefined ? TOKEN.gen(id) : str(p.FunctionName, `${w}.FunctionName`),
        Runtime: runtime,
        Handler: str(p.Handler, `${w}.Handler`),
        Role: str(p.Role, `${w}.Role`),
        Code: { file: zipFileName(runtime, `${w}.Code.ZipFile`), text: str(p.Code.ZipFile, `${w}.Code.ZipFile`) },
      };
      if (p.Timeout !== undefined) input.Timeout = scalar(p.Timeout, 1, `${w}.Timeout`);
      if (p.MemorySize !== undefined) input.MemorySize = scalar(p.MemorySize, 1, `${w}.MemorySize`);
      if (p.Description !== undefined) input.Description = str(p.Description, `${w}.Description`);
      if (p.Environment !== undefined) {
        if (!isObj(p.Environment)) throw new MapperError(`${w}.Environment: not an object`);
        only(p.Environment, ['Variables'], `${w}.Environment`);
        input.Environment = { Variables: Object.fromEntries(Object.entries(p.Environment.Variables ?? {}).map(([k, x]) => [k, str(x, `${w}.Environment.Variables.${k}`)])) };
      }
      return { id, type, kind, input };
    }
    case 'permission': {
      only(p, ['FunctionName', 'Action', 'Principal', 'SourceArn', 'SourceAccount'], w);
      const input: Record<string, any> = {
        FunctionName: str(p.FunctionName, `${w}.FunctionName`), Action: str(p.Action, `${w}.Action`), Principal: str(p.Principal, `${w}.Principal`),
      };
      if (p.SourceArn !== undefined) input.SourceArn = str(p.SourceArn, `${w}.SourceArn`);
      if (p.SourceAccount !== undefined) input.SourceAccount = str(p.SourceAccount, `${w}.SourceAccount`);
      return { id, type, kind, input };
    }
    case 'queue':
      // 代役: 値の形だけ（どの IoT の API もキューを引かない）。名前だけ使う
      return { id, type, kind, input: { QueueName: p.QueueName === undefined ? TOKEN.gen(id) : str(p.QueueName, `${w}.QueueName`) } };
    case 'audit': {
      // アカウントの監査設定は接続ごとに全チェック有効で作ってある（prepare）。ここでは形だけ確かめる
      only(p, ['AccountId', 'RoleArn', 'AuditCheckConfigurations', 'AuditNotificationTargetConfigurations'], w);
      return { id, type, kind, input: {} };
    }
    case 'bucket':
      return { id, type, kind, input: { BucketName: p.BucketName === undefined ? TOKEN.gen(id) : str(p.BucketName, `${w}.BucketName`) } };
    default:
      throw new MapperError(`${id}: resource type ${type} is not mapped`);
  }
}

function tokenRefs(v: unknown): string[] {
  const out = new Set<string>();
  for (const m of JSON.stringify(v).matchAll(TOKEN_RE)) if (m[1] !== 'gen') out.add(m[2]);
  return [...out];
}

export interface IotApiInput { readonly steps: Step[] }

export function toApiInput(template: any): IotApiInput {
  const res: Resources = template?.Resources ?? {};
  if (!isObj(res)) throw new MapperError('Resources: not an object');
  if (template.Conditions !== undefined || template.Parameters !== undefined) throw new MapperError('Parameters / Conditions are not mapped');
  const mapped: Record<string, Omit<Step, 'deps'> & { deps: string[] }> = {};
  for (const id of Object.keys(res).sort()) {
    const r = res[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    only(r, TOP_FIELDS, id);
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not mapped`);
    const t = String(r.Type ?? '');
    const p0 = r.Properties === undefined ? {} : r.Properties;
    if (!isObj(p0)) throw new MapperError(`${id}.Properties: not an object`);
    const p = resolveValue(p0, res, `${id}.Properties`) as Record<string, any>;
    const step = SPECS[t] ? mapIot(t, id, p) : mapPrereq(t, id, p);
    const dependsOn = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    const deps = [...new Set([...tokenRefs(step.input), ...dependsOn.map(String)])].filter((d) => d !== id);
    for (const d of deps) if (res[d] === undefined) throw new MapperError(`${id}: depends on unknown ${d}`);
    mapped[id] = { ...step, deps };
  }
  if (!Object.values(mapped).some((s) => KIND_OF[s.type] !== undefined)) throw new MapperError('no AWS::IoT:: resource in the template');
  // 参照される側が先（同じ深さは ORDER、論理 ID 順）
  const steps: Step[] = [];
  const done = new Set<string>();
  const rank = (id: string) => ORDER.indexOf(mapped[id].type);
  while (steps.length < Object.keys(mapped).length) {
    const ready = Object.keys(mapped).filter((x) => !done.has(x) && mapped[x].deps.every((d) => done.has(d)))
      .sort((a, b) => rank(a) - rank(b) || (a < b ? -1 : 1));
    if (!ready.length) throw new MapperError('circular references between resources');
    done.add(ready[0]);
    steps.push(mapped[ready[0]]);
  }
  return { steps };
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly iot: iot.IoTClient; readonly iam: iamSdk.IAMClient; readonly lambda: lambdaSdk.LambdaClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      iot: new iot.IoTClient(clientConfig(conn)),
      iam: new iamSdk.IAMClient(clientConfig(conn)),
      lambda: new lambdaSdk.LambdaClient(clientConfig(conn)),
    };
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}

const hex = (n: number) => randomBytes(n).toString('hex');

/** 英数字だけを同じ字種の乱数に（長さと他の文字は残す）。 */
export function scramble(name: string): string {
  const pick = (alphabet: string) => alphabet[randomBytes(1)[0] % alphabet.length];
  return name.replace(/[a-z]/g, () => pick('abcdefghijklmnopqrstuvwxyz')).replace(/[A-Z]/g, () => pick('ABCDEFGHIJKLMNOPQRSTUVWXYZ'))
    .replace(/[0-9]/g, () => pick('0123456789'));
}

/** テンプレートに書かれた名前（乱数に替えるもの）。短い名前と、トークンを含む名前は替えない。 */
function writtenNames(steps: Step[]): string[] {
  const out = new Set<string>();
  for (const s of steps) {
    const spec = SPECS[s.type];
    const key = spec?.name?.[1] ?? ({ role: 'RoleName', function: 'FunctionName', queue: 'QueueName', bucket: 'BucketName' } as Record<string, string>)[s.kind];
    const v = key === undefined ? undefined : s.input[key];
    if (typeof v === 'string' && v.length >= 4 && !v.includes('${cdkpf:')) out.add(v);
  }
  return [...out].sort((a, b) => b.length - a.length);
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** トークンと書かれた名前を呼び出しの値に置き換える。 */
export function replaceTokens<T>(v: T, values: Record<string, string>, names: Record<string, string>, stack: string): T {
  let s = JSON.stringify(v);
  for (const [from, to] of Object.entries(names)) {
    s = s.replace(new RegExp(`(?<![A-Za-z0-9_])${escapeRe(JSON.stringify(from).slice(1, -1))}(?![A-Za-z0-9_])`, 'g'), JSON.stringify(to).slice(1, -1));
  }
  s = s.split(JSON.stringify(STACK_TOKEN).slice(1, -1)).join(stack);
  s = s.replace(TOKEN_RE, (m, k: string, id: string, attr?: string) => {
    const key = k === 'att' ? `att:${id}.${attr}` : `${k}:${id}`;
    const x = values[key];
    if (x === undefined) throw new MapperError(`unresolved token ${m}`);
    return JSON.stringify(x).slice(1, -1);
  });
  return JSON.parse(s);
}

/** `{ $blob }` を送るバイト列に。 */
function blobs(v: any): any {
  if (Array.isArray(v)) return v.map(blobs);
  if (isObj(v)) {
    if (Object.keys(v).length === 1 && typeof v.$blob === 'string') return Buffer.from(v.$blob, 'base64');
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, blobs(x)]));
  }
  return v;
}

const ALL_AUDIT_CHECKS = [
  'AUTHENTICATED_COGNITO_ROLE_OVERLY_PERMISSIVE_CHECK', 'CA_CERTIFICATE_EXPIRING_CHECK', 'CA_CERTIFICATE_KEY_QUALITY_CHECK',
  'CONFLICTING_CLIENT_IDS_CHECK', 'DEVICE_CERTIFICATE_AGE_CHECK', 'DEVICE_CERTIFICATE_EXPIRING_CHECK', 'DEVICE_CERTIFICATE_KEY_QUALITY_CHECK',
  'DEVICE_CERTIFICATE_SHARED_CHECK', 'INTERMEDIATE_CA_REVOKED_FOR_ACTIVE_DEVICE_CERTIFICATES_CHECK', 'IOT_POLICY_OVERLY_PERMISSIVE_CHECK',
  'IOT_POLICY_POTENTIAL_MISCONFIGURATION_CHECK', 'IOT_ROLE_ALIAS_ALLOWS_ACCESS_TO_UNUSED_SERVICES_CHECK', 'IOT_ROLE_ALIAS_OVERLY_PERMISSIVE_CHECK',
  'LOGGING_DISABLED_CHECK', 'REVOKED_CA_CERTIFICATE_STILL_ACTIVE_CHECK', 'REVOKED_DEVICE_CERTIFICATE_STILL_ACTIVE_CHECK',
  'UNAUTHENTICATED_COGNITO_ROLE_OVERLY_PERMISSIVE_CHECK',
];
const IOT_TRUST = JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'iot.amazonaws.com' }, Action: 'sts:AssumeRole' }] });

/** 接続ごとに 1 回: Fleet Indexing と監査設定（アカウントの状態）。 */
const prepared = new WeakMap<EmulatorConnection, Promise<void>>();
function prepare(conn: EmulatorConnection, cs: Clients): Promise<void> {
  let p = prepared.get(conn);
  if (!p) {
    p = (async () => {
      await cs.iot.send(new iot.UpdateIndexingConfigurationCommand({ thingIndexingConfiguration: { thingIndexingMode: 'REGISTRY' } }));
      const roleName = `cdkpf-iot-audit-${hex(4)}`;
      const role = await cs.iam.send(new iamSdk.CreateRoleCommand({ RoleName: roleName, AssumeRolePolicyDocument: IOT_TRUST }));
      await cs.iot.send(new iot.UpdateAccountAuditConfigurationCommand({
        roleArn: role.Role!.Arn!,
        auditCheckConfigurations: Object.fromEntries(ALL_AUDIT_CHECKS.map((c) => [c, { enabled: true }])),
      }));
    })();
    prepared.set(conn, p);
  }
  return p;
}

/** 前の呼び出しが残した証明書プロバイダー（操作ごとの既定はアカウントで 1 つ）を消す。 */
async function wipeCertificateProviders(c: iot.IoTClient): Promise<void> {
  const l = await c.send(new iot.ListCertificateProvidersCommand({}));
  for (const p of l.certificateProviders ?? []) {
    await c.send(new iot.DeleteCertificateProviderCommand({ certificateProviderName: p.certificateProviderName! })).catch(() => undefined);
  }
}

const notImplemented = (e: any) => {
  const se = serviceError(e);
  return se !== undefined && (se.status === 501 || se.code === 'NotImplemented' || /not implemented/i.test(se.message));
};

interface Created { readonly step: Step; readonly sent: Record<string, any>; readonly name?: string; readonly arn?: string; readonly rid?: string }

class Inconclusive extends Error {
  constructor(readonly stage: string, readonly cause: unknown) { super(stage); }
}

async function createPrereq(cs: Clients, s: Step, sent: Record<string, any>, cleanup: (() => Promise<unknown>)[]): Promise<Created> {
  try {
    switch (s.kind) {
      case 'role': {
        const r = await cs.iam.send(new iamSdk.CreateRoleCommand({
          RoleName: sent.RoleName, AssumeRolePolicyDocument: sent.AssumeRolePolicyDocument,
          ...(sent.Path ? { Path: sent.Path } : {}), ...(sent.Description ? { Description: sent.Description } : {}),
        }));
        cleanup.push(async () => {
          for (const x of sent.Policies ?? []) await cs.iam.send(new iamSdk.DeleteRolePolicyCommand({ RoleName: sent.RoleName, PolicyName: x.PolicyName })).catch(() => undefined);
          for (const a of sent.ManagedPolicyArns ?? []) await cs.iam.send(new iamSdk.DetachRolePolicyCommand({ RoleName: sent.RoleName, PolicyArn: a })).catch(() => undefined);
          await cs.iam.send(new iamSdk.DeleteRoleCommand({ RoleName: sent.RoleName }));
        });
        for (const x of sent.Policies ?? []) await cs.iam.send(new iamSdk.PutRolePolicyCommand({ RoleName: sent.RoleName, PolicyName: x.PolicyName, PolicyDocument: x.PolicyDocument }));
        for (const a of sent.ManagedPolicyArns ?? []) await cs.iam.send(new iamSdk.AttachRolePolicyCommand({ RoleName: sent.RoleName, PolicyArn: a }));
        return { step: s, sent, name: sent.RoleName, arn: r.Role!.Arn!, rid: r.Role!.RoleId };
      }
      case 'function': {
        const { Code, ...rest } = sent;
        const create = () => cs.lambda.send(new lambdaSdk.CreateFunctionCommand({ ...rest, Code: { ZipFile: zipOne(Code.file, Code.text) } } as any));
        let r: any;
        // 作ったばかりの役割はしばらく引き受けられない（AWS と同じ）ので少し待って繰り返す
        for (let i = 0; ; i++) {
          try { r = await create(); break; } catch (e) {
            if (i >= 5 || !/role|assume/i.test(serviceError(e)?.message ?? '')) throw e;
            await sleep(1000);
          }
        }
        cleanup.push(() => cs.lambda.send(new lambdaSdk.DeleteFunctionCommand({ FunctionName: sent.FunctionName })));
        for (let i = 0; i < 60; i++) {
          const g = await cs.lambda.send(new lambdaSdk.GetFunctionConfigurationCommand({ FunctionName: sent.FunctionName }));
          if (g.State === 'Active') break;
          if (g.State === 'Failed') throw new Error(`function ${sent.FunctionName} Failed: ${g.StateReason}`);
          await sleep(500);
        }
        return { step: s, sent, name: sent.FunctionName, arn: r.FunctionArn };
      }
      case 'permission': {
        const sid = `cdkpf${hex(6)}`;
        await cs.lambda.send(new lambdaSdk.AddPermissionCommand({ ...sent, StatementId: sid } as any));
        return { step: s, sent, name: sid };
      }
      case 'queue':
        return { step: s, sent, name: sent.QueueName, arn: `arn:aws:sqs:${REGION}:${EMULATOR_ACCOUNT}:${sent.QueueName}` };
      case 'bucket':
        return { step: s, sent, name: sent.BucketName, arn: `arn:aws:s3:::${sent.BucketName}` };
      case 'audit':
        return { step: s, sent, name: EMULATOR_ACCOUNT };
      default:
        throw new Error(`not a prerequisite: ${s.kind}`);
    }
  } catch (e) {
    throw new Inconclusive(`prereq ${s.id}`, e);
  }
}

function prereqValues(x: Created): Record<string, string> {
  const id = x.step.id;
  const v: Record<string, string> = {};
  switch (x.step.kind) {
    case 'role': v[`ref:${id}`] = x.name!; v[`att:${id}.Arn`] = x.arn!; v[`att:${id}.RoleId`] = x.rid ?? ''; break;
    case 'function': v[`ref:${id}`] = x.name!; v[`att:${id}.Arn`] = x.arn!; break;
    case 'permission': v[`ref:${id}`] = x.name!; break;
    case 'audit': v[`ref:${id}`] = x.name!; break;
    case 'queue': {
      const url = `https://sqs.${REGION}.amazonaws.com/${EMULATOR_ACCOUNT}/${x.name}`;
      v[`ref:${id}`] = url; v[`att:${id}.QueueUrl`] = url; v[`att:${id}.Arn`] = x.arn!; v[`att:${id}.QueueName`] = x.name!;
      break;
    }
    case 'bucket':
      v[`ref:${id}`] = x.name!; v[`att:${id}.Arn`] = x.arn!;
      v[`att:${id}.DomainName`] = `${x.name}.s3.amazonaws.com`; v[`att:${id}.RegionalDomainName`] = `${x.name}.s3.${REGION}.amazonaws.com`;
      break;
    default:
  }
  return v;
}

/** IoT のリソースを 1 つ作る。拒否はそのまま投げる（呼び出し側が rejected にする）。 */
async function createIot(c: iot.IoTClient, s: Step, sent: Record<string, any>, cleanup: (() => Promise<unknown>)[]): Promise<Created> {
  const input = blobs(sent);
  const C = iot as any;
  switch (s.kind as Kind) {
    case 'topicrule':
      await c.send(new iot.CreateTopicRuleCommand(input));
      cleanup.push(() => c.send(new iot.DeleteTopicRuleCommand({ ruleName: sent.ruleName })));
      return { step: s, sent, name: sent.ruleName, arn: `arn:aws:iot:${REGION}:${EMULATOR_ACCOUNT}:rule/${sent.ruleName}` };
    case 'policy': {
      const r = await c.send(new iot.CreatePolicyCommand(input));
      cleanup.push(async () => {
        const t = await c.send(new iot.ListTargetsForPolicyCommand({ policyName: sent.policyName })).catch(() => undefined);
        for (const target of t?.targets ?? []) await c.send(new iot.DetachPolicyCommand({ policyName: sent.policyName, target })).catch(() => undefined);
        await c.send(new iot.DeletePolicyCommand({ policyName: sent.policyName }));
      });
      return { step: s, sent, name: sent.policyName, arn: r.policyArn };
    }
    case 'thing': {
      const r = await c.send(new iot.CreateThingCommand(input));
      cleanup.push(() => c.send(new iot.DeleteThingCommand({ thingName: sent.thingName })));
      return { step: s, sent, name: sent.thingName, arn: r.thingArn, rid: r.thingId };
    }
    case 'thingtype': {
      const r = await c.send(new iot.CreateThingTypeCommand(input));
      // 非推奨にしてから 5 分待たないと消せない（エミュレータも同じ、実測）。名前は呼び出しごとの乱数なので残してよい
      cleanup.push(() => c.send(new iot.DeprecateThingTypeCommand({ thingTypeName: sent.thingTypeName })));
      if (s.deprecate) await c.send(new iot.DeprecateThingTypeCommand({ thingTypeName: sent.thingTypeName }));
      return { step: s, sent, name: sent.thingTypeName, arn: r.thingTypeArn, rid: r.thingTypeId };
    }
    case 'thinggroup': {
      if (s.op === 'dynamic') {
        const r = await c.send(new iot.CreateDynamicThingGroupCommand(input));
        cleanup.push(() => c.send(new iot.DeleteDynamicThingGroupCommand({ thingGroupName: sent.thingGroupName })));
        return { step: s, sent, name: sent.thingGroupName, arn: r.thingGroupArn, rid: r.thingGroupId };
      }
      const r = await c.send(new iot.CreateThingGroupCommand(input));
      cleanup.push(() => c.send(new iot.DeleteThingGroupCommand({ thingGroupName: sent.thingGroupName })));
      return { step: s, sent, name: sent.thingGroupName, arn: r.thingGroupArn, rid: r.thingGroupId };
    }
    case 'authorizer': {
      const r = await c.send(new iot.CreateAuthorizerCommand(input));
      cleanup.push(async () => {
        await c.send(new iot.UpdateAuthorizerCommand({ authorizerName: sent.authorizerName, status: 'INACTIVE' })).catch(() => undefined);
        await c.send(new iot.DeleteAuthorizerCommand({ authorizerName: sent.authorizerName }));
      });
      return { step: s, sent, name: sent.authorizerName, arn: r.authorizerArn };
    }
    case 'domainconfig': {
      const r = await c.send(new iot.CreateDomainConfigurationCommand(input));
      cleanup.push(async () => {
        await c.send(new iot.UpdateDomainConfigurationCommand({ domainConfigurationName: sent.domainConfigurationName, domainConfigurationStatus: 'DISABLED' })).catch(() => undefined);
        await c.send(new iot.DeleteDomainConfigurationCommand({ domainConfigurationName: sent.domainConfigurationName }));
      });
      if (s.status !== undefined) {
        await c.send(new iot.UpdateDomainConfigurationCommand({ domainConfigurationName: sent.domainConfigurationName, domainConfigurationStatus: s.status as any }));
      }
      return { step: s, sent, name: sent.domainConfigurationName, arn: r.domainConfigurationArn };
    }
    case 'rolealias': {
      const r = await c.send(new iot.CreateRoleAliasCommand(input));
      cleanup.push(() => c.send(new iot.DeleteRoleAliasCommand({ roleAlias: sent.roleAlias })));
      return { step: s, sent, name: sent.roleAlias, arn: r.roleAliasArn };
    }
    case 'job': {
      const r = await c.send(new iot.CreateJobCommand(input));
      cleanup.push(() => c.send(new iot.DeleteJobCommand({ jobId: sent.jobId, force: true })));
      return { step: s, sent, name: sent.jobId, arn: r.jobArn };
    }
    case 'jobtemplate': {
      const r = await c.send(new iot.CreateJobTemplateCommand(input));
      cleanup.push(() => c.send(new iot.DeleteJobTemplateCommand({ jobTemplateId: sent.jobTemplateId })));
      return { step: s, sent, name: sent.jobTemplateId, arn: r.jobTemplateArn };
    }
    case 'mitigation': {
      const r = await c.send(new iot.CreateMitigationActionCommand(input));
      cleanup.push(() => c.send(new iot.DeleteMitigationActionCommand({ actionName: sent.actionName })));
      return { step: s, sent, name: sent.actionName, arn: r.actionArn, rid: r.actionId };
    }
    case 'provtemplate': {
      const r = await c.send(new iot.CreateProvisioningTemplateCommand(input));
      cleanup.push(() => c.send(new iot.DeleteProvisioningTemplateCommand({ templateName: sent.templateName })));
      return { step: s, sent, name: sent.templateName, arn: r.templateArn };
    }
    case 'scheduledaudit': {
      const r = await c.send(new iot.CreateScheduledAuditCommand(input));
      cleanup.push(() => c.send(new iot.DeleteScheduledAuditCommand({ scheduledAuditName: sent.scheduledAuditName })));
      return { step: s, sent, name: sent.scheduledAuditName, arn: r.scheduledAuditArn };
    }
    case 'trd': {
      const r = await c.send(new iot.CreateTopicRuleDestinationCommand(input));
      const arn = r.topicRuleDestination!.arn!;
      cleanup.push(() => c.send(new iot.DeleteTopicRuleDestinationCommand({ arn })));
      if (s.status !== undefined) await c.send(new iot.UpdateTopicRuleDestinationCommand({ arn, status: s.status as any }));
      return { step: s, sent, arn, name: arn };
    }
    case 'certprovider': {
      const r = await c.send(new iot.CreateCertificateProviderCommand(input));
      cleanup.push(() => c.send(new iot.DeleteCertificateProviderCommand({ certificateProviderName: sent.certificateProviderName })));
      return { step: s, sent, name: sent.certificateProviderName, arn: r.certificateProviderArn };
    }
    case 'command': {
      const r = await c.send(new iot.CreateCommandCommand(input));
      cleanup.push(() => c.send(new iot.DeleteCommandCommand({ commandId: sent.commandId })));
      return { step: s, sent, name: sent.commandId, arn: r.commandArn };
    }
    case 'certificate': {
      const cmd = s.op === 'csr' ? C.CreateCertificateFromCsrCommand : s.op === 'withoutca' ? C.RegisterCertificateWithoutCACommand : C.RegisterCertificateCommand;
      const r: any = await c.send(new cmd(input));
      cleanup.push(async () => {
        await c.send(new iot.UpdateCertificateCommand({ certificateId: r.certificateId, newStatus: 'INACTIVE' })).catch(() => undefined);
        await c.send(new iot.DeleteCertificateCommand({ certificateId: r.certificateId, forceDelete: true }));
      });
      return { step: s, sent, name: r.certificateId, arn: r.certificateArn, rid: r.certificateId };
    }
    case 'ppa': {
      await c.send(new iot.AttachPrincipalPolicyCommand(input));
      cleanup.push(() => c.send(new iot.DetachPrincipalPolicyCommand(input)));
      return { step: s, sent, name: `${sent.policyName}|${sent.principal}` };
    }
    default:
      throw new Error(`unknown kind ${s.kind}`);
  }
}

function iotValues(x: Created): Record<string, string> {
  const spec = SPECS[x.step.type];
  const id = x.step.id;
  const by = { name: x.name ?? '', arn: x.arn ?? '', id: x.rid ?? x.name ?? '' };
  const v: Record<string, string> = { [`ref:${id}`]: by[spec.ref] };
  for (const [attr, from] of Object.entries(spec.atts)) v[`att:${id}.${attr}`] = by[from];
  return v;
}

// ---------------------------------------------------------------- round trip

const omit = (o: Record<string, any>, keys: readonly string[]) => Object.fromEntries(Object.entries(o).filter(([k]) => !keys.includes(k)));

/** 往復比較用の、送った入力のうち読み戻しに現れる部分。送る入力は変えない。 */
export function roundTripView(kind: Kind, sent: Record<string, any>): Record<string, any> {
  switch (kind) {
    case 'topicrule': return sent.topicRulePayload ?? {};
    case 'policy': return sent.policyDocument === undefined ? {} : { policyDocument: parseOr(sent.policyDocument) };
    case 'thing': return sent.attributePayload?.attributes === undefined ? {} : { attributes: sent.attributePayload.attributes };
    case 'thingtype': return sent.thingTypeProperties === undefined ? {} : { thingTypeProperties: sent.thingTypeProperties };
    case 'thinggroup': return omit(sent, ['thingGroupName', 'tags', 'parentGroupName']);
    case 'authorizer': return omit(sent, ['tags']);
    case 'domainconfig': return omit(sent, ['tags', 'serverCertificateArns', 'validationCertificateArn']);
    case 'rolealias': return omit(sent, ['tags']);
    case 'job': return omit(sent, ['tags', 'document', 'documentSource', 'documentParameters']);
    case 'jobtemplate': return omit(sent, ['tags', 'jobArn']);
    case 'mitigation': return omit(sent, ['tags']);
    case 'provtemplate': return omit(sent, ['tags']);
    case 'scheduledaudit': return omit(sent, ['tags']);
    case 'trd': {
      const d = sent.destinationConfiguration ?? {};
      const out: Record<string, any> = {};
      if (d.httpUrlConfiguration) out.httpUrlProperties = d.httpUrlConfiguration;
      if (d.vpcConfiguration) out.vpcProperties = d.vpcConfiguration;
      return out;
    }
    case 'certprovider': return omit(sent, ['tags', 'clientToken']);
    case 'command': return omit(sent, ['tags', 'payload']);
    default: return {};
  }
}

function parseOr(s: unknown): unknown {
  if (typeof s !== 'string') return s;
  try { return JSON.parse(s); } catch { return s; }
}

async function roundTrip(c: iot.IoTClient, x: Created): Promise<string[]> {
  const kind = x.step.kind as Kind;
  const view = roundTripView(kind, x.sent);
  let got: Record<string, any>;
  switch (kind) {
    case 'topicrule': got = (await c.send(new iot.GetTopicRuleCommand({ ruleName: x.name }))).rule ?? {}; break;
    case 'policy': { const r = await c.send(new iot.GetPolicyCommand({ policyName: x.name })); got = { policyDocument: parseOr(r.policyDocument) }; break; }
    case 'thing': got = await c.send(new iot.DescribeThingCommand({ thingName: x.name })); break;
    case 'thingtype': got = await c.send(new iot.DescribeThingTypeCommand({ thingTypeName: x.name })); break;
    case 'thinggroup': got = await c.send(new iot.DescribeThingGroupCommand({ thingGroupName: x.name })); break;
    case 'authorizer': got = (await c.send(new iot.DescribeAuthorizerCommand({ authorizerName: x.name }))).authorizerDescription ?? {}; break;
    case 'domainconfig': got = await c.send(new iot.DescribeDomainConfigurationCommand({ domainConfigurationName: x.name })); break;
    case 'rolealias': got = (await c.send(new iot.DescribeRoleAliasCommand({ roleAlias: x.name }))).roleAliasDescription ?? {}; break;
    case 'job': got = (await c.send(new iot.DescribeJobCommand({ jobId: x.name }))).job ?? {}; break;
    case 'jobtemplate': got = await c.send(new iot.DescribeJobTemplateCommand({ jobTemplateId: x.name })); break;
    case 'mitigation': got = await c.send(new iot.DescribeMitigationActionCommand({ actionName: x.name })); break;
    case 'provtemplate': got = await c.send(new iot.DescribeProvisioningTemplateCommand({ templateName: x.name })); break;
    case 'scheduledaudit': got = await c.send(new iot.DescribeScheduledAuditCommand({ scheduledAuditName: x.name })); break;
    case 'trd': got = (await c.send(new iot.GetTopicRuleDestinationCommand({ arn: x.arn }))).topicRuleDestination ?? {}; break;
    case 'certprovider': got = await c.send(new iot.DescribeCertificateProviderCommand({ certificateProviderName: x.name })); break;
    case 'command': got = await c.send(new iot.GetCommandCommand({ commandId: x.name })); break;
    case 'certificate': await c.send(new iot.DescribeCertificateCommand({ certificateId: x.rid })); return [];
    case 'ppa': {
      const r = await c.send(new iot.ListPrincipalPoliciesCommand({ principal: x.sent.principal }));
      return (r.policies ?? []).some((p) => p.policyName === x.sent.policyName) ? [] : [`${x.step.id}: policy not attached to the principal`];
    }
    default: return [];
  }
  const { $metadata: _m, ...returned } = got as any;
  return subsetMismatches(canonicalJson(view), canonicalJson(returned)).map((m) => `${x.step.id}.${m}`);
}

// ---------------------------------------------------------------- call

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: IotApiInput;
  try {
    api = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const cs = clients(conn);
  const inconclusive = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  try {
    await prepare(conn, cs);
    if (api.steps.some((s) => s.kind === 'certprovider')) await wipeCertificateProviders(cs.iot);
  } catch (e) {
    prepared.delete(conn);
    return inconclusive('account-setup', e);
  }
  const names: Record<string, string> = Object.fromEntries(writtenNames(api.steps).map((n) => [n, scramble(n)]));
  const stack = `cdkpf-${hex(5)}`;
  const values: Record<string, string> = {};
  for (const s of api.steps) values[`gen:${s.id}`] = `cdkpf${hex(6)}`;
  const cleanup: (() => Promise<unknown>)[] = [];
  const made: Created[] = [];
  try {
    for (const s of api.steps) {
      let sent: Record<string, any>;
      try {
        sent = replaceTokens(s.input, values, names, stack);
      } catch (e) {
        return inconclusive(`tokens ${s.id}`, e);
      }
      let x: Created;
      if (KIND_OF[s.type] === undefined) {
        try { x = await createPrereq(cs, s, sent, cleanup); } catch (e) {
          if (e instanceof Inconclusive) return inconclusive(e.stage, e.cause);
          throw e;
        }
        Object.assign(values, prereqValues(x));
        continue;
      }
      try {
        x = await createIot(cs.iot, s, sent, cleanup);
      } catch (e) {
        const se = serviceError(e);
        if (!se) return inconclusive(`create ${s.id}`, e);
        if (notImplemented(e)) return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: `${s.id}: ${se.message}` };
      }
      Object.assign(values, iotValues(x));
      made.push(x);
    }
    const mismatches: string[] = [];
    for (const x of made) {
      try {
        mismatches.push(...await roundTrip(cs.iot, x));
      } catch (e) {
        return inconclusive(`get ${x.step.id}`, e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にする IoT のリソース（pass と fail で違うものを先に、残りは論理 ID 順）。 */
export function targetsOf(pass: any, fail?: any): string[] {
  const rs: Record<string, any> = pass?.Resources ?? {};
  const fs: Record<string, any> = fail?.Resources ?? {};
  const ids = Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined);
  const differs = (x: string) => JSON.stringify(rs[x]) !== JSON.stringify(fs[x]);
  return [...ids.filter(differs), ...ids.filter((x) => !differs(x))];
}

type P = Record<string, any>;
type PathT = (string | number)[];
type Gen = Iterable<readonly [string, P]>;

const propsAt = (template: any, id: string): P => (isObj(template?.Resources?.[id]?.Properties) ? template.Resources[id].Properties : {});

function withProps(template: any, id: string, props: P): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
}

const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));

function leaves(v: unknown, at: PathT = [], depth = 0): [PathT, unknown][] {
  if (depth > 8 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: PathT = [], depth = 0): [PathT, unknown][] {
  if (depth > 8) return [];
  const here: [PathT, unknown][] = at.length ? [[at, v]] : [];
  if (intrinsic(v)) return here;
  if (Array.isArray(v)) return [...here, ...v.flatMap((x, i) => nodes(x, [...at, i], depth + 1))];
  if (isObj(v)) return [...here, ...Object.entries(v).flatMap(([k, x]) => nodes(x, [...at, k], depth + 1))];
  return here;
}

const getAt = (v: any, at: PathT): any => at.reduce((o, k) => (o === undefined || o === null ? undefined : o[k]), v);

function setAt(base: P, at: PathT, value: unknown): P {
  const w = clone(base);
  let o: any = w;
  for (let i = 0; i < at.length - 1; i++) {
    if (o[at[i]] === undefined || o[at[i]] === null) o[at[i]] = typeof at[i + 1] === 'number' ? [] : {};
    o = o[at[i]];
  }
  o[at[at.length - 1]] = clone(value);
  return w;
}

function deleteAt(base: P, at: PathT): P {
  const w = clone(base);
  const parent = getAt(w, at.slice(0, -1));
  const k = at[at.length - 1];
  if (Array.isArray(parent) && typeof k === 'number') parent.splice(k, 1);
  else if (isObj(parent)) delete parent[k as string];
  return w;
}

// ---------------------------------------------------------------- mutants

/** 葉の値の代表（キー名ごと）。列挙は兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  Status: ['ACTIVE', 'INACTIVE', 'ENABLED', 'DISABLED', 'active'],
  ServiceType: ['DATA', 'CREDENTIAL_PROVIDER', 'JOBS', 'data'],
  AuthenticationType: ['CUSTOM_AUTH_X509', 'CUSTOM_AUTH', 'AWS_X509', 'AWS_SIGV4', 'DEFAULT', 'custom_auth'],
  ApplicationProtocol: ['SECURE_MQTT', 'MQTT_WSS', 'HTTPS', 'DEFAULT', 'https'],
  Frequency: ['DAILY', 'WEEKLY', 'BIWEEKLY', 'MONTHLY', 'daily'],
  DayOfWeek: ['SUN', 'MON', 'SAT', 'mon', 'MONDAY'],
  DayOfMonth: ['1', '28', '29', '31', 'UNSET_VALUE', '0', '32'],
  AwsIotSqlVersion: ['2015-10-08', '2016-03-23', '2016-03-23-beta', 'beta', '2015-10-08-beta', '2017-01-01'],
  Action: ['CANCEL', 'DEACTIVATE', 'cancel'],
  FailureType: ['FAILED', 'REJECTED', 'TIMED_OUT', 'ALL', 'failed'],
  TargetSelection: ['SNAPSHOT', 'CONTINUOUS', 'snapshot'],
  Namespace: ['AWS-IoT', 'AWS-IoT-FleetWise', 'aws-iot', 'Custom'],
  CertificateMode: ['DEFAULT', 'SNI_ONLY', 'default'],
  TemplateType: ['FLEET_PROVISIONING', 'JIT', 'jit'],
  Qos: [0, 1, 2],
};
/** 数値の項目ごとの境界（ドキュメントの範囲の両側）。 */
const BOUNDS: Record<string, number[]> = {
  ThresholdPercentage: [0, 0.01, 100, 100.01],
  MinNumberOfExecutedThings: [0, 1],
  MaximumPerMinute: [0, 1, 1000, 1001],
  BaseRatePerMinute: [0, 1, 1000, 1001],
  IncrementFactor: [1, 1.1, 5, 5.1],
  NumberOfNotifiedThings: [0, 1],
  NumberOfSucceededThings: [0, 1],
  CredentialDurationSeconds: [899, 900, 43200, 43201],
  InProgressTimeoutInMinutes: [0, 1, 10080, 10081],
  ExpiresInSec: [59, 60, 3600, 3601],
  DurationInMinutes: [0, 1, 1430, 1431],
  NumberOfRetries: [-1, 0, 10, 11],
};
/** 文字列の項目ごとの代表（書式・範囲の両側）。 */
const STRINGS: Record<string, string[]> = {
  Sql: ["SELECT * FROM 'a/#'", "SELECT * FROM 'a/#/b'", "SELECT * FROM 'a/+b'", "SELECT * FROM 'a/b+'", "SELECT * FROM '#'", "SELECT * FROM ''",
    "SELECT encode(*, 'base64') AS d FROM 'a/b'", 'SELECT * FROM', 'nonsense', ''],
  ConfirmationUrl: ['https://cdkpf.example.com/x', 'http://cdkpf.example.com/x', 'ftp://cdkpf.example.com/x', 'cdkpf.example.com', ''],
  Topic: ['a/b', 'a/#', 'a/+', '$aws/things/x', ''],
  Document: ['{"a":1}', '{}', 'not json', ''],
  TemplateBody: ['{"Resources":{}}', '{}', 'not json', '{"Resources":{"p":{"Type":"AWS::IoT::Policy","Properties":{"PolicyName":"x","PolicyDocument":"{}"}}}}', ''],
  PolicyDocument: ['{"Version":"2012-10-17","Statement":[]}', '{"Version":"2008-10-17","Statement":[{"Effect":"Allow","Action":"iot:*","Resource":"*"}]}',
    '{"Statement":[{"Effect":"Permit","Action":"iot:*","Resource":"*"}]}', 'not json', ''],
  AuthorizerFunctionArn: [`arn:aws:lambda:eu-west-1:${EMULATOR_ACCOUNT}:function:x`, `arn:aws:lambda:${REGION}:${EMULATOR_ACCOUNT}:function:x`, 'x', ''],
  LambdaFunctionArn: [`arn:aws:lambda:eu-west-1:${EMULATOR_ACCOUNT}:function:x`, 'x', ''],
  TargetArn: [`arn:aws:lambda:eu-west-1:${EMULATOR_ACCOUNT}:function:x`, 'x', ''],
  RoleArn: ['arn:aws:iam::999999999999:role/x', `arn:aws:iam::${EMULATOR_ACCOUNT}:role/cdkpf-nosuch`, 'x', ''],
  Principal: ['not-an-arn', `arn:aws:iot:${REGION}:${EMULATOR_ACCOUNT}:cert/abc`, `${REGION}:00000000-0000-0000-0000-000000000000`, ''],
};
/** 名前の項目の代表（字種と長さ）。 */
const NAMES = ['n', 'a b', 'a/b', 'a.b', 'a_b', 'a-b', 'a=b', 'a,b', 'a@b', 'a+b', 'a:b', 'a$b', 'é', 'a'.repeat(128), 'a'.repeat(129), ''];
const NAME_KEYS = new Set(Object.values(SPECS).map((s) => s.name?.[0]).filter((x): x is string => x !== undefined));

function numberSamples(v: number, key: string): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, ...(BOUNDS[key] ?? [])])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    if (typeof v === 'number') for (const n of numberSamples(v, key)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    const enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    const strs = STRINGS[key];
    if (strs) for (const e of strs) if (e !== v) yield ['format', setAt(base, at, e)];
    if (at.length === 1 && NAME_KEYS.has(key)) for (const e of NAMES) if (e !== v) yield ['name', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums && !strs) yield ['empty-string', setAt(base, at, '')];
  }
}

/** 項目を足す（書かれていない側）。種類ごと。 */
const ADDS: Readonly<Partial<Record<Kind, [PathT, unknown[]][]>>> = {
  topicrule: [[['TopicRulePayload', 'AwsIotSqlVersion'], ['2015-10-08', '2016-03-23', 'beta']], [['TopicRulePayload', 'RuleDisabled'], [true]],
    [['TopicRulePayload', 'Actions'], [[], [{}]]]],
  authorizer: [[['TokenKeyName'], ['tk']], [['SigningDisabled'], [false, true]], [['EnableCachingForHttp'], [true]],
    [['TokenSigningPublicKeys'], [{ k: '-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----' }]]],
  domainconfig: [[['ServiceType'], ['DATA', 'CREDENTIAL_PROVIDER', 'JOBS']], [['AuthenticationType'], ['CUSTOM_AUTH', 'AWS_X509', 'DEFAULT']],
    [['ApplicationProtocol'], ['SECURE_MQTT', 'HTTPS', 'DEFAULT']], [['AuthorizerConfig'], [{ AllowAuthorizerOverride: true }]], [['DomainConfigurationStatus'], ['DISABLED']]],
  job: [[['DocumentSource'], ['https://cdkpf-bucket.s3.us-east-1.amazonaws.com/job.json']], [['TargetSelection'], ['CONTINUOUS']]],
  jobtemplate: [[['DocumentSource'], ['https://cdkpf-bucket.s3.us-east-1.amazonaws.com/job.json']],
    [['AbortConfig'], [{ CriteriaList: [{ Action: 'CANCEL', FailureType: 'FAILED', MinNumberOfExecutedThings: 1, ThresholdPercentage: 0 }] }]],
    [['JobExecutionsRolloutConfig'], [{ ExponentialRolloutRate: { BaseRatePerMinute: 1, IncrementFactor: 2, RateIncreaseCriteria: { NumberOfNotifiedThings: 1, NumberOfSucceededThings: 1 } } },
      { ExponentialRolloutRate: { BaseRatePerMinute: 1, IncrementFactor: 2, RateIncreaseCriteria: {} } }]]],
  scheduledaudit: [[['DayOfWeek'], ['MON']], [['DayOfMonth'], ['1']]],
  command: [[['MandatoryParameters'], [[{ Name: 'p', DefaultValue: { S: 'x' } }]]], [['Payload'], [{ Content: 'eyJhIjoxfQ==', ContentType: 'application/json' }]]],
  thinggroup: [[['QueryString'], ['thingName:cdkpf*']]],
  trd: [[['VpcProperties'], [{ SubnetIds: ['subnet-0123456789abcdef0'], VpcId: 'vpc-0123456789abcdef0', RoleArn: `arn:aws:iam::${EMULATOR_ACCOUNT}:role/x` }]]],
};

function* gAdds(kind: Kind, base: P): Gen {
  for (const [at, vals] of ADDS[kind] ?? []) {
    if (getAt(base, at) !== undefined) continue;
    for (const v of vals) yield ['add', setAt(base, at, v)];
  }
}

function* gDuplicates(base: P): Gen {
  for (const [at, v] of nodes(base)) {
    if (!Array.isArray(v) || !v.length) continue;
    yield ['duplication', setAt(base, at, [...v, v[0]])];
  }
}

/** 属性の数の境界（Thing 3、ThingGroup 50）。 */
function* gCounts(kind: Kind, base: P): Gen {
  const attrs = (n: number) => Object.fromEntries(Array.from({ length: n }, (_x, i) => [`a${i}`, 'v']));
  if (kind === 'thing') for (const n of [0, 3, 4, 50]) yield ['count', { ...clone(base), AttributePayload: { Attributes: attrs(n) } }];
  if (kind === 'thinggroup') {
    for (const n of [0, 50, 51]) yield ['count', setAt(base, ['ThingGroupProperties', 'AttributePayload', 'Attributes'], attrs(n))];
  }
}

/** fail テンプレートとの差を 1 か所ずつ pass に持ち込む。 */
function* gFromFail(base: P, fail: P): Gen {
  for (const [at, v] of leaves(fail)) if (JSON.stringify(getAt(base, at)) !== JSON.stringify(v)) yield ['fail-diff', setAt(base, at, v)];
  for (const [at] of nodes(fail)) {
    const v = getAt(fail, at);
    if (getAt(base, at) === undefined && (intrinsic(v) || Array.isArray(v) || isObj(v))) yield ['fail-diff', setAt(base, at, v)];
  }
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const iotFamily: ApiFamily = {
  name: 'iot',
  resourceTypes: Object.keys(SPECS),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-iot-')).sort(),
  translationLoss: {},
  // ハンドラー自身の検査（API の入力にならない組み合わせ）と、デプロイ後の実行でしか分からないもの
  notApplicable: {
    'pf-iot-certificate-mode-combo': 'the three property combinations are the CloudFormation handler\'s dispatch to CreateCertificateFromCsr / RegisterCertificate / '
      + 'RegisterCertificateWithoutCA; a wrong combination (SNI_ONLY with CACertificatePem) is the handler\'s own check and no API input',
    'pf-iot-thinggroup-parent-query-exclusive': 'a QueryString group is CreateDynamicThingGroup, which has no parent; the handler refuses both together before any call',
    'pf-iot-rule-lambda-permission': 'the missing invoke permission only shows when the rule runs (a Custom::CdkpfProbe publishes and reads the function\'s queue); CreateTopicRule accepts it',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const ids = targetsOf(pass, fail);
    for (const id of ids) {
      const ft = fail?.Resources?.[id];
      if (ft && ft.Type === pass.Resources[id].Type) for (const [k, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [k, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const g of [gOmission, gValues, gDuplicates]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gCounts(kind, base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gAdds(kind, base)) yield [k, withProps(pass, id, p)];
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of targetsOf(template)) {
      const props = propsAt(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    const rs: Record<string, any> = template?.Resources ?? {};
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined).map((x) => [x, rs[x].Properties ?? {}]));
  },
};

