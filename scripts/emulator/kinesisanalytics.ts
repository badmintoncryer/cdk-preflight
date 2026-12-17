/**
 * emulator-sweep の Managed Service for Apache Flink（Kinesis Data Analytics v2）ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのリソースを API で作る:
 *   AWS::KinesisAnalyticsV2::Application                     -> CreateApplication
 *                                                               （+ ApplicationMaintenanceConfiguration は UpdateApplicationMaintenanceConfiguration）
 *   AWS::KinesisAnalyticsV2::ApplicationCloudWatchLoggingOption -> AddApplicationCloudWatchLoggingOption
 *   AWS::KinesisAnalyticsV2::ApplicationOutput               -> AddApplicationOutput
 *   AWS::KinesisAnalyticsV2::ApplicationReferenceDataSource  -> AddApplicationReferenceDataSource（エミュレータ 1.0.1111 は 501）
 * 追加系は CloudFormation のハンドラーと同じく、DescribeApplication で今の ApplicationVersionId を読んでから送る。
 * 読み戻しは DescribeApplication（送った項目を *Description の形に写して部分一致で比べる）/ ListTagsForResource。
 * アプリケーションは READY のまま（StartApplication は呼ばない）。呼び出しの前後にエミュレータのアプリケーションを全部消す
 * （このファミリーはエミュレータを専有する前提）。
 *
 * 写し方（CloudFormation -> API）:
 *   - プロパティは SDK（client-kinesis-analytics-v2 3.1192.0）の入力モデルに沿って写す。名前は CloudFormation のレジストリスキーマ
 *     （aws-kinesisanalyticsv2-*.json）と API で全部同じ（2026-12-17 に突き合わせた）。違いは次だけ:
 *     `RunConfiguration` は「RUNNING のアプリケーションの更新でだけ評価する」項目で作成の API 入力に無いので捨てる。
 *     `ApplicationMaintenanceConfiguration` は作成の後の UpdateApplicationMaintenanceConfiguration に写す
 *     （ApplicationMaintenanceWindowStartTime -> ApplicationMaintenanceWindowStartTimeUpdate）。
 *     `ZipFileContent`（CloudFormation では文字列、SDK では blob）はその文字列の UTF-8 バイトとして送る。
 *     `SqlApplicationConfiguration` はレジストリスキーマから消えており（CloudFormation がプロパティごと拒む）、API に送る入力ではないので MapperError。
 *   - 追加系の読み取り専用 `Id` を書けば MapperError。
 *   - 名前: ApplicationName は書かれたとおりに送る（書式は変異で測る）。省略されたら CloudFormation と同じく生成する。
 * 前提リソース:
 *   - AWS::IAM::Role はエミュレータの IAM に作る（エミュレータの CreateApplication はロールを引き、無ければ
 *     "Kinesis Analytics service doesn't have sufficient privileges to assume the role" で拒む。1.0.1111 で実測）。
 *     名前は呼び出しごとに生成し（IAM の名前はアカウント全体で 1 つ）、AssumeRolePolicyDocument / Path / Description を写す。
 *   - Glue のデータベースは引かれる（"Cannot find database with name ... in Glue Data Catalog"、実測）ので、エミュレータの
 *     アカウントと us-east-1 の DatabaseARN が名指すデータベースは接続ごとに作る（アカウントの状態でテンプレートの入力ではない）。
 *     ほかのリージョン・アカウントの ARN は書かれたとおりに送る。
 *   - AWS::Kinesis::Stream / AWS::KinesisFirehose::DeliveryStream / AWS::Lambda::Function / AWS::S3::Bucket /
 *     AWS::Logs::LogGroup / AWS::KMS::Key は形だけ正しい代わり（Ref / GetAtt Arn の値だけ作る）。エミュレータはストリーム・
 *     バケット・キー・ロググループを引かない（実測）。
 * 参照: Ref / Fn::GetAtt（ロールの Arn は呼び出し時に置き換えるトークン）/ Fn::Sub / Fn::Join。ほかの組み込み関数、Condition、
 * ほかのリソースタイプは MapperError（黙って捨てない）。
 */
import { createHash } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateDatabaseCommand, GlueClient } from '@aws-sdk/client-glue';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, DeleteRoleCommand, IAMClient } from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as kda from '@aws-sdk/client-kinesis-analytics-v2';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::KinesisAnalyticsV2::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

export type Kind = 'application' | 'logging' | 'output' | 'refdata';
const KINDS: readonly Kind[] = ['application', 'logging', 'output', 'refdata'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}Application`]: 'application',
  [`${NS}ApplicationCloudWatchLoggingOption`]: 'logging',
  [`${NS}ApplicationOutput`]: 'output',
  [`${NS}ApplicationReferenceDataSource`]: 'refdata',
};
const IAM_ROLE = 'AWS::IAM::Role';
/** 形だけの代わり: タイプ -> [Ref の値, GetAtt Arn の値]。 */
const STAND_INS: Readonly<Record<string, (name: string) => { ref: string; arn: string }>> = {
  'AWS::Kinesis::Stream': (n) => ({ ref: n, arn: `arn:aws:kinesis:${REGION}:${EMULATOR_ACCOUNT}:stream/${n}` }),
  'AWS::KinesisFirehose::DeliveryStream': (n) => ({ ref: n, arn: `arn:aws:firehose:${REGION}:${EMULATOR_ACCOUNT}:deliverystream/${n}` }),
  'AWS::Lambda::Function': (n) => ({ ref: n, arn: `arn:aws:lambda:${REGION}:${EMULATOR_ACCOUNT}:function:${n}` }),
  'AWS::S3::Bucket': (n) => ({ ref: n, arn: `arn:aws:s3:::${n}` }),
  'AWS::Logs::LogGroup': (n) => ({ ref: n, arn: `arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:${n}:*` }),
  'AWS::KMS::Key': (n) => {
    const id = `${hexOf(n, 8)}-${hexOf(`${n}1`, 4)}-${hexOf(`${n}2`, 4)}-${hexOf(`${n}3`, 4)}-${hexOf(`${n}4`, 12)}`;
    return { ref: id, arn: `arn:aws:kms:${REGION}:${EMULATOR_ACCOUNT}:key/${id}` };
  },
};
/** 代わりのリソースで受け付けるプロパティ（中身は送らない。知らない項目は MapperError）。 */
const STAND_IN_PROPS: Readonly<Record<string, readonly string[]>> = {
  'AWS::Kinesis::Stream': ['Name', 'ShardCount', 'RetentionPeriodHours', 'StreamModeDetails', 'StreamEncryption'],
  'AWS::KinesisFirehose::DeliveryStream': ['DeliveryStreamName', 'DeliveryStreamType', 'S3DestinationConfiguration', 'ExtendedS3DestinationConfiguration'],
  'AWS::Lambda::Function': ['FunctionName', 'Runtime', 'Handler', 'Role', 'Code'],
  'AWS::S3::Bucket': ['BucketName', 'VersioningConfiguration'],
  'AWS::Logs::LogGroup': ['LogGroupName', 'RetentionInDays'],
  'AWS::KMS::Key': ['Description', 'KeyPolicy', 'KeySpec', 'KeyUsage', 'PendingWindowInDays', 'EnableKeyRotation'],
};

/** ロールの Arn（call が作ったロールの ARN に置き換える）。 */
export const roleArnToken = (id: string) => `\${cdkpf:rolearn:${id}}`;
export const roleNameToken = (id: string) => `\${cdkpf:rolename:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(rolearn|rolename):([^}]+)\}/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const lc = (id: string) => id.toLowerCase().replace(/[^a-z0-9]/g, '');
const hexOf = (id: string, n: number) => createHash('sha1').update(id).digest('hex').slice(0, n);

/** CloudFormation が名前を生成するときの代わり（[a-zA-Z0-9_.-]{1,128}）。 */
export const generatedName = (id: string) => `cdkpf-${lc(id).slice(0, 40)}-${hexOf(id, 8)}`;

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function obj(v: unknown, where: string): Record<string, any> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  return v;
}

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
}

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

function appName(resources: Record<string, any>, id: string, seen: Set<string>): string {
  const p = isObj(resources[id]?.Properties) ? resources[id].Properties : {};
  if (p.ApplicationName === undefined) return generatedName(id);
  return str(resolveValue(p.ApplicationName, resources, `${id}.Properties.ApplicationName`, seen), `${id}.Properties.ApplicationName`);
}

function refValue(resources: Record<string, any>, id: string, attr: string | undefined, seen: Set<string>): string | undefined {
  const t = typeof id === 'string' ? resources[id]?.Type : undefined;
  if (t === undefined) return undefined;
  if (t === IAM_ROLE) return attr === undefined ? roleNameToken(id) : attr === 'Arn' ? roleArnToken(id) : undefined;
  const si = STAND_INS[t];
  if (si) {
    const v = si(generatedName(id));
    return attr === undefined ? v.ref : attr === 'Arn' ? v.arn : undefined;
  }
  const kind = KIND_OF[t];
  if (kind === undefined) return undefined;
  if (seen.has(id)) throw new MapperError(`circular reference through ${id}`);
  if (kind === 'application' && attr === undefined) return appName(resources, id, new Set(seen).add(id));
  return undefined;
}

export function resolveValue(v: unknown, resources: Record<string, any>, where: string, seen: Set<string> = new Set()): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`, seen));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    const r = typeof v.Ref === 'string' ? refValue(resources, v.Ref, undefined, seen) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? [ga.split('.')[0], ga.split('.').slice(1).join('.')] : [];
    const r = typeof id === 'string' && typeof attr === 'string' ? refValue(resources, id, attr, seen) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const i = name.indexOf('.');
      const r = i < 0 ? refValue(resources, name, undefined, seen) : refValue(resources, name.slice(0, i), name.slice(i + 1), seen);
      if (r !== undefined) return r;
      throw new MapperError(`${where}: Fn::Sub variable \${${name}} cannot be resolved`);
    });
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = resolveValue(j[1], resources, `${where}.Fn::Join`, seen);
    if (!Array.isArray(parts)) throw new MapperError(`${where}: Fn::Join of a non-list`);
    return parts.map((p, i) => { if (typeof p !== 'string') throw new MapperError(`${where}.Fn::Join[${i}]: not a string`); return p; }).join(j[0]);
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], resources, `${where}.${k}`, seen);
  return out;
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

const SDK = kda as any;

/** CloudFormation にしか無い項目で、その API 入力に対応が無いもの（捨てる）。構造体名 -> 項目。 */
export const CFN_ONLY: Readonly<Record<string, readonly string[]>> = {
  CreateApplicationRequest: ['RunConfiguration', 'ApplicationMaintenanceConfiguration'],
};
/** CloudFormation のレジストリスキーマに無く、API にだけある項目（書かれていたら MapperError）。 */
export const API_ONLY: Readonly<Record<string, readonly string[]>> = {
  CreateApplicationRequest: ['CloudWatchLoggingOptions'],
  ApplicationConfiguration: ['SqlApplicationConfiguration'],
};

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'number' && (isObj(x[1]) || typeof x[1] === 'number')) return x[0];
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

/** CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。blob（ZipFileContent）は文字列のまま（SDK が UTF-8 で送る）。 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s & 128) {
      if (!isObj(v)) throw new MapperError(`${where}: not a map`);
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, s & ~128, `${where}.${k}`)]));
    }
    if (s === 0 || s === 21) {
      if (typeof v === 'string') return v;
      if (typeof v === 'number' || typeof v === 'boolean') return String(v);
      throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
    }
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
    throw new MapperError(`${where}: unsupported schema type ${s}`);
  }
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const drop = CFN_ONLY[s[2]] ?? [];
    const apiOnly = API_ONLY[s[2]] ?? [];
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (drop.includes(k)) continue;
      const i = names.indexOf(k);
      if (i < 0 || apiOnly.includes(k)) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      out[k] = toShape(x, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) {
    if (!isObj(v)) throw new MapperError(`${where}: not a map`);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, s[5], `${where}.${k}`)]));
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

// ---------------------------------------------------------------- mapper

export interface RoleCall {
  readonly logicalId: string;
  /** RoleName は call が生成する。 */
  readonly input: Record<string, unknown>;
}

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  /** application: CreateApplication の入力。追加系: CurrentApplicationVersionId を除いた入力。 */
  readonly input: Record<string, any>;
  /** application のときだけ: UpdateApplicationMaintenanceConfiguration の開始時刻。 */
  readonly maintenanceStart?: string;
  readonly deps: string[];
}

export interface KdaApiInput {
  readonly roles: RoleCall[];
  /** エミュレータの Glue に先に作るデータベース名（エミュレータのアカウントと us-east-1 の DatabaseARN）。 */
  readonly glueDatabases: string[];
  /** 作る順。 */
  readonly calls: ResourceCall[];
}

function mapRole(props: unknown, logicalId: string, resources: Record<string, any>): RoleCall {
  const where = `${logicalId}.Properties`;
  const p = resolveValue(props === undefined ? {} : obj(props, where), resources, where) as Record<string, any>;
  only(p, ['AssumeRolePolicyDocument', 'Path', 'Description'], where);
  const input: Record<string, unknown> = {
    AssumeRolePolicyDocument: typeof p.AssumeRolePolicyDocument === 'string' ? p.AssumeRolePolicyDocument : JSON.stringify(obj(p.AssumeRolePolicyDocument, `${where}.AssumeRolePolicyDocument`)),
  };
  if (p.Path !== undefined) input.Path = str(p.Path, `${where}.Path`);
  if (p.Description !== undefined) input.Description = str(p.Description, `${where}.Description`);
  return { logicalId, input };
}

/** Properties の中の Ref / GetAtt / Fn::Sub が指す論理 ID。 */
function refsIn(v: unknown, out: Set<string> = new Set()): Set<string> {
  if (Array.isArray(v)) {
    v.forEach((x) => refsIn(x, out));
  } else if (isObj(v)) {
    for (const [k, x] of Object.entries(v)) {
      if (k === 'Ref' && typeof x === 'string') out.add(x);
      else if (k === 'Fn::GetAtt') out.add(Array.isArray(x) ? String(x[0]) : String(x).split('.')[0]);
      else if (k === 'Fn::Sub' && typeof x === 'string') for (const m of x.matchAll(/\$\{([^}.!]+)/g)) out.add(m[1]);
      else refsIn(x, out);
    }
  }
  return out;
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const where = `${logicalId}.Properties`;
  const p0 = props === undefined ? {} : obj(props, where);
  const p = resolveValue(p0, resources, where) as Record<string, any>;
  const deps = [...refsIn(p0)].filter((d) => KIND_OF[resources[d]?.Type] !== undefined);
  if (kind === 'application') {
    const input = toShape(p, SDK.CreateApplicationRequest$, where) as Record<string, any>;
    if (input.ApplicationName === undefined) input.ApplicationName = generatedName(logicalId);
    let maintenanceStart: string | undefined;
    if (p.ApplicationMaintenanceConfiguration !== undefined) {
      const w = `${where}.ApplicationMaintenanceConfiguration`;
      const m = obj(p.ApplicationMaintenanceConfiguration, w);
      only(m, ['ApplicationMaintenanceWindowStartTime'], w);
      maintenanceStart = str(m.ApplicationMaintenanceWindowStartTime, `${w}.ApplicationMaintenanceWindowStartTime`);
    }
    if (p.RunConfiguration !== undefined) obj(p.RunConfiguration, `${where}.RunConfiguration`);
    return { logicalId, kind, input, maintenanceStart, deps };
  }
  if ('Id' in p) throw new MapperError(`unhandled fields in ${where}: Id (read-only)`);
  const req = kind === 'logging' ? SDK.AddApplicationCloudWatchLoggingOptionRequest$ : kind === 'output' ? SDK.AddApplicationOutputRequest$ : SDK.AddApplicationReferenceDataSourceRequest$;
  for (const k of ['CurrentApplicationVersionId', 'ConditionalToken']) if (k in p) throw new MapperError(`unhandled fields in ${where}: ${k}`);
  const input = toShape(p, req, where) as Record<string, any>;
  if (input.ApplicationName === undefined) throw new MapperError(`${where}: ApplicationName is required`);
  return { logicalId, kind, input, deps };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];
const GLUE_DB_RE = new RegExp(`^arn:aws:glue:${REGION}:${EMULATOR_ACCOUNT}:database/(.+)$`);

export function toApiInput(template: any): KdaApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Record<string, any> = template.Resources;
  const calls: ResourceCall[] = [];
  const roles: RoleCall[] = [];
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    const type = String(r.Type);
    if (type === IAM_ROLE) { roles.push(mapRole(r.Properties, id, resources)); continue; }
    if (STAND_IN_PROPS[type]) {
      only(r.Properties === undefined ? {} : obj(r.Properties, `${id}.Properties`), STAND_IN_PROPS[type], `${id}.Properties`);
      continue;
    }
    const c = mapResource(type, r.Properties, id, resources);
    const dependsOn = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    const deps = [...new Set([...c.deps, ...dependsOn.filter((d: unknown) => typeof d === 'string' && KIND_OF[resources[d]?.Type] !== undefined)])];
    calls.push({ ...c, deps });
  }
  if (!calls.length) throw new MapperError('no AWS::KinesisAnalyticsV2 resource');
  const glueDatabases = new Set<string>();
  for (const c of calls) {
    const arn = c.input.ApplicationConfiguration?.ZeppelinApplicationConfiguration?.CatalogConfiguration?.GlueDataCatalogConfiguration?.DatabaseARN;
    const m = typeof arn === 'string' ? GLUE_DB_RE.exec(arn) : null;
    if (m) glueDatabases.add(m[1]);
  }
  return { roles, glueDatabases: [...glueDatabases].sort(), calls: topoSort(calls) };
}

function topoSort(calls: ResourceCall[]): ResourceCall[] {
  const byId = new Map(calls.map((c) => [c.logicalId, c]));
  const out: ResourceCall[] = [];
  const done = new Set<string>();
  const pending = [...calls].sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  while (pending.length) {
    const i = pending.findIndex((c) => c.deps.every((d) => done.has(d) || !byId.has(d)));
    if (i < 0) throw new MapperError(`circular references among ${pending.map((c) => c.logicalId).join(', ')}`);
    const [c] = pending.splice(i, 1);
    out.push(c);
    done.add(c.logicalId);
  }
  return out;
}

export function replaceTokens<T>(v: T, values: { rolearn: Record<string, string>; rolename: Record<string, string> }): T {
  const s = JSON.stringify(v).replace(TOKEN_RE, (m, k: 'rolearn' | 'rolename', id: string) => {
    const x = values[k][id];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return x;
  });
  return JSON.parse(s);
}

// ---------------------------------------------------------------- round trip

const sortBy = <T>(xs: T[], key: (x: T) => string) => [...xs].sort((a, b) => key(a).localeCompare(key(b)));

function s3Desc(s: any): any {
  if (!isObj(s)) return s;
  const o: Record<string, unknown> = {};
  for (const k of ['BucketARN', 'FileKey', 'ObjectVersion', 'BasePath']) if (s[k] !== undefined) o[k] = s[k];
  return o;
}

/**
 * CreateApplication に送った入力を DescribeApplication の ApplicationDetail の形に写した部分（往復比較用）。
 * DEFAULT の Flink 設定はサービスが既定値で埋めるので ConfigurationType だけ比べる。ZipFileContent は戻らないので比べない。
 */
export function applicationView(sent: Record<string, any>, maintenanceStart?: string): Record<string, unknown> {
  const v: Record<string, any> = {
    ApplicationName: sent.ApplicationName,
    RuntimeEnvironment: sent.RuntimeEnvironment,
    ServiceExecutionRole: sent.ServiceExecutionRole,
  };
  if (sent.ApplicationMode !== undefined) v.ApplicationMode = sent.ApplicationMode;
  if (sent.ApplicationDescription !== undefined) v.ApplicationDescription = sent.ApplicationDescription;
  if (maintenanceStart !== undefined) v.ApplicationMaintenanceConfigurationDescription = { ApplicationMaintenanceWindowStartTime: maintenanceStart };
  const ac = sent.ApplicationConfiguration;
  if (!isObj(ac)) return v;
  const d: Record<string, any> = {};
  if (isObj(ac.ApplicationCodeConfiguration)) {
    const c = ac.ApplicationCodeConfiguration;
    const cd: Record<string, any> = {};
    if (c.CodeContentType !== undefined) cd.CodeContentType = c.CodeContentType;
    if (isObj(c.CodeContent)) {
      const cc: Record<string, any> = {};
      if (c.CodeContent.TextContent !== undefined) cc.TextContent = c.CodeContent.TextContent;
      if (isObj(c.CodeContent.S3ContentLocation)) cc.S3ApplicationCodeLocationDescription = s3Desc(c.CodeContent.S3ContentLocation);
      if (Object.keys(cc).length) cd.CodeContentDescription = cc;
    }
    d.ApplicationCodeConfigurationDescription = cd;
  }
  if (isObj(ac.FlinkApplicationConfiguration)) {
    const f = ac.FlinkApplicationConfiguration;
    const fd: Record<string, any> = {};
    for (const [k, dk] of [['CheckpointConfiguration', 'CheckpointConfigurationDescription'], ['MonitoringConfiguration', 'MonitoringConfigurationDescription'], ['ParallelismConfiguration', 'ParallelismConfigurationDescription']]) {
      if (!isObj(f[k])) continue;
      fd[dk] = f[k].ConfigurationType === 'CUSTOM' ? clone(f[k]) : { ConfigurationType: f[k].ConfigurationType };
    }
    d.FlinkApplicationConfigurationDescription = fd;
  }
  if (isObj(ac.EnvironmentProperties) && Array.isArray(ac.EnvironmentProperties.PropertyGroups)) {
    d.EnvironmentPropertyDescriptions = { PropertyGroupDescriptions: sortBy(clone(ac.EnvironmentProperties.PropertyGroups), (g: any) => String(g.PropertyGroupId)) };
  }
  if (isObj(ac.ApplicationSnapshotConfiguration)) d.ApplicationSnapshotConfigurationDescription = clone(ac.ApplicationSnapshotConfiguration);
  if (isObj(ac.ApplicationSystemRollbackConfiguration)) d.ApplicationSystemRollbackConfigurationDescription = clone(ac.ApplicationSystemRollbackConfiguration);
  if (isObj(ac.ApplicationEncryptionConfiguration)) d.ApplicationEncryptionConfigurationDescription = clone(ac.ApplicationEncryptionConfiguration);
  if (Array.isArray(ac.VpcConfigurations)) d.VpcConfigurationDescriptions = ac.VpcConfigurations.map((x: any) => clone(x));
  if (isObj(ac.ZeppelinApplicationConfiguration)) {
    const z = ac.ZeppelinApplicationConfiguration;
    const zd: Record<string, any> = {};
    if (isObj(z.MonitoringConfiguration)) zd.MonitoringConfigurationDescription = clone(z.MonitoringConfiguration);
    if (isObj(z.CatalogConfiguration?.GlueDataCatalogConfiguration)) {
      zd.CatalogConfigurationDescription = { GlueDataCatalogConfigurationDescription: clone(z.CatalogConfiguration.GlueDataCatalogConfiguration) };
    }
    if (isObj(z.DeployAsApplicationConfiguration?.S3ContentLocation)) {
      zd.DeployAsApplicationConfigurationDescription = { S3ContentLocationDescription: s3Desc(z.DeployAsApplicationConfiguration.S3ContentLocation) };
    }
    if (Array.isArray(z.CustomArtifactsConfiguration)) {
      zd.CustomArtifactsConfigurationDescription = z.CustomArtifactsConfiguration.map((a: any) => {
        const o: Record<string, unknown> = {};
        if (a.ArtifactType !== undefined) o.ArtifactType = a.ArtifactType;
        if (isObj(a.S3ContentLocation)) o.S3ContentLocationDescription = s3Desc(a.S3ContentLocation);
        if (isObj(a.MavenReference)) o.MavenReferenceDescription = clone(a.MavenReference);
        return o;
      });
    }
    d.ZeppelinApplicationConfigurationDescription = zd;
  }
  v.ApplicationConfigurationDescription = d;
  return v;
}

/** Describe の答えのうち、並びが決まらないリストを名前順に。 */
export function readView(detail: any): any {
  const g = clone(detail ?? {});
  const env = g.ApplicationConfigurationDescription?.EnvironmentPropertyDescriptions;
  if (Array.isArray(env?.PropertyGroupDescriptions)) env.PropertyGroupDescriptions = sortBy(env.PropertyGroupDescriptions, (x: any) => String(x.PropertyGroupId));
  for (const v of g.ApplicationConfigurationDescription?.VpcConfigurationDescriptions ?? []) {
    delete v.VpcConfigurationId;
    delete v.VpcId;
  }
  return g;
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly kda: kda.KinesisAnalyticsV2Client; readonly iam: IAMClient; readonly glue: GlueClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
const glueMade = new WeakMap<EmulatorConnection, Set<string>>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const k = new kda.KinesisAnalyticsV2Client(clientConfig(conn));
    localOnly(k, host);
    const iam = new IAMClient(clientConfig(conn));
    localOnly(iam, host);
    const glue = new GlueClient(clientConfig(conn));
    localOnly(glue, host);
    c = { kda: k, iam, glue };
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
let callSeq = 0;

/** 前の呼び出しの取りこぼしを消す（エミュレータのアプリケーション全部）。 */
async function wipe(c: kda.KinesisAnalyticsV2Client): Promise<void> {
  let NextToken: string | undefined;
  const apps: { name: string }[] = [];
  do {
    const r = await c.send(new kda.ListApplicationsCommand({ NextToken }));
    for (const a of r.ApplicationSummaries ?? []) if (a.ApplicationName) apps.push({ name: a.ApplicationName });
    NextToken = r.NextToken;
  } while (NextToken);
  for (const a of apps) await deleteApp(c, a.name);
}

async function deleteApp(c: kda.KinesisAnalyticsV2Client, name: string): Promise<void> {
  for (let i = 0; i < 50; i++) {
    try {
      const d = await c.send(new kda.DescribeApplicationCommand({ ApplicationName: name }));
      const status = d.ApplicationDetail?.ApplicationStatus;
      if (status === 'DELETING') { await sleep(100); continue; }
      if (status !== 'READY') { await sleep(100); continue; }
      await c.send(new kda.DeleteApplicationCommand({ ApplicationName: name, CreateTimestamp: d.ApplicationDetail?.CreateTimestamp }));
    } catch (e) {
      const se = serviceError(e);
      if (se?.code === 'ResourceNotFoundException') return;
      if (se?.code !== 'ResourceInUseException' && se?.code !== 'ConcurrentModificationException') throw e;
      await sleep(100);
    }
  }
}

async function versionOf(c: kda.KinesisAnalyticsV2Client, name: string): Promise<{ version: number; status: string }> {
  const d = await c.send(new kda.DescribeApplicationCommand({ ApplicationName: name }));
  return { version: Number(d.ApplicationDetail?.ApplicationVersionId), status: String(d.ApplicationDetail?.ApplicationStatus ?? '') };
}

/** 作成・追加の後、READY に戻るまで待つ（エミュレータは同期だが、本物と同じく非同期に備える）。 */
async function waitReady(c: kda.KinesisAnalyticsV2Client, name: string): Promise<string> {
  let status = '';
  for (let i = 0; i < 100; i++) {
    status = (await versionOf(c, name)).status;
    if (status !== 'STARTING' && status !== 'UPDATING' && status !== 'AUTOSCALING') return status;
    await sleep(100);
  }
  return status;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: KdaApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const cs = clients(conn);
  const c = cs.kda;
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    if (/this emulator holds at most/.test(se.message)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  const madeRoles: string[] = [];
  try {
    await wipe(c);
  } catch (e) {
    return fail('wipe', e);
  }
  try {
    const seq = ++callSeq;
    const values = { rolearn: {} as Record<string, string>, rolename: {} as Record<string, string> };
    for (const r of input.roles) {
      const name = `cdkpf-kda-${lc(r.logicalId).slice(0, 30)}-${process.pid}-${seq}`;
      try {
        const out = await cs.iam.send(new CreateRoleCommand({ ...(r.input as any), RoleName: name }));
        madeRoles.push(name);
        values.rolearn[r.logicalId] = String(out.Role?.Arn);
        values.rolename[r.logicalId] = name;
      } catch (e) {
        return fail(`iam ${r.logicalId}`, e);
      }
    }
    const made = glueMade.get(conn) ?? new Set<string>();
    glueMade.set(conn, made);
    for (const db of input.glueDatabases) {
      if (made.has(db)) continue;
      try {
        await cs.glue.send(new CreateDatabaseCommand({ DatabaseInput: { Name: db } }));
      } catch (e) {
        if (serviceError(e)?.code !== 'AlreadyExistsException') return fail(`glue ${db}`, e);
      }
      made.add(db);
    }
    const created: { r: ResourceCall; sent: Record<string, any> }[] = [];
    for (const r of input.calls) {
      let sent: Record<string, any>;
      try {
        sent = replaceTokens(r.input, values);
      } catch (e) {
        return fail('tokens', e);
      }
      try {
        if (r.kind === 'application') {
          await c.send(new kda.CreateApplicationCommand(sent as any));
          if (r.maintenanceStart !== undefined) {
            await c.send(new kda.UpdateApplicationMaintenanceConfigurationCommand({
              ApplicationName: sent.ApplicationName,
              ApplicationMaintenanceConfigurationUpdate: { ApplicationMaintenanceWindowStartTimeUpdate: r.maintenanceStart },
            }));
          }
        } else {
          let version: number;
          try {
            version = (await versionOf(c, sent.ApplicationName)).version;
          } catch (e) {
            // 名指すアプリケーションが無い（テンプレートの外の名前）: ハンドラーも同じ Describe で失敗する
            return reject(e, `describe for ${r.logicalId}`);
          }
          const req = { ...sent, CurrentApplicationVersionId: version };
          if (r.kind === 'logging') await c.send(new kda.AddApplicationCloudWatchLoggingOptionCommand(req as any));
          else if (r.kind === 'output') await c.send(new kda.AddApplicationOutputCommand(req as any));
          else await c.send(new kda.AddApplicationReferenceDataSourceCommand(req as any));
        }
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      const name = String(sent.ApplicationName);
      let status: string;
      try {
        status = await waitReady(c, name);
      } catch (e) {
        return fail(`wait ${r.logicalId}`, e);
      }
      if (status !== 'READY') return { outcome: 'rejected', errorCode: `ApplicationStatus${status}`, errorMessage: `application ${name} became ${status} after ${r.kind}` };
      created.push({ r, sent });
    }
    const mismatches: string[] = [];
    for (const { r, sent } of created) {
      let detail: any;
      try {
        detail = (await c.send(new kda.DescribeApplicationCommand({ ApplicationName: sent.ApplicationName }))).ApplicationDetail;
      } catch (e) {
        return fail(`get ${r.logicalId}`, e);
      }
      if (r.kind === 'application') {
        mismatches.push(...subsetMismatches(canonicalJson(applicationView(sent, r.maintenanceStart)), canonicalJson(readView(detail)), `${r.logicalId}.`));
        if (Array.isArray(sent.Tags)) {
          try {
            const t = (await c.send(new kda.ListTagsForResourceCommand({ ResourceARN: detail.ApplicationARN }))).Tags ?? [];
            const s = (l: any[]) => JSON.stringify(l.map((x) => [x.Key, x.Value ?? '']).sort());
            if (s(sent.Tags) !== s(t)) mismatches.push(`${r.logicalId}.Tags: submitted ${s(sent.Tags)} != returned ${s(t)}`);
          } catch (e) {
            return fail(`tags ${r.logicalId}`, e);
          }
        }
      } else if (r.kind === 'logging') {
        const arns = (detail.CloudWatchLoggingOptionDescriptions ?? []).map((x: any) => x.LogStreamARN);
        if (!arns.includes(sent.CloudWatchLoggingOption?.LogStreamARN)) mismatches.push(`${r.logicalId}.LogStreamARN: ${sent.CloudWatchLoggingOption?.LogStreamARN} not in ${JSON.stringify(arns)}`);
      } else if (r.kind === 'output') {
        const names = (detail.ApplicationConfigurationDescription?.SqlApplicationConfigurationDescription?.OutputDescriptions ?? []).map((x: any) => x.Name);
        if (!names.includes(sent.Output?.Name)) mismatches.push(`${r.logicalId}.Output.Name: ${sent.Output?.Name} not in ${JSON.stringify(names)}`);
      } else {
        const names = (detail.ApplicationConfigurationDescription?.SqlApplicationConfigurationDescription?.ReferenceDataSourceDescriptions ?? []).map((x: any) => x.TableName);
        if (!names.includes(sent.ReferenceDataSource?.TableName)) mismatches.push(`${r.logicalId}.TableName: ${sent.ReferenceDataSource?.TableName} not in ${JSON.stringify(names)}`);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    await wipe(c).catch(() => undefined);
    for (const n of madeRoles) await cs.iam.send(new DeleteRoleCommand({ RoleName: n })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にする KDA リソース（pass と fail で違うものを先に、残りは論理 ID 順）。 */
export function targetsOf(pass: any, fail?: any): string[] {
  const rs: Record<string, any> = pass?.Resources ?? {};
  const fs: Record<string, any> = fail?.Resources ?? {};
  const ids = Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined);
  const differs = (x: string) => JSON.stringify(rs[x]) !== JSON.stringify(fs[x]);
  return [...ids.filter(differs), ...ids.filter((x) => !differs(x))];
}

const propsAt = (template: any, id: string): Record<string, any> => {
  const p = template?.Resources?.[id]?.Properties;
  return isObj(p) ? p : {};
};

function withProps(template: any, id: string, props: Record<string, any>): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type Path = (string | number)[];
type Gen = Iterable<readonly [string, P]>;

const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));

function leaves(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 8 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 8) return [];
  const here: [Path, unknown][] = at.length ? [[at, v]] : [];
  if (intrinsic(v)) return here;
  if (Array.isArray(v)) return [...here, ...v.flatMap((x, i) => nodes(x, [...at, i], depth + 1))];
  if (isObj(v)) return [...here, ...Object.entries(v).flatMap(([k, x]) => nodes(x, [...at, k], depth + 1))];
  return here;
}

const getAt = (v: any, at: Path): any => at.reduce((o, k) => (o === undefined || o === null ? undefined : o[k]), v);

function setAt(base: P, at: Path, value: unknown): P {
  const w = clone(base);
  let o: any = w;
  for (let i = 0; i < at.length - 1; i++) {
    if (o[at[i]] === undefined || o[at[i]] === null) o[at[i]] = typeof at[i + 1] === 'number' ? [] : {};
    o = o[at[i]];
  }
  o[at[at.length - 1]] = clone(value);
  return w;
}

function deleteAt(base: P, at: Path): P {
  const w = clone(base);
  const parent = getAt(w, at.slice(0, -1));
  const k = at[at.length - 1];
  if (Array.isArray(parent) && typeof k === 'number') parent.splice(k, 1);
  else if (isObj(parent)) delete parent[k as string];
  return w;
}

const NAMES128 = ['a', 'A', 'a_b', 'a.b', 'a-b', '_a', '.a', 'a b', 'a/b', 'é', 'a'.repeat(128), 'a'.repeat(129), ''];
export const NAMES: Readonly<Record<string, string[]>> = {
  ApplicationName: NAMES128,
  PropertyGroupId: ['a', 'A', 'a_b', 'a.b', 'a-b', 'a b', 'a/b', 'é', 'a'.repeat(50), 'a'.repeat(51), ''],
  ApplicationDescription: ['', 'd', 'a'.repeat(1024), 'a'.repeat(1025)],
  ApplicationMaintenanceWindowStartTime: ['00:00', '23:59', '24:00', '6:00', '06:60', '06:00:00', 'x', ''],
};

/** 列挙の兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  RuntimeEnvironment: [
    'FLINK-1_6', 'FLINK-1_8', 'FLINK-1_11', 'FLINK-1_13', 'FLINK-1_15', 'FLINK-1_18', 'FLINK-1_19', 'FLINK-1_20', 'FLINK-2_2', 'FLINK-2_3',
    'SQL-1_0', 'ZEPPELIN-FLINK-1_0', 'ZEPPELIN-FLINK-2_0', 'ZEPPELIN-FLINK-3_0', 'flink-1_20', 'FLINK-1_21', '',
  ],
  ApplicationMode: ['STREAMING', 'INTERACTIVE', 'streaming', ''],
  CodeContentType: ['ZIPFILE', 'PLAINTEXT', 'zipfile', ''],
  ConfigurationType: ['DEFAULT', 'CUSTOM', 'custom', ''],
  MetricsLevel: ['APPLICATION', 'TASK', 'OPERATOR', 'PARALLELISM', 'application', ''],
  LogLevel: ['INFO', 'WARN', 'ERROR', 'DEBUG', 'info', ''],
  KeyType: ['AWS_OWNED_KEY', 'CUSTOMER_MANAGED_KEY', 'aws_owned_key', ''],
  ArtifactType: ['UDF', 'DEPENDENCY_JAR', 'udf', ''],
  RecordFormatType: ['JSON', 'CSV', 'json', ''],
  SnapshotMode: ['APPLICATION_SNAPSHOTS_LEGACY', 'ENHANCED_SNAPSHOTS', 'enhanced_snapshots', ''],
};
/** 数値の項目ごとの境界。 */
const BOUNDS: Record<string, number[]> = {
  CheckpointInterval: [-1, 0, 1, 999, 1000, 60000],
  MinPauseBetweenCheckpoints: [-1, 0, 1, 5000],
  Parallelism: [-1, 0, 1, 2, 64, 65, 256, 257],
  ParallelismPerKPU: [-1, 0, 1, 4, 8, 9],
};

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
    const names = NAMES[key];
    if (names) for (const e of names) if (e !== v) yield ['name', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums && !names) yield ['empty-string', setAt(base, at, '')];
  }
}

const S3 = { BucketARN: 'arn:aws:s3:::cdkpf-none', FileKey: 'app.jar' };
const CUSTOM_CP = { ConfigurationType: 'CUSTOM', CheckpointingEnabled: true, CheckpointInterval: 60000, MinPauseBetweenCheckpoints: 5000 };
const CUSTOM_PAR = { ConfigurationType: 'CUSTOM', Parallelism: 1, ParallelismPerKPU: 1, AutoScalingEnabled: true };
const GLUE_DB = `arn:aws:glue:${REGION}:${EMULATOR_ACCOUNT}:database/cdkpf`;
const LOG_STREAM = `arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:cdkpf-managed-flink:log-stream:cdkpf`;

/** Flink（STREAMING）アプリケーションに足す項目。 */
const ADDS_FLINK: [Path, unknown[]][] = [
  [['ApplicationDescription'], ['d', 'a'.repeat(1024), 'a'.repeat(1025)]],
  [['ApplicationName'], ['cdkpf-app', 'a'.repeat(128), 'a'.repeat(129), 'a b']],
  [['ApplicationMode'], ['STREAMING', 'INTERACTIVE']],
  [['ApplicationMaintenanceConfiguration'], [{ ApplicationMaintenanceWindowStartTime: '03:00' }, { ApplicationMaintenanceWindowStartTime: '24:00' }]],
  [['RunConfiguration'], [{ FlinkRunConfiguration: { AllowNonRestoredState: true } }]],
  [['Tags'], [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:k', Value: 'v' }], [{ Key: 'k', Value: 'v' }, { Key: 'k', Value: 'w' }]]],
  [['ApplicationConfiguration', 'ApplicationCodeConfiguration'], [
    { CodeContentType: 'ZIPFILE', CodeContent: { S3ContentLocation: S3 } },
    { CodeContentType: 'ZIPFILE', CodeContent: { S3ContentLocation: { BucketARN: 'arn:aws:s3:::cdkpf-none' } } },
    { CodeContentType: 'ZIPFILE', CodeContent: { ZipFileContent: 'UEsDBA==' } },
    { CodeContentType: 'ZIPFILE', CodeContent: { S3ContentLocation: S3, ZipFileContent: 'UEsDBA==' } },
    { CodeContentType: 'ZIPFILE', CodeContent: {} },
    { CodeContentType: 'PLAINTEXT', CodeContent: { TextContent: 'x' } },
    { CodeContentType: 'ZIPFILE', CodeContent: { TextContent: 'x' } },
    { CodeContentType: 'ZIPFILE' },
  ]],
  [['ApplicationConfiguration', 'FlinkApplicationConfiguration'], [
    { CheckpointConfiguration: { ConfigurationType: 'DEFAULT' } },
    { CheckpointConfiguration: CUSTOM_CP },
    { CheckpointConfiguration: { ...CUSTOM_CP, CheckpointInterval: 0 } },
    { CheckpointConfiguration: { ...CUSTOM_CP, MinPauseBetweenCheckpoints: 0 } },
    { CheckpointConfiguration: { ConfigurationType: 'DEFAULT', CheckpointingEnabled: false } },
    { MonitoringConfiguration: { ConfigurationType: 'CUSTOM', MetricsLevel: 'TASK', LogLevel: 'WARN' } },
    { MonitoringConfiguration: { ConfigurationType: 'DEFAULT', LogLevel: 'WARN' } },
    { MonitoringConfiguration: { ConfigurationType: 'CUSTOM' } },
    { ParallelismConfiguration: CUSTOM_PAR },
    { ParallelismConfiguration: { ...CUSTOM_PAR, ParallelismPerKPU: 9 } },
    { ParallelismConfiguration: { ...CUSTOM_PAR, Parallelism: 0 } },
    { ParallelismConfiguration: { ConfigurationType: 'CUSTOM' } },
    { ParallelismConfiguration: { ConfigurationType: 'DEFAULT', Parallelism: 4 } },
  ]],
  [['ApplicationConfiguration', 'EnvironmentProperties'], [
    { PropertyGroups: [{ PropertyGroupId: 'g', PropertyMap: { k: 'v' } }] },
    { PropertyGroups: [{ PropertyGroupId: 'g', PropertyMap: { k: 'v' } }, { PropertyGroupId: 'g', PropertyMap: { k: 'w' } }] },
    { PropertyGroups: [{ PropertyGroupId: 'g', PropertyMap: {} }] },
    { PropertyGroups: [{ PropertyGroupId: 'g' }] },
    { PropertyGroups: [{ PropertyGroupId: 'g', PropertyMap: { k: '' } }] },
    { PropertyGroups: [{ PropertyGroupId: 'g', PropertyMap: { k: 'a'.repeat(2048) } }] },
    { PropertyGroups: [{ PropertyGroupId: 'g', PropertyMap: { k: 'a'.repeat(2049) } }] },
    { PropertyGroups: Array.from({ length: 51 }, (_, i) => ({ PropertyGroupId: `g${i}`, PropertyMap: { k: 'v' } })) },
    { PropertyGroups: [] },
  ]],
  [['ApplicationConfiguration', 'ApplicationSnapshotConfiguration'], [
    { SnapshotsEnabled: true }, { SnapshotsEnabled: false }, { SnapshotsEnabled: true, SnapshotMode: 'ENHANCED_SNAPSHOTS' }, { SnapshotsEnabled: false, SnapshotMode: 'ENHANCED_SNAPSHOTS' },
  ]],
  [['ApplicationConfiguration', 'ApplicationSystemRollbackConfiguration'], [{ RollbackEnabled: true }, { RollbackEnabled: false }]],
  [['ApplicationConfiguration', 'ApplicationEncryptionConfiguration'], [
    { KeyType: 'AWS_OWNED_KEY' },
    { KeyType: 'CUSTOMER_MANAGED_KEY' },
    { KeyType: 'AWS_OWNED_KEY', KeyId: `arn:aws:kms:${REGION}:${EMULATOR_ACCOUNT}:key/11111111-2222-3333-4444-555555555555` },
    { KeyType: 'CUSTOMER_MANAGED_KEY', KeyId: `arn:aws:kms:${REGION}:${EMULATOR_ACCOUNT}:key/11111111-2222-3333-4444-555555555555` },
    { KeyType: 'CUSTOMER_MANAGED_KEY', KeyId: 'alias/cdkpf' },
    { KeyType: 'CUSTOMER_MANAGED_KEY', KeyId: 'arn:aws:kms:us-west-2:000000000000:key/11111111-2222-3333-4444-555555555555' },
  ]],
  [['ApplicationConfiguration', 'VpcConfigurations'], [
    [{ SubnetIds: ['subnet-0123456789abcdef0'], SecurityGroupIds: ['sg-0123456789abcdef0'] }],
    [{ SubnetIds: ['subnet-0123456789abcdef0'], SecurityGroupIds: ['sg-0123456789abcdef0'] }, { SubnetIds: ['subnet-0123456789abcdef1'], SecurityGroupIds: ['sg-0123456789abcdef1'] }],
    [{ SubnetIds: [], SecurityGroupIds: ['sg-0123456789abcdef0'] }],
  ]],
  [['ApplicationConfiguration', 'ZeppelinApplicationConfiguration'], [{}, { MonitoringConfiguration: { LogLevel: 'INFO' } }]],
];

/** Studio（INTERACTIVE）アプリケーションに足す項目。 */
const ADDS_ZEPPELIN: [Path, unknown[]][] = [
  [['ApplicationConfiguration', 'ZeppelinApplicationConfiguration'], [
    { MonitoringConfiguration: { LogLevel: 'INFO' } },
    { CatalogConfiguration: { GlueDataCatalogConfiguration: { DatabaseARN: GLUE_DB } } },
    { CatalogConfiguration: { GlueDataCatalogConfiguration: { DatabaseARN: 'arn:aws:glue:us-west-2:000000000000:database/cdkpf' } } },
    { CatalogConfiguration: { GlueDataCatalogConfiguration: {} } },
    { DeployAsApplicationConfiguration: { S3ContentLocation: { BucketARN: 'arn:aws:s3:::cdkpf-none', BasePath: 'p' } } },
    { DeployAsApplicationConfiguration: { S3ContentLocation: { BucketARN: 'arn:aws:s3:::cdkpf-none' } } },
    { CustomArtifactsConfiguration: [{ ArtifactType: 'UDF', S3ContentLocation: S3 }] },
    { CustomArtifactsConfiguration: [{ ArtifactType: 'DEPENDENCY_JAR', MavenReference: { GroupId: 'g', ArtifactId: 'a', Version: '1' } }] },
    { CustomArtifactsConfiguration: [{ ArtifactType: 'UDF', MavenReference: { GroupId: 'g', ArtifactId: 'a', Version: '1' } }] },
    { CustomArtifactsConfiguration: [{ ArtifactType: 'DEPENDENCY_JAR' }] },
    { CustomArtifactsConfiguration: [{ ArtifactType: 'UDF', S3ContentLocation: S3 }, { ArtifactType: 'UDF', S3ContentLocation: S3 }] },
  ]],
  [['ApplicationConfiguration', 'ApplicationCodeConfiguration'], [
    { CodeContentType: 'PLAINTEXT', CodeContent: { TextContent: '{"paragraphs":[]}' } },
    { CodeContentType: 'PLAINTEXT', CodeContent: { TextContent: 'x' } },
    { CodeContentType: 'ZIPFILE', CodeContent: { S3ContentLocation: S3 } },
  ]],
  [['ApplicationConfiguration', 'ApplicationSnapshotConfiguration'], [{ SnapshotsEnabled: false }, { SnapshotsEnabled: true }]],
  [['ApplicationConfiguration', 'ApplicationSystemRollbackConfiguration'], [{ RollbackEnabled: false }]],
  [['ApplicationConfiguration', 'FlinkApplicationConfiguration'], [{ ParallelismConfiguration: CUSTOM_PAR }]],
];

const ADDS_OTHER: Readonly<Record<Exclude<Kind, 'application'>, [Path, unknown[]][]>> = {
  logging: [
    [['CloudWatchLoggingOption', 'LogStreamARN'], [
      LOG_STREAM, `arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:cdkpf-managed-flink`, `arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:cdkpf-managed-flink:*`,
      `arn:aws:logs:us-west-2:${EMULATOR_ACCOUNT}:log-group:g:log-stream:s`, 'not-an-arn',
    ]],
  ],
  output: [],
  refdata: [],
};

/** Studio かどうか（ZEPPELIN の実行環境か INTERACTIVE）。 */
const isStudio = (p: P) => /^ZEPPELIN/.test(String(p.RuntimeEnvironment ?? '')) || p.ApplicationMode === 'INTERACTIVE';

function* gAdds(kind: Kind, base: P): Gen {
  const adds = kind === 'application' ? (isStudio(base) ? ADDS_ZEPPELIN : ADDS_FLINK) : ADDS_OTHER[kind];
  for (const [at, vals] of adds) {
    if (getAt(base, at) !== undefined) {
      // 既にある設定は、中の項目を 1 つずつ足し替える（オブジェクトどうしなら上書きマージ）
      const cur = getAt(base, at);
      if (isObj(cur)) for (const v of vals) if (isObj(v)) yield ['add', setAt(base, at, { ...cur, ...v })];
      continue;
    }
    for (const v of vals) yield ['add', setAt(base, at, v)];
  }
  // Flink を Studio に、Studio を Flink に（実行環境と項目の組み合わせ）
  if (kind === 'application' && !isStudio(base)) {
    const studio = setAt(setAt(base, ['RuntimeEnvironment'], 'ZEPPELIN-FLINK-3_0'), ['ApplicationMode'], 'INTERACTIVE');
    yield ['add', studio];
    // Studio の項目は Studio にしてから足す（pass テンプレートはどれも Flink）
    if (getAt(base, ['ApplicationConfiguration']) === undefined) {
      for (const [at, vals] of ADDS_ZEPPELIN) for (const v of vals) yield ['add', setAt(studio, at, v)];
    }
  }
}

function* gDuplicates(base: P): Gen {
  for (const [at, v] of nodes(base)) {
    if (!Array.isArray(v) || !v.length) continue;
    yield ['duplication', setAt(base, at, [...v, v[0]])];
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

export const kinesisanalytics: ApiFamily = {
  name: 'kinesisanalytics',
  resourceTypes: [...Object.keys(KIND_OF), IAM_ROLE, ...Object.keys(STAND_INS)],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-kinesisanalytics-')).sort(),
  translationLoss: {},
  notApplicable: {
    'pf-kinesisanalytics-sql-configuration-runtime': 'SqlApplicationConfiguration is no longer in the registry schema: CloudFormation refuses the property itself (Unsupported property) before any API call, so it is not an API input',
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
      if (!ft || ft.Type !== pass.Resources[id].Type) continue;
      for (const [kind, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [kind, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const g of [gValues, gAdds.bind(null, kind), gOmission, gDuplicates]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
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
