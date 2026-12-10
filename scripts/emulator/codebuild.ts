/**
 * emulator-sweep の CodeBuild ファミリー（プロジェクト・レポートグループ・ソース認証情報）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの CodeBuild リソースを API で作る:
 *   AWS::CodeBuild::SourceCredential -> ImportSourceCredentials、ListSourceCredentials で往復、DeleteSourceCredentials
 *   AWS::CodeBuild::ReportGroup      -> CreateReportGroup、BatchGetReportGroups で往復、DeleteReportGroup
 *   AWS::CodeBuild::Project          -> CreateProject、BatchGetProjects で往復、DeleteProject
 * ソース認証情報はアカウントにサーバーの種類ごとに 1 つなので、作った順に必ず消す（残すと後の変異体の結果が変わる）。
 * 名前（Project / ReportGroup の Name）が無ければ CloudFormation と同じく生成する（`cdkpf-<論理 ID>-<乱数>`）。
 *
 * 前提リソース:
 *   AWS::IAM::Role はエミュレータの IAM に作る（テンプレートの信頼ポリシー・インラインポリシー・管理ポリシーのまま、
 *   名前は生成）。エミュレータ 1.0.1111 の CreateProject はサービスロールが在って codebuild.amazonaws.com を信頼して
 *   いるかを見る（`CodeBuild is not authorized to perform: sts:AssumeRole on service role`、2026-12-10 に実測）ので、
 *   bench の共有フィクスチャ `cdkpf-codesuite-probe` も接続ごとに 1 度だけ作る。
 *   AWS::EC2::VPC / Subnet / SecurityGroup は作らずに形だけ正しい ID で代える（スタンドイン）。エミュレータは
 *   VPC・サブネット・セキュリティグループ・S3 バケット・KMS キー・EFS の在処を見ない（2026-12-10 に実測: どれも
 *   存在しない値で CreateProject が通った）。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-codebuild の Create*Input$ / ImportSourceCredentialsInput$ スキーマ）を
 * たどって写す。CloudFormation の名前の先頭を小文字にしたものが API の名前で、違うのは RENAMES だけ（CloudFormation の
 * レジストリスキーマと SDK のモデルを機械的に突き合わせて見つけた 1 つ、2026-12-10）。CloudFormation にしか無い項目
 * （CFN_ONLY: ReportGroup の DeleteReports）は作成の API 入力に無いので落とす。Project の Triggers（CreateWebhook）・
 * Visibility（UpdateProjectVisibility）・ResourceAccessRole は別の呼び出しで、このファミリーは送らないので MapperError。
 * それ以外でモデルに無い項目と、先頭が小文字の項目も MapperError。
 *
 * 参照: Ref / Fn::GetAtt / Fn::Sub / Fn::Join。AWS::AccountId はエミュレータのアカウント（000000000000）。
 */
import { createHash, randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as cbSdk from '@aws-sdk/client-codebuild';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  BatchGetProjectsCommand, BatchGetReportGroupsCommand, CodeBuildClient, CreateProjectCommand, CreateReportGroupCommand,
  DeleteProjectCommand, DeleteReportGroupCommand, DeleteSourceCredentialsCommand, ImportSourceCredentialsCommand,
  ListSourceCredentialsCommand,
} from '@aws-sdk/client-codebuild';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  AttachRolePolicyCommand, CreateRoleCommand, DeleteRoleCommand, DeleteRolePolicyCommand, DetachRolePolicyCommand, GetRoleCommand,
  IAMClient, PutRolePolicyCommand,
} from '@aws-sdk/client-iam';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

export const PROJECT = 'AWS::CodeBuild::Project';
export const REPORT_GROUP = 'AWS::CodeBuild::ReportGroup';
export const SOURCE_CREDENTIAL = 'AWS::CodeBuild::SourceCredential';
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';
const ROLE = 'AWS::IAM::Role';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
/** bench の共有フィクスチャ（bench/fixtures.sh）。テンプレートが ARN で名指しする。 */
export const FIXTURE_ROLE = 'cdkpf-codesuite-probe';
const CODEBUILD_TRUST = JSON.stringify({
  Version: '2012-10-17',
  Statement: [{ Effect: 'Allow', Principal: { Service: 'codebuild.amazonaws.com' }, Action: 'sts:AssumeRole' }],
});

/** 作る順（ソース認証情報 -> レポートグループ -> プロジェクト）。 */
type Kind = 'sc' | 'rg' | 'project';
const KINDS: readonly Kind[] = ['sc', 'rg', 'project'];
const KIND_OF: Readonly<Record<string, Kind>> = { [SOURCE_CREDENTIAL]: 'sc', [REPORT_GROUP]: 'rg', [PROJECT]: 'project' };
/** 種類ごとの API の名前の項目（CloudFormation が生成する）。ソース認証情報には名前が無い。 */
const NAME_FIELD: Readonly<Partial<Record<Kind, string>>> = { rg: 'name', project: 'name' };

export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
const TOKEN_RE = /\$\{cdkpf:arn:([^}]+)\}/g;
/** CloudFormation が生成する名前の代わり（API 入力は決定的に、call で乱数に替える）。 */
export const nameToken = (id: string) => `cdkpf-${id}-NAME`;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** スタンドインの ID（論理 ID から決定的に）。 */
const hexOf = (id: string, n: number) => createHash('sha1').update(id).digest('hex').slice(0, n);
export function standIn(type: string, id: string, attr?: string): string | undefined {
  switch (type) {
    case VPC: return attr === undefined || attr === 'VpcId' ? `vpc-${hexOf(id, 17)}` : undefined;
    case SUBNET: return attr === undefined || attr === 'SubnetId' ? `subnet-${hexOf(id, 17)}` : undefined;
    case SG: return attr === undefined || attr === 'GroupId' ? `sg-${hexOf(id, 17)}` : undefined;
    default: return undefined;
  }
}

/** 値の中の組み込み関数を解決する（擬似パラメータ、スタンドイン、作るもの（ロール・CodeBuild）の ARN / 名前のトークン）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const typeOf = (id: unknown) => (typeof id === 'string' ? resources[id]?.Type : undefined);
  const ref = (id: string, attr?: string): string | undefined => {
    const t = typeOf(id);
    if (t === undefined) return undefined;
    if (t === ROLE) {
      if (attr === undefined) return nameToken(id);
      return attr === 'Arn' ? arnToken(id) : undefined;
    }
    if (t === PROJECT || t === REPORT_GROUP) {
      if (attr === undefined) return t === PROJECT ? nameToken(id) : arnToken(id);
      return attr === 'Arn' ? arnToken(id) : undefined;
    }
    return standIn(t, id, attr);
  };
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    const r = typeof v.Ref === 'string' ? ref(v.Ref) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    const r = typeof id === 'string' && typeof attr === 'string' ? ref(id, attr) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, attr] = name.split('.');
      const r = ref(id, attr);
      if (r !== undefined) return r;
      throw new MapperError(`${where}: Fn::Sub variable \${${name}} cannot be resolved`);
    });
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = resolveValue(j[1], resources, `${where}.Fn::Join`);
    if (!Array.isArray(parts)) throw new MapperError(`${where}: Fn::Join of a non-list`);
    return parts.map((p, i) => { if (typeof p !== 'string') throw new MapperError(`${where}.Fn::Join[${i}]: not a string`); return p; }).join(j[0]);
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], resources, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

/**
 * CloudFormation の名前の先頭を小文字にしても API の名前にならない項目（SDK の構造体名 -> CloudFormation の名前 -> API の名前）。
 * CloudFormation のレジストリスキーマ（aws-codebuild-*）と SDK のモデルを機械的に突き合わせて見つけたもの（2026-12-10）。
 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  ProjectSource: { BuildSpec: 'buildspec' },
};

/** CloudFormation にしか無い項目（SDK の構造体名 -> 項目）。削除のふるまいだけを決め、作成の API 入力には無い。 */
export const CFN_ONLY: Readonly<Record<string, readonly string[]>> = {
  CreateReportGroupInput: ['DeleteReports'],
};

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

function mapValues(v: unknown, elem: any, where: string): Record<string, unknown> {
  if (!isObj(v)) throw new MapperError(`${where}: not a map`);
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, elem, `${where}.${k}`)]));
}

/** CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s & 128) return mapValues(v, s & ~128, where);
    if (s === 0) {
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
    const renames = RENAMES[s[2]] ?? {};
    const drop = CFN_ONLY[s[2]] ?? [];
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (drop.includes(k)) continue;
      const api = renames[k] ?? (/^[A-Z]/.test(k) ? k[0].toLowerCase() + k.slice(1) : undefined);
      const i = api === undefined ? -1 : names.indexOf(api);
      if (i < 0 || (renames[k] === undefined && Object.values(renames).includes(api!))) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      if (api! in out) throw new MapperError(`${where}: ${k} given twice`);
      out[api!] = toShape(x, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) return mapValues(v, s[5], where);
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SCHEMA: Readonly<Record<Kind, any>> = {
  sc: (cbSdk as any)['ImportSourceCredentialsInput$'],
  rg: (cbSdk as any)['CreateReportGroupInput$'],
  project: (cbSdk as any)['CreateProjectInput$'],
};

// ---------------------------------------------------------------- mapper

export interface ResourceCall { readonly logicalId: string; readonly kind: Kind; readonly input: Record<string, unknown> }

export interface RoleCall {
  readonly logicalId: string;
  readonly trust: string;
  readonly policies: { readonly name: string; readonly document: string }[];
  readonly managed: string[];
}

export interface CodeBuildApiInput {
  /** テンプレートの IAM ロール（先に作る）。 */
  readonly roles: RoleCall[];
  /** 作る順（種類の順、同じ種類の中は論理 ID 順）。 */
  readonly calls: ResourceCall[];
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const input = toShape(resolveValue(p, resources, `${logicalId}.Properties`), SCHEMA[kind], `${logicalId}.Properties`) as Record<string, unknown>;
  const nf = NAME_FIELD[kind];
  // 名前は API では必須。CloudFormation は書かれていなければ生成する
  if (nf !== undefined && input[nf] === undefined) input[nf] = nameToken(logicalId);
  return { logicalId, kind, input };
}

const json = (v: unknown, where: string): string => {
  if (typeof v === 'string') return v;
  if (!isObj(v)) throw new MapperError(`${where}: not a policy document`);
  return JSON.stringify(v);
};

export function mapRole(props: unknown, logicalId: string, resources: Record<string, any> = {}): RoleCall {
  const p = resolveValue(props ?? {}, resources, `${logicalId}.Properties`);
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const unknown = Object.keys(p).filter((k) => !['AssumeRolePolicyDocument', 'Policies', 'ManagedPolicyArns'].includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${logicalId}.Properties: ${unknown.sort().join(', ')}`);
  if (p.AssumeRolePolicyDocument === undefined) throw new MapperError(`${logicalId}: AssumeRolePolicyDocument is required`);
  const policies = (p.Policies ?? []) as unknown;
  if (!Array.isArray(policies)) throw new MapperError(`${logicalId}.Policies: not a list`);
  const managed = (p.ManagedPolicyArns ?? []) as unknown;
  if (!Array.isArray(managed) || managed.some((x) => typeof x !== 'string')) throw new MapperError(`${logicalId}.ManagedPolicyArns: not a list of strings`);
  return {
    logicalId,
    trust: json(p.AssumeRolePolicyDocument, `${logicalId}.AssumeRolePolicyDocument`),
    policies: policies.map((x: any, i: number) => {
      if (!isObj(x) || typeof x.PolicyName !== 'string') throw new MapperError(`${logicalId}.Policies[${i}]: malformed`);
      const extra = Object.keys(x).filter((k) => k !== 'PolicyName' && k !== 'PolicyDocument');
      if (extra.length) throw new MapperError(`unhandled fields in ${logicalId}.Policies[${i}]: ${extra.join(', ')}`);
      return { name: x.PolicyName, document: json(x.PolicyDocument, `${logicalId}.Policies[${i}].PolicyDocument`) };
    }),
    managed: managed as string[],
  };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];
const STAND_IN_TYPES = new Set([VPC, SUBNET, SG]);

export function toApiInput(template: any): CodeBuildApiInput {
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
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const type = String(r.Type);
    if (STAND_IN_TYPES.has(type)) continue;
    if (type === ROLE) { roles.push(mapRole(r.Properties, id, resources)); continue; }
    calls.push(mapResource(type, r.Properties, id, resources));
  }
  if (!calls.length) throw new MapperError('no AWS::CodeBuild resource');
  calls.sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  return { roles, calls };
}

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, arns: Record<string, string>, names: Record<string, string>): T {
  let s = JSON.stringify(v).replace(TOKEN_RE, (m, id: string) => {
    const x = arns[id];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return x;
  });
  for (const [k, x] of Object.entries(names)) s = s.split(k).join(x);
  return JSON.parse(s);
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly cb: CodeBuildClient; readonly iam: IAMClient; fixture?: Promise<void> }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const cb = new CodeBuildClient(clientConfig(conn));
    localOnly(cb, host);
    const iam = new IAMClient(clientConfig(conn));
    localOnly(iam, host);
    c = { cb, iam };
    clientCache.set(conn, c);
  }
  return c;
}

/** bench の共有サービスロールを接続ごとに 1 度だけ作る（在ればそのまま）。 */
function ensureFixtureRole(c: Clients): Promise<void> {
  if (!c.fixture) {
    c.fixture = (async () => {
      try {
        await c.iam.send(new GetRoleCommand({ RoleName: FIXTURE_ROLE }));
      } catch {
        await c.iam.send(new CreateRoleCommand({ RoleName: FIXTURE_ROLE, AssumeRolePolicyDocument: CODEBUILD_TRUST }));
      }
    })();
    c.fixture.catch(() => { c.fixture = undefined; });
  }
  return c.fixture;
}

/** 往復比較用: 空のリストは比較しない（Get が省くことがある）。ソース認証情報は種類と認証方式だけが戻る。 */
export function roundTripView(kind: Kind, input: Record<string, unknown>): Record<string, unknown> {
  if (kind === 'sc') return { serverType: input.serverType, authType: input.authType };
  const strip = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(strip);
    if (!isObj(v)) return v;
    const o: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) if (!(Array.isArray(x) && x.length === 0)) o[k] = strip(x);
    return o;
  };
  return strip(input) as Record<string, unknown>;
}

async function create(c: CodeBuildClient, kind: Kind, input: Record<string, unknown>): Promise<string> {
  switch (kind) {
    case 'sc': return String((await c.send(new ImportSourceCredentialsCommand(input as any))).arn);
    case 'rg': return String((await c.send(new CreateReportGroupCommand(input as any))).reportGroup?.arn);
    default: return String((await c.send(new CreateProjectCommand(input as any))).project?.arn);
  }
}

async function describe(c: CodeBuildClient, kind: Kind, arn: string, name: string): Promise<any> {
  switch (kind) {
    case 'sc': return (await c.send(new ListSourceCredentialsCommand({}))).sourceCredentialsInfos?.find((x) => x.arn === arn) ?? {};
    case 'rg': return (await c.send(new BatchGetReportGroupsCommand({ reportGroupArns: [arn] }))).reportGroups?.[0] ?? {};
    default: return (await c.send(new BatchGetProjectsCommand({ names: [name] }))).projects?.[0] ?? {};
  }
}

async function remove(c: CodeBuildClient, kind: Kind, arn: string, name: string): Promise<void> {
  if (kind === 'sc') await c.send(new DeleteSourceCredentialsCommand({ arn }));
  else if (kind === 'rg') await c.send(new DeleteReportGroupCommand({ arn, deleteReports: true }));
  else await c.send(new DeleteProjectCommand({ name }));
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: CodeBuildApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const cs = clients(conn);
  const c = cs.cb;
  const cleanup: (() => Promise<unknown>)[] = [];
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
  const hex = randomBytes(4).toString('hex');
  const arns: Record<string, string> = {};
  const names: Record<string, string> = {};
  for (const r of [...input.roles, ...input.calls]) names[nameToken(r.logicalId)] = `cdkpf-${r.logicalId}-${hex}`;
  try {
    try {
      await ensureFixtureRole(cs);
    } catch (e) {
      return fail('fixture role', e);
    }
    for (const r of input.roles) {
      const roleName = names[nameToken(r.logicalId)];
      try {
        const res = await cs.iam.send(new CreateRoleCommand({ RoleName: roleName, AssumeRolePolicyDocument: replaceTokens(r.trust, arns, names) }));
        arns[r.logicalId] = String(res.Role?.Arn);
        cleanup.push(() => cs.iam.send(new DeleteRoleCommand({ RoleName: roleName })));
        for (const p of r.policies) {
          await cs.iam.send(new PutRolePolicyCommand({ RoleName: roleName, PolicyName: p.name, PolicyDocument: replaceTokens(p.document, arns, names) }));
          cleanup.push(() => cs.iam.send(new DeleteRolePolicyCommand({ RoleName: roleName, PolicyName: p.name })));
        }
        for (const m of r.managed) {
          await cs.iam.send(new AttachRolePolicyCommand({ RoleName: roleName, PolicyArn: m }));
          cleanup.push(() => cs.iam.send(new DetachRolePolicyCommand({ RoleName: roleName, PolicyArn: m })));
        }
      } catch (e) {
        return fail(`role ${r.logicalId}`, e);
      }
    }
    const created: { kind: Kind; logicalId: string; input: Record<string, unknown>; arn: string }[] = [];
    for (const r of input.calls) {
      let send: Record<string, unknown>;
      try {
        send = replaceTokens(r.input, arns, names);
      } catch (e) {
        return fail('tokens', e);
      }
      let arn: string;
      try {
        arn = await create(c, r.kind, send);
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      const name = String(send.name ?? '');
      cleanup.push(() => remove(c, r.kind, arn, name));
      arns[r.logicalId] = arn;
      created.push({ kind: r.kind, logicalId: r.logicalId, input: send, arn });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      let got: any;
      try {
        got = await describe(c, x.kind, x.arn, String(x.input.name ?? ''));
      } catch (e) {
        return fail('get', e);
      }
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(x.kind, x.input)), canonicalJson(got), `${x.logicalId}.`));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にするリソース（`Main`、無ければ論理 ID 順で最初の CodeBuild リソース）。 */
export function targetOf(template: any): string {
  const rs: Record<string, any> = template?.Resources ?? {};
  if (KIND_OF[rs.Main?.Type] !== undefined) return 'Main';
  const id = Object.keys(rs).sort().find((x) => KIND_OF[rs[x]?.Type] !== undefined);
  if (!id) throw new MapperError('no AWS::CodeBuild resource');
  return id;
}

export function propsOf(template: any): Record<string, any> {
  const p = template.Resources[targetOf(template)].Properties;
  return isObj(p) ? p : {};
}

export function withProps(template: any, props: Record<string, any>): any {
  const t = clone(template);
  t.Resources[targetOf(template)].Properties = clone(props);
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

const SOURCE_TYPES = ['CODECOMMIT', 'CODEPIPELINE', 'GITHUB', 'GITHUB_ENTERPRISE', 'GITLAB', 'GITLAB_SELF_MANAGED', 'BITBUCKET', 'S3', 'NO_SOURCE', 's3'];
const ARTIFACT_TYPES = ['CODEPIPELINE', 'S3', 'NO_ARTIFACTS', 's3'];
/** 葉の値の代表（キー名ごと）。列挙は兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  ComputeType: ['BUILD_GENERAL1_SMALL', 'BUILD_GENERAL1_MEDIUM', 'BUILD_GENERAL1_LARGE', 'BUILD_GENERAL1_XLARGE', 'BUILD_GENERAL1_2XLARGE',
    'BUILD_LAMBDA_1GB', 'BUILD_LAMBDA_10GB', 'ATTRIBUTE_BASED_COMPUTE', 'build_general1_small'],
  ImagePullCredentialsType: ['CODEBUILD', 'SERVICE_ROLE', 'codebuild'],
  Packaging: ['NONE', 'ZIP', 'zip'],
  NamespaceType: ['NONE', 'BUILD_ID', 'none'],
  Status: ['ENABLED', 'DISABLED', 'enabled'],
  Modes: ['LOCAL_DOCKER_LAYER_CACHE', 'LOCAL_SOURCE_CACHE', 'LOCAL_CUSTOM_CACHE', 'local_source_cache'],
  BatchReportMode: ['REPORT_INDIVIDUAL_BUILDS', 'REPORT_AGGREGATED_BATCH'],
  ExportConfigType: ['S3', 'NO_EXPORT', 's3'],
  ServerType: ['GITHUB', 'GITHUB_ENTERPRISE', 'BITBUCKET', 'GITLAB', 'GITLAB_SELF_MANAGED', 'github'],
  AuthType: ['OAUTH', 'BASIC_AUTH', 'PERSONAL_ACCESS_TOKEN', 'CODECONNECTIONS', 'SECRETS_MANAGER', 'oauth'],
};
/** 親のキーで決まる Type の列挙（場所ごとに意味が違う）。 */
const TYPE_ENUMS: Record<string, unknown[]> = {
  '': ['TEST', 'CODE_COVERAGE', 'test'],
  Source: SOURCE_TYPES,
  SecondarySources: SOURCE_TYPES,
  Artifacts: ARTIFACT_TYPES,
  SecondaryArtifacts: ARTIFACT_TYPES,
  Environment: ['LINUX_CONTAINER', 'LINUX_GPU_CONTAINER', 'ARM_CONTAINER', 'WINDOWS_CONTAINER', 'WINDOWS_SERVER_2019_CONTAINER',
    'WINDOWS_SERVER_2022_CONTAINER', 'LINUX_LAMBDA_CONTAINER', 'ARM_LAMBDA_CONTAINER', 'LINUX_EC2', 'linux_container'],
  Cache: ['NO_CACHE', 'S3', 'LOCAL', 'local'],
  EnvironmentVariables: ['PLAINTEXT', 'PARAMETER_STORE', 'SECRETS_MANAGER', 'plaintext'],
  FileSystemLocations: ['EFS', 'efs'],
  Auth: ['OAUTH', 'CODECONNECTIONS', 'SECRETS_MANAGER'],
};
const IMAGES = ['aws/codebuild/amazonlinux2-x86_64-standard:5.0', 'aws/codebuild/amazonlinux2-aarch64-standard:3.0', 'aws/codebuild/standard:7.0',
  'aws/codebuild/windows-base:2022-1.0', 'aws/codebuild/amazonlinux-x86_64-lambda-standard:nodejs20'];
/** 数値の項目ごとの境界（ドキュメントの範囲の両側）。 */
const BOUNDS: Record<string, number[]> = {
  TimeoutInMinutes: [4, 5, 2160, 2161],
  QueuedTimeoutInMinutes: [4, 5, 480, 481],
  TimeoutInMins: [4, 5, 2160, 2161],
  ConcurrentBuildLimit: [0, 1],
  GitCloneDepth: [0, 1, -1],
  MaximumBuildsAllowed: [0, 1, 100, 101],
  AutoRetryLimit: [0, 10, 11, -1],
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
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'number') for (const n of numberSamples(v, key)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'string' && /^\d+$/.test(v)) for (const n of numberSamples(Number(v), key)) yield ['number', setAt(base, at, String(n))];
    const parentKey = (at.length === 1 ? '' : [...at.slice(0, -1)].reverse().find((k) => typeof k === 'string')) as string | undefined;
    const enums = key === 'Type' && parentKey !== undefined ? TYPE_ENUMS[parentKey] : key === 'Image' ? IMAGES : ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums) yield ['empty-string', setAt(base, at, '')];
  }
}

/** 真偽値の項目を足す（書かれていない側の両値）。 */
const FLAGS: [Path, boolean[]][] = [
  [['BadgeEnabled'], [true]],
  [['Environment', 'PrivilegedMode'], [true]],
  [['Artifacts', 'EncryptionDisabled'], [true]],
  [['Source', 'ReportBuildStatus'], [true]],
  [['Source', 'InsecureSsl'], [true]],
];

function* gFlags(base: P): Gen {
  for (const [at, vals] of FLAGS) {
    if (getAt(base, at.slice(0, -1)) === undefined && at.length > 1) continue;
    if (getAt(base, at) !== undefined) continue;
    for (const v of vals) yield ['flag', setAt(base, at, v)];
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

const NAMES = ['a', 'ab', 'a'.repeat(128), 'a'.repeat(129), 'a'.repeat(255), 'a'.repeat(256), 'a b', 'a.b', 'a_b-C9', '-a', '_a', ''];

/** 名前と説明の文字種と長さの両側。 */
function* gNames(base: P): Gen {
  if ('Source' in base || 'ExportConfig' in base) for (const n of NAMES) yield ['name', { ...clone(base), Name: n }];
  if ('Source' in base) for (const n of ['a'.repeat(255), 'a'.repeat(256), '']) yield ['description', { ...clone(base), Description: n }];
}

const GENERIC = [gOmission, gValues, gDuplicates, gNames, gFlags];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const codebuild: ApiFamily = {
  name: 'codebuild',
  resourceTypes: [PROJECT, REPORT_GROUP, SOURCE_CREDENTIAL],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-codebuild-')).sort(),
  translationLoss: {},
  notApplicable: {
    'pf-codebuild-sourcecredential-one-per-server-type': 'the CloudFormation handler refuses a second credential of a server type (AlreadyExists); '
      + 'ImportSourceCredentials called directly overwrites the first instead (measured on real AWS 2026-12-10), so no single API call can show it',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const base = clone(propsOf(pass));
    let failProps: P | undefined;
    try { failProps = targetOf(fail) === targetOf(pass) && fail.Resources[targetOf(fail)].Type === pass.Resources[targetOf(pass)].Type ? propsOf(fail) : undefined; } catch { failProps = undefined; }
    if (failProps) for (const [kind, p] of gFromFail(base, failProps)) yield [kind, withProps(pass, p)];
    for (const g of GENERIC) for (const [kind, p] of g(base)) yield [kind, withProps(pass, p)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    const id = targetOf(template);
    const props = propsOf(template);
    for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, deleteAt(props, at))];
  },
  focus: (template) => {
    try {
      return propsOf(template);
    } catch (e) {
      return String((e as Error).message);
    }
  },
};
