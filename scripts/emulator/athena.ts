/**
 * emulator-sweep の Amazon Athena ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Athena リソースを API で作る:
 *   AWS::Athena::WorkGroup           -> CreateWorkGroup（Name / Description / Tags / Configuration）。State が DISABLED なら
 *                                       続けて UpdateWorkGroup（State）。GetWorkGroup で往復を確かめる
 *   AWS::Athena::DataCatalog         -> CreateDataCatalog（Name / Type / Description / Parameters / Tags）、GetDataCatalog
 *   AWS::Athena::CapacityReservation -> CreateCapacityReservation、CapacityAssignmentConfiguration は
 *                                       PutCapacityAssignmentConfiguration、GetCapacityReservation
 *   AWS::Athena::NamedQuery          -> CreateNamedQuery（Name が無ければ CloudFormation と同じく生成）、GetNamedQuery
 *   AWS::Athena::PreparedStatement   -> CreatePreparedStatement、GetPreparedStatement
 * 作る順はロール -> ワークグループ -> データカタログ -> 容量予約 -> 名前付きクエリ -> プリペアドステートメントで、
 * 後片付けは逆順（容量予約は Cancel してから Delete、ワークグループは RecursiveDeleteOption つきで消す）。
 * 作る前に同じ名前のワークグループ・データカタログ・容量予約が残っていれば消しておく（前の呼び出しの残りで
 * AlreadyExists になり、拒否と取り違えないように）。
 *
 * 前提リソース: AWS::IAM::Role はエミュレータの IAM に作る（信頼ポリシーとインラインポリシーのまま、名前は生成）。
 * Lambda 関数・KMS キー・S3 バケットは作らない（エミュレータ 1.0.1111 の Athena はどれも存在を見ない。2026-12-17 に
 * 存在しない関数 ARN の HIVE カタログと、存在しないバケットの OutputLocation が受理されるのを実測）。
 *
 * マッパー: Athena の API は CloudFormation と同じ PascalCase で、形もほぼ同じ。項目の許可リスト（SPEC）をたどって
 * 写し、知らない項目は MapperError（黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる）。
 * 作成の入力に無い CloudFormation の項目は次のとおり:
 *   - WorkGroup の RecursiveDeleteOption は削除のときだけ効くので落とす。WorkGroupConfigurationUpdates は更新のときの
 *     入力なので MapperError。MonitoringConfiguration.S3LoggingConfiguration は SDK（3.x 現行）の
 *     WorkGroupConfiguration に無いので MapperError。
 *   - DataCatalog の Status / ConnectionType / Error は CreateDataCatalog に無いので MapperError。
 *
 * 組み込み関数: Ref / Fn::GetAtt / Fn::Sub（変数リストなし）/ Fn::Join。WorkGroup / DataCatalog / CapacityReservation の
 * Ref は名前（テンプレートに書いた Name）、IAM ロールの Ref は名前の印、GetAtt Arn は ARN の印にして、作ったあとで
 * 置き換える。アカウントはテンプレートの自アカウント（123456789012、sweep の preflight が注入する）をエミュレータの
 * 000000000000 に読み替える。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  AthenaClient,
  CancelCapacityReservationCommand, CreateCapacityReservationCommand, CreateDataCatalogCommand, CreateNamedQueryCommand,
  CreatePreparedStatementCommand, CreateWorkGroupCommand, DeleteCapacityReservationCommand, DeleteDataCatalogCommand,
  DeleteNamedQueryCommand, DeletePreparedStatementCommand, DeleteWorkGroupCommand, GetCapacityAssignmentConfigurationCommand,
  GetCapacityReservationCommand, GetDataCatalogCommand, GetNamedQueryCommand, GetPreparedStatementCommand, GetWorkGroupCommand,
  ListTagsForResourceCommand, PutCapacityAssignmentConfigurationCommand, UpdateWorkGroupCommand,
} from '@aws-sdk/client-athena';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, DeleteRoleCommand, DeleteRolePolicyCommand, IAMClient, PutRolePolicyCommand } from '@aws-sdk/client-iam';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::Athena::';
const ROLE = 'AWS::IAM::Role';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
/** テンプレートの自アカウント（sweep の preflight が注入する値）。 */
const TEMPLATE_ACCOUNT = '123456789012';

export type Kind = 'role' | 'workgroup' | 'catalog' | 'capacity' | 'namedquery' | 'prepared';
const ORDER: readonly Kind[] = ['role', 'workgroup', 'catalog', 'capacity', 'namedquery', 'prepared'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [ROLE]: 'role',
  [`${NS}WorkGroup`]: 'workgroup',
  [`${NS}DataCatalog`]: 'catalog',
  [`${NS}CapacityReservation`]: 'capacity',
  [`${NS}NamedQuery`]: 'namedquery',
  [`${NS}PreparedStatement`]: 'prepared',
};
const ATHENA_TYPES = Object.keys(KIND_OF).filter((t) => t.startsWith(NS));

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics and accounts

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

export const token = (id: string, attr: string): string => `@@cdkpf-athena:${id}:${attr}@@`;
const TOKEN_RE = /@@cdkpf-athena:([^:@]+):([A-Za-z]+)@@/g;

export const localizeAccounts = (s: string): string => s.split(TEMPLATE_ACCOUNT).join(EMULATOR_ACCOUNT);

function refValue(resources: Record<string, any>, id: string, attr?: string): string {
  if (attr === undefined && PSEUDO[id] !== undefined) return PSEUDO[id];
  const r = resources[id];
  const kind = KIND_OF[r?.Type];
  if (kind === 'role') {
    if (attr === undefined) return token(id, 'Name');
    if (attr === 'Arn') return token(id, 'Arn');
    throw new MapperError(`Fn::GetAtt ${id}.${attr} is not supported`);
  }
  if (kind === 'workgroup' || kind === 'catalog' || kind === 'capacity') {
    const nameKey = 'Name';
    if (attr === undefined || (attr === 'Name' && kind !== 'catalog')) {
      const n = r.Properties?.[nameKey];
      if (typeof n !== 'string') throw new MapperError(`Ref ${id}: the name is not a literal string`);
      return localizeAccounts(n);
    }
    if (kind === 'capacity' && attr === 'Arn') return `arn:aws:athena:${REGION}:${EMULATOR_ACCOUNT}:capacity-reservation/${r.Properties?.Name}`;
    throw new MapperError(`Fn::GetAtt ${id}.${attr} is not supported`);
  }
  if (kind === 'namedquery' && attr === undefined) return token(id, 'NamedQueryId');
  throw new MapperError(`reference to ${id}${attr ? `.${attr}` : ''} (${r?.Type ?? 'not in template'}) is not supported`);
}

export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (typeof v === 'string') return localizeAccounts(v);
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') return refValue(resources, String(v.Ref));
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const a = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(a) ? a : String(a).split('.');
    return refValue(resources, String(id), String(attr));
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    const s = v['Fn::Sub'];
    if (typeof s !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return localizeAccounts(s).replace(/\$\{([^}!]+)\}/g, (_m, name: string) => {
      const [id, attr] = name.split('.');
      return refValue(resources, id, attr);
    });
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string' || !Array.isArray(j[1])) throw new MapperError(`${where}: unsupported Fn::Join`);
    const parts = resolveValue(j[1], resources, where) as unknown[];
    if (!parts.every((p) => typeof p === 'string')) throw new MapperError(`${where}: Fn::Join over non-strings`);
    return parts.join(j[0]);
  }
  if (keys.some((k) => k === 'Ref' || k.startsWith('Fn::'))) throw new MapperError(`${where}: unsupported intrinsic ${keys.join(',')}`);
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) out[k] = resolveValue(x, resources, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- shape specs

/** 許可リスト。CloudFormation と API で名前も形も同じ部分は、この形をたどって型だけ揃えて写す。 */
type Spec = 'string' | 'number' | 'boolean' | 'map' | 'mapOfStrings' | { readonly obj: Readonly<Record<string, Spec>> } | { readonly list: Spec };

const TAGS: Spec = { list: { obj: { Key: 'string', Value: 'string' } } };
const KMS: Spec = { obj: { KmsKey: 'string' } };
/** CreateWorkGroup の Configuration（@aws-sdk/client-athena の WorkGroupConfiguration と CloudFormation の共通部分）。 */
const WG_CONFIGURATION: Spec = {
  obj: {
    ResultConfiguration: {
      obj: {
        OutputLocation: 'string',
        EncryptionConfiguration: { obj: { EncryptionOption: 'string', KmsKey: 'string' } },
        ExpectedBucketOwner: 'string',
        AclConfiguration: { obj: { S3AclOption: 'string' } },
      },
    },
    ManagedQueryResultsConfiguration: { obj: { Enabled: 'boolean', EncryptionConfiguration: KMS } },
    EnforceWorkGroupConfiguration: 'boolean',
    PublishCloudWatchMetricsEnabled: 'boolean',
    BytesScannedCutoffPerQuery: 'number',
    RequesterPaysEnabled: 'boolean',
    EngineVersion: { obj: { SelectedEngineVersion: 'string', EffectiveEngineVersion: 'string' } },
    AdditionalConfiguration: 'string',
    ExecutionRole: 'string',
    CustomerContentEncryptionConfiguration: KMS,
    EngineConfiguration: {
      obj: {
        CoordinatorDpuSize: 'number',
        MaxConcurrentDpus: 'number',
        DefaultExecutorDpuSize: 'number',
        AdditionalConfigs: 'map',
        SparkProperties: 'map',
        Classifications: { list: { obj: { Name: 'string', Properties: 'map' } } },
      },
    },
    MonitoringConfiguration: {
      obj: {
        CloudWatchLoggingConfiguration: { obj: { Enabled: 'boolean', LogGroup: 'string', LogStreamNamePrefix: 'string', LogTypes: 'mapOfStrings' } },
        ManagedLoggingConfiguration: { obj: { Enabled: 'boolean', KmsKey: 'string' } },
      },
    },
  },
};

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

function num(v: unknown, where: string): number {
  if (typeof v === 'number') return v;
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not a number: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
}

export function shape(v: unknown, spec: Spec, where: string): unknown {
  if (spec === 'string') return str(v, where);
  if (spec === 'number') return num(v, where);
  if (spec === 'boolean') return bool(v, where);
  if (spec === 'map' || spec === 'mapOfStrings') {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, spec === 'map'
      ? str(x, `${where}.${k}`)
      : (Array.isArray(x) ? x : [x]).map((y, i) => str(y, `${where}.${k}[${i}]`))]));
  }
  if ('list' in spec) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => shape(x, spec.list, `${where}[${i}]`));
  }
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  const unknown = Object.keys(v).filter((k) => !(k in spec.obj));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) if (x !== undefined) out[k] = shape(x, spec.obj[k], `${where}.${k}`);
  return out;
}

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

// ---------------------------------------------------------------- mapper

export interface RoleInput {
  readonly trust: string;
  readonly policies: { name: string; document: string }[];
}

export interface WorkGroupInput {
  readonly create: Record<string, unknown>;
  /** DISABLED のとき UpdateWorkGroup で切り替える。 */
  readonly state?: string;
}

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  readonly input: Record<string, any>;
}

export interface AthenaApiInput {
  readonly calls: ResourceCall[];
}

const asJson = (v: unknown, where: string): string => (typeof v === 'string' ? v : isObj(v) ? JSON.stringify(v) : str(v, where));

function mapRole(p: Record<string, any>, where: string): RoleInput {
  only(p, ['AssumeRolePolicyDocument', 'Policies', 'Description', 'Path'], where);
  if (p.AssumeRolePolicyDocument === undefined) throw new MapperError(`${where}: no AssumeRolePolicyDocument`);
  const policies = (p.Policies === undefined ? [] : p.Policies as unknown[]).map((x, i) => {
    if (!isObj(x)) throw new MapperError(`${where}.Policies[${i}]: not an object`);
    only(x, ['PolicyName', 'PolicyDocument'], `${where}.Policies[${i}]`);
    return { name: str(x.PolicyName, `${where}.Policies[${i}].PolicyName`), document: asJson(x.PolicyDocument, `${where}.Policies[${i}].PolicyDocument`) };
  });
  return { trust: asJson(p.AssumeRolePolicyDocument, `${where}.AssumeRolePolicyDocument`), policies };
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (!kind) throw new MapperError(`unsupported resource type ${type}`);
  const raw = props === undefined ? {} : props;
  if (!isObj(raw)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const p = resolveValue(raw, resources, logicalId) as Record<string, any>;
  const need = (k: string) => {
    // 必須。無ければ CloudFormation の検証が先に落とす（API には送れない）
    if (p[k] === undefined) throw new MapperError(`${logicalId}: no ${k}`);
  };
  const w = logicalId;
  switch (kind) {
    case 'role':
      return { logicalId, kind, input: mapRole(p, w) };
    case 'workgroup': {
      only(p, ['Name', 'Description', 'Tags', 'WorkGroupConfiguration', 'WorkGroupConfigurationUpdates', 'State', 'RecursiveDeleteOption'], w);
      need('Name');
      if (p.WorkGroupConfigurationUpdates !== undefined) throw new MapperError(`${w}.WorkGroupConfigurationUpdates: only used on update`);
      const create: Record<string, unknown> = { Name: str(p.Name, `${w}.Name`) };
      if (p.Description !== undefined) create.Description = str(p.Description, `${w}.Description`);
      if (p.Tags !== undefined) create.Tags = shape(p.Tags, TAGS, `${w}.Tags`);
      if (p.WorkGroupConfiguration !== undefined) create.Configuration = shape(p.WorkGroupConfiguration, WG_CONFIGURATION, `${w}.WorkGroupConfiguration`);
      // RecursiveDeleteOption は削除のときだけ効く（作成の入力に無い）
      const input: WorkGroupInput = { create, ...(p.State === undefined ? {} : { state: str(p.State, `${w}.State`) }) };
      return { logicalId, kind, input: input as unknown as Record<string, any> };
    }
    case 'catalog': {
      only(p, ['Name', 'Type', 'Description', 'Parameters', 'Tags', 'Status', 'ConnectionType', 'Error'], w);
      for (const k of ['Status', 'ConnectionType', 'Error']) if (p[k] !== undefined) throw new MapperError(`${w}.${k}: not an input of CreateDataCatalog`);
      need('Name');
      need('Type');
      const input: Record<string, unknown> = { Name: str(p.Name, `${w}.Name`), Type: str(p.Type, `${w}.Type`) };
      if (p.Description !== undefined) input.Description = str(p.Description, `${w}.Description`);
      if (p.Parameters !== undefined) input.Parameters = shape(p.Parameters, 'map', `${w}.Parameters`);
      if (p.Tags !== undefined) input.Tags = shape(p.Tags, TAGS, `${w}.Tags`);
      return { logicalId, kind, input };
    }
    case 'capacity': {
      only(p, ['Name', 'TargetDpus', 'CapacityAssignmentConfiguration', 'Tags'], w);
      need('Name');
      need('TargetDpus');
      const create: Record<string, unknown> = { Name: str(p.Name, `${w}.Name`), TargetDpus: num(p.TargetDpus, `${w}.TargetDpus`) };
      if (p.Tags !== undefined) create.Tags = shape(p.Tags, TAGS, `${w}.Tags`);
      const input: Record<string, unknown> = { create };
      if (p.CapacityAssignmentConfiguration !== undefined) {
        input.assignments = (shape(p.CapacityAssignmentConfiguration, { obj: { CapacityAssignments: { list: { obj: { WorkgroupNames: { list: 'string' } } } } } },
          `${w}.CapacityAssignmentConfiguration`) as any).CapacityAssignments?.map((a: any) => (a.WorkgroupNames === undefined ? {} : { WorkGroupNames: a.WorkgroupNames }));
        if (input.assignments === undefined) throw new MapperError(`${w}.CapacityAssignmentConfiguration: no CapacityAssignments`);
      }
      return { logicalId, kind, input };
    }
    case 'namedquery': {
      only(p, ['Name', 'Database', 'Description', 'QueryString', 'WorkGroup'], w);
      need('Database');
      need('QueryString');
      const input: Record<string, unknown> = {
        // CloudFormation は Name が無ければ生成する
        Name: p.Name === undefined ? `cdkpf-${logicalId.toLowerCase()}` : str(p.Name, `${w}.Name`),
        Database: str(p.Database, `${w}.Database`),
        QueryString: str(p.QueryString, `${w}.QueryString`),
      };
      if (p.Description !== undefined) input.Description = str(p.Description, `${w}.Description`);
      if (p.WorkGroup !== undefined) input.WorkGroup = str(p.WorkGroup, `${w}.WorkGroup`);
      return { logicalId, kind, input };
    }
    default: {
      only(p, ['StatementName', 'WorkGroup', 'Description', 'QueryStatement'], w);
      need('StatementName');
      need('WorkGroup');
      need('QueryStatement');
      const input: Record<string, unknown> = {
        StatementName: str(p.StatementName, `${w}.StatementName`),
        WorkGroup: str(p.WorkGroup, `${w}.WorkGroup`),
        QueryStatement: str(p.QueryStatement, `${w}.QueryStatement`),
      };
      if (p.Description !== undefined) input.Description = str(p.Description, `${w}.Description`);
      return { logicalId, kind, input };
    }
  }
}

export function toApiInput(template: any): AthenaApiInput {
  const resources: Record<string, any> = template?.Resources ?? {};
  const other = Object.keys(resources).filter((id) => KIND_OF[resources[id]?.Type] === undefined);
  if (other.length) throw new MapperError(`unsupported resources: ${other.map((id) => `${id} (${resources[id]?.Type})`).join(', ')}`);
  const calls: ResourceCall[] = [];
  for (const kind of ORDER) {
    for (const id of Object.keys(resources).sort()) {
      const r = resources[id];
      if (KIND_OF[r?.Type] !== kind) continue;
      if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
      calls.push(mapResource(r.Type, r.Properties, id, resources));
    }
  }
  if (!calls.some((c) => c.kind !== 'role')) throw new MapperError('no Athena resource in the template');
  return { calls };
}

// ---------------------------------------------------------------- emulator call

interface Clients { athena: AthenaClient; iam: IAMClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = { athena: new AthenaClient(clientConfig(conn)), iam: new IAMClient(clientConfig(conn)) };
    localOnly(c.athena, host);
    localOnly(c.iam, host);
    clientCache.set(conn, c);
  }
  return c;
}

class Rejected extends Error {
  constructor(readonly code: string, message: string) { super(message); }
}
class Stuck extends Error {
  constructor(readonly stage: string, readonly code: string, message: string) { super(message); }
}

function replaceStrings(v: unknown, f: (s: string) => string): unknown {
  if (typeof v === 'string') return f(v);
  if (Array.isArray(v)) return v.map((x) => replaceStrings(x, f));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, replaceStrings(x, f)]));
  return v;
}

async function step<T>(stage: string, logicalId: string, f: () => Promise<T>): Promise<T> {
  try {
    return await f();
  } catch (e) {
    const se = serviceError(e);
    if (!se) throw new Stuck(stage, '', String((e as Error)?.message ?? e));
    if (se.status === 501 || se.code === 'NotImplemented') throw new Stuck('emulator-501', se.code, se.message);
    if (/this emulator holds at most/.test(se.message)) throw new Stuck('emulator-cap', se.code, se.message);
    // CloudFormation の失敗理由と同じく「コード: 文面」で残す（meta.yaml#repro.expect と突き合わせるため）
    throw new Rejected(se.code, `${logicalId}: ${se.code}: ${se.message}`);
  }
}

async function readStage<T>(stage: string, f: () => Promise<T>): Promise<T> {
  try {
    return await f();
  } catch (e) {
    const se = serviceError(e);
    throw new Stuck(stage, se?.code ?? '', se?.message ?? String((e as Error)?.message ?? e));
  }
}

const view = canonicalJson;

/**
 * GetDataCatalog が返すはずの形。LAMBDA の `function` は metadata-function と record-function に展開されて戻る
 * （本物の AWS でもエミュレータでも同じ。2026-12-17 us-east-1 で実測）。
 */
export function expectedCatalog(input: Record<string, any>): Record<string, any> {
  const p = input.Parameters;
  if (input.Type !== 'LAMBDA' || !isObj(p) || p.function === undefined) return input;
  const { function: fn, ...others } = p;
  return { ...input, Parameters: { ...others, 'metadata-function': fn, 'record-function': fn } };
}
const tagMap = (tags: unknown): Record<string, string> => Object.fromEntries(((tags ?? []) as any[]).map((t) => [t.Key, t.Value ?? '']));

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: AthenaApiInput;
  try {
    api = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const { athena: c, iam } = clients(conn);
  const hex = randomBytes(4).toString('hex');
  const values: Record<string, string> = {};
  const sub = <T>(v: T): T => replaceStrings(v, (s) => s.replace(TOKEN_RE, (m, id: string, attr: string) => values[`${id}:${attr}`] ?? m)) as T;
  const cleanup: (() => Promise<unknown>)[] = [];
  const mismatches: string[] = [];
  const arn = (kind: string, name: string) => `arn:aws:athena:${REGION}:${EMULATOR_ACCOUNT}:${kind}/${name}`;
  try {
    try {
      for (const k of api.calls) {
        const input = sub(k.input);
        if (k.kind === 'role') {
          const r = input as unknown as RoleInput;
          const roleName = `cdkpf-${k.logicalId.toLowerCase().slice(0, 40)}-${hex}`;
          const res = await readStage(`role ${k.logicalId}`, () => iam.send(new CreateRoleCommand({ RoleName: roleName, AssumeRolePolicyDocument: r.trust })));
          values[`${k.logicalId}:Name`] = roleName;
          values[`${k.logicalId}:Arn`] = String(res.Role?.Arn);
          cleanup.push(() => iam.send(new DeleteRoleCommand({ RoleName: roleName })));
          for (const pol of r.policies) {
            await readStage(`role ${k.logicalId}`, () => iam.send(new PutRolePolicyCommand({ RoleName: roleName, PolicyName: pol.name, PolicyDocument: pol.document })));
            cleanup.push(() => iam.send(new DeleteRolePolicyCommand({ RoleName: roleName, PolicyName: pol.name })));
          }
        } else if (k.kind === 'workgroup') {
          const wg = input as unknown as WorkGroupInput;
          const name = String(wg.create.Name);
          await c.send(new DeleteWorkGroupCommand({ WorkGroup: name, RecursiveDeleteOption: true })).catch(() => undefined);
          await step('create-work-group', k.logicalId, () => c.send(new CreateWorkGroupCommand(wg.create as any)));
          cleanup.push(() => c.send(new DeleteWorkGroupCommand({ WorkGroup: name, RecursiveDeleteOption: true })));
          if (wg.state !== undefined && wg.state !== 'ENABLED') {
            await step('update-work-group', k.logicalId, () => c.send(new UpdateWorkGroupCommand({ WorkGroup: name, State: wg.state as any })));
          }
          const got = (await readStage('get-work-group', () => c.send(new GetWorkGroupCommand({ WorkGroup: name })))).WorkGroup;
          const { Tags: tags, ...rest } = wg.create;
          mismatches.push(...subsetMismatches(view({ ...rest, ...(wg.state ? { State: wg.state } : {}) }), view(got), `${k.logicalId}.`));
          if (tags !== undefined) {
            const t = await readStage('list-tags', () => c.send(new ListTagsForResourceCommand({ ResourceARN: arn('workgroup', name) })));
            mismatches.push(...subsetMismatches(tagMap(tags), tagMap(t.Tags), `${k.logicalId}.Tags.`));
          }
        } else if (k.kind === 'catalog') {
          const name = String(input.Name);
          await c.send(new DeleteDataCatalogCommand({ Name: name })).catch(() => undefined);
          await step('create-data-catalog', k.logicalId, () => c.send(new CreateDataCatalogCommand(input as any)));
          cleanup.push(() => c.send(new DeleteDataCatalogCommand({ Name: name })));
          const got = (await readStage('get-data-catalog', () => c.send(new GetDataCatalogCommand({ Name: name })))).DataCatalog;
          if (got?.Status !== undefined && /FAILED/.test(String(got.Status))) throw new Rejected(`DataCatalog ${got.Status}`, `${k.logicalId}: ${got.Status}: ${got.Error ?? ''}`);
          const { Tags: _t, ...rest } = input;
          mismatches.push(...subsetMismatches(view(expectedCatalog(rest)), view(got), `${k.logicalId}.`));
        } else if (k.kind === 'capacity') {
          const create = input.create as Record<string, any>;
          const name = String(create.Name);
          await c.send(new CancelCapacityReservationCommand({ Name: name })).catch(() => undefined);
          await c.send(new DeleteCapacityReservationCommand({ Name: name })).catch(() => undefined);
          await step('create-capacity-reservation', k.logicalId, () => c.send(new CreateCapacityReservationCommand(create as any)));
          cleanup.push(async () => {
            await c.send(new CancelCapacityReservationCommand({ Name: name })).catch(() => undefined);
            return c.send(new DeleteCapacityReservationCommand({ Name: name }));
          });
          if (input.assignments !== undefined) {
            await step('put-capacity-assignment-configuration', k.logicalId, () => c.send(new PutCapacityAssignmentConfigurationCommand({
              CapacityReservationName: name, CapacityAssignments: input.assignments,
            })));
            const got = await readStage('get-capacity-assignment', () => c.send(new GetCapacityAssignmentConfigurationCommand({ CapacityReservationName: name })));
            mismatches.push(...subsetMismatches(view(input.assignments), view(got.CapacityAssignmentConfiguration?.CapacityAssignments), `${k.logicalId}.CapacityAssignments`));
          }
          const got = (await readStage('get-capacity-reservation', () => c.send(new GetCapacityReservationCommand({ Name: name })))).CapacityReservation;
          if (got?.Status === 'FAILED') throw new Rejected('CapacityReservation FAILED', `${k.logicalId}: status FAILED`);
          const { Tags: _t, ...rest } = create;
          mismatches.push(...subsetMismatches(view(rest), view(got), `${k.logicalId}.`));
        } else if (k.kind === 'namedquery') {
          const r = await step('create-named-query', k.logicalId, () => c.send(new CreateNamedQueryCommand({ ...(input as any), ClientRequestToken: randomBytes(16).toString('hex') })));
          const id = String(r.NamedQueryId);
          values[`${k.logicalId}:NamedQueryId`] = id;
          cleanup.push(() => c.send(new DeleteNamedQueryCommand({ NamedQueryId: id })));
          const got = (await readStage('get-named-query', () => c.send(new GetNamedQueryCommand({ NamedQueryId: id })))).NamedQuery;
          // WorkGroup を省くと primary に入る（GetNamedQuery はそれを返す）
          mismatches.push(...subsetMismatches(view(input), view(got), `${k.logicalId}.`));
        } else {
          await step('create-prepared-statement', k.logicalId, () => c.send(new CreatePreparedStatementCommand(input as any)));
          cleanup.push(() => c.send(new DeletePreparedStatementCommand({ StatementName: input.StatementName, WorkGroup: input.WorkGroup })));
          const got = (await readStage('get-prepared-statement', () => c.send(new GetPreparedStatementCommand({ StatementName: input.StatementName, WorkGroup: input.WorkGroup })))).PreparedStatement;
          const { WorkGroup: wgName, ...rest } = input;
          mismatches.push(...subsetMismatches(view({ ...rest, WorkGroupName: wgName }), view(got), `${k.logicalId}.`));
        }
      }
    } catch (e) {
      if (e instanceof Rejected) return { outcome: 'rejected', errorCode: e.code, errorMessage: e.message };
      if (e instanceof Stuck) return { outcome: 'inconclusive', stage: e.stage, errorCode: e.code, errorMessage: e.message };
      const se = serviceError(e);
      return { outcome: 'inconclusive', stage: 'describe', errorCode: se?.code ?? '', errorMessage: se?.message ?? String((e as Error)?.message ?? e) };
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

export function targetsOf(pass: any, fail?: any): string[] {
  const rs: Record<string, any> = pass?.Resources ?? {};
  const fs: Record<string, any> = fail?.Resources ?? {};
  const ids = Object.keys(rs).sort().filter((x) => ATHENA_TYPES.includes(rs[x]?.Type));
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
  if (depth > 14 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 14) return [];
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

function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, v * 10, 9999999, 10000000])].filter((x) => x !== v);
}

/** 名前の値域の代表（長さの境界と文字種）。ワークグループは [a-zA-Z0-9._-]{1,128}、カタログは英数字・_・@・- で 1-128。 */
const NAME_SAMPLES = ['', 'a', 'A', '1', '-a', '_a', '.a', 'a.b', 'a@b', 'a b', 'a/b', 'a:b', 'a$b', 'ä', 'AwsDataCatalog', 'primary',
  'a'.repeat(127), 'a'.repeat(128), 'a'.repeat(129), 'a'.repeat(256)];

const STRING_SAMPLES: Readonly<Record<string, readonly string[]>> = {
  OutputLocation: ['s3://cdkpf-athena-probe', 's3://cdkpf-athena-probe/', 's3://cdkpf-athena-probe/res', 'S3://cdkpf-athena-probe/res/',
    's3a://cdkpf-athena-probe/res/', 'https://cdkpf-athena-probe.s3.amazonaws.com/res/', 'cdkpf-athena-probe/res/', 's3://', 's3:///res/', 's3://Bad_Bucket/res/'],
  EncryptionOption: ['SSE_S3', 'SSE_KMS', 'CSE_KMS', 'sse_s3', 'NONE'],
  KmsKey: ['alias/aws/s3', 'alias/aws/athena', 'arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000000',
    '00000000-0000-0000-0000-000000000000', 'arn:aws:kms:us-east-1:123456789012:alias/aws/s3', 'not-a-key'],
  SelectedEngineVersion: ['AUTO', 'Auto', 'Athena engine version 2', 'Athena engine version 3', 'Athena engine version 1', 'PySpark engine version 3',
    'Apache Spark version 3.5', 'athena engine version 3', 'Bogus'],
  ExpectedBucketOwner: ['123456789012', '12345678901', '1234567890123', 'abcdefghijkl'],
  ExecutionRole: ['arn:aws:iam::123456789012:role/r', 'not-an-arn', 'arn:aws:iam::123456789012:user/u'],
  S3AclOption: ['BUCKET_OWNER_FULL_CONTROL', 'PRIVATE'],
  Type: ['GLUE', 'HIVE', 'LAMBDA', 'FEDERATED', 'glue', 'S3TABLES'],
  'catalog-id': ['123456789012', '12345678901', 'abc', '*'],
  function: ['arn:aws:lambda:us-east-1:123456789012:function:cdkpf-athena-probe', 'arn:aws:lambda:us-east-1:123456789012:function:cdkpf-athena-probe:1',
    'cdkpf-athena-probe', 'not-an-arn', 'arn:aws:lambda:us-west-2:123456789012:function:cdkpf-athena-probe'],
};

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k): k is string => typeof k === 'string');
    if (key === undefined) continue;
    if (typeof v === 'number') for (const n of numberSamples(v)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v !== 'string') continue;
    const samples = at.length === 1 && (key === 'Name' || key === 'StatementName') ? NAME_SAMPLES
      : STRING_SAMPLES[key] ?? (/-function$/.test(key) ? STRING_SAMPLES.function : undefined);
    if (samples) {
      for (const s of samples) if (s !== v) yield [`value-${key}`, setAt(base, at, s)];
    } else if (v !== '') {
      yield ['empty-string', setAt(base, at, '')];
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

const LAMBDA_ARN = { 'Fn::Sub': 'arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:cdkpf-athena-probe' };
const PROBE_LOC = 's3://cdkpf-athena-probe/res/';

/** 書かれていない項目を足す。種類ごと。パスはプロパティの根から。 */
const ADDS: Readonly<Partial<Record<Kind, [Path, unknown[]][]>>> = {
  workgroup: [
    [['Description'], ['d', '', 'd'.repeat(1024), 'd'.repeat(1025)]],
    [['Tags'], [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:k', Value: 'v' }], [{ Key: 'k', Value: '' }]]],
    [['State'], ['DISABLED', 'ENABLED']],
    [['RecursiveDeleteOption'], [true]],
    [['WorkGroupConfiguration', 'BytesScannedCutoffPerQuery'], [10000000, 9999999, 0]],
    [['WorkGroupConfiguration', 'EnforceWorkGroupConfiguration'], [true, false]],
    [['WorkGroupConfiguration', 'PublishCloudWatchMetricsEnabled'], [true]],
    [['WorkGroupConfiguration', 'RequesterPaysEnabled'], [true]],
    [['WorkGroupConfiguration', 'EngineVersion'], [{ SelectedEngineVersion: 'AUTO' }, { SelectedEngineVersion: 'Athena engine version 3' },
      { SelectedEngineVersion: 'PySpark engine version 3' }, { SelectedEngineVersion: 'Bogus' }, {}]],
    [['WorkGroupConfiguration', 'ResultConfiguration', 'EncryptionConfiguration'], [{ EncryptionOption: 'SSE_S3' }, { EncryptionOption: 'SSE_KMS' },
      { EncryptionOption: 'CSE_KMS' }, { EncryptionOption: 'SSE_S3', KmsKey: 'alias/aws/s3' }]],
    [['WorkGroupConfiguration', 'ResultConfiguration', 'AclConfiguration'], [{ S3AclOption: 'BUCKET_OWNER_FULL_CONTROL' }]],
    [['WorkGroupConfiguration', 'ResultConfiguration', 'ExpectedBucketOwner'], ['123456789012', '1234']],
    [['WorkGroupConfiguration', 'ResultConfiguration', 'OutputLocation'], [PROBE_LOC, 'http://x/']],
    [['WorkGroupConfiguration', 'ManagedQueryResultsConfiguration'], [{ Enabled: true }, { Enabled: false }, { Enabled: true, EncryptionConfiguration: { KmsKey: 'alias/aws/s3' } }]],
    [['WorkGroupConfiguration', 'AdditionalConfiguration'], ['{}']],
    [['WorkGroupConfiguration', 'ExecutionRole'], ['arn:aws:iam::123456789012:role/cdkpf-athena-probe']],
    [['WorkGroupConfiguration', 'CustomerContentEncryptionConfiguration'], [{ KmsKey: 'alias/aws/s3' }]],
    [['WorkGroupConfiguration', 'EngineConfiguration'], [{ MaxConcurrentDpus: 2 }, { MaxConcurrentDpus: 20 }, { MaxConcurrentDpus: 1 },
      { CoordinatorDpuSize: 1, DefaultExecutorDpuSize: 1, MaxConcurrentDpus: 4 }, { CoordinatorDpuSize: 2 }, { DefaultExecutorDpuSize: 0 },
      { SparkProperties: { 'spark.x': 'y' } }, { AdditionalConfigs: { NotebookId: 'n' } }, { Classifications: [{ Name: 'spark-defaults', Properties: { a: 'b' } }] }]],
    [['WorkGroupConfiguration', 'MonitoringConfiguration'], [
      { CloudWatchLoggingConfiguration: { Enabled: true } }, { CloudWatchLoggingConfiguration: { Enabled: true, LogGroup: '/aws/athena/x' } },
      { ManagedLoggingConfiguration: { Enabled: true } }, { CloudWatchLoggingConfiguration: { Enabled: false, LogTypes: { SPARK_DRIVER: ['STDOUT'] } } }]],
  ],
  catalog: [
    [['Description'], ['d', '', 'd'.repeat(1024), 'd'.repeat(1025)]],
    [['Tags'], [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:k', Value: 'v' }]]],
    [['Parameters', 'catalog-id'], ['123456789012']],
    [['Parameters', 'metadata-function'], [LAMBDA_ARN]],
    [['Parameters', 'record-function'], [LAMBDA_ARN]],
    [['Parameters', 'function'], [LAMBDA_ARN]],
    [['Parameters', 'sdk-version'], ['1.0']],
    [['Parameters', 'connection-type'], ['DYNAMODB']],
    [['Parameters', 'bogus'], ['x']],
  ],
};

const TYPE_PARAMS: Readonly<Record<string, Record<string, unknown>>> = {
  GLUE: { 'catalog-id': '123456789012' },
  HIVE: { 'metadata-function': LAMBDA_ARN },
  LAMBDA: { function: LAMBDA_ARN },
};

function* gAdds(kind: Kind, base: P): Gen {
  for (const [at, vals] of ADDS[kind] ?? []) {
    if (getAt(base, at) !== undefined) continue;
    for (const v of vals) yield ['add', setAt(base, at, v)];
  }
  if (kind === 'catalog') {
    // 種類と、その種類の最小のパラメータを一緒に替える（種類だけ替えると必須パラメータの欠けで落ちるだけになる）
    for (const [t, params] of Object.entries(TYPE_PARAMS)) {
      if (base.Type !== t) yield ['catalog-type', { ...clone(base), Type: t, Parameters: clone(params) }];
    }
    yield ['catalog-type', { ...clone(base), Type: base.Type, Parameters: {} }];
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [
  {
    id: 'athena-wg-engine-configuration-bounds',
    why: 'CreateWorkGroup refuses EngineConfiguration.MaxConcurrentDpus < 2 and DefaultExecutorDpuSize < 1, '
      + 'but a CloudFormation deploy of the same WorkGroup completes (the handler does not get the API to judge them)',
    evidence: 'direct CreateWorkGroup us-east-1 2026-12-17: MaxConcurrentDpus 1 -> "Member must have value greater than or equal to 2", '
      + 'DefaultExecutorDpuSize 0 -> "Member must have value greater than or equal to 1" (SQL and PySpark workgroups); '
      + 'bench 2026-12-17 us-east-1: PySpark WorkGroup with MaxConcurrentDpus 1, and with DefaultExecutorDpuSize 0 -> CREATE_COMPLETE',
    matches: (_apiInput, emu) => emu.outcome === 'rejected' && /configuration\.engineConfiguration\./.test(emu.errorMessage ?? ''),
  },
];

// ---------------------------------------------------------------- family

export const athena: ApiFamily = {
  name: 'athena',
  resourceTypes: ATHENA_TYPES,
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-athena-')).sort(),
  translationLoss: {},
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
      if (ft && ft.Type === pass.Resources[id].Type) for (const [kind, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [kind, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const g of [gOmission, gDuplicates, gValues]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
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
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => ATHENA_TYPES.includes(rs[x]?.Type)).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
