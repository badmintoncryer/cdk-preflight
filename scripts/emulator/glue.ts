/**
 * emulator-sweep の Glue ファミリー（データカタログ・ジョブ・クローラー・トリガーなど）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Glue リソースを API で作る（作る順もこの順）:
 *   AWS::Glue::SecurityConfiguration -> CreateSecurityConfiguration、GetSecurityConfiguration で往復
 *   AWS::Glue::Classifier            -> CreateClassifier、GetClassifier
 *   AWS::Glue::Connection            -> CreateConnection、GetConnection（HidePassword: false）
 *   AWS::Glue::Database              -> CreateDatabase、GetDatabase
 *   AWS::Glue::Table                 -> CreateTable、GetTable
 *   AWS::Glue::Partition             -> CreatePartition、GetPartition
 *   AWS::Glue::Registry              -> CreateRegistry、GetRegistry
 *   AWS::Glue::Schema                -> CreateSchema、GetSchema
 *   AWS::Glue::Workflow              -> CreateWorkflow、GetWorkflow
 *   AWS::Glue::Job                   -> CreateJob、GetJob
 *   AWS::Glue::Crawler               -> CreateCrawler、GetCrawler
 *   AWS::Glue::Trigger               -> CreateTrigger、GetTrigger
 *   AWS::Glue::CustomEntityType      -> CreateCustomEntityType、GetCustomEntityType
 *   AWS::Glue::DataQualityRuleset    -> CreateDataQualityRuleset、GetDataQualityRuleset
 *   AWS::Glue::MLTransform           -> CreateMLTransform、GetMLTransform
 *   AWS::Glue::Session               -> CreateSession、GetSession
 * 作ったものは逆順に消す。AWS::Glue::UserDefinedFunction はエミュレータ 1.0.1111 が CreateUserDefinedFunction を
 * 実装していない（`scaffolded but not implemented`、2026-12-11 に実測）ので MapperError。
 * 名前が無ければ CloudFormation と同じく生成する（`cdkpf-<論理 ID 小文字>-<乱数>`。データベースとテーブルの名前は
 * Glue が小文字にして保存するので、往復が崩れないよう小文字にする）。AWS::StackName / AWS::StackId は呼び出しごとの
 * 乱数で、テンプレートがそこから組み立てる名前（`${AWS::StackName}-t`、セッション ID）も呼び出しごとに変わる。
 *
 * 前提リソース:
 *   AWS::IAM::Role はエミュレータの IAM に作る（信頼ポリシー・インラインポリシー・管理ポリシーのまま、名前は生成）。
 *   エミュレータの CreateCrawler / CreateSession / CreateMLTransform はロールが在って glue.amazonaws.com を信頼して
 *   いるかを見る（`Service is unable to assume provided role`、2026-12-11 に実測）ので、bench の共有フィクスチャ
 *   `cdkpf-glue-probe`（bench/fixtures.template.json）も接続ごとに 1 度だけ作る。
 *   AWS::EC2::VPC / Subnet / SecurityGroup は作らずに形だけ正しい ID で代える（スタンドイン）。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-glue の Create*Request$ / Create*Input$ スキーマ）をたどって写す。
 * Glue の API は CloudFormation と同じ PascalCase で、違うのは RENAMES と、形の違う 5 か所（PRE_MAP: クローラーの
 * Schedule オブジェクト -> 文字列、MLTransform の InputRecordTables.GlueTables -> リスト、Registry / Schema / Session の
 * Tags リスト -> マップ）だけ（CloudFormation のレジストリスキーマと SDK のモデルを機械的に突き合わせて見つけた、
 * 2026-12-11）。CloudFormation の読み取り専用の項目と識別子だけの項目（Classifier / Connection の Name、Database の
 * DatabaseName、Table の Name、Partition の IdentifierPartitionInputValues など）は、作成の入力に無いので、
 * 入力の名前と食い違わない限り落とす。Schema の CheckpointVersion は別の呼び出し（UpdateSchema）なので MapperError。
 * それ以外でモデルに無い項目は MapperError。
 *
 * 参照: Ref / Fn::GetAtt / Fn::Sub / Fn::Join / Fn::Select / Fn::Split。AWS::AccountId はエミュレータのアカウント
 * （000000000000）。
 */
import { createHash, randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as glueSdk from '@aws-sdk/client-glue';
// eslint-disable-next-line import/no-extraneous-dependencies
import { GlueClient } from '@aws-sdk/client-glue';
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

const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';
const ROLE = 'AWS::IAM::Role';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
/** bench の共有フィクスチャ（bench/fixtures.template.json）。テンプレートが ARN で名指しする。 */
export const FIXTURE_ROLE = 'cdkpf-glue-probe';
const GLUE_TRUST = JSON.stringify({
  Version: '2012-10-17',
  Statement: [{ Effect: 'Allow', Principal: { Service: 'glue.amazonaws.com' }, Action: 'sts:AssumeRole' }],
});

/** 作る順。 */
export type Kind = 'secconf' | 'classifier' | 'connection' | 'database' | 'table' | 'partition' | 'registry' | 'schema'
| 'workflow' | 'job' | 'crawler' | 'trigger' | 'cet' | 'dqr' | 'ml' | 'session';
const KINDS: readonly Kind[] = ['secconf', 'classifier', 'connection', 'database', 'table', 'partition', 'registry', 'schema',
  'workflow', 'job', 'crawler', 'trigger', 'cet', 'dqr', 'ml', 'session'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  'AWS::Glue::SecurityConfiguration': 'secconf',
  'AWS::Glue::Classifier': 'classifier',
  'AWS::Glue::Connection': 'connection',
  'AWS::Glue::Database': 'database',
  'AWS::Glue::Table': 'table',
  'AWS::Glue::Partition': 'partition',
  'AWS::Glue::Registry': 'registry',
  'AWS::Glue::Schema': 'schema',
  'AWS::Glue::Workflow': 'workflow',
  'AWS::Glue::Job': 'job',
  'AWS::Glue::Crawler': 'crawler',
  'AWS::Glue::Trigger': 'trigger',
  'AWS::Glue::CustomEntityType': 'cet',
  'AWS::Glue::DataQualityRuleset': 'dqr',
  'AWS::Glue::MLTransform': 'ml',
  'AWS::Glue::Session': 'session',
};
const NOT_IMPLEMENTED: Readonly<Record<string, string>> = {
  'AWS::Glue::UserDefinedFunction': 'CreateUserDefinedFunction is not implemented in emulator 1.0.1111',
  'AWS::Glue::DevEndpoint': 'CreateDevEndpoint is not implemented in emulator 1.0.1111',
};

/** Ref が名前でなく作成後の ARN / ID を返す種類。 */
const REF_IS_ID: ReadonlySet<Kind> = new Set(['registry', 'schema', 'ml', 'session', 'partition']);
/** Fn::GetAtt で読める属性（作成後の値）。 */
const GETATT: Readonly<Partial<Record<Kind, readonly string[]>>> = {
  registry: ['Arn'], schema: ['Arn'], session: ['Arn'], ml: ['TransformId'],
};

export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
const TOKEN_RE = /\$\{cdkpf:arn:([^}]+)\}/g;
/** CloudFormation が生成する名前の代わり（API 入力は決定的に、call で乱数に替える）。 */
export const nameToken = (id: string) => `cdkpf-${id}-NAME`;
/** AWS::StackName / AWS::StackId の乱数部分の代わり（call で替える）。 */
export const STACK_NAME = 'cdkpfstk';
export const STACK_UUID = 'cdkpfuid';
const STACK_ID = `arn:aws:cloudformation:${REGION}:${EMULATOR_ACCOUNT}:stack/${STACK_NAME}/${STACK_UUID}-0000-4000-8000-000000000000`;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': STACK_NAME,
  'AWS::StackId': STACK_ID,
};

const hexOf = (id: string, n: number) => createHash('sha1').update(id).digest('hex').slice(0, n);
export function standIn(type: string, id: string, attr?: string): string | undefined {
  switch (type) {
    case VPC: return attr === undefined || attr === 'VpcId' ? `vpc-${hexOf(id, 17)}` : undefined;
    case SUBNET:
      if (attr === 'AvailabilityZone') return `${REGION}a`;
      return attr === undefined || attr === 'SubnetId' ? `subnet-${hexOf(id, 17)}` : undefined;
    case SG: return attr === undefined || attr === 'GroupId' ? `sg-${hexOf(id, 17)}` : undefined;
    default: return undefined;
  }
}

/** 種類ごとの名前の場所（テンプレートのプロパティ上）。分類子は書かれている子の Name。 */
function namePath(kind: Kind, props: Record<string, any>): string[] | undefined {
  switch (kind) {
    case 'classifier': {
      const sub = ['CsvClassifier', 'GrokClassifier', 'JsonClassifier', 'XMLClassifier'].find((k) => isObj(props[k]));
      return sub === undefined ? undefined : [sub, 'Name'];
    }
    case 'connection': return ['ConnectionInput', 'Name'];
    case 'database': return ['DatabaseInput', 'Name'];
    case 'table': return ['TableInput', 'Name'];
    case 'partition': return undefined;
    case 'session': return ['Id'];
    default: return ['Name'];
  }
}

class Resolver {
  private readonly names = new Map<string, string>();
  private readonly busy = new Set<string>();
  constructor(private readonly resources: Record<string, any>) {}

  /** テンプレートのリソースの名前（書かれていれば解決した値、無ければ生成名のトークン）。 */
  nameOf(id: string): string {
    const cached = this.names.get(id);
    if (cached !== undefined) return cached;
    if (this.busy.has(id)) throw new MapperError(`${id}: circular name reference`);
    this.busy.add(id);
    const r = this.resources[id];
    const kind = KIND_OF[r?.Type];
    const props = isObj(r?.Properties) ? r.Properties : {};
    let raw: unknown;
    if (kind !== undefined) {
      const p = namePath(kind, props);
      raw = p === undefined ? undefined : p.reduce<any>((o, k) => (isObj(o) ? o[k] : undefined), props);
      if (raw === undefined && kind === 'database') raw = props.DatabaseName;
      if (raw === undefined && kind === 'table') raw = props.Name;
    }
    const v = raw === undefined ? nameToken(id) : this.resolve(raw, `${id}.name`);
    if (typeof v !== 'string') throw new MapperError(`${id}: name is not a string`);
    this.busy.delete(id);
    this.names.set(id, v);
    return v;
  }

  private ref(id: string, attr?: string): string | undefined {
    const t = this.resources[id]?.Type;
    if (t === undefined) return undefined;
    if (t === ROLE) {
      if (attr === undefined) return nameToken(id);
      return attr === 'Arn' ? arnToken(id) : undefined;
    }
    const kind = KIND_OF[t];
    if (kind !== undefined) {
      if (attr === undefined) return REF_IS_ID.has(kind) ? arnToken(id) : this.nameOf(id);
      return GETATT[kind]?.includes(attr) ? arnToken(id) : undefined;
    }
    return standIn(t, id, attr);
  }

  resolve(v: unknown, where: string): unknown {
    if (Array.isArray(v)) return v.map((x, i) => this.resolve(x, `${where}[${i}]`));
    if (!isObj(v)) return v;
    const keys = Object.keys(v);
    const one = keys.length === 1 ? keys[0] : undefined;
    if (one === 'Ref') {
      if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
      const r = typeof v.Ref === 'string' ? this.ref(v.Ref) : undefined;
      if (r !== undefined) return r;
      throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
    }
    if (one === 'Fn::GetAtt') {
      const ga = v['Fn::GetAtt'];
      const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
      const r = typeof id === 'string' && typeof attr === 'string' ? this.ref(id, attr) : undefined;
      if (r !== undefined) return r;
      throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
    }
    if (one === 'Fn::Sub') {
      const s = v['Fn::Sub'];
      let text: unknown = s;
      let vars: Record<string, unknown> = {};
      if (Array.isArray(s)) {
        if (s.length !== 2 || !isObj(s[1])) throw new MapperError(`${where}: malformed Fn::Sub`);
        text = s[0];
        vars = Object.fromEntries(Object.entries(s[1]).map(([k, x]) => [k, this.resolve(x, `${where}.Fn::Sub.${k}`)]));
      }
      if (typeof text !== 'string') throw new MapperError(`${where}: malformed Fn::Sub`);
      return text.replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
        if (vars[name] !== undefined) {
          if (typeof vars[name] !== 'string') throw new MapperError(`${where}: Fn::Sub variable ${name} is not a string`);
          return vars[name] as string;
        }
        if (PSEUDO[name] !== undefined) return PSEUDO[name];
        const [id, attr] = name.split('.');
        const r = this.ref(id, attr);
        if (r !== undefined) return r;
        throw new MapperError(`${where}: Fn::Sub variable \${${name}} cannot be resolved`);
      });
    }
    if (one === 'Fn::Join') {
      const j = v['Fn::Join'];
      if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
      const parts = this.resolve(j[1], `${where}.Fn::Join`);
      if (!Array.isArray(parts)) throw new MapperError(`${where}: Fn::Join of a non-list`);
      return parts.map((p, i) => { if (typeof p !== 'string') throw new MapperError(`${where}.Fn::Join[${i}]: not a string`); return p; }).join(j[0]);
    }
    if (one === 'Fn::Split') {
      const sp = v['Fn::Split'];
      if (!Array.isArray(sp) || sp.length !== 2 || typeof sp[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Split`);
      const s = this.resolve(sp[1], `${where}.Fn::Split`);
      if (typeof s !== 'string') throw new MapperError(`${where}: Fn::Split of a non-string`);
      return s.split(sp[0]);
    }
    if (one === 'Fn::Select') {
      const sel = v['Fn::Select'];
      if (!Array.isArray(sel) || sel.length !== 2) throw new MapperError(`${where}: malformed Fn::Select`);
      const list = this.resolve(sel[1], `${where}.Fn::Select`);
      const i = Number(sel[0]);
      if (!Array.isArray(list) || !Number.isInteger(i) || i < 0 || i >= list.length) throw new MapperError(`${where}: Fn::Select out of range`);
      return list[i];
    }
    if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
    const out: Record<string, unknown> = {};
    for (const k of keys) out[k] = this.resolve(v[k], `${where}.${k}`);
    return out;
  }
}

/** テスト用: 単独の値を解決する。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  return new Resolver(resources).resolve(v, where);
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

/**
 * CloudFormation の名前が API の名前と違う項目（SDK の構造体名 -> CloudFormation の名前 -> API の名前）。
 * CloudFormation のレジストリスキーマ（aws-glue-*）と SDK のモデルを機械的に突き合わせて見つけたもの（2026-12-11）。
 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  DynamoDBTarget: { ScanAll: 'scanAll', ScanRate: 'scanRate' },
  CreateCsvClassifierRequest: { ContainsCustomDatatype: 'CustomDatatypes' },
  EncryptionConfiguration: { S3Encryptions: 'S3Encryption' },
  TransformEncryption: { MLUserDataEncryption: 'MlUserDataEncryption' },
  MLUserDataEncryption: { MLUserDataEncryptionMode: 'MlUserDataEncryptionMode' },
  IcebergInput: { IcebergTableInput: 'CreateIcebergTableInput' },
  CreateSchemaInput: { Name: 'SchemaName', Registry: 'RegistryId' },
  RegistryId: { Name: 'RegistryName', Arn: 'RegistryArn' },
  CreateRegistryInput: { Name: 'RegistryName' },
  CreateMLTransformRequest: { TransformParameters: 'Parameters' },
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
    if (s === 4 || s === 5) {
      const d = typeof v === 'string' || typeof v === 'number' ? new Date(v) : undefined;
      if (d === undefined || Number.isNaN(d.getTime())) throw new MapperError(`${where}: not a timestamp: ${JSON.stringify(v)}`);
      return d;
    }
    if (s === 15) return v;
    throw new MapperError(`${where}: unsupported schema type ${s}`);
  }
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const renames = RENAMES[s[2]] ?? {};
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const api = renames[k] ?? k;
      const i = names.indexOf(api);
      if (i < 0 || (renames[k] === undefined && Object.values(renames).includes(api))) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      if (api in out) throw new MapperError(`${where}: ${k} given twice`);
      out[api] = toShape(x, types[i], `${where}.${k}`);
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
  secconf: (glueSdk as any)['CreateSecurityConfigurationRequest$'],
  classifier: (glueSdk as any)['CreateClassifierRequest$'],
  connection: (glueSdk as any)['CreateConnectionRequest$'],
  database: (glueSdk as any)['CreateDatabaseRequest$'],
  table: (glueSdk as any)['CreateTableRequest$'],
  partition: (glueSdk as any)['CreatePartitionRequest$'],
  registry: (glueSdk as any)['CreateRegistryInput$'],
  schema: (glueSdk as any)['CreateSchemaInput$'],
  workflow: (glueSdk as any)['CreateWorkflowRequest$'],
  job: (glueSdk as any)['CreateJobRequest$'],
  crawler: (glueSdk as any)['CreateCrawlerRequest$'],
  trigger: (glueSdk as any)['CreateTriggerRequest$'],
  cet: (glueSdk as any)['CreateCustomEntityTypeRequest$'],
  dqr: (glueSdk as any)['CreateDataQualityRulesetRequest$'],
  ml: (glueSdk as any)['CreateMLTransformRequest$'],
  session: (glueSdk as any)['CreateSessionRequest$'],
};

/** CloudFormation の Tags リスト（{Key, Value}）を API のマップに。 */
function tagsToMap(v: unknown, where: string): Record<string, unknown> {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  const out: Record<string, unknown> = {};
  for (const [i, t] of v.entries()) {
    if (!isObj(t) || typeof t.Key !== 'string' || Object.keys(t).some((k) => k !== 'Key' && k !== 'Value')) throw new MapperError(`${where}[${i}]: malformed tag`);
    out[t.Key] = t.Value;
  }
  return out;
}

/**
 * 形の違いを SDK の写像の前に直す（呼ぶ側が渡す props は解決済みのコピー）。CloudFormation にしか無い読み取り専用・
 * 識別子だけの項目を落とす。
 */
function preMap(kind: Kind, p: Record<string, any>, where: string, name: string | undefined): Record<string, any> {
  const dropIdentifier = (k: string, inner: string[]) => {
    if (!(k in p)) return;
    const innerV = inner.reduce<any>((o, x) => (isObj(o) ? o[x] : undefined), p);
    if (innerV !== undefined && innerV !== p[k]) throw new MapperError(`${where}.${k}: ${JSON.stringify(p[k])} differs from ${inner.join('.')}`);
    delete p[k];
  };
  switch (kind) {
    case 'crawler':
      if (p.Schedule !== undefined) {
        if (!isObj(p.Schedule) || Object.keys(p.Schedule).some((k) => k !== 'ScheduleExpression')) throw new MapperError(`unhandled fields in ${where}.Schedule`);
        if (p.Schedule.ScheduleExpression === undefined) delete p.Schedule;
        else p.Schedule = p.Schedule.ScheduleExpression;
      }
      break;
    case 'ml':
      if (p.InputRecordTables !== undefined) {
        const t = p.InputRecordTables;
        if (!isObj(t) || Object.keys(t).some((k) => k !== 'GlueTables')) throw new MapperError(`unhandled fields in ${where}.InputRecordTables`);
        p.InputRecordTables = t.GlueTables ?? [];
      }
      break;
    case 'registry':
    case 'schema':
    case 'session':
      if (p.Tags !== undefined) p.Tags = tagsToMap(p.Tags, `${where}.Tags`);
      break;
    case 'classifier':
    case 'connection':
      if ('Name' in p) {
        // 読み取り専用。書かれていても作成の入力には無い
        if (p.Name !== name) throw new MapperError(`${where}.Name: read-only property differs from the name`);
        delete p.Name;
      }
      break;
    case 'database': dropIdentifier('DatabaseName', ['DatabaseInput', 'Name']); break;
    case 'table': dropIdentifier('Name', ['TableInput', 'Name']); break;
    case 'partition': delete p.IdentifierPartitionInputValues; break;
    default: break;
  }
  if (kind === 'schema') {
    if ('CheckpointVersion' in p) throw new MapperError(`${where}.CheckpointVersion: set by UpdateSchema, a separate call`);
    delete p.Arn; delete p.InitialSchemaVersionId;
  }
  if (kind === 'registry') delete p.Arn;
  if (kind === 'ml') delete p.TransformId;
  if (kind === 'session') { delete p.Arn; delete p.CreatedOn; delete p.Status; delete p.Progress; }
  return p;
}

// ---------------------------------------------------------------- mapper

export interface ResourceCall { readonly logicalId: string; readonly kind: Kind; readonly input: Record<string, unknown> }

export interface RoleCall {
  readonly logicalId: string;
  readonly trust: string;
  readonly policies: { readonly name: string; readonly document: string }[];
  readonly managed: string[];
}

export interface GlueApiInput {
  /** テンプレートの IAM ロール（先に作る）。 */
  readonly roles: RoleCall[];
  /** 作る順（種類の順、同じ種類の中は論理 ID 順）。 */
  readonly calls: ResourceCall[];
}

/** API 入力の中の名前の場所（無ければ生成名を入れる）。 */
function apiNamePath(kind: Kind, input: Record<string, any>): string[] | undefined {
  switch (kind) {
    case 'classifier': {
      const sub = ['CsvClassifier', 'GrokClassifier', 'JsonClassifier', 'XMLClassifier'].find((k) => isObj(input[k]));
      return sub === undefined ? undefined : [sub, 'Name'];
    }
    case 'connection': return ['ConnectionInput', 'Name'];
    case 'database': return ['DatabaseInput', 'Name'];
    case 'table': return ['TableInput', 'Name'];
    case 'registry': return ['RegistryName'];
    case 'schema': return ['SchemaName'];
    case 'partition': return undefined;
    case 'session': return ['Id'];
    default: return ['Name'];
  }
}

function mapWith(res: Resolver, type: string, props: unknown, logicalId: string): ResourceCall {
  if (NOT_IMPLEMENTED[type] !== undefined) throw new MapperError(`${logicalId}: ${NOT_IMPLEMENTED[type]}`);
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const p0 = props === undefined ? {} : props;
  if (!isObj(p0)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const name = namePath(kind, p0) === undefined ? undefined : res.nameOf(logicalId);
  const resolved = res.resolve(p0, `${logicalId}.Properties`) as Record<string, any>;
  const p = preMap(kind, resolved, `${logicalId}.Properties`, name);
  const input = toShape(p, SCHEMA[kind], `${logicalId}.Properties`) as Record<string, any>;
  const np = apiNamePath(kind, input);
  if (np !== undefined && name !== undefined) {
    let o: any = input;
    for (const k of np.slice(0, -1)) {
      if (!isObj(o[k])) throw new MapperError(`${logicalId}: ${np.join('.')} has no parent object`);
      o = o[k];
    }
    if (o[np[np.length - 1]] === undefined) o[np[np.length - 1]] = name;
  }
  return { logicalId, kind, input };
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const rs = { [logicalId]: { Type: type, Properties: props }, ...resources };
  return mapWith(new Resolver(rs), type, props, logicalId);
}

const json = (v: unknown, where: string): string => {
  if (typeof v === 'string') return v;
  if (!isObj(v)) throw new MapperError(`${where}: not a policy document`);
  return JSON.stringify(v);
};

function mapRole(res: Resolver, props: unknown, logicalId: string): RoleCall {
  const p = res.resolve(props ?? {}, `${logicalId}.Properties`);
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

export function toApiInput(template: any): GlueApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Record<string, any> = template.Resources;
  const res = new Resolver(resources);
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
    if (type === ROLE) { roles.push(mapRole(res, r.Properties, id)); continue; }
    calls.push(mapWith(res, type, r.Properties, id));
  }
  if (!calls.length) throw new MapperError('no AWS::Glue resource');
  calls.sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  return { roles, calls };
}

/** トークンを実際の値に置き換える（Date は ISO 文字列を経て戻す）。 */
export function replaceTokens<T>(v: T, arns: Record<string, string>, names: Record<string, string>): T {
  let s = JSON.stringify(v).replace(TOKEN_RE, (m, id: string) => {
    const x = arns[id];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return x;
  });
  for (const [k, x] of Object.entries(names)) s = s.split(k).join(x);
  return JSON.parse(s, (_k, x) => (typeof x === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/.test(x) ? new Date(x) : x));
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly glue: GlueClient; readonly iam: IAMClient; fixture?: Promise<void> }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const glue = new GlueClient(clientConfig(conn));
    localOnly(glue, host);
    const iam = new IAMClient(clientConfig(conn));
    localOnly(iam, host);
    c = { glue, iam };
    clientCache.set(conn, c);
  }
  return c;
}

function ensureFixtureRole(c: Clients): Promise<void> {
  if (!c.fixture) {
    c.fixture = (async () => {
      try {
        await c.iam.send(new GetRoleCommand({ RoleName: FIXTURE_ROLE }));
      } catch {
        await c.iam.send(new CreateRoleCommand({ RoleName: FIXTURE_ROLE, AssumeRolePolicyDocument: GLUE_TRUST }));
      }
    })();
    c.fixture.catch(() => { c.fixture = undefined; });
  }
  return c.fixture;
}

/** ロールの ARN でも名前でも、パスを除いた名前に。 */
const roleNameOf = (r: string): string => r.replace(/^arn:[^:]+:iam::\d*:role\/(.*\/)?/, '');

const strip = (v: unknown): unknown => {
  if (Array.isArray(v)) return v.map(strip);
  if (!isObj(v)) return v;
  const o: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) if (!(Array.isArray(x) && x.length === 0)) o[k] = strip(x);
  return o;
};

/**
 * 往復比較用の、送った入力のうち Get で同じ形に戻るはずの部分。Tags は Get に戻らない（GetTags が別）、
 * 書き込み専用の項目（Connection の AuthenticationConfiguration など、CloudFormation スキーマの writeOnlyProperties）
 * は比べない。空のリストも比べない。
 */
export function roundTripView(kind: Kind, input: Record<string, any>): Record<string, unknown> {
  const i = clone(input) as Record<string, any>;
  delete i.Tags;
  delete i.CatalogId;
  let v: Record<string, any>;
  switch (kind) {
    case 'connection': {
      v = { ...i.ConnectionInput };
      delete v.AuthenticationConfiguration; delete v.ValidateCredentials; delete v.ValidateForComputeEnvironments;
      break;
    }
    case 'database': v = { ...i.DatabaseInput }; break;
    case 'table': v = { ...i.TableInput }; delete v.ViewDefinition; break;
    case 'partition': v = { ...i.PartitionInput }; break;
    case 'crawler':
      v = { ...i };
      if (v.Schedule !== undefined) v.Schedule = { ScheduleExpression: v.Schedule };
      // GetCrawler は Role をロール名で返す（ARN を送っても。エミュレータで実測）
      if (typeof v.Role === 'string') v.Role = roleNameOf(v.Role);
      break;
    case 'trigger': v = { ...i }; delete v.StartOnCreation; break;
    case 'schema': v = { SchemaName: i.SchemaName, DataFormat: i.DataFormat, Compatibility: i.Compatibility, Description: i.Description }; break;
    case 'registry': v = { RegistryName: i.RegistryName, Description: i.Description }; break;
    case 'dqr': v = { ...i }; delete v.ClientToken; break;
    case 'session': v = { ...i }; delete v.RequestOrigin; delete v.Timeout; break;
    default: v = i;
  }
  return strip(canonicalJson(v)) as Record<string, unknown>;
}

/** Glue の名前付きコマンド（SDK の Command クラスを名前で引く）。 */
function cmd(name: string, input: unknown): any {
  const C = (glueSdk as any)[`${name}Command`];
  if (typeof C !== 'function') throw new Error(`no ${name}Command in @aws-sdk/client-glue`);
  return new C(input);
}

const CREATE: Readonly<Record<Kind, string>> = {
  secconf: 'CreateSecurityConfiguration', classifier: 'CreateClassifier', connection: 'CreateConnection', database: 'CreateDatabase',
  table: 'CreateTable', partition: 'CreatePartition', registry: 'CreateRegistry', schema: 'CreateSchema', workflow: 'CreateWorkflow',
  job: 'CreateJob', crawler: 'CreateCrawler', trigger: 'CreateTrigger', cet: 'CreateCustomEntityType', dqr: 'CreateDataQualityRuleset',
  ml: 'CreateMLTransform', session: 'CreateSession',
};

interface Created { readonly kind: Kind; readonly logicalId: string; readonly input: Record<string, any>; readonly id: string }

/** 作ったものの識別子（Ref / GetAtt のトークンの値にもなる）。 */
function idOf(kind: Kind, input: Record<string, any>, out: any): string {
  switch (kind) {
    case 'registry': return String(out.RegistryArn);
    case 'schema': return String(out.SchemaArn);
    case 'ml': return String(out.TransformId);
    case 'session': return `arn:aws:glue:${REGION}:${EMULATOR_ACCOUNT}:session/${input.Id}`;
    case 'partition': return [input.DatabaseName, input.TableName, ...(input.PartitionInput?.Values ?? [])].join('|');
    default: return '';
  }
}

function nameIn(kind: Kind, input: Record<string, any>): string {
  const p = apiNamePath(kind, input);
  return p === undefined ? '' : String(p.reduce<any>((o, k) => (isObj(o) ? o[k] : undefined), input) ?? '');
}

async function describe(client: GlueClient, x: Created): Promise<any> {
  const c = { send: (command: any): Promise<any> => client.send(command) };
  const n = nameIn(x.kind, x.input);
  const i = x.input;
  switch (x.kind) {
    case 'secconf': return (await c.send(cmd('GetSecurityConfiguration', { Name: n }))).SecurityConfiguration;
    case 'classifier': {
      const got = (await c.send(cmd('GetClassifier', { Name: n }))).Classifier ?? {};
      return got;
    }
    case 'connection': return (await c.send(cmd('GetConnection', { Name: n, CatalogId: i.CatalogId, HidePassword: false }))).Connection;
    case 'database': return (await c.send(cmd('GetDatabase', { Name: n, CatalogId: i.CatalogId }))).Database;
    case 'table': return (await c.send(cmd('GetTable', { Name: n, DatabaseName: i.DatabaseName, CatalogId: i.CatalogId }))).Table;
    case 'partition': return (await c.send(cmd('GetPartition', {
      DatabaseName: i.DatabaseName, TableName: i.TableName, CatalogId: i.CatalogId, PartitionValues: i.PartitionInput?.Values ?? [],
    }))).Partition;
    case 'registry': return c.send(cmd('GetRegistry', { RegistryId: { RegistryArn: x.id } }));
    case 'schema': return c.send(cmd('GetSchema', { SchemaId: { SchemaArn: x.id } }));
    case 'workflow': return (await c.send(cmd('GetWorkflow', { Name: n }))).Workflow;
    case 'job': return (await c.send(cmd('GetJob', { JobName: n }))).Job;
    case 'crawler': return (await c.send(cmd('GetCrawler', { Name: n }))).Crawler;
    case 'trigger': return (await c.send(cmd('GetTrigger', { Name: n }))).Trigger;
    case 'cet': return c.send(cmd('GetCustomEntityType', { Name: n }));
    case 'dqr': return c.send(cmd('GetDataQualityRuleset', { Name: n }));
    case 'ml': return c.send(cmd('GetMLTransform', { TransformId: x.id }));
    default: return (await c.send(cmd('GetSession', { Id: n }))).Session;
  }
}

/** Get の答えを送った入力と同じ形に寄せる（分類子は子の構造体を、ML 変換は Parameters などを入力の名前で）。 */
export function returnedView(kind: Kind, got: any): any {
  const g = clone(got ?? {});
  if (kind === 'crawler' && typeof g.Role === 'string') g.Role = roleNameOf(g.Role);
  if (kind === 'classifier') {
    for (const k of ['CsvClassifier', 'GrokClassifier', 'JsonClassifier', 'XMLClassifier']) {
      if (isObj(g[k])) { delete g[k].CreationTime; delete g[k].LastUpdated; delete g[k].Version; }
    }
  }
  return canonicalJson(g);
}

async function remove(client: GlueClient, x: Created): Promise<void> {
  const c = { send: (command: any): Promise<any> => client.send(command) };
  const n = nameIn(x.kind, x.input);
  const i = x.input;
  switch (x.kind) {
    case 'secconf': await c.send(cmd('DeleteSecurityConfiguration', { Name: n })); break;
    case 'classifier': await c.send(cmd('DeleteClassifier', { Name: n })); break;
    case 'connection': await c.send(cmd('DeleteConnection', { ConnectionName: n, CatalogId: i.CatalogId })); break;
    case 'database': await c.send(cmd('DeleteDatabase', { Name: n, CatalogId: i.CatalogId })); break;
    case 'table': await c.send(cmd('DeleteTable', { Name: n, DatabaseName: i.DatabaseName, CatalogId: i.CatalogId })); break;
    case 'partition': await c.send(cmd('DeletePartition', {
      DatabaseName: i.DatabaseName, TableName: i.TableName, CatalogId: i.CatalogId, PartitionValues: i.PartitionInput?.Values ?? [],
    })); break;
    case 'registry': await c.send(cmd('DeleteRegistry', { RegistryId: { RegistryArn: x.id } })); break;
    case 'schema': await c.send(cmd('DeleteSchema', { SchemaId: { SchemaArn: x.id } })); break;
    case 'workflow': await c.send(cmd('DeleteWorkflow', { Name: n })); break;
    case 'job': await c.send(cmd('DeleteJob', { JobName: n })); break;
    case 'crawler': await c.send(cmd('DeleteCrawler', { Name: n })); break;
    case 'trigger': await c.send(cmd('DeleteTrigger', { Name: n })); break;
    case 'cet': await c.send(cmd('DeleteCustomEntityType', { Name: n })); break;
    case 'dqr': await c.send(cmd('DeleteDataQualityRuleset', { Name: n })); break;
    case 'ml': await c.send(cmd('DeleteMLTransform', { TransformId: x.id })); break;
    default:
      await c.send(cmd('StopSession', { Id: n })).catch(() => undefined);
      await c.send(cmd('DeleteSession', { Id: n }));
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: GlueApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const cs = clients(conn);
  const c = cs.glue;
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
  const names: Record<string, string> = { [STACK_NAME]: `cdkpf${hex}`, [STACK_UUID]: randomBytes(4).toString('hex') };
  for (const r of [...input.roles, ...input.calls]) names[nameToken(r.logicalId)] = `cdkpf-${r.logicalId.toLowerCase()}-${hex}`;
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
    const created: Created[] = [];
    let scratchRegistry: string | undefined;
    for (const r of input.calls) {
      let send: Record<string, any>;
      try {
        send = replaceTokens(r.input, arns, names);
      } catch (e) {
        return fail('tokens', e);
      }
      if (r.kind === 'schema' && send.RegistryId === undefined) {
        // エミュレータ 1.0.1111 は DeleteSchema を実装していない（NotImplemented、2026-12-11 に実測）。既定の
        // default-registry に作ると名前が残って次の呼び出しが AlreadyExists になるので、呼び出しごとのレジストリに作る
        if (scratchRegistry === undefined) {
          const regName = `cdkpf-reg-${hex}`;
          try {
            await c.send(cmd('CreateRegistry', { RegistryName: regName }));
          } catch (e) {
            return fail('scratch registry', e);
          }
          cleanup.push(() => c.send(cmd('DeleteRegistry', { RegistryId: { RegistryName: regName } })));
          scratchRegistry = regName;
        }
        send = { ...send, RegistryId: { RegistryName: scratchRegistry } };
      }
      let out: any;
      try {
        out = await c.send(cmd(CREATE[r.kind], send));
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      const x: Created = { kind: r.kind, logicalId: r.logicalId, input: send, id: idOf(r.kind, send, out) };
      cleanup.push(() => remove(c, x));
      if (x.id) arns[r.logicalId] = x.id;
      created.push(x);
    }
    const mismatches: string[] = [];
    for (const x of created) {
      let got: any;
      try {
        got = await describe(c, x);
      } catch (e) {
        return fail(`get ${x.kind} ${x.logicalId}`, e);
      }
      mismatches.push(...subsetMismatches(roundTripView(x.kind, x.input), returnedView(x.kind, got), `${x.logicalId}.`));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

const glueIds = (template: any): string[] => {
  const rs: Record<string, any> = template?.Resources ?? {};
  return Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined || NOT_IMPLEMENTED[rs[x]?.Type] !== undefined);
};

/**
 * 変異の対象にするリソース: pass と fail でプロパティが違う Glue リソース（論理 ID 順で最初）、無ければ `Main`、
 * それも無ければ論理 ID 順で最初の Glue リソース。
 */
export function targetOf(template: any, other?: any): string {
  const ids = glueIds(template);
  if (!ids.length) throw new MapperError('no AWS::Glue resource');
  if (other !== undefined) {
    const o: Record<string, any> = other?.Resources ?? {};
    const d = ids.find((id) => o[id]?.Type === template.Resources[id].Type
      && JSON.stringify(o[id]?.Properties) !== JSON.stringify(template.Resources[id].Properties));
    if (d !== undefined) return d;
  }
  return ids.includes('Main') ? 'Main' : ids[0];
}

export function propsOf(template: any, id: string): Record<string, any> {
  const p = template.Resources[id].Properties;
  return isObj(p) ? p : {};
}

export function withProps(template: any, id: string, props: Record<string, any>): any {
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

/** 葉の値の代表（キー名ごと）。列挙は兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  WorkerType: ['Standard', 'G.025X', 'G.1X', 'G.2X', 'G.4X', 'G.8X', 'G.12X', 'G.16X', 'R.1X', 'R.2X', 'Z.2X', 'g.1x'],
  GlueVersion: ['0.9', '1.0', '2.0', '3.0', '4.0', '5.0', '6.0', '7.0', '4'],
  ExecutionClass: ['STANDARD', 'FLEX', 'flex'],
  JobMode: ['SCRIPT', 'VISUAL', 'NOTEBOOK', 'script'],
  PythonVersion: ['2', '3', '3.9', '3.11'],
  Runtime: ['Ray2.4', 'Ray2.3', 'ray2.4'],
  Logical: ['AND', 'ANY', 'and'],
  LogicalOperator: ['EQUALS', 'equals'],
  State: ['SUCCEEDED', 'STOPPED', 'FAILED', 'TIMEOUT', 'RUNNING', 'ERROR', 'succeeded'],
  CrawlState: ['SUCCEEDED', 'FAILED', 'CANCELLED', 'RUNNING', 'CANCELLING', 'ERROR', 'succeeded'],
  ConnectionType: ['JDBC', 'MONGODB', 'KAFKA', 'NETWORK', 'MARKETPLACE', 'CUSTOM', 'SNOWFLAKE', 'DYNAMODB', 'OPENSEARCH', 'jdbc'],
  DataFormat: ['AVRO', 'JSON', 'PROTOBUF', 'avro'],
  Compatibility: ['NONE', 'DISABLED', 'BACKWARD', 'BACKWARD_ALL', 'FORWARD', 'FORWARD_ALL', 'FULL', 'FULL_ALL', 'backward'],
  RecrawlBehavior: ['CRAWL_EVERYTHING', 'CRAWL_NEW_FOLDERS_ONLY', 'CRAWL_EVENT_MODE', 'crawl_everything'],
  UpdateBehavior: ['LOG', 'UPDATE_IN_DATABASE', 'log'],
  DeleteBehavior: ['LOG', 'DELETE_FROM_DATABASE', 'DEPRECATE_IN_DATABASE', 'log'],
  QuoteSymbol: ['"', "'", '', '""'],
  Delimiter: [',', ';', '\t', '', ',,'],
  ContainsHeader: ['UNKNOWN', 'PRESENT', 'ABSENT', 'present'],
  MetadataOperation: ['CREATE', 'create'],
  TableType: ['EXTERNAL_TABLE', 'VIRTUAL_VIEW', 'GOVERNED', 'external_table'],
  TransformType: ['FIND_MATCHES', 'find_matches'],
  S3EncryptionMode: ['DISABLED', 'SSE-KMS', 'SSE-S3', 'sse-kms'],
  CloudWatchEncryptionMode: ['DISABLED', 'SSE-KMS', 'sse-kms'],
  JobBookmarksEncryptionMode: ['DISABLED', 'CSE-KMS', 'cse-kms'],
  MLUserDataEncryptionMode: ['DISABLED', 'SSE-KMS', 'sse-kms'],
  OwnerType: ['USER', 'ROLE', 'GROUP', 'user'],
  Name: ['glueetl', 'gluestreaming', 'pythonshell', 'glueray', 'GLUEETL'],
};
/** Trigger の Type（Trigger の直下だけ）。 */
const TRIGGER_TYPES = ['SCHEDULED', 'CONDITIONAL', 'ON_DEMAND', 'EVENT', 'scheduled'];
/** 数値の項目ごとの境界（ドキュメントの範囲の両側）。 */
const BOUNDS: Record<string, number[]> = {
  Timeout: [0, 1, 2880, 2881, 10080, 10081],
  IdleTimeout: [0, 1],
  NumberOfWorkers: [0, 1, 2, 299, 300],
  MaxCapacity: [0.0625, 0.5, 1, 2, 100],
  AllocatedCapacity: [0, 1, 2, 100],
  MaxRetries: [-1, 0, 10, 11],
  MaxConcurrentRuns: [-1, 0, 1],
  ScanRate: [0.09, 0.1, 1.5, 1.6],
  BatchSize: [0, 1, 100, 101],
  BatchWindow: [0, 1, 900, 901],
  NotifyDelayAfter: [0, 1],
};

function numberSamples(v: number, key: string): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, ...(BOUNDS[key] ?? [])])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P, type: string): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'number') for (const n of numberSamples(v, key)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'string' && /^\d+$/.test(v)) for (const n of numberSamples(Number(v), key)) yield ['number', setAt(base, at, String(n))];
    const parentKey = at.length > 1 ? at[at.length - 2] : '';
    let enums: unknown[] | undefined;
    if (key === 'Type' && at.length === 1 && type === 'AWS::Glue::Trigger') enums = TRIGGER_TYPES;
    else if (key === 'Name' && parentKey !== 'Command') enums = undefined;
    else enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums) yield ['empty-string', setAt(base, at, '')];
  }
}

/** 真偽値の項目を足す（書かれていない側）。 */
const FLAGS: Record<string, [Path, unknown[]][]> = {
  'AWS::Glue::Trigger': [[['StartOnCreation'], [true]]],
  'AWS::Glue::Job': [[['JobRunQueuingEnabled'], [true]], [['ExecutionClass'], ['FLEX']], [['MaintenanceWindow'], ['SUN:10']]],
};

function* gFlags(base: P, type: string): Gen {
  for (const [at, vals] of FLAGS[type] ?? []) {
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

const NAMES = ['a', 'a'.repeat(255), 'a'.repeat(256), 'a b', 'a.b', 'A_b-9', '-a', ''];

/** 名前の文字種と長さの両側（名前を直接書く種類だけ）。 */
function* gNames(base: P, type: string): Gen {
  const kind = KIND_OF[type];
  if (kind === undefined || !['job', 'crawler', 'trigger', 'workflow', 'cet', 'dqr', 'ml', 'registry', 'schema', 'secconf'].includes(kind)) return;
  for (const n of NAMES) yield ['name', { ...clone(base), Name: n }];
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const glue: ApiFamily = {
  name: 'glue',
  resourceTypes: [...Object.keys(KIND_OF), ...Object.keys(NOT_IMPLEMENTED)],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-glue-')).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const id = targetOf(pass, fail);
    const type = String(pass.Resources[id].Type);
    const base = clone(propsOf(pass, id));
    const failProps = fail?.Resources?.[id]?.Type === type ? propsOf(fail, id) : undefined;
    if (failProps) for (const [kind, p] of gFromFail(base, failProps)) yield [kind, withProps(pass, id, p)];
    for (const g of [gOmission, gDuplicates]) for (const [kind, p] of g(base)) yield [kind, withProps(pass, id, p)];
    for (const g of [gValues, gNames, gFlags]) for (const [kind, p] of g(base, type)) yield [kind, withProps(pass, id, p)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of glueIds(template)) {
      const props = propsOf(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    try {
      const id = targetOf(template);
      return propsOf(template, id);
    } catch (e) {
      return String((e as Error).message);
    }
  },
};
