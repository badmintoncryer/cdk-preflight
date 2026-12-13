/**
 * emulator-sweep の AWS Backup ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Backup リソースを API で作る:
 *   AWS::Backup::BackupVault                    -> CreateBackupVault（+ PutBackupVaultAccessPolicy / PutBackupVaultNotifications /
 *                                                  PutBackupVaultLockConfiguration）、DescribeBackupVault / Get* で往復
 *   AWS::Backup::LogicallyAirGappedBackupVault  -> CreateLogicallyAirGappedBackupVault（+ アクセスポリシー / 通知）、DescribeBackupVault
 *   AWS::Backup::BackupPlan                     -> CreateBackupPlan（BackupPlanRule -> Rules、TargetBackupVault -> TargetBackupVaultName）、GetBackupPlan
 *   AWS::Backup::BackupSelection                -> CreateBackupSelection、GetBackupSelection
 *   AWS::Backup::Framework                      -> CreateFramework（Key/Value のタグのリストは API のマップに）、DescribeFramework
 *   AWS::Backup::ReportPlan                     -> CreateReportPlan、DescribeReportPlan
 *   AWS::Backup::RestoreTestingPlan             -> CreateRestoreTestingPlan（Tags 以外を RestoreTestingPlan に包む）、GetRestoreTestingPlan
 *   AWS::Backup::RestoreTestingSelection        -> CreateRestoreTestingSelection（RestoreTestingPlanName 以外を包む）、GetRestoreTestingSelection
 * 参照の順（Ref / GetAtt / Fn::Sub / DependsOn）に作り、片付けは逆順。
 *
 * 名前: 書かれたとおりに送る（名前の書式の検査を変えないため）。その代わり呼び出しの前にエミュレータの Backup に
 * 残っているもの（前の呼び出しの取りこぼし）を全部消す。このファミリーはエミュレータを専有する前提（並べて sweep しない）。
 *
 * 前提リソース: エミュレータの CreateBackupSelection はロールを IAM で引いて信頼ポリシーを見る（`IAM Role cannot be assumed
 * by AWS Backup`、ERROR_3017、2026-12-13 に 1.0.1111 で実測）ので、AWS::IAM::Role はエミュレータの IAM に作る（CreateRole +
 * PutRolePolicy + AttachRolePolicy、名前は呼び出しごとに乱数）。SNS トピック、S3 バケット、KMS キーは引かない（存在しない
 * トピックの PutBackupVaultNotifications、存在しないバケットの CreateReportPlan、別リージョンのキーの CreateBackupVault が
 * どれも受理、同日実測）ので、AWS::S3::Bucket / AWS::SNS::Topic / AWS::KMS::Key は作らずに形だけ正しい名前 / ARN で代える。
 * それ以外のリソースタイプは MapperError。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-backup の Create*Input$）をたどって写す。CloudFormation と API の名前は
 * ほぼ同じで、違うのは上の改名と、Framework / ReportPlan / RestoreTestingPlan / ControlScope の Key/Value のタグのリスト
 * （API はマップ）、BackupVault の AccessPolicy / Notifications / LockConfiguration（別の呼び出し）だけ。
 * それ以外の知らない項目は MapperError（黙って捨てない）。
 */
import { createHash, randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  AttachRolePolicyCommand, CreateRoleCommand, DeleteRoleCommand, DeleteRolePolicyCommand, DetachRolePolicyCommand, IAMClient, PutRolePolicyCommand,
} from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as bkSdk from '@aws-sdk/client-backup';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  BackupClient, CreateBackupPlanCommand, CreateBackupSelectionCommand, CreateBackupVaultCommand, CreateFrameworkCommand,
  CreateLogicallyAirGappedBackupVaultCommand, CreateReportPlanCommand, CreateRestoreTestingPlanCommand, CreateRestoreTestingSelectionCommand,
  DeleteBackupPlanCommand, DeleteBackupSelectionCommand, DeleteBackupVaultCommand, DeleteBackupVaultLockConfigurationCommand,
  DeleteFrameworkCommand, DeleteReportPlanCommand, DeleteRestoreTestingPlanCommand, DeleteRestoreTestingSelectionCommand,
  DescribeBackupVaultCommand, DescribeFrameworkCommand, DescribeReportPlanCommand, GetBackupPlanCommand, GetBackupSelectionCommand,
  GetBackupVaultAccessPolicyCommand, GetBackupVaultNotificationsCommand, GetRestoreTestingPlanCommand, GetRestoreTestingSelectionCommand,
  ListBackupPlansCommand, ListBackupSelectionsCommand, ListBackupVaultsCommand, ListFrameworksCommand, ListReportPlansCommand,
  ListRestoreTestingPlansCommand, ListRestoreTestingSelectionsCommand, PutBackupVaultAccessPolicyCommand,
  PutBackupVaultLockConfigurationCommand, PutBackupVaultNotificationsCommand,
} from '@aws-sdk/client-backup';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::Backup::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

export type Kind = 'vault' | 'lag' | 'plan' | 'selection' | 'framework' | 'report' | 'rtplan' | 'rtselection';
/** 同じ深さのときに作る順。 */
const KINDS: readonly Kind[] = ['vault', 'lag', 'plan', 'selection', 'framework', 'report', 'rtplan', 'rtselection'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}BackupVault`]: 'vault',
  [`${NS}LogicallyAirGappedBackupVault`]: 'lag',
  [`${NS}BackupPlan`]: 'plan',
  [`${NS}BackupSelection`]: 'selection',
  [`${NS}Framework`]: 'framework',
  [`${NS}ReportPlan`]: 'report',
  [`${NS}RestoreTestingPlan`]: 'rtplan',
  [`${NS}RestoreTestingSelection`]: 'rtselection',
};

const ROLE = 'AWS::IAM::Role';
const BUCKET = 'AWS::S3::Bucket';
const TOPIC = 'AWS::SNS::Topic';
const KEY = 'AWS::KMS::Key';
const STAND_IN_TYPES = new Set([BUCKET, TOPIC, KEY]);

/** Ref の値（ボールトとプランの名前・ID、作ってから分かる）。 */
export const idToken = (id: string) => `\${cdkpf:id:${id}}`;
export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
export const verToken = (id: string) => `\${cdkpf:ver:${id}}`;
/** CloudFormation が生成する名前の代わり（API 入力は決定的に、call で乱数に替える）。 */
export const genToken = (id: string) => `\${cdkpf:gen:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(id|arn|ver|gen):([^}]+)\}/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const hexOf = (id: string, n: number) => createHash('sha1').update(id).digest('hex').slice(0, n);
const lc = (id: string) => id.toLowerCase().replace(/[^a-z0-9]/g, '');

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** スタンドインの値（論理 ID から決定的に）。エミュレータには作らない。 */
export function standIn(type: string, id: string, attr?: string): string | undefined {
  const name = `cdkpf-${lc(id).slice(0, 30)}-${hexOf(id, 8)}`;
  const uuid = (() => { const h = hexOf(id, 32); return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`; })();
  switch (type) {
    case BUCKET:
      if (attr === undefined || attr === 'BucketName') return name;
      if (attr === 'Arn') return `arn:aws:s3:::${name}`;
      return undefined;
    case TOPIC:
      if (attr === undefined || attr === 'TopicArn') return `arn:aws:sns:${REGION}:${EMULATOR_ACCOUNT}:${name}`;
      if (attr === 'TopicName') return name;
      return undefined;
    case KEY:
      if (attr === undefined || attr === 'KeyId') return uuid;
      if (attr === 'Arn') return `arn:aws:kms:${REGION}:${EMULATOR_ACCOUNT}:key/${uuid}`;
      return undefined;
    default: return undefined;
  }
}

/** Ref / GetAtt の値。 */
function refValue(resources: Record<string, any>, id: string, attr?: string): string | undefined {
  const t = typeof id === 'string' ? resources[id]?.Type : undefined;
  if (t === undefined) return undefined;
  const kind = KIND_OF[t];
  if (t === ROLE) {
    // エミュレータの IAM に作るロール（名前は呼び出しごと）
    if (attr === undefined) return idToken(id);
    if (attr === 'Arn') return arnToken(id);
    return attr === 'RoleId' ? `AROA${hexOf(id, 17).toUpperCase()}` : undefined;
  }
  if (kind === undefined) return standIn(t, id, attr);
  switch (kind) {
    case 'vault':
    case 'lag':
      // Ref は BackupVaultName
      if (attr === undefined || attr === 'BackupVaultName') return idToken(id);
      return attr === 'BackupVaultArn' ? arnToken(id) : undefined;
    case 'plan':
      if (attr === undefined || attr === 'BackupPlanId') return idToken(id);
      if (attr === 'BackupPlanArn') return arnToken(id);
      return attr === 'VersionId' ? verToken(id) : undefined;
    case 'selection':
      return attr === undefined || attr === 'Id' || attr === 'SelectionId' ? idToken(id) : undefined;
    case 'framework':
      return attr === undefined || attr === 'FrameworkArn' ? arnToken(id) : undefined;
    case 'report':
      return attr === undefined || attr === 'ReportPlanArn' ? arnToken(id) : undefined;
    case 'rtplan':
      if (attr === undefined || attr === 'RestoreTestingPlanName') return idToken(id);
      return attr === 'RestoreTestingPlanArn' ? arnToken(id) : undefined;
    default:
      return undefined;
  }
}

export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    const r = typeof v.Ref === 'string' ? refValue(resources, v.Ref) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? [ga.split('.')[0], ga.split('.').slice(1).join('.')] : [];
    const r = typeof id === 'string' && typeof attr === 'string' ? refValue(resources, id, attr) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const i = name.indexOf('.');
      const r = i < 0 ? refValue(resources, name) : refValue(resources, name.slice(0, i), name.slice(i + 1));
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

const deref = (s: any): any => {
  let x = s;
  for (;;) {
    if (typeof x === 'function') x = x();
    else if (Array.isArray(x) && x.length === 2 && (typeof x[0] === 'function' || typeof x[0] === 'number')) x = x[0];
    else return x;
  }
};

/** 文字列マップ。CloudFormation の Key/Value のリストもマップにする（Framework / ReportPlan / RestoreTestingPlan のタグ）。 */
function stringMap(v: unknown, where: string): Record<string, string> {
  if (Array.isArray(v)) {
    const out: Record<string, string> = {};
    v.forEach((x, i) => {
      if (!isObj(x) || Object.keys(x).some((k) => k !== 'Key' && k !== 'Value') || typeof x.Key !== 'string' || typeof x.Value !== 'string') {
        throw new MapperError(`${where}[${i}]: not a Key/Value pair of strings`);
      }
      out[x.Key] = x.Value;
    });
    return out;
  }
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  const out: Record<string, string> = {};
  for (const [k, x] of Object.entries(v)) {
    if (typeof x !== 'string') throw new MapperError(`${where}.${k}: not a string: ${JSON.stringify(x)}`);
    out[k] = x;
  }
  return out;
}

/** CloudFormation 側の名前 -> API 側の名前（構造ごと）。 */
const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  BackupPlanInput: { BackupPlanRule: 'Rules' },
  BackupRuleInput: { TargetBackupVault: 'TargetBackupVaultName' },
};

/** CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s & 128) return stringMap(v, where);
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
    const apiNames = new Set(Object.values(renames));
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      // API の綴り（Rules、TargetBackupVaultName）は CloudFormation に無い
      const api = renames[k] ?? (apiNames.has(k) ? undefined : k);
      const i = api === undefined ? -1 : names.indexOf(api);
      if (i < 0) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      out[api!] = toShape(x, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) return stringMap(v, where);
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const sdk = bkSdk as any;
const S = {
  vault: sdk['CreateBackupVaultInput$'],
  lag: sdk['CreateLogicallyAirGappedBackupVaultInput$'],
  plan: sdk['CreateBackupPlanInput$'],
  selection: sdk['CreateBackupSelectionInput$'],
  framework: sdk['CreateFrameworkInput$'],
  report: sdk['CreateReportPlanInput$'],
  rtplan: sdk['RestoreTestingPlanForCreate$'],
  rtselection: sdk['RestoreTestingSelectionForCreate$'],
  lock: sdk['PutBackupVaultLockConfigurationInput$'],
  notifications: sdk['PutBackupVaultNotificationsInput$'],
};

// ---------------------------------------------------------------- mapper

export interface VaultExtras {
  /** PutBackupVaultAccessPolicy の Policy（文字列）。 */
  readonly accessPolicy?: string;
  /** PutBackupVaultNotifications（BackupVaultName 以外）。 */
  readonly notifications?: Record<string, unknown>;
  /** PutBackupVaultLockConfiguration（BackupVaultName 以外）。 */
  readonly lock?: Record<string, unknown>;
}

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  readonly input: Record<string, unknown>;
  readonly extras?: VaultExtras;
  /** 先に作るもの（参照と DependsOn）。 */
  readonly deps: string[];
}

/** エミュレータの IAM に作るロール。 */
export interface RoleCall {
  readonly logicalId: string;
  /** CreateRole の入力（RoleName は呼び出しごとに付ける）。 */
  readonly create: Record<string, unknown>;
  readonly inline: { readonly PolicyName: string; readonly PolicyDocument: string }[];
  readonly managed: string[];
}

export interface BackupApiInput {
  /** Backup の呼び出しより先に作るロール。 */
  readonly roles: RoleCall[];
  /** 作る順。 */
  readonly calls: ResourceCall[];
}

const ROLE_FIELDS = ['AssumeRolePolicyDocument', 'Policies', 'ManagedPolicyArns', 'Description', 'MaxSessionDuration', 'Path', 'RoleName', 'Tags'];

export function mapRole(props: unknown, logicalId: string, resources: Record<string, any> = {}): RoleCall {
  const where = `${logicalId}.Properties`;
  if (!isObj(props)) throw new MapperError(`${where}: not an object`);
  const p = resolveValue(props, resources, where) as Record<string, any>;
  const unknown = Object.keys(p).filter((k) => !ROLE_FIELDS.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
  if (p.AssumeRolePolicyDocument === undefined) throw new MapperError(`${where}: AssumeRolePolicyDocument is required`);
  const create: Record<string, unknown> = { AssumeRolePolicyDocument: policyString(p.AssumeRolePolicyDocument, `${where}.AssumeRolePolicyDocument`) };
  for (const k of ['Description', 'Path', 'Tags']) if (p[k] !== undefined) create[k] = p[k];
  if (p.MaxSessionDuration !== undefined) create.MaxSessionDuration = Number(p.MaxSessionDuration);
  const pols = p.Policies === undefined ? [] : p.Policies;
  if (!Array.isArray(pols)) throw new MapperError(`${where}.Policies: not a list`);
  const inline = pols.map((x: any, i: number) => {
    if (!isObj(x) || typeof x.PolicyName !== 'string' || Object.keys(x).some((k) => k !== 'PolicyName' && k !== 'PolicyDocument')) throw new MapperError(`${where}.Policies[${i}]: malformed`);
    return { PolicyName: x.PolicyName, PolicyDocument: policyString(x.PolicyDocument, `${where}.Policies[${i}].PolicyDocument`) };
  });
  const managed = p.ManagedPolicyArns === undefined ? [] : p.ManagedPolicyArns;
  if (!Array.isArray(managed) || managed.some((x: unknown) => typeof x !== 'string')) throw new MapperError(`${where}.ManagedPolicyArns: not a list of strings`);
  return { logicalId, create, inline, managed };
}

function tokenRefs(v: unknown): string[] {
  const out = new Set<string>();
  for (const m of JSON.stringify(v).matchAll(TOKEN_RE)) if (m[1] !== 'gen') out.add(m[2]);
  return [...out];
}

function take(p: Record<string, any>, key: string): unknown {
  const v = p[key];
  delete p[key];
  return v;
}

function policyString(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  if (isObj(v)) return JSON.stringify(v);
  throw new MapperError(`${where}: not a policy document`);
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const p0 = props === undefined ? {} : props;
  if (!isObj(p0)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const where = `${logicalId}.Properties`;
  const p = resolveValue(p0, resources, where) as Record<string, any>;
  for (const k of ['CreatorRequestId', 'IdempotencyToken']) if (k in p) throw new MapperError(`unhandled fields in ${where}: ${k}`);
  let input: Record<string, unknown>;
  let extras: VaultExtras | undefined;
  if (kind === 'vault' || kind === 'lag') {
    const e: { accessPolicy?: string; notifications?: Record<string, unknown>; lock?: Record<string, unknown> } = {};
    if ('AccessPolicy' in p) e.accessPolicy = policyString(take(p, 'AccessPolicy'), `${where}.AccessPolicy`);
    if ('Notifications' in p) e.notifications = toShape(take(p, 'Notifications'), S.notifications, `${where}.Notifications`) as Record<string, unknown>;
    if (kind === 'vault' && 'LockConfiguration' in p) e.lock = toShape(take(p, 'LockConfiguration'), S.lock, `${where}.LockConfiguration`) as Record<string, unknown>;
    for (const k of ['BackupVaultName']) {
      if (e.notifications && k in e.notifications) throw new MapperError(`unhandled fields in ${where}.Notifications: ${k}`);
      if (e.lock && k in e.lock) throw new MapperError(`unhandled fields in ${where}.LockConfiguration: ${k}`);
    }
    if (e.notifications && 'ReportsInS3' in e.notifications) throw new MapperError(`unhandled fields in ${where}.Notifications: ReportsInS3`);
    // MpaApprovalTeamArn は別の呼び出し（AssociateBackupVaultMpaApprovalTeam）で、写さない
    if ('MpaApprovalTeamArn' in p) throw new MapperError(`unhandled fields in ${where}: MpaApprovalTeamArn`);
    input = toShape(p, kind === 'vault' ? S.vault : S.lag, where) as Record<string, unknown>;
    if (Object.keys(e).length) extras = e;
  } else if (kind === 'rtplan') {
    const tags = 'Tags' in p ? stringMap(take(p, 'Tags'), `${where}.Tags`) : undefined;
    input = { RestoreTestingPlan: toShape(p, S.rtplan, where), ...(tags ? { Tags: tags } : {}) };
  } else if (kind === 'rtselection') {
    const plan = take(p, 'RestoreTestingPlanName');
    input = { RestoreTestingPlanName: plan, RestoreTestingSelection: toShape(p, S.rtselection, where) };
  } else {
    input = toShape(p, S[kind], where) as Record<string, unknown>;
    // API では必須、CloudFormation では省略できる（書かれていなければ生成する）
    if (kind === 'framework' && input.FrameworkName === undefined) input.FrameworkName = genToken(logicalId);
    if (kind === 'report' && input.ReportPlanName === undefined) input.ReportPlanName = genToken(logicalId);
  }
  return { logicalId, kind, input, ...(extras ? { extras } : {}), deps: tokenRefs([input, extras ?? {}]) };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];

export function toApiInput(template: any): BackupApiInput {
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
    // スタンドインはプロパティを見ない（エミュレータに作らない）
    if (STAND_IN_TYPES.has(type)) continue;
    if (type === ROLE) {
      if (r.DependsOn !== undefined) throw new MapperError(`unhandled fields in ${id}: DependsOn`);
      roles.push(mapRole(r.Properties, id, resources));
      continue;
    }
    const c = mapResource(type, r.Properties, id, resources);
    const dependsOn = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    const deps = [...new Set([...c.deps, ...dependsOn.filter((d: unknown) => typeof d === 'string' && KIND_OF[resources[d]?.Type] !== undefined)])];
    calls.push({ ...c, deps });
  }
  if (!calls.length) throw new MapperError('no AWS::Backup resource');
  // ロールのポリシーが Backup のリソースを指すことは写さない（先に作るので値が無い）
  if (tokenRefs(roles).some((x) => KIND_OF[resources[x]?.Type] !== undefined)) throw new MapperError('a role policy references an AWS::Backup resource');
  return { roles, calls: topoSort(calls) };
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

export interface TokenValues {
  readonly id: Record<string, string>; readonly arn: Record<string, string>; readonly ver: Record<string, string>; readonly gen?: Record<string, string>;
}

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, values: TokenValues): T {
  const s = JSON.stringify(v).replace(TOKEN_RE, (m, k: 'id' | 'arn' | 'ver' | 'gen', id: string) => {
    const x = values[k]?.[id];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return x;
  });
  return JSON.parse(s);
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly bk: BackupClient; readonly iam: IAMClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const bk = new BackupClient(clientConfig(conn));
    localOnly(bk, host);
    const iam = new IAMClient(clientConfig(conn));
    localOnly(iam, host);
    c = { bk, iam };
    clientCache.set(conn, c);
  }
  return c;
}

const ignore = () => undefined;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * 論理エアギャップボールトが CREATING を抜けるまで待つ。CREATING のうちに消すと DeleteBackupVault は成功を返すのに、
 * 少しあとで AVAILABLE になって戻ってくることがある（次の変異体が `Backup vault with the same name already exists`、
 * 2026-12-13 に 1.0.1111 で実測）。
 */
async function settleVault(c: BackupClient, name: string): Promise<void> {
  for (let i = 0; i < 100; i++) {
    const st = (await c.send(new DescribeBackupVaultCommand({ BackupVaultName: name })).catch(ignore))?.VaultState;
    if (st !== 'CREATING') return;
    await sleep(200);
  }
}

/**
 * フレームワークを消して、一覧から消えるまで待つ。CREATE_IN_PROGRESS のうちは DeleteFramework が ConflictException、
 * 消えきる前は同じコントロールのフレームワークが `A framework with these controls and configurations already exists`
 * で拒否される（同日実測）。
 */
async function deleteFramework(c: BackupClient, name: string): Promise<void> {
  for (let i = 0; i < 100; i++) {
    const st = (await c.send(new DescribeFrameworkCommand({ FrameworkName: name })).catch(ignore))?.DeploymentStatus;
    if (st === undefined) return;
    if (!/IN_PROGRESS/.test(st)) await c.send(new DeleteFrameworkCommand({ FrameworkName: name })).catch(ignore);
    await sleep(200);
  }
}

/** 取りこぼしを全部消す（選択 -> プラン -> 復元テスト -> フレームワーク / レポートプラン -> ボールト）。 */
async function wipe(c: BackupClient): Promise<void> {
  for (const p of (await c.send(new ListRestoreTestingPlansCommand({}))).RestoreTestingPlans ?? []) {
    const sels = (await c.send(new ListRestoreTestingSelectionsCommand({ RestoreTestingPlanName: p.RestoreTestingPlanName! })).catch(ignore))?.RestoreTestingSelections ?? [];
    for (const s of sels) {
      await c.send(new DeleteRestoreTestingSelectionCommand({ RestoreTestingPlanName: p.RestoreTestingPlanName!, RestoreTestingSelectionName: s.RestoreTestingSelectionName! })).catch(ignore);
    }
    await c.send(new DeleteRestoreTestingPlanCommand({ RestoreTestingPlanName: p.RestoreTestingPlanName! })).catch(ignore);
  }
  for (const p of (await c.send(new ListBackupPlansCommand({}))).BackupPlansList ?? []) {
    const sels = (await c.send(new ListBackupSelectionsCommand({ BackupPlanId: p.BackupPlanId! })).catch(ignore))?.BackupSelectionsList ?? [];
    for (const s of sels) await c.send(new DeleteBackupSelectionCommand({ BackupPlanId: p.BackupPlanId!, SelectionId: s.SelectionId! })).catch(ignore);
    await c.send(new DeleteBackupPlanCommand({ BackupPlanId: p.BackupPlanId! })).catch(ignore);
  }
  for (const f of (await c.send(new ListFrameworksCommand({}))).Frameworks ?? []) await deleteFramework(c, f.FrameworkName!);
  for (const r of (await c.send(new ListReportPlansCommand({}))).ReportPlans ?? []) await c.send(new DeleteReportPlanCommand({ ReportPlanName: r.ReportPlanName! })).catch(ignore);
  const vaults = [
    ...(await c.send(new ListBackupVaultsCommand({}))).BackupVaultList ?? [],
    ...(await c.send(new ListBackupVaultsCommand({ ByVaultType: 'LOGICALLY_AIR_GAPPED_BACKUP_VAULT' })).catch(ignore))?.BackupVaultList ?? [],
  ];
  for (const v of vaults) {
    if (v.BackupVaultName === 'Default' || v.BackupVaultName === 'aws/efs/automatic-backup-vault') continue;
    await settleVault(c, v.BackupVaultName!);
    await c.send(new DeleteBackupVaultLockConfigurationCommand({ BackupVaultName: v.BackupVaultName! })).catch(ignore);
    await c.send(new DeleteBackupVaultCommand({ BackupVaultName: v.BackupVaultName! })).catch(ignore);
  }
}

/** 往復比較用: 送ったが読み戻しに出ない項目（タグ、CreatorRequestId、BackupPlanId、RestoreTestingPlanName）を外す。 */
export function roundTripView(kind: Kind, input: Record<string, unknown>): Record<string, unknown> {
  const v = clone(input);
  for (const k of ['BackupVaultTags', 'BackupPlanTags', 'FrameworkTags', 'ReportPlanTags', 'Tags', 'CreatorRequestId', 'IdempotencyToken']) delete v[k];
  if (kind === 'selection') delete v.BackupPlanId;
  if (kind === 'rtselection') delete v.RestoreTestingPlanName;
  // RestoreMetadataOverrides は機微なマップで、Get は返さない
  if (kind === 'rtselection' && isObj(v.RestoreTestingSelection)) delete v.RestoreTestingSelection.RestoreMetadataOverrides;
  return v;
}

interface Created { readonly kind: Kind; readonly logicalId: string; readonly input: Record<string, any>; readonly extras?: VaultExtras; readonly id: string }

/** 読み戻し（roundTripView と同じ形）。 */
async function getOf(c: BackupClient, x: Created): Promise<Record<string, unknown>> {
  switch (x.kind) {
    case 'vault':
    case 'lag': {
      const r = await c.send(new DescribeBackupVaultCommand({ BackupVaultName: x.id }));
      return { BackupVaultName: r.BackupVaultName, EncryptionKeyArn: r.EncryptionKeyArn, MinRetentionDays: r.MinRetentionDays, MaxRetentionDays: r.MaxRetentionDays };
    }
    case 'plan':
      return { BackupPlan: (await c.send(new GetBackupPlanCommand({ BackupPlanId: x.id }))).BackupPlan };
    case 'selection':
      return { BackupSelection: (await c.send(new GetBackupSelectionCommand({ BackupPlanId: String(x.input.BackupPlanId), SelectionId: x.id }))).BackupSelection };
    case 'framework': {
      const r = await c.send(new DescribeFrameworkCommand({ FrameworkName: x.id }));
      return { FrameworkName: r.FrameworkName, FrameworkDescription: r.FrameworkDescription, FrameworkControls: r.FrameworkControls };
    }
    case 'report': {
      const r = (await c.send(new DescribeReportPlanCommand({ ReportPlanName: x.id }))).ReportPlan ?? {};
      return { ReportPlanName: r.ReportPlanName, ReportPlanDescription: r.ReportPlanDescription, ReportDeliveryChannel: r.ReportDeliveryChannel, ReportSetting: r.ReportSetting };
    }
    case 'rtplan':
      return { RestoreTestingPlan: (await c.send(new GetRestoreTestingPlanCommand({ RestoreTestingPlanName: x.id }))).RestoreTestingPlan };
    default:
      return {
        RestoreTestingSelection: (await c.send(new GetRestoreTestingSelectionCommand({
          RestoreTestingPlanName: String(x.input.RestoreTestingPlanName), RestoreTestingSelectionName: x.id,
        }))).RestoreTestingSelection,
      };
  }
}

async function removeOf(c: BackupClient, x: Created): Promise<void> {
  switch (x.kind) {
    case 'vault':
    case 'lag':
      await settleVault(c, x.id);
      await c.send(new DeleteBackupVaultLockConfigurationCommand({ BackupVaultName: x.id })).catch(ignore);
      await c.send(new DeleteBackupVaultCommand({ BackupVaultName: x.id }));
      return;
    case 'plan': await c.send(new DeleteBackupPlanCommand({ BackupPlanId: x.id })); return;
    case 'selection': await c.send(new DeleteBackupSelectionCommand({ BackupPlanId: String(x.input.BackupPlanId), SelectionId: x.id })); return;
    case 'framework': await deleteFramework(c, x.id); return;
    case 'report': await c.send(new DeleteReportPlanCommand({ ReportPlanName: x.id })); return;
    case 'rtplan': await c.send(new DeleteRestoreTestingPlanCommand({ RestoreTestingPlanName: x.id })); return;
    default:
      await c.send(new DeleteRestoreTestingSelectionCommand({ RestoreTestingPlanName: String(x.input.RestoreTestingPlanName), RestoreTestingSelectionName: x.id }));
  }
}

/** 作る。戻りは [Ref の値, ARN, VersionId]。 */
async function createOf(c: BackupClient, kind: Kind, send: Record<string, any>): Promise<[string, string, string]> {
  const token = `cdkpf-${randomBytes(8).toString('hex')}`;
  switch (kind) {
    case 'vault': {
      const r = await c.send(new CreateBackupVaultCommand({ ...send, CreatorRequestId: token } as any));
      return [String(r.BackupVaultName), String(r.BackupVaultArn), ''];
    }
    case 'lag': {
      const r = await c.send(new CreateLogicallyAirGappedBackupVaultCommand({ ...send, CreatorRequestId: token } as any));
      return [String(r.BackupVaultName), String(r.BackupVaultArn), ''];
    }
    case 'plan': {
      const r = await c.send(new CreateBackupPlanCommand({ ...send, CreatorRequestId: token } as any));
      return [String(r.BackupPlanId), String(r.BackupPlanArn), String(r.VersionId)];
    }
    case 'selection': {
      const r = await c.send(new CreateBackupSelectionCommand({ ...send, CreatorRequestId: token } as any));
      return [String(r.SelectionId), '', ''];
    }
    case 'framework': {
      const r = await c.send(new CreateFrameworkCommand({ ...send, IdempotencyToken: token } as any));
      return [String(r.FrameworkName), String(r.FrameworkArn), ''];
    }
    case 'report': {
      const r = await c.send(new CreateReportPlanCommand({ ...send, IdempotencyToken: token } as any));
      return [String(r.ReportPlanName), String(r.ReportPlanArn), ''];
    }
    case 'rtplan': {
      const r = await c.send(new CreateRestoreTestingPlanCommand({ ...send, CreatorRequestId: token } as any));
      return [String(r.RestoreTestingPlanName), String(r.RestoreTestingPlanArn), ''];
    }
    default: {
      const r = await c.send(new CreateRestoreTestingSelectionCommand({ ...send, CreatorRequestId: token } as any));
      return [String(r.RestoreTestingSelectionName), '', ''];
    }
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: BackupApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const cs = clients(conn);
  const c = cs.bk;
  const cleanup: (() => Promise<unknown>)[] = [];
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    if (/this emulator (holds|keeps) at most/.test(se.message)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  const gen: Record<string, string> = {};
  for (const r of input.calls) gen[r.logicalId] = `cdkpf_${lc(r.logicalId).slice(0, 30)}_${randomBytes(4).toString('hex')}`;
  const values = { id: {} as Record<string, string>, arn: {} as Record<string, string>, ver: {} as Record<string, string>, gen };
  try {
    await wipe(c);
  } catch (e) {
    return fail('wipe', e);
  }
  try {
    const hex = randomBytes(4).toString('hex');
    for (const role of input.roles) {
      const name = `cdkpf-${lc(role.logicalId).slice(0, 40)}-${hex}`;
      try {
        const r = await cs.iam.send(new CreateRoleCommand({ ...role.create, RoleName: name } as any));
        values.id[role.logicalId] = name;
        values.arn[role.logicalId] = String(r.Role?.Arn);
      } catch (e) {
        return fail(`role ${role.logicalId}`, e);
      }
      cleanup.push(() => cs.iam.send(new DeleteRoleCommand({ RoleName: name })));
      try {
        for (const pol of replaceTokens(role.inline, values)) {
          await cs.iam.send(new PutRolePolicyCommand({ RoleName: name, ...pol }));
          cleanup.push(() => cs.iam.send(new DeleteRolePolicyCommand({ RoleName: name, PolicyName: pol.PolicyName })));
        }
        for (const arn of role.managed) {
          await cs.iam.send(new AttachRolePolicyCommand({ RoleName: name, PolicyArn: arn }));
          cleanup.push(() => cs.iam.send(new DetachRolePolicyCommand({ RoleName: name, PolicyArn: arn })));
        }
      } catch (e) {
        return fail(`role policy ${role.logicalId}`, e);
      }
    }
    const created: Created[] = [];
    for (const r of input.calls) {
      let send: Record<string, any>;
      let extras: VaultExtras | undefined;
      try {
        send = replaceTokens(r.input, values);
        extras = r.extras ? replaceTokens(r.extras, values) : undefined;
      } catch (e) {
        return fail('tokens', e);
      }
      let id: string;
      try {
        const [ref, arn, ver] = await createOf(c, r.kind, send);
        id = ref;
        values.id[r.logicalId] = ref;
        values.arn[r.logicalId] = arn;
        values.ver[r.logicalId] = ver;
        const x0: Created = { kind: r.kind, logicalId: r.logicalId, input: send, id };
        cleanup.push(() => removeOf(c, x0));
        if (extras?.accessPolicy !== undefined) await c.send(new PutBackupVaultAccessPolicyCommand({ BackupVaultName: id, Policy: extras.accessPolicy }));
        if (extras?.notifications) await c.send(new PutBackupVaultNotificationsCommand({ BackupVaultName: id, ...extras.notifications } as any));
        if (extras?.lock) await c.send(new PutBackupVaultLockConfigurationCommand({ BackupVaultName: id, ...extras.lock } as any));
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
      created.push({ kind: r.kind, logicalId: r.logicalId, input: send, id, ...(extras ? { extras } : {}) });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      try {
        const got = await getOf(c, x);
        const view = roundTripView(x.kind, x.input);
        if (x.extras?.lock) {
          if (x.extras.lock.MinRetentionDays !== undefined) view.MinRetentionDays = x.extras.lock.MinRetentionDays;
          if (x.extras.lock.MaxRetentionDays !== undefined) view.MaxRetentionDays = x.extras.lock.MaxRetentionDays;
        }
        mismatches.push(...subsetMismatches(canonicalJson(view), canonicalJson(got), `${x.logicalId}.`));
        if (x.extras?.notifications) {
          const n = await c.send(new GetBackupVaultNotificationsCommand({ BackupVaultName: x.id }));
          mismatches.push(...subsetMismatches(canonicalJson(x.extras.notifications), canonicalJson({ SNSTopicArn: n.SNSTopicArn, BackupVaultEvents: n.BackupVaultEvents }), `${x.logicalId}.Notifications.`));
        }
        if (x.extras?.accessPolicy !== undefined) {
          const pol = (await c.send(new GetBackupVaultAccessPolicyCommand({ BackupVaultName: x.id }))).Policy;
          let same = false;
          try { same = JSON.stringify(canonicalJson(JSON.parse(String(pol)))) === JSON.stringify(canonicalJson(JSON.parse(x.extras.accessPolicy))); } catch { same = pol === x.extras.accessPolicy; }
          if (!same) mismatches.push(`${x.logicalId}.AccessPolicy: differs in Get response`);
        }
      } catch (e) {
        return fail(`get ${x.logicalId}`, e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(ignore);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にする Backup リソース（pass と fail で違うものを先に、残りは論理 ID 順）。 */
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

/** 葉の値の代表（キー名ごと）。列挙は兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  ConditionType: ['STRINGEQUALS', 'STRINGNOTEQUALS', 'STRINGLIKE', 'stringequals'],
  Algorithm: ['LATEST_WITHIN_WINDOW', 'RANDOM_WITHIN_WINDOW', 'latest_within_window', 'OLDEST'],
  ProtectedResourceType: ['EBS', 'EC2', 'EFS', 'RDS', 'Aurora', 'DynamoDB', 'S3', 'FSx', 'DocumentDB', 'Neptune', 'Redshift', 'Timestream', 'ebs', 'CloudFormation', 'VirtualMachine', 'Storage Gateway'],
  ResourceType: ['EC2', 'ec2', 'EBS', 'RDS', 'S3'],
  WindowsVSS: ['enabled', 'disabled', 'Enabled', 'true', ''],
  ReportTemplate: ['BACKUP_JOB_REPORT', 'COPY_JOB_REPORT', 'RESTORE_JOB_REPORT', 'RESOURCE_COMPLIANCE_REPORT', 'CONTROL_COMPLIANCE_REPORT', 'SCAN_JOB_REPORT', 'backup_job_report'],
  ControlName: ['BACKUP_RECOVERY_POINT_MINIMUM_RETENTION_CHECK', 'BACKUP_PLAN_MIN_FREQUENCY_AND_MIN_RETENTION_CHECK', 'BACKUP_RECOVERY_POINT_ENCRYPTED', 'BACKUP_RESOURCES_PROTECTED_BY_BACKUP_PLAN', 'NO_SUCH_CONTROL'],
  BackupVaultEvents: ['BACKUP_JOB_STARTED', 'BACKUP_JOB_COMPLETED', 'RESTORE_JOB_COMPLETED', 'COPY_JOB_FAILED', 'S3_BACKUP_OBJECT_FAILED', 'BACKUP_JOB_SUCCESSFUL', 'NO_SUCH_EVENT', 'backup_job_started'],
  RecoveryPointTypes: ['SNAPSHOT', 'CONTINUOUS', 'snapshot', 'INCREMENTAL'],
  Formats: ['CSV', 'JSON', 'csv', 'XML'],
  ResourceTypes: ['EBS', 'S3', 'EC2', 'ALL'],
  MalwareScanner: ['GUARDDUTY', 'guardduty', 'X'],
  ScanMode: ['FULL_SCAN', 'INCREMENTAL_SCAN', 'X'],
  ScheduleExpressionTimezone: ['UTC', 'Asia/Tokyo', 'America/New_York', 'JST', 'Etc/GMT+9', 'Nowhere/City', ''],
};
/** 数値の項目ごとの境界（ドキュメントの範囲の両側）。 */
const BOUNDS: Record<string, number[]> = {
  StartWindowMinutes: [59, 60, 61, 720, 43200, 43201],
  CompletionWindowMinutes: [59, 60, 119, 120, 121, 10080, 43200, 43201],
  DeleteAfterDays: [0, 1, 34, 35, 36, 89, 90, 91, 180, 36500, 36501],
  MoveToColdStorageAfterDays: [0, 1, 30, 89, 90, 91],
  MinRetentionDays: [0, 1, 6, 7, 8, 36500, 36501],
  MaxRetentionDays: [0, 1, 6, 7, 8, 36500, 36501],
  ChangeableForDays: [0, 1, 2, 3, 4, 36500, 36501],
  StartWindowHours: [0, 1, 167, 168, 169],
  SelectionWindowDays: [0, 1, 364, 365, 366],
  ValidationWindowHours: [-1, 0, 1, 168, 169],
};
/** 文字列の項目ごとの代表（書式・範囲の両側）。 */
const STRINGS: Record<string, string[]> = {
  ScheduleExpression: ['cron(0 0 1 1 ? 2035)', 'cron(0 5 ? * * *)', 'cron(0 5 * * ? *)', 'rate(1 day)', 'at(2035-01-01T00:00:00)', 'cron(0 5 * * *)', 'cron(61 0 * * ? *)', '0 5 * * ? *', ''],
  ConditionKey: ['aws:ResourceTag/k', 'k', 'aws:resourcetag/k', 'aws:ResourceTag/', `aws:ResourceTag/${'k'.repeat(128)}`, ''],
  ConditionValue: ['v', '*', 'v*', '', 'v'.repeat(256)],
  Key: ['aws:ResourceTag/k', 'k', 'aws:ResourceTag/', ''],
  DestinationBackupVaultArn: [
    `arn:aws:backup:us-west-2:${EMULATOR_ACCOUNT}:backup-vault:cdkpf-dest`, `arn:aws:backup:us-east-1:${EMULATOR_ACCOUNT}:backup-vault:cdkpf-dest`,
    'arn:aws:backup:us-west-2:111111111111:backup-vault:x', `arn:aws:s3:::cdkpf-dest`, 'cdkpf-dest', '',
  ],
  EncryptionKeyArn: [
    `arn:aws:kms:us-east-1:${EMULATOR_ACCOUNT}:key/11111111-2222-3333-4444-555555555555`, `arn:aws:kms:us-west-2:${EMULATOR_ACCOUNT}:key/11111111-2222-3333-4444-555555555555`,
    `arn:aws:kms:us-east-1:${EMULATOR_ACCOUNT}:alias/aws/backup`, '11111111-2222-3333-4444-555555555555', 'x', '',
  ],
  IamRoleArn: [`arn:aws:iam::${EMULATOR_ACCOUNT}:role/x`, `arn:aws:iam::${EMULATOR_ACCOUNT}:user/x`, 'x', ''],
  SNSTopicArn: [`arn:aws:sns:us-east-1:${EMULATOR_ACCOUNT}:x`, `arn:aws:sns:us-west-2:${EMULATOR_ACCOUNT}:x`, `arn:aws:sqs:us-east-1:${EMULATOR_ACCOUNT}:x`, 'x', ''],
  S3BucketName: ['cdkpf-bucket', 'a', 'A_B', ''],
  S3KeyPrefix: ['p', 'p/', '/p', 'AWSLogs', ''],
  ParameterValue: ['1', '35', '0', '-1', 'x', ''],
  Regions: ['us-east-1', '*', 'us-east-99', ''],
  Accounts: [EMULATOR_ACCOUNT, '*', '1', ''],
  FrameworkDescription: ['', 'd'.repeat(1024), 'd'.repeat(1025)],
  ReportPlanDescription: ['', 'd'.repeat(1024), 'd'.repeat(1025)],
  DeleteAfterEvent: ['DELETE_AFTER_COPY', 'X'],
};

function numberSamples(v: number, key: string): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, ...(BOUNDS[key] ?? [])])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

const NAME_KEYS = new Set(['BackupVaultName', 'BackupPlanName', 'RuleName', 'SelectionName', 'FrameworkName', 'ReportPlanName', 'RestoreTestingPlanName', 'RestoreTestingSelectionName']);

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined || NAME_KEYS.has(key)) continue;
    if (typeof v === 'number') for (const n of numberSamples(v, key)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'string' && /^\d+$/.test(v)) for (const n of numberSamples(Number(v), key)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    const enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    const strs = STRINGS[key];
    if (strs) for (const e of strs) if (e !== v) yield ['format', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums && !strs && !/^\d+$/.test(v)) yield ['empty-string', setAt(base, at, '')];
  }
}

/** バックアップルール 1 つに足す項目。 */
const RULE_ADDS: [Path, unknown[]][] = [
  [['StartWindowMinutes'], [59, 60, 480]],
  [['CompletionWindowMinutes'], [60, 119, 120, 10080]],
  [['Lifecycle'], [{ DeleteAfterDays: 35 }, { DeleteAfterDays: 36 }, { MoveToColdStorageAfterDays: 1, DeleteAfterDays: 90 }, { MoveToColdStorageAfterDays: 1, DeleteAfterDays: 91 }, { MoveToColdStorageAfterDays: 30 }, {}]],
  [['EnableContinuousBackup'], [true, false]],
  [['ScheduleExpressionTimezone'], ['UTC', 'Asia/Tokyo', 'Nowhere/City']],
  [['RecoveryPointTags'], [{ k: 'v' }]],
  [['CopyActions'], [
    [{ DestinationBackupVaultArn: `arn:aws:backup:us-west-2:${EMULATOR_ACCOUNT}:backup-vault:cdkpf-dest` }],
    [{ DestinationBackupVaultArn: `arn:aws:backup:us-west-2:${EMULATOR_ACCOUNT}:backup-vault:cdkpf-dest`, Lifecycle: { MoveToColdStorageAfterDays: 1, DeleteAfterDays: 90 } }],
    [{ DestinationBackupVaultArn: `arn:aws:backup:us-west-2:${EMULATOR_ACCOUNT}:backup-vault:cdkpf-dest`, Lifecycle: { MoveToColdStorageAfterDays: 1, DeleteAfterDays: 91 } }],
  ]],
  [['IndexActions'], [[{ ResourceTypes: ['EBS'] }], [{ ResourceTypes: ['RDS'] }]]],
];

/** 項目を足す（書かれていない側）。種類ごと。 */
const ADDS: Readonly<Record<Kind, [Path, unknown[]][]>> = {
  vault: [
    [['LockConfiguration'], [{ MinRetentionDays: 1 }, { MinRetentionDays: 1, ChangeableForDays: 3 }, { MinRetentionDays: 1, ChangeableForDays: 2 }, { MinRetentionDays: 7, MaxRetentionDays: 1 }, {}]],
    [['Notifications'], [{ SNSTopicArn: `arn:aws:sns:us-east-1:${EMULATOR_ACCOUNT}:x`, BackupVaultEvents: ['BACKUP_JOB_STARTED'] }, { SNSTopicArn: `arn:aws:sns:us-east-1:${EMULATOR_ACCOUNT}:x`, BackupVaultEvents: [] }]],
    [['AccessPolicy'], [{ Version: '2012-10-17', Statement: [{ Effect: 'Deny', Principal: '*', Action: 'backup:DeleteRecoveryPoint', Resource: '*' }] }, 'x']],
    [['EncryptionKeyArn'], [`arn:aws:kms:us-east-1:${EMULATOR_ACCOUNT}:key/11111111-2222-3333-4444-555555555555`, `arn:aws:kms:us-west-2:${EMULATOR_ACCOUNT}:key/11111111-2222-3333-4444-555555555555`]],
    [['BackupVaultTags'], [{ k: 'v' }]],
  ],
  lag: [
    [['Notifications'], [{ SNSTopicArn: `arn:aws:sns:us-east-1:${EMULATOR_ACCOUNT}:x`, BackupVaultEvents: ['BACKUP_JOB_STARTED'] }]],
    [['AccessPolicy'], [{ Version: '2012-10-17', Statement: [{ Effect: 'Deny', Principal: '*', Action: 'backup:DeleteRecoveryPoint', Resource: '*' }] }]],
    [['EncryptionKeyArn'], [`arn:aws:kms:us-east-1:${EMULATOR_ACCOUNT}:key/11111111-2222-3333-4444-555555555555`]],
  ],
  plan: [
    [['BackupPlan', 'AdvancedBackupSettings'], [
      [{ ResourceType: 'EC2', BackupOptions: { WindowsVSS: 'enabled' } }], [{ ResourceType: 'EC2', BackupOptions: { WindowsVSS: 'on' } }],
      [{ ResourceType: 'EBS', BackupOptions: { WindowsVSS: 'enabled' } }], [{ ResourceType: 'EC2', BackupOptions: { Other: 'enabled' } }], [{ ResourceType: 'EC2', BackupOptions: {} }],
    ]],
    [['BackupPlanTags'], [{ k: 'v' }]],
  ],
  selection: [
    [['BackupSelection', 'Resources'], [['*'], [`arn:aws:dynamodb:us-east-1:${EMULATOR_ACCOUNT}:table/*`], ['x']]],
    [['BackupSelection', 'NotResources'], [['*'], Array.from({ length: 30 }, (_, i) => `arn:aws:ec2:*:*:volume/vol-${i}*`), Array.from({ length: 31 }, (_, i) => `arn:aws:ec2:*:*:volume/vol-${i}*`)]],
    [['BackupSelection', 'ListOfTags'], [[{ ConditionType: 'STRINGEQUALS', ConditionKey: 'k', ConditionValue: 'v' }], [{ ConditionType: 'STRINGLIKE', ConditionKey: 'k', ConditionValue: 'v*' }]]],
    [['BackupSelection', 'Conditions'], [
      { StringEquals: [{ ConditionKey: 'aws:ResourceTag/k', ConditionValue: 'v' }] }, { StringEquals: [{ ConditionKey: 'k', ConditionValue: 'v' }] },
      { StringLike: [{ ConditionKey: 'aws:ResourceTag/k', ConditionValue: 'v*' }] }, {},
    ]],
  ],
  framework: [
    [['FrameworkDescription'], ['d', '']],
    [['FrameworkTags'], [[{ Key: 'k', Value: 'v' }]]],
  ],
  report: [
    [['ReportPlanDescription'], ['d']],
    [['ReportPlanTags'], [[{ Key: 'k', Value: 'v' }]]],
    [['ReportDeliveryChannel', 'Formats'], [['CSV'], ['JSON'], ['CSV', 'JSON'], ['XML'], []]],
    [['ReportDeliveryChannel', 'S3KeyPrefix'], ['p', '']],
    [['ReportSetting', 'FrameworkArns'], [[`arn:aws:backup:us-east-1:${EMULATOR_ACCOUNT}:framework:x-1`], []]],
    [['ReportSetting', 'Regions'], [['us-east-1'], ['*']]],
    [['ReportSetting', 'Accounts'], [[EMULATOR_ACCOUNT]]],
  ],
  rtplan: [
    [['StartWindowHours'], [1, 168, 169]],
    [['ScheduleExpressionTimezone'], ['UTC', 'Nowhere/City']],
    [['RecoveryPointSelection', 'SelectionWindowDays'], [1, 365, 366]],
    [['RecoveryPointSelection', 'ExcludeVaults'], [['*'], [`arn:aws:backup:us-east-1:${EMULATOR_ACCOUNT}:backup-vault:x`]]],
    [['Tags'], [[{ Key: 'k', Value: 'v' }]]],
  ],
  rtselection: [
    [['ProtectedResourceArns'], [['*'], [`arn:aws:ec2:us-east-1:${EMULATOR_ACCOUNT}:volume/vol-1`]]],
    [['ProtectedResourceConditions'], [{ StringEquals: [{ Key: 'aws:ResourceTag/k', Value: 'v' }] }, { StringNotEquals: [{ Key: 'aws:ResourceTag/k', Value: 'v' }] }, {}]],
    [['ValidationWindowHours'], [1, 168, 169]],
    [['RestoreMetadataOverrides'], [{ k: 'v' }]],
  ],
};

function* gAdds(kind: Kind, base: P): Gen {
  for (const [at, vals] of ADDS[kind]) {
    if (getAt(base, at) !== undefined) continue;
    for (const v of vals) yield ['add', setAt(base, at, v)];
  }
  const rules: unknown[] = kind === 'plan' && Array.isArray(base.BackupPlan?.BackupPlanRule) ? base.BackupPlan.BackupPlanRule : [];
  for (let i = 0; i < rules.length; i++) {
    if (!isObj(rules[i])) continue;
    for (const [at, vals] of RULE_ADDS) {
      const full: Path = ['BackupPlan', 'BackupPlanRule', i, ...at];
      if (getAt(base, full) !== undefined) continue;
      for (const v of vals) yield ['add', setAt(base, full, v)];
    }
  }
  if (kind === 'framework' && Array.isArray(base.FrameworkControls)) {
    for (let i = 0; i < base.FrameworkControls.length; i++) {
      if (getAt(base, ['FrameworkControls', i, 'ControlScope']) !== undefined) continue;
      for (const v of [
        { Tags: [{ Key: 'k', Value: 'v' }] }, { Tags: [{ Key: 'k', Value: 'v' }, { Key: 'k2', Value: 'v2' }] },
        { ComplianceResourceTypes: ['EBS'] }, { ComplianceResourceTypes: ['NoSuchType'] }, { ComplianceResourceIds: ['vol-1'], ComplianceResourceTypes: ['EBS'] },
      ]) yield ['add', setAt(base, ['FrameworkControls', i, 'ControlScope'], v)];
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

/** 名前の代表。ボールト / プラン / ルール / 選択は英数字・ハイフン・アンダースコア・ピリオド、それ以外は英字始まりの英数字とアンダースコア。 */
const DASH_NAMES = ['cdkpf-a', 'cdkpf_a', 'cdkpf.a', 'Cdkpf-A', '1cdkpf', '-cdkpf', 'cdkpf a', 'cdkpf/a', 'cdkpf:a', 'cdkpf@a', 'éx', 'ab', 'a', 'a'.repeat(50), 'a'.repeat(51), 'a'.repeat(64), 'a'.repeat(65), ''];
const UNDERSCORE_NAMES = ['cdkpf_a', 'cdkpfa', 'Cdkpf_A', '1cdkpf', '_cdkpf', 'cdkpf-a', 'cdkpf.a', 'cdkpf a', 'é', 'a', 'a'.repeat(50), 'a'.repeat(51), 'a'.repeat(256), 'a'.repeat(257), ''];

function* gNames(kind: Kind, base: P): Gen {
  const at: Path | undefined = {
    vault: ['BackupVaultName'], lag: ['BackupVaultName'], plan: ['BackupPlan', 'BackupPlanName'], selection: ['BackupSelection', 'SelectionName'],
    framework: ['FrameworkName'], report: ['ReportPlanName'], rtplan: ['RestoreTestingPlanName'], rtselection: ['RestoreTestingSelectionName'],
  }[kind];
  const names = ['vault', 'lag', 'plan', 'selection'].includes(kind) ? DASH_NAMES : UNDERSCORE_NAMES;
  const cur = getAt(base, at);
  if (typeof cur === 'string') for (const n of names) if (n !== cur) yield ['name', setAt(base, at, n)];
  if (kind === 'plan' && Array.isArray(base.BackupPlan?.BackupPlanRule)) {
    for (let i = 0; i < base.BackupPlan.BackupPlanRule.length; i++) {
      const r = getAt(base, ['BackupPlan', 'BackupPlanRule', i, 'RuleName']);
      if (typeof r === 'string') for (const n of DASH_NAMES) if (n !== r) yield ['name', setAt(base, ['BackupPlan', 'BackupPlanRule', i, 'RuleName'], n)];
    }
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const backup: ApiFamily = {
  name: 'backup',
  resourceTypes: Object.keys(KIND_OF),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-backup-')).sort(),
  translationLoss: {},
  notApplicable: {
    'pf-backup-vault-notification-aws-managed-key':
      'the failure is a notification that never arrives after a backup job runs (the probe custom resource starts a job and waits on SQS); every API call succeeds',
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
      if (ft && ft.Type === pass.Resources[id].Type) for (const [kind, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [kind, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const g of [gOmission, gValues, gDuplicates]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gNames(kind, base)) yield [k, withProps(pass, id, p)];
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
