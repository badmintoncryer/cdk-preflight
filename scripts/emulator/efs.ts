/**
 * emulator-sweep の EFS ファミリー（AWS::EFS::FileSystem / MountTarget / AccessPoint）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの EC2 の前提リソース（VPC、`AWS::EC2::VPCCidrBlock`、サブネット、
 * セキュリティグループ）をエミュレータの EC2 に作り（EFS の CreateMountTarget はサブネットとセキュリティグループを引く）、
 * ファイルシステムを論理 ID 順に `CreateFileSystem` で作って `available` まで待ち、CloudFormation のハンドラーと同じく
 * 別の呼び出しで `PutBackupPolicy` / `PutFileSystemPolicy` / `PutLifecycleConfiguration` / `UpdateFileSystemProtection` /
 * `CreateReplicationConfiguration` を送る。続けて `CreateMountTarget`、`CreateAccessPoint`（どちらも `available` まで待つ）。
 * 読み戻しは `DescribeFileSystems` / `DescribeLifecycleConfiguration` / `DescribeFileSystemPolicy` / `DescribeBackupPolicy` /
 * `DescribeReplicationConfigurations` / `DescribeMountTargets` + `DescribeMountTargetSecurityGroups` / `DescribeAccessPoints`。
 * 後片付けは逆順（アクセスポイント、マウントターゲットは消えるまで待つ、レプリケーションと複製先、ファイルシステム、EC2）。
 *
 * プロパティの名前は CloudFormation と API で同じ（PascalCase）。違うのは `FileSystemTags` / `AccessPointTags` -> `Tags`、
 * `FileSystemPolicy`（CloudFormation ではオブジェクト）-> `Policy`（JSON 文字列）、PosixUser / CreationInfo の数値
 * （CloudFormation では文字列）だけ。CreationToken は CloudFormation が生成するので呼び出しごとの乱数にし、
 * アクセスポイントの `ClientToken` も CloudFormation が自分の冪等トークンを使う（同じ `ClientToken` の 2 つのアクセスポイントは
 * どちらもデプロイできる、AGENTS.md の 2026-09-06 の実測）ので送らない。それ以外の知らない項目は MapperError。
 * CloudFormation のレジストリスキーマ（aws-efs-*.json）と SDK のモデル（client-efs 3.1189.0）を 2026-12-11 に突き合わせた。
 *
 * エミュレータ 1.0.1111 は KMS キーを引かない（存在しないキー ARN でも CreateFileSystem は通る、2026-12-11 に実測）ので、
 * キー ARN はそのまま送る。参照: Ref / Fn::GetAtt（作ったリソースの ID はトークンにして呼び出し時に置き換える）/ Fn::Sub /
 * Fn::Join / Fn::Select と、IPv6 サブネットの `Fn::Cidr`（VPC の `Ipv6CidrBlocks` を切るものだけ）。
 * 変異は EFS のリソースに 1 つずつ掛ける（EC2 の前提リソースは変えない）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as ec2 from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as efsSdk from '@aws-sdk/client-efs';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

export const FS = 'AWS::EFS::FileSystem';
export const MT = 'AWS::EFS::MountTarget';
export const AP = 'AWS::EFS::AccessPoint';
const VPC = 'AWS::EC2::VPC';
const VPC_CIDR = 'AWS::EC2::VPCCidrBlock';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

const EFS_TYPES: readonly string[] = [FS, MT, AP];
const EC2_TYPES: readonly string[] = [VPC, VPC_CIDR, SUBNET, SG];
/** 作る順（参照される側が先）。同じタイプの中は論理 ID 順。 */
const ORDER: readonly string[] = [VPC, VPC_CIDR, SUBNET, SG, FS, MT, AP];
const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- tokens

/** 呼び出しのときにしか決まらない値はトークンにしておく（API 入力は決定的、call が置き換える）。 */
export const TOKEN = {
  ref: (id: string) => `\${cdkpf:ref:${id}}`,
  att: (id: string, attr: string) => `\${cdkpf:att:${id}.${attr}}`,
  /** VPC の IPv6 ブロック（/56）を /bits に切った index 番目。 */
  cidr6: (vpcId: string, index: number, bits: number) => `\${cdkpf:cidr6:${vpcId}.${index}.${bits}}`,
  /** CloudFormation が生成する名前・トークン（呼び出しごとの乱数に替える）。 */
  name: (id: string) => `cdkpf-${id}-NAME`,
};
const TOKEN_RE = /\$\{cdkpf:(ref|att|cidr6):([^}]+)\}/g;

/** Ref / GetAtt で返せるもの（作った後に分かる値の名前）。 */
const ATTRS: Readonly<Record<string, readonly string[]>> = {
  [VPC]: ['VpcId', 'CidrBlock', 'DefaultSecurityGroup', 'Ipv6CidrBlock'],
  [VPC_CIDR]: [],
  [SUBNET]: ['SubnetId', 'VpcId', 'AvailabilityZone', 'AvailabilityZoneId', 'CidrBlock'],
  [SG]: ['GroupId', 'VpcId'],
  [FS]: ['FileSystemId', 'Arn'],
  [MT]: ['IpAddress'],
  [AP]: ['AccessPointId', 'Arn'],
};

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

type Resources = Record<string, any>;

function refValue(id: string, res: Resources, where: string): string {
  const t = res[id]?.Type;
  if (t !== undefined && ORDER.includes(t)) return TOKEN.ref(id);
  throw new MapperError(`${where}: Ref to ${JSON.stringify(id)} cannot be resolved`);
}

function attValue(id: string, attr: string, res: Resources, where: string): unknown {
  const t = res[id]?.Type;
  // VPC の Ipv6CidrBlocks はリスト（Amazon 提供の /56 を 1 つだけ扱う）
  if (t === VPC && attr === 'Ipv6CidrBlocks') return [TOKEN.att(id, 'Ipv6CidrBlock')];
  if (t !== undefined && ATTRS[t]?.includes(attr)) return TOKEN.att(id, attr);
  throw new MapperError(`${where}: Fn::GetAtt ${id}.${attr} cannot be resolved`);
}

const ATT_IPV6_RE = /^\$\{cdkpf:att:([^.}]+)\.Ipv6CidrBlock\}$/;

/** 値の中の組み込み関数を解決する（擬似パラメータと、作るリソースのトークン）。 */
export function resolveValue(v: unknown, res: Resources, where: string): unknown {
  if (typeof v === 'string') {
    if (v.includes('{{resolve:')) throw new MapperError(`${where}: dynamic reference ${v} is not mapped`);
    return v;
  }
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, res, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref !== 'string') throw new MapperError(`${where}: malformed Ref`);
    if (PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    return refValue(v.Ref, res, where);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    if (typeof id !== 'string' || typeof attr !== 'string') throw new MapperError(`${where}: malformed Fn::GetAtt`);
    return attValue(id, attr, res, where);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return resolveValue(v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, attr] = name.split('.');
      const x = attr === undefined ? refValue(id, res, where) : attValue(id, attr, res, where);
      if (typeof x !== 'string') throw new MapperError(`${where}: Fn::Sub variable \${${name}} is not a string`);
      return x;
    }), res, where);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = resolveValue(j[1], res, `${where}.Fn::Join`);
    if (!Array.isArray(parts)) throw new MapperError(`${where}: Fn::Join of a non-list`);
    return parts.map((p, i) => { if (typeof p !== 'string') throw new MapperError(`${where}.Fn::Join[${i}]: not a string`); return p; }).join(j[0]);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Select') {
    const s = v['Fn::Select'];
    if (!Array.isArray(s) || s.length !== 2) throw new MapperError(`${where}: malformed Fn::Select`);
    const i = Number(resolveValue(s[0], res, `${where}.Fn::Select[0]`));
    const list = resolveValue(s[1], res, `${where}.Fn::Select[1]`);
    if (!Array.isArray(list) || !Number.isInteger(i) || i < 0 || i >= list.length) throw new MapperError(`${where}: Fn::Select out of range`);
    return list[i];
  }
  if (keys.length === 1 && keys[0] === 'Fn::Cidr') {
    const c = v['Fn::Cidr'];
    if (!Array.isArray(c) || c.length !== 3) throw new MapperError(`${where}: malformed Fn::Cidr`);
    const block = resolveValue(c[0], res, `${where}.Fn::Cidr[0]`);
    const count = Number(c[1]);
    const hostBits = Number(c[2]);
    const m = typeof block === 'string' ? ATT_IPV6_RE.exec(block) : null;
    if (!m || !Number.isInteger(count) || count < 1 || count > 256 || hostBits !== 64) {
      throw new MapperError(`${where}: only Fn::Cidr of a VPC's Ipv6CidrBlocks into /64 is supported`);
    }
    return Array.from({ length: count }, (_x, i) => TOKEN.cidr6(m[1], i, 128 - hostBits));
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], res, `${where}.${k}`);
  return out;
}

/** IPv6 の CIDR（/56 など）を /bits に切った index 番目。 */
export function ipv6Subnet(block: string, index: number, bits: number): string {
  const [addr, lenS] = block.split('/');
  const len = Number(lenS);
  const halves = addr.split('::');
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
  const groups = [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail];
  let n = groups.reduce((acc, g) => (acc << 16n) | BigInt(parseInt(g || '0', 16)), 0n);
  if (bits < len || index >= 2 ** (bits - len)) throw new MapperError(`cannot cut ${block} into /${bits} #${index}`);
  n |= BigInt(index) << BigInt(128 - bits);
  const out: string[] = [];
  for (let i = 7; i >= 0; i--) out.push(((n >> BigInt(i * 16)) & 0xffffn).toString(16));
  return `${out.join(':')}/${bits}`;
}

// ---------------------------------------------------------------- mapping

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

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

function strList(v: unknown, where: string): string[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((x, i) => str(x, `${where}[${i}]`));
}

function obj(v: unknown, where: string): Record<string, any> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  return v;
}

function tags(v: unknown, where: string): { Key: string; Value: string }[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((t, i) => {
    const o = obj(t, `${where}[${i}]`);
    only(o, ['Key', 'Value'], `${where}[${i}]`);
    return { Key: str(o.Key, `${where}[${i}].Key`), Value: str(o.Value, `${where}[${i}].Value`) };
  });
}

/** 値が在るものだけを残す。 */
function set(o: Record<string, any>, k: string, v: unknown, f: (x: unknown, w: string) => unknown, where: string): void {
  if (v !== undefined) o[k] = f(v, `${where}.${k}`);
}

/** ファイルシステム 1 つの呼び出し（作成と、その後に CloudFormation が別に送る呼び出し）。 */
export interface FsInput {
  readonly create: Record<string, any>;
  readonly backupPolicy?: Record<string, any>;
  readonly policy?: Record<string, any>;
  readonly lifecyclePolicies?: Record<string, any>[];
  readonly protection?: Record<string, any>;
  readonly replication?: Record<string, any>;
}

export function mapFileSystem(id: string, p: Record<string, any>): FsInput {
  const w = `${id}.Properties`;
  only(p, ['AvailabilityZoneName', 'BackupPolicy', 'BypassPolicyLockoutSafetyCheck', 'Encrypted', 'FileSystemPolicy', 'FileSystemProtection',
    'FileSystemTags', 'KmsKeyId', 'LifecyclePolicies', 'PerformanceMode', 'ProvisionedThroughputInMibps', 'ReplicationConfiguration', 'ThroughputMode'], w);
  const create: Record<string, any> = { CreationToken: TOKEN.name(id) };
  set(create, 'PerformanceMode', p.PerformanceMode, str, w);
  set(create, 'Encrypted', p.Encrypted, bool, w);
  set(create, 'KmsKeyId', p.KmsKeyId, str, w);
  set(create, 'ThroughputMode', p.ThroughputMode, str, w);
  set(create, 'ProvisionedThroughputInMibps', p.ProvisionedThroughputInMibps, num, w);
  set(create, 'AvailabilityZoneName', p.AvailabilityZoneName, str, w);
  if (p.FileSystemTags !== undefined) create.Tags = tags(p.FileSystemTags, `${w}.FileSystemTags`);
  const out: { -readonly [K in keyof FsInput]: FsInput[K] } = { create };
  if (p.BackupPolicy !== undefined) {
    const b = obj(p.BackupPolicy, `${w}.BackupPolicy`);
    only(b, ['Status'], `${w}.BackupPolicy`);
    out.backupPolicy = { Status: str(b.Status, `${w}.BackupPolicy.Status`) };
  }
  if (p.FileSystemPolicy !== undefined) {
    const pol = p.FileSystemPolicy;
    if (!isObj(pol) && typeof pol !== 'string') throw new MapperError(`${w}.FileSystemPolicy: not an object`);
    out.policy = { Policy: typeof pol === 'string' ? pol : JSON.stringify(pol) };
    if (p.BypassPolicyLockoutSafetyCheck !== undefined) out.policy.BypassPolicyLockoutSafetyCheck = bool(p.BypassPolicyLockoutSafetyCheck, `${w}.BypassPolicyLockoutSafetyCheck`);
  } else if (p.BypassPolicyLockoutSafetyCheck !== undefined) {
    // ポリシーが無ければ CloudFormation は PutFileSystemPolicy を送らない（値は捨てられる）
    bool(p.BypassPolicyLockoutSafetyCheck, `${w}.BypassPolicyLockoutSafetyCheck`);
  }
  if (p.LifecyclePolicies !== undefined) {
    if (!Array.isArray(p.LifecyclePolicies)) throw new MapperError(`${w}.LifecyclePolicies: not a list`);
    out.lifecyclePolicies = p.LifecyclePolicies.map((x: unknown, i: number) => {
      const lw = `${w}.LifecyclePolicies[${i}]`;
      const o = obj(x, lw);
      only(o, ['TransitionToIA', 'TransitionToArchive', 'TransitionToPrimaryStorageClass'], lw);
      const r: Record<string, any> = {};
      for (const k of ['TransitionToIA', 'TransitionToArchive', 'TransitionToPrimaryStorageClass']) set(r, k, o[k], str, lw);
      return r;
    });
  }
  if (p.FileSystemProtection !== undefined) {
    const fp = obj(p.FileSystemProtection, `${w}.FileSystemProtection`);
    only(fp, ['ReplicationOverwriteProtection'], `${w}.FileSystemProtection`);
    if (fp.ReplicationOverwriteProtection !== undefined) {
      out.protection = { ReplicationOverwriteProtection: str(fp.ReplicationOverwriteProtection, `${w}.FileSystemProtection.ReplicationOverwriteProtection`) };
    }
  }
  if (p.ReplicationConfiguration !== undefined) {
    const rc = obj(p.ReplicationConfiguration, `${w}.ReplicationConfiguration`);
    only(rc, ['Destinations'], `${w}.ReplicationConfiguration`);
    if (!Array.isArray(rc.Destinations)) throw new MapperError(`${w}.ReplicationConfiguration.Destinations: not a list`);
    out.replication = {
      Destinations: rc.Destinations.map((d: unknown, i: number) => {
        const dw = `${w}.ReplicationConfiguration.Destinations[${i}]`;
        const o = obj(d, dw);
        // Status / StatusMessage は CloudFormation の読み取り専用（書けば CloudFormation が拒む）
        only(o, ['Region', 'AvailabilityZoneName', 'KmsKeyId', 'FileSystemId', 'RoleArn'], dw);
        const r: Record<string, any> = {};
        for (const k of ['Region', 'AvailabilityZoneName', 'KmsKeyId', 'FileSystemId', 'RoleArn']) set(r, k, o[k], str, dw);
        return r;
      }),
    };
  }
  return out;
}

export function mapMountTarget(id: string, p: Record<string, any>): Record<string, any> {
  const w = `${id}.Properties`;
  only(p, ['FileSystemId', 'SubnetId', 'SecurityGroups', 'IpAddress', 'Ipv6Address', 'IpAddressType'], w);
  const o: Record<string, any> = {};
  set(o, 'FileSystemId', p.FileSystemId, str, w);
  set(o, 'SubnetId', p.SubnetId, str, w);
  set(o, 'SecurityGroups', p.SecurityGroups, strList, w);
  set(o, 'IpAddress', p.IpAddress, str, w);
  set(o, 'Ipv6Address', p.Ipv6Address, str, w);
  set(o, 'IpAddressType', p.IpAddressType, str, w);
  return o;
}

export function mapAccessPoint(id: string, p: Record<string, any>): Record<string, any> {
  const w = `${id}.Properties`;
  only(p, ['FileSystemId', 'ClientToken', 'AccessPointTags', 'PosixUser', 'RootDirectory'], w);
  const o: Record<string, any> = {};
  set(o, 'FileSystemId', p.FileSystemId, str, w);
  // ClientToken は送らない（CloudFormation が自分の冪等トークンを使う。型だけ確かめる）
  if (p.ClientToken !== undefined) str(p.ClientToken, `${w}.ClientToken`);
  if (p.AccessPointTags !== undefined) o.Tags = tags(p.AccessPointTags, `${w}.AccessPointTags`);
  if (p.PosixUser !== undefined) {
    const u = obj(p.PosixUser, `${w}.PosixUser`);
    only(u, ['Uid', 'Gid', 'SecondaryGids'], `${w}.PosixUser`);
    const r: Record<string, any> = {};
    set(r, 'Uid', u.Uid, num, `${w}.PosixUser`);
    set(r, 'Gid', u.Gid, num, `${w}.PosixUser`);
    if (u.SecondaryGids !== undefined) {
      if (!Array.isArray(u.SecondaryGids)) throw new MapperError(`${w}.PosixUser.SecondaryGids: not a list`);
      r.SecondaryGids = u.SecondaryGids.map((x: unknown, i: number) => num(x, `${w}.PosixUser.SecondaryGids[${i}]`));
    }
    o.PosixUser = r;
  }
  if (p.RootDirectory !== undefined) {
    const d = obj(p.RootDirectory, `${w}.RootDirectory`);
    only(d, ['Path', 'CreationInfo'], `${w}.RootDirectory`);
    const r: Record<string, any> = {};
    set(r, 'Path', d.Path, str, `${w}.RootDirectory`);
    if (d.CreationInfo !== undefined) {
      const ci = obj(d.CreationInfo, `${w}.RootDirectory.CreationInfo`);
      only(ci, ['OwnerUid', 'OwnerGid', 'Permissions'], `${w}.RootDirectory.CreationInfo`);
      const c: Record<string, any> = {};
      set(c, 'OwnerUid', ci.OwnerUid, num, `${w}.RootDirectory.CreationInfo`);
      set(c, 'OwnerGid', ci.OwnerGid, num, `${w}.RootDirectory.CreationInfo`);
      set(c, 'Permissions', ci.Permissions, str, `${w}.RootDirectory.CreationInfo`);
      r.CreationInfo = c;
    }
    o.RootDirectory = r;
  }
  return o;
}

function mapEc2(id: string, type: string, p: Record<string, any>): Record<string, any> {
  const w = `${id}.Properties`;
  const o: Record<string, any> = {};
  switch (type) {
    case VPC:
      only(p, ['CidrBlock', 'EnableDnsHostnames', 'EnableDnsSupport'], w);
      set(o, 'CidrBlock', p.CidrBlock, str, w);
      return o;
    case VPC_CIDR:
      only(p, ['VpcId', 'AmazonProvidedIpv6CidrBlock', 'CidrBlock'], w);
      set(o, 'VpcId', p.VpcId, str, w);
      set(o, 'AmazonProvidedIpv6CidrBlock', p.AmazonProvidedIpv6CidrBlock, bool, w);
      set(o, 'CidrBlock', p.CidrBlock, str, w);
      return o;
    case SUBNET:
      only(p, ['VpcId', 'CidrBlock', 'AvailabilityZone', 'AvailabilityZoneId', 'Ipv6CidrBlock', 'Ipv6Native', 'AssignIpv6AddressOnCreation'], w);
      for (const k of ['VpcId', 'CidrBlock', 'AvailabilityZone', 'AvailabilityZoneId', 'Ipv6CidrBlock']) set(o, k, p[k], str, w);
      set(o, 'Ipv6Native', p.Ipv6Native, bool, w);
      set(o, 'AssignIpv6AddressOnCreation', p.AssignIpv6AddressOnCreation, bool, w);
      return o;
    default:
      only(p, ['GroupDescription', 'GroupName', 'VpcId'], w);
      o.Description = str(p.GroupDescription, `${w}.GroupDescription`);
      o.GroupName = p.GroupName === undefined ? TOKEN.name(id) : str(p.GroupName, `${w}.GroupName`);
      set(o, 'VpcId', p.VpcId, str, w);
      return o;
  }
}

export interface Step { readonly id: string; readonly type: string; readonly input: any }
export interface EfsApiInput { readonly steps: Step[] }

export function toApiInput(template: any): EfsApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  only(template, ['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'], 'template');
  const res: Resources = template.Resources;
  const steps: Step[] = [];
  for (const id of Object.keys(res).sort()) {
    const r = res[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    only(r, TOP_FIELDS, id);
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    const type = String(r.Type);
    if (!ORDER.includes(type)) throw new MapperError(`${id}: resource type ${type} is not mapped`);
    const raw = r.Properties === undefined ? {} : r.Properties;
    if (!isObj(raw)) throw new MapperError(`${id}.Properties: not an object`);
    const p = resolveValue(raw, res, `${id}.Properties`) as Record<string, any>;
    let input: any;
    if (type === FS) input = mapFileSystem(id, p);
    else if (type === MT) input = mapMountTarget(id, p);
    else if (type === AP) input = mapAccessPoint(id, p);
    else input = mapEc2(id, type, p);
    steps.push({ id, type, input });
  }
  if (!steps.some((s) => EFS_TYPES.includes(s.type))) throw new MapperError('no AWS::EFS resource');
  steps.sort((a, b) => ORDER.indexOf(a.type) - ORDER.indexOf(b.type) || a.id.localeCompare(b.id));
  return { steps };
}

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, values: Record<string, string>, names: Record<string, string>): T {
  const s = JSON.stringify(v).replace(TOKEN_RE, (m, kind: string, body: string) => {
    if (kind === 'cidr6') {
      const [vpc, index, bits] = body.split('.');
      const block = values[TOKEN.att(vpc, 'Ipv6CidrBlock')];
      if (block === undefined) throw new MapperError(`unresolved ${m}`);
      return ipv6Subnet(block, Number(index), Number(bits));
    }
    const x = values[m];
    if (x === undefined) throw new MapperError(`unresolved ${m}`);
    return x;
  });
  const out = JSON.parse(s);
  const walk = (x: any): any => {
    if (typeof x === 'string') return names[x] ?? x;
    if (Array.isArray(x)) return x.map(walk);
    if (isObj(x)) return Object.fromEntries(Object.entries(x).map(([k, y]) => [k, walk(y)]));
    return x;
  };
  return walk(out);
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly efs: efsSdk.EFSClient; readonly ec2: ec2.EC2Client; readonly conn: EmulatorConnection }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const cfg = clientConfig(conn);
    const host = new URL(conn.endpoint).hostname;
    c = { efs: new efsSdk.EFSClient(cfg), ec2: new ec2.EC2Client(cfg), conn };
    localOnly(c.efs, host);
    localOnly(c.ec2, host);
    clientCache.set(conn, c);
  }
  return c;
}

/** 複製先のリージョンの EFS クライアント（後片付けで複製先のファイルシステムを消すため。宛先は同じエミュレータ）。 */
const regionClients = new Map<string, efsSdk.EFSClient>();
function efsIn(conn: EmulatorConnection, region: string): efsSdk.EFSClient {
  const key = `${conn.endpoint} ${region}`;
  let c = regionClients.get(key);
  if (!c) {
    c = new efsSdk.EFSClient({ ...clientConfig(conn), region });
    localOnly(c, new URL(conn.endpoint).hostname);
    regionClients.set(key, c);
  }
  return c;
}

const notFound = (e: any) => /NotFound|does not exist/i.test(String(serviceError(e)?.code ?? '') + ' ' + String(serviceError(e)?.message ?? ''));

/** 遷移中（creating / updating / deleting）でなくなるまで待つ。 */
async function settle(get: () => Promise<string | undefined>): Promise<string | undefined> {
  let s: string | undefined;
  for (let i = 0; i < 120; i++) {
    s = await get();
    if (s === undefined || !/^(creating|updating|deleting|enabling|disabling|pending)$/i.test(s)) return s;
    await sleep(250);
  }
  return s;
}

/** 消えるまで待つ（Describe が NotFound か空を返すまで）。 */
async function gone(get: () => Promise<boolean>): Promise<void> {
  for (let i = 0; i < 160; i++) {
    try {
      if (!(await get())) return;
    } catch (e) {
      if (notFound(e)) return;
      throw e;
    }
    await sleep(250);
  }
}

async function createEc2(c: ec2.EC2Client, s: Step, sent: Record<string, any>, values: Record<string, string>, cleanup: (() => Promise<unknown>)[]): Promise<void> {
  const put = (attrs: Record<string, string | undefined>, ref: string) => {
    values[TOKEN.ref(s.id)] = ref;
    for (const [k, v] of Object.entries(attrs)) if (v !== undefined) values[TOKEN.att(s.id, k)] = v;
  };
  switch (s.type) {
    case VPC: {
      const v = (await c.send(new ec2.CreateVpcCommand(sent as any))).Vpc!;
      cleanup.push(() => c.send(new ec2.DeleteVpcCommand({ VpcId: v.VpcId })));
      const sg = (await c.send(new ec2.DescribeSecurityGroupsCommand({ Filters: [{ Name: 'vpc-id', Values: [v.VpcId!] }, { Name: 'group-name', Values: ['default'] }] }))).SecurityGroups?.[0]?.GroupId;
      put({ VpcId: v.VpcId, CidrBlock: v.CidrBlock, DefaultSecurityGroup: sg }, v.VpcId!);
      return;
    }
    case VPC_CIDR: {
      const a = await c.send(new ec2.AssociateVpcCidrBlockCommand(sent as any));
      const assoc = a.Ipv6CidrBlockAssociation ?? a.CidrBlockAssociation;
      cleanup.push(() => c.send(new ec2.DisassociateVpcCidrBlockCommand({ AssociationId: assoc?.AssociationId })));
      // VPC の Ipv6CidrBlocks（GetAtt）はこの関連付けで決まる
      const vpcRef = Object.entries(values).find(([k, v]) => v === sent.VpcId && k.startsWith('${cdkpf:ref:'));
      if (vpcRef && a.Ipv6CidrBlockAssociation?.Ipv6CidrBlock) {
        values[TOKEN.att(vpcRef[0].slice('${cdkpf:ref:'.length, -1), 'Ipv6CidrBlock')] = a.Ipv6CidrBlockAssociation.Ipv6CidrBlock;
      }
      put({}, assoc?.AssociationId ?? `cdkpf-${s.id}`);
      return;
    }
    case SUBNET: {
      const sn = (await c.send(new ec2.CreateSubnetCommand({ ...sent, AssignIpv6AddressOnCreation: undefined } as any))).Subnet!;
      cleanup.push(() => c.send(new ec2.DeleteSubnetCommand({ SubnetId: sn.SubnetId })));
      if (sent.AssignIpv6AddressOnCreation !== undefined) {
        await c.send(new ec2.ModifySubnetAttributeCommand({ SubnetId: sn.SubnetId, AssignIpv6AddressOnCreation: { Value: sent.AssignIpv6AddressOnCreation } }));
      }
      put({ SubnetId: sn.SubnetId, VpcId: sn.VpcId, AvailabilityZone: sn.AvailabilityZone, AvailabilityZoneId: sn.AvailabilityZoneId, CidrBlock: sn.CidrBlock }, sn.SubnetId!);
      return;
    }
    default: {
      const g = await c.send(new ec2.CreateSecurityGroupCommand(sent as any));
      cleanup.push(() => c.send(new ec2.DeleteSecurityGroupCommand({ GroupId: g.GroupId })));
      put({ GroupId: g.GroupId, VpcId: sent.VpcId }, g.GroupId!);
    }
  }
}

/** 往復比較の対象（送ったもののうち Describe に戻るもの）。 */
export function fsView(create: Record<string, any>): Record<string, any> {
  const w = clone(create);
  delete w.CreationToken;
  delete w.Tags;
  // KmsKeyId はキー ID でも ARN でも送れ、Describe は ARN で返す
  delete w.KmsKeyId;
  return w;
}

const tagSet = (t: unknown) => (Array.isArray(t) ? t : []).map((x: any) => `${x.Key}=${x.Value}`).sort();
const parseJson = (s: unknown): unknown => { try { return typeof s === 'string' ? JSON.parse(s) : s; } catch { return s; } };
const same = (a: unknown, b: unknown) => JSON.stringify(canonicalJson(a)) === JSON.stringify(canonicalJson(b));

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: EfsApiInput;
  try {
    api = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = clients(conn);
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
  const values: Record<string, string> = {};
  const names: Record<string, string> = {};
  const hex = randomBytes(4).toString('hex');
  for (const s of api.steps) names[TOKEN.name(s.id)] = `cdkpf-${s.id}-${hex}`;
  const created: { step: Step; sent: any; key: string }[] = [];
  try {
    for (const s of api.steps) {
      let sent: any;
      try {
        sent = replaceTokens(s.input, values, names);
      } catch (e) {
        return fail(`tokens ${s.id}`, e);
      }
      if (EC2_TYPES.includes(s.type)) {
        try {
          await createEc2(c.ec2, s, sent, values, cleanup);
        } catch (e) {
          return fail(`ec2 ${s.type} ${s.id}`, e);
        }
        continue;
      }
      if (s.type === FS) {
        const f = sent as FsInput;
        let fsId: string;
        try {
          const r = await c.efs.send(new efsSdk.CreateFileSystemCommand(f.create as any));
          fsId = r.FileSystemId!;
          values[TOKEN.ref(s.id)] = fsId;
          values[TOKEN.att(s.id, 'FileSystemId')] = fsId;
          values[TOKEN.att(s.id, 'Arn')] = r.FileSystemArn!;
        } catch (e) {
          return reject(e, `create ${s.id}`);
        }
        cleanup.push(async () => {
          // レプリケーションがあれば先に外し、複製先も消す
          const reps = await c.efs.send(new efsSdk.DescribeReplicationConfigurationsCommand({ FileSystemId: fsId })).then((x) => x.Replications ?? [], () => []);
          for (const rep of reps) {
            await c.efs.send(new efsSdk.DeleteReplicationConfigurationCommand({ SourceFileSystemId: fsId })).catch(() => undefined);
            await gone(async () => ((await c.efs.send(new efsSdk.DescribeReplicationConfigurationsCommand({ FileSystemId: fsId }))).Replications ?? []).length > 0);
            for (const d of rep.Destinations ?? []) {
              if (!d.FileSystemId || !d.Region) continue;
              const dc = d.Region === REGION ? c.efs : efsIn(c.conn, d.Region);
              await dc.send(new efsSdk.UpdateFileSystemProtectionCommand({ FileSystemId: d.FileSystemId, ReplicationOverwriteProtection: 'ENABLED' })).catch(() => undefined);
              await dc.send(new efsSdk.DeleteFileSystemCommand({ FileSystemId: d.FileSystemId })).catch(() => undefined);
            }
          }
          await c.efs.send(new efsSdk.DeleteFileSystemCommand({ FileSystemId: fsId }));
          await gone(async () => ((await c.efs.send(new efsSdk.DescribeFileSystemsCommand({ FileSystemId: fsId }))).FileSystems ?? []).length > 0);
        });
        try {
          const st = await settle(async () => (await c.efs.send(new efsSdk.DescribeFileSystemsCommand({ FileSystemId: fsId }))).FileSystems?.[0]?.LifeCycleState);
          if (st !== 'available') return st === 'error' ? { outcome: 'rejected', errorCode: 'FileSystemError', errorMessage: `file system ${s.id} is in state error` } : fail(`settle ${s.id}`, new Error(`state ${st}`));
        } catch (e) {
          return fail(`describe ${s.id}`, e);
        }
        try {
          if (f.backupPolicy) await c.efs.send(new efsSdk.PutBackupPolicyCommand({ FileSystemId: fsId, BackupPolicy: f.backupPolicy as any }));
        } catch (e) {
          return reject(e, `backup policy ${s.id}`);
        }
        try {
          if (f.policy) await c.efs.send(new efsSdk.PutFileSystemPolicyCommand({ FileSystemId: fsId, ...f.policy } as any));
        } catch (e) {
          return reject(e, `file system policy ${s.id}`);
        }
        try {
          if (f.lifecyclePolicies) await c.efs.send(new efsSdk.PutLifecycleConfigurationCommand({ FileSystemId: fsId, LifecyclePolicies: f.lifecyclePolicies as any }));
        } catch (e) {
          return reject(e, `lifecycle ${s.id}`);
        }
        try {
          if (f.protection) await c.efs.send(new efsSdk.UpdateFileSystemProtectionCommand({ FileSystemId: fsId, ...f.protection } as any));
        } catch (e) {
          return reject(e, `protection ${s.id}`);
        }
        try {
          if (f.replication) await c.efs.send(new efsSdk.CreateReplicationConfigurationCommand({ SourceFileSystemId: fsId, ...f.replication } as any));
        } catch (e) {
          return reject(e, `replication ${s.id}`);
        }
        created.push({ step: s, sent, key: fsId });
        continue;
      }
      if (s.type === MT) {
        let mtId: string;
        try {
          const r = await c.efs.send(new efsSdk.CreateMountTargetCommand(sent));
          mtId = r.MountTargetId!;
          values[TOKEN.ref(s.id)] = mtId;
          if (r.IpAddress) values[TOKEN.att(s.id, 'IpAddress')] = r.IpAddress;
        } catch (e) {
          return reject(e, `create ${s.id}`);
        }
        cleanup.push(async () => {
          await c.efs.send(new efsSdk.DeleteMountTargetCommand({ MountTargetId: mtId }));
          await gone(async () => ((await c.efs.send(new efsSdk.DescribeMountTargetsCommand({ MountTargetId: mtId }))).MountTargets ?? []).length > 0);
        });
        try {
          const st = await settle(async () => (await c.efs.send(new efsSdk.DescribeMountTargetsCommand({ MountTargetId: mtId }))).MountTargets?.[0]?.LifeCycleState);
          if (st !== 'available') return st === 'error' ? { outcome: 'rejected', errorCode: 'MountTargetError', errorMessage: `mount target ${s.id} is in state error` } : fail(`settle ${s.id}`, new Error(`state ${st}`));
        } catch (e) {
          return fail(`describe ${s.id}`, e);
        }
        created.push({ step: s, sent, key: mtId });
        continue;
      }
      let apId: string;
      try {
        const r = await c.efs.send(new efsSdk.CreateAccessPointCommand({ ...sent, ClientToken: `cdkpf-${s.id}-${randomBytes(8).toString('hex')}` }));
        apId = r.AccessPointId!;
        values[TOKEN.ref(s.id)] = apId;
        values[TOKEN.att(s.id, 'AccessPointId')] = apId;
        values[TOKEN.att(s.id, 'Arn')] = r.AccessPointArn!;
      } catch (e) {
        return reject(e, `create ${s.id}`);
      }
      cleanup.push(() => c.efs.send(new efsSdk.DeleteAccessPointCommand({ AccessPointId: apId })));
      try {
        const st = await settle(async () => (await c.efs.send(new efsSdk.DescribeAccessPointsCommand({ AccessPointId: apId }))).AccessPoints?.[0]?.LifeCycleState);
        if (st !== 'available') return st === 'error' ? { outcome: 'rejected', errorCode: 'AccessPointError', errorMessage: `access point ${s.id} is in state error` } : fail(`settle ${s.id}`, new Error(`state ${st}`));
      } catch (e) {
        return fail(`describe ${s.id}`, e);
      }
      created.push({ step: s, sent, key: apId });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      try {
        mismatches.push(...await roundTrip(c.efs, x.step, x.sent, x.key));
      } catch (e) {
        return fail(`get ${x.step.id}`, e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

async function roundTrip(c: efsSdk.EFSClient, s: Step, sent: any, key: string): Promise<string[]> {
  const out: string[] = [];
  const at = `${s.id}.`;
  if (s.type === FS) {
    const f = sent as FsInput;
    const got = (await c.send(new efsSdk.DescribeFileSystemsCommand({ FileSystemId: key }))).FileSystems?.[0] ?? {};
    out.push(...subsetMismatches(canonicalJson(fsView(f.create)), canonicalJson(got), at));
    if (f.create.Tags !== undefined && !same(tagSet(f.create.Tags), tagSet((got as any).Tags))) out.push(`${at}Tags: differ in Describe response`);
    if (f.lifecyclePolicies) {
      const lp = (await c.send(new efsSdk.DescribeLifecycleConfigurationCommand({ FileSystemId: key }))).LifecyclePolicies ?? [];
      if (!same(f.lifecyclePolicies, lp)) out.push(`${at}LifecyclePolicies: submitted ${JSON.stringify(f.lifecyclePolicies)} != returned ${JSON.stringify(lp)}`);
    }
    if (f.policy) {
      const p = (await c.send(new efsSdk.DescribeFileSystemPolicyCommand({ FileSystemId: key }))).Policy;
      if (!same(parseJson(f.policy.Policy), parseJson(p))) out.push(`${at}FileSystemPolicy: differs in Describe response`);
    }
    if (f.backupPolicy) {
      const b = (await c.send(new efsSdk.DescribeBackupPolicyCommand({ FileSystemId: key }))).BackupPolicy;
      // ENABLING / DISABLING は ENABLED / DISABLED へ向かう途中
      const st = String(b?.Status ?? '').replace(/^ENABLING$/, 'ENABLED').replace(/^DISABLING$/, 'DISABLED');
      out.push(...subsetMismatches(canonicalJson(f.backupPolicy), canonicalJson({ ...b, Status: st }), `${at}BackupPolicy.`));
    }
    if (f.protection) {
      out.push(...subsetMismatches(canonicalJson(f.protection), canonicalJson((got as any).FileSystemProtection ?? {}), `${at}FileSystemProtection.`));
    }
    if (f.replication) {
      const r = (await c.send(new efsSdk.DescribeReplicationConfigurationsCommand({ FileSystemId: key }))).Replications?.[0];
      // 複製先の AvailabilityZoneName はエミュレータの Describe に戻らない（2026-12-11）ので、Region だけを比べる
      const want = (f.replication.Destinations as any[]).map((d) => ({ Region: d.Region }));
      out.push(...subsetMismatches(canonicalJson(want), canonicalJson(r?.Destinations ?? []), `${at}ReplicationConfiguration.Destinations.`));
    }
    return out;
  }
  if (s.type === MT) {
    const got = (await c.send(new efsSdk.DescribeMountTargetsCommand({ MountTargetId: key }))).MountTargets?.[0] ?? {};
    const view = clone(sent);
    delete view.SecurityGroups;
    delete view.IpAddressType;
    out.push(...subsetMismatches(canonicalJson(view), canonicalJson(got), at));
    if (Array.isArray(sent.SecurityGroups)) {
      const sg = (await c.send(new efsSdk.DescribeMountTargetSecurityGroupsCommand({ MountTargetId: key }))).SecurityGroups ?? [];
      if (!same([...new Set(sent.SecurityGroups)].sort(), [...new Set(sg)].sort())) out.push(`${at}SecurityGroups: submitted ${JSON.stringify(sent.SecurityGroups)} != returned ${JSON.stringify(sg)}`);
    }
    return out;
  }
  const got = (await c.send(new efsSdk.DescribeAccessPointsCommand({ AccessPointId: key }))).AccessPoints?.[0] ?? {};
  const view = clone(sent);
  delete view.Tags;
  out.push(...subsetMismatches(canonicalJson(view), canonicalJson(got), at));
  if (sent.Tags !== undefined && !same(tagSet(sent.Tags), tagSet((got as any).Tags))) out.push(`${at}Tags: differ in Describe response`);
  return out;
}

// ---------------------------------------------------------------- template helpers

type P = Record<string, any>;
type PathT = (string | number)[];
type Gen = Iterable<readonly [string, P]>;

/** 変異の対象にする EFS リソース（論理 ID 順）。 */
export function targetsOf(template: any): string[] {
  const rs: Record<string, any> = template?.Resources ?? {};
  return Object.keys(rs).sort().filter((x) => EFS_TYPES.includes(rs[x]?.Type));
}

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

const DAYS = ['AFTER_1_DAY', 'AFTER_7_DAYS', 'AFTER_14_DAYS', 'AFTER_30_DAYS', 'AFTER_60_DAYS', 'AFTER_90_DAYS', 'AFTER_180_DAYS', 'AFTER_270_DAYS', 'AFTER_365_DAYS'];
const ENUMS: Record<string, unknown[]> = {
  PerformanceMode: ['generalPurpose', 'maxIO', 'GENERAL_PURPOSE'],
  ThroughputMode: ['bursting', 'provisioned', 'elastic', 'Elastic'],
  TransitionToIA: DAYS,
  TransitionToArchive: DAYS,
  TransitionToPrimaryStorageClass: ['AFTER_1_ACCESS', 'AFTER_1_DAY'],
  Status: ['ENABLED', 'DISABLED', 'ENABLING', 'DISABLING', 'enabled'],
  ReplicationOverwriteProtection: ['ENABLED', 'DISABLED', 'REPLICATING'],
  IpAddressType: ['IPV4_ONLY', 'IPV6_ONLY', 'DUAL_STACK', 'ipv4_only'],
  AvailabilityZoneName: ['us-east-1a', 'us-east-1b', 'us-east-1f', 'us-east-1z', 'us-west-2a', 'use1-az1'],
  Region: ['us-west-2', 'us-east-1', 'eu-west-1', 'us-east-2', 'us-west-9'],
  Permissions: ['755', '0755', '777', '7777', '0', '888', '1755', '75'],
  Path: ['/', '/a', '/a/b', 'a', '/a/', '//a', `/${'p'.repeat(99)}`, `/${'p'.repeat(100)}`, '/a b', '/../a'],
  ProvisionedThroughputInMibps: [0, 1, 0.5, 1024, 3414, 3415, 10240],
};

function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, 4294967295, 4294967296])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    const enums = ENUMS[key];
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'number' && !enums) for (const n of numberSamples(v)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'string' && /^\d+$/.test(v) && !enums) for (const n of numberSamples(Number(v))) yield ['number', setAt(base, at, String(n))];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums && key !== 'Value' && key !== 'Key') yield ['empty-string', setAt(base, at, '')];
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
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

/** タイプごとに、pass テンプレートに無い項目を足してみる。 */
const ADDITIONS: Record<string, [string, unknown][]> = {
  [FS]: [
    ['PerformanceMode', 'maxIO'],
    ['ThroughputMode', 'elastic'],
    ['ThroughputMode', 'provisioned'],
    ['ThroughputMode', 'bursting'],
    ['ProvisionedThroughputInMibps', 10],
    ['AvailabilityZoneName', 'us-east-1a'],
    ['Encrypted', true],
    ['Encrypted', false],
    ['KmsKeyId', 'arn:aws:kms:us-east-1:000000000000:key/11111111-2222-3333-4444-555555555555'],
    ['BackupPolicy', { Status: 'ENABLED' }],
    ['FileSystemProtection', { ReplicationOverwriteProtection: 'DISABLED' }],
    ['LifecyclePolicies', [{ TransitionToIA: 'AFTER_30_DAYS' }]],
    ['LifecyclePolicies', [{ TransitionToArchive: 'AFTER_90_DAYS' }]],
    ['LifecyclePolicies', [{ TransitionToIA: 'AFTER_30_DAYS' }, { TransitionToArchive: 'AFTER_30_DAYS' }]],
    ['LifecyclePolicies', [{ TransitionToIA: 'AFTER_30_DAYS' }, { TransitionToPrimaryStorageClass: 'AFTER_1_ACCESS' }]],
    ['LifecyclePolicies', [{ TransitionToPrimaryStorageClass: 'AFTER_1_ACCESS' }]],
    ['LifecyclePolicies', []],
    ['ReplicationConfiguration', { Destinations: [{ Region: 'us-west-2' }] }],
    ['ReplicationConfiguration', { Destinations: [{ Region: 'us-west-2', AvailabilityZoneName: 'us-west-2a' }] }],
    ['ReplicationConfiguration', { Destinations: [{ Region: 'us-east-1' }] }],
    ['ReplicationConfiguration', { Destinations: [{ Region: 'us-west-2' }, { Region: 'eu-west-1' }] }],
    ['ReplicationConfiguration', { Destinations: [] }],
    ['FileSystemPolicy', { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: '*' }, Action: 'elasticfilesystem:ClientMount', Resource: '*' }] }],
    ['FileSystemPolicy', { Version: '2012-10-17', Statement: [{ Effect: 'Deny', Principal: { AWS: '*' }, Action: 'elasticfilesystem:PutFileSystemPolicy', Resource: '*' }] }],
    ['FileSystemPolicy', { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: '*' }, Action: 'elasticfilesystem:NoSuchAction', Resource: '*' }] }],
    ['FileSystemPolicy', { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: '*' }, Action: 's3:GetObject', Resource: '*' }] }],
    ['FileSystemPolicy', { Version: '2012-10-17', Statement: [] }],
    ['FileSystemPolicy', {}],
    ['BypassPolicyLockoutSafetyCheck', true],
    ['FileSystemTags', [{ Key: 'Name', Value: 'n'.repeat(256) }]],
    ['FileSystemTags', [{ Key: 'aws:x', Value: 'v' }]],
    ['FileSystemTags', [{ Key: 'k', Value: 'a' }, { Key: 'k', Value: 'b' }]],
  ],
  [MT]: [
    ['IpAddress', '10.0.1.4'],
    ['IpAddress', '10.0.1.0'],
    ['IpAddress', '10.0.1.255'],
    ['IpAddress', '10.0.1.5'],
    ['IpAddress', '10.0.9.5'],
    ['IpAddress', 'not-an-ip'],
    ['IpAddressType', 'IPV4_ONLY'],
    ['IpAddressType', 'DUAL_STACK'],
    ['IpAddressType', 'IPV6_ONLY'],
    ['Ipv6Address', '2600:1f18::5'],
    ['SecurityGroups', []],
  ],
  [AP]: [
    ['PosixUser', { Uid: '1000', Gid: '1000' }],
    ['PosixUser', { Uid: '1000', Gid: '1000', SecondaryGids: Array.from({ length: 17 }, (_x, i) => String(i + 1)) }],
    ['PosixUser', { Uid: '1000', Gid: '1000', SecondaryGids: Array.from({ length: 16 }, (_x, i) => String(i + 1)) }],
    ['PosixUser', { Uid: '-1', Gid: '1000' }],
    ['RootDirectory', { Path: '/export' }],
    ['RootDirectory', { Path: '/export', CreationInfo: { OwnerUid: '1000', OwnerGid: '1000', Permissions: '755' } }],
    ['RootDirectory', { Path: '/', CreationInfo: { OwnerUid: '1000', OwnerGid: '1000', Permissions: '755' } }],
    ['RootDirectory', { Path: '/export', CreationInfo: { OwnerUid: '1000', OwnerGid: '1000', Permissions: '7777' } }],
    ['RootDirectory', { Path: 'export' }],
    ['RootDirectory', { Path: `/${'d'.repeat(100)}` }],
    ['RootDirectory', { CreationInfo: { OwnerUid: '1000', OwnerGid: '1000', Permissions: '755' } }],
    ['AccessPointTags', [{ Key: 'k', Value: 'v' }]],
    ['AccessPointTags', [{ Key: 'aws:x', Value: 'v' }]],
    ['ClientToken', 't'.repeat(65)],
  ],
};

function* gAdditions(type: string, base: P): Gen {
  for (const [k, v] of ADDITIONS[type] ?? []) if (JSON.stringify(base[k]) !== JSON.stringify(v)) yield ['addition', { ...clone(base), [k]: clone(v) }];
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const efs: ApiFamily = {
  name: 'efs',
  resourceTypes: [FS, MT, AP],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-efs-')).sort(),
  translationLoss: {},
  notApplicable: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    for (const id of targetsOf(pass)) {
      const type = pass.Resources[id].Type;
      const base = clone(propsAt(pass, id));
      if (fail?.Resources?.[id]?.Type === type) for (const [kind, p] of gFromFail(base, propsAt(fail, id))) yield [kind, withProps(pass, id, p)];
      for (const g of [gOmission, gValues, gDuplicates]) for (const [kind, p] of g(base)) yield [kind, withProps(pass, id, p)];
      for (const [kind, p] of gAdditions(type, base)) yield [kind, withProps(pass, id, p)];
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of targetsOf(template)) {
      const props = propsAt(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    const ids = targetsOf(template);
    if (!ids.length) return `no ${FS}`;
    return Object.fromEntries(ids.map((id) => [id, propsAt(template, id)]));
  },
};
