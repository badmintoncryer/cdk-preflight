/**
 * emulator-sweep の MSK ファミリー:
 *   AWS::MSK::Configuration      -> CreateConfiguration
 *   AWS::MSK::Cluster            -> CreateCluster（ACTIVE まで待つ。FAILED は拒否）
 *   AWS::MSK::ServerlessCluster  -> CreateClusterV2（Serverless、ACTIVE まで待つ）
 *   AWS::MSK::BatchScramSecret   -> BatchAssociateScramSecret（UnprocessedScramSecrets が空でなければ拒否）
 *   AWS::MSK::ClusterPolicy      -> PutClusterPolicy
 *   AWS::MSK::Replicator         -> CreateReplicator（CREATING を抜けるまで待つ。FAILED は拒否）
 * 読み戻しは DescribeConfiguration + DescribeConfigurationRevision / DescribeClusterV2 / ListScramSecrets / GetClusterPolicy /
 * DescribeReplicator。後片付けは逆順（レプリケーター、ポリシー、SCRAM の関連付け、クラスター、設定、EC2）で、どれも消えるまで待つ。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのリソースを種類の順（EC2 -> 設定 -> クラスター -> SCRAM / ポリシー ->
 * レプリケーター、同じ種類の中は論理 ID 順）に API に写して送り、MSK のどれか 1 つの呼び出しが拒否されればスタックと同じく拒否とする。
 *
 * 写し方の前提:
 *   - プロパティは SDK（client-kafka）の入力モデルに沿って写す。名前は CloudFormation と API で同じ（PascalCase）で、違うのは
 *     `StorageInfo.EBSStorageInfo` -> `EbsStorageInfo`、ServerlessCluster の `VpcConfigs[].SecurityGroups` -> `SecurityGroupIds`、
 *     Configuration の `KafkaVersionsList` -> `KafkaVersions`、Replicator の `Tags`（Key/Value のリスト）-> マップ、
 *     ClusterPolicy の `Policy`（オブジェクト）-> JSON 文字列だけ。Configuration の `ServerProperties` は平文のまま送る
 *     （SDK が blob にする）。CloudFormation の読み取り専用（Arn、CurrentVersion、LatestRevision）を書けば MapperError。
 *     Cluster の `BrokerNodeGroupInfo.TopicReassignment`（書き込み専用、作成の API 入力に無い）は捨てる。
 *     `ZookeeperAccess` はハンドラーが Kafka を呼ぶ前に自分で拒む項目で API 入力に無いので MapperError
 *     （pf-msk-zookeeper-access-not-at-create は notApplicable）。
 *     CloudFormation のレジストリスキーマ（aws-msk-*.json）と SDK のモデル（client-kafka 3.1189.0）を 2026-12-13 に突き合わせた。
 *   - エミュレータ 1.0.1111 は CreateCluster / CreateClusterV2 でサブネットを引き（存在しない ID は "One or more of the specified
 *     client subnets don't exist"）、BatchAssociateScramSecret でシークレットとその KMS キーを引く（2026-12-13 に実測）。そこで
 *     テンプレートが直書きする ID は、接続ごとに作る代わりの VPC（172.31.0.0/16）の中のものに読み替える:
 *     サブネットのリテラルは 1 つずつ別のサブネット（ベンチの既定サブネット subnet-2e0a500f / ab11fde7 / 7f91c820 は
 *     us-east-1b / d / f、ほかは現れた順に a / c / e、以降は b / d / f / a ... と巡る）、セキュリティグループのリテラルは
 *     1 つずつ別のグループ。テンプレートのアカウント（${AWS::AccountId}）と us-east-1 のクラスター ARN でテンプレートに無いもの
 *     （レプリケーターの送り先、ポリシーと SCRAM の対象）は、接続ごとに作る代わりのクラスター（SASL/SCRAM + IAM、TLS）に、
 *     シークレット ARN は同じ名前（末尾の 6 文字を除く）でカスタマー管理キーで暗号化したシークレットに読み替える。
 *     どれもアカウントの状態であってテンプレートの入力ではない。ほかのアカウントやリージョンの ARN は書かれたとおりに送る。
 *     同じ文字列はテンプレートのどこに現れても同じものに読み替えるので、ポリシーの Resource とクラスター ARN の一致は保たれる。
 *   - エミュレータは CreateReplicator の後でサービス実行ロールの引き受けを非同期に試み、ロールが無ければレプリケーターを
 *     FAILED（InvalidInput.InvalidServiceExecutionRole）にする（実測）。そこでテンプレートのアカウントのロール ARN は、
 *     同じ名前とパスで kafka.amazonaws.com を信頼するロールを接続ごとに作ってから、書かれたとおりに送る。
 *   - 参照: Ref / Fn::GetAtt（作ったリソースの値はトークンにして呼び出し時に置き換える）/ Fn::Sub / Fn::Join / Fn::Select /
 *     Fn::GetAZs。ほかの組み込み関数、Condition、対象以外のリソースは MapperError。
 * 変異は MSK のリソースに 1 つずつ掛ける（EC2 の前提リソースは変えない）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-kafka / client-secrets-manager / client-kms は emulator-sweep 用の devDependency、client-ec2 は bundledDeps）
import * as ec2 from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as kafka from '@aws-sdk/client-kafka';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, IAMClient } from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateKeyCommand, KMSClient } from '@aws-sdk/client-kms';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateSecretCommand, SecretsManagerClient } from '@aws-sdk/client-secrets-manager';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

export const CLUSTER = 'AWS::MSK::Cluster';
export const SERVERLESS = 'AWS::MSK::ServerlessCluster';
export const CONFIG = 'AWS::MSK::Configuration';
export const POLICY = 'AWS::MSK::ClusterPolicy';
export const SCRAM = 'AWS::MSK::BatchScramSecret';
export const REPLICATOR = 'AWS::MSK::Replicator';
const VPC = 'AWS::EC2::VPC';
const SUBNET = 'AWS::EC2::Subnet';
const SG = 'AWS::EC2::SecurityGroup';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

const MSK_TYPES: readonly string[] = [CONFIG, CLUSTER, SERVERLESS, SCRAM, POLICY, REPLICATOR];
const EC2_TYPES: readonly string[] = [VPC, SUBNET, SG];
/** 作る順（参照される側が先）。同じタイプの中は論理 ID 順。 */
const ORDER: readonly string[] = [VPC, SUBNET, SG, CONFIG, CLUSTER, SERVERLESS, SCRAM, POLICY, REPLICATOR];
const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'Condition'];
/** エミュレータの us-east-1 の AZ（Fn::GetAZs）。 */
const AZS = ['a', 'b', 'c', 'd', 'e', 'f'].map((x) => `${REGION}${x}`);
/** ベンチの既定サブネット（bench/verify-rule.sh が読み替える）。AZ ID は use1-az2 / az4 / az6、エミュレータでは b / d / f。 */
export const BENCH_SUBNETS: Readonly<Record<string, string>> = { 'subnet-2e0a500f': 'b', 'subnet-ab11fde7': 'd', 'subnet-7f91c820': 'f' };
const OTHER_AZ = ['a', 'c', 'e', 'b', 'd', 'f'];

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- tokens

/** 呼び出しのときにしか決まらない値はトークンにしておく（API 入力は決定的、call が置き換える）。 */
export const TOKEN = {
  ref: (id: string) => `\${cdkpf:ref:${id}}`,
  att: (id: string, attr: string) => `\${cdkpf:att:${id}.${attr}}`,
  /** テンプレートが直書きした ID / ARN の代わり（接続ごとに作る）。 */
  subnet: (lit: string) => `\${cdkpf:subnet:${lit}}`,
  sg: (lit: string) => `\${cdkpf:sg:${lit}}`,
  cluster: (arn: string) => `\${cdkpf:cluster:${arn}}`,
  secret: (arn: string) => `\${cdkpf:secret:${arn}}`,
  /** CloudFormation が生成する名前（呼び出しごとの乱数に替える）。 */
  name: (id: string) => `\${cdkpf:name:${id}}`,
};
const TOKEN_RE = /\$\{cdkpf:(ref|att|subnet|sg|cluster|secret|name):([^}]+)\}/g;

const ATTRS: Readonly<Record<string, readonly string[]>> = {
  [VPC]: ['VpcId', 'CidrBlock', 'DefaultSecurityGroup'],
  [SUBNET]: ['SubnetId', 'VpcId', 'AvailabilityZone', 'AvailabilityZoneId', 'CidrBlock'],
  [SG]: ['GroupId', 'VpcId'],
  [CONFIG]: ['Arn', 'LatestRevision.Revision'],
  [CLUSTER]: ['Arn'],
  [SERVERLESS]: ['Arn'],
  [POLICY]: ['CurrentVersion'],
  [SCRAM]: [],
  [REPLICATOR]: ['ReplicatorArn'],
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

function attValue(id: string, attr: string, res: Resources, where: string): string {
  const t = res[id]?.Type;
  if (t !== undefined && ATTRS[t]?.includes(attr)) return TOKEN.att(id, attr);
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
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref !== 'string') throw new MapperError(`${where}: malformed Ref`);
    if (PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    return refValue(v.Ref, res, where);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, ...rest] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    const attr = rest.join('.');
    if (typeof id !== 'string' || !attr) throw new MapperError(`${where}: malformed Fn::GetAtt`);
    return attValue(id, attr, res, where);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return resolveValue(v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, ...rest] = name.split('.');
      return rest.length ? attValue(id, rest.join('.'), res, where) : refValue(id, res, where);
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
  if (keys.length === 1 && keys[0] === 'Fn::GetAZs') {
    const r = resolveValue(v['Fn::GetAZs'], res, `${where}.Fn::GetAZs`);
    if (r !== '' && r !== REGION) throw new MapperError(`${where}: Fn::GetAZs of ${JSON.stringify(r)} is not supported`);
    return [...AZS];
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], res, `${where}.${k}`);
  return out;
}

const SUBNET_LIT_RE = /^subnet-[0-9a-f]{8,17}$/;
const SG_LIT_RE = /^sg-[0-9a-f]{8,17}$/;
const CLUSTER_ARN_RE = new RegExp(`arn:aws:kafka:${REGION}:${EMULATOR_ACCOUNT}:cluster/[A-Za-z0-9-]+/[A-Za-z0-9-]+`, 'g');
const SECRET_ARN_RE = new RegExp(`^arn:aws:secretsmanager:${REGION}:${EMULATOR_ACCOUNT}:secret:[A-Za-z0-9/_+=.@-]+$`);

/** 直書きの ID / ARN（テンプレートの外のアカウントの状態）をトークンにする。 */
export function standIns(v: unknown): unknown {
  if (typeof v === 'string') {
    if (SUBNET_LIT_RE.test(v)) return TOKEN.subnet(v);
    if (SG_LIT_RE.test(v)) return TOKEN.sg(v);
    if (SECRET_ARN_RE.test(v)) return TOKEN.secret(v);
    return v.replace(CLUSTER_ARN_RE, (m) => TOKEN.cluster(m));
  }
  if (Array.isArray(v)) return v.map(standIns);
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, standIns(x)]));
  return v;
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

/** CloudFormation と API で名前が違う項目（SDK の構造体名 -> CloudFormation の名前 -> API の名前）。 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  StorageInfo: { EBSStorageInfo: 'EbsStorageInfo' },
  VpcConfig: { SecurityGroups: 'SecurityGroupIds' },
  CreateConfigurationRequest: { KafkaVersionsList: 'KafkaVersions' },
};

/** CloudFormation にしか無い書き込み専用の項目で、作成の API 入力に対応が無いもの（捨てる）。 */
export const CFN_ONLY: Readonly<Record<string, readonly string[]>> = {
  BrokerNodeGroupInfo: ['TopicReassignment'],
};

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'number' && (isObj(x[1]) || typeof x[1] === 'number')) return x[0];
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

/** CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。blob は文字列のまま（送るときに SDK に渡す）。 */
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
    const renames = RENAMES[s[2]] ?? {};
    const drop = CFN_ONLY[s[2]] ?? [];
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      if (drop.includes(k)) continue;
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
  if (Array.isArray(s) && s[0] === 2) {
    if (!isObj(v)) throw new MapperError(`${where}: not a map`);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, s[5], `${where}.${k}`)]));
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SDK = kafka as any;

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function strOf(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

export function mapCluster(id: string, p: Record<string, any>): Record<string, any> {
  const w = `${id}.Properties`;
  for (const ro of ['Arn', 'CurrentVersion']) if (p[ro] !== undefined) throw new MapperError(`${w}.${ro}: read-only in CloudFormation`);
  // ハンドラーが Kafka を呼ぶ前に自分で拒む（作成の API 入力に無い）
  if (p.ZookeeperAccess !== undefined) throw new MapperError(`${w}.ZookeeperAccess: not an input of CreateCluster (the handler refuses it at create)`);
  return toShape(p, SDK.CreateClusterRequest$, w) as Record<string, any>;
}

export function mapServerless(id: string, p: Record<string, any>): Record<string, any> {
  const w = `${id}.Properties`;
  if (p.Arn !== undefined) throw new MapperError(`${w}.Arn: read-only in CloudFormation`);
  only(p, ['ClusterName', 'VpcConfigs', 'ClientAuthentication', 'Tags'], w);
  const out: Record<string, any> = {};
  if (p.ClusterName !== undefined) out.ClusterName = strOf(p.ClusterName, `${w}.ClusterName`);
  if (p.Tags !== undefined) out.Tags = toShape(p.Tags, [128 | 0, {}], `${w}.Tags`);
  const sv: Record<string, any> = {};
  if (p.VpcConfigs !== undefined) sv.VpcConfigs = p.VpcConfigs;
  if (p.ClientAuthentication !== undefined) sv.ClientAuthentication = p.ClientAuthentication;
  out.Serverless = toShape(sv, SDK.ServerlessRequest$, w);
  return out;
}

export function mapConfiguration(id: string, p: Record<string, any>): Record<string, any> {
  const w = `${id}.Properties`;
  for (const ro of ['Arn', 'LatestRevision']) if (p[ro] !== undefined) throw new MapperError(`${w}.${ro}: read-only in CloudFormation`);
  return toShape(p, SDK.CreateConfigurationRequest$, w) as Record<string, any>;
}

export function mapReplicator(id: string, p: Record<string, any>): Record<string, any> {
  const w = `${id}.Properties`;
  for (const ro of ['ReplicatorArn', 'CurrentVersion']) if (p[ro] !== undefined) throw new MapperError(`${w}.${ro}: read-only in CloudFormation`);
  const { Tags, ...rest } = p;
  const out = toShape(rest, SDK.CreateReplicatorRequest$, w) as Record<string, any>;
  if (Tags !== undefined) {
    if (!Array.isArray(Tags)) throw new MapperError(`${w}.Tags: not a list`);
    out.Tags = {};
    Tags.forEach((t: unknown, i: number) => {
      if (!isObj(t)) throw new MapperError(`${w}.Tags[${i}]: not an object`);
      only(t, ['Key', 'Value'], `${w}.Tags[${i}]`);
      out.Tags[strOf(t.Key, `${w}.Tags[${i}].Key`)] = strOf(t.Value, `${w}.Tags[${i}].Value`);
    });
  }
  return out;
}

export function mapPolicy(id: string, p: Record<string, any>): Record<string, any> {
  const w = `${id}.Properties`;
  if (p.CurrentVersion !== undefined) throw new MapperError(`${w}.CurrentVersion: read-only in CloudFormation`);
  only(p, ['ClusterArn', 'Policy'], w);
  const out: Record<string, any> = {};
  if (p.ClusterArn !== undefined) out.ClusterArn = strOf(p.ClusterArn, `${w}.ClusterArn`);
  if (p.Policy !== undefined) {
    if (!isObj(p.Policy) && typeof p.Policy !== 'string') throw new MapperError(`${w}.Policy: not an object`);
    out.Policy = typeof p.Policy === 'string' ? p.Policy : JSON.stringify(p.Policy);
  }
  return out;
}

export function mapScram(id: string, p: Record<string, any>): Record<string, any> {
  const w = `${id}.Properties`;
  return toShape(p, SDK.BatchAssociateScramSecretRequest$, w) as Record<string, any>;
}

function mapEc2(id: string, type: string, p: Record<string, any>): Record<string, any> {
  const w = `${id}.Properties`;
  const o: Record<string, any> = {};
  const s = (k: string) => { if (p[k] !== undefined) o[k] = strOf(p[k], `${w}.${k}`); };
  switch (type) {
    case VPC:
      only(p, ['CidrBlock', 'EnableDnsHostnames', 'EnableDnsSupport'], w);
      s('CidrBlock');
      return o;
    case SUBNET:
      only(p, ['VpcId', 'CidrBlock', 'AvailabilityZone', 'AvailabilityZoneId'], w);
      for (const k of ['VpcId', 'CidrBlock', 'AvailabilityZone', 'AvailabilityZoneId']) s(k);
      return o;
    default:
      only(p, ['GroupDescription', 'GroupName', 'VpcId'], w);
      o.Description = strOf(p.GroupDescription, `${w}.GroupDescription`);
      o.GroupName = p.GroupName === undefined ? TOKEN.name(id) : strOf(p.GroupName, `${w}.GroupName`);
      s('VpcId');
      return o;
  }
}

export interface Step { readonly id: string; readonly type: string; readonly input: any }
export interface MskApiInput { readonly steps: Step[] }

export function toApiInput(template: any): MskApiInput {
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
    switch (type) {
      case CLUSTER: input = mapCluster(id, p); break;
      case SERVERLESS: input = mapServerless(id, p); break;
      case CONFIG: input = mapConfiguration(id, p); break;
      case REPLICATOR: input = mapReplicator(id, p); break;
      case POLICY: input = mapPolicy(id, p); break;
      case SCRAM: input = mapScram(id, p); break;
      default: input = mapEc2(id, type, p);
    }
    steps.push({ id, type, input: MSK_TYPES.includes(type) ? standIns(input) : input });
  }
  if (!steps.some((s) => MSK_TYPES.includes(s.type))) throw new MapperError('no AWS::MSK resource');
  steps.sort((a, b) => ORDER.indexOf(a.type) - ORDER.indexOf(b.type) || a.id.localeCompare(b.id));
  return { steps };
}

/** トークンを実際の値に置き換える（解決できなければ MapperError）。 */
export function replaceTokens<T>(v: T, lookup: (kind: string, body: string) => string | undefined): T {
  const walk = (x: any): any => {
    if (typeof x === 'string') {
      return x.replace(TOKEN_RE, (m: string, kind: string, body: string) => {
        const r = lookup(kind, body);
        if (r === undefined) throw new MapperError(`unresolved ${m}`);
        return r;
      });
    }
    if (Array.isArray(x)) return x.map(walk);
    if (isObj(x)) return Object.fromEntries(Object.entries(x).map(([k, y]) => [k, walk(y)]));
    return x;
  };
  return walk(v);
}

/** 入力の中の、接続ごとに作る代わりのもの（種類 -> リテラル）。 */
export function standInsOf(v: unknown): { subnet: string[]; sg: string[]; cluster: string[]; secret: string[] } {
  const out = { subnet: new Set<string>(), sg: new Set<string>(), cluster: new Set<string>(), secret: new Set<string>() };
  for (const m of JSON.stringify(v).matchAll(TOKEN_RE)) if (m[1] in out) (out as any)[m[1]].add(m[2]);
  return { subnet: [...out.subnet], sg: [...out.sg], cluster: [...out.cluster], secret: [...out.secret] };
}

// ---------------------------------------------------------------- emulator call

interface Clients {
  readonly kafka: kafka.KafkaClient; readonly ec2: ec2.EC2Client; readonly sm: SecretsManagerClient; readonly kms: KMSClient; readonly iam: IAMClient;
  readonly conn: EmulatorConnection;
}
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const cfg = clientConfig(conn);
    const host = new URL(conn.endpoint).hostname;
    c = { kafka: new kafka.KafkaClient(cfg), ec2: new ec2.EC2Client(cfg), sm: new SecretsManagerClient(cfg), kms: new KMSClient(cfg), iam: new IAMClient(cfg), conn };
    for (const x of [c.kafka, c.ec2, c.sm, c.kms, c.iam]) localOnly(x as any, host);
    clientCache.set(conn, c);
  }
  return c;
}

const notFound = (e: any) => /NotFound|does not exist|not found/i.test(String(serviceError(e)?.code ?? '') + ' ' + String(serviceError(e)?.message ?? ''));

/** 遷移中でなくなるまで待つ。 */
async function settle(get: () => Promise<string | undefined>, transitional: RegExp): Promise<string | undefined> {
  let s: string | undefined;
  for (let i = 0; i < 240; i++) {
    s = await get();
    if (s === undefined || !transitional.test(s)) return s;
    await sleep(250);
  }
  return s;
}

/** 消えるまで待つ（NotFound か false を返すまで）。 */
async function gone(get: () => Promise<boolean>): Promise<void> {
  for (let i = 0; i < 240; i++) {
    try {
      if (!(await get())) return;
    } catch (e) {
      if (notFound(e)) return;
      throw e;
    }
    await sleep(250);
  }
}

const clusterState = async (c: kafka.KafkaClient, arn: string) => (await c.send(new kafka.DescribeClusterV2Command({ ClusterArn: arn }))).ClusterInfo?.State;

async function deleteCluster(c: kafka.KafkaClient, arn: string): Promise<void> {
  await settle(() => clusterState(c, arn), /^(CREATING|UPDATING|MAINTENANCE|REBOOTING_BROKER|HEALING)$/).catch(() => undefined);
  await c.send(new kafka.DeleteClusterCommand({ ClusterArn: arn }));
  await gone(async () => (await clusterState(c, arn)) !== undefined);
}

/** 接続ごとに 1 度だけ作るもの: 代わりの VPC と、テンプレートの外のサブネット / グループ / クラスター / シークレット。 */
interface Shared {
  vpc: string;
  subnets: Map<string, Promise<string>>;
  sgs: Map<string, Promise<string>>;
  clusters: Map<string, Promise<string>>;
  secrets: Map<string, Promise<string>>;
  roles: Map<string, Promise<string>>;
  key?: Promise<string>;
  nextAz: number;
  nextCidr: number;
}
const sharedCache = new WeakMap<EmulatorConnection, Promise<Shared>>();

function shared(conn: EmulatorConnection): Promise<Shared> {
  let a = sharedCache.get(conn);
  if (!a) {
    a = (async () => {
      const c = clients(conn);
      const vpc = (await c.ec2.send(new ec2.CreateVpcCommand({ CidrBlock: '172.31.0.0/16' }))).Vpc!.VpcId!;
      return { vpc, subnets: new Map(), sgs: new Map(), clusters: new Map(), secrets: new Map(), roles: new Map(), nextAz: 0, nextCidr: 0 };
    })().catch((e) => { sharedCache.delete(conn); throw e; });
    sharedCache.set(conn, a);
  }
  return a;
}

function once(map: Map<string, Promise<string>>, key: string, make: () => Promise<string>): Promise<string> {
  let p = map.get(key);
  if (!p) {
    p = make().catch((e) => { map.delete(key); throw e; });
    map.set(key, p);
  }
  return p;
}

function standInSubnet(c: Clients, sh: Shared, lit: string): Promise<string> {
  return once(sh.subnets, lit, async () => {
    const az = BENCH_SUBNETS[lit] ?? OTHER_AZ[sh.nextAz++ % OTHER_AZ.length];
    const cidr = `172.31.${sh.nextCidr++}.0/24`;
    return (await c.ec2.send(new ec2.CreateSubnetCommand({ VpcId: sh.vpc, CidrBlock: cidr, AvailabilityZone: `${REGION}${az}` }))).Subnet!.SubnetId!;
  });
}

function standInSg(c: Clients, sh: Shared, lit: string): Promise<string> {
  return once(sh.sgs, lit, async () => (await c.ec2.send(new ec2.CreateSecurityGroupCommand({
    VpcId: sh.vpc, GroupName: `cdkpf-${lit}`, Description: `stand-in for ${lit}`,
  }))).GroupId!);
}

function standInKey(c: Clients, sh: Shared): Promise<string> {
  if (!sh.key) sh.key = c.kms.send(new CreateKeyCommand({ Description: 'cdkpf msk stand-in secrets' })).then((r) => r.KeyMetadata!.Arn!);
  return sh.key;
}

function standInSecret(c: Clients, sh: Shared, arn: string): Promise<string> {
  return once(sh.secrets, arn, async () => {
    const tail = arn.slice(arn.indexOf(':secret:') + ':secret:'.length);
    const name = /-[A-Za-z0-9]{6}$/.test(tail) ? tail.slice(0, -7) : tail;
    const key = await standInKey(c, sh);
    return (await c.sm.send(new CreateSecretCommand({ Name: name, KmsKeyId: key, SecretString: '{"username":"cdkpf","password":"cdkpf-stand-in-password"}' }))).ARN!;
  });
}

const ROLE_ARN_RE = new RegExp(`^arn:aws:iam::${EMULATOR_ACCOUNT}:role/((?:[A-Za-z0-9_+=,.@-]+/)*)([A-Za-z0-9_+=,.@-]{1,64})$`);

/** レプリケーターのサービス実行ロール（エミュレータは非同期に引き受けを試み、無ければ FAILED にする。実測）。 */
function standInRole(c: Clients, sh: Shared, arn: string): Promise<string> {
  return once(sh.roles, arn, async () => {
    const m = ROLE_ARN_RE.exec(arn)!;
    await c.iam.send(new CreateRoleCommand({
      RoleName: m[2],
      Path: `/${m[1]}`,
      AssumeRolePolicyDocument: JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'kafka.amazonaws.com' }, Action: 'sts:AssumeRole' }] }),
    })).catch((e) => { if (serviceError(e)?.code !== 'EntityAlreadyExists') throw e; });
    return arn;
  });
}

function standInCluster(c: Clients, sh: Shared, arn: string): Promise<string> {
  return once(sh.clusters, arn, async () => {
    const subnets = [await standInSubnet(c, sh, 'subnet-2e0a500f'), await standInSubnet(c, sh, 'subnet-ab11fde7')];
    const r = await c.kafka.send(new kafka.CreateClusterCommand({
      ClusterName: `cdkpf-standin-${randomBytes(4).toString('hex')}`,
      KafkaVersion: '3.9.x',
      NumberOfBrokerNodes: 2,
      BrokerNodeGroupInfo: { InstanceType: 'kafka.m5.large', ClientSubnets: subnets, StorageInfo: { EbsStorageInfo: { VolumeSize: 10 } } },
      ClientAuthentication: { Sasl: { Scram: { Enabled: true }, Iam: { Enabled: true } } },
      EncryptionInfo: { EncryptionInTransit: { ClientBroker: 'TLS', InCluster: true } },
    }));
    const st = await settle(() => clusterState(c.kafka, r.ClusterArn!), /^CREATING$/);
    if (st !== 'ACTIVE') throw new Error(`stand-in cluster for ${arn} is ${st}`);
    return r.ClusterArn!;
  });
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
    case SUBNET: {
      const sn = (await c.send(new ec2.CreateSubnetCommand(sent as any))).Subnet!;
      cleanup.push(() => c.send(new ec2.DeleteSubnetCommand({ SubnetId: sn.SubnetId })));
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

const same = (a: unknown, b: unknown) => JSON.stringify(canonicalJson(a)) === JSON.stringify(canonicalJson(b));
const parseJson = (s: unknown): unknown => { try { return typeof s === 'string' ? JSON.parse(s) : s; } catch { return s; } };

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: MskApiInput;
  try {
    api = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = clients(conn);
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
  // 代わりのもの（接続ごとに 1 度だけ）
  let sh: Shared;
  const standIn: Record<string, Record<string, string>> = { subnet: {}, sg: {}, cluster: {}, secret: {} };
  try {
    sh = await shared(conn);
    const need = standInsOf(api.steps);
    for (const x of need.subnet) standIn.subnet[x] = await standInSubnet(c, sh, x);
    for (const x of need.sg) standIn.sg[x] = await standInSg(c, sh, x);
    for (const x of need.secret) standIn.secret[x] = await standInSecret(c, sh, x);
    for (const x of need.cluster) standIn.cluster[x] = await standInCluster(c, sh, x);
    for (const s of api.steps) {
      const r = s.type === REPLICATOR ? s.input.ServiceExecutionRoleArn : undefined;
      if (typeof r === 'string' && ROLE_ARN_RE.test(r)) await standInRole(c, sh, r);
    }
  } catch (e) {
    return fail('stand-ins', e);
  }
  const values: Record<string, string> = {};
  const hex = randomBytes(4).toString('hex');
  const lookup = (kind: string, body: string): string | undefined => {
    if (kind === 'ref') return values[TOKEN.ref(body)];
    if (kind === 'att') return values[`\${cdkpf:att:${body}}`];
    if (kind === 'name') return `cdkpf-${body}-${hex}`;
    return standIn[kind]?.[body];
  };
  const cleanup: (() => Promise<unknown>)[] = [];
  const created: { step: Step; sent: any; key: string }[] = [];
  try {
    for (const s of api.steps) {
      let sent: any;
      try {
        sent = replaceTokens(s.input, lookup);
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
      if (s.type === CONFIG) {
        let arn: string;
        try {
          const r = await c.kafka.send(new kafka.CreateConfigurationCommand({
            ...sent, ServerProperties: sent.ServerProperties === undefined ? undefined : Buffer.from(sent.ServerProperties, 'utf8'),
          }));
          arn = r.Arn!;
          values[TOKEN.ref(s.id)] = arn;
          values[TOKEN.att(s.id, 'Arn')] = arn;
          values[TOKEN.att(s.id, 'LatestRevision.Revision')] = String(r.LatestRevision?.Revision ?? 1);
        } catch (e) {
          return reject(e, `create ${s.id}`);
        }
        cleanup.push(async () => {
          await c.kafka.send(new kafka.DeleteConfigurationCommand({ Arn: arn }));
          await gone(async () => (await c.kafka.send(new kafka.DescribeConfigurationCommand({ Arn: arn }))).State !== undefined);
        });
        created.push({ step: s, sent, key: arn });
        continue;
      }
      if (s.type === CLUSTER || s.type === SERVERLESS) {
        let arn: string;
        try {
          const r = s.type === CLUSTER
            ? await c.kafka.send(new kafka.CreateClusterCommand(sent))
            : await c.kafka.send(new kafka.CreateClusterV2Command(sent));
          arn = r.ClusterArn!;
          values[TOKEN.ref(s.id)] = arn;
          values[TOKEN.att(s.id, 'Arn')] = arn;
        } catch (e) {
          return reject(e, `create ${s.id}`);
        }
        cleanup.push(() => deleteCluster(c.kafka, arn));
        try {
          const st = await settle(() => clusterState(c.kafka, arn), /^CREATING$/);
          if (st === 'FAILED') {
            const info = (await c.kafka.send(new kafka.DescribeClusterV2Command({ ClusterArn: arn }))).ClusterInfo;
            return { outcome: 'rejected', errorCode: 'ClusterFailed', errorMessage: `cluster ${s.id} is FAILED: ${info?.StateInfo?.Code ?? ''} ${info?.StateInfo?.Message ?? ''}`.trim() };
          }
          if (st !== 'ACTIVE') return fail(`settle ${s.id}`, new Error(`state ${st}`));
        } catch (e) {
          return fail(`describe ${s.id}`, e);
        }
        created.push({ step: s, sent, key: arn });
        continue;
      }
      if (s.type === SCRAM) {
        try {
          const r = await c.kafka.send(new kafka.BatchAssociateScramSecretCommand(sent));
          const un = r.UnprocessedScramSecrets ?? [];
          if (un.length) {
            // 通ったものは外しておく
            await c.kafka.send(new kafka.BatchDisassociateScramSecretCommand(sent)).catch(() => undefined);
            return { outcome: 'rejected', errorCode: String(un[0].ErrorCode ?? 'UnprocessedScramSecrets'), errorMessage: String(un[0].ErrorMessage ?? '') };
          }
        } catch (e) {
          return reject(e, `associate ${s.id}`);
        }
        cleanup.push(() => c.kafka.send(new kafka.BatchDisassociateScramSecretCommand({ ClusterArn: sent.ClusterArn, SecretArnList: [...new Set(sent.SecretArnList as string[])] })));
        values[TOKEN.ref(s.id)] = sent.ClusterArn;
        created.push({ step: s, sent, key: sent.ClusterArn });
        continue;
      }
      if (s.type === POLICY) {
        try {
          const r = await c.kafka.send(new kafka.PutClusterPolicyCommand(sent));
          values[TOKEN.ref(s.id)] = sent.ClusterArn;
          values[TOKEN.att(s.id, 'CurrentVersion')] = r.CurrentVersion ?? '';
        } catch (e) {
          return reject(e, `put ${s.id}`);
        }
        cleanup.push(() => c.kafka.send(new kafka.DeleteClusterPolicyCommand({ ClusterArn: sent.ClusterArn })));
        created.push({ step: s, sent, key: sent.ClusterArn });
        continue;
      }
      // Replicator
      let arn: string;
      try {
        const r = await c.kafka.send(new kafka.CreateReplicatorCommand(sent));
        arn = r.ReplicatorArn!;
        values[TOKEN.ref(s.id)] = arn;
        values[TOKEN.att(s.id, 'ReplicatorArn')] = arn;
      } catch (e) {
        return reject(e, `create ${s.id}`);
      }
      const repState = async () => (await c.kafka.send(new kafka.DescribeReplicatorCommand({ ReplicatorArn: arn }))).ReplicatorState;
      cleanup.push(async () => {
        await settle(repState, /^(CREATING|UPDATING)$/).catch(() => undefined);
        await c.kafka.send(new kafka.DeleteReplicatorCommand({ ReplicatorArn: arn }));
        await gone(async () => (await repState()) !== undefined);
      });
      try {
        const st = await settle(repState, /^CREATING$/);
        if (st === 'FAILED') {
          const si = (await c.kafka.send(new kafka.DescribeReplicatorCommand({ ReplicatorArn: arn }))).StateInfo;
          return { outcome: 'rejected', errorCode: 'ReplicatorFailed', errorMessage: `replicator ${s.id} is FAILED: ${si?.Code ?? ''} ${si?.Message ?? ''}`.trim() };
        }
        if (st !== 'RUNNING') return fail(`settle ${s.id}`, new Error(`state ${st}`));
      } catch (e) {
        return fail(`describe ${s.id}`, e);
      }
      created.push({ step: s, sent, key: arn });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      try {
        mismatches.push(...await roundTrip(c.kafka, x.step, x.sent, x.key));
      } catch (e) {
        return fail(`get ${x.step.id}`, e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

/** 送った Cluster の入力のうち、DescribeClusterV2 の Provisioned に同じ形で戻るもの。 */
export function clusterView(sent: Record<string, any>): Record<string, any> {
  const w = clone(sent);
  delete w.ClusterName;
  delete w.Tags;
  delete w.KafkaVersion;
  delete w.ConfigurationInfo;
  delete w.Rebalancing;
  // エミュレータは StorageInfo / ConnectivityInfo を Describe に返さないことがある（往復は比べない）
  if (isObj(w.BrokerNodeGroupInfo)) {
    delete w.BrokerNodeGroupInfo.StorageInfo;
    delete w.BrokerNodeGroupInfo.ConnectivityInfo;
    delete w.BrokerNodeGroupInfo.BrokerAZDistribution;
  }
  // KMS キーは ID でも ARN でも送れ、Describe は ARN で返す
  if (isObj(w.EncryptionInfo)) delete w.EncryptionInfo.EncryptionAtRest;
  return w;
}

async function roundTrip(c: kafka.KafkaClient, s: Step, sent: any, key: string): Promise<string[]> {
  const out: string[] = [];
  const at = `${s.id}.`;
  if (s.type === CONFIG) {
    const d = await c.send(new kafka.DescribeConfigurationCommand({ Arn: key }));
    const view: Record<string, any> = { Name: sent.Name };
    if (sent.Description !== undefined) view.Description = sent.Description;
    if (sent.KafkaVersions !== undefined) view.KafkaVersions = sent.KafkaVersions;
    out.push(...subsetMismatches(canonicalJson(view), canonicalJson(d), at));
    if (sent.ServerProperties !== undefined) {
      const rev = await c.send(new kafka.DescribeConfigurationRevisionCommand({ Arn: key, Revision: d.LatestRevision?.Revision ?? 1 }));
      const got = rev.ServerProperties ? Buffer.from(rev.ServerProperties).toString('utf8') : '';
      if (got.trim() !== String(sent.ServerProperties).trim()) out.push(`${at}ServerProperties: differs in DescribeConfigurationRevision`);
    }
    return out;
  }
  if (s.type === CLUSTER || s.type === SERVERLESS) {
    const info: any = (await c.send(new kafka.DescribeClusterV2Command({ ClusterArn: key }))).ClusterInfo ?? {};
    if (sent.Tags !== undefined && !same(sent.Tags, info.Tags ?? {})) out.push(`${at}Tags: differ in Describe response`);
    if (s.type === SERVERLESS) {
      out.push(...subsetMismatches(canonicalJson(sent.Serverless ?? {}), canonicalJson(info.Serverless ?? {}), `${at}Serverless.`));
      return out;
    }
    const p = info.Provisioned ?? {};
    out.push(...subsetMismatches(canonicalJson(clusterView(sent)), canonicalJson(p), at));
    if (sent.KafkaVersion !== undefined && p.CurrentBrokerSoftwareInfo?.KafkaVersion !== sent.KafkaVersion) {
      out.push(`${at}KafkaVersion: submitted ${JSON.stringify(sent.KafkaVersion)} != returned ${JSON.stringify(p.CurrentBrokerSoftwareInfo?.KafkaVersion)}`);
    }
    return out;
  }
  if (s.type === SCRAM) {
    const got = (await c.send(new kafka.ListScramSecretsCommand({ ClusterArn: key }))).SecretArnList ?? [];
    for (const x of sent.SecretArnList ?? []) if (!got.includes(x)) out.push(`${at}SecretArnList: ${x} missing in ListScramSecrets`);
    return out;
  }
  if (s.type === POLICY) {
    const got = (await c.send(new kafka.GetClusterPolicyCommand({ ClusterArn: key }))).Policy;
    if (!same(parseJson(sent.Policy), parseJson(got))) out.push(`${at}Policy: differs in GetClusterPolicy`);
    return out;
  }
  const d: any = await c.send(new kafka.DescribeReplicatorCommand({ ReplicatorArn: key }));
  const view: Record<string, any> = { ReplicatorName: sent.ReplicatorName, ServiceExecutionRoleArn: sent.ServiceExecutionRoleArn };
  if (sent.Description !== undefined) view.ReplicatorDescription = sent.Description;
  out.push(...subsetMismatches(canonicalJson(view), canonicalJson(d), at));
  const infos: any[] = d.ReplicationInfoList ?? [];
  (sent.ReplicationInfoList ?? []).forEach((ri: any, i: number) => {
    const want: Record<string, any> = {};
    for (const k of ['TargetCompressionType', 'TopicReplication', 'ConsumerGroupReplication']) if (ri[k] !== undefined) want[k] = ri[k];
    out.push(...subsetMismatches(canonicalJson(want), canonicalJson(infos[i] ?? {}), `${at}ReplicationInfoList[${i}].`));
  });
  return out;
}

// ---------------------------------------------------------------- template helpers

type P = Record<string, any>;
type PathT = (string | number)[];
type Gen = Iterable<readonly [string, P]>;

/** 変異の対象にする MSK リソース（論理 ID 順）。 */
export function targetsOf(template: any): string[] {
  const rs: Record<string, any> = template?.Resources ?? {};
  return Object.keys(rs).sort().filter((x) => MSK_TYPES.includes(rs[x]?.Type));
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
    if (o[at[i]] === undefined || o[at[i]] === null || typeof o[at[i]] !== 'object') o[at[i]] = typeof at[i + 1] === 'number' ? [] : {};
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

const NAMES = ['a', 'a'.repeat(64), 'a'.repeat(65), 'a_b', 'a.b', '-a', 'a-', '1a', 'A-b'];
const ENUMS: Record<string, unknown[]> = {
  InstanceType: ['kafka.t3.small', 'kafka.m5.large', 'kafka.m5.4xlarge', 'kafka.m7g.large', 'kafka.m7g.xlarge', 'express.m7g.large', 'kafka.m5.xlarge', 'kafka.r5.large', 'm5.large'],
  KafkaVersion: ['2.8.1', '3.5.1', '3.6.0', '3.7.x', '3.7.x.kraft', '3.8.x', '3.9.x', '3.9.x.kraft', '4.0.x.kraft', '9.9.9'],
  ClientBroker: ['TLS', 'TLS_PLAINTEXT', 'PLAINTEXT', 'tls'],
  EnhancedMonitoring: ['DEFAULT', 'PER_BROKER', 'PER_TOPIC_PER_BROKER', 'PER_TOPIC_PER_PARTITION', 'default'],
  StorageMode: ['LOCAL', 'TIERED', 'local'],
  NetworkType: ['IPV4', 'DUAL', 'IPV6'],
  BrokerAZDistribution: ['DEFAULT', 'OTHER'],
  TargetCompressionType: ['NONE', 'GZIP', 'SNAPPY', 'LZ4', 'ZSTD', 'gzip'],
  ConsumerGroupOffsetSyncMode: ['LEGACY', 'ENHANCED'],
  Mechanism: ['SHA512', 'SHA256'],
  EncryptionType: ['TLS', 'PLAINTEXT'],
  Type: ['DISABLED', 'SERVICE_PROVIDED_EIPS', 'LATEST', 'EARLIEST', 'IDENTICAL', 'PREFIXED_WITH_SOURCE_CLUSTER_ALIAS'],
  Status: ['PAUSED', 'ACTIVE'],
  ClusterName: NAMES,
  ReplicatorName: NAMES,
  Name: NAMES,
  NumberOfBrokerNodes: [0, 1, 2, 3, 4, 6, 30, 31],
  VolumeSize: [0, 1, 9, 10, 16384, 16385],
  VolumeThroughput: [249, 250, 593, 594, 1000, 1001],
};

function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1])].filter((x) => x !== v);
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
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums && key !== 'Policy') yield ['empty-string', setAt(base, at, '')];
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

const B = Object.keys(BENCH_SUBNETS);
const CA = 'arn:aws:acm-pca:us-east-1:000000000000:certificate-authority/11111111-2222-3333-4444-555555555555';
/** タイプごとに、pass テンプレートに無い項目を足してみる（パスは '.' 区切り）。 */
const ADDITIONS: Record<string, [string, unknown][]> = {
  [CLUSTER]: [
    ['BrokerNodeGroupInfo.ClientSubnets', [B[0]]],
    ['BrokerNodeGroupInfo.ClientSubnets', [B[0], B[1], B[2]]],
    ['BrokerNodeGroupInfo.ClientSubnets', [B[0], B[1], B[2], 'subnet-33333333']],
    ['BrokerNodeGroupInfo.SecurityGroups', []],
    ['BrokerNodeGroupInfo.SecurityGroups', Array.from({ length: 6 }, (_x, i) => `sg-0000000${i}`)],
    ['BrokerNodeGroupInfo.StorageInfo', { EBSStorageInfo: { VolumeSize: 100, ProvisionedThroughput: { Enabled: true, VolumeThroughput: 250 } } }],
    ['BrokerNodeGroupInfo.StorageInfo', { EBSStorageInfo: { VolumeSize: 100, ProvisionedThroughput: { Enabled: false } } }],
    ['BrokerNodeGroupInfo.StorageInfo', { EBSStorageInfo: {} }],
    ['BrokerNodeGroupInfo.ConnectivityInfo', { PublicAccess: { Type: 'DISABLED' } }],
    ['BrokerNodeGroupInfo.ConnectivityInfo', { PublicAccess: { Type: 'SERVICE_PROVIDED_EIPS' } }],
    ['BrokerNodeGroupInfo.ConnectivityInfo', { VpcConnectivity: { ClientAuthentication: { Sasl: { Iam: { Enabled: false } } } } }],
    ['BrokerNodeGroupInfo.ConnectivityInfo', { VpcConnectivity: { ClientAuthentication: { Sasl: { Iam: { Enabled: true } } } } }],
    ['BrokerNodeGroupInfo.ConnectivityInfo', { NetworkType: 'IPV4' }],
    ['BrokerNodeGroupInfo.ConnectivityInfo', { NetworkType: 'DUAL' }],
    ['BrokerNodeGroupInfo.BrokerAZDistribution', 'DEFAULT'],
    ['EnhancedMonitoring', 'PER_BROKER'],
    ['StorageMode', 'TIERED'],
    ['StorageMode', 'LOCAL'],
    ['Rebalancing', { Status: 'ACTIVE' }],
    ['Tags', { k: 'v' }],
    ['Tags', { 'aws:x': 'v' }],
    ['EncryptionInfo.EncryptionAtRest', { DataVolumeKMSKeyId: 'arn:aws:kms:us-east-1:000000000000:key/11111111-2222-3333-4444-555555555555' }],
    ['EncryptionInfo.EncryptionInTransit.ClientBroker', 'TLS_PLAINTEXT'],
    ['EncryptionInfo.EncryptionInTransit.ClientBroker', 'PLAINTEXT'],
    ['EncryptionInfo.EncryptionInTransit.InCluster', false],
    ['ClientAuthentication', { Unauthenticated: { Enabled: true } }],
    ['ClientAuthentication', { Unauthenticated: { Enabled: false } }],
    ['ClientAuthentication', { Sasl: { Scram: { Enabled: true } } }],
    ['ClientAuthentication', { Sasl: { Scram: { Enabled: false }, Iam: { Enabled: false } } }],
    ['ClientAuthentication', { Tls: { Enabled: true, CertificateAuthorityArnList: [CA] } }],
    ['ClientAuthentication', { Tls: { Enabled: true, CertificateAuthorityArnList: [] } }],
    ['ClientAuthentication', { Tls: { Enabled: true, CertificateAuthorityArnList: ['not-an-arn'] } }],
    ['ClientAuthentication', { Tls: { Enabled: false } }],
    ['ClientAuthentication', {}],
    ['OpenMonitoring', { Prometheus: { JmxExporter: { EnabledInBroker: true } } }],
    ['OpenMonitoring', { Prometheus: { JmxExporter: { EnabledInBroker: false }, NodeExporter: { EnabledInBroker: false } } }],
    ['OpenMonitoring', { Prometheus: {} }],
    ['LoggingInfo', { BrokerLogs: {} }],
    ['LoggingInfo', { BrokerLogs: { CloudWatchLogs: { Enabled: true } } }],
    ['LoggingInfo', { BrokerLogs: { CloudWatchLogs: { Enabled: false } } }],
    ['LoggingInfo', { BrokerLogs: { CloudWatchLogs: { Enabled: true, LogGroup: 'cdkpf-msk' } } }],
    ['LoggingInfo', { BrokerLogs: { S3: { Enabled: true } } }],
    ['LoggingInfo', { BrokerLogs: { Firehose: { Enabled: true } } }],
    ['LoggingInfo', { BrokerLogs: { S3: { Enabled: false } } }],
  ],
  [SERVERLESS]: [
    ['VpcConfigs', []],
    ['VpcConfigs', Array.from({ length: 6 }, () => ({ SubnetIds: [B[0], B[1]] }))],
    ['VpcConfigs', Array.from({ length: 5 }, () => ({ SubnetIds: [B[0], B[1]] }))],
    ['VpcConfigs', [{ SubnetIds: [B[0]] }]],
    ['VpcConfigs', [{ SubnetIds: [B[0], B[1], B[2]] }]],
    ['VpcConfigs', [{ SubnetIds: [B[0], B[0]] }]],
    ['VpcConfigs', [{ SubnetIds: [B[0], B[1]], SecurityGroups: Array.from({ length: 6 }, (_x, i) => `sg-0000000${i}`) }]],
    ['ClientAuthentication', { Sasl: { Iam: { Enabled: false } } }],
    ['Tags', { k: 'v' }],
  ],
  [CONFIG]: [
    ['Description', 'd'.repeat(1025)],
    ['KafkaVersionsList', []],
    ['KafkaVersionsList', ['3.9.x']],
    ['KafkaVersionsList', ['9.9.9']],
    ['KafkaVersionsList', ['3.9.x', '3.9.x']],
    ['ServerProperties', 'auto.create.topics.enable=true'],
    ['ServerProperties', 'broker.id=1'],
    ['ServerProperties', 'no.such.key=1'],
    ['ServerProperties', 'num.partitions=0'],
    ['ServerProperties', 'log.retention.hours=-2'],
    ['ServerProperties', 'custom.advertised.listeners=CLIENT://h:9092'],
    ['ServerProperties', ''],
    ['ServerProperties', 'not a property'],
  ],
  [REPLICATOR]: [
    ['Description', 'd'.repeat(1025)],
    ['Tags', [{ Key: 'k', Value: 'v' }]],
    ['LogDelivery', { ReplicatorLogDelivery: { CloudWatchLogs: { Enabled: true } } }],
    ['LogDelivery', { ReplicatorLogDelivery: { S3: { Enabled: true } } }],
    ['LogDelivery', { ReplicatorLogDelivery: {} }],
    ['ReplicationInfoList.0.TopicReplication.TopicsToReplicate', []],
    ['ReplicationInfoList.0.TopicReplication.TopicNameConfiguration', { Type: 'IDENTICAL' }],
    ['ReplicationInfoList.0.TopicReplication.StartingPosition', { Type: 'EARLIEST' }],
    ['ReplicationInfoList.0.ConsumerGroupReplication.ConsumerGroupOffsetSyncMode', 'ENHANCED'],
    ['ReplicationInfoList.0.ConsumerGroupReplication.ConsumerGroupsToReplicate', []],
    ['ReplicationInfoList.0.TopicReplication.TopicsToReplicate', ['['] ],
    ['KafkaClusters.0.VpcConfig.SubnetIds', [B[0]]],
    ['KafkaClusters.0.VpcConfig.SecurityGroupIds', []],
  ],
  [POLICY]: [
    ['Policy', {}],
    ['Policy', { Version: '2012-10-17', Statement: [] }],
    ['Policy', { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: 'arn:aws:iam::000000000000:root' }, Action: 's3:GetObject', Resource: '*' }] }],
  ],
  [SCRAM]: [
    ['SecretArnList', []],
    ['SecretArnList', ['arn:aws:secretsmanager:us-east-1:000000000000:secret:cdkpf-noprefix-abcdef']],
  ],
};

function* gAdditions(type: string, base: P): Gen {
  for (const [k, v] of ADDITIONS[type] ?? []) {
    const at: PathT = k.split('.').map((x) => (/^\d+$/.test(x) ? Number(x) : x));
    if (JSON.stringify(getAt(base, at)) === JSON.stringify(v)) continue;
    // 入れ子のリストの要素が無ければ足さない（別のリソースの形に化けないように）
    if (at.some((x, i) => typeof x === 'number' && !Array.isArray(getAt(base, at.slice(0, i))))) continue;
    yield ['addition', setAt(base, at, v)];
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const msk: ApiFamily = {
  name: 'msk',
  resourceTypes: [CLUSTER, SERVERLESS, CONFIG, POLICY, SCRAM, REPLICATOR],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-msk-')).sort(),
  translationLoss: {},
  notApplicable: {
    'pf-msk-zookeeper-access-not-at-create': 'ZookeeperAccess is not an input of CreateCluster: the CloudFormation handler refuses it before it calls Kafka (meta.yaml evidence)',
  },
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
    if (!ids.length) return 'no AWS::MSK resource';
    return Object.fromEntries(ids.map((id) => [id, propsAt(template, id)]));
  },
};
