/**
 * emulator-sweep の OpenSearch Serverless ファミリー（AWS::OpenSearchServerless::*）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのリソースを種類の順（SecurityConfig -> SecurityPolicy ->
 * AccessPolicy -> LifecyclePolicy -> CollectionGroup -> VpcEndpoint -> Collection、同じ種類の中は論理 ID 順）に
 * `CreateSecurityConfig` / `CreateSecurityPolicy` / `CreateAccessPolicy` / `CreateLifecyclePolicy` / `CreateCollectionGroup` /
 * `CreateVpcEndpoint` / `CreateCollection` で作り、`GetSecurityConfig` / `GetSecurityPolicy` / `GetAccessPolicy` /
 * `BatchGetLifecyclePolicy` / `BatchGetCollectionGroup` / `BatchGetVpcEndpoint` / `BatchGetCollection`（タグは
 * `ListTagsForResource`）で往復を確かめ、逆順に消す（コレクションは削除保護を外してから消し、消えるまで待つ）。
 * コレクションは CloudFormation と同じく作成の呼び出しの答えで決まり、ACTIVE になるのは待たない。
 *
 * プロパティは CloudFormation の名前の頭を小文字にして API に渡す。違うのは `CapacityLimits` の `*InOcu` -> `*InOCU`、
 * Key/Value の `Tags` -> `key` / `value` だけ（`EncryptionConfig.AWSOwnedKey` は頭を小文字にすると API の `aWSOwnedKey`、
 * `VectorOptions.ServerlessVectorAcceleration` は API でも大文字のまま）。CloudFormation のレジストリスキーマ
 * （aws-opensearchserverless-*.json）と SDK のモデル（client-opensearchserverless 3.1192.0）を 2026-12-16 に突き合わせた。
 * `Policy` は CloudFormation でも API でも JSON 文字列で、そのまま送る（オブジェクトはマッパーエラー）。
 * 読み取り専用の項目（`Arn`、`Id`、Collection の `KmsKeyArn` / `CollectionEndpoint` ほか、IAM Identity Center の
 * `Application*`）と、知らない項目はマッパーエラー（黙って捨てない）。
 *
 * SecurityConfig の `Name` / `Type` の省略はマッパーエラー: CloudFormation のハンドラーが API を呼ぶ前に自分で
 * "Name cannot be empty" / "Type cannot be empty" と断る（bench 2026-09-25、ルールの evidence）。名前を生成しない
 * ので、API に送る形が無い。その 2 ルールは notApplicable。
 * `AWS::OpenSearchServerless::Index`（と `CollectionIndex`）はコレクションのデータプレーン（`CollectionEndpoint` への
 * HTTPS）に書くリソースで、コントロールプレーンの API 入力にならないのでマッパーエラー。
 *
 * エミュレータが見るもの（2026-12-16 に実測）: コレクションに合う暗号化ポリシー（無ければ "No matching security policy of
 * encryption type found for collection name"）、VPC エンドポイントのサブネット（EC2 に無い ID は "does not exist"）。
 * KMS キーは見ない。そこで VPC エンドポイントの `VpcId` / `SubnetIds` / `SecurityGroupIds` のリテラルは、接続ごとに
 * エミュレータの EC2 に作った VPC・サブネット・セキュリティグループに置き換える（ID ごとに 1 つ）。
 *
 * 名前はアカウントで一意（種類ごと）。ポリシーの本文がコレクション名を名指しするので名前は書かれたまま送り、
 * 接続ごとに 1 度だけ前のプロセスの残り物を全部消してから始める。
 *
 * 参照: Ref（擬似パラメータ）/ Fn::Sub / Fn::Join。AWS::AccountId はエミュレータのアカウント（000000000000）。
 * ほかのリソースへの参照はマッパーエラー。
 *
 * 変異はすべてのリソースのプロパティに掛け、`Policy` の文字列（`Fn::Sub` の中も）は JSON として開いて中の葉にも掛ける。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency、client-ec2 は bundledDeps）
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateSecurityGroupCommand, CreateSubnetCommand, CreateVpcCommand, EC2Client } from '@aws-sdk/client-ec2';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  BatchGetCollectionCommand, BatchGetCollectionGroupCommand, BatchGetLifecyclePolicyCommand, BatchGetVpcEndpointCommand,
  CreateAccessPolicyCommand, CreateCollectionCommand, CreateCollectionGroupCommand, CreateLifecyclePolicyCommand,
  CreateSecurityConfigCommand, CreateSecurityPolicyCommand, CreateVpcEndpointCommand,
  DeleteAccessPolicyCommand, DeleteCollectionCommand, DeleteCollectionGroupCommand, DeleteLifecyclePolicyCommand,
  DeleteSecurityConfigCommand, DeleteSecurityPolicyCommand, DeleteVpcEndpointCommand,
  GetAccessPolicyCommand, GetSecurityConfigCommand, GetSecurityPolicyCommand,
  ListAccessPoliciesCommand, ListCollectionGroupsCommand, ListCollectionsCommand, ListLifecyclePoliciesCommand,
  ListSecurityConfigsCommand, ListSecurityPoliciesCommand, ListTagsForResourceCommand, ListVpcEndpointsCommand,
  OpenSearchServerlessClient, UpdateCollectionCommand,
} from '@aws-sdk/client-opensearchserverless';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const P = 'AWS::OpenSearchServerless::';
export const T = {
  SecurityConfig: `${P}SecurityConfig`,
  SecurityPolicy: `${P}SecurityPolicy`,
  AccessPolicy: `${P}AccessPolicy`,
  LifecyclePolicy: `${P}LifecyclePolicy`,
  CollectionGroup: `${P}CollectionGroup`,
  VpcEndpoint: `${P}VpcEndpoint`,
  Collection: `${P}Collection`,
} as const;
type Kind = keyof typeof T;
/** 作る順（暗号化ポリシーはコレクションより先に要る）。 */
const ORDER: Kind[] = ['SecurityConfig', 'SecurityPolicy', 'AccessPolicy', 'LifecyclePolicy', 'CollectionGroup', 'VpcEndpoint', 'Collection'];
const KIND_OF: Record<string, Kind> = Object.fromEntries(ORDER.map((k) => [T[k], k]));
/** データプレーンのリソース（API 入力にならない）。 */
const DATA_PLANE = [`${P}Index`, `${P}CollectionIndex`];

const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** 値の中の組み込み関数を解決する（擬似パラメータだけ。ほかのリソースへの参照はマッパーエラー）。 */
export function resolveValue(v: unknown, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      throw new MapperError(`${where}: Fn::Sub variable \${${name}} cannot be resolved`);
    });
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = resolveValue(j[1], `${where}.Fn::Join`);
    if (!Array.isArray(parts)) throw new MapperError(`${where}: Fn::Join of a non-list`);
    return parts.map((p, i) => { if (typeof p !== 'string') throw new MapperError(`${where}.Fn::Join[${i}]: not a string`); return p; }).join(j[0]);
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- typed field readers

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

/** CloudFormation の項目 -> API の項目（読み手つき）。書いてあるものだけを写す。 */
type Reader = (v: unknown, where: string) => unknown;
function fields(o: Record<string, any>, spec: Record<string, readonly [string, Reader]>, where: string): Record<string, unknown> {
  only(o, Object.keys(spec), where);
  const out: Record<string, unknown> = {};
  for (const [k, [api, read]] of Object.entries(spec)) if (o[k] !== undefined) out[api] = read(o[k], `${where}.${k}`);
  return out;
}

const tags: Reader = (v, where) => {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((t, i) => fields(obj(t, `${where}[${i}]`), { Key: ['key', str], Value: ['value', str] }, `${where}[${i}]`));
};

const policyText: Reader = (v, where) => {
  if (typeof v === 'string') return v;
  throw new MapperError(`${where}: Policy must be a JSON string, got ${JSON.stringify(v)?.slice(0, 60)}`);
};

const POLICY_SPEC = { Name: ['name', str], Type: ['type', str], Description: ['description', str], Policy: ['policy', policyText] } as const;

const SPECS: Record<Kind, Record<string, readonly [string, Reader]>> = {
  SecurityPolicy: POLICY_SPEC,
  AccessPolicy: POLICY_SPEC,
  LifecyclePolicy: POLICY_SPEC,
  SecurityConfig: {
    Name: ['name', str],
    Type: ['type', str],
    Description: ['description', str],
    SamlOptions: ['samlOptions', (v, w) => fields(obj(v, w), {
      Metadata: ['metadata', str], UserAttribute: ['userAttribute', str], GroupAttribute: ['groupAttribute', str],
      OpenSearchServerlessEntityId: ['openSearchServerlessEntityId', str], SessionTimeout: ['sessionTimeout', num],
    }, w)],
    IamIdentityCenterOptions: ['iamIdentityCenterOptions', (v, w) => fields(obj(v, w), {
      InstanceArn: ['instanceArn', str], UserAttribute: ['userAttribute', str], GroupAttribute: ['groupAttribute', str],
    }, w)],
    IamFederationOptions: ['iamFederationOptions', (v, w) => fields(obj(v, w), { GroupAttribute: ['groupAttribute', str], UserAttribute: ['userAttribute', str] }, w)],
  },
  CollectionGroup: {
    Name: ['name', str],
    StandbyReplicas: ['standbyReplicas', str],
    Description: ['description', str],
    Tags: ['tags', tags],
    Generation: ['generation', str],
    CapacityLimits: ['capacityLimits', (v, w) => fields(obj(v, w), {
      MaxIndexingCapacityInOcu: ['maxIndexingCapacityInOCU', num], MaxSearchCapacityInOcu: ['maxSearchCapacityInOCU', num],
      MinIndexingCapacityInOcu: ['minIndexingCapacityInOCU', num], MinSearchCapacityInOcu: ['minSearchCapacityInOCU', num],
    }, w)],
  },
  VpcEndpoint: {
    Name: ['name', str],
    VpcId: ['vpcId', str],
    SubnetIds: ['subnetIds', strList],
    SecurityGroupIds: ['securityGroupIds', strList],
  },
  Collection: {
    Name: ['name', str],
    Type: ['type', str],
    Description: ['description', str],
    Tags: ['tags', tags],
    StandbyReplicas: ['standbyReplicas', str],
    VectorOptions: ['vectorOptions', (v, w) => fields(obj(v, w), { ServerlessVectorAcceleration: ['ServerlessVectorAcceleration', str] }, w)],
    CollectionGroupName: ['collectionGroupName', str],
    EncryptionConfig: ['encryptionConfig', (v, w) => fields(obj(v, w), { AWSOwnedKey: ['aWSOwnedKey', bool], KmsKeyArn: ['kmsKeyArn', str] }, w)],
    DeletionProtection: ['deletionProtection', str],
  },
};

// ---------------------------------------------------------------- mapper

export interface AossCall { readonly logicalId: string; readonly kind: Kind; readonly input: Record<string, unknown> }
export interface AossApiInput { readonly calls: AossCall[] }

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];

export function mapResource(kind: Kind, props: unknown, logicalId = 'R'): Record<string, unknown> {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const where = `${logicalId}.Properties`;
  const input = fields(resolveValue(p, where) as Record<string, any>, SPECS[kind], where);
  if (kind === 'SecurityConfig') {
    // ハンドラーが API の前に断る（"Name cannot be empty" / "Type cannot be empty"）。API 入力の形が無い
    if (input.name === undefined) throw new MapperError(`${where}: SecurityConfig without Name is refused by the CloudFormation handler before any API call`);
    if (input.type === undefined) throw new MapperError(`${where}: SecurityConfig without Type is refused by the CloudFormation handler before any API call`);
  }
  return input;
}

export function toApiInput(template: any): AossApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const calls: AossCall[] = [];
  for (const id of Object.keys(template.Resources).sort()) {
    const r = template.Resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    if (DATA_PLANE.includes(r.Type)) throw new MapperError(`${id}: ${String(r.Type)} is written to the collection's data plane, not a control-plane API input`);
    const kind = KIND_OF[r.Type];
    if (!kind) throw new MapperError(`${id}: resource type ${String(r.Type)} is not mapped`);
    calls.push({ logicalId: id, kind, input: mapResource(kind, r.Properties, id) });
  }
  if (!calls.length) throw new MapperError(`no ${P}* resource`);
  calls.sort((a, b) => ORDER.indexOf(a.kind) - ORDER.indexOf(b.kind) || (a.logicalId < b.logicalId ? -1 : 1));
  return { calls };
}

// ---------------------------------------------------------------- clients and account state

interface Clients { aoss: OpenSearchServerlessClient; ec2: EC2Client }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const cfg = clientConfig(conn);
    const host = new URL(conn.endpoint).hostname;
    c = { aoss: new OpenSearchServerlessClient(cfg), ec2: new EC2Client(cfg) };
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}

/** 前のプロセスの残り物を全部消す（名前はアカウントで一意。暗号化ポリシーの残りは重なりの判定も変える）。 */
async function wipe(c: OpenSearchServerlessClient): Promise<void> {
  const cols = (await c.send(new ListCollectionsCommand({}))).collectionSummaries ?? [];
  for (const x of cols) await deleteCollection(c, String(x.id));
  for (const x of (await c.send(new ListVpcEndpointsCommand({}))).vpcEndpointSummaries ?? []) {
    await c.send(new DeleteVpcEndpointCommand({ id: x.id })).catch(() => undefined);
  }
  for (const x of (await c.send(new ListCollectionGroupsCommand({}))).collectionGroupSummaries ?? []) {
    await c.send(new DeleteCollectionGroupCommand({ id: x.id })).catch(() => undefined);
  }
  for (const x of (await c.send(new ListLifecyclePoliciesCommand({ type: 'retention' }))).lifecyclePolicySummaries ?? []) {
    await c.send(new DeleteLifecyclePolicyCommand({ type: 'retention', name: x.name })).catch(() => undefined);
  }
  for (const x of (await c.send(new ListAccessPoliciesCommand({ type: 'data' }))).accessPolicySummaries ?? []) {
    await c.send(new DeleteAccessPolicyCommand({ type: 'data', name: x.name })).catch(() => undefined);
  }
  for (const type of ['encryption', 'network'] as const) {
    for (const x of (await c.send(new ListSecurityPoliciesCommand({ type }))).securityPolicySummaries ?? []) {
      await c.send(new DeleteSecurityPolicyCommand({ type, name: x.name })).catch(() => undefined);
    }
  }
  for (const type of ['saml', 'iamidentitycenter', 'iamfederation'] as const) {
    for (const x of (await c.send(new ListSecurityConfigsCommand({ type }))).securityConfigSummaries ?? []) {
      await c.send(new DeleteSecurityConfigCommand({ id: x.id })).catch(() => undefined);
    }
  }
}

interface Shared { vpcId: string; subnets: Map<string, string>; groups: Map<string, string>; nextCidr: number }
const shared = new WeakMap<EmulatorConnection, Promise<Shared>>();

function setup(conn: EmulatorConnection): Promise<Shared> {
  let a = shared.get(conn);
  if (!a) {
    a = (async () => {
      const c = clients(conn);
      await wipe(c.aoss);
      const vpcId = (await c.ec2.send(new CreateVpcCommand({ CidrBlock: '10.42.0.0/16' }))).Vpc!.VpcId!;
      return { vpcId, subnets: new Map<string, string>(), groups: new Map<string, string>(), nextCidr: 0 };
    })().catch((e) => { shared.delete(conn); throw e; });
    shared.set(conn, a);
  }
  return a;
}

/** VPC エンドポイントの VPC・サブネット・セキュリティグループを、エミュレータの EC2 に作ったものに置き換える（ID ごとに 1 つ）。 */
async function substituteNetwork(c: Clients, sh: Shared, input: Record<string, any>): Promise<Record<string, any>> {
  const w = clone(input);
  if (typeof w.vpcId === 'string') w.vpcId = sh.vpcId;
  if (Array.isArray(w.subnetIds)) {
    for (const [i, id] of (w.subnetIds as string[]).entries()) {
      if (!sh.subnets.has(id)) {
        const cidr = `10.42.${sh.nextCidr++}.0/24`;
        sh.subnets.set(id, (await c.ec2.send(new CreateSubnetCommand({ VpcId: sh.vpcId, CidrBlock: cidr }))).Subnet!.SubnetId!);
      }
      w.subnetIds[i] = sh.subnets.get(id);
    }
  }
  if (Array.isArray(w.securityGroupIds)) {
    for (const [i, id] of (w.securityGroupIds as string[]).entries()) {
      if (!sh.groups.has(id)) {
        const name = `cdkpf-aoss-${randomBytes(4).toString('hex')}`;
        sh.groups.set(id, (await c.ec2.send(new CreateSecurityGroupCommand({ VpcId: sh.vpcId, GroupName: name, Description: name }))).GroupId!);
      }
      w.securityGroupIds[i] = sh.groups.get(id);
    }
  }
  return w;
}

// ---------------------------------------------------------------- emulator call

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** コレクションが作成中・更新中・削除中でなくなるまで待つ。消えていれば undefined。 */
async function settle(c: OpenSearchServerlessClient, id: string): Promise<{ status?: string; deletionProtection?: string } | undefined> {
  for (let i = 0; i < 150; i++) {
    const d = (await c.send(new BatchGetCollectionCommand({ ids: [id] })).catch(() => undefined))?.collectionDetails?.[0];
    if (d === undefined || !['CREATING', 'UPDATING', 'DELETING'].includes(String(d.status))) return d;
    await sleep(200);
  }
  return { status: 'TIMEOUT' };
}

/** 作成中・更新中のコレクションは消せない（ConflictException、エミュレータで実測）ので、落ち着くのを待ってから消し、消えるまで待つ。 */
async function deleteCollection(c: OpenSearchServerlessClient, id: string): Promise<void> {
  const d = await settle(c, id);
  if (d === undefined) return;
  if (d.deletionProtection === 'ENABLED') {
    await c.send(new UpdateCollectionCommand({ id, deletionProtection: 'DISABLED' })).catch(() => undefined);
    await settle(c, id);
  }
  await c.send(new DeleteCollectionCommand({ id })).catch(() => undefined);
  await settle(c, id);
}

const parseJson = (s: unknown): unknown => { try { return typeof s === 'string' ? JSON.parse(s) : s; } catch { return s; } };
const sameJson = (a: unknown, b: unknown) => JSON.stringify(canonicalJson(a)) === JSON.stringify(canonicalJson(b));

interface Created { kind: Kind; id: string; name: string; type?: string; arn?: string }

/** 作成の呼び出し。返すのは作ったものの識別子。 */
async function create(c: Clients, call: AossCall, send: Record<string, any>): Promise<Created> {
  const name = String(send.name);
  switch (call.kind) {
    case 'SecurityConfig': {
      const d = (await c.aoss.send(new CreateSecurityConfigCommand(send as any))).securityConfigDetail;
      return { kind: call.kind, id: String(d?.id), name };
    }
    case 'SecurityPolicy':
      await c.aoss.send(new CreateSecurityPolicyCommand(send as any));
      return { kind: call.kind, id: name, name, type: send.type };
    case 'AccessPolicy':
      await c.aoss.send(new CreateAccessPolicyCommand(send as any));
      return { kind: call.kind, id: name, name, type: send.type };
    case 'LifecyclePolicy':
      await c.aoss.send(new CreateLifecyclePolicyCommand(send as any));
      return { kind: call.kind, id: name, name, type: send.type };
    case 'CollectionGroup': {
      const d = (await c.aoss.send(new CreateCollectionGroupCommand(send as any))).createCollectionGroupDetail;
      return { kind: call.kind, id: String(d?.id), name, arn: d?.arn };
    }
    case 'VpcEndpoint': {
      const d = (await c.aoss.send(new CreateVpcEndpointCommand(send as any))).createVpcEndpointDetail;
      return { kind: call.kind, id: String(d?.id), name };
    }
    case 'Collection': {
      const d = (await c.aoss.send(new CreateCollectionCommand(send as any))).createCollectionDetail;
      return { kind: call.kind, id: String(d?.id), name, arn: d?.arn };
    }
  }
  throw new Error(`unknown kind ${call.kind as string}`);
}

/** 往復比較: Get の答えに送った項目が同じ値で入っているか。`policy` は JSON として、タグは ListTagsForResource で比べる。 */
export function roundTripView(kind: Kind, sent: Record<string, any>): Record<string, any> {
  const w = clone(sent);
  delete w.policy;
  delete w.tags;
  if (kind === 'Collection') delete w.encryptionConfig; // CloudFormation でも書き込み専用（kmsKeyArn だけ別に比べる）
  if (kind === 'SecurityConfig') delete w.name; // GetSecurityConfig は名前を返さない（id に入る。CloudFormation でも書き込み専用）
  return w;
}

async function readBack(c: Clients, cr: Created, send: Record<string, any>, at: string): Promise<string[]> {
  let got: any;
  switch (cr.kind) {
    case 'SecurityConfig': got = (await c.aoss.send(new GetSecurityConfigCommand({ id: cr.id }))).securityConfigDetail; break;
    case 'SecurityPolicy': got = (await c.aoss.send(new GetSecurityPolicyCommand({ type: cr.type as any, name: cr.name }))).securityPolicyDetail; break;
    case 'AccessPolicy': got = (await c.aoss.send(new GetAccessPolicyCommand({ type: cr.type as any, name: cr.name }))).accessPolicyDetail; break;
    case 'LifecyclePolicy':
      got = (await c.aoss.send(new BatchGetLifecyclePolicyCommand({ identifiers: [{ type: cr.type as any, name: cr.name }] }))).lifecyclePolicyDetails?.[0];
      break;
    case 'CollectionGroup': got = (await c.aoss.send(new BatchGetCollectionGroupCommand({ ids: [cr.id] }))).collectionGroupDetails?.[0]; break;
    case 'VpcEndpoint': got = (await c.aoss.send(new BatchGetVpcEndpointCommand({ ids: [cr.id] }))).vpcEndpointDetails?.[0]; break;
    case 'Collection': got = (await c.aoss.send(new BatchGetCollectionCommand({ ids: [cr.id] }))).collectionDetails?.[0]; break;
  }
  if (!got) return [`${at}: not found after create`];
  const out = subsetMismatches(canonicalJson(roundTripView(cr.kind, send)), canonicalJson(got), at);
  if (send.policy !== undefined && !sameJson(parseJson(send.policy), parseJson(got.policy))) out.push(`${at}policy: differs in Get response`);
  if (cr.kind === 'Collection' && isObj(send.encryptionConfig) && send.encryptionConfig.aWSOwnedKey === false
    && typeof send.encryptionConfig.kmsKeyArn === 'string' && got.kmsKeyArn !== send.encryptionConfig.kmsKeyArn) {
    out.push(`${at}kmsKeyArn: submitted ${send.encryptionConfig.kmsKeyArn} != returned ${String(got.kmsKeyArn)}`);
  }
  if (Array.isArray(send.tags) && cr.arn) {
    const have = (await c.aoss.send(new ListTagsForResourceCommand({ resourceArn: cr.arn }))).tags ?? [];
    const want = send.tags.map((t: any) => `${t.key}=${t.value}`).sort();
    const hv = have.map((t: any) => `${t.key}=${t.value}`).sort();
    if (JSON.stringify(want) !== JSON.stringify(hv)) out.push(`${at}tags: submitted ${JSON.stringify(want)} != returned ${JSON.stringify(hv)}`);
  }
  return out;
}

async function remove(c: Clients, cr: Created): Promise<void> {
  const a = c.aoss;
  const ignore = () => undefined;
  switch (cr.kind) {
    case 'Collection': await deleteCollection(a, cr.id); break;
    case 'VpcEndpoint': await a.send(new DeleteVpcEndpointCommand({ id: cr.id })).catch(ignore); break;
    case 'CollectionGroup': await a.send(new DeleteCollectionGroupCommand({ id: cr.id })).catch(ignore); break;
    case 'LifecyclePolicy': await a.send(new DeleteLifecyclePolicyCommand({ type: cr.type as any, name: cr.name })).catch(ignore); break;
    case 'AccessPolicy': await a.send(new DeleteAccessPolicyCommand({ type: cr.type as any, name: cr.name })).catch(ignore); break;
    case 'SecurityPolicy': await a.send(new DeleteSecurityPolicyCommand({ type: cr.type as any, name: cr.name })).catch(ignore); break;
    case 'SecurityConfig': await a.send(new DeleteSecurityConfigCommand({ id: cr.id })).catch(ignore); break;
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: AossApiInput;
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
  let sh: Shared;
  try {
    sh = await setup(conn);
  } catch (e) {
    return fail('account state', e);
  }
  const created: Created[] = [];
  try {
    const mismatches: string[] = [];
    for (const cl of api.calls) {
      let send: Record<string, any> = cl.input;
      if (cl.kind === 'VpcEndpoint') {
        try {
          send = await substituteNetwork(c, sh, cl.input);
        } catch (e) {
          return fail('vpc', e);
        }
      }
      let cr: Created;
      try {
        cr = await create(c, cl, send);
        created.push(cr);
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail('create', e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        if (/this emulator holds at most/.test(se.message)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
        if (se.code === 'ConflictException' && /already exists/.test(se.message)) return fail('create (name taken)', e);
        return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
      }
      try {
        mismatches.push(...await readBack(c, cr, send, `${cl.logicalId}.`));
      } catch (e) {
        return fail('get', e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const cr of created.reverse()) await remove(c, cr);
  }
}

// ---------------------------------------------------------------- template helpers (mutation)

type PathT = (string | number)[];
type Gen = Iterable<readonly [string, any]>;

const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));

function leaves(v: unknown, at: PathT = [], depth = 0): [PathT, unknown][] {
  if (depth > 10 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: PathT = [], depth = 0): [PathT, unknown][] {
  if (depth > 10) return [];
  const here: [PathT, unknown][] = at.length ? [[at, v]] : [];
  if (intrinsic(v)) return here;
  if (Array.isArray(v)) return [...here, ...v.flatMap((x, i) => nodes(x, [...at, i], depth + 1))];
  if (isObj(v)) return [...here, ...Object.entries(v).flatMap(([k, x]) => nodes(x, [...at, k], depth + 1))];
  return here;
}

const getAt = (v: any, at: PathT): any => at.reduce((o, k) => (o === undefined || o === null ? undefined : o[k]), v);

function setAt<X>(base: X, at: PathT, value: unknown): X {
  const w: any = clone(base);
  let o: any = w;
  for (let i = 0; i < at.length - 1; i++) {
    if (o[at[i]] === undefined || o[at[i]] === null) o[at[i]] = typeof at[i + 1] === 'number' ? [] : {};
    o = o[at[i]];
  }
  o[at[at.length - 1]] = clone(value);
  return w;
}

function deleteAt<X>(base: X, at: PathT): X {
  const w: any = clone(base);
  const parent = getAt(w, at.slice(0, -1));
  const k = at[at.length - 1];
  if (Array.isArray(parent) && typeof k === 'number') parent.splice(k, 1);
  else if (isObj(parent)) delete parent[k as string];
  return w;
}

/** `Policy` の文字列（`Fn::Sub` の中も）を JSON として開く。開けなければ undefined。 */
export function openPolicy(v: unknown): { doc: unknown; wrap: (doc: unknown) => unknown } | undefined {
  const text = typeof v === 'string' ? v : isObj(v) && Object.keys(v).length === 1 && typeof v['Fn::Sub'] === 'string' ? v['Fn::Sub'] : undefined;
  if (text === undefined) return undefined;
  let doc: unknown;
  try { doc = JSON.parse(text); } catch { return undefined; }
  return { doc, wrap: (d) => (typeof v === 'string' ? JSON.stringify(d) : { 'Fn::Sub': JSON.stringify(d) }) };
}

/** 値の代表（キー名ごと）。列挙は兄弟と大文字小文字違い。 */
const ENUMS: Record<string, unknown[]> = {
  StandbyReplicas: ['ENABLED', 'DISABLED', 'enabled'],
  Generation: ['NEXTGEN', 'CLASSIC', 'nextgen'],
  DeletionProtection: ['ENABLED', 'DISABLED'],
  ServerlessVectorAcceleration: ['ENABLED', 'DISABLED', 'ALLOWED'],
  ResourceType: ['collection', 'index', 'dashboard', 'Collection'],
  MinIndexRetention: ['24h', '23h', '1d', '0d', '3650d', '3651d', '87600h', '87601h', '1h', '10d'],
  AWSOwnedKey: [true, false],
  AllowFromPublic: [true, false],
  SourceServices: ['bedrock.amazonaws.com', 'aoss.amazonaws.com', 's3.amazonaws.com', 'Bedrock.amazonaws.com'],
};
/** リソースの Type（種類ごと）。 */
const TYPE_ENUMS: Record<Kind, string[]> = {
  SecurityPolicy: ['encryption', 'network', 'data', 'Encryption'],
  AccessPolicy: ['data', 'network', 'Data'],
  LifecyclePolicy: ['retention', 'Retention', 'data'],
  SecurityConfig: ['saml', 'iamidentitycenter', 'iamfederation', 'SAML'],
  Collection: ['SEARCH', 'TIMESERIES', 'VECTORSEARCH', 'search'],
  CollectionGroup: [],
  VpcEndpoint: [],
};
const PERMISSIONS = ['aoss:CreateCollectionItems', 'aoss:DeleteCollectionItems', 'aoss:UpdateCollectionItems', 'aoss:DescribeCollectionItems', 'aoss:*',
  'aoss:CreateIndex', 'aoss:DeleteIndex', 'aoss:UpdateIndex', 'aoss:DescribeIndex', 'aoss:ReadDocument', 'aoss:WriteDocument', 'aoss:Read', 'aoss:APIAccessAll'];

function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, 16, 15, 17])].filter((x) => x !== v);
}

/** 1 つのオブジェクト（プロパティか、開いたポリシー本文）への変異。 */
function* gGeneric(base: unknown, typeEnum: string[]): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    const enums = key === 'Type' && at.length === 1 ? typeEnum : key === 'Permission' ? PERMISSIONS : ENUMS[key];
    if (key === 'Policy' || key === 'Metadata') continue;
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'number' && !enums) for (const n of numberSamples(v)) yield ['number', setAt(base, at, n)];
    if (enums) for (const e of enums) if (JSON.stringify(e) !== JSON.stringify(v)) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums && key !== 'Name') yield ['empty-string', setAt(base, at, '')];
  }
  for (const [at, v] of nodes(base)) {
    if (Array.isArray(v) && v.length) yield ['duplication', setAt(base, at, [...v, v[0]])];
  }
}

/** 名前の長さ（3〜32）と文字種の両側。 */
const NAMES = ['abc', 'ab', 'a'.repeat(32), 'a'.repeat(33), 'a-b-9', '9abc', '-abc', 'Abc', 'a_b', 'a.b'];

function* gResource(r: any, kind: Kind): Gen {
  const props = isObj(r.Properties) ? r.Properties : {};
  for (const [k, p] of gGeneric(props, TYPE_ENUMS[kind])) yield [k, p];
  if (typeof props.Name === 'string' && kind !== 'Collection') for (const n of NAMES) yield ['name', { ...clone(props), Name: n }];
  const pol = openPolicy(props.Policy);
  if (pol) {
    for (const [k, d] of gGeneric(pol.doc, [])) yield [`policy-${k}`, { ...clone(props), Policy: pol.wrap(d) }];
    yield ['policy-not-json', { ...clone(props), Policy: `${typeof props.Policy === 'string' ? props.Policy : ''}x` }];
    if (Array.isArray(pol.doc)) yield ['policy-shape', { ...clone(props), Policy: pol.wrap(pol.doc[0]) }];
    else yield ['policy-shape', { ...clone(props), Policy: pol.wrap([pol.doc]) }];
  }
}

const withProps = (template: any, id: string, props: unknown): any => {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
};

/** fail テンプレートとの差を 1 か所ずつ pass に持ち込む（同じ論理 ID のリソースどうし）。 */
function* gFromFail(pass: any, fail: any): Iterable<Mutant> {
  const pr: Record<string, any> = pass?.Resources ?? {};
  const fr: Record<string, any> = fail?.Resources ?? {};
  for (const id of Object.keys(pr).sort()) {
    if (!isObj(fr[id]) || fr[id].Type !== pr[id]?.Type) continue;
    const a = isObj(pr[id].Properties) ? pr[id].Properties : {};
    const b = isObj(fr[id].Properties) ? fr[id].Properties : {};
    for (const [at, v] of nodes(b)) {
      if ((intrinsic(v) || !(isObj(v) || Array.isArray(v))) && JSON.stringify(getAt(a, at)) !== JSON.stringify(v)) yield ['fail-diff', withProps(pass, id, setAt(a, at, v))];
    }
    for (const [at] of nodes(a)) if (getAt(b, at) === undefined) yield ['fail-diff', withProps(pass, id, deleteAt(a, at))];
    // ポリシー本文の差も 1 か所ずつ
    const pa = openPolicy(a.Policy);
    const pb = openPolicy(b.Policy);
    if (pa && pb) {
      for (const [at, v] of leaves(pb.doc)) {
        if (JSON.stringify(getAt(pa.doc, at)) !== JSON.stringify(v)) yield ['fail-diff', withProps(pass, id, { ...clone(a), Policy: pa.wrap(setAt(pa.doc, at, v)) })];
      }
      for (const [at] of nodes(pa.doc)) {
        if (getAt(pb.doc, at) === undefined) yield ['fail-diff', withProps(pass, id, { ...clone(a), Policy: pa.wrap(deleteAt(pa.doc, at)) })];
      }
    }
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const aoss: ApiFamily = {
  name: 'aoss',
  resourceTypes: [...ORDER.map((k) => T[k]), ...DATA_PLANE],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-aoss-')).sort(),
  translationLoss: {},
  notApplicable: {
    'pf-aoss-security-config-name-required': 'the CloudFormation handler refuses a SecurityConfig without Name ("Name cannot be empty") before any API call; CreateSecurityConfig has no input without a name',
    'pf-aoss-security-config-type-required': 'the CloudFormation handler refuses a SecurityConfig without Type ("Type cannot be empty") before any API call; CreateSecurityConfig has no input without a type',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    yield* gFromFail(pass, fail);
    const rs: Record<string, any> = pass?.Resources ?? {};
    for (const id of Object.keys(rs).sort()) {
      const kind = KIND_OF[rs[id]?.Type];
      if (!kind) continue;
      for (const [k, p] of gResource(rs[id], kind)) yield [k, withProps(pass, id, p)];
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    const rs: Record<string, any> = template?.Resources ?? {};
    const ids = Object.keys(rs).sort();
    if (ids.length > 1) {
      for (const id of ids) { const t = clone(template); delete t.Resources[id]; for (const r of Object.values<any>(t.Resources)) if (r.DependsOn === id) delete r.DependsOn; yield [`remove ${id}`, t]; }
    }
    for (const id of ids) {
      const props = isObj(rs[id]?.Properties) ? rs[id].Properties : {};
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
      const pol = openPolicy(props.Policy);
      if (pol) {
        for (const [at] of nodes(pol.doc)) yield [`remove ${id}.Policy:${at.join('.')}`, withProps(template, id, { ...clone(props), Policy: pol.wrap(deleteAt(pol.doc, at)) })];
      }
    }
  },
  focus: (template) => {
    const rs: Record<string, any> = template?.Resources ?? {};
    return Object.fromEntries(Object.keys(rs).sort().map((id) => {
      const props = isObj(rs[id]?.Properties) ? clone(rs[id].Properties) : {};
      const pol = openPolicy(props.Policy);
      if (pol) props.Policy = pol.doc;
      return [id, props];
    }));
  },
};
