/**
 * emulator-sweep の Amazon Managed Grafana ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの AWS::Grafana::Workspace を API で作る（論理 ID 順）:
 *   CreateWorkspace（SamlConfiguration と PluginAdminEnabled 以外の書ける項目）-> ACTIVE まで待つ
 *   -> PluginAdminEnabled は CreateWorkspace の configuration（JSON 文字列 {"plugins":{"pluginAdminEnabled":x}}）
 *   -> SamlConfiguration は ACTIVE になってから UpdateWorkspaceAuthentication（CreateWorkspace に SAML の入力は無い。
 *      ハンドラも同じ順で呼ぶ: pf-grafana-ws-saml-idp-metadata-source の 2026-09-27 の実デプロイで、ワークスペースが
 *      ACTIVE になった後に UpdateWorkspaceAuthentication が "Invalid request body" で落ちた）
 * DescribeWorkspace / DescribeWorkspaceConfiguration / DescribeWorkspaceAuthentication で往復を確かめ、ワークスペースを消す。
 * 非同期の状態（*_FAILED）は拒否として扱う（ハンドラも状態を待って失敗にする）。
 *
 * マッパーは手書き。CloudFormation の名前を API の名前に写す（Name -> workspaceName、DataSources ->
 * workspaceDataSources など）。Tags は API のマップ（同じキーが 2 度あると写せないので MapperError）。
 * 知らない項目と読み取り専用の項目（Id / Status / Endpoint ほか）は MapperError。
 *
 * 組み込み関数: Fn::Sub（変数リストなし）は擬似パラメータだけ解く。Ref / Fn::GetAtt はテンプレートに
 * ワークスペースしか無いので写せない（MapperError）。
 *
 * アカウント: テンプレートの自アカウント（${AWS::AccountId} と 123456789012、sweep の preflight が注入するもの）は
 * エミュレータの 000000000000 に読み替える。
 *
 * エミュレータ 1.0.1111 は ARN の形・ロールの有無・VPC/サブネットの有無を見ない（実測 2026-12-17）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateWorkspaceCommand, DeleteWorkspaceCommand, DescribeWorkspaceAuthenticationCommand,
  DescribeWorkspaceCommand, DescribeWorkspaceConfigurationCommand, GrafanaClient,
  UpdateWorkspaceAuthenticationCommand,
} from '@aws-sdk/client-grafana';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const TYPE = 'AWS::Grafana::Workspace';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
/** テンプレートの自アカウント（sweep の preflight が注入する値）。 */
const TEMPLATE_ACCOUNT = '123456789012';

/** CloudFormation が書けるプロパティ（registry schema、読み取り専用を除く）。 */
const CFN_FIELDS = [
  'AccountAccessType', 'AuthenticationProviders', 'ClientToken', 'DataSources', 'Description', 'GrafanaVersion', 'Name',
  'NetworkAccessControl', 'NotificationDestinations', 'OrganizationRoleName', 'OrganizationalUnits', 'PermissionType',
  'PluginAdminEnabled', 'RoleArn', 'SamlConfiguration', 'StackSetName', 'Tags', 'VpcConfiguration',
];
/** 読み取り専用（CloudFormation が書かせない）。テンプレートにあれば写さずに MapperError。 */
const READ_ONLY = ['Id', 'SsoClientId', 'SamlConfigurationStatus', 'Endpoint', 'Status', 'CreationTimestamp', 'ModificationTimestamp'];

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics and accounts

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

export function localizeAccounts(s: string): string {
  return s.split(TEMPLATE_ACCOUNT).join(EMULATOR_ACCOUNT);
}

export function resolveValue(v: unknown, where: string): unknown {
  if (typeof v === 'string') return localizeAccounts(v);
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref' && PSEUDO[String(v.Ref)] !== undefined) return PSEUDO[String(v.Ref)];
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    const s = v['Fn::Sub'];
    if (typeof s !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return localizeAccounts(s).replace(/\$\{([^}!]+)\}/g, (_m, name: string) => {
      if (PSEUDO[name] === undefined) throw new MapperError(`${where}: Fn::Sub variable ${name} is not supported`);
      return PSEUDO[name];
    });
  }
  if (keys.some((k) => k === 'Ref' || k.startsWith('Fn::'))) throw new MapperError(`${where}: unsupported intrinsic ${keys.join(',')}`);
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) out[k] = resolveValue(x, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- mapper helpers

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

function obj(v: unknown, where: string): Record<string, any> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  return v;
}

function strList(v: unknown, where: string): string[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((x, i) => str(x, `${where}[${i}]`));
}

/** [{Key, Value}] -> { Key: Value }。同じキーが 2 度あれば MapperError（マップに写すと片方が消える）。 */
export function kvMap(v: unknown, where: string): Record<string, string> {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  const out: Record<string, string> = {};
  for (const [i, e] of v.entries()) {
    const o = obj(e, `${where}[${i}]`);
    only(o, ['Key', 'Value'], `${where}[${i}]`);
    if (o.Key === undefined) throw new MapperError(`${where}[${i}]: no Key`);
    const k = str(o.Key, `${where}[${i}].Key`);
    if (k in out) throw new MapperError(`${where}: duplicate Key ${JSON.stringify(k)} cannot be sent as a map`);
    out[k] = o.Value === undefined ? '' : str(o.Value, `${where}[${i}].Value`);
  }
  return out;
}

// ---------------------------------------------------------------- mapper

export interface WorkspaceCall {
  readonly logicalId: string;
  /** CreateWorkspace の入力（clientToken はここに入れず、呼ぶたびに作る。ClientToken が書かれていればそれ）。 */
  readonly create: Record<string, unknown>;
  /** UpdateWorkspaceAuthentication の samlConfiguration。 */
  readonly saml?: Record<string, unknown>;
}

export interface GrafanaApiInput {
  readonly calls: WorkspaceCall[];
}

function mapSaml(v: unknown, where: string): Record<string, unknown> {
  const s = obj(v, where);
  only(s, ['IdpMetadata', 'AssertionAttributes', 'RoleValues', 'AllowedOrganizations', 'LoginValidityDuration'], where);
  const out: Record<string, unknown> = {};
  if (s.IdpMetadata !== undefined) {
    const w = `${where}.IdpMetadata`;
    const m = obj(s.IdpMetadata, w);
    only(m, ['Url', 'Xml'], w);
    const r: Record<string, string> = {};
    if (m.Url !== undefined) r.url = str(m.Url, `${w}.Url`);
    if (m.Xml !== undefined) r.xml = str(m.Xml, `${w}.Xml`);
    out.idpMetadata = r;
  }
  if (s.AssertionAttributes !== undefined) {
    const w = `${where}.AssertionAttributes`;
    const a = obj(s.AssertionAttributes, w);
    const keys = ['Name', 'Login', 'Email', 'Groups', 'Role', 'Org'];
    only(a, keys, w);
    const r: Record<string, string> = {};
    for (const k of keys) if (a[k] !== undefined) r[k.toLowerCase()] = str(a[k], `${w}.${k}`);
    out.assertionAttributes = r;
  }
  if (s.RoleValues !== undefined) {
    const w = `${where}.RoleValues`;
    const rv = obj(s.RoleValues, w);
    only(rv, ['Editor', 'Admin'], w);
    const r: Record<string, string[]> = {};
    if (rv.Editor !== undefined) r.editor = strList(rv.Editor, `${w}.Editor`);
    if (rv.Admin !== undefined) r.admin = strList(rv.Admin, `${w}.Admin`);
    out.roleValues = r;
  }
  if (s.AllowedOrganizations !== undefined) out.allowedOrganizations = strList(s.AllowedOrganizations, `${where}.AllowedOrganizations`);
  if (s.LoginValidityDuration !== undefined) out.loginValidityDuration = num(s.LoginValidityDuration, `${where}.LoginValidityDuration`);
  return out;
}

export function mapWorkspace(props: unknown, logicalId: string): WorkspaceCall {
  const raw = props === undefined ? {} : props;
  if (!isObj(raw)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const ro = Object.keys(raw).filter((k) => READ_ONLY.includes(k));
  if (ro.length) throw new MapperError(`${logicalId}: read-only properties ${ro.sort().join(', ')}`);
  only(raw, CFN_FIELDS, logicalId);
  const p = resolveValue(raw, logicalId) as Record<string, any>;
  const c: Record<string, unknown> = {};
  const w = (k: string) => `${logicalId}.${k}`;
  if (p.AccountAccessType !== undefined) c.accountAccessType = str(p.AccountAccessType, w('AccountAccessType'));
  if (p.AuthenticationProviders !== undefined) c.authenticationProviders = strList(p.AuthenticationProviders, w('AuthenticationProviders'));
  if (p.ClientToken !== undefined) c.clientToken = str(p.ClientToken, w('ClientToken'));
  if (p.DataSources !== undefined) c.workspaceDataSources = strList(p.DataSources, w('DataSources'));
  if (p.Description !== undefined) c.workspaceDescription = str(p.Description, w('Description'));
  if (p.GrafanaVersion !== undefined) c.grafanaVersion = str(p.GrafanaVersion, w('GrafanaVersion'));
  if (p.Name !== undefined) c.workspaceName = str(p.Name, w('Name'));
  if (p.NetworkAccessControl !== undefined) {
    const n = obj(p.NetworkAccessControl, w('NetworkAccessControl'));
    only(n, ['PrefixListIds', 'VpceIds'], w('NetworkAccessControl'));
    const r: Record<string, string[]> = {};
    if (n.PrefixListIds !== undefined) r.prefixListIds = strList(n.PrefixListIds, `${w('NetworkAccessControl')}.PrefixListIds`);
    if (n.VpceIds !== undefined) r.vpceIds = strList(n.VpceIds, `${w('NetworkAccessControl')}.VpceIds`);
    c.networkAccessControl = r;
  }
  if (p.NotificationDestinations !== undefined) c.workspaceNotificationDestinations = strList(p.NotificationDestinations, w('NotificationDestinations'));
  if (p.OrganizationRoleName !== undefined) c.organizationRoleName = str(p.OrganizationRoleName, w('OrganizationRoleName'));
  if (p.OrganizationalUnits !== undefined) c.workspaceOrganizationalUnits = strList(p.OrganizationalUnits, w('OrganizationalUnits'));
  if (p.PermissionType !== undefined) c.permissionType = str(p.PermissionType, w('PermissionType'));
  if (p.PluginAdminEnabled !== undefined) {
    c.configuration = JSON.stringify({ plugins: { pluginAdminEnabled: bool(p.PluginAdminEnabled, w('PluginAdminEnabled')) } });
  }
  if (p.RoleArn !== undefined) c.workspaceRoleArn = str(p.RoleArn, w('RoleArn'));
  if (p.StackSetName !== undefined) c.stackSetName = str(p.StackSetName, w('StackSetName'));
  if (p.Tags !== undefined) c.tags = kvMap(p.Tags, w('Tags'));
  if (p.VpcConfiguration !== undefined) {
    const v = obj(p.VpcConfiguration, w('VpcConfiguration'));
    only(v, ['SecurityGroupIds', 'SubnetIds'], w('VpcConfiguration'));
    const r: Record<string, string[]> = {};
    if (v.SecurityGroupIds !== undefined) r.securityGroupIds = strList(v.SecurityGroupIds, `${w('VpcConfiguration')}.SecurityGroupIds`);
    if (v.SubnetIds !== undefined) r.subnetIds = strList(v.SubnetIds, `${w('VpcConfiguration')}.SubnetIds`);
    c.vpcConfiguration = r;
  }
  const out: { -readonly [K in keyof WorkspaceCall]: WorkspaceCall[K] } = { logicalId, create: c };
  if (p.SamlConfiguration !== undefined) out.saml = mapSaml(p.SamlConfiguration, w('SamlConfiguration'));
  return out;
}

export function toApiInput(template: any): GrafanaApiInput {
  const resources: Record<string, any> = template?.Resources ?? {};
  const other = Object.keys(resources).filter((id) => resources[id]?.Type !== TYPE);
  if (other.length) throw new MapperError(`unsupported resources: ${other.map((id) => `${id} (${resources[id]?.Type})`).join(', ')}`);
  const calls: WorkspaceCall[] = [];
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
    calls.push(mapWorkspace(r.Properties, id));
  }
  if (!calls.length) throw new MapperError('no Grafana workspace in the template');
  return { calls };
}

// ---------------------------------------------------------------- emulator call

const clientCache = new WeakMap<EmulatorConnection, GrafanaClient>();
function client(conn: EmulatorConnection): GrafanaClient {
  let c = clientCache.get(conn);
  if (!c) {
    c = new GrafanaClient(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const PENDING = new Set(['CREATING', 'UPDATING', 'VERSION_UPDATING']);

class Rejected extends Error {
  constructor(readonly code: string, message: string) { super(message); }
}
class Stuck extends Error {
  constructor(readonly stage: string, readonly code: string, message: string) { super(message); }
}

async function step<T>(stage: string, logicalId: string, f: () => Promise<T>): Promise<T> {
  try {
    return await f();
  } catch (e) {
    const se = serviceError(e);
    if (!se) {
      // SDK のクライアント側検証（必須・union）はサービスへ届かない。API がそれを拒否するのと同じ扱い
      const name = String((e as any)?.name ?? '');
      if (/ValidationError|ParamValidation/.test(name)) throw new Rejected(name, `${logicalId}: ${name}: ${(e as Error).message}`);
      throw new Stuck(stage, '', String((e as Error)?.message ?? e));
    }
    if (se.status === 501 || se.code === 'NotImplemented') throw new Stuck('emulator-501', se.code, se.message);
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

/** DescribeWorkspace の答えを CreateWorkspace の入力の名前に戻す（往復比較用）。 */
function describedAsInput(d: any, config: string | undefined): Record<string, unknown> {
  return canonicalJson({
    accountAccessType: d?.accountAccessType,
    authenticationProviders: d?.authentication?.providers,
    workspaceDataSources: d?.dataSources,
    workspaceDescription: d?.description,
    grafanaVersion: d?.grafanaVersion,
    workspaceName: d?.name,
    networkAccessControl: d?.networkAccessControl,
    workspaceNotificationDestinations: d?.notificationDestinations,
    organizationRoleName: d?.organizationRoleName,
    workspaceOrganizationalUnits: d?.organizationalUnits,
    permissionType: d?.permissionType,
    configuration: config,
    workspaceRoleArn: d?.workspaceRoleArn,
    stackSetName: d?.stackSetName,
    tags: d?.tags,
    vpcConfiguration: d?.vpcConfiguration,
  }) as Record<string, unknown>;
}

/** 順序を問わないリスト（schema の insertionOrder: false）は並べ替えて比べる。 */
function sortLists(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sortLists).sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, sortLists(x)]));
  return v;
}

const sameJson = (a: string | undefined, b: string | undefined): boolean => {
  try { return JSON.stringify(canonicalJson(JSON.parse(String(a)))) === JSON.stringify(canonicalJson(JSON.parse(String(b)))); } catch { return a === b; }
};

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: GrafanaApiInput;
  try {
    api = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = client(conn);
  const created: string[] = [];
  const mismatches: string[] = [];
  try {
    try {
      for (const k of api.calls) {
        const input = { clientToken: randomBytes(16).toString('hex'), ...k.create };
        const r = await step('create-workspace', k.logicalId, () => c.send(new CreateWorkspaceCommand(input as any)));
        const id = String(r.workspace?.id);
        created.push(id);
        let d: any;
        for (let i = 0; i < 60; i++) {
          d = (await c.send(new DescribeWorkspaceCommand({ workspaceId: id }))).workspace;
          if (!PENDING.has(String(d?.status))) break;
          await sleep(i < 10 ? 100 : 500);
        }
        const st = String(d?.status);
        if (PENDING.has(st)) throw new Stuck('wait-workspace', st, `${k.logicalId}: workspace still ${st}`);
        if (st !== 'ACTIVE') throw new Rejected(`Workspace ${st}`, `${k.logicalId}: Workspace status: ${st}`);
        let config: string | undefined;
        if (k.create.configuration !== undefined) {
          const got = await readStage('get-workspace-configuration', () => c.send(new DescribeWorkspaceConfigurationCommand({ workspaceId: id })));
          config = sameJson(got.configuration, k.create.configuration as string) ? (k.create.configuration as string) : got.configuration;
        }
        const { clientToken: _t, ...sent } = k.create;
        mismatches.push(...subsetMismatches(sortLists(canonicalJson(sent)), sortLists(describedAsInput(d, config)), `${k.logicalId}.`));
        if (k.saml !== undefined) {
          const providers = (k.create.authenticationProviders as string[] | undefined) ?? [];
          await step('update-workspace-authentication', k.logicalId, () => c.send(new UpdateWorkspaceAuthenticationCommand({
            workspaceId: id, authenticationProviders: providers as any, samlConfiguration: k.saml as any,
          })));
          const got = await readStage('get-workspace-authentication', () => c.send(new DescribeWorkspaceAuthenticationCommand({ workspaceId: id })));
          mismatches.push(...subsetMismatches(sortLists(canonicalJson(k.saml)), sortLists(canonicalJson(got.authentication?.saml?.configuration)), `${k.logicalId}.SamlConfiguration.`));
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
    for (const id of created.reverse()) await c.send(new DeleteWorkspaceCommand({ workspaceId: id })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

export function targetsOf(pass: any, fail?: any): string[] {
  const rs: Record<string, any> = pass?.Resources ?? {};
  const fs: Record<string, any> = fail?.Resources ?? {};
  const ids = Object.keys(rs).sort().filter((x) => rs[x]?.Type === TYPE);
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
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, v * 10, 0.5, 2147483647])].filter((x) => x !== v);
}

/** 列挙の兄弟（registry schema の enum）。 */
const ENUMS: Readonly<Record<string, readonly string[]>> = {
  AccountAccessType: ['CURRENT_ACCOUNT', 'ORGANIZATION'],
  PermissionType: ['CUSTOMER_MANAGED', 'SERVICE_MANAGED'],
  AuthenticationProviders: ['AWS_SSO', 'SAML'],
  DataSources: ['AMAZON_OPENSEARCH_SERVICE', 'CLOUDWATCH', 'PROMETHEUS', 'XRAY', 'TIMESTREAM', 'SITEWISE', 'ATHENA', 'REDSHIFT'],
  NotificationDestinations: ['SNS'],
};

/** 文字列の値域の代表（項目ごと）。 */
const STRING_SAMPLES: Readonly<Record<string, readonly string[]>> = {
  Name: ['', 'a', 'a b', 'a/b', 'a.b', 'a~b', 'a_b', 'ä', 'a'.repeat(255), 'a'.repeat(256)],
  Description: ['', 'a', 'CPU > 80', 'a+b', 'a=b', 'a$b', 'a|b', 'é', '日本語', 'line\nbreak', 'a'.repeat(2048), 'a'.repeat(2049)],
  GrafanaVersion: ['7.5', '8.4', '9.4', '10.4', '11.0', '12.4', '9', 'latest', ''],
  OrganizationRoleName: ['', 'r', 'role/with/slash', 'a'.repeat(64), 'a'.repeat(65)],
  StackSetName: ['', 's', 'a b', 'a'.repeat(128), 'a'.repeat(129)],
  ClientToken: ['', 'a', 'a b', 'a'.repeat(64), 'a'.repeat(65)],
  RoleArn: ['', 'not-an-arn', 'arn:aws:iam::123456789012:user/u', 'arn:aws:iam::999999999999:role/r', 'arn:aws:iam::123456789012:role/path/r'],
  Url: ['', 'http://example.com/m.xml', 'not-a-url', 'https://example.com/' + 'a'.repeat(2030)],
  Xml: ['', 'not xml', '<a/>'],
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
    const en = ENUMS[key];
    if (en) {
      for (const s of en) if (s !== v) yield ['enum', setAt(base, at, s)];
      yield ['enum-case', setAt(base, at, v.toLowerCase())];
    } else if (STRING_SAMPLES[key]) {
      for (const s of STRING_SAMPLES[key]) if (s !== v) yield ['string', setAt(base, at, s)];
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

/** トップレベルに足す項目（書かれていない側）。 */
const ADDS: [string, unknown[]][] = [
  ['Description', ['d', 'CPU > 80']],
  ['GrafanaVersion', ['8.4', '9.4', '10.4', '7.5', 'bogus']],
  ['PluginAdminEnabled', [true, false]],
  ['DataSources', [['CLOUDWATCH'], [], ['FOO'], ['CLOUDWATCH', 'CLOUDWATCH'], ENUMS.DataSources]],
  ['NotificationDestinations', [['SNS'], [], ['EMAIL']]],
  ['OrganizationRoleName', ['r', '']],
  ['StackSetName', ['s', '']],
  ['OrganizationalUnits', [['ou-abcd-11111111'], [], ['not-an-ou']]],
  ['Tags', [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:k', Value: 'v' }], [{ Key: '', Value: 'v' }], [{ Key: 'k', Value: '' }]]],
  ['NetworkAccessControl', [
    {}, { PrefixListIds: [] }, { VpceIds: [] }, { PrefixListIds: ['pl-1a2b3c4d'] }, { VpceIds: ['vpce-1a2b3c4d'] },
    { PrefixListIds: ['pl-1', 'pl-2', 'pl-3', 'pl-4', 'pl-5', 'pl-6'] }, { PrefixListIds: ['bad'] }, { VpceIds: ['vpce-xyz'] },
  ]],
  ['VpcConfiguration', [
    { SecurityGroupIds: ['sg-1a2b3c4d'], SubnetIds: ['subnet-1a2b3c4d', 'subnet-2a2b3c4d'] },
    { SecurityGroupIds: ['sg-1a2b3c4d'], SubnetIds: ['subnet-1a2b3c4d'] },
    { SecurityGroupIds: [], SubnetIds: ['subnet-1a2b3c4d', 'subnet-2a2b3c4d'] },
    { SecurityGroupIds: ['bad'], SubnetIds: ['subnet-1a2b3c4d', 'subnet-2a2b3c4d'] },
    { SecurityGroupIds: ['sg-1a2b3c4d'], SubnetIds: ['bad', 'bad2'] },
    { SecurityGroupIds: ['sg-1a2b3c4d'] },
  ]],
  ['SamlConfiguration', [
    { IdpMetadata: { Url: 'https://example.com/metadata.xml' } },
    { IdpMetadata: { Xml: '<EntityDescriptor/>' } },
    { IdpMetadata: {} },
    { IdpMetadata: { Url: 'https://example.com/metadata.xml', Xml: '<EntityDescriptor/>' } },
    { IdpMetadata: { Url: 'https://example.com/metadata.xml' }, LoginValidityDuration: 0 },
    { IdpMetadata: { Url: 'https://example.com/metadata.xml' }, LoginValidityDuration: 60 },
    { IdpMetadata: { Url: 'https://example.com/metadata.xml' }, AllowedOrganizations: ['o'] },
    { IdpMetadata: { Url: 'https://example.com/metadata.xml' }, AssertionAttributes: { Role: 'role' }, RoleValues: { Admin: ['admin'] } },
    { IdpMetadata: { Url: 'https://example.com/metadata.xml' }, RoleValues: { Admin: [] } },
    {},
  ]],
];

function* gAdds(base: P): Gen {
  for (const [k, vals] of ADDS) {
    if (base[k] !== undefined) continue;
    for (const v of vals) yield ['add', setAt(base, [k], v)];
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [
  {
    id: 'nac-missing-list',
    why: 'the API wants both networkAccessControl.prefixListIds and vpceIds, but the CloudFormation handler sends [] for a list the template leaves out',
    evidence: '2026-12-17 us-east-1 (workload-dev): stacks with NetworkAccessControl {} and with NetworkAccessControl {PrefixListIds: [<a customer-managed prefix list>]} both reached CREATE_COMPLETE; DescribeWorkspace showed {prefixListIds: [], vpceIds: []} and {prefixListIds: [pl-...], vpceIds: []}. Stacks, workspaces and the prefix list deleted at once.',
    matches(apiInput, emu) {
      const calls = (apiInput as GrafanaApiInput)?.calls ?? [];
      const partial = calls.some((c) => {
        const n = c.create.networkAccessControl as Record<string, unknown> | undefined;
        return n !== undefined && (n.prefixListIds === undefined || n.vpceIds === undefined);
      });
      return partial && emu.outcome === 'rejected' && /networkAccessControl\.(prefixListIds|vpceIds)/.test(emu.errorMessage ?? '');
    },
  },
];

// ---------------------------------------------------------------- family

export const grafana: ApiFamily = {
  name: 'grafana',
  resourceTypes: [TYPE],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-grafana-')).sort(),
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
      const base = clone(propsAt(pass, id));
      for (const g of [gOmission, gDuplicates, gValues, gAdds]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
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
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => rs[x]?.Type === TYPE).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
