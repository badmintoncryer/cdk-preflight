/**
 * emulator-sweep の AWS Elemental MediaTailor ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの MediaTailor リソースを API で作る:
 *   AWS::MediaTailor::PlaybackConfiguration -> PutPlaybackConfiguration（+ LogConfiguration は
 *       ConfigureLogsForPlaybackConfiguration、CloudFormation のハンドラと同じく作成の後）、GetPlaybackConfiguration で往復
 *   AWS::MediaTailor::Channel               -> CreateChannel（+ LogConfiguration は ConfigureLogsForChannel）、DescribeChannel で往復。
 *       チャネルは開始しない（StartChannel は呼ばない）
 *   AWS::MediaTailor::ChannelPolicy         -> PutChannelPolicy、GetChannelPolicy で往復
 *   AWS::MediaTailor::Function              -> PutFunction、GetFunction で往復
 * エミュレータ 1.0.1111 は PutChannelPolicy / PutFunction / CreateSourceLocation / CreateVodSource / CreateLiveSource /
 * CreatePrefetchSchedule / CreateProgram に NotImplemented（scaffolded but not implemented）を返す（2026-12-17 実測）。
 * ChannelPolicy と Function は呼んで inconclusive（emulator-501）にする（版が上がれば自然に判定に乗る）。
 * SourceLocation / VodSource / LiveSource は呼ばずに名前だけの代役にする: LINEAR チャネルの FillerSlate が名指しするが、
 * エミュレータの CreateChannel は FillerSlate の VOD ソースを引かない（存在しない名前を受理、同日実測。本物の AWS は
 * NotFoundException）。PrefetchSchedule / Program はマッパーエラー。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-mediatailor の *Request$）をたどって写す。CloudFormation と API の名前は同じで、
 * 違うのは次だけ:
 *   - Tags: CloudFormation は Key/Value のリスト、API はマップ
 *   - AdDecisionServerConfiguration.HttpRequest.HttpMethod -> Method
 *   - PlaybackConfiguration の LogConfiguration -> ConfigureLogsForPlaybackConfiguration の入力、
 *     Channel の LogConfiguration.LogTypes -> ConfigureLogsForChannel の入力
 *   - ChannelPolicy の Policy（オブジェクトなら JSON 文字列にする）
 * 読み取り専用の項目（PlaybackConfiguration の HlsConfiguration / DashConfiguration.ManifestEndpointPrefix /
 * PlaybackConfigurationArn / PlaybackEndpointPrefix / SessionInitializationEndpointPrefix、各リソースの Arn）が書かれていれば
 * MapperError（ハンドラが捨てるのか送るのかを測っていない）。知らない項目も MapperError（SDK のシリアライザはモデルに
 * 無い項目を黙って捨てるので、ここで止めないと送っていない入力を「受理された」ことになる）。
 *
 * 組み込み関数: Ref（擬似パラメータ、テンプレートの MediaTailor リソースは名前）、Fn::GetAtt（Arn）、Fn::Sub（変数なし）、
 * Fn::Join / Fn::Select / Fn::Split（Function のテンプレートが AWS::StackId から FunctionId を作る）だけ解く。
 * それ以外は MapperError。
 *
 * 名前: 書かれたとおりに送る（勘定科目ごとに一意なので、呼び出しの前に同じ名前の取りこぼしを消す）。
 */
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as mtSdk from '@aws-sdk/client-mediatailor';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  ConfigureLogsForChannelCommand, ConfigureLogsForPlaybackConfigurationCommand, CreateChannelCommand, DeleteChannelCommand,
  DeleteChannelPolicyCommand, DeleteFunctionCommand, DeletePlaybackConfigurationCommand, DescribeChannelCommand, GetChannelPolicyCommand,
  GetFunctionCommand, GetPlaybackConfigurationCommand, MediaTailorClient, PutChannelPolicyCommand, PutFunctionCommand,
  PutPlaybackConfigurationCommand,
} from '@aws-sdk/client-mediatailor';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::MediaTailor::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const STACK_ID = `arn:aws:cloudformation:${REGION}:${EMULATOR_ACCOUNT}:stack/cdkpf/0a1b2c3d-4e5f-6789-abcd-ef0123456789`;

/** API で作る種類（作る順）。 */
export type Kind = 'playback' | 'channel' | 'channelpolicy' | 'function';
const ORDER: readonly Kind[] = ['function', 'playback', 'channel', 'channelpolicy'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}PlaybackConfiguration`]: 'playback',
  [`${NS}Channel`]: 'channel',
  [`${NS}ChannelPolicy`]: 'channelpolicy',
  [`${NS}Function`]: 'function',
};
/** 呼ばずに名前だけ使う代役（エミュレータが実装していない。CreateChannel は FillerSlate を引かない）。 */
const STAND_INS: Readonly<Record<string, string>> = {
  [`${NS}SourceLocation`]: 'sourceLocation',
  [`${NS}VodSource`]: 'vodSource',
  [`${NS}LiveSource`]: 'liveSource',
};
const NAME_KEY: Readonly<Record<string, string>> = {
  [`${NS}PlaybackConfiguration`]: 'Name',
  [`${NS}Channel`]: 'ChannelName',
  [`${NS}ChannelPolicy`]: 'ChannelName',
  [`${NS}Function`]: 'FunctionId',
  [`${NS}SourceLocation`]: 'SourceLocationName',
  [`${NS}VodSource`]: 'VodSourceName',
  [`${NS}LiveSource`]: 'LiveSourceName',
};
const ARN_PART: Readonly<Record<string, string>> = {
  [`${NS}PlaybackConfiguration`]: 'playbackConfiguration',
  [`${NS}Channel`]: 'channel',
  [`${NS}Function`]: 'function',
  [`${NS}SourceLocation`]: 'sourceLocation',
  [`${NS}VodSource`]: 'vodSource',
  [`${NS}LiveSource`]: 'liveSource',
};

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
  'AWS::StackId': STACK_ID,
};

function refValue(resources: Record<string, any>, id: string, attr?: string): string {
  if (attr === undefined && PSEUDO[id] !== undefined) return PSEUDO[id];
  const r = resources[id];
  const key = NAME_KEY[r?.Type];
  if (!key) throw new MapperError(`reference to ${id} (${r?.Type ?? 'not in template'}) is not supported`);
  const raw = isObj(r.Properties) ? r.Properties[key] : undefined;
  const name = resolveValue(raw, resources, `${id}.${key}`);
  if (typeof name !== 'string') throw new MapperError(`${id}.${key}: not a string`);
  if (attr === undefined) return name;
  if (attr === 'Arn' && ARN_PART[r.Type]) return `arn:aws:mediatailor:${REGION}:${EMULATOR_ACCOUNT}:${ARN_PART[r.Type]}/${name}`;
  throw new MapperError(`Fn::GetAtt ${id}.${attr} is not supported`);
}

export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const one = keys.length === 1 ? keys[0] : undefined;
  if (one === 'Ref') return refValue(resources, String(v.Ref));
  if (one === 'Fn::GetAtt') {
    const a = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(a) ? a : String(a).split('.');
    return refValue(resources, String(id), String(attr));
  }
  if (one === 'Fn::Sub') {
    const s = v['Fn::Sub'];
    if (typeof s !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return s.replace(/\$\{([^}!]+)\}/g, (_m, name: string) => {
      const [id, attr] = name.split('.');
      return refValue(resources, id, attr);
    });
  }
  if (one === 'Fn::Join') {
    const [sep, parts] = v['Fn::Join'] ?? [];
    const xs = resolveValue(parts, resources, where);
    if (typeof sep !== 'string' || !Array.isArray(xs) || xs.some((x) => typeof x !== 'string')) throw new MapperError(`${where}: Fn::Join not resolvable`);
    return xs.join(sep);
  }
  if (one === 'Fn::Split') {
    const [sep, s] = v['Fn::Split'] ?? [];
    const x = resolveValue(s, resources, where);
    if (typeof sep !== 'string' || typeof x !== 'string') throw new MapperError(`${where}: Fn::Split not resolvable`);
    return x.split(sep);
  }
  if (one === 'Fn::Select') {
    const [i, list] = v['Fn::Select'] ?? [];
    const xs = resolveValue(list, resources, where);
    const n = Number(i);
    if (!Array.isArray(xs) || !Number.isInteger(n) || n < 0 || n >= xs.length) throw new MapperError(`${where}: Fn::Select not resolvable`);
    return xs[n];
  }
  if (keys.some((k) => k === 'Ref' || k.startsWith('Fn::'))) throw new MapperError(`${where}: unsupported intrinsic ${keys.join(',')}`);
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) out[k] = resolveValue(x, resources, `${where}.${k}`);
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

function stringMap(v: unknown, where: string): Record<string, string> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  const out: Record<string, string> = {};
  for (const [k, x] of Object.entries(v)) {
    if (typeof x !== 'string') throw new MapperError(`${where}.${k}: not a string: ${JSON.stringify(x)}`);
    out[k] = x;
  }
  return out;
}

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
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) {
      const i = names.indexOf(k);
      if (i < 0) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      out[k] = toShape(x, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) out[k] = toShape(x, s[5], `${where}.${k}`);
    return out;
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const sdk = mtSdk as any;
const S = {
  playback: sdk['PutPlaybackConfigurationRequest$'],
  playbackLogs: sdk['ConfigureLogsForPlaybackConfigurationRequest$'],
  channel: sdk['CreateChannelRequest$'],
  function: sdk['PutFunctionRequest$'],
};
/** CloudFormation が書けるプロパティ（registry schema、読み取り専用を除く）。 */
const CFN_FIELDS: Readonly<Record<Kind, readonly string[]>> = {
  playback: [
    'AdConditioningConfiguration', 'AdDecisionServerConfiguration', 'AdDecisionServerUrl', 'AdsPersonalizationConcurrency', 'AdsPersonalizationTimeouts',
    'AvailSuppression', 'BeaconingConfiguration', 'Bumper', 'CdnConfiguration', 'ConfigurationAliases', 'DashConfiguration', 'FunctionMapping',
    'InsertionMode', 'LivePreRollConfiguration', 'LogConfiguration', 'ManifestProcessingRules', 'Name', 'PersonalizationThresholdSeconds',
    'SlateAdUrl', 'Tags', 'TranscodeProfileName', 'VideoContentSourceUrl',
  ],
  channel: ['Audiences', 'ChannelName', 'FillerSlate', 'LogConfiguration', 'Outputs', 'PlaybackMode', 'Tags', 'Tier', 'TimeShiftConfiguration'],
  channelpolicy: ['ChannelName', 'Policy'],
  function: [
    'FunctionId', 'FunctionType', 'Description', 'HttpRequestConfiguration', 'AwsServiceRequestConfiguration', 'CustomOutputConfiguration',
    'ConcurrentExecutorConfiguration', 'SequentialExecutorConfiguration', 'VastRequestConfiguration', 'Tags',
  ],
};

function tagMap(v: unknown, where: string): Record<string, string> {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  const out: Record<string, string> = {};
  for (const [i, t] of v.entries()) {
    if (!isObj(t) || typeof t.Key !== 'string' || typeof t.Value !== 'string' || Object.keys(t).length !== 2) {
      throw new MapperError(`${where}[${i}]: not a Key/Value tag`);
    }
    out[t.Key] = t.Value;
  }
  return out;
}

// ---------------------------------------------------------------- mapper

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  /** Put / Create の入力。 */
  readonly input: Record<string, unknown>;
  /** ConfigureLogsFor* の入力（LogConfiguration が書かれたときだけ）。 */
  readonly logs?: Record<string, unknown>;
}

export interface MtApiInput {
  /** 作る順（関数 -> 再生設定 -> チャネル -> チャネルポリシー、同じ種類は論理 ID 順）。 */
  readonly calls: ResourceCall[];
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (!kind) throw new MapperError(`unsupported resource type ${type}`);
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const unknown = Object.keys(p).filter((k) => !CFN_FIELDS[kind].includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${logicalId}: ${unknown.sort().join(', ')}`);
  const r = resolveValue(p, resources, logicalId) as Record<string, any>;
  const { Tags, LogConfiguration, ...rest } = r;
  const raw: Record<string, any> = clone(rest);
  if (Tags !== undefined) raw.Tags = tagMap(Tags, `${logicalId}.Tags`);
  if (kind === 'playback') {
    const http = raw.AdDecisionServerConfiguration?.HttpRequest;
    if (isObj(http) && 'HttpMethod' in http) {
      http.Method = http.HttpMethod;
      delete http.HttpMethod;
    }
    const input = toShape(raw, S.playback, logicalId) as Record<string, unknown>;
    const logs = LogConfiguration === undefined ? undefined
      : toShape({ ...LogConfiguration, PlaybackConfigurationName: raw.Name }, S.playbackLogs, `${logicalId}.LogConfiguration`) as Record<string, unknown>;
    return { logicalId, kind, input, ...(logs ? { logs } : {}) };
  }
  if (kind === 'channel') {
    const input = toShape(raw, S.channel, logicalId) as Record<string, unknown>;
    let logs: Record<string, unknown> | undefined;
    if (LogConfiguration !== undefined) {
      if (!isObj(LogConfiguration)) throw new MapperError(`${logicalId}.LogConfiguration: not an object`);
      const extra = Object.keys(LogConfiguration).filter((k) => k !== 'LogTypes');
      if (extra.length) throw new MapperError(`unhandled fields in ${logicalId}.LogConfiguration: ${extra.join(', ')}`);
      logs = { ChannelName: raw.ChannelName, LogTypes: toShape(LogConfiguration.LogTypes ?? [], 64 | 0, `${logicalId}.LogConfiguration.LogTypes`) };
    }
    return { logicalId, kind, input, ...(logs ? { logs } : {}) };
  }
  if (kind === 'channelpolicy') {
    const policy = isObj(raw.Policy) ? JSON.stringify(raw.Policy) : raw.Policy;
    if (typeof raw.ChannelName !== 'string' || typeof policy !== 'string') throw new MapperError(`${logicalId}: ChannelName and Policy must be strings`);
    return { logicalId, kind, input: { ChannelName: raw.ChannelName, Policy: policy } };
  }
  return { logicalId, kind, input: toShape(raw, S.function, logicalId) as Record<string, unknown> };
}

export function toApiInput(template: any): MtApiInput {
  const resources: Record<string, any> = template?.Resources ?? {};
  const calls: ResourceCall[] = [];
  for (const kind of ORDER) {
    for (const id of Object.keys(resources).sort()) {
      const r = resources[id];
      if (KIND_OF[r?.Type] !== kind) continue;
      if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
      calls.push(mapResource(r.Type, r.Properties, id, resources));
    }
  }
  const other = Object.keys(resources).filter((id) => KIND_OF[resources[id]?.Type] === undefined && STAND_INS[resources[id]?.Type] === undefined);
  if (other.length) throw new MapperError(`unsupported resources: ${other.map((id) => `${id} (${resources[id]?.Type})`).join(', ')}`);
  if (!calls.length) throw new MapperError('no MediaTailor resource in the template');
  return { calls };
}

// ---------------------------------------------------------------- emulator call

const clientCache = new WeakMap<EmulatorConnection, MediaTailorClient>();
function client(conn: EmulatorConnection): MediaTailorClient {
  let c = clientCache.get(conn);
  if (!c) {
    c = new MediaTailorClient(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clientCache.set(conn, c);
  }
  return c;
}

const ignore = () => undefined;
const nameOf = (k: ResourceCall): string => String(k.kind === 'playback' ? k.input.Name : k.kind === 'function' ? k.input.FunctionId : k.input.ChannelName);

async function remove(c: MediaTailorClient, k: ResourceCall): Promise<void> {
  const name = nameOf(k);
  if (k.kind === 'playback') await c.send(new DeletePlaybackConfigurationCommand({ Name: name })).catch(ignore);
  else if (k.kind === 'channel') await c.send(new DeleteChannelCommand({ ChannelName: name })).catch(ignore);
  else if (k.kind === 'channelpolicy') await c.send(new DeleteChannelPolicyCommand({ ChannelName: name })).catch(ignore);
  else await c.send(new DeleteFunctionCommand({ FunctionId: name })).catch(ignore);
}

async function create(c: MediaTailorClient, k: ResourceCall): Promise<void> {
  const input = k.input as any;
  if (k.kind === 'playback') {
    await c.send(new PutPlaybackConfigurationCommand(input));
    if (k.logs) await c.send(new ConfigureLogsForPlaybackConfigurationCommand(k.logs as any));
  } else if (k.kind === 'channel') {
    await c.send(new CreateChannelCommand(input));
    if (k.logs) await c.send(new ConfigureLogsForChannelCommand(k.logs as any));
  } else if (k.kind === 'channelpolicy') {
    await c.send(new PutChannelPolicyCommand(input));
  } else {
    await c.send(new PutFunctionCommand(input));
  }
}

async function readBack(c: MediaTailorClient, k: ResourceCall): Promise<Record<string, unknown>> {
  const name = nameOf(k);
  if (k.kind === 'playback') {
    const { $metadata, ...got } = await c.send(new GetPlaybackConfigurationCommand({ Name: name })) as any;
    return got;
  }
  if (k.kind === 'channel') {
    const { $metadata, ...got } = await c.send(new DescribeChannelCommand({ ChannelName: name })) as any;
    return got;
  }
  if (k.kind === 'channelpolicy') {
    const got = await c.send(new GetChannelPolicyCommand({ ChannelName: name }));
    return { ChannelName: name, Policy: got.Policy };
  }
  const { $metadata, ...got } = await c.send(new GetFunctionCommand({ FunctionId: name })) as any;
  return got;
}

/** 往復比較用: 送った入力と、ログ設定は読み戻しの LogConfiguration の下に。ポリシーは JSON として比べる。 */
export function roundTripView(k: ResourceCall): Record<string, unknown> {
  const v = clone(k.input);
  if (k.kind === 'channelpolicy') v.Policy = JSON.parse(String(v.Policy));
  if (k.logs) {
    const { PlaybackConfigurationName, ChannelName, ...logs } = k.logs as Record<string, unknown>;
    v.LogConfiguration = logs;
  }
  return v;
}

function viewOfGot(k: ResourceCall, got: Record<string, unknown>): Record<string, unknown> {
  if (k.kind !== 'channelpolicy') return got;
  let p: unknown = got.Policy;
  try {
    p = JSON.parse(String(got.Policy));
  } catch {
    // そのまま比べる
  }
  return { ...got, Policy: p };
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: MtApiInput;
  try {
    api = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = client(conn);
  const created: ResourceCall[] = [];
  try {
    for (const k of [...api.calls].reverse()) await remove(c, k);
    for (const k of api.calls) {
      try {
        await create(c, k);
        created.push(k);
      } catch (e) {
        // ConfigureLogs* で落ちたときも作成は済んでいるので消す
        created.push(k);
        const se = serviceError(e);
        if (!se) return { outcome: 'inconclusive', stage: `create-${k.kind}`, errorMessage: String((e as Error)?.message ?? e) };
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: `${k.logicalId}: ${se.message}` };
      }
    }
    const mismatches: string[] = [];
    for (const k of api.calls) {
      let got: Record<string, unknown>;
      try {
        got = await readBack(c, k);
      } catch (e) {
        const se = serviceError(e);
        return { outcome: 'inconclusive', stage: `get-${k.kind}`, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e) };
      }
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(k)), canonicalJson(viewOfGot(k, got)), `${k.logicalId}.`));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const k of [...created].reverse()) await remove(c, k);
  }
}

// ---------------------------------------------------------------- template helpers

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
  if (depth > 10 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 10) return [];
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

/** SDK の列挙（PlaybackMode、AdMarkupType など）: 名前と値の一覧。 */
const ENUMS: [string, string[]][] = Object.entries(sdk)
  .filter(([k, v]) => !k.endsWith('$') && isObj(v) && Object.keys(v).length > 0 && Object.values(v).every((x) => typeof x === 'string'))
  .map(([k, v]) => [k, Object.values(v as Record<string, string>)]);

/** 葉の列挙値の兄弟。その値を持つ列挙のうち名前が項目名で終わるもの、無ければその値を持つ列挙が 1 つだけのときにそれ。 */
export function enumSiblings(key: string, value: string): string[] {
  const holders = ENUMS.filter(([, vs]) => vs.includes(value));
  const byKey = holders.filter(([n]) => n.endsWith(key) || key.endsWith(n));
  const pick = byKey.sort((a, b) => a[0].length - b[0].length)[0] ?? (holders.length === 1 ? holders[0] : undefined);
  return pick ? pick[1].filter((x) => x !== value) : [];
}

function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, Math.floor(v / 2), 1, v * 10, 2147483647])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

const NAME_KEYS = new Set(['Name', 'ChannelName', 'FunctionId']);
const URL_KEYS = /Url$|UrlPrefix$/;

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const strs = at.filter((k): k is string => typeof k === 'string');
    const key = strs[strs.length - 1];
    if (key === undefined || (at.length === 1 && NAME_KEYS.has(key))) continue;
    if (typeof v === 'number') for (const n of numberSamples(v)) yield ['number', setAt(base, at, n)];
    if (typeof v === 'string') {
      const sib = /^[A-Z0-9_]+$/.test(v) ? enumSiblings(key, v) : [];
      for (const e of sib) yield ['enum', setAt(base, at, e)];
      if (sib.length) {
        yield ['enum', setAt(base, at, v.toLowerCase())];
        yield ['enum', setAt(base, at, 'PF_OTHER_VALUE')];
      } else if (v !== '') {
        yield ['empty-string', setAt(base, at, '')];
      }
      if (URL_KEYS.test(key)) {
        yield ['url', setAt(base, at, 'not a url')];
        yield ['url', setAt(base, at, v.replace(/^https:/, 'http:'))];
        yield ['url', setAt(base, at, v.replace(/^https?:\/\//, ''))];
      }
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

const HLS = { ManifestWindowSeconds: 30 };
const DASH = { ManifestWindowSeconds: 30, MinBufferTimeSeconds: 2, MinUpdatePeriodSeconds: 2, SuggestedPresentationDelaySeconds: 2 };

/** トップレベルに足す項目（書かれていない側）。種類ごと。 */
const ADDS: Readonly<Record<Kind, [string, unknown[]][]>> = {
  playback: [
    ['PersonalizationThresholdSeconds', [1, 0]],
    ['AvailSuppression', [{ Mode: 'BEHIND_LIVE_EDGE', Value: '00:00:00' }, { Mode: 'AFTER_LIVE_EDGE', Value: '00:45:00', FillPolicy: 'PARTIAL_AVAIL' }, { Mode: 'BEHIND_LIVE_EDGE', Value: '45' }, { Mode: 'OFF' }]],
    ['BeaconingConfiguration', [{ ClientSide: { ReportingMode: 'INSIGHTS', AdditionalEventTypes: ['MUTE'] } }, { ClientSide: { ReportingMode: 'DISABLED', AdditionalEventTypes: ['MUTE'] } }, { ClientSide: { ReportingMode: 'DISABLED' } }]],
    ['AdDecisionServerConfiguration', [
      { HttpRequest: { HttpMethod: 'POST', Body: '{}', CompressRequest: 'GZIP' } }, { HttpRequest: { HttpMethod: 'GET', CompressRequest: 'GZIP' } },
      { HttpRequest: { HttpMethod: 'GET', Body: '{}' } }, { HttpRequest: { CompressRequest: 'GZIP' } }, { VastResponse: { AdSequencingMode: 'FOLLOW_AD_SEQUENCE' } },
    ]],
    ['DashConfiguration', [{ MpdLocation: 'DISABLED' }, { MpdLocation: 'EMT_DEFAULT' }, { MpdLocation: 'PF_OTHER_VALUE' }, { OriginManifestType: 'SINGLE_PERIOD' }]],
    ['LivePreRollConfiguration', [{ AdDecisionServerUrl: 'https://example.com/pre', MaxDurationSeconds: 1 }, { AdDecisionServerUrl: 'https://example.com/pre', MaxDurationSeconds: 0 }]],
    ['AdsPersonalizationTimeouts', [
      { AdsRequestTimeoutMilliseconds: 250 }, { AdsRequestTimeoutMilliseconds: 249 }, { AdsRequestTimeoutMilliseconds: 6000 }, { AdsRequestTimeoutMilliseconds: 6001 },
      { LiveMaximumAdsPersonalizationTimeMilliseconds: 10000 }, { LiveMaximumAdsPersonalizationTimeMilliseconds: 10001 },
      { VodMaximumAdsPersonalizationTimeMilliseconds: 10000 }, { VodMaximumAdsPersonalizationTimeMilliseconds: 10001 },
      { AdsRequestTimeoutMilliseconds: 5000, LiveMaximumAdsPersonalizationTimeMilliseconds: 4999 },
    ]],
    ['AdsPersonalizationConcurrency', [{ MaxConcurrentAdsRequests: 1 }, { MaxConcurrentAdsRequests: 0 }, { EnableVodVastParallelization: true }]],
    ['ConfigurationAliases', [{ 'player_params.x': { a: 'b' } }, { x: { a: 'b' } }]],
    ['FunctionMapping', [{ PRE_ADS_REQUEST: 'f' }, { PF_OTHER: 'f' }]],
    ['LogConfiguration', [{ PercentEnabled: 10 }, { PercentEnabled: 10, EnabledLoggingStrategies: ['VENDED_LOGS'] }, { PercentEnabled: 10, EnabledLoggingStrategies: ['PF_OTHER_VALUE'] }]],
    ['SlateAdUrl', ['https://example.com/slate.mp4', 'not a url']],
    ['Bumper', [{ StartUrl: 'https://example.com/b.mp4' }, { StartUrl: 'not a url' }]],
    ['CdnConfiguration', [{ AdSegmentUrlPrefix: 'https://cdn.example.com' }, { AdSegmentUrlPrefix: 'not a url' }]],
    ['InsertionMode', ['PLAYER_SELECT', 'STITCHED_ONLY']],
    ['Tags', [[{ Key: 'k', Value: 'v' }]]],
  ],
  channel: [
    ['Tier', ['BASIC', 'STANDARD']],
    ['TimeShiftConfiguration', [{ MaxTimeDelaySeconds: 60 }, { MaxTimeDelaySeconds: 21600 }, { MaxTimeDelaySeconds: 21601 }]],
    ['Audiences', [['a']]],
    ['FillerSlate', [{ SourceLocationName: 'cdkpf-sl', VodSourceName: 'cdkpf-vod' }]],
    ['LogConfiguration', [{ LogTypes: ['AS_RUN'] }, { LogTypes: [] }]],
    ['Outputs', [[], [{ ManifestName: 'i', SourceGroup: 'h', HlsPlaylistSettings: HLS }], [{ ManifestName: 'i', SourceGroup: 'd', DashPlaylistSettings: DASH }]]],
    ['Tags', [[{ Key: 'k', Value: 'v' }]]],
  ],
  channelpolicy: [],
  function: [['Description', ['d']], ['Tags', [[{ Key: 'k', Value: 'v' }]]]],
};

function* gAdds(kind: Kind, base: P): Gen {
  for (const [k, vals] of ADDS[kind]) {
    if (base[k] !== undefined) continue;
    for (const v of vals) yield ['add', setAt(base, [k], v)];
  }
}

/** チャネルの出力に足す・置き換える形（出力ごとの設定は 1 側面ずつ）。 */
function* gChannelOutputs(base: P): Gen {
  const outs = base.Outputs;
  if (!Array.isArray(outs) || !outs.length || !isObj(outs[0])) return;
  const o0 = outs[0];
  const swap = (o: P) => setAt(base, ['Outputs', 0], o);
  const { HlsPlaylistSettings, DashPlaylistSettings, ...head } = o0;
  yield ['output', swap(head)];
  yield ['output', swap({ ...head, HlsPlaylistSettings: HLS, DashPlaylistSettings: DASH })];
  yield ['output', swap({ ...head, HlsPlaylistSettings: {} })];
  yield ['output', swap({ ...head, HlsPlaylistSettings: { ...HLS, AdMarkupType: ['DATERANGE'] } })];
  yield ['output', swap({ ...head, HlsPlaylistSettings: { ...HLS, AdMarkupType: ['SCTE35_ENHANCED'] } })];
  yield ['output', swap({ ...head, HlsPlaylistSettings: { ...HLS, AdMarkupType: ['DATERANGE', 'SCTE35_ENHANCED'] } })];
  yield ['output', swap({ ...head, DashPlaylistSettings: { ManifestWindowSeconds: 30 } })];
  yield ['output', swap({ ...head, DashPlaylistSettings: {} })];
  for (const k of Object.keys(DASH)) {
    yield ['output', swap({ ...head, DashPlaylistSettings: { ...DASH, [k]: (DASH as any)[k] - 1 } })];
    yield ['output', swap({ ...head, DashPlaylistSettings: { ...DASH, [k]: k === 'ManifestWindowSeconds' ? 3601 : 61 } })];
  }
  yield ['output', swap({ ...head, ManifestName: 'bad/name' })];
  yield ['output', swap({ ...head, SourceGroup: 'bad/name', HlsPlaylistSettings: HLS })];
  yield ['output', setAt(base, ['Outputs'], [...outs, { ...o0, SourceGroup: `${o0.SourceGroup}2` }])];
  yield ['output', setAt(base, ['Outputs'], [...outs, { ...o0, ManifestName: `${o0.ManifestName}2` }])];
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const mediatailor: ApiFamily = {
  name: 'mediatailor',
  resourceTypes: [...Object.keys(KIND_OF), ...Object.keys(STAND_INS)],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-mediatailor-')).sort(),
  translationLoss: {},
  notApplicable: {
    'pf-mediatailor-channel-playlist-settings-complete': 'the CloudFormation handler fails with InternalFailure (a null Double) when a playlist setting is omitted; CreateChannel accepts the omission (measured 2026-12-17), so no API call can show it',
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
      for (const g of [gOmission, gDuplicates, gValues]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gAdds(kind, base)) yield [k, withProps(pass, id, p)];
      if (kind === 'channel') for (const [k, p] of gChannelOutputs(base)) yield [k, withProps(pass, id, p)];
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
