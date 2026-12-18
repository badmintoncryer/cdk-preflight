/**
 * emulator-sweep の Amazon Transcribe ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのリソースを論理 ID 順に API で作る:
 *   AWS::Transcribe::Vocabulary            -> CreateVocabulary（VocabularyName / LanguageCode / Phrases / VocabularyFileUri /
 *                                             DataAccessRoleArn / Tags、項目名は同じ）
 *   AWS::Transcribe::VocabularyFilter      -> CreateVocabularyFilter（VocabularyFilterName / LanguageCode / Words /
 *                                             VocabularyFilterFileUri / DataAccessRoleArn / Tags）
 *   AWS::Transcribe::MedicalVocabulary     -> CreateMedicalVocabulary（VocabularyName / LanguageCode / VocabularyFileUri / Tags）
 *   AWS::Transcribe::CallAnalyticsCategory -> CreateCallAnalyticsCategory（CategoryName / Rules / InputType / Tags）
 * 語彙（通常・医療）は CloudFormation のハンドラーと同じく READY か FAILED になるまで待ち、FAILED は拒否とみなす
 * （FailureReason が文面）。受理されたら Get* と ListTagsForResource で往復を確かめ、Delete* で消す。
 *
 * レジストリ（2026-12-18、us-east-1）の AWS::Transcribe::* は 9 タイプ。ジョブ 4 タイプ（TranscriptionJob /
 * MedicalTranscriptionJob / CallAnalyticsJob / MedicalScribeJob）は文字起こしを実行して課金されるので、
 * LanguageModel は学習を始めて課金されるので、このファミリーには入れない（テンプレートに出てくれば MapperError）。
 *
 * CloudFormation のスキーマと SDK（@aws-sdk/client-transcribe）を 2026-12-18 に突き合わせた。項目名はすべて同じ。
 * CallAnalyticsCategory の Rule は API ではタグ付き共用体（メンバーはちょうど 1 つ）で、CloudFormation は 0 個や
 * 2 個も書ける。SDK はそれを送る前に黙って 1 つに潰すかもしれないので、フィルターが 1 つでない Rule は MapperError
 * （translationLoss ではなく、写せないものとして扱う）。
 *
 * 代役:
 *   AWS::S3::Bucket -> エミュレータに `cdkpf-tr-<論理 ID>` のバケットを作り（接続ごとに 1 度、消さない）、
 *     入力の *FileUri がそのバケットを指していれば、そのキーに 1 行のファイル（`cdkpf`）を置く。エミュレータは
 *     オブジェクトの存在を確かめる（無ければ "The URI that you provided doesn't point to an S3 object"。実測）ので、
 *     ファイルが無いことによる拒否と、テンプレートの形による拒否を混ぜないため。
 *   bench/fixtures.sh のバケット（`cdkpf-fixtures-${AWS::AccountId}`）-> エミュレータに同じ名前（000000000000）で作り、
 *     URI のキーに bench/fixtures/ の同名ファイルを置く（医療語彙の pass テンプレートが transcribe-vocabulary.txt を指す）。
 *   AWS::IAM::Role -> `cdkpf-tr-<論理 ID>` のロールを transcribe.amazonaws.com を信頼させて作る（消さない）。
 *   Fn::Sub / Ref の AWS::StackName は `cdkpf-emu`、AWS::AccountId / テンプレートの 123456789012 はエミュレータの
 *   000000000000、AWS::Region は us-east-1、AWS::Partition は aws。
 * 空の Tags は送らない（CloudFormation のハンドラーと同じ。実機 2026-12-18 で Tags [] の語彙が CREATE_COMPLETE）。
 * それ以外の組み込み関数、知らない項目、ほかのリソースタイプは MapperError。
 *
 * 名前はアカウントで一意だが、呼び出しのたびに消すのでテンプレートの名前をそのまま送る（名前の書式の検査を残すため）。
 */
import * as fs from 'fs';
import * as path from 'path';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, GetRoleCommand, IAMClient } from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateBucketCommand, HeadBucketCommand, PutObjectCommand, S3Client } from '@aws-sdk/client-s3';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateCallAnalyticsCategoryCommand, CreateMedicalVocabularyCommand, CreateVocabularyCommand, CreateVocabularyFilterCommand,
  DeleteCallAnalyticsCategoryCommand, DeleteMedicalVocabularyCommand, DeleteVocabularyCommand, DeleteVocabularyFilterCommand,
  GetCallAnalyticsCategoryCommand, GetMedicalVocabularyCommand, GetVocabularyCommand, GetVocabularyFilterCommand,
  ListTagsForResourceCommand, TranscribeClient,
} from '@aws-sdk/client-transcribe';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

export const VOCABULARY = 'AWS::Transcribe::Vocabulary';
export const FILTER = 'AWS::Transcribe::VocabularyFilter';
export const MEDICAL = 'AWS::Transcribe::MedicalVocabulary';
export const CATEGORY = 'AWS::Transcribe::CallAnalyticsCategory';
const BUCKET = 'AWS::S3::Bucket';
const ROLE = 'AWS::IAM::Role';
const TARGET_TYPES = [VOCABULARY, FILTER, MEDICAL, CATEGORY] as const;
type TargetType = typeof TARGET_TYPES[number];

const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const TEMPLATE_ACCOUNT = '123456789012';
export const STACK_NAME = 'cdkpf-emu';

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));
const localize = (s: string): string => s.split(TEMPLATE_ACCOUNT).join(EMULATOR_ACCOUNT);

/** 代役の名前（バケットとロール）。 */
export const standInName = (id: string): string => `cdkpf-tr-${id.toLowerCase()}`.slice(0, 63);

const PSEUDO: Readonly<Record<string, string>> = {
  'AWS::StackName': STACK_NAME, 'AWS::AccountId': EMULATOR_ACCOUNT, 'AWS::Region': REGION, 'AWS::Partition': 'aws', 'AWS::URLSuffix': 'amazonaws.com',
};

// ---------------------------------------------------------------- mapper helpers

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function obj(v: unknown, where: string): Record<string, any> {
  if (!isObj(v) || intrinsic(v)) throw new MapperError(`${where}: not an object`);
  return v;
}

function list(v: unknown, where: string): unknown[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v;
}

function num(v: unknown, where: string): number {
  if (typeof v === 'number') return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not an integer: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
}

/** 文字列（参照を含んでよい）。バケットは `{{bucket:X}}`、ロールは `{{role:X}}` の印にする。 */
export function str(v: unknown, where: string, rs: Record<string, any>): string {
  const refOf = (id: string, att?: string): string => {
    if (att === undefined && PSEUDO[id] !== undefined) return PSEUDO[id];
    const type = rs[id]?.Type;
    if (type === BUCKET && (att === undefined || att === 'Arn')) return att === 'Arn' ? `arn:aws:s3:::{{bucket:${id}}}` : `{{bucket:${id}}}`;
    if (type === ROLE && (att === 'Arn' || att === undefined)) return att === 'Arn' ? `{{role:${id}}}` : standInName(id);
    throw new MapperError(`${where}: reference to ${id}${att ? `.${att}` : ''} (${type ?? 'not in the template'}) is not supported`);
  };
  if (typeof v === 'string') return localize(v);
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  if (!isObj(v)) throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
  const ks = Object.keys(v);
  if (ks.length !== 1) throw new MapperError(`${where}: not a string`);
  const [k] = ks;
  const x = v[k];
  if (k === 'Ref') {
    if (typeof x !== 'string') throw new MapperError(`${where}: Ref to a non-string`);
    return refOf(x);
  }
  if (k === 'Fn::GetAtt') {
    const [id, att] = Array.isArray(x) ? x : typeof x === 'string' ? x.split('.') : [];
    return refOf(String(id), String(att));
  }
  if (k === 'Fn::Sub') {
    if (typeof x !== 'string') throw new MapperError(`${where}: Fn::Sub with a variable map is not supported`);
    return localize(x.replace(/\$\{([^}!]+)\}/g, (_m, name: string) => {
      if (name.includes('.')) {
        const [id, att] = name.split('.');
        return refOf(id, att);
      }
      return refOf(name);
    }));
  }
  if (k === 'Fn::Join') {
    if (!Array.isArray(x) || x.length !== 2 || typeof x[0] !== 'string' || !Array.isArray(x[1])) throw new MapperError(`${where}: malformed Fn::Join`);
    return x[1].map((e: unknown, i: number) => str(e, `${where}.Fn::Join[${i}]`, rs)).join(x[0]);
  }
  throw new MapperError(`${where}: intrinsic ${k} is not supported`);
}

/** 参照を許さない文字列（名前の書式を見るものは除く。Phrases / Words / Targets など）。 */
function plain(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  throw new MapperError(`${where}: not a plain string: ${JSON.stringify(v)}`);
}

function tags(v: unknown, where: string, rs: Record<string, any>): { Key: string; Value: string }[] {
  return list(v, where).map((t, i) => {
    const w = `${where}[${i}]`;
    const o = obj(t, w);
    only(o, ['Key', 'Value'], w);
    const r: Record<string, string> = {};
    if (o.Key !== undefined) r.Key = str(o.Key, `${w}.Key`, rs);
    if (o.Value !== undefined) r.Value = str(o.Value, `${w}.Value`, rs);
    return r as { Key: string; Value: string };
  });
}

function copy(p: Record<string, any>, out: Record<string, any>, keys: readonly string[], where: string, rs: Record<string, any>): void {
  for (const k of keys) if (p[k] !== undefined) out[k] = str(p[k], `${where}.${k}`, rs);
}

function strings(v: unknown, where: string): string[] {
  return list(v, where).map((e, i) => plain(e, `${where}[${i}]`));
}

// ---------------------------------------------------------------- category rules

const RANGE_KEYS = {
  AbsoluteTimeRange: ['StartTime', 'EndTime', 'First', 'Last'],
  RelativeTimeRange: ['StartPercentage', 'EndPercentage', 'First', 'Last'],
} as const;

const FILTER_KEYS: Readonly<Record<string, readonly string[]>> = {
  NonTalkTimeFilter: ['Threshold', 'AbsoluteTimeRange', 'RelativeTimeRange', 'Negate'],
  InterruptionFilter: ['Threshold', 'ParticipantRole', 'AbsoluteTimeRange', 'RelativeTimeRange', 'Negate'],
  TranscriptFilter: ['TranscriptFilterType', 'AbsoluteTimeRange', 'RelativeTimeRange', 'ParticipantRole', 'Negate', 'Targets'],
  SentimentFilter: ['Sentiments', 'AbsoluteTimeRange', 'RelativeTimeRange', 'ParticipantRole', 'Negate'],
};

function mapFilter(kind: string, v: unknown, where: string): Record<string, any> {
  const o = obj(v, where);
  only(o, FILTER_KEYS[kind], where);
  const out: Record<string, any> = {};
  for (const [k, x] of Object.entries(o)) {
    const w = `${where}.${k}`;
    if (k === 'Threshold') out[k] = num(x, w);
    else if (k === 'Negate') out[k] = bool(x, w);
    else if (k === 'ParticipantRole' || k === 'TranscriptFilterType') out[k] = plain(x, w);
    else if (k === 'Targets' || k === 'Sentiments') out[k] = strings(x, w);
    else {
      const r = obj(x, w);
      only(r, RANGE_KEYS[k as keyof typeof RANGE_KEYS], w);
      out[k] = Object.fromEntries(Object.entries(r).map(([rk, rv]) => [rk, num(rv, `${w}.${rk}`)]));
    }
  }
  return out;
}

export function mapRules(v: unknown, where: string): Record<string, any>[] {
  return list(v, where).map((r, i) => {
    const w = `${where}[${i}]`;
    const o = obj(r, w);
    only(o, Object.keys(FILTER_KEYS), w);
    const ks = Object.keys(o);
    if (ks.length !== 1) throw new MapperError(`${w}: the API's Rule is a union and takes exactly one filter (got ${ks.length})`);
    return { [ks[0]]: mapFilter(ks[0], o[ks[0]], `${w}.${ks[0]}`) };
  });
}

// ---------------------------------------------------------------- mapper

export interface TrCall {
  readonly id: string;
  readonly type: TargetType;
  readonly input: Record<string, any>;
}

export interface TrInput {
  readonly buckets: string[];
  readonly roles: { id: string; trust?: unknown }[];
  readonly calls: TrCall[];
}

export function mapResource(type: TargetType, p: Record<string, any>, where: string, rs: Record<string, any>): Record<string, any> {
  const out: Record<string, any> = {};
  switch (type) {
    case VOCABULARY:
      only(p, ['VocabularyName', 'LanguageCode', 'Phrases', 'VocabularyFileUri', 'DataAccessRoleArn', 'Tags'], where);
      copy(p, out, ['VocabularyName', 'LanguageCode', 'VocabularyFileUri', 'DataAccessRoleArn'], where, rs);
      if (p.Phrases !== undefined) out.Phrases = strings(p.Phrases, `${where}.Phrases`);
      break;
    case FILTER:
      only(p, ['VocabularyFilterName', 'LanguageCode', 'Words', 'VocabularyFilterFileUri', 'DataAccessRoleArn', 'Tags'], where);
      copy(p, out, ['VocabularyFilterName', 'LanguageCode', 'VocabularyFilterFileUri', 'DataAccessRoleArn'], where, rs);
      if (p.Words !== undefined) out.Words = strings(p.Words, `${where}.Words`);
      break;
    case MEDICAL:
      only(p, ['VocabularyName', 'LanguageCode', 'VocabularyFileUri', 'Tags'], where);
      copy(p, out, ['VocabularyName', 'LanguageCode', 'VocabularyFileUri'], where, rs);
      break;
    default:
      only(p, ['CategoryName', 'Rules', 'InputType', 'Tags'], where);
      copy(p, out, ['CategoryName', 'InputType'], where, rs);
      if (p.Rules !== undefined) out.Rules = mapRules(p.Rules, `${where}.Rules`);
  }
  // 空の Tags はハンドラーが送らない（実機 2026-12-18: Tags [] の語彙が CREATE_COMPLETE。API は長さ 1 以上を求める）
  if (p.Tags !== undefined) {
    const tg = tags(p.Tags, `${where}.Tags`, rs);
    if (tg.length) out.Tags = tg;
  }
  return out;
}

export function targetsOf(template: any): string[] {
  const rs: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const others = Object.keys(rs).filter((k) => !(TARGET_TYPES as readonly string[]).includes(rs[k]?.Type) && rs[k]?.Type !== BUCKET && rs[k]?.Type !== ROLE);
  if (others.length) throw new MapperError(`resources the family cannot stand in for: ${others.map((k) => `${k} (${rs[k]?.Type})`).join(', ')}`);
  const ids = Object.keys(rs).filter((k) => (TARGET_TYPES as readonly string[]).includes(rs[k].Type)).sort();
  if (!ids.length) throw new MapperError('no Transcribe resource in the template');
  return ids;
}

const TOKEN = /\{\{(bucket|role):([A-Za-z0-9]+)\}\}/g;

export function toApiInput(template: any): TrInput {
  const rs: Record<string, any> = template.Resources;
  const calls: TrCall[] = [];
  for (const id of targetsOf(template)) {
    const res = rs[id];
    only(res, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy', 'Metadata'], id);
    const where = `${id}.Properties`;
    const props = res.Properties === undefined ? {} : obj(res.Properties, where);
    calls.push({ id, type: res.Type, input: mapResource(res.Type, props, where, rs) });
  }
  const buckets = new Set<string>();
  const roles = new Set<string>();
  for (const m of JSON.stringify(calls).matchAll(TOKEN)) (m[1] === 'bucket' ? buckets : roles).add(m[2]);
  for (const id of Object.keys(rs)) if (rs[id].Type === ROLE && JSON.stringify(calls).includes(standInName(id))) roles.add(id);
  return {
    buckets: [...buckets].sort(),
    roles: [...roles].sort().map((id) => ({ id, ...(rs[id]?.Properties?.AssumeRolePolicyDocument ? { trust: rs[id].Properties.AssumeRolePolicyDocument } : {}) })),
    calls,
  };
}

/** 印をエミュレータの名前・ARN に置き換える。 */
export function fill(v: unknown): any {
  if (typeof v === 'string') {
    return v.replace(TOKEN, (_m, k: string, id: string) => (k === 'bucket' ? standInName(id) : `arn:aws:iam::${EMULATOR_ACCOUNT}:role/${standInName(id)}`));
  }
  if (Array.isArray(v)) return v.map(fill);
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, fill(x)]));
  return v;
}

/** s3://b/k、https://b.s3[.r].amazonaws.com/k、https://s3[.r].amazonaws.com/b/k を [bucket, key] に。 */
export function s3Location(uri: string): [string, string] | undefined {
  let m = /^s3:\/\/([^/]+)\/(.+)$/.exec(uri);
  if (m) return [m[1], m[2]];
  m = /^https?:\/\/([^./]+)\.s3[.-]?(?:[a-z0-9-]+\.)?amazonaws\.com\/(.+)$/.exec(uri);
  if (m) return [m[1], m[2]];
  m = /^https?:\/\/s3[.-]?(?:[a-z0-9-]+\.)?amazonaws\.com\/([^/]+)\/(.+)$/.exec(uri);
  if (m) return [m[1], m[2]];
  return undefined;
}

// ---------------------------------------------------------------- emulator call

interface Clients {
  readonly tr: TranscribeClient;
  readonly s3: S3Client;
  readonly iam: IAMClient;
  readonly made: Set<string>;
}
const clients = new WeakMap<EmulatorConnection, Clients>();
function cs(conn: EmulatorConnection): Clients {
  let c = clients.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      tr: new TranscribeClient(clientConfig(conn)),
      s3: new S3Client({ ...clientConfig(conn), forcePathStyle: true }),
      iam: new IAMClient(clientConfig(conn)),
      made: new Set(),
    };
    for (const cl of [c.tr, c.s3, c.iam]) localOnly(cl as any, host);
    clients.set(conn, c);
  }
  return c;
}

/** bench/fixtures.sh のバケット（エミュレータのアカウント）。テンプレートが指すキーに bench/fixtures/ の同名ファイルを置く。 */
export const FIXTURES_BUCKET = `cdkpf-fixtures-${EMULATOR_ACCOUNT}`;
function fixtureFile(key: string): Buffer | undefined {
  const f = path.join(__dirname, '..', '..', 'bench', 'fixtures', decodeURIComponent(key));
  return fs.existsSync(f) && fs.statSync(f).isFile() ? fs.readFileSync(f) : undefined;
}

const TRUST = JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'transcribe.amazonaws.com' }, Action: 'sts:AssumeRole' }] });

async function ensureBucket(c: Clients, name: string): Promise<void> {
  if (c.made.has(`b:${name}`)) return;
  try { await c.s3.send(new HeadBucketCommand({ Bucket: name })); } catch { await c.s3.send(new CreateBucketCommand({ Bucket: name })); }
  c.made.add(`b:${name}`);
}

async function ensureRole(c: Clients, name: string, trust: unknown): Promise<void> {
  if (c.made.has(`r:${name}`)) return;
  try {
    await c.iam.send(new GetRoleCommand({ RoleName: name }));
  } catch {
    await c.iam.send(new CreateRoleCommand({ RoleName: name, AssumeRolePolicyDocument: isObj(trust) ? JSON.stringify(trust) : TRUST }));
  }
  c.made.add(`r:${name}`);
}

const ARN_KIND: Record<TargetType, string> = { [VOCABULARY]: 'vocabulary', [FILTER]: 'vocabulary-filter', [MEDICAL]: 'medical-vocabulary', [CATEGORY]: 'analytics-category' };
const NAME_KEY: Record<TargetType, string> = { [VOCABULARY]: 'VocabularyName', [FILTER]: 'VocabularyFilterName', [MEDICAL]: 'VocabularyName', [CATEGORY]: 'CategoryName' };
const FILE_KEY: Partial<Record<TargetType, string>> = { [VOCABULARY]: 'VocabularyFileUri', [FILTER]: 'VocabularyFilterFileUri', [MEDICAL]: 'VocabularyFileUri' };

function createCommand(type: TargetType, input: any): any {
  switch (type) {
    case VOCABULARY: return new CreateVocabularyCommand(input);
    case FILTER: return new CreateVocabularyFilterCommand(input);
    case MEDICAL: return new CreateMedicalVocabularyCommand(input);
    default: return new CreateCallAnalyticsCategoryCommand(input);
  }
}

function deleteCommand(type: TargetType, name: string): any {
  switch (type) {
    case VOCABULARY: return new DeleteVocabularyCommand({ VocabularyName: name });
    case FILTER: return new DeleteVocabularyFilterCommand({ VocabularyFilterName: name });
    case MEDICAL: return new DeleteMedicalVocabularyCommand({ VocabularyName: name });
    default: return new DeleteCallAnalyticsCategoryCommand({ CategoryName: name });
  }
}

/** 読み戻し。語彙は READY / FAILED まで待つ（ハンドラーと同じ）。 */
async function readBack(c: Clients, type: TargetType, name: string): Promise<Record<string, any> | { failed: string }> {
  switch (type) {
    case VOCABULARY:
    case MEDICAL: {
      for (let i = 0; i < 60; i++) {
        const g: any = await c.tr.send(type === VOCABULARY ? new GetVocabularyCommand({ VocabularyName: name }) : new GetMedicalVocabularyCommand({ VocabularyName: name }));
        if (g.VocabularyState === 'FAILED') return { failed: String(g.FailureReason ?? 'FAILED') };
        if (g.VocabularyState === 'READY') return { VocabularyName: g.VocabularyName, LanguageCode: g.LanguageCode, DataAccessRoleArn: g.DataAccessRoleArn };
        await new Promise((r) => setTimeout(r, 500));
      }
      return { failed: 'did not become READY in 30 s' };
    }
    case FILTER: {
      const g = await c.tr.send(new GetVocabularyFilterCommand({ VocabularyFilterName: name }));
      return { VocabularyFilterName: g.VocabularyFilterName, LanguageCode: g.LanguageCode, DataAccessRoleArn: g.DataAccessRoleArn };
    }
    default: {
      const g = await c.tr.send(new GetCallAnalyticsCategoryCommand({ CategoryName: name }));
      const p: any = g.CategoryProperties ?? {};
      return { CategoryName: p.CategoryName, Rules: p.Rules, InputType: p.InputType };
    }
  }
}

/** 往復で比べる形（Phrases / Words / FileUri は Get が返さない）。 */
export function roundTripView(type: TargetType, input: Record<string, any>): Record<string, any> {
  const { Phrases, Words, VocabularyFileUri, VocabularyFilterFileUri, Tags, ...rest } = input;
  void Phrases; void Words; void VocabularyFileUri; void VocabularyFilterFileUri;
  const v: Record<string, any> = clone(rest);
  if (Tags !== undefined) v.Tags = Object.fromEntries((Tags as any[]).map((t) => [t.Key, t.Value]));
  if (type === CATEGORY && v.InputType === undefined) delete v.InputType;
  return v;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let mapped: TrInput;
  try {
    mapped = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = cs(conn);
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const cleanup: (() => Promise<unknown>)[] = [];
  const mismatches: string[] = [];
  try {
    for (const b of mapped.buckets) {
      try { await ensureBucket(c, standInName(b)); } catch (e) { return fail(`bucket:${b}`, e); }
    }
    for (const r of mapped.roles) {
      try { await ensureRole(c, standInName(r.id), r.trust); } catch (e) { return fail(`role:${r.id}`, e); }
    }
    for (const x of mapped.calls) {
      const input = fill(x.input);
      const fileKey = FILE_KEY[x.type];
      const loc = fileKey && typeof input[fileKey] === 'string' ? s3Location(input[fileKey]) : undefined;
      const fixture = loc && loc[0] === FIXTURES_BUCKET ? fixtureFile(loc[1]) : undefined;
      if (loc && (fixture !== undefined || mapped.buckets.some((b) => standInName(b) === loc[0]))) {
        try {
          if (fixture !== undefined) await ensureBucket(c, FIXTURES_BUCKET);
          await c.s3.send(new PutObjectCommand({ Bucket: loc[0], Key: decodeURIComponent(loc[1]), Body: fixture ?? 'cdkpf\n' }));
        } catch (e) { return fail(`file:${x.id}`, e); }
      }
      const name = String(input[NAME_KEY[x.type]] ?? '');
      try {
        await c.tr.send(createCommand(x.type, input));
        cleanup.push(() => c.tr.send(deleteCommand(x.type, name)));
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail(`create:${x.id}`, e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: `${x.id}: ${se.message}` };
      }
      try {
        const got = await readBack(c, x.type, name);
        if ('failed' in got) return { outcome: 'rejected', errorCode: 'VocabularyFailed', errorMessage: `${x.id}: ${got.failed}` };
        const tl = await c.tr.send(new ListTagsForResourceCommand({ ResourceArn: `arn:aws:transcribe:${REGION}:${EMULATOR_ACCOUNT}:${ARN_KIND[x.type]}/${name}` }));
        const view = { ...got, Tags: Object.fromEntries((tl.Tags ?? []).map((t) => [t.Key, t.Value])) };
        mismatches.push(...subsetMismatches(canonicalJson(roundTripView(x.type, input)), canonicalJson(view), `${x.id}.`));
      } catch (e) {
        return fail(`get:${x.id}`, e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

const propsAt = (t: any, id: string): Record<string, any> => t.Resources[id].Properties ?? {};

function withProps(t: any, id: string, props: Record<string, any>): any {
  const n = clone(t);
  n.Resources[id].Properties = clone(props);
  return n;
}

function* nodes(v: unknown, at: string[] = []): Iterable<string[]> {
  if (!isObj(v)) return;
  for (const [k, x] of Object.entries(v)) {
    yield [...at, k];
    if (!intrinsic(x)) yield* nodes(x, [...at, k]);
  }
}

function deleteAt(props: Record<string, any>, at: string[]): Record<string, any> {
  const n = clone(props);
  let o: any = n;
  for (const k of at.slice(0, -1)) o = o[k];
  delete o[at[at.length - 1]];
  return n;
}

function setAt(props: Record<string, any>, at: string[], value: unknown): Record<string, any> {
  const n = clone(props);
  let o: any = n;
  for (const k of at.slice(0, -1)) { if (!isObj(o[k])) o[k] = {}; o = o[k]; }
  o[at[at.length - 1]] = clone(value);
  return n;
}

// ---------------------------------------------------------------- mutants

type Props = Record<string, any>;
type Gen = Iterable<readonly [string, Props]>;

const a = (n: number, ch = 'a') => ch.repeat(n);

export const NAMES: unknown[] = ['', 'n', a(200), a(201), 'my vocab', 'n_1-x', 'n.1', 'n/1', 'n:1', 'n@1', 'ボキャブラリ', '-n', '.n', a(5, '.')];
export const LANGUAGES: unknown[] = ['en-US', 'en-GB', 'ja-JP', 'de-DE', 'fr-FR', 'zh-CN', 'ko-KR', 'es-US', 'ar-SA', 'hi-IN', 'en-AB', 'en-WL', 'af-ZA', 'th-TH',
  'pl-PL', 'uk-UA', 'zu-ZA', 'ab-GE', 'ckb-IQ', 'sw-KE', 'en-us', 'EN-US', 'en', 'xx-XX', ''];
export const PHRASES: unknown[] = [[], [''], ['cdkpf'], ['hello world'], ['hello-world'], ['A.B.C.'], ['c++'], ['x1'], ['42'], ['co-op'], ["o'clock"], ['a_b'], ['a,b'],
  ['a.b'], ['ハロー'], ['Los-Angeles'], [a(256)], [a(257)], ['cdkpf', 'cdkpf'], ['cdkpf', 'CDKPF'], Array.from({ length: 50 }, (_, i) => `term${String.fromCharCode(97 + (i % 26))}${String.fromCharCode(97 + Math.floor(i / 26))}`),
  ['a b c d e f'], ['-cdkpf'], ['cdkpf-'], ['@home'], ['%'], ['café'], ['Ünïcode'], ['\t'], [' cdkpf'], ['cdkpf ']];
export const WORDS: unknown[] = [[], [''], ['cdkpf'], ['hello world'], ['c++'], ['42'], ['a,b'], ['ハロー'], [a(256)], [a(257)], ['cdkpf', 'cdkpf'],
  ['café'], ['-x'], ['x.'], Array.from({ length: 50 }, (_, i) => `w${i}`), [' x']];
export const FILE_URIS: unknown[] = [
  { 'Fn::Sub': 's3://${B}/v.txt' }, { 'Fn::Sub': 's3://${B}/dir/v.txt' }, { 'Fn::Sub': 's3://${B}/v.csv' }, { 'Fn::Sub': 's3://${B}/v' },
  { 'Fn::Sub': 'https://${B}.s3.amazonaws.com/v.txt' }, { 'Fn::Sub': 'https://${B}.s3.us-east-1.amazonaws.com/v.txt' },
  { 'Fn::Sub': 'https://s3.amazonaws.com/${B}/v.txt' }, { 'Fn::Sub': 'https://s3.us-east-1.amazonaws.com/${B}/v.txt' },
  { 'Fn::Sub': 'http://${B}.s3.amazonaws.com/v.txt' }, { 'Fn::Sub': 's3://${B}/v%20x.txt' }, { 'Fn::Sub': 's3://${B}/' }, { 'Fn::Sub': 'S3://${B}/v.txt' },
];
export const ROLE_ARNS: unknown[] = [
  { 'Fn::GetAtt': ['R', 'Arn'] }, 'arn:aws:iam::123456789012:role/cdkpf-missing', 'arn:aws:iam::111122223333:role/r', 'arn:aws:iam::123456789012:user/u',
];
export const TAGS: unknown[] = [[], [{ Key: 'k', Value: 'v' }], [{ Key: 'k', Value: '' }], [{ Key: 'aws:x', Value: 'v' }], [{ Key: 'AWS:x', Value: 'v' }],
  [{ Key: a(128), Value: 'v' }], [{ Key: 'k', Value: a(256) }], [{ Key: 'k', Value: '1' }, { Key: 'k', Value: '2' }], [{ Key: 'k*', Value: 'v' }],
  Array.from({ length: 50 }, (_, i) => ({ Key: `k${i}`, Value: 'v' })), Array.from({ length: 51 }, (_, i) => ({ Key: `k${i}`, Value: 'v' })),
  Array.from({ length: 200 }, (_, i) => ({ Key: `k${i}`, Value: 'v' }))];

const ABS: unknown[] = [{ StartTime: 0, EndTime: 1000 }, { StartTime: 1000, EndTime: 1000 }, { StartTime: 1000, EndTime: 999 }, { StartTime: 1000 }, { EndTime: 1000 },
  { First: 1000 }, { Last: 1000 }, { First: 1000, Last: 1000 }, { StartTime: 0, EndTime: 1000, First: 1000 }, { First: 0 }, { StartTime: 0, EndTime: 0 }, {}, { EndTime: 14400000, StartTime: 14399999 }];
const REL: unknown[] = [{ StartPercentage: 0, EndPercentage: 100 }, { StartPercentage: 50, EndPercentage: 50 }, { StartPercentage: 51, EndPercentage: 50 },
  { StartPercentage: 10 }, { EndPercentage: 10 }, { First: 10 }, { Last: 10 }, { First: 10, Last: 10 }, { StartPercentage: 0, EndPercentage: 50, Last: 10 }, { First: 0 }, { First: 100 }, {}];
const SENTIMENTS: unknown[] = [['POSITIVE'], ['NEGATIVE'], ['NEUTRAL'], ['MIXED'], ['POSITIVE', 'NEGATIVE'], [], ['positive']];

/** フィルター 1 つずつの基本形。 */
export const FILTER_SEEDS: Readonly<Record<string, Record<string, any>>> = {
  NonTalkTimeFilter: { Threshold: 10000 },
  InterruptionFilter: { Threshold: 10000, ParticipantRole: 'AGENT' },
  TranscriptFilter: { TranscriptFilterType: 'EXACT', Targets: ['refund'] },
  SentimentFilter: { Sentiments: ['NEGATIVE'] },
};

function* gRuleVariants(): Iterable<readonly [string, unknown[]]> {
  for (const [k, f] of Object.entries(FILTER_SEEDS)) {
    yield [`rule-${k}`, [{ [k]: clone(f) }]];
    for (const r of ABS) yield [`rule-${k}-abs`, [{ [k]: { ...clone(f), AbsoluteTimeRange: clone(r) } }]];
    for (const r of REL) yield [`rule-${k}-rel`, [{ [k]: { ...clone(f), RelativeTimeRange: clone(r) } }]];
    yield [`rule-${k}-abs-rel`, [{ [k]: { ...clone(f), AbsoluteTimeRange: { StartTime: 0, EndTime: 1000 }, RelativeTimeRange: { StartPercentage: 0, EndPercentage: 50 } } }]];
    yield [`rule-${k}-negate`, [{ [k]: { ...clone(f), Negate: true } }]];
    yield [`rule-${k}-omit-all`, [{ [k]: {} }]];
    if ('ParticipantRole' in f || k === 'TranscriptFilter' || k === 'SentimentFilter') {
      for (const pr of ['AGENT', 'CUSTOMER', 'agent', '']) yield [`rule-${k}-role`, [{ [k]: { ...clone(f), ParticipantRole: pr } }]];
    }
  }
  for (const t of [0, 1, 14400000, 14400001, -1]) {
    yield ['rule-threshold', [{ NonTalkTimeFilter: { Threshold: t } }]];
    yield ['rule-threshold', [{ InterruptionFilter: { Threshold: t } }]];
  }
  yield ['rule-nontalk-no-threshold', [{ NonTalkTimeFilter: { Negate: false } }]];
  for (const s of SENTIMENTS) yield ['rule-sentiments', [{ SentimentFilter: { Sentiments: clone(s) } }]];
  for (const tg of [[], [''], ['a'], [a(2000)], [a(2001)], ['refund', 'refund'], Array.from({ length: 30 }, (_, i) => `t${i}`), ['hello world'], ['ハロー']]) {
    yield ['rule-transcript-targets', [{ TranscriptFilter: { TranscriptFilterType: 'EXACT', Targets: clone(tg) } }]];
  }
  yield ['rule-transcript-type', [{ TranscriptFilter: { TranscriptFilterType: 'exact', Targets: ['refund'] } }]];
  yield ['rules-empty', []];
  yield ['rules-all', Object.entries(FILTER_SEEDS).map(([k, f]) => ({ [k]: clone(f) }))];
  yield ['rules-20', Array.from({ length: 20 }, (_, i) => ({ TranscriptFilter: { TranscriptFilterType: 'EXACT', Targets: [`t${i}`] } }))];
  yield ['rules-21', Array.from({ length: 21 }, (_, i) => ({ TranscriptFilter: { TranscriptFilterType: 'EXACT', Targets: [`t${i}`] } }))];
  yield ['rules-duplicate', [{ NonTalkTimeFilter: { Threshold: 10000 } }, { NonTalkTimeFilter: { Threshold: 10000 } }]];
}

/** fail から pass への差分を 1 か所ずつ持ち込む。 */
function* gFromFail(pass: Props, fail: Props): Gen {
  const leaves = (v: unknown, at: string[] = []): [string[], unknown][] => (isObj(v) && Object.keys(v).length && !intrinsic(v)
    ? Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k])) : [[at, v]]);
  const get = (o: unknown, at: string[]) => at.reduce<any>((x, k) => (isObj(x) ? x[k] : undefined), o);
  for (const [at, v] of leaves(fail)) {
    if (!at.length || JSON.stringify(get(pass, at)) === JSON.stringify(v)) continue;
    yield ['from-fail', setAt(pass, at, v)];
  }
  for (const [at] of leaves(pass)) if (at.length && get(fail, at) === undefined) yield ['from-fail-omission', deleteAt(pass, at)];
}

function* gOmission(base: Props): Gen {
  for (const at of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gCommon(nameKey: string, base: Props, langs: unknown[]): Gen {
  for (const v of NAMES) yield ['name', { ...clone(base), [nameKey]: v }];
  for (const v of langs) yield ['language', { ...clone(base), LanguageCode: v }];
  for (const v of TAGS) yield ['tags', { ...clone(base), Tags: clone(v) }];
}

/** 語彙とフィルター: 用語の書き方、ファイル、ロール、言語との組み合わせ。 */
function* gTerms(termKey: 'Phrases' | 'Words', fileKey: string, base: Props): Gen {
  const terms = termKey === 'Phrases' ? PHRASES : WORDS;
  const noTerms = (): Props => { const n = clone(base); delete n[termKey]; delete n[fileKey]; return n; };
  for (const v of terms) yield [`${termKey.toLowerCase()}`, { ...noTerms(), [termKey]: clone(v) }];
  for (const lang of ['ja-JP', 'de-DE', 'zh-CN', 'ar-SA', 'hi-IN']) {
    for (const v of [['cdkpf'], ['hello-world'], ['A.B.'], ['ハロー'], ['café']]) yield [`${termKey.toLowerCase()}-language`, { ...noTerms(), LanguageCode: lang, [termKey]: v }];
  }
  for (const u of FILE_URIS) yield ['file', { ...noTerms(), [fileKey]: clone(u) }];
  yield ['file-and-terms', { ...noTerms(), [termKey]: ['cdkpf'], [fileKey]: { 'Fn::Sub': 's3://${B}/v.txt' } }];
  yield ['file-and-empty-terms', { ...noTerms(), [termKey]: [], [fileKey]: { 'Fn::Sub': 's3://${B}/v.txt' } }];
  for (const r of ROLE_ARNS) {
    yield ['role-with-file', { ...noTerms(), [fileKey]: { 'Fn::Sub': 's3://${B}/v.txt' }, DataAccessRoleArn: clone(r) }];
    yield ['role-with-terms', { ...noTerms(), [termKey]: ['cdkpf'], DataAccessRoleArn: clone(r) }];
  }
  yield ['neither', noTerms()];
}

/** 母体（ルールの pass テンプレート）の名前とタグを引き継いだ、ほかのタイプの基本形。 */
function seeds(base: Props): Record<TargetType, Props> {
  const name = base.VocabularyName ?? base.VocabularyFilterName ?? base.CategoryName ?? { 'Fn::Sub': '${AWS::StackName}-v' };
  return {
    [VOCABULARY]: { VocabularyName: clone(name), LanguageCode: 'en-US', Phrases: ['cdkpf'] },
    [FILTER]: { VocabularyFilterName: clone(name), LanguageCode: 'en-US', Words: ['cdkpf'] },
    [MEDICAL]: { VocabularyName: clone(name), LanguageCode: 'en-US', VocabularyFileUri: { 'Fn::Sub': 's3://${B}/v.txt' } },
    [CATEGORY]: { CategoryName: clone(name), Rules: [{ NonTalkTimeFilter: { Threshold: 10000 } }] },
  } as Record<TargetType, Props>;
}

function* gFor(type: TargetType, base: Props): Gen {
  yield* gOmission(base);
  switch (type) {
    case VOCABULARY:
      yield* gCommon('VocabularyName', base, LANGUAGES);
      yield* gTerms('Phrases', 'VocabularyFileUri', base);
      break;
    case FILTER:
      yield* gCommon('VocabularyFilterName', base, LANGUAGES);
      yield* gTerms('Words', 'VocabularyFilterFileUri', base);
      break;
    case MEDICAL:
      yield* gCommon('VocabularyName', base, LANGUAGES);
      for (const u of FILE_URIS) yield ['file', { ...clone(base), VocabularyFileUri: clone(u) }];
      break;
    default:
      yield* gCommon('CategoryName', base, []);
      for (const [k, rules] of gRuleVariants()) yield [k, { ...clone(base), Rules: clone(rules) }];
      for (const it of ['REAL_TIME', 'POST_CALL', 'post_call', '']) {
        yield ['input-type', { ...clone(base), InputType: it }];
        if (it === 'REAL_TIME') {
          for (const [k, f] of Object.entries(FILTER_SEEDS)) {
            yield ['input-type-real-time', { ...clone(base), InputType: it, Rules: [{ [k]: clone(f) }] }];
            yield ['input-type-real-time-abs', { ...clone(base), InputType: it, Rules: [{ [k]: { ...clone(f), AbsoluteTimeRange: { First: 1000 } } }] }];
            yield ['input-type-real-time-rel', { ...clone(base), InputType: it, Rules: [{ [k]: { ...clone(f), RelativeTimeRange: { First: 10 } } }] }];
          }
        }
      }
  }
}

/** 母体のテンプレートに、ほかのリソースを入れずに対象を 1 つ置き換えたテンプレートを作る（バケットとロールを添える）。 */
function placed(pass: any, id: string, type: TargetType, props: Props): any {
  const n = clone(pass);
  n.Resources[id] = { Type: type, Properties: clone(props) };
  const s = JSON.stringify(props);
  if (s.includes('${B}') && !n.Resources.B) n.Resources.B = { Type: BUCKET, DeletionPolicy: 'Delete' };
  if (s.includes('"R"') && !n.Resources.R) {
    n.Resources.R = {
      Type: ROLE,
      Properties: { AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'transcribe.amazonaws.com' }, Action: 'sts:AssumeRole' }] } },
    };
  }
  return n;
}

/** 2 つ目の同じタイプのリソース（同じ名前 / 別の名前）。名前の一意性を見る。 */
function* gSecond(t: any, id: string, type: TargetType): Iterable<Mutant> {
  const p = clone(t.Resources[id].Properties ?? {});
  const key = NAME_KEY[type];
  const twin = (props: Props) => { const n = clone(t); n.Resources[`${id}Twin`] = { Type: type, Properties: props }; return n; };
  yield ['second-same-name', twin(p)];
  yield ['second-other-name', twin({ ...p, [key]: typeof p[key] === 'string' ? `${p[key]}-two` : { 'Fn::Sub': '${AWS::StackName}-two' } })];
}

// ---------------------------------------------------------------- known gaps

export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const transcribe: ApiFamily = {
  name: 'transcribe',
  resourceTypes: [...TARGET_TYPES, BUCKET, ROLE],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-transcribe-')).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const ids = Object.keys(pass?.Resources ?? {}).filter((x) => (TARGET_TYPES as readonly string[]).includes(pass.Resources[x]?.Type)).sort();
    for (const id of ids) {
      const ft = fail?.Resources?.[id];
      if (ft && ft.Type === pass.Resources[id].Type) {
        for (const [k, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [k, placed(pass, id, pass.Resources[id].Type, p)];
      }
    }
    for (const id of ids) {
      const own = pass.Resources[id].Type as TargetType;
      const base = clone(propsAt(pass, id));
      for (const [k, p] of gFor(own, base)) yield [k, placed(pass, id, own, p)];
      yield* gSecond(pass, id, own);
      // ほかの 3 タイプを同じ場所に置いて、それぞれの入力を変える（ルールの無いタイプの制約を探す）。
      // 変異体はルールごとに 200 までなので、ルールの pass テンプレートが同じでも重ならないよう、
      // ルール id の偶奇でタイプを分ける（偶: 語彙フィルターと医療語彙、奇: コール分析カテゴリ）。
      const odd = [...String(ruleId)].reduce((s, ch) => s + ch.charCodeAt(0), 0) % 2 === 1;
      const sd = seeds(base);
      for (const type of TARGET_TYPES) {
        if (type === own || (type === CATEGORY) !== odd) continue;
        const short = ARN_KIND[type];
        yield [`seed-${short}`, placed(pass, id, type, sd[type])];
        for (const [k, p] of gFor(type, sd[type])) yield [`${short}:${k}`, placed(pass, id, type, p)];
      }
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    let ids: string[];
    try { ids = targetsOf(template); } catch { return; }
    for (const id of ids) {
      if (ids.length > 1) { const n = clone(template); delete n.Resources[id]; yield [`remove ${id}`, n]; }
      const props = propsAt(template, id);
      for (const at of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    const rs: Record<string, any> = template?.Resources ?? {};
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => (TARGET_TYPES as readonly string[]).includes(rs[x]?.Type)).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
