import * as fs from 'fs';
import * as path from 'path';
import { gunzipSync } from 'zlib';
import type { PolicyViolation } from 'aws-cdk-lib';
import { API_CALL_TYPES } from '../rules.generated';

/**
 * AwsCustomResource が呼ぶ AWS API の検査。
 *
 * AwsCustomResource は、呼ぶサービス・API・引数を JSON の文字列にしてテンプレートの
 * Create / Update / Delete に書く。CloudFormation にも同梱エンジンにもただの文字列なので、間違いは
 * デプロイ中に Lambda が API を呼んで初めて分かる。ここでは文字列を読み戻し、
 *
 * 1. AWS の API の制約（aws-preflight-rules の model/api。必須・型・長さ・範囲・形）と突き合わせる（checkApiCalls）
 * 2. CloudFormation に無い型を見るルールのために、呼び出しをその型のリソースに直す（callResources）
 *
 * テンプレートで決まらない値（Ref、Fn::GetAtt、PhysicalResourceIdReference）は Unknown にして、その値に
 * ついての判定をしない。文字列の一部だけが決まらないときも同じ。
 *
 * - pf-api-call-invalid（error）: 必須の引数が無い、型が違う、長さ・範囲・形が外れている。API が拒む。
 * - pf-api-call-suspect（warning）: 知らないサービス・API・引数の名前と、選べる値に無い値。
 *   AWS が後から足したものかもしれないので、synth は止めない。
 *
 * bench 2026-12-29 us-east-1: SSM PutParameter を AwsCustomResource で呼び、必須の引数なし・説明が 1,025 文字・
 * list に map・Type が "string"・知らない API・知らないサービスは、どれもデプロイが落ちた。説明が 1,024 文字は通った。
 * 知らない引数（description）は SDK が黙って捨て、デプロイは通った。
 */
export const API_CALL_INVALID_RULE = 'pf-api-call-invalid';
export const API_CALL_SUSPECT_RULE = 'pf-api-call-suspect';
export const API_CALL_RULE_IDS = [API_CALL_INVALID_RULE, API_CALL_SUSPECT_RULE];

/** aws-preflight-rules の scripts/api.ts の ApiShape と同じ */
export interface Shape {
  readonly s?: Record<string, number>;
  readonly r?: string[];
  readonly l?: number;
  readonly m?: [number, number];
  readonly t?: 'string' | 'number' | 'boolean' | 'any';
  readonly min?: number;
  readonly max?: number;
  readonly pattern?: string;
  readonly enum?: string[];
}
export interface Service {
  readonly operations: Record<string, number>;
  readonly shapes: Shape[];
}
export interface Finding {
  readonly rule: string;
  readonly message: string;
  /** デプロイは通り、呼び出しが走ったときに落ちる（Step Functions と Scheduler だけ） */
  readonly late?: boolean;
}
/** Step Functions と EventBridge Scheduler の見方（integrations.ts）。SDK for JavaScript と違うところだけを書く */
export interface Target {
  readonly name: string;
  /** API の引数の名前を、そこでの書き方に直す */
  readonly member: (name: string) => string;
  /** そこでは使えないと分かっている引数 */
  readonly without?: readonly string[];
  /** オブジェクトを書くと、JSON の文字列にして渡してくれる引数 */
  readonly textFromObjects?: RegExp;
  /** 型が API の定義と違う引数 */
  readonly otherTypes?: readonly string[];
  /** DynamoDB の専用の統合だけは、{ S: "a" } の代わりに "a" と書ける */
  readonly textForObjects?: boolean;
}
export interface Call {
  /** 呼び出しがある場所。Properties の下の名前 */
  readonly when: 'Create' | 'Update' | 'Delete';
  readonly service: string;
  /** API の名前。知らないものは書いてあるまま */
  readonly operation: string;
  readonly parameters: unknown;
  readonly ignoresErrors: boolean;
}

/** テンプレートからは決まらない値。value は元の組み込み関数、atRun はデプロイのときにもまだ決まらないもの（JSONata など） */
export class Unknown {
  constructor(public readonly value: unknown, public readonly atRun = false) {}
}

const DATA = path.join(__dirname, '..', '..', 'data', 'api');
const services = new Map<string, Service | undefined>();
let names: Map<string, string> | undefined;

/** AwsCustomResource は SDK v2 の名前も受ける。ハイフンを抜いただけでない名前はこれだけ（aws-cdk-lib の sdk-v2-to-v3.json） */
const V2_NAMES: Record<string, string> = {
  augmentedairuntime: 'sagemaker-a2i-runtime',
  cognitoidentityserviceprovider: 'cognito-identity-provider',
  cur: 'cost-and-usage-report-service',
  discovery: 'application-discovery-service',
  dms: 'database-migration-service',
  elb: 'elastic-load-balancing',
  elbv2: 'elastic-load-balancing-v2',
  es: 'elasticsearch-service',
  forecastqueryservice: 'forecastquery',
  forecastservice: 'forecast',
  iotdata: 'iot-data-plane',
  kinesisvideosignalingchannels: 'kinesis-video-signaling',
  lexruntime: 'lex-runtime-service',
  rdsdataservice: 'rds-data',
  stepfunctions: 'sfn',
  transcribeservice: 'transcribe',
};

/** サービスの名前（SDK v2、v3、パッケージ名）を、SDK v3 のパッケージの名前にそろえる */
export function serviceName(written: string): string {
  if (!names) {
    const files = fs.readdirSync(DATA).map((f) => f.replace('.json.gz', ''));
    names = new Map([...files.map((f): [string, string] => [f.replace(/-/g, ''), f]), ...files.map((f): [string, string] => [f, f]), ...Object.entries(V2_NAMES)]);
  }
  const name = written.toLowerCase().replace(/^@aws-sdk\/client-/, '');
  return names.get(name) ?? name;
}

export function load(name: string): Service | undefined {
  if (!services.has(name)) {
    const file = path.join(DATA, `${name}.json.gz`);
    services.set(name, /^[a-z0-9-]+$/.test(name) && fs.existsSync(file) ? JSON.parse(gunzipSync(fs.readFileSync(file)).toString()) : undefined);
  }
  return services.get(name);
}

const PHYSICAL_ID = 'PHYSICAL:RESOURCEID:';
export const HOLE = /(\u0001\d+\u0002)/;

/** Create / Update / Delete の文字列を JSON に戻す。決まらない所は Unknown。読めなければ undefined */
function read(written: unknown): any {
  const functions: unknown[] = [];
  const hole = (f: unknown) => `\u0001${functions.push(f) - 1}\u0002`;
  const flat = (v: any): string => {
    if (typeof v === 'string') return v;
    const join = v?.['Fn::Join'];
    if (Array.isArray(join) && Array.isArray(join[1])) return join[1].map(flat).join(String(join[0]));
    if (typeof v?.['Fn::Sub'] === 'string') return v['Fn::Sub'].replace(/\$\{[^!}][^}]*\}/g, (x: string) => hole({ 'Fn::Sub': x }));
    return hole(v);
  };
  const back = (part: string) => (HOLE.test(part) ? functions[Number(part.slice(1, -1))] : part);
  const text = flat(written);
  if (!text.includes('"service"') || !text.includes('"action"')) return undefined;
  // 引用符の外の印は、値が丸ごと決まらない（数値の Ref など）
  const json = text.replace(/"(?:[^"\\]|\\.)*"|\u0001\d+\u0002/gs, (m) => (m[0] === '"' ? m : `"${m}"`)).replace(/[\u0001\u0002]/g, (c) => `\\u000${c.charCodeAt(0)}`);
  try {
    return JSON.parse(json, (_key, v) => {
      if (typeof v !== 'string') return v;
      if (v.includes(PHYSICAL_ID)) return new Unknown({ 'Fn::Sub': '${AWS::StackId}' });
      if (!HOLE.test(v)) return v;
      const parts = v.split(HOLE).filter((p) => p !== '');
      return new Unknown(parts.length === 1 ? back(parts[0]) : { 'Fn::Join': ['', parts.map(back)] });
    });
  } catch {
    return undefined;
  }
}

/** カスタムリソースの中の AWS API の呼び出し。型の名前は resourceType で変えられるので、中身で見分ける */
export function callsOf(resource: any): Call[] {
  if (!/^(Custom::|AWS::CloudFormation::CustomResource$)/.test(resource?.Type ?? '')) return [];
  const calls: Call[] = [];
  const seen = new Set<string>(); // onCreate を省くと onUpdate と同じ中身が入る
  for (const when of ['Create', 'Update', 'Delete'] as const) {
    const written = resource.Properties?.[when];
    const key = JSON.stringify(written);
    if (written === undefined || seen.has(key)) continue;
    seen.add(key);
    const c = read(written);
    if (typeof c?.service !== 'string' || typeof c.action !== 'string') continue;
    const service = serviceName(c.service);
    const action = c.action.toLowerCase();
    const operation = Object.keys(load(service)?.operations ?? {})
      .find((o) => o.toLowerCase() === action || `${o.toLowerCase()}command` === action);
    calls.push({ when, service, operation: operation ?? c.action, parameters: c.parameters ?? {}, ignoresErrors: !!c.ignoreErrorCodesMatching });
  }
  return calls;
}

const show = (v: unknown) => {
  const s = JSON.stringify(v, (_key, x) => (x instanceof Unknown ? '...' : x));
  return s.length > 60 ? `${s.slice(0, 57)}...` : s;
};
const patterns = new Map<string, RegExp>();
function matches(pattern: string, v: string): boolean {
  if (!patterns.has(pattern)) patterns.set(pattern, new RegExp(pattern, 'su'));
  // Java の $ は最後の改行の前でも合う
  return patterns.get(pattern)!.test(v) || (v.endsWith('\n') && patterns.get(pattern)!.test(v.slice(0, -1)));
}

/**
 * 1 つの値を API の制約と突き合わせる。target が無ければ SDK for JavaScript（AwsCustomResource）。
 * target があるときの必須・型・名前はデプロイで調べられ、長さ・範囲・形・選べる値と、中の方の必須は、呼び出しが走るまで分からない。
 */
export function check(api: Service, at: number, v: any, where: string, out: Finding[], target?: Target): void {
  const s = api.shapes[at];
  if (v === null || v === undefined || v instanceof Unknown || s.t === 'any') return;
  const add = (rule: string, message: string, late: boolean) => void out.push(
    { rule, message: where ? `${where} ${message}` : message, ...(late ? { late } : {}) });
  const bad = (message: string) => add(API_CALL_INVALID_RULE, message, false);
  const limit = (message: string) => add(API_CALL_INVALID_RULE, message, !!target);
  const suspect = (message: string) => add(API_CALL_SUSPECT_RULE, message, !!target);
  const outside = (n: number) => n < (s.min ?? -Infinity) || n > (s.max ?? Infinity);
  const range = s.max === undefined ? `at least ${s.min}` : `${s.min ?? 0} to ${s.max}`;
  const isObject = typeof v === 'object' && !Array.isArray(v);
  if (s.s) {
    if (target?.textForObjects && typeof v === 'string') return;
    if (!isObject) return bad(`takes an object, not ${show(v)}`);
    if (target) return checkMembers(api, s, v, where, out, target);
    for (const [k, x] of Object.entries(v)) {
      if (Object.prototype.hasOwnProperty.call(s.s, k)) {
        check(api, s.s[k], x, where ? `${where}.${k}` : k, out);
        continue;
      }
      const same = Object.keys(s.s).find((n) => n.toLowerCase() === k.toLowerCase());
      suspect(`has no parameter ${k}${same ? `; it is written ${same}` : ''}, and the SDK drops it without an error`);
    }
    for (const r of s.r ?? []) if (v[r] === undefined || v[r] === null) bad(`needs ${r}`);
  } else if (s.l !== undefined) {
    if (!Array.isArray(v)) return bad(`takes a list, not ${show(v)}`);
    if (outside(v.length)) limit(`has ${v.length} items, and the API takes ${range}`);
    v.forEach((x, i) => check(api, s.l!, x, `${where}[${i}]`, out, target));
  } else if (s.m) {
    if (!isObject) return bad(`takes a map, not ${show(v)}`);
    for (const [written, x] of Object.entries(v)) {
      const { k, value } = target ? field(written, x) : { k: written, value: x };
      if (!HOLE.test(k)) check(api, s.m[0], k, `${where}.${k}`, out, target);
      check(api, s.m[1], value, `${where}.${k}`, out, target);
    }
  } else if (s.t === 'string') {
    if (typeof v === 'object') return target?.textFromObjects?.test(where) ? undefined : bad(`takes a string, not ${show(v)}`);
    if (typeof v !== 'string') return target && bad(`takes a string, not ${show(v)}`); // SDK では、数値や真偽値を文字列に直すサービスもある
    if (s.enum) {
      if (s.enum.includes(v)) return;
      const same = s.enum.find((n) => n.toLowerCase() === v.toLowerCase());
      return suspect(`is ${show(v)}; ${same ? `it is written ${same}` : `the API knows ${s.enum.slice(0, 8).join(', ')}${s.enum.length > 8 ? ', ...' : ''}`}`);
    }
    const length = [...v].length;
    if (outside(length)) limit(`has ${length} characters, and the API takes ${range}`);
    else if (s.pattern && !matches(s.pattern, v)) limit(`is ${show(v)}, which does not match ${s.pattern}`);
  } else if (s.t === 'number') {
    const n = !target && typeof v === 'string' && v.trim() !== '' ? Number(v) : v; // カスタムリソースのハンドラーは文字列を数値に直す
    if (typeof n !== 'number' || Number.isNaN(n)) return bad(`takes a number, not ${show(v)}`);
    if (outside(n)) limit(`is ${n}, and the API takes ${range}`);
  } else if (typeof v !== 'boolean' && v !== 'true' && v !== 'false' && !(target && (typeof v === 'number' || v === ''))) {
    bad(`takes true or false, not ${show(v)}`);
  }
}

/** "Name.$" は、値が走るまで決まらない Name（Step Functions の JSONPath） */
const field = (k: string, x: unknown) => (k.endsWith('.$') ? { k: k.slice(0, -2), value: new Unknown(x, true) } : { k, value: x });

/** Step Functions と Scheduler での、オブジェクトの中身。名前の書き方は 1 通りで、違うものは SDK と違って捨てずに拒む */
function checkMembers(api: Service, s: Shape, v: any, where: string, out: Finding[], target: Target): void {
  const at = where ? `${where} ` : '';
  const members = new Map(Object.keys(s.s!).map((m) => [target.member(m), m]));
  const written = new Set<string>();
  for (const [key, x] of Object.entries(v)) {
    const { k, value } = field(key, x);
    if (HOLE.test(k)) continue;
    const name = members.get(k);
    if (name !== undefined) {
      written.add(name);
      if (target.otherTypes?.includes(name)) continue;
      if (target.without?.includes(name)) {
        out.push({ rule: API_CALL_SUSPECT_RULE, message: `${at}has a parameter ${k}, which ${target.name} does not take here` });
      } else {
        check(api, s.s![name], value, where ? `${where}.${k}` : k, out, target);
      }
      continue;
    }
    const same = Object.keys(s.s!).find((m) => m.toLowerCase() === k.toLowerCase() || target.member(m).toLowerCase() === k.toLowerCase());
    if (same) written.add(same);
    out.push({
      rule: same ? API_CALL_INVALID_RULE : API_CALL_SUSPECT_RULE,
      message: `${at}has no parameter ${k}${same ? `; ${target.name} writes it ${target.member(same)}` : `, and ${target.name} turns down what it does not know`}`,
      // 値が走るまで決まらないと、名前も走るまで調べられない
      ...(value instanceof Unknown && value.atRun ? { late: true } : {}),
    });
  }
  for (const r of s.r ?? []) {
    if (!written.has(r)) out.push({ rule: API_CALL_INVALID_RULE, message: `${at}needs ${target.member(r)}`, ...(where ? { late: true } : {}) });
  }
}

function checkCall(call: Call): Finding[] {
  const api = load(call.service);
  if (!api) return [{ rule: API_CALL_SUSPECT_RULE, message: `The AWS SDK may have no service ${call.service}` }];
  const input = api.operations[call.operation];
  if (input === undefined) return [{ rule: API_CALL_SUSPECT_RULE, message: `${call.service} has no API ${call.operation}` }];
  const out: Finding[] = [];
  if (input >= 0) check(api, input, call.parameters, '', out);
  return out.map((f) => ({ ...f, message: `${call.service} ${call.operation}: ${f.message}` }));
}

const RUNS = { Create: 'created', Update: 'updated', Delete: 'deleted' } as const;

/** 1 枚のテンプレートの呼び出しを、API の制約と突き合わせる */
export function checkApiCalls(template: any, templatePath: string, exclude: readonly string[] = []): PolicyViolation[] {
  return Object.entries<any>(template?.Resources ?? {}).flatMap(([id, resource]) => callsOf(resource).flatMap((call) => checkCall(call)
    .filter((f) => !exclude.includes(f.rule))
    .map((f): PolicyViolation => ({
      ruleName: f.rule,
      description: `${f.message}. The call runs when the resource is ${RUNS[call.when]}.`,
      // エラーを握りつぶす呼び出しは間違っていても通ることがあり、Delete はデプロイでは走らない
      severity: f.rule === API_CALL_INVALID_RULE && !call.ignoresErrors && call.when !== 'Delete' ? 'error' : 'warning',
      violatingResources: [{ resourceLogicalId: id, templatePath, locations: [`Properties.${call.when}`] }],
    }))));
}

/**
 * CloudFormation に無い型（AWS::DynamoDB::Item など）を作る呼び出しを、その型のリソースに直す。
 * 論理 ID -> リソースと、元のカスタムリソースの論理 ID・場所。
 */
export function callResources(template: any): Map<string, { resource: any; from: string; when: string }> {
  const out = new Map<string, { resource: any; from: string; when: string }>();
  const plain = (v: any): any => {
    if (v instanceof Unknown) return v.value;
    if (Array.isArray(v)) return v.map(plain);
    return v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, plain(x)])) : v;
  };
  for (const [from, resource] of Object.entries<any>(template?.Resources ?? {})) {
    for (const call of callsOf(resource)) {
      const type = API_CALL_TYPES[`${call.service}:${call.operation}`];
      if (!type || call.when === 'Delete' || call.ignoresErrors) continue;
      // 型のプロパティは大文字で始まる（aws-preflight-rules の model/README.md）。
      // ponytail: 直すのは一番上の名前だけ。中の名前が小文字で始まる API の型をルールが見るようになったら、下まで直す
      const Properties = Object.fromEntries(Object.entries(plain(call.parameters)).map(([k, v]) => [k[0].toUpperCase() + k.slice(1), v]));
      const { Condition } = resource;
      out.set(`${from}PreflightCall${call.when}`, { resource: { Type: type, Properties, ...(Condition ? { Condition } : {}) }, from, when: call.when });
    }
  }
  return out;
}
