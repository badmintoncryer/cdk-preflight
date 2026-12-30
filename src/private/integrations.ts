import * as fs from 'fs';
import * as path from 'path';
import type { PolicyViolation } from 'aws-cdk-lib';
import { API_CALL_INVALID_RULE, API_CALL_SUSPECT_RULE, HOLE, Unknown, check, load, serviceName, type Finding, type Service, type Target } from './api-calls';

/**
 * Step Functions と EventBridge Scheduler が呼ぶ AWS API の検査。
 *
 * ステートマシンの定義と、Scheduler のユニバーサルターゲットの Input は、テンプレートではただの文字列。
 * 中の呼び出しを AwsCustomResource と同じ API の制約（api-calls.ts）と突き合わせる。どちらも Java 用の SDK で
 * 呼ぶので、サービスと引数の名前の書き方が違う（javaName）。
 *
 * - error: ステートマシンやスケジュールを作るときに AWS が拒むもの。必須の引数が無い、型が違う、名前の大文字と小文字が違う、
 *   そこからは呼べない API。
 * - warning: 作れるが、呼び出しが走ると落ちるもの（長さ・範囲・形・選べる値・中の方の必須）と、知らない名前（AWS が後から足したかもしれない）。
 *
 * bench 2026-12-30 us-east-1: ValidateStateMachineDefinition で 20,851 個の API を 1 つずつ試した。受けたのは 18,914 個（と別の名前の
 * 7 サービス）で、必須の引数は data/integrations.json の required を足すと全部合った。同じ引数を UpdateSchedule でも試し、同じ拒み方だった。
 */

/** aws-preflight-rules の model/integrations.json */
interface Integrations {
  readonly measured: string;
  /** サービスの名前が、ファイルの名前からハイフンを抜いたものと違うもの */
  readonly services: Record<string, string>;
  /** 文書が呼べないと書いていて、実際に拒まれた API */
  readonly unsupported: Record<string, string[]>;
  /** SDK が埋めるので API の定義では省けるが、Step Functions では要る引数 */
  readonly required: Record<string, Record<string, string[]>>;
  /** SDK for Java での名前が、API の名前から決まらない引数 */
  readonly names: Record<string, Record<string, string>>;
  /** 型が API の定義と違う引数。中の方の名前も含む */
  readonly types: Record<string, string[]>;
  /** arn:aws:states:::ecs:runTask のような、専用の統合。without はそこでは使えない引数 */
  readonly optimized: Record<string, { api: string; operations: Record<string, { without?: string[]; required?: string[] }> }>;
  /** Scheduler が呼べない、読むだけの API（READ_ONLY で始まらないもの） */
  readonly readOnly: string[];
}
let integrations: Integrations | undefined;
const data = () => integrations ??= JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'data', 'integrations.json'), 'utf8')) as Integrations;

const camel = (s: string) => s[0].toLowerCase() + s.slice(1);
const pascal = (s: string) => s[0].toUpperCase() + s.slice(1);

/** Java の予約語と、SDK のクラスがもう持っている名前。引数がこれだと後ろに Value が付く */
const TAKEN = new Set(['boolean', 'default', 'double', 'enum', 'equals', 'float', 'int', 'interface', 'long', 'overrideconfiguration', 'package', 'public', 'static', 'wait']);
/** SDK for Java での引数の名前。先頭に続く大文字だけが小文字になる（DBClusterIdentifier -> DbClusterIdentifier、SourceARN はそのまま） */
export function javaName(name: string): string {
  let i = 1;
  while (i < name.length && /[A-Z]/.test(name[i]) && !/[a-z]/.test(name[i + 1] ?? '')) i += 1;
  return `${name[0].toUpperCase()}${name.slice(1, i).toLowerCase()}${name.slice(i)}${TAKEN.has(name.toLowerCase()) ? 'Value' : ''}`;
}

const STATES = 'Step Functions';
const SCHEDULER = 'EventBridge Scheduler';
/** 同梱のルール（pf-scheduler-universal-target）が見る get / describe / list は除く */
const READ_ONLY = /^(poll|receive|search|scan|query|select|read|lookup|discover|validate|batch(Get|Describe|Read)|transactGet|admin(Get|List)|testMigration|retrieve|testConnection|translateDocument|isAuthorized|invokeModel)/;
/** 必須の引数を同梱のルール（pf-sfn-asl-integration-parameters）が見る統合 */
const COVERED = /^(lambda:invoke|sqs:sendMessage|sns:publish|dynamodb:(put|get)Item|states:startExecution|events:putEvents|ecs:runTask|glue:startJobRun)$/;

/** テンプレートの値を、決まらない所を Unknown にした値にする */
class Reader {
  private readonly functions: unknown[] = [];

  /** 組み込み関数を印に置きかえた文字列。置きかえても何も分からなければ印だけになる */
  text(v: any): string {
    if (typeof v === 'string') return v;
    if (v?.Ref === 'AWS::Partition') return 'aws';
    const join = v?.['Fn::Join'];
    if (Array.isArray(join) && Array.isArray(join[1])) return join[1].map((x: unknown) => this.text(x)).join(String(join[0]));
    const sub = v?.['Fn::Sub'];
    const [template, names] = Array.isArray(sub) ? sub : [sub, {}];
    if (typeof template === 'string') {
      return template.replace(/\$\{([^!}][^}]*)\}/g, (x, name) => (name === 'AWS::Partition' ? 'aws' : this.hole(names?.[name] ?? { 'Fn::Sub': x })))
        .replace(/\$\{!/g, '${');
    }
    return this.hole(v);
  }

  private hole(f: unknown): string {
    return `\u0001${this.functions.push(f) - 1}\u0002`;
  }

  /** JSON の文字列を読む。読めなければ undefined */
  json(written: unknown): any {
    const text = this.text(written);
    // 引用符の外の印は、値が丸ごと決まらない（数値の Ref など）
    const json = text.replace(/"(?:[^"\\]|\\.)*"|\u0001\d+\u0002/gs, (m) => (m[0] === '"' ? m : `"${m}"`)).replace(/[\u0001\u0002]/g, (c) => `\\u000${c.charCodeAt(0)}`);
    try {
      return JSON.parse(json);
    } catch {
      return undefined;
    }
  }

  /** DefinitionString ではなく Definition に書いたもの。組み込み関数を文字列に直す */
  object(v: any): any {
    if (Array.isArray(v)) return v.map((x) => this.object(x));
    if (!v || typeof v !== 'object') return v;
    const keys = Object.keys(v);
    if (keys.length === 1 && (keys[0] === 'Ref' || keys[0].startsWith('Fn::'))) return this.text(v);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, this.object(x)]));
  }
}

/** 決まらない文字列を Unknown にする。runtime は、走るまで決まらない書き方 */
function settle(v: any, runtime: (s: string) => boolean): any {
  if (typeof v === 'string') {
    if (runtime(v)) return new Unknown(v, true);
    return HOLE.test(v) || /\$\{[^}]*\}/.test(v) ? new Unknown(v) : v; // ${名前} は DefinitionSubstitutions が埋める
  }
  if (Array.isArray(v)) return v.map((x) => settle(x, runtime));
  return v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, settle(x, runtime)])) : v;
}

/** Task のステート。Map と Parallel の中も */
function* tasks(machine: any, language: string): Generator<[string, any, string]> {
  for (const [name, state] of Object.entries<any>(machine?.States ?? {})) {
    if (!state || typeof state !== 'object') continue;
    const own = typeof state.QueryLanguage === 'string' ? state.QueryLanguage : language;
    if (state.Type === 'Task') yield [name, state, own];
    for (const inner of [state.ItemProcessor, state.Iterator, ...(Array.isArray(state.Branches) ? state.Branches : [])]) yield* tasks(inner, own);
  }
}

const invalid = (message: string): Finding[] => [{ rule: API_CALL_INVALID_RULE, message }];
const suspect = (message: string): Finding[] => [{ rule: API_CALL_SUSPECT_RULE, message }];

/** aws-sdk:<service>:<api> の呼び出し */
function checkSdkCall(service: string, api: string, parameters: unknown, target: Target): Finding[] {
  const { services, unsupported, required } = data();
  const files = (name: string) => services[name] ?? (Object.values(services).includes(serviceName(name)) ? undefined : serviceName(name));
  const known = /^[a-z0-9]+$/.test(service) ? files(service) : undefined;
  const prefix = (file: string) => Object.keys(services).find((k) => services[k] === file) ?? file.replace(/-/g, '');
  const file = known && load(known) && prefix(known) === service ? known : undefined;
  if (!file) {
    const meant = serviceName(services[service.toLowerCase()] ?? service);
    return load(meant) ? invalid(`${target.name} has no service ${service}; it is written ${prefix(meant)}`)
      : suspect(`${target.name} may have no service ${service}`);
  }
  const { operations, shapes } = load(file)!;
  const operation = Object.keys(operations).find((o) => camel(o) === api);
  if (!operation) {
    const same = Object.keys(operations).find((o) => o.toLowerCase() === api.toLowerCase());
    return same ? invalid(`${service} has no API ${api}; it is written ${camel(same)}`) : suspect(`${service} has no API ${api}`);
  }
  if (unsupported[file]?.includes(operation)) return invalid(`${target.name} cannot call ${service} ${api}`);
  if (target.name === SCHEDULER && (READ_ONLY.test(api) || data().readOnly.includes(operation))) {
    return invalid(`${service} ${api} only reads, and a schedule cannot call it`);
  }
  return checkInput(service, api, { operations, shapes }, operation, required[file]?.[operation], parameters, {
    ...target, otherTypes: data().types[file], member: (name) => data().names[file]?.[name] ?? javaName(name),
  });
}

function checkInput(
  service: string, api: string, model: Service, operation: string, more: readonly string[] | undefined, parameters: unknown, target: Target,
): Finding[] {
  const out: Finding[] = [];
  const input = model.operations[operation];
  if (parameters === undefined || input < 0) return out;
  // 足す必須はこの API だけのものなので、入力の形を写して持たせる
  const shape = { ...model.shapes[input], r: [...new Set([...(model.shapes[input].r ?? []), ...(more ?? [])])] };
  check({ ...model, shapes: [...model.shapes, shape] }, model.shapes.length, parameters, '', out, target);
  return out.map((f) => ({ ...f, message: `${service} ${api}: ${f.message}` }));
}

/** arn:aws:states:::ecs:runTask のような、専用の統合の呼び出し。引数の名前は API のまま（先頭だけ大文字） */
function checkOptimized(service: string, api: string, parameters: unknown): Finding[] {
  const { api: file, operations } = data().optimized[service] ?? {};
  const operation = Object.keys(operations ?? {}).find((o) => camel(o) === api);
  const model = file && load(file);
  if (!operation || !model) return [];
  const { without, required } = operations[operation];
  const target: Target = {
    name: STATES,
    member: pascal,
    without,
    otherTypes: data().types[file],
    textForObjects: service === 'dynamodb',
    textFromObjects: /^(Message|MessageBody|Input|Entries\[\d+\]\.Detail|MessageAttributes\..*\.StringValue)$/,
  };
  return checkInput(service, api, model, operation, required, parameters, target)
    .filter((f) => !(COVERED.test(`${service}:${api}`) && f.message.startsWith(`${service} ${api}: needs `)));
}

const inStates: Target = { name: STATES, member: javaName, textFromObjects: /^/ };
const inSchedule: Target = { name: SCHEDULER, member: javaName };

function checkDefinition(machine: any): Finding[] {
  const out: Finding[] = [];
  for (const [name, state, language] of tasks(machine, machine?.QueryLanguage ?? 'JSONPath')) {
    if (typeof state.Resource !== 'string') continue;
    const [, sdk, service, api] = state.Resource.match(/^arn:[^:]*:states:[^:]*:[^:]*:(aws-sdk:)?([\w-]+):(\w+)(?:\.\w+(?::2)?)?$/) ?? [];
    if (!api) continue;
    const jsonata = language === 'JSONata';
    const parameters = settle(jsonata ? state.Arguments : state.Parameters, (s) => jsonata && /^\s*\{%.*%\}\s*$/s.test(s));
    out.push(...(sdk ? checkSdkCall(service, api, parameters, inStates) : checkOptimized(service, api, parameters))
      .map((f) => ({ ...f, message: `State ${JSON.stringify(name)}: ${f.message}` })));
  }
  return out;
}

/** CDK の DefinitionBody.fromFile。定義は S3 に置かれるが、元のファイルはアセットとして cdk.out にある。Stage のアセットは 1 つ上 */
function assetOf(location: any, templatePath: string): string | undefined {
  if (typeof location?.Key !== 'string' || !/^[\w.-]+$/.test(location.Key)) return undefined;
  const dir = path.dirname(templatePath);
  return [dir, path.dirname(dir)].map((d) => path.join(d, `asset.${location.Key}`)).find((f) => fs.existsSync(f));
}

/** 1 つのリソースの中の呼び出し。[場所, 見つけたもの] */
function findingsOf(resource: any, templatePath: string): [string, Finding[]] | undefined {
  const p = resource?.Properties ?? {};
  const reader = new Reader();
  if (resource?.Type === 'AWS::StepFunctions::StateMachine') {
    if (p.Definition) return ['Definition', checkDefinition(reader.object(p.Definition))];
    if (p.DefinitionString) return ['DefinitionString', checkDefinition(reader.json(p.DefinitionString))];
    const file = assetOf(p.DefinitionS3Location, templatePath);
    return file ? ['DefinitionS3Location', checkDefinition(reader.json(fs.readFileSync(file, 'utf8')))] : undefined;
  }
  if (resource?.Type === 'AWS::Scheduler::Schedule') {
    const [, service, api] = reader.text(p.Target?.Arn).match(/^arn:[^:]*:scheduler:::aws-sdk:([\w-]+):(\w+)$/) ?? [];
    const input = api && reader.json(p.Target.Input);
    if (!input || typeof input !== 'object') return undefined;
    // <aws.scheduler.scheduled-time> などは、走るときに埋まる
    const parameters = settle(input, (s) => /<aws\.scheduler\.[\w-]+>/.test(s));
    return ['Target.Input', checkSdkCall(service, api, parameters, inSchedule)];
  }
  return undefined;
}

/** 1 枚のテンプレートの、ステートマシンとスケジュールの呼び出しを、API の制約と突き合わせる */
export function checkIntegrations(template: any, templatePath: string, exclude: readonly string[] = []): PolicyViolation[] {
  return Object.entries<any>(template?.Resources ?? {}).flatMap(([id, resource]) => {
    const [at, findings] = findingsOf(resource, templatePath) ?? ['', []];
    const made = at === 'Target.Input' ? 'schedule' : 'state machine';
    return findings.filter((f) => !exclude.includes(f.rule)).map((f): PolicyViolation => ({
      ruleName: f.rule,
      description: `${f.message}. ${f.late ? `The ${made} is created, and the call fails when it runs.`
        : f.rule === API_CALL_INVALID_RULE ? `AWS turns the ${made} down when it is deployed.` : 'AWS may have added it since.'}`,
      severity: f.rule === API_CALL_INVALID_RULE && !f.late ? 'error' : 'warning',
      violatingResources: [{ resourceLogicalId: id, templatePath, locations: [`Properties.${at}`] }],
    }));
  });
}
