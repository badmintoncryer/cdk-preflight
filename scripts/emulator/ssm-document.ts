/**
 * emulator-sweep の SSM ドキュメント ファミリー（AWS::SSM::Document -> CreateDocument）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの唯一の AWS::SSM::Document（論理 ID `D` を優先）の
 * プロパティを CreateDocument の入力に写す（項目名は CloudFormation と API で同じ）:
 *   - Content: 文字列はそのまま。オブジェクトは DocumentFormat に合わせて直列化する（JSON / 省略 -> JSON、
 *       YAML -> YAML）。CloudFormation のハンドラーも同じく、オブジェクトを指定の形式の文字列にして送る
 *   - Name: 文字列リテラルはそのまま。省略、または AWS::StackId / AWS::StackName から組む Fn::Join / Fn::Sub は
 *       呼び出しごとに一意な名前（GENERATED_NAME を call が置き換える）
 *   - Tags / Requires: 同じ形の列
 *   - UpdateMethod: 更新の仕方を決める CloudFormation だけの項目で、作成の入力には何も足さない
 *   - Attachments: S3 などの実体が要るので MapperError
 * 未知のプロパティ、それ以外の組み込み関数、対象以外のリソースは MapperError。
 *
 * 受理されたら DescribeDocument / GetDocument で往復を確かめ、最後に DeleteDocument する。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-ssm と yaml は devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateDocumentCommand,
  DeleteDocumentCommand,
  DescribeDocumentCommand,
  GetDocumentCommand,
  SSMClient,
} from '@aws-sdk/client-ssm';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as YAML from 'yaml';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError,
} from './family';

// ---------------------------------------------------------------- mapper

const DOC_TYPE = 'AWS::SSM::Document';
export const GENERATED_NAME = '<generated>';

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
}

/** 組み込み関数（{"Ref": ..} / {"Fn::..": ..}）が値のどこかにあるか。Content のオブジェクトは丸ごと送るので、残せない。 */
function hasIntrinsic(v: unknown): boolean {
  if (Array.isArray(v)) return v.some(hasIntrinsic);
  if (!isObj(v)) return false;
  const ks = Object.keys(v);
  if (ks.length === 1 && (ks[0] === 'Ref' || ks[0].startsWith('Fn::'))) return true;
  return Object.values(v).some(hasIntrinsic);
}

function stackDerived(v: unknown): boolean {
  if (!isObj(v) || Object.keys(v).length !== 1) return false;
  const k = Object.keys(v)[0];
  if (k !== 'Fn::Join' && k !== 'Fn::Sub') return false;
  const s = JSON.stringify(v);
  if (!/AWS::Stack(Id|Name)/.test(s)) return false;
  const refs = [...s.matchAll(/"Ref":"([^"]+)"/g)].map((m) => m[1]);
  const subVars = k === 'Fn::Sub' && typeof v[k] === 'string' ? [...v[k].matchAll(/\$\{([^}]+)\}/g)].map((m) => m[1]) : [];
  return [...refs, ...subVars].every((r) => r === 'AWS::StackId' || r === 'AWS::StackName');
}

const STRING_FIELDS = ['DocumentType', 'DocumentFormat', 'TargetType', 'VersionName'] as const;
const PROPS = ['Content', 'Name', ...STRING_FIELDS, 'Requires', 'Tags', 'UpdateMethod'];

export type DocumentInput = Record<string, unknown> & { Name: string; Content: string };

export function targetOf(template: any): string {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const ds = Object.keys(resources).filter((k) => resources[k]?.Type === DOC_TYPE);
  if (!ds.length) throw new MapperError(`no ${DOC_TYPE} in the template`);
  const others = Object.keys(resources).filter((k) => resources[k]?.Type !== DOC_TYPE);
  if (others.length) throw new MapperError(`resources other than ${DOC_TYPE}: ${others.join(', ')}`);
  if (ds.length !== 1) throw new MapperError(`expected one ${DOC_TYPE}, found ${ds.join(', ')}`);
  return ds[0];
}

/** Content のオブジェクトを、CloudFormation のハンドラーと同じく DocumentFormat の文字列にする。 */
export function serializeContent(content: unknown, format: string | undefined, where: string): string {
  if (typeof content === 'string') return content;
  if (!isObj(content)) throw new MapperError(`${where}: not a string or an object`);
  if (hasIntrinsic(content)) throw new MapperError(`${where}: contains an intrinsic function`);
  if (format === undefined || format === 'JSON') return JSON.stringify(content);
  if (format === 'YAML') return YAML.stringify(content);
  // TEXT にオブジェクト: そのまま JSON にする（ハンドラーも直列化して送る。サービスが形式で拒否する）
  return JSON.stringify(content);
}

function pairs(v: unknown, keys: readonly [string, string], where: string, required: readonly string[]): Record<string, string>[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((x, i) => {
    const w = `${where}[${i}]`;
    if (!isObj(x)) throw new MapperError(`${w}: not an object`);
    only(x, keys, w);
    const o: Record<string, string> = {};
    for (const k of keys) if (x[k] !== undefined) o[k] = str(x[k], `${w}.${k}`);
    for (const k of required) if (o[k] === undefined) throw new MapperError(`${w}: ${k} missing`);
    return o;
  });
}

export function mapProperties(props: unknown, where = 'Properties'): DocumentInput {
  if (!isObj(props)) throw new MapperError(`${where}: not an object`);
  only(props, PROPS, where);
  const out: Record<string, unknown> = {};
  if (props.Content === undefined) throw new MapperError(`${where}.Content: missing`);
  for (const k of STRING_FIELDS) if (props[k] !== undefined) out[k] = str(props[k], `${where}.${k}`);
  out.Content = serializeContent(props.Content, out.DocumentFormat as string | undefined, `${where}.Content`);
  if (props.Name === undefined || stackDerived(props.Name)) out.Name = GENERATED_NAME;
  else out.Name = str(props.Name, `${where}.Name`);
  if (props.Requires !== undefined) out.Requires = pairs(props.Requires, ['Name', 'Version'], `${where}.Requires`, []);
  if (props.Tags !== undefined) out.Tags = pairs(props.Tags, ['Key', 'Value'], `${where}.Tags`, []);
  if (props.UpdateMethod !== undefined) str(props.UpdateMethod, `${where}.UpdateMethod`); // 作成には効かない
  return out as DocumentInput;
}

export function toApiInput(template: any): DocumentInput {
  const t = targetOf(template);
  const res = template.Resources[t];
  only(res, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy'], t);
  return mapProperties(res.Properties ?? {}, `${t}.Properties`);
}

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, SSMClient>();
function ssm(conn: EmulatorConnection): SSMClient {
  let c = clients.get(conn);
  if (!c) {
    c = new SSMClient(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clients.set(conn, c);
  }
  return c;
}

export const uniqueName = () => `cdkpf-emu-${randomBytes(12).toString('hex')}`;

export function roundTrip(sent: DocumentInput, got: { doc: any; content: any }): string[] {
  const out: string[] = [];
  const eq = (k: string, a: unknown, b: unknown) => { if (a !== b) out.push(`${k}: submitted ${JSON.stringify(a)?.slice(0, 80)} != returned ${JSON.stringify(b)?.slice(0, 80)}`); };
  eq('Name', sent.Name, got.doc?.Name);
  for (const k of ['DocumentType', 'TargetType', 'VersionName']) if (sent[k] !== undefined) eq(k, sent[k], got.doc?.[k]);
  eq('DocumentFormat', sent.DocumentFormat ?? 'JSON', got.doc?.DocumentFormat);
  // JSON / YAML は空白や引用符の書き方が変わってよいので、読んだ構造で比べる
  const fmt = (sent.DocumentFormat as string | undefined) ?? 'JSON';
  const parse = (c: unknown): unknown => {
    if (typeof c !== 'string' || (fmt !== 'JSON' && fmt !== 'YAML')) return c;
    try { return canonicalJson(fmt === 'JSON' ? JSON.parse(c) : YAML.parse(c)); } catch { return c; }
  };
  eq('Content', JSON.stringify(parse(sent.Content)), JSON.stringify(parse(got.content?.Content)));
  if (sent.Requires !== undefined) {
    const s = (l: any[]) => JSON.stringify(canonicalJson(l.map((x) => ({ Name: x.Name, Version: x.Version }))));
    if (s(sent.Requires as any[]) !== s(got.doc?.Requires ?? [])) out.push(`Requires: submitted ${s(sent.Requires as any[])} != returned ${s(got.doc?.Requires ?? [])}`);
  }
  if (sent.Tags !== undefined) {
    const s = (l: any[]) => JSON.stringify(l.map((x) => [x.Key, x.Value]).sort());
    if (s(sent.Tags as any[]) !== s(got.doc?.Tags ?? [])) out.push(`Tags: submitted ${s(sent.Tags as any[])} != returned ${s(got.doc?.Tags ?? [])}`);
  }
  return out;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: DocumentInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const client = ssm(conn);
  const sent: DocumentInput = { ...input, Name: input.Name === GENERATED_NAME ? uniqueName() : input.Name };
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  let created = false;
  try {
    try {
      await client.send(new CreateDocumentCommand(sent as any));
      created = true;
    } catch (e) {
      const se = serviceError(e);
      if (!se) return fail('create', e);
      if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
      return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
    }
    let doc: any;
    let content: any;
    try {
      doc = (await client.send(new DescribeDocumentCommand({ Name: sent.Name }))).Document;
      // GetDocument は既定で JSON に変換して返すので、送った形式で読み返す
      const fmt = (sent.DocumentFormat as string | undefined) ?? 'JSON';
      content = await client.send(new GetDocumentCommand({ Name: sent.Name, ...(fmt === 'JSON' || fmt === 'YAML' ? { DocumentFormat: fmt } : {}) }));
    } catch (e) {
      return fail('get', e);
    }
    if (doc?.Status === 'Failed') return { outcome: 'rejected', errorCode: 'DocumentStatusFailed', errorMessage: String(doc.StatusInformation ?? '') };
    return { outcome: 'accepted', roundTripMismatches: roundTrip(sent, { doc, content }) };
  } finally {
    if (created) await client.send(new DeleteDocumentCommand({ Name: sent.Name, Force: true })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

export function propsOf(template: any): Record<string, any> {
  return template.Resources[targetOf(template)].Properties ?? {};
}

export function withProps(template: any, props: Record<string, any>): any {
  const t = clone(template);
  t.Resources[targetOf(template)].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- mutants

type Props = Record<string, any>;
type Gen = Iterable<readonly [string, Props]>;

const SHELL = { action: 'aws:runShellScript', name: 'run', inputs: { runCommand: ['echo hi'] } };
const SLEEP = { name: 's1', action: 'aws:sleep', inputs: { Duration: 'PT1S' } };
const command = (extra: Props = {}) => ({ schemaVersion: '2.2', description: 'd', mainSteps: [SHELL], ...extra });
const automation = (extra: Props = {}) => ({ schemaVersion: '0.3', description: 'd', mainSteps: [SLEEP], ...extra });
const CAL = 'BEGIN:VCALENDAR\r\nPRODID:-//AWS//Change Calendar 1.0//EN\r\nVERSION:2.0\r\nX-CALENDAR-TYPE:DEFAULT_OPEN\r\nX-WR-CALDESC:\r\nEND:VCALENDAR\r\n';

/** 型ごとの最小の有効なドキュメント。 */
export const BASES: Record<string, Props> = {
  Command: { DocumentType: 'Command', Content: command() },
  'Command-1.2': { DocumentType: 'Command', Content: { schemaVersion: '1.2', description: 'd', runtimeConfig: { 'aws:runShellScript': { properties: [{ runCommand: ['echo hi'] }] } } } },
  Automation: { DocumentType: 'Automation', Content: automation() },
  Session: { DocumentType: 'Session', Content: { schemaVersion: '1.0', description: 'd', sessionType: 'InteractiveCommands', inputs: {}, properties: { linux: { commands: 'echo hi', runAsElevated: false } } } },
  Policy: { DocumentType: 'Policy', Content: { schemaVersion: '2.0', description: 'd', mainSteps: [{ action: 'aws:softwareInventory', name: 'inv', inputs: { applications: 'Enabled' } }] } },
  ChangeCalendar: { DocumentType: 'ChangeCalendar', DocumentFormat: 'TEXT', Content: CAL },
  ApplicationConfigurationSchema: { DocumentType: 'ApplicationConfigurationSchema', Content: { $schema: 'http://json-schema.org/draft-04/schema#', type: 'object' } },
};

export const SCHEMA_VERSIONS = ['0.3', '1.0', '1.2', '2.0', '2.2', '3.0', '2', ''];
export const DOCUMENT_TYPES = ['Command', 'Automation', 'Session', 'Policy', 'Package', 'ChangeCalendar', 'ApplicationConfiguration', 'ApplicationConfigurationSchema', 'command', ''];

export const NAMES: string[] = [
  'cdkpf-doc', 'cdkpf_doc.x-1', 'aws-x', 'AWS-x', 'awsx', 'amazon-x', 'Amazonx', 'amzn-x', 'AMZNx', 'xaws-', 'cdkpf doc', 'cdkpf/doc', 'cdkpf:doc',
  'ab', 'abc', 'a'.repeat(128), 'a'.repeat(129), '',
];

export const FIELD_VALUES: Record<string, unknown[]> = {
  DocumentFormat: ['JSON', 'YAML', 'TEXT', 'json', ''],
  TargetType: ['/', '/AWS::EC2::Instance', '/AWS::EC2::Instance/x', 'AWS::EC2::Instance', '/' + 'a'.repeat(199), '/' + 'a'.repeat(200), ''],
  VersionName: ['v1', 'v1.0_a-b', 'v 1', 'v/1', 'a'.repeat(128), 'a'.repeat(129), ''],
  UpdateMethod: ['Replace', 'NewVersion', 'Bogus'],
  Requires: [[], [{ Name: 'AWS-RunShellScript' }], [{ Name: 'AWS-RunShellScript', Version: '1' }], [{ Name: '' }]],
  Tags: [[], [{ Key: 'k', Value: 'v' }], [{ Key: 'aws:x', Value: 'v' }], [{ Key: 'k'.repeat(129), Value: 'v' }], [{ Key: 'k', Value: 'v'.repeat(257) }],
    Array.from({ length: 51 }, (_, i) => ({ Key: `k${i}`, Value: 'v' }))],
};

/** Content の側面: ステップ名・アクション・パラメータ・参照・Automation のリンク。 */
function contents(): [string, unknown][] {
  const out: [string, unknown][] = [];
  const add = (k: string, c: unknown) => out.push([k, c]);
  for (const name of ['run', 'Run_1', 'run-1', 'run.1', '', 'r'.repeat(100), 'r'.repeat(101)]) add('step-name', command({ mainSteps: [{ ...SHELL, name }] }));
  add('step-name-missing', command({ mainSteps: [{ action: SHELL.action, inputs: SHELL.inputs }] }));
  add('step-name-duplicate', command({ mainSteps: [SHELL, SHELL] }));
  for (const action of ['aws:runPowerShellScript', 'aws:doesNotExist', 'aws:sleep', 'runShellScript', 'aws:RunShellScript']) add('step-action', command({ mainSteps: [{ ...SHELL, action }] }));
  add('step-action-missing', command({ mainSteps: [{ name: 'run', inputs: SHELL.inputs }] }));
  add('main-steps-empty', command({ mainSteps: [] }));
  add('main-steps-missing', { schemaVersion: '2.2', description: 'd' });
  add('runtime-config-in-2x', command({ runtimeConfig: { 'aws:runShellScript': { properties: [{ runCommand: ['echo'] }] } } }));
  add('unknown-top-level', command({ bogus: 1 }));
  add('description-missing', { schemaVersion: '2.2', mainSteps: [SHELL] });
  for (const type of ['String', 'StringList', 'Integer', 'Boolean', 'MapList', 'StringMap', 'string', 'Number']) add('param-type', command({ parameters: { P: { type } } }));
  for (const [type, def] of [['Integer', 1], ['Integer', 'abc'], ['Boolean', true], ['Boolean', 'yes'], ['String', 1], ['StringList', ['a']], ['StringList', 'a']] as const) {
    add('param-default', command({ parameters: { P: { type, default: def } } }));
  }
  for (const n of ['P', 'my_param', 'my-param', 'p1', '1p', 'P'.repeat(51)]) add('param-name', command({ parameters: { [n]: { type: 'String' } } }));
  add('param-no-type', command({ parameters: { P: { description: 'd' } } }));
  add('param-allowed-values', command({ parameters: { P: { type: 'String', allowedValues: ['a'], default: 'b' } } }));
  add('param-allowed-pattern', command({ parameters: { P: { type: 'String', allowedPattern: '^a$', default: 'b' } } }));
  add('ref-undeclared', command({ mainSteps: [{ ...SHELL, inputs: { runCommand: ['echo {{ Missing }}'] } }] }));
  add('ref-declared', command({ parameters: { M: { type: 'String', default: 'x' } }, mainSteps: [{ ...SHELL, inputs: { runCommand: ['echo {{ M }}'] } }] }));
  add('ref-ssm', command({ mainSteps: [{ ...SHELL, inputs: { runCommand: ['echo {{ssm:/x}}'] } }] }));
  for (const p of [['platformType', 'Linux'], ['platformType', 'linux'], ['platformType', 'Windows'], ['platformType', 'MacOS'], ['platformType', 'Bogus']]) {
    add('precondition', command({ mainSteps: [{ ...SHELL, precondition: { StringEquals: p } }] }));
  }
  add('precondition-operator', command({ mainSteps: [{ ...SHELL, precondition: { StringLike: ['platformType', 'Linux'] } }] }));
  // Automation のリンク
  const S2 = { ...SLEEP, name: 's2' };
  add('auto-next-step', automation({ mainSteps: [{ ...SLEEP, nextStep: 's2' }, S2] }));
  add('auto-next-step-unknown', automation({ mainSteps: [{ ...SLEEP, nextStep: 'nope' }] }));
  add('auto-is-end-next', automation({ mainSteps: [{ ...SLEEP, isEnd: true, nextStep: 's2' }, S2] }));
  add('auto-on-failure', automation({ mainSteps: [{ ...SLEEP, onFailure: 'step:s2' }, S2] }));
  add('auto-on-failure-unknown', automation({ mainSteps: [{ ...SLEEP, onFailure: 'step:nope' }] }));
  add('auto-on-failure-bogus', automation({ mainSteps: [{ ...SLEEP, onFailure: 'Bogus' }] }));
  add('auto-outputs', automation({ outputs: ['s1.Output'] }));
  add('auto-outputs-unknown', automation({ outputs: ['nope.Output'] }));
  add('auto-assume-role', automation({ assumeRole: '{{ AutomationAssumeRole }}' }));
  add('auto-assume-role-declared', automation({ assumeRole: '{{ R }}', parameters: { R: { type: 'String', default: '' } } }));
  for (const d of ['PT1S', 'PT0S', '1', 'P1D']) add('auto-sleep-duration', automation({ mainSteps: [{ ...SLEEP, inputs: { Duration: d } }] }));
  add('auto-sleep-no-inputs', automation({ mainSteps: [{ name: 's1', action: 'aws:sleep' }] }));
  // Session
  for (const st of ['Standard_Stream', 'InteractiveCommands', 'NonInteractiveCommands', 'Port', 'Bogus']) {
    add('session-type', { schemaVersion: '1.0', description: 'd', sessionType: st, inputs: {}, properties: { linux: { commands: 'echo hi' } } });
  }
  add('session-no-properties', { schemaVersion: '1.0', description: 'd', sessionType: 'InteractiveCommands', inputs: {} });
  // 1.2
  add('v12-unknown-plugin', { schemaVersion: '1.2', description: 'd', runtimeConfig: { 'aws:cdkpfNoSuchPlugin': { properties: [{ runCommand: ['echo'] }] } } });
  add('v12-no-runtime-config', { schemaVersion: '1.2', description: 'd' });
  add('v12-main-steps', { schemaVersion: '1.2', description: 'd', mainSteps: [SHELL] });
  return out;
}

function* gOmission(base: Props): Gen {
  for (const k of Object.keys(base)) { if (k === 'Content') continue; const c = clone(base); delete c[k]; yield ['omission', c]; }
}

function* gValues(base: Props): Gen {
  for (const [k, vs] of Object.entries(FIELD_VALUES)) {
    for (const v of vs) { const c = clone(base); c[k] = clone(v); yield [k in base ? `value-${k}` : `added-${k}`, c]; }
  }
  for (const n of NAMES) yield ['name', { ...clone(base), Name: n }];
}

function* gCross(): Gen {
  for (const [k, b] of Object.entries(BASES)) {
    yield [`type-base-${k}`, b];
    for (const dt of DOCUMENT_TYPES) if (dt !== b.DocumentType) yield [`type-swap-${k}`, { ...clone(b), DocumentType: dt }];
    const c = clone(b); delete c.DocumentType; yield [`type-omission-${k}`, c];
    for (const f of ['JSON', 'YAML', 'TEXT']) if (f !== b.DocumentFormat) yield [`format-${k}`, { ...clone(b), DocumentFormat: f }];
    if (isObj(b.Content)) {
      for (const sv of SCHEMA_VERSIONS) yield [`schema-version-${k}`, { ...clone(b), Content: { ...clone(b.Content), schemaVersion: sv } }];
      yield [`string-json-${k}`, { ...clone(b), Content: JSON.stringify(b.Content) }];
      yield [`string-yaml-as-json-${k}`, { ...clone(b), Content: YAML.stringify(b.Content) }];
      yield [`string-yaml-${k}`, { ...clone(b), DocumentFormat: 'YAML', Content: YAML.stringify(b.Content) }];
    }
  }
  for (const [kind, c] of contents()) {
    const isAuto = isObj(c) && (c as any).schemaVersion === '0.3';
    const isSession = isObj(c) && 'sessionType' in (c as any);
    yield [kind, { DocumentType: isAuto ? 'Automation' : isSession ? 'Session' : 'Command', Content: c }];
  }
  yield ['app-config-no-requires', { DocumentType: 'ApplicationConfiguration', Content: { schemaVersion: '1.0', key: 'v' } }];
  yield ['app-config-requires', { DocumentType: 'ApplicationConfiguration', Content: { schemaVersion: '1.0', key: 'v' }, Requires: [{ Name: 'AWS-RunShellScript' }] }];
}

// ---------------------------------------------------------------- known gaps

export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const P = 'pf-ssm-document-';

export const ssmDocument: ApiFamily = {
  name: 'ssm-document',
  resourceTypes: [DOC_TYPE],
  selectRules: (ids) => ids.filter((id) => id.startsWith(P)).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail) {
    const base = propsOf(pass);
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    for (const g of [gOmission, gValues]) for (const [kind, c] of g(base)) yield [kind, withProps(pass, c)];
    for (const [kind, c] of gCross()) yield [kind, withProps(pass, c)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    const props = propsOf(template);
    for (const k of Object.keys(props)) {
      if (k === 'Content') continue;
      const n = clone(props); delete n[k]; yield [`remove ${k}`, withProps(template, n)];
    }
    const c = props.Content;
    if (isObj(c)) {
      for (const k of Object.keys(c)) {
        if (k === 'schemaVersion') continue;
        const n = clone(props); delete n.Content[k]; yield [`remove Content.${k}`, withProps(template, n)];
      }
      if (Array.isArray(c.mainSteps) && c.mainSteps.length > 1) {
        for (let i = 0; i < c.mainSteps.length; i++) {
          const n = clone(props); n.Content.mainSteps.splice(i, 1); yield [`remove Content.mainSteps[${i}]`, withProps(template, n)];
        }
      }
      if (isObj(c.parameters)) {
        for (const k of Object.keys(c.parameters)) { const n = clone(props); delete n.Content.parameters[k]; yield [`remove Content.parameters.${k}`, withProps(template, n)]; }
      }
    }
  },
  focus: (template) => toApiInput(template),
};
