/**
 * emulator-sweep の SSM パラメータ ファミリー（AWS::SSM::Parameter -> PutParameter）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの AWS::SSM::Parameter を論理 ID 順に 1 つずつ PutParameter の
 * 入力に写して作る（どれか 1 つが拒否されればスタックと同じく拒否。変異させるのは論理 ID `P`、無ければ最初のもの）。
 * 項目名は CloudFormation と API で同じ:
 *   - Name: 文字列リテラルはそのまま。省略、または AWS::StackId / AWS::StackName から組む Fn::Join / Fn::Sub は
 *       CloudFormation が一意な名前を作るのと同じく、呼び出しごとに一意な名前（GENERATED_NAME を call が置き換える）
 *   - Policies: CloudFormation でも JSON の文字列なので、そのまま送る
 *   - Tags: CloudFormation は { key: value } の地図、API は [{ Key, Value }] の列
 *   - Overwrite は送らない（CloudFormation の作成と同じく、既存の名前なら拒否される）
 * 未知のプロパティ、それ以外の組み込み関数、対象以外のリソースは MapperError。黙って捨てると、送っていない入力を
 * エミュレータが「受理した」ことになる。
 *
 * 受理されたら GetParameter / DescribeParameters / ListTagsForResource で往復を確かめ、最後に DeleteParameter する。
 * DataType aws:ec2:image は本物の AWS と同じく非同期に検証され、エミュレータは AMI として通らない値のパラメータを
 * 作成直後に消す（1.0.1111 で実測）。PutParameter が受理しても Get で見つからなければ、その検証の拒否として数える
 * （CloudFormation ではリソースが完了せずに失敗する: pf-ssm-parameter-value の image-type-not-ami）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-ssm は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  DeleteParameterCommand,
  DescribeParametersCommand,
  GetParameterCommand,
  ListTagsForResourceCommand,
  PutParameterCommand,
  SSMClient,
} from '@aws-sdk/client-ssm';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError,
} from './family';

// ---------------------------------------------------------------- mapper

const PARAM_TYPE = 'AWS::SSM::Parameter';
/** 名前を CloudFormation に作らせる（省略 / スタック ID から組む）ときの占位。call が一意な名前に置き換える。 */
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

const STRING_FIELDS = ['Type', 'Value', 'Tier', 'AllowedPattern', 'Policies', 'DataType', 'Description'] as const;
const PROPS = ['Name', ...STRING_FIELDS, 'Tags'];

/** スタックごとに一意な値（AWS::StackId / AWS::StackName）だけから組んだ名前か。 */
function stackDerived(v: unknown): boolean {
  if (!isObj(v) || Object.keys(v).length !== 1) return false;
  const k = Object.keys(v)[0];
  if (k !== 'Fn::Join' && k !== 'Fn::Sub') return false;
  const s = JSON.stringify(v);
  if (!/AWS::Stack(Id|Name)/.test(s)) return false;
  // それ以外の参照（パラメータ・他のリソース）を含むなら写せない
  const refs = [...s.matchAll(/"Ref":"([^"]+)"/g)].map((m) => m[1]);
  const subVars = k === 'Fn::Sub' && typeof v[k] === 'string' ? [...v[k].matchAll(/\$\{([^}]+)\}/g)].map((m) => m[1]) : [];
  return [...refs, ...subVars].every((r) => r === 'AWS::StackId' || r === 'AWS::StackName');
}

export type ParameterInput = Record<string, unknown> & { Name: string };

/** テンプレートの AWS::SSM::Parameter（論理 ID 順）。ほかのリソースがあれば MapperError。 */
export function parametersOf(template: any): string[] {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const ps = Object.keys(resources).filter((k) => resources[k]?.Type === PARAM_TYPE).sort();
  if (!ps.length) throw new MapperError(`no ${PARAM_TYPE} in the template`);
  const others = Object.keys(resources).filter((k) => resources[k]?.Type !== PARAM_TYPE);
  if (others.length) throw new MapperError(`resources other than ${PARAM_TYPE}: ${others.join(', ')}`);
  return ps;
}

/** 変異させる対象: 論理 ID `P`、無ければ論理 ID 順で最初のパラメータ。 */
export function targetOf(template: any): string {
  const ps = parametersOf(template);
  return ps.includes('P') ? 'P' : ps[0];
}

/** CloudFormation の Properties -> PutParameter の入力（Name が GENERATED_NAME なら call が置き換える）。 */
export function mapProperties(props: unknown, where = 'Properties'): ParameterInput {
  if (!isObj(props)) throw new MapperError(`${where}: not an object`);
  only(props, PROPS, where);
  const out: Record<string, unknown> = {};
  if (props.Name === undefined || stackDerived(props.Name)) out.Name = GENERATED_NAME;
  else out.Name = str(props.Name, `${where}.Name`);
  for (const k of STRING_FIELDS) if (props[k] !== undefined) out[k] = str(props[k], `${where}.${k}`);
  if (props.Tags !== undefined) {
    if (!isObj(props.Tags)) throw new MapperError(`${where}.Tags: not a map`);
    out.Tags = Object.entries(props.Tags).map(([Key, v]) => ({ Key, Value: str(v, `${where}.Tags.${Key}`) }));
  }
  return out as ParameterInput;
}

/** 比較・重複排除用の API 入力: 論理 ID -> PutParameter の入力。スタックと同じく、どれか 1 つが拒否されれば拒否。 */
export function toApiInput(template: any): Record<string, ParameterInput> {
  const out: Record<string, ParameterInput> = {};
  for (const id of parametersOf(template)) {
    const res = template.Resources[id];
    only(res, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy'], id);
    out[id] = mapProperties(res.Properties ?? {}, `${id}.Properties`);
  }
  return out;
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

/** CloudFormation が作る名前の形（/cdkpf/<uuid> 相当の長さ）。 */
export const uniqueName = () => `/cdkpf/emu-${randomBytes(16).toString('hex')}`;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** 往復の比較。送った項目のうち、読み返しで同じ形にならなかったもの。 */
export function roundTrip(sent: ParameterInput, got: { parameter: any; meta: any; tags: any[] }): string[] {
  const out: string[] = [];
  const eq = (k: string, a: unknown, b: unknown) => { if (a !== b) out.push(`${k}: submitted ${JSON.stringify(a)} != returned ${JSON.stringify(b)}`); };
  eq('Name', sent.Name, got.parameter?.Name);
  for (const k of ['Type', 'Value', 'DataType']) if (sent[k] !== undefined) eq(k, sent[k], got.parameter?.[k]);
  // Intelligent-Tiering は Standard / Advanced のどちらかとして戻る
  if (sent.Tier !== undefined && sent.Tier !== 'Intelligent-Tiering') eq('Tier', sent.Tier, got.meta?.Tier);
  for (const k of ['AllowedPattern', 'Description']) if (sent[k] !== undefined) eq(k, sent[k], got.meta?.[k]);
  if (sent.Policies !== undefined) {
    let want: unknown;
    try { want = JSON.parse(String(sent.Policies)); } catch { want = undefined; }
    const returned = (got.meta?.Policies ?? []).map((p: any) => { try { return JSON.parse(p.PolicyText); } catch { return p.PolicyText; } });
    if (JSON.stringify(canonicalJson(want)) !== JSON.stringify(canonicalJson(returned))) {
      out.push(`Policies: submitted ${JSON.stringify(want)} != returned ${JSON.stringify(returned)}`);
    }
  }
  if (sent.Tags !== undefined) {
    const s = (l: any[]) => JSON.stringify(l.map((x) => [x.Key, x.Value]).sort());
    if (s(sent.Tags as any[]) !== s(got.tags ?? [])) out.push(`Tags: submitted ${s(sent.Tags as any[])} != returned ${s(got.tags ?? [])}`);
  }
  return out;
}

/** 1 つのパラメータを作って読み返す。作れたら created に名前を足す（後片付けは呼び出し側）。 */
async function putOne(client: SSMClient, sent: ParameterInput, created: string[]): Promise<EmulatorOutcome> {
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  try {
    await client.send(new PutParameterCommand(sent as any));
    created.push(sent.Name);
  } catch (e) {
    const se = serviceError(e);
    if (!se) return fail('put', e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  }
  let parameter: any;
  for (let i = 0; ; i++) {
    try {
      parameter = (await client.send(new GetParameterCommand({ Name: sent.Name }))).Parameter;
      if (sent.DataType === 'aws:ec2:image' && i < 2) { await sleep(500); continue; } // 非同期の検証を待つ
      break;
    } catch (e) {
      const se = serviceError(e);
      if (se?.code === 'ParameterNotFound' && sent.DataType === 'aws:ec2:image') {
        return { outcome: 'rejected', errorCode: 'ParameterNotFound', errorMessage: `asynchronous aws:ec2:image validation removed the parameter after PutParameter: ${se.message}` };
      }
      return fail('get', e);
    }
  }
  let meta: any;
  let tags: any[];
  try {
    meta = (await client.send(new DescribeParametersCommand({ ParameterFilters: [{ Key: 'Name', Option: 'Equals', Values: [sent.Name] }] }))).Parameters?.[0];
    tags = (await client.send(new ListTagsForResourceCommand({ ResourceType: 'Parameter', ResourceId: sent.Name }))).TagList ?? [];
  } catch (e) {
    return fail('describe', e);
  }
  return { outcome: 'accepted', roundTripMismatches: roundTrip(sent, { parameter, meta, tags }) };
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let inputs: Record<string, ParameterInput>;
  try {
    inputs = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const client = ssm(conn);
  const created: string[] = [];
  const mismatches: string[] = [];
  try {
    for (const [id, input] of Object.entries(inputs)) {
      const sent: ParameterInput = { ...input, Name: input.Name === GENERATED_NAME ? uniqueName() : input.Name };
      const r = await putOne(client, sent, created);
      if (r.outcome === 'inconclusive') return { ...r, stage: `${id} ${r.stage}` };
      if (r.outcome === 'rejected') return r;
      mismatches.push(...(r.roundTripMismatches ?? []).map((m) => `${id}.${m}`));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const name of created) await client.send(new DeleteParameterCommand({ Name: name })).catch(() => undefined);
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

const pol = (...entries: unknown[]) => JSON.stringify(entries);
const EXP = { Type: 'Expiration', Version: '1.0', Attributes: { Timestamp: '2030-01-01T00:00:00.000Z' } };
const NOTE = (before: unknown, unit: unknown = 'Days') => ({ Type: 'ExpirationNotification', Version: '1.0', Attributes: { Before: before, Unit: unit } });
const NOCHANGE = (after: unknown, unit: unknown = 'Days') => ({ Type: 'NoChangeNotification', Version: '1.0', Attributes: { After: after, Unit: unit } });

export const POLICIES: string[] = [
  pol(EXP),
  pol(EXP, NOTE('1')),
  pol(EXP, NOTE('0')),
  pol(EXP, NOTE('1', 'Hours')),
  pol(EXP, NOTE('1', 'Minutes')),
  pol(EXP, NOTE(1)),
  pol(EXP, NOTE('-1')),
  pol(EXP, NOTE('1.5')),
  pol(NOTE('1')),
  pol(EXP, EXP),
  pol(NOCHANGE('1')),
  pol(NOCHANGE('0')),
  pol(NOCHANGE('1', 'Hours')),
  pol(NOCHANGE('1', 'Weeks')),
  pol(NOCHANGE('1'), NOCHANGE('2')),
  pol({ ...EXP, Attributes: { Timestamp: '2030-01-01' } }),
  pol({ ...EXP, Attributes: { Timestamp: '2030-01-01T00:00:00Z' } }),
  pol({ ...EXP, Attributes: { Timestamp: '2030-01-01T00:00:00+09:00' } }),
  pol({ ...EXP, Attributes: { Timestamp: '2001-01-01T00:00:00.000Z' } }),
  pol({ ...EXP, Attributes: { Timestamp: 'tomorrow' } }),
  pol({ ...EXP, Attributes: {} }),
  pol({ Type: 'Expiration', Version: '1.0' }),
  pol({ ...EXP, Version: '2.0' }),
  pol({ ...EXP, Version: 1 }),
  pol({ Type: 'Expiration', Attributes: EXP.Attributes }),
  pol({ ...EXP, Type: 'expiration' }),
  pol({ ...EXP, Type: 'Foo' }),
  pol({ ...EXP, Extra: 1 }),
  pol(EXP, ...Array.from({ length: 9 }, (_, i) => NOTE(String(i + 1)))),
  pol(EXP, ...Array.from({ length: 10 }, (_, i) => NOTE(String(i + 1)))),
  pol(),
  '{}',
  JSON.stringify(EXP),
  'not json',
  '',
];

/** 名前の境界: 文字種・接頭辞・階層・長さ（ARN の接頭辞込みで 1011 / 2048）。 */
export const NAMES: string[] = [
  '/cdkpf/a', 'cdkpf-a', 'cdkpf.a_b-c', '/cdkpf/a b', '/cdkpf/a@b', '/cdkpf/a:b', '/cdkpf/テスト',
  '/cdkpf/a/', '/cdkpf//a', 'cdkpf/a', '//cdkpf',
  'aws-x', 'AWS-x', '/aws/x', '/awsx', 'awsx', 'ssm-x', '/ssm/x', 'SSMx', '/xaws', 'amazon-x',
  '/' + Array.from({ length: 15 }, (_, i) => `l${i}`).join('/'),
  '/' + Array.from({ length: 16 }, (_, i) => `l${i}`).join('/'),
  '/' + 'a'.repeat(950), '/' + 'a'.repeat(979), '/' + 'a'.repeat(980), '/' + 'a'.repeat(1010), '/' + 'a'.repeat(1011),
  'a'.repeat(1011), 'a'.repeat(1012), '/' + 'a'.repeat(2047), '/' + 'a'.repeat(2048),
  '',
];

/** プロパティごとの代表値（値域の内側・両端・外側）。 */
export const FIELD_VALUES: Record<string, unknown[]> = {
  Type: ['String', 'StringList', 'SecureString', 'string', ''],
  Value: ['v', '', ' ', 'a,b', 'a,,b', '{{x}}', '{{ssm:/x}}', '{x}', 'テスト', 'a'.repeat(4096), 'a'.repeat(4097), 'a'.repeat(8192), 'a'.repeat(8193), 'ami-0123456789abcdef0'],
  Tier: ['Standard', 'Advanced', 'Intelligent-Tiering', 'standard', ''],
  AllowedPattern: ['^.*$', '^\\d+$', '^v$', '[', '', 'a'.repeat(1024), 'a'.repeat(1025)],
  DataType: ['text', 'aws:ec2:image', 'aws:ssm:integration', 'Text', 'aws:ec2:Image', ''],
  Description: ['d', '', 'a'.repeat(1024), 'a'.repeat(1025)],
  Policies: POLICIES,
  Tags: [
    {}, { k: 'v' }, { k: '' }, { ['k'.repeat(128)]: 'v' }, { ['k'.repeat(129)]: 'v' }, { k: 'v'.repeat(256) }, { k: 'v'.repeat(257) },
    { 'aws:x': 'v' }, { 'a b+-=._:/@': 'v' }, { 'k#': 'v' },
    Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`k${i}`, 'v'])), Object.fromEntries(Array.from({ length: 51 }, (_, i) => [`k${i}`, 'v'])),
  ],
};

function* gOmission(base: Props): Gen {
  for (const k of Object.keys(base)) { const c = clone(base); delete c[k]; yield ['omission', c]; }
}

function* gValues(base: Props): Gen {
  for (const [k, vs] of Object.entries(FIELD_VALUES)) {
    for (const v of vs) { const c = clone(base); c[k] = clone(v); yield [k in base ? `value-${k}` : `added-${k}`, c]; }
  }
  for (const n of NAMES) yield ['name', { ...clone(base), Name: n }];
}

/** 項目の組み合わせ: 階層 × 値の長さ × ポリシー、データ型 × 型 × 値、パターン × 値。 */
function* gCombinations(base: Props): Gen {
  const b = { Type: 'String', Value: 'v' };
  for (const tier of [undefined, 'Standard', 'Advanced', 'Intelligent-Tiering']) {
    for (const len of [1, 4096, 4097, 8192, 8193]) {
      for (const policies of [undefined, pol(EXP)]) {
        const c: Props = { ...b, Value: 'a'.repeat(len) };
        if (tier) c.Tier = tier;
        if (policies) c.Policies = policies;
        yield ['tier-size-policies', c];
      }
    }
  }
  for (const type of ['String', 'StringList']) {
    for (const dt of ['text', 'aws:ec2:image', 'aws:ssm:integration']) {
      for (const v of ['v', 'ami-0123456789abcdef0', 'ami-12345678', 'a,b', '{"k":"v"}']) yield ['datatype-type-value', { ...b, Type: type, DataType: dt, Value: v }];
    }
  }
  for (const type of ['String', 'StringList']) {
    for (const [p, v] of [['^\\d+$', '1'], ['^\\d+$', 'a'], ['^\\d+$', '1,2'], ['^\\d+$', '1,a'], ['^[a-z,]+$', 'a,b'], ['^a$', 'a,a']]) {
      yield ['pattern-value', { ...b, Type: type, AllowedPattern: p, Value: v }];
    }
  }
  if (base.Name !== undefined) yield ['name-generated', (() => { const c = clone(base); delete c.Name; return c; })()];
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const P = 'pf-ssm-parameter-';

export const ssmParameter: ApiFamily = {
  name: 'ssm-parameter',
  resourceTypes: [PARAM_TYPE],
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
    for (const g of [gOmission, gValues, gCombinations]) for (const [kind, c] of g(base)) yield [kind, withProps(pass, c)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    const props = propsOf(template);
    for (const k of Object.keys(props)) {
      if (k === 'Type' || k === 'Value') continue; // 必須
      const n = clone(props); delete n[k]; yield [`remove ${k}`, withProps(template, n)];
    }
    if (isObj(props.Tags)) {
      for (const k of Object.keys(props.Tags)) { const n = clone(props); delete n.Tags[k]; yield [`remove Tags.${k}`, withProps(template, n)]; }
    }
    if (typeof props.Policies === 'string') {
      let list: unknown;
      try { list = JSON.parse(props.Policies); } catch { list = undefined; }
      if (Array.isArray(list) && list.length > 1) {
        for (let i = 0; i < list.length; i++) {
          const l = clone(list); l.splice(i, 1);
          yield [`remove Policies[${i}]`, withProps(template, { ...clone(props), Policies: JSON.stringify(l) })];
        }
      }
    }
  },
  focus: (template) => toApiInput(template)[targetOf(template)],
};
