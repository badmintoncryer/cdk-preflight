/**
 * emulator-sweep の Elastic Beanstalk ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Elastic Beanstalk リソースを API で作る:
 *   AWS::ElasticBeanstalk::Application           -> CreateApplication（ResourceLifecycleConfig も同じ呼び出しで）、DescribeApplications で往復
 *   AWS::ElasticBeanstalk::ApplicationVersion    -> CreateApplicationVersion、DescribeApplicationVersions で往復
 *   AWS::ElasticBeanstalk::ConfigurationTemplate -> CreateConfigurationTemplate、DescribeConfigurationSettings で往復
 *   AWS::ElasticBeanstalk::Environment           -> CreateEnvironment（Ready まで待つ。Terminated は拒否）、
 *                                                  DescribeEnvironments / DescribeConfigurationSettings で往復
 * アプリケーション -> バージョン -> 設定テンプレート -> 環境の順に作り（同じ種類の中は参照の順）、最後にアプリケーションごと
 * DeleteApplication（TerminateEnvByForce）で消す。
 *
 * プロパティは CloudFormation と API で同じ名前・同じ形（OptionSettings の Namespace / OptionName / ResourceName / Value、
 * ResourceLifecycleConfig、Tier、Tags、SourceBundle）。registry schema に無い項目は MapperError（SDK のクエリ
 * シリアライザはモデルに無い項目を黙って捨てるので、ここで止めないと送っていない入力を「受理された」ことになる）。
 * OptionSettings の Value は文字列の項目なので、数値・真偽値のリテラルは CloudFormation と同じく文字列にして送る。
 *
 * 名前: CloudFormation が生成する名前（書かれていないとき）も書かれた名前も、呼び出しごとに英数字を振り直す
 * （エミュレータの DeleteApplication は非同期で、消した直後の同じ名前は "already exists"、2026-12-16 に 1.0.1111 で実測）。
 * 長さとハイフンは保つ。テンプレートが定義していない ApplicationName のリテラルは勘定科目の状態なので、先に空の
 * アプリケーションを作る。
 *
 * プラットフォーム: bench のテンプレートは ap-northeast-1 のプラットフォーム（Node.js 22 / AL2023 6.11.9 など）を書く。
 * エミュレータは us-east-1 で、自分のカタログ（同じブランチの古い版、6.7.0 など）しか知らない（知らない版は
 * "No Platform named ..."）。そこで PlatformArn はリージョンを us-east-1 に、版を「同じプラットフォーム名で
 * エミュレータが持ついちばん新しい版」に置き換え、SolutionStackName も「同じ OS と同じ言語ランタイムでいちばん新しい
 * 版」に置き換える（接続ごとに ListPlatformVersions / ListAvailableSolutionStacks を 1 回読む）。同じ名前のブランチが
 * 無ければ書かれたまま送る（存在しないプラットフォームは存在しないまま）。
 *
 * 組み込み関数: Ref（擬似パラメータ、テンプレートの EB リソースは名前）、Fn::Sub（文字列だけ）、Fn::Join だけ解く。
 * Fn::GetAtt（EndpointURL など）や他のリソースタイプは MapperError。
 *
 * ApplicationVersion の SourceBundle は、エミュレータが S3 から取りに行く（無いバケットは "Unable to download from S3
 * location"、同日実測）ので、書かれたバケットとキーに 1 ファイルの zip を先に置く（bench の fixtures バケットの代わり）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateApplicationCommand, CreateApplicationVersionCommand, CreateConfigurationTemplateCommand, CreateEnvironmentCommand,
  DeleteApplicationCommand, DescribeApplicationsCommand, DescribeApplicationVersionsCommand, DescribeConfigurationSettingsCommand,
  DescribeEnvironmentsCommand, ElasticBeanstalkClient, ListAvailableSolutionStacksCommand, ListPlatformVersionsCommand,
  ListTagsForResourceCommand,
} from '@aws-sdk/client-elastic-beanstalk';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateBucketCommand, PutObjectCommand, S3Client } from '@aws-sdk/client-s3';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const NS = 'AWS::ElasticBeanstalk::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

export type Kind = 'application' | 'version' | 'template' | 'environment';
const ORDER: readonly Kind[] = ['application', 'version', 'template', 'environment'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}Application`]: 'application',
  [`${NS}ApplicationVersion`]: 'version',
  [`${NS}ConfigurationTemplate`]: 'template',
  [`${NS}Environment`]: 'environment',
};
/** 名前を書くプロパティ（ApplicationVersion は書けず、VersionLabel を CloudFormation が生成する）。 */
const NAME_FIELD: Readonly<Record<Kind, string | undefined>> = {
  application: 'ApplicationName', version: undefined, template: 'TemplateName', environment: 'EnvironmentName',
};
/** API の入力で名前が入る項目。 */
const API_NAME: Readonly<Record<Kind, string>> = {
  application: 'ApplicationName', version: 'VersionLabel', template: 'TemplateName', environment: 'EnvironmentName',
};

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- registry schema (書ける項目)

type Fields = { readonly [k: string]: Fields | 'leaf' | 'options' | 'tags' };
const LIFECYCLE_RULE = (n: string): Fields => ({ DeleteSourceFromS3: 'leaf', Enabled: 'leaf', [n]: 'leaf' });
const BUILD: Fields = { CodeBuildServiceRole: 'leaf', Image: 'leaf', ComputeType: 'leaf', TimeoutInMinutes: 'leaf', ArtifactName: 'leaf' };
const CFN_FIELDS: Readonly<Record<Kind, Fields>> = {
  application: {
    ApplicationName: 'leaf',
    Description: 'leaf',
    ResourceLifecycleConfig: {
      ServiceRole: 'leaf',
      VersionLifecycleConfig: { MaxAgeRule: LIFECYCLE_RULE('MaxAgeInDays'), MaxCountRule: LIFECYCLE_RULE('MaxCount') },
    },
  },
  version: {
    ApplicationName: 'leaf',
    Description: 'leaf',
    Process: 'leaf',
    SourceBundle: { S3Bucket: 'leaf', S3Key: 'leaf' },
    BuildConfiguration: BUILD,
    ImageConfiguration: {
      Source: { Uri: 'leaf' },
      Build: {
        Type: 'leaf', DockerfileLocation: 'leaf', Buildpack: 'leaf', Architecture: 'leaf',
        CodeBuildServiceRole: 'leaf', ComputeType: 'leaf', TimeoutInMinutes: 'leaf',
      },
    },
  },
  template: {
    ApplicationName: 'leaf',
    Description: 'leaf',
    EnvironmentId: 'leaf',
    OptionSettings: 'options',
    PlatformArn: 'leaf',
    SolutionStackName: 'leaf',
    SourceConfiguration: { ApplicationName: 'leaf', TemplateName: 'leaf' },
    TemplateName: 'leaf',
  },
  environment: {
    ApplicationName: 'leaf',
    CNAMEPrefix: 'leaf',
    Description: 'leaf',
    EnvironmentName: 'leaf',
    OperationsRole: 'leaf',
    OptionSettings: 'options',
    PlatformArn: 'leaf',
    SolutionStackName: 'leaf',
    Tags: 'tags',
    TemplateName: 'leaf',
    Tier: { Name: 'leaf', Type: 'leaf', Version: 'leaf' },
    VersionLabel: 'leaf',
  },
};
/** 真偽値・数値の項目（それ以外の葉は文字列）。 */
const BOOL_LEAVES = new Set(['DeleteSourceFromS3', 'Enabled', 'Process']);
const INT_LEAVES = new Set(['MaxAgeInDays', 'MaxCount', 'TimeoutInMinutes']);

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** CloudFormation が付ける名前（書かれていなければ）。呼び出しのたびに call() が英数字を振り直す。 */
export function nameOf(id: string, kind: Kind, props: Record<string, any>): string {
  const f = NAME_FIELD[kind];
  if (f !== undefined && typeof props[f] === 'string') return props[f];
  return `cdkpf-${id.toLowerCase().replace(/[^a-z0-9]/g, '')}-gen`;
}

function refValue(resources: Record<string, any>, id: string, attr?: string): string {
  if (attr === undefined && PSEUDO[id] !== undefined) return PSEUDO[id];
  const r = resources[id];
  const kind = KIND_OF[r?.Type];
  if (!kind) throw new MapperError(`reference to ${id} (${r?.Type ?? 'not in template'}) is not supported`);
  if (attr !== undefined) throw new MapperError(`Fn::GetAtt ${id}.${attr} is not supported`);
  return nameOf(id, kind, isObj(r.Properties) ? r.Properties : {});
}

export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') return refValue(resources, String(v.Ref));
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const a = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(a) ? a : String(a).split('.');
    return refValue(resources, String(id), String(attr));
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    const s = v['Fn::Sub'];
    if (typeof s !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return s.replace(/\$\{([^}!]+)\}/g, (_m, name: string) => {
      const [id, attr] = name.split('.');
      return refValue(resources, id, attr);
    });
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string' || !Array.isArray(j[1])) throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = (resolveValue(j[1], resources, where) as unknown[]).map((x) => {
      if (typeof x !== 'string' && typeof x !== 'number') throw new MapperError(`${where}: Fn::Join of a non-string`);
      return String(x);
    });
    return parts.join(j[0]);
  }
  if (keys.some((k) => k === 'Ref' || k.startsWith('Fn::'))) throw new MapperError(`${where}: unsupported intrinsic ${keys.join(',')}`);
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) out[k] = resolveValue(x, resources, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- mapper

function leaf(k: string, v: unknown, where: string): unknown {
  if (BOOL_LEAVES.has(k)) {
    if (typeof v === 'boolean') return v;
    if (v === 'true' || v === 'false') return v === 'true';
    throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
  }
  if (INT_LEAVES.has(k)) {
    if (typeof v === 'number' && Number.isInteger(v)) return v;
    if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
    throw new MapperError(`${where}: not an integer: ${JSON.stringify(v)}`);
  }
  if (typeof v === 'string') return v;
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

/** OptionSettings の 1 項目。Value は文字列の項目（数値・真偽値は CloudFormation と同じく文字列にする）。 */
export function mapOption(o: unknown, where: string): Record<string, string> {
  if (!isObj(o)) throw new MapperError(`${where}: not an object`);
  const allowed = ['Namespace', 'OptionName', 'ResourceName', 'Value'];
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
  const out: Record<string, string> = {};
  for (const k of allowed) {
    const v = o[k];
    if (v === undefined) continue;
    if (typeof v === 'string') out[k] = v;
    else if (k === 'Value' && (typeof v === 'number' || typeof v === 'boolean')) out[k] = String(v);
    else throw new MapperError(`${where}.${k}: not a string: ${JSON.stringify(v)}`);
  }
  return out;
}

function mapFields(v: unknown, fields: Fields, where: string): Record<string, unknown> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  const unknown = Object.keys(v).filter((k) => !(k in fields));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) {
    const f = fields[k];
    const w = `${where}.${k}`;
    if (f === 'leaf') out[k] = leaf(k, x, w);
    else if (f === 'options') {
      if (!Array.isArray(x)) throw new MapperError(`${w}: not a list`);
      out[k] = x.map((o, i) => mapOption(o, `${w}[${i}]`));
    } else if (f === 'tags') {
      if (!Array.isArray(x)) throw new MapperError(`${w}: not a list`);
      out[k] = x.map((t, i) => mapFields(t, { Key: 'leaf', Value: 'leaf' }, `${w}[${i}]`));
    } else out[k] = mapFields(x, f, w);
  }
  return out;
}

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  /** Create* の入力。名前は nameOf の名前（call() が振り直す）。 */
  readonly input: Record<string, unknown>;
}

export interface EbApiInput {
  /** テンプレートが定義していないのに参照するアプリケーション名（勘定科目の状態として先に作る）。 */
  readonly externalApplications: string[];
  /** 作る順（アプリケーション -> バージョン -> 設定テンプレート -> 環境、同じ種類の中は参照の順）。 */
  readonly calls: ResourceCall[];
}

/** ap-northeast-1 などのプラットフォーム ARN を us-east-1 に（版は call() がエミュレータのカタログに合わせる）。 */
export function platformToRegion(arn: string): string {
  return arn.replace(/^arn:aws:elasticbeanstalk:[a-z0-9-]+::platform\//, `arn:aws:elasticbeanstalk:${REGION}::platform/`);
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (!kind) throw new MapperError(`unsupported resource type ${type}`);
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const resolved = resolveValue(p, resources, logicalId);
  const input = mapFields(resolved, CFN_FIELDS[kind], logicalId);
  input[API_NAME[kind]] = nameOf(logicalId, kind, p);
  if (typeof input.PlatformArn === 'string') input.PlatformArn = platformToRegion(input.PlatformArn);
  if (kind !== 'application' && input.ApplicationName === undefined) throw new MapperError(`${logicalId}: ApplicationName is required`);
  return { logicalId, kind, input };
}

/** 同じ種類の中で、テンプレート内の参照（Ref / DependsOn）の順に並べる。 */
function refsOf(v: unknown, out: Set<string>): Set<string> {
  if (Array.isArray(v)) v.forEach((x) => refsOf(x, out));
  else if (isObj(v)) {
    for (const [k, x] of Object.entries(v)) {
      if (k === 'Ref' && typeof x === 'string') out.add(x);
      else if (k === 'Fn::Sub' && typeof x === 'string') for (const m of x.matchAll(/\$\{([^}.!]+)/g)) out.add(m[1]);
      else refsOf(x, out);
    }
  }
  return out;
}

export function toApiInput(template: any): EbApiInput {
  const resources: Record<string, any> = template?.Resources ?? {};
  const other = Object.keys(resources).filter((id) => KIND_OF[resources[id]?.Type] === undefined);
  if (other.length) throw new MapperError(`unsupported resources: ${other.map((id) => `${id} (${resources[id]?.Type})`).join(', ')}`);
  const calls: ResourceCall[] = [];
  for (const kind of ORDER) {
    const ids = Object.keys(resources).sort().filter((id) => KIND_OF[resources[id]?.Type] === kind);
    const done = new Set<string>();
    const visit = (id: string, stack: string[]) => {
      if (done.has(id)) return;
      if (stack.includes(id)) throw new MapperError(`reference cycle at ${id}`);
      const r = resources[id];
      const deps = [...refsOf(r.Properties, new Set()), ...[r.DependsOn ?? []].flat()].filter((d) => ids.includes(d));
      for (const d of deps) visit(d, [...stack, id]);
      if (r.Condition !== undefined) throw new MapperError(`${id}: Condition is not supported`);
      calls.push(mapResource(r.Type, r.Properties, id, resources));
      done.add(id);
    };
    for (const id of ids) visit(id, []);
  }
  if (!calls.length) throw new MapperError('no Elastic Beanstalk resource in the template');
  const defined = new Set(calls.filter((c) => c.kind === 'application').map((c) => String(c.input.ApplicationName)));
  const external = [...new Set(calls.filter((c) => c.kind !== 'application').map((c) => String(c.input.ApplicationName)))]
    .filter((n) => !defined.has(n)).sort();
  return { externalApplications: external, calls };
}

// ---------------------------------------------------------------- names and platforms (per call)

/** 英数字だけを振り直す（長さとハイフンなどの記号は保つ）。 */
export function rerandomize(name: string): string {
  const bytes = randomBytes(name.length);
  const abc = 'abcdefghijklmnopqrstuvwxyz';
  return name.replace(/[A-Za-z0-9]/g, (ch, i: number) => {
    const b = bytes[i];
    if (/[0-9]/.test(ch)) return String(b % 10);
    const c = abc[b % 26];
    return ch === ch.toUpperCase() ? c.toUpperCase() : c;
  });
}

export interface Catalog {
  readonly platformArns: readonly string[];
  readonly solutionStacks: readonly string[];
}

const versionKey = (v: string): number[] => v.split('.').map((x) => Number(x) || 0);
const newer = (a: string, b: string): number => {
  const x = versionKey(a);
  const y = versionKey(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0);
  return 0;
};

/** 同じプラットフォーム名でエミュレータが持ついちばん新しい版。無ければ書かれたまま。 */
export function localizePlatform(arn: string, catalog: Catalog): string {
  if (catalog.platformArns.includes(arn)) return arn;
  const m = /^(arn:aws:elasticbeanstalk:[a-z0-9-]+::platform\/.+)\/([0-9.]+)$/.exec(arn);
  if (!m) return arn;
  const same = catalog.platformArns.filter((a) => a.startsWith(`${m[1]}/`) && /^[0-9.]+$/.test(a.slice(m[1].length + 1)));
  if (!same.length) return arn;
  return same.sort((a, b) => newer(b.slice(m[1].length + 1), a.slice(m[1].length + 1)))[0];
}

/** "64bit Amazon Linux 2023 v6.11.9 running Node.js 22" -> 同じ OS と同じランタイムでいちばん新しい版。 */
export function localizeStack(name: string, catalog: Catalog): string {
  if (catalog.solutionStacks.includes(name)) return name;
  const m = /^(.+) v([0-9.]+) (running .+)$/.exec(name);
  if (!m) return name;
  const same = catalog.solutionStacks
    .map((s) => /^(.+) v([0-9.]+) (running .+)$/.exec(s))
    .filter((x): x is RegExpExecArray => x !== null && x[1] === m[1] && x[3] === m[3]);
  if (!same.length) return name;
  return same.sort((a, b) => newer(b[2], a[2]))[0][0];
}

/** 名前の振り直しとプラットフォームの置き換え（呼び出しごと）。往復の比較もこの入力でする。 */
export function localize(api: EbApiInput, catalog: Catalog, rename: (n: string) => string = rerandomize): EbApiInput {
  const names: Record<Kind, Map<string, string>> = {
    application: new Map(), version: new Map(), template: new Map(), environment: new Map(),
  };
  const nameFor = (kind: Kind, n: string): string => {
    let x = names[kind].get(n);
    if (x === undefined) { x = rename(n); names[kind].set(n, x); }
    return x;
  };
  const calls = api.calls.map((c) => {
    const i = clone(c.input);
    i.ApplicationName = nameFor('application', String(i.ApplicationName));
    if (c.kind !== 'application') i[API_NAME[c.kind]] = nameFor(c.kind, String(i[API_NAME[c.kind]]));
    if (c.kind === 'environment') {
      if (typeof i.TemplateName === 'string') i.TemplateName = nameFor('template', i.TemplateName);
      if (typeof i.VersionLabel === 'string') i.VersionLabel = nameFor('version', i.VersionLabel);
    }
    if (c.kind === 'template' && isObj(i.SourceConfiguration)) {
      const sc = i.SourceConfiguration;
      if (typeof sc.ApplicationName === 'string') sc.ApplicationName = nameFor('application', sc.ApplicationName);
      if (typeof sc.TemplateName === 'string') sc.TemplateName = nameFor('template', sc.TemplateName);
    }
    if (typeof i.PlatformArn === 'string') i.PlatformArn = localizePlatform(i.PlatformArn, catalog);
    if (typeof i.SolutionStackName === 'string') i.SolutionStackName = localizeStack(i.SolutionStackName, catalog);
    return { ...c, input: i };
  });
  return { externalApplications: api.externalApplications.map((n) => nameFor('application', n)), calls };
}

// ---------------------------------------------------------------- emulator call

interface Clients { eb: ElasticBeanstalkClient; s3: S3Client; catalog?: Catalog }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const eb = new ElasticBeanstalkClient(clientConfig(conn));
    localOnly(eb, host);
    const s3 = new S3Client({ ...clientConfig(conn), forcePathStyle: true });
    localOnly(s3, host);
    c = { eb, s3 };
    clientCache.set(conn, c);
  }
  return c;
}

async function catalogOf(c: Clients): Promise<Catalog> {
  if (c.catalog) return c.catalog;
  const arns: string[] = [];
  let token: string | undefined;
  do {
    const r = await c.eb.send(new ListPlatformVersionsCommand({ MaxRecords: 100, NextToken: token }));
    for (const p of r.PlatformSummaryList ?? []) if (p.PlatformArn) arns.push(p.PlatformArn);
    token = r.NextToken;
  } while (token);
  const stacks = (await c.eb.send(new ListAvailableSolutionStacksCommand({}))).SolutionStacks ?? [];
  c.catalog = { platformArns: arns, solutionStacks: stacks };
  return c.catalog;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const ignore = () => undefined;

/** 1 ファイルだけの zip（中身は index.js）。 */
function tinyZip(): Buffer {
  // 空ファイル 1 つの zip（stored）。CRC は空データの 0。
  const name = Buffer.from('index.js');
  const local = Buffer.alloc(30); local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(name.length, 26);
  const central = Buffer.alloc(46); central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6);
  central.writeUInt16LE(name.length, 28);
  const end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(1, 8); end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length + name.length, 12); end.writeUInt32LE(local.length + name.length, 16);
  return Buffer.concat([local, name, central, name, end]);
}

async function waitEnvironment(c: Clients, app: string, env: string): Promise<{ status: string; health?: string }> {
  for (let i = 0; i < 90; i++) {
    const e = (await c.eb.send(new DescribeEnvironmentsCommand({ ApplicationName: app, EnvironmentNames: [env] }))).Environments?.[0];
    const status = String(e?.Status ?? 'missing');
    if (status !== 'Launching') return { status, health: e?.Health };
    await sleep(1000);
  }
  return { status: 'Launching' };
}

async function create(c: Clients, call: ResourceCall): Promise<EmulatorOutcome | undefined> {
  const i = call.input as any;
  if (call.kind === 'application') await c.eb.send(new CreateApplicationCommand(i));
  else if (call.kind === 'version') {
    const sb = i.SourceBundle;
    if (isObj(sb) && typeof sb.S3Bucket === 'string' && typeof sb.S3Key === 'string') {
      await c.s3.send(new CreateBucketCommand({ Bucket: sb.S3Bucket })).catch(ignore);
      await c.s3.send(new PutObjectCommand({ Bucket: sb.S3Bucket, Key: sb.S3Key, Body: tinyZip() })).catch(ignore);
    }
    await c.eb.send(new CreateApplicationVersionCommand(i));
  } else if (call.kind === 'template') await c.eb.send(new CreateConfigurationTemplateCommand(i));
  else {
    await c.eb.send(new CreateEnvironmentCommand(i));
    const w = await waitEnvironment(c, i.ApplicationName, i.EnvironmentName);
    if (w.status === 'Launching') return { outcome: 'inconclusive', stage: 'wait-environment', errorMessage: `${call.logicalId}: still Launching` };
    if (w.status !== 'Ready') return { outcome: 'rejected', errorCode: `Environment${w.status}`, errorMessage: `${call.logicalId}: environment ${w.status} (health ${w.health})` };
  }
  return undefined;
}

/**
 * 返ってきた OptionSettings から、送った項目を Namespace と OptionName で拾う（ResourceName は送ったときだけ見る。
 * サービスは aws:autoscaling:asg などに AWSEBAutoScalingGroup を自分で付けて返す、実測）。
 */
export function optionsView(sent: Record<string, string>[], got: any[]): Record<string, string>[] {
  return sent.map((s) => {
    const g = got.find((x) => x.Namespace === s.Namespace && x.OptionName === s.OptionName
      && (s.ResourceName === undefined || x.ResourceName === s.ResourceName));
    return g ? { ...g } : {};
  });
}

/** 往復比較用: 読み戻しに無い項目（環境に渡すだけの TemplateName / VersionLabel、書き込み専用の項目）を外す。 */
export function roundTripView(call: ResourceCall): Record<string, unknown> {
  const v = clone(call.input);
  if (call.kind === 'template') { delete v.EnvironmentId; delete v.SourceConfiguration; }
  if (call.kind === 'version') { delete v.Process; delete v.BuildConfiguration; delete v.ImageConfiguration; }
  if (call.kind === 'environment') { delete v.TemplateName; delete v.OptionSettings; delete v.Tags; delete v.OperationsRole; }
  return v;
}

async function readBack(c: Clients, call: ResourceCall): Promise<string[]> {
  const i = call.input as any;
  const at = `${call.logicalId}.`;
  if (call.kind === 'application') {
    const got = (await c.eb.send(new DescribeApplicationsCommand({ ApplicationNames: [i.ApplicationName] }))).Applications?.[0] ?? {};
    return subsetMismatches(canonicalJson(roundTripView(call)), canonicalJson(got), at);
  }
  if (call.kind === 'version') {
    const got = (await c.eb.send(new DescribeApplicationVersionsCommand({ ApplicationName: i.ApplicationName, VersionLabels: [i.VersionLabel] })))
      .ApplicationVersions?.[0] ?? {};
    return subsetMismatches(canonicalJson(roundTripView(call)), canonicalJson(got), at);
  }
  const settings = (await c.eb.send(new DescribeConfigurationSettingsCommand(call.kind === 'template'
    ? { ApplicationName: i.ApplicationName, TemplateName: i.TemplateName }
    : { ApplicationName: i.ApplicationName, EnvironmentName: i.EnvironmentName }))).ConfigurationSettings?.[0] ?? {};
  const out: string[] = [];
  if (Array.isArray(i.OptionSettings)) {
    out.push(...subsetMismatches(canonicalJson(i.OptionSettings), canonicalJson(optionsView(i.OptionSettings, settings.OptionSettings ?? [])), `${at}OptionSettings`));
  }
  if (call.kind === 'template') {
    const v = roundTripView(call);
    delete v.OptionSettings;
    out.push(...subsetMismatches(canonicalJson(v), canonicalJson(settings), at));
    return out;
  }
  const env = (await c.eb.send(new DescribeEnvironmentsCommand({ ApplicationName: i.ApplicationName, EnvironmentNames: [i.EnvironmentName] })))
    .Environments?.[0] ?? {};
  const v = roundTripView(call);
  if (isObj(v.Tier)) delete (v.Tier as any).Version;
  out.push(...subsetMismatches(canonicalJson(v), canonicalJson(env), at));
  if (Array.isArray(i.Tags) && env.EnvironmentArn) {
    const tags = (await c.eb.send(new ListTagsForResourceCommand({ ResourceArn: env.EnvironmentArn }))).ResourceTags ?? [];
    for (const t of i.Tags) if (!tags.some((x) => x.Key === t.Key && x.Value === t.Value)) out.push(`${at}Tags: ${t.Key} missing`);
  }
  return out;
}

/**
 * エミュレータのアプリケーションは勘定科目あたり 75 まで（TooManyApplicationsException）で、DeleteApplication は非同期
 * （消えるまで数秒、削除中も数に入る。2026-12-16 に 1.0.1111 で実測）。数が 50 を超えていたら、消え終わるまで待つ。
 */
async function roomForApplications(c: Clients): Promise<void> {
  for (let i = 0; i < 60; i++) {
    const n = (await c.eb.send(new DescribeApplicationsCommand({}))).Applications?.length ?? 0;
    if (n <= (i === 0 ? 50 : 10)) return;
    await sleep(1000);
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let raw: EbApiInput;
  try {
    raw = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = clients(conn);
  let api: EbApiInput;
  try {
    api = localize(raw, await catalogOf(c));
  } catch (e) {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage: 'catalog', errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e) };
  }
  const apps = new Set<string>();
  try {
    await roomForApplications(c);
  } catch (e) {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage: 'describe-applications', errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e) };
  }
  try {
    for (const name of api.externalApplications) {
      try {
        await c.eb.send(new CreateApplicationCommand({ ApplicationName: name }));
        apps.add(name);
      } catch (e) {
        const se = serviceError(e);
        return { outcome: 'inconclusive', stage: 'create-external-application', errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e) };
      }
    }
    for (const k of api.calls) {
      let r: EmulatorOutcome | undefined;
      try {
        r = await create(c, k);
        if (k.kind === 'application') apps.add(String(k.input.ApplicationName));
      } catch (e) {
        const se = serviceError(e);
        if (!se) return { outcome: 'inconclusive', stage: `create-${k.kind}`, errorMessage: String((e as Error)?.message ?? e) };
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: `${k.logicalId}: ${se.message}` };
      }
      if (r) return r;
    }
    const mismatches: string[] = [];
    for (const k of api.calls) {
      try {
        mismatches.push(...await readBack(c, k));
      } catch (e) {
        const se = serviceError(e);
        return { outcome: 'inconclusive', stage: `get-${k.kind}`, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e) };
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const a of apps) await c.eb.send(new DeleteApplicationCommand({ ApplicationName: a, TerminateEnvByForce: true })).catch(ignore);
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

/** OptionSettings の Value の値域の代表（数値・真偽値・ISO 8601 期間・その他の文字列）。 */
export function valueSamples(v: string): string[] {
  const out = new Set<string>();
  if (/^-?\d+$/.test(v)) {
    const n = Number(v);
    for (const x of [n - 1, n + 1, 0, -1, n * 2, Math.floor(n / 2), 1, n * 10, 65536, 2147483648]) out.add(String(x));
    out.add(`${n}.5`);
    out.add('abc');
  } else if (/^-?\d+\.\d+$/.test(v)) {
    const n = Number(v);
    for (const x of [n - 0.001, n + 0.001, 0, -1, n * 2, n * 10]) out.add(String(Number(x.toFixed(4))));
    out.add('abc');
  } else if (/^(true|false)$/i.test(v)) {
    for (const x of ['true', 'false', 'TRUE', 'False', 'yes', '1', '']) out.add(x);
  } else if (/^P(T?\d)/.test(v)) {
    for (const x of ['PT0S', 'PT1S', 'PT4M59S', 'PT5M', 'PT1H', 'PT1H1S', 'PT2H', 'P1D', 'PT10M', 'PT', '30M']) out.add(x);
  } else {
    for (const x of ['', v.toLowerCase(), v.toUpperCase(), 'PF_OTHER_VALUE', `${v},${v}`]) out.add(x);
  }
  out.delete(v);
  return [...out];
}

function numberSamples(v: number): number[] {
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, 1, v * 10, 2147483647])].filter((x) => x !== v);
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = String(at[at.length - 1]);
    const inOption = at[0] === 'OptionSettings';
    if (inOption && key === 'Value' && typeof v === 'string') {
      for (const s of valueSamples(v)) yield ['option-value', setAt(base, at, s)];
    } else if (inOption && key === 'Value' && (typeof v === 'number' || typeof v === 'boolean')) {
      for (const s of valueSamples(String(v))) yield ['option-value', setAt(base, at, s)];
    } else if (inOption && key === 'Namespace') {
      yield ['option-namespace', setAt(base, at, 'aws:cdkpf:unknown')];
    } else if (inOption && key === 'OptionName') {
      yield ['option-name', setAt(base, at, `${String(v).toLowerCase()}`)];
    } else if (typeof v === 'number') {
      for (const n of numberSamples(v)) yield ['number', setAt(base, at, n)];
    } else if (typeof v === 'boolean') {
      yield ['boolean', setAt(base, at, !v)];
    }
  }
}

function* gOptions(base: P): Gen {
  const os = Array.isArray(base.OptionSettings) ? base.OptionSettings : undefined;
  if (!os) return;
  if (os.length) {
    yield ['duplication', setAt(base, ['OptionSettings'], [...os, os[0]])];
    for (const [i, o] of os.entries()) {
      if (!isObj(o)) continue;
      if (o.ResourceName === undefined) yield ['resource-name', setAt(base, ['OptionSettings', i, 'ResourceName'], 'AWSEBAutoScalingGroup')];
      if (o.Value !== undefined) yield ['option-value', deleteAt(base, ['OptionSettings', i, 'Value'])];
    }
  }
  yield ['empty-options', setAt(base, ['OptionSettings'], [])];
}

const WINDOWS = 'arn:aws:elasticbeanstalk:ap-northeast-1::platform/IIS 10.0 running on 64bit Windows Server Core 2025/2.23.6';
const LINUX = 'arn:aws:elasticbeanstalk:ap-northeast-1::platform/Node.js 22 running on 64bit Amazon Linux 2023/6.11.9';
const STACK = '64bit Amazon Linux 2023 v6.11.9 running Node.js 22';

/** プラットフォームの入れ替えと、プラットフォームの指定の足し引き（設定テンプレートと環境）。 */
function* gPlatform(kind: Kind, base: P): Gen {
  if (kind !== 'template' && kind !== 'environment') return;
  if (typeof base.PlatformArn === 'string') {
    yield ['platform', setAt(base, ['PlatformArn'], base.PlatformArn.includes('Windows') ? LINUX : WINDOWS)];
    yield ['platform-stack', setAt(base, ['SolutionStackName'], STACK)];
    const w = deleteAt(base, ['PlatformArn']);
    yield ['platform-stack', setAt(w, ['SolutionStackName'], STACK)];
  } else if (typeof base.SolutionStackName === 'string') {
    yield ['platform-stack', setAt(base, ['PlatformArn'], LINUX)];
  } else {
    yield ['platform-stack', setAt(base, ['PlatformArn'], LINUX)];
    yield ['platform-stack', setAt(base, ['SolutionStackName'], STACK)];
  }
}

/** アプリケーションのライフサイクル設定の組み合わせ。 */
function* gLifecycle(kind: Kind, base: P): Gen {
  if (kind !== 'application') return;
  const role = isObj(base.ResourceLifecycleConfig) ? base.ResourceLifecycleConfig.ServiceRole : undefined;
  const sr = role ?? { 'Fn::Sub': 'arn:aws:iam::${AWS::AccountId}:role/cdkpf-eb-service-role' };
  const rules: P[] = [
    { MaxCountRule: { Enabled: true, MaxCount: 1 } }, { MaxCountRule: { Enabled: true, MaxCount: 0 } },
    { MaxCountRule: { Enabled: true } }, { MaxCountRule: { Enabled: false, MaxCount: 0 } },
    { MaxAgeRule: { Enabled: true, MaxAgeInDays: 1 } }, { MaxAgeRule: { Enabled: true, MaxAgeInDays: 0 } },
    { MaxAgeRule: { Enabled: true } }, { MaxAgeRule: { Enabled: false } },
    { MaxAgeRule: { Enabled: true, MaxAgeInDays: 1 }, MaxCountRule: { Enabled: true, MaxCount: 1 } },
    { MaxAgeRule: { Enabled: true, MaxAgeInDays: 1 }, MaxCountRule: { Enabled: false, MaxCount: 1 } },
    {},
  ];
  for (const r of rules) {
    yield ['lifecycle', setAt(base, ['ResourceLifecycleConfig'], { ServiceRole: sr, VersionLifecycleConfig: r })];
    yield ['lifecycle', setAt(base, ['ResourceLifecycleConfig'], { VersionLifecycleConfig: r })];
  }
  yield ['lifecycle', setAt(base, ['ResourceLifecycleConfig'], { ServiceRole: sr })];
  yield ['lifecycle', setAt(base, ['ResourceLifecycleConfig'], { ServiceRole: 'not-an-arn', VersionLifecycleConfig: rules[0] })];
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

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const elasticbeanstalk: ApiFamily = {
  name: 'elasticbeanstalk',
  resourceTypes: Object.keys(KIND_OF),
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-elasticbeanstalk-')).sort(),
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
    // fail にだけある同じ種類のリソースを、pass の同じ種類のリソースの中身として 1 つずつ
    for (const [fid, fr] of Object.entries<any>(fail?.Resources ?? {})) {
      if (pass.Resources[fid] !== undefined || KIND_OF[fr?.Type] === undefined) continue;
      const host = ids.find((id) => pass.Resources[id].Type === fr.Type);
      if (host) yield ['fail-resource', withProps(pass, host, propsAt(fail, fid))];
    }
    for (const id of ids) {
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const g of [gOmission, gValues, gOptions]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
      for (const g of [gPlatform, gLifecycle]) for (const [k, p] of g(kind, base)) yield [k, withProps(pass, id, p)];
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
