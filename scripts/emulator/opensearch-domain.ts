/**
 * emulator-sweep の OpenSearch Service ドメイン ファミリー（AWS::OpenSearchService::Domain）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのドメインを論理 ID 順に 1 つずつ `CreateDomain` で作り、`DescribeDomain`
 * （タグは `ListTags`）で往復を確かめ、`DeleteDomain` で消す。エミュレータ 1.0.1111 の CreateDomain は同期の検証
 * （ゾーン数とデータノード数、専用マスター、EBS、FGAC の前提など）を本物と同じ文面で返し、ドメインは
 * Processing のまま作られる。CloudFormation が待つ構築の完了は待たない（拒否は作成の呼び出しで決まる）。
 *
 * プロパティは SDK のモデル（@aws-sdk/client-opensearch の CreateDomainRequest$ スキーマ）をたどって写す。
 * CloudFormation と API の名前は同じ PascalCase で、違うのは `Tags` -> `TagList` だけ。`AccessPolicies` は
 * CloudFormation ではオブジェクト、API では JSON 文字列なので直列化する。CloudFormation にしか無い
 * `SkipShardMigrationWait` / `AcceptedWarnings`（更新のふるまいだけを決める）は落とす。それ以外でモデルに無い項目
 * （読み取り専用の `AnonymousAuthDisableDate` など）は MapperError。
 * CloudFormation のレジストリスキーマ（aws-opensearchservice-domain.json）と SDK のモデル（client-opensearch
 * 3.1188.0）を 2026-12-10 に突き合わせて確かめた。
 *
 * エミュレータは参照先が在るかを見る（2026-12-10 に実測）: KMS キー（`Error in Accessing KmsKeyID ... does not exist`）、
 * ロググループ（`The specified CloudWatch Logs log group doesn't exist.`）とその resource policy
 * （`does not grant sufficient permissions for Amazon OpenSearch Service to create a log stream`）、Cognito ユーザープール
 * （`User pool ... does not exist.`、ドメインが無ければ `Domain needs to be specified for user pool`）、ACM 証明書
 * （`ACM Certificate ... not found in your account.`）。ID プール、IAM ロール、サブネット、セキュリティグループは見ない。
 * そこで、テンプレートが自分のアカウント・us-east-1 のものとして名指しする（テンプレートの外にある、アカウントの状態）
 * KMS キー・ユーザープール・証明書（ベンチの `{{resolve:ssm:/cdkpf/fixtures/acm/...}}` も）は接続ごとに 1 度だけ作った
 * ものに置き換え、ロググループはその名前で作り、`es.amazonaws.com` に書き込みを許す resource policy を 1 度だけ置く。
 * 別のリージョン・別のアカウントの ARN はそのまま送る（それを見るルールがある）。
 *
 * 参照: Ref（擬似パラメータ）/ Fn::Sub / Fn::Join。AWS::AccountId はエミュレータのアカウント（000000000000）。
 * ドメイン以外のリソースはマッパーエラー（ルールのテンプレートはドメインだけで、境界の両端を 2 つのドメインで持つものがある）。
 * 変異はそのうち論理 ID 順で最初のドメインにだけ掛ける。
 */
import { execFileSync } from 'child_process';
import { randomBytes } from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import { ACMClient, ImportCertificateCommand } from '@aws-sdk/client-acm';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CloudWatchLogsClient, CreateLogGroupCommand, PutResourcePolicyCommand } from '@aws-sdk/client-cloudwatch-logs';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CognitoIdentityProviderClient, CreateUserPoolCommand, CreateUserPoolDomainCommand } from '@aws-sdk/client-cognito-identity-provider';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateKeyCommand, KMSClient } from '@aws-sdk/client-kms';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as osSdk from '@aws-sdk/client-opensearch';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateDomainCommand, DeleteDomainCommand, DescribeDomainCommand, ListTagsCommand, OpenSearchClient } from '@aws-sdk/client-opensearch';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

export const DOMAIN = 'AWS::OpenSearchService::Domain';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
/** CloudFormation が生成する名前の代わり（API 入力は決定的に、call で乱数に替える）。 */
export const NAME_TOKEN = 'cdkpf-generated-name';

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

/** 値の中の組み込み関数を解決する（擬似パラメータだけ。ほかのリソースは無い）。 */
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

// ---------------------------------------------------------------- SDK-schema-driven mapping

/** CloudFormation と API で名前が違う項目（SDK の構造体名 -> CloudFormation の名前 -> API の名前）。 */
export const RENAMES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  CreateDomainRequest: { Tags: 'TagList' },
};

/** CloudFormation にしか無い項目（更新のふるまいだけを決め、CreateDomain に対応する項目が無い）。 */
export const CFN_ONLY: Readonly<Record<string, readonly string[]>> = {
  CreateDomainRequest: ['SkipShardMigrationWait', 'AcceptedWarnings'],
};

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

/** map のキーは写さない（AdvancedOptions、LogPublishingOptions のキーはユーザーの値）。 */
function mapValues(v: unknown, elem: any, where: string): Record<string, unknown> {
  if (!isObj(v)) throw new MapperError(`${where}: not a map`);
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, elem, `${where}.${k}`)]));
}

/** CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s & 128) return mapValues(v, s & ~128, where);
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
    if (s === 4) {
      if (typeof v === 'string' && !Number.isNaN(Date.parse(v))) return new Date(v);
      throw new MapperError(`${where}: not a timestamp: ${JSON.stringify(v)}`);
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
      if (i < 0 || !/^[A-Z]/.test(k) || (renames[k] === undefined && Object.values(renames).includes(api))) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      if (api in out) throw new MapperError(`${where}: ${k} given twice`);
      // CloudFormation の AccessPolicies は JSON オブジェクト、API は文字列（CloudFormation が直列化して送る）
      const value = s[2] === 'CreateDomainRequest' && k === 'AccessPolicies' && isObj(x) ? JSON.stringify(x) : x;
      out[api] = toShape(value, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) return mapValues(v, s[5], where);
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SCHEMA = (osSdk as any)['CreateDomainRequest$'];

// ---------------------------------------------------------------- mapper

export interface DomainCall { readonly logicalId: string; readonly input: Record<string, unknown> }
/** テンプレートのドメイン（論理 ID 順。境界の両端を 2 つのドメインで持つ pass テンプレートがある）。 */
export interface DomainApiInput { readonly domains: DomainCall[] }

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy', 'UpdatePolicy'];

export function mapDomain(props: unknown, logicalId = 'Main'): Record<string, unknown> {
  const p = props === undefined ? {} : props;
  if (!isObj(p)) throw new MapperError(`${logicalId}.Properties: not an object`);
  const input = toShape(resolveValue(p, `${logicalId}.Properties`), SCHEMA, `${logicalId}.Properties`) as Record<string, unknown>;
  // DomainName は API では必須。CloudFormation は書かれていなければ生成する
  if (input.DomainName === undefined) input.DomainName = NAME_TOKEN;
  return input;
}

export function toApiInput(template: any): DomainApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const ids = Object.keys(template.Resources).sort();
  const domains: DomainCall[] = [];
  for (const id of ids) {
    const r = template.Resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    if (r.Type !== DOMAIN) throw new MapperError(`${id}: resource type ${String(r.Type)} is not mapped`);
    domains.push({ logicalId: id, input: mapDomain(r.Properties, id) });
  }
  if (!domains.length) throw new MapperError(`no ${DOMAIN}`);
  const names = domains.map((d) => d.input.DomainName).filter((n) => n !== NAME_TOKEN);
  if (new Set(names).size !== names.length) throw new MapperError('two domains with the same DomainName');
  return { domains };
}

// ---------------------------------------------------------------- account state (once per connection)

interface Clients { os: OpenSearchClient; kms: KMSClient; idp: CognitoIdentityProviderClient; logs: CloudWatchLogsClient; acm: ACMClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const cfg = clientConfig(conn);
    const host = new URL(conn.endpoint).hostname;
    c = { os: new OpenSearchClient(cfg), kms: new KMSClient(cfg), idp: new CognitoIdentityProviderClient(cfg), logs: new CloudWatchLogsClient(cfg), acm: new ACMClient(cfg) };
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}

interface Shared { kmsKeyArn: string; userPoolId: string; certArn: string; logGroups: Set<string> }
const shared = new WeakMap<EmulatorConnection, Promise<Shared>>();

/** 自己署名証明書（ベンチの wildcard 証明書 `*.appnao.com` に SAN を合わせる）。 */
function selfSigned(): { cert: Buffer; key: Buffer } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cdkpf-opensearch-cert-'));
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem'),
      '-days', '30', '-subj', '/CN=appnao.com', '-addext', 'subjectAltName=DNS:appnao.com,DNS:*.appnao.com,DNS:*.example.com'], { stdio: 'ignore' });
    return { cert: fs.readFileSync(path.join(dir, 'c.pem')), key: fs.readFileSync(path.join(dir, 'k.pem')) };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function setup(conn: EmulatorConnection): Promise<Shared> {
  let a = shared.get(conn);
  if (!a) {
    a = (async () => {
      const c = clients(conn);
      const hex = randomBytes(4).toString('hex');
      const kmsKeyArn = (await c.kms.send(new CreateKeyCommand({ Description: 'cdkpf emulator-sweep opensearch' }))).KeyMetadata!.Arn!;
      const userPoolId = (await c.idp.send(new CreateUserPoolCommand({ PoolName: `cdkpf-os-${hex}` }))).UserPool!.Id!;
      await c.idp.send(new CreateUserPoolDomainCommand({ UserPoolId: userPoolId, Domain: `cdkpf-os-${hex}` }));
      const pem = selfSigned();
      const certArn = (await c.acm.send(new ImportCertificateCommand({ Certificate: pem.cert, PrivateKey: pem.key }))).CertificateArn!;
      // OpenSearch がロググループに書けるように（AWS のドキュメントの手順どおり、アカウントの resource policy で許す）
      await c.logs.send(new PutResourcePolicyCommand({
        policyName: `cdkpf-opensearch-${hex}`,
        policyDocument: JSON.stringify({
          Version: '2012-10-17',
          Statement: [{ Effect: 'Allow', Principal: { Service: 'es.amazonaws.com' }, Action: ['logs:PutLogEvents', 'logs:CreateLogStream'], Resource: '*' }],
        }),
      }));
      return { kmsKeyArn, userPoolId, certArn, logGroups: new Set<string>() };
    })().catch((e) => { shared.delete(conn); throw e; });
    shared.set(conn, a);
  }
  return a;
}

const OWN_KMS_RE = new RegExp(`^(arn:aws:kms:${REGION}:${EMULATOR_ACCOUNT}:key/)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`);
const OWN_POOL_RE = new RegExp(`^${REGION}_[A-Za-z0-9]+$`);
const OWN_CERT_RE = new RegExp(`^arn:aws:acm:${REGION}:${EMULATOR_ACCOUNT}:certificate/`);
const BENCH_CERT_RE = /^\{\{resolve:ssm:\/cdkpf\/fixtures\/acm\/[^}]+\}\}$/;
const OWN_LOG_RE = new RegExp(`^arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:([^:*]+)(:\\*)?$`);

/** アカウントの状態を指す値を、エミュレータに作ったものに置き換える（送る入力だけ。canonical には残さない）。 */
export function substitute(input: Record<string, unknown>, sh: { kmsKeyArn: string; userPoolId: string; certArn: string }, name: string): Record<string, any> {
  const w: Record<string, any> = clone({ ...input, AutomatedSnapshotPauseOptions: undefined });
  if (input.AutomatedSnapshotPauseOptions !== undefined) w.AutomatedSnapshotPauseOptions = input.AutomatedSnapshotPauseOptions; // Date を残す
  if (w.DomainName === NAME_TOKEN) w.DomainName = name;
  const ear = w.EncryptionAtRestOptions;
  if (isObj(ear) && typeof ear.KmsKeyId === 'string' && OWN_KMS_RE.test(ear.KmsKeyId)) ear.KmsKeyId = sh.kmsKeyArn;
  const cog = w.CognitoOptions;
  if (isObj(cog) && typeof cog.UserPoolId === 'string' && OWN_POOL_RE.test(cog.UserPoolId)) cog.UserPoolId = sh.userPoolId;
  const dep = w.DomainEndpointOptions;
  if (isObj(dep) && typeof dep.CustomEndpointCertificateArn === 'string'
    && (OWN_CERT_RE.test(dep.CustomEndpointCertificateArn) || BENCH_CERT_RE.test(dep.CustomEndpointCertificateArn))) dep.CustomEndpointCertificateArn = sh.certArn;
  if (JSON.stringify(w).includes('{{resolve:')) throw new MapperError('a dynamic reference other than the bench certificate is not supported');
  return w;
}

/** 送る入力が名指しする自分のアカウントのロググループ名。 */
export function ownLogGroups(input: Record<string, unknown>): string[] {
  const out: string[] = [];
  const lpo = input.LogPublishingOptions;
  if (isObj(lpo)) {
    for (const o of Object.values(lpo)) {
      const m = isObj(o) && typeof o.CloudWatchLogsLogGroupArn === 'string' ? OWN_LOG_RE.exec(o.CloudWatchLogsLogGroupArn) : null;
      if (m) out.push(m[1]);
    }
  }
  return out;
}

// ---------------------------------------------------------------- emulator call

/**
 * 往復比較用: 書き込み専用の項目（CloudFormation の writeOnlyProperties: マスターユーザー、SAML のマスターユーザー /
 * バックエンドロール、JWT の公開鍵）は Describe に戻らないので外し、AccessPolicies は JSON として比べ、
 * タグは ListTags で別に比べる。
 */
export function roundTripView(sent: Record<string, any>): Record<string, any> {
  const w = clone(sent);
  delete w.TagList;
  delete w.AccessPolicies;
  const aso = w.AdvancedSecurityOptions;
  if (isObj(aso)) {
    delete aso.MasterUserOptions;
    if (isObj(aso.SAMLOptions)) { delete aso.SAMLOptions.MasterUserName; delete aso.SAMLOptions.MasterBackendRole; }
    if (isObj(aso.JWTOptions)) delete aso.JWTOptions.PublicKey;
  }
  return w;
}

const parseJson = (s: unknown): unknown => { try { return typeof s === 'string' ? JSON.parse(s) : s; } catch { return s; } };

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let api: DomainApiInput;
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
  const sends: { logicalId: string; send: Record<string, any> }[] = [];
  try {
    for (const d of api.domains) sends.push({ logicalId: d.logicalId, send: substitute(d.input, sh, `cdkpf-${randomBytes(4).toString('hex')}`) });
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  try {
    for (const { send } of sends) {
      for (const g of ownLogGroups(send)) {
        if (sh.logGroups.has(g)) continue;
        await c.logs.send(new CreateLogGroupCommand({ logGroupName: g })).catch((e) => { if (serviceError(e)?.code !== 'ResourceAlreadyExistsException') throw e; });
        sh.logGroups.add(g);
      }
    }
  } catch (e) {
    return fail('log group', e);
  }
  const created: string[] = [];
  try {
    const mismatches: string[] = [];
    for (const { logicalId, send } of sends) {
      const name = String(send.DomainName);
      let arn: string;
      try {
        arn = String((await c.os.send(new CreateDomainCommand(send as any))).DomainStatus?.ARN);
        created.push(name);
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail('create', e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        if (/this emulator holds at most/.test(se.message)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
        if (se.code === 'ResourceAlreadyExistsException') return fail('create (name taken)', e);
        return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
      }
      let got: any;
      let tags: any[];
      try {
        got = (await c.os.send(new DescribeDomainCommand({ DomainName: name }))).DomainStatus ?? {};
        tags = (await c.os.send(new ListTagsCommand({ ARN: arn }))).TagList ?? [];
      } catch (e) {
        return fail('get', e);
      }
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(send)), canonicalJson(got), `${logicalId}.`));
      if (send.AccessPolicies !== undefined && JSON.stringify(canonicalJson(parseJson(send.AccessPolicies))) !== JSON.stringify(canonicalJson(parseJson(got.AccessPolicies)))) {
        mismatches.push(`${logicalId}.AccessPolicies: differs in Describe response`);
      }
      if (Array.isArray(send.TagList)) {
        const want = send.TagList.map((t: any) => `${t.Key}=${t.Value}`).sort();
        const have = tags.map((t: any) => `${t.Key}=${t.Value}`).sort();
        if (JSON.stringify(want) !== JSON.stringify(have)) mismatches.push(`${logicalId}.TagList: submitted ${JSON.stringify(want)} != returned ${JSON.stringify(have)}`);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const name of created.reverse()) await c.os.send(new DeleteDomainCommand({ DomainName: name })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にするドメイン（論理 ID 順で最初のもの）。 */
export function targetOf(template: any): string {
  const rs: Record<string, any> = template?.Resources ?? {};
  const id = Object.keys(rs).sort().find((x) => rs[x]?.Type === DOMAIN);
  if (!id) throw new MapperError(`no ${DOMAIN}`);
  return id;
}

export function propsOf(template: any): Record<string, any> {
  const p = template.Resources[targetOf(template)].Properties;
  return isObj(p) ? p : {};
}

export function withProps(template: any, props: Record<string, any>): any {
  const t = clone(template);
  t.Resources[targetOf(template)].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type PathT = (string | number)[];
type Gen = Iterable<readonly [string, P]>;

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
    if (o[at[i]] === undefined || o[at[i]] === null) o[at[i]] = typeof at[i + 1] === 'number' ? [] : {};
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

/** 葉の値の代表（キー名ごと）。列挙は兄弟と大文字小文字違い。 */
const DATA_TYPES = ['t3.small.search', 't3.medium.search', 't2.micro.search', 'm5.large.search', 'r6g.large.search', 'c6g.large.search', 'i3.large.search', 'or1.medium.search', 'r7g.large.search', 'm5.large'];
const ENUMS: Record<string, unknown[]> = {
  VolumeType: ['gp2', 'gp3', 'io1', 'io2', 'standard', 'GP3'],
  TLSSecurityPolicy: ['Policy-Min-TLS-1-0-2019-07', 'Policy-Min-TLS-1-2-2019-07', 'Policy-Min-TLS-1-2-PFS-2023-10', 'Policy-Min-TLS-1-3-2019-07'],
  IPAddressType: ['ipv4', 'dualstack', 'IPV4'],
  InstanceType: DATA_TYPES,
  DedicatedMasterType: ['t3.small.search', 'm5.large.search', 'm6g.large.search', 'r6g.large.search', 't2.micro.search', 'c5.large.search', 'or1.medium.search'],
  WarmType: ['ultrawarm1.medium.search', 'ultrawarm1.large.search', 'ultrawarm1.xlarge.search', 'm5.large.search'],
  EngineVersion: ['OpenSearch_2.19', 'OpenSearch_2.11', 'OpenSearch_2.3', 'OpenSearch_1.0', 'Elasticsearch_7.10', 'Elasticsearch_6.0', 'Elasticsearch_5.1', 'Elasticsearch_2.3', 'OpenSearch_9.9', 'opensearch_2.11'],
  AvailabilityZoneCount: [1, 2, 3, 4],
  AutomatedSnapshotStartHour: [0, 23, 24, -1],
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
    if (typeof v === 'string' && /^\d+$/.test(v) && !enums) for (const n of numberSamples(Number(v))) yield ['number', setAt(base, at, String(n))];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums && key !== 'DomainName') yield ['empty-string', setAt(base, at, '')];
  }
}

/** ログの種類（キー）を兄弟に替える。 */
const LOG_TYPES = ['INDEX_SLOW_LOGS', 'SEARCH_SLOW_LOGS', 'ES_APPLICATION_LOGS', 'AUDIT_LOGS', 'SLOW_LOGS'];
function* gLogTypes(base: P): Gen {
  const lpo = base.LogPublishingOptions;
  if (!isObj(lpo)) return;
  for (const k of Object.keys(lpo)) {
    for (const t of LOG_TYPES) {
      if (t === k || t in lpo) continue;
      const w = clone(base);
      w.LogPublishingOptions[t] = w.LogPublishingOptions[k];
      delete w.LogPublishingOptions[k];
      yield ['log-type', w];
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
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

/** ドメイン名の長さ（3〜28）と文字種の両側。 */
const NAMES = ['abc', 'ab', 'a'.repeat(28), 'a'.repeat(29), 'a-b-9', '9abc', '-abc', 'Abc', 'a_b', 'a.b'];
function* gNames(base: P): Gen {
  if (typeof base.DomainName === 'string') for (const n of NAMES) yield ['name', { ...clone(base), DomainName: n }];
}

const GENERIC = [gOmission, gValues, gDuplicates, gNames, gLogTypes];

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const opensearchDomain: ApiFamily = {
  name: 'opensearch-domain',
  resourceTypes: [DOMAIN],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-opensearch-')).sort(),
  translationLoss: {},
  notApplicable: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const base = clone(propsOf(pass));
    let failProps: P | undefined;
    try { failProps = propsOf(fail); } catch { failProps = undefined; }
    if (failProps) for (const [kind, p] of gFromFail(base, failProps)) yield [kind, withProps(pass, p)];
    for (const g of GENERIC) for (const [kind, p] of g(base)) yield [kind, withProps(pass, p)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    const id = targetOf(template);
    const props = propsOf(template);
    for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, deleteAt(props, at))];
  },
  focus: (template) => {
    try {
      return propsOf(template);
    } catch (e) {
      return String((e as Error).message);
    }
  },
};
