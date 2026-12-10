/**
 * emulator-sweep の Secrets Manager ファミリー:
 *   AWS::SecretsManager::Secret           -> CreateSecret（GenerateSecretString は CloudFormation のハンドラと同じく、
 *                                            先に GetRandomPassword を呼び、その答えを SecretString にして送る）
 *   AWS::SecretsManager::ResourcePolicy   -> PutResourcePolicy
 *   AWS::SecretsManager::RotationSchedule -> RotateSecret
 * 読み戻しは DescribeSecret / GetSecretValue / GetResourcePolicy、後片付けは ForceDeleteWithoutRecovery
 * （レプリカがあれば先に RemoveRegionsFromReplication）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのリソースを依存順（DependsOn と Ref / GetAtt、同順位は論理 ID 順）に
 * 1 つずつ API に写して送り、どれか 1 つが拒否されればスタックと同じく拒否とする。ローテーションの前提になる
 * AWS::IAM::Role / AWS::Lambda::Function / AWS::Lambda::Permission も作る（ロールは接続ごとに 1 つを共有し、
 * 関数はテンプレートの ZipFile を index.py にして呼び出しごとに一意な名前で作る。権限は AddPermission にそのまま写す）。
 *
 * CloudFormation のハンドラが API を呼ぶ前に自分で弾く形は、API の入力に写せないので MapperError にする:
 *   - SecretString と GenerateSecretString の両方（"Can only specify either SecretString or GenerateSecretString."）
 *   - SecretStringTemplate と GenerateStringKey の片方だけ、JSON オブジェクトでない SecretStringTemplate
 *   - HostedRotationLambda（AWS::SecretsManager トランスフォームが入れ子スタックに展開するもの）、Transform
 * 写し方の前提（本物の AWS で確かめていないもの）:
 *   - SecretString も GenerateSecretString も無い Secret は、値なしの CreateSecret として送る
 *   - RotateImmediatelyOnUpdate は作成時の RotateSecret の RotateImmediately として送る（省略なら送らない = 即時）
 *   - ResourcePolicy の BlockPublicPolicy は書かれたときだけ送る（省略時にハンドラが何を送るかは未測定）
 * 未知のプロパティ、それ以外の組み込み関数、対象以外のリソースは MapperError。黙って捨てると、送っていない入力を
 * エミュレータが「受理した」ことになる。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-iam / client-lambda / client-secrets-manager / client-sts は emulator-sweep 用）
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, IAMClient } from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { AddPermissionCommand, CreateFunctionCommand, DeleteFunctionCommand, GetFunctionCommand, LambdaClient } from '@aws-sdk/client-lambda';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateSecretCommand,
  DeleteSecretCommand,
  DescribeSecretCommand,
  GetRandomPasswordCommand,
  GetResourcePolicyCommand,
  GetSecretValueCommand,
  PutResourcePolicyCommand,
  RemoveRegionsFromReplicationCommand,
  RotateSecretCommand,
  SecretsManagerClient,
} from '@aws-sdk/client-secrets-manager';
// eslint-disable-next-line import/no-extraneous-dependencies
import { GetCallerIdentityCommand, STSClient } from '@aws-sdk/client-sts';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import { zipOne } from './s3-notification';

// ---------------------------------------------------------------- mapper

const SECRET = 'AWS::SecretsManager::Secret';
const POLICY = 'AWS::SecretsManager::ResourcePolicy';
const ROTATION = 'AWS::SecretsManager::RotationSchedule';
const ROLE = 'AWS::IAM::Role';
const FUNCTION = 'AWS::Lambda::Function';
const PERMISSION = 'AWS::Lambda::Permission';
const TYPES = [SECRET, POLICY, ROTATION, ROLE, FUNCTION, PERMISSION];

/** 呼び出し時に置き換える占位（toApiInput は接続を持たないので、アカウントや作った ARN はここで止めておく）。 */
export const TOKEN = {
  account: '<account>',
  region: '<region>',
  secretArn: (id: string) => `<secret-arn:${id}>`,
  fnArn: (id: string) => `<function-arn:${id}>`,
  fnName: (id: string) => `<function-name:${id}>`,
  roleArn: '<role-arn>',
  generated: '<generated>',
};
const TOKEN_RE = /<(account|region|role-arn|secret-arn|function-arn|function-name):?([^>]*)>/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

type Resources = Record<string, any>;

const PSEUDO: Record<string, string> = {
  'AWS::Region': TOKEN.region,
  'AWS::AccountId': TOKEN.account,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
};

/** 文字列になる値: リテラル、擬似パラメータ、テンプレートのリソースへの Ref / GetAtt、擬似パラメータだけの Fn::Sub。 */
export function str(v: unknown, res: Resources, where: string): string {
  if (typeof v === 'string') return v;
  if (isObj(v) && Object.keys(v).length === 1) {
    if (typeof v.Ref === 'string') {
      if (PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
      const t = res[v.Ref]?.Type;
      if (t === SECRET) return TOKEN.secretArn(v.Ref);
      if (t === FUNCTION) return TOKEN.fnName(v.Ref);
      throw new MapperError(`${where}: Ref to ${v.Ref} (${t ?? 'not a resource'}) is not mapped`);
    }
    if (Array.isArray(v['Fn::GetAtt']) || typeof v['Fn::GetAtt'] === 'string') {
      const [id, attr] = Array.isArray(v['Fn::GetAtt']) ? v['Fn::GetAtt'] : String(v['Fn::GetAtt']).split('.');
      const t = res[id]?.Type;
      if (attr === 'Arn' && t === FUNCTION) return TOKEN.fnArn(id);
      if (attr === 'Arn' && t === ROLE) return TOKEN.roleArn;
      throw new MapperError(`${where}: Fn::GetAtt ${id}.${attr} is not mapped`);
    }
    if (typeof v['Fn::Sub'] === 'string') {
      return v['Fn::Sub'].replace(/\$\{([^}]+)\}/g, (_m: string, name: string) => {
        if (PSEUDO[name] !== undefined) return PSEUDO[name];
        throw new MapperError(`${where}: Fn::Sub variable \${${name}} is not mapped`);
      });
    }
  }
  throw new MapperError(`${where}: not a mappable string: ${JSON.stringify(v)}`);
}

function num(v: unknown, where: string): number {
  if (typeof v === 'number') return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not a number literal: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean literal: ${JSON.stringify(v)}`);
}

/** ポリシー文書の中の組み込み関数（擬似パラメータの Fn::Sub / Ref）を解いた素の JSON。 */
function policyJson(v: unknown, res: Resources, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => policyJson(x, res, `${where}[${i}]`));
  if (isObj(v)) {
    const k = Object.keys(v);
    if (k.length === 1 && (k[0] === 'Ref' || k[0].startsWith('Fn::'))) return str(v, res, where);
    const out: Record<string, unknown> = {};
    for (const [kk, x] of Object.entries(v)) out[kk] = policyJson(x, res, `${where}.${kk}`);
    return out;
  }
  return v;
}

function tags(v: unknown, where: string): { Key: string; Value: string }[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v.map((t, i) => {
    if (!isObj(t)) throw new MapperError(`${where}[${i}]: not an object`);
    only(t, ['Key', 'Value'], `${where}[${i}]`);
    if (typeof t.Key !== 'string' || typeof t.Value !== 'string') throw new MapperError(`${where}[${i}]: Key/Value must be string literals`);
    return { Key: t.Key, Value: t.Value };
  });
}

export interface SecretStep {
  readonly kind: 'secret';
  readonly id: string;
  /** GetRandomPassword の入力（GenerateSecretString のとき）。 */
  readonly generate?: Record<string, unknown>;
  /** GenerateSecretString の SecretStringTemplate（JSON オブジェクト）と GenerateStringKey。 */
  readonly template?: { readonly json: Record<string, unknown>; readonly key: string };
  /** CreateSecret の入力（Name が TOKEN.generated なら call が一意な名前に、SecretString は generate から組む）。 */
  readonly input: Record<string, unknown> & { Name: string };
}
export interface PolicyStep { readonly kind: 'policy'; readonly id: string; readonly input: Record<string, unknown> }
export interface RotationStep { readonly kind: 'rotation'; readonly id: string; readonly input: Record<string, unknown> }
export interface FunctionStep { readonly kind: 'function'; readonly id: string; readonly input: { Runtime: string; Handler: string; Code: string } }
export interface PermissionStep { readonly kind: 'permission'; readonly id: string; readonly input: Record<string, unknown> }
export interface RoleStep { readonly kind: 'role'; readonly id: string }
export type Step = SecretStep | PolicyStep | RotationStep | FunctionStep | PermissionStep | RoleStep;

const GEN_FIELDS_BOOL = ['ExcludeLowercase', 'ExcludeNumbers', 'ExcludePunctuation', 'ExcludeUppercase', 'IncludeSpace', 'RequireEachIncludedType'];

function mapSecret(id: string, p: Record<string, any>, res: Resources): SecretStep {
  const where = `${id}.Properties`;
  only(p, ['Name', 'Description', 'KmsKeyId', 'SecretString', 'GenerateSecretString', 'ReplicaRegions', 'Tags'], where);
  const input: Record<string, unknown> & { Name: string } = { Name: p.Name === undefined ? TOKEN.generated : str(p.Name, res, `${where}.Name`) };
  if (p.Description !== undefined) input.Description = str(p.Description, res, `${where}.Description`);
  if (p.KmsKeyId !== undefined) input.KmsKeyId = str(p.KmsKeyId, res, `${where}.KmsKeyId`);
  if (p.SecretString !== undefined && p.GenerateSecretString !== undefined) {
    throw new MapperError(`${where}: SecretString and GenerateSecretString together are rejected by the CloudFormation handler before any API call`);
  }
  if (p.SecretString !== undefined) input.SecretString = str(p.SecretString, res, `${where}.SecretString`);
  if (p.ReplicaRegions !== undefined) {
    if (!Array.isArray(p.ReplicaRegions)) throw new MapperError(`${where}.ReplicaRegions: not a list`);
    input.AddReplicaRegions = p.ReplicaRegions.map((r: unknown, i: number) => {
      const w = `${where}.ReplicaRegions[${i}]`;
      if (!isObj(r)) throw new MapperError(`${w}: not an object`);
      only(r, ['Region', 'KmsKeyId'], w);
      const o: Record<string, string> = {};
      if (r.Region !== undefined) o.Region = str(r.Region, res, `${w}.Region`);
      if (r.KmsKeyId !== undefined) o.KmsKeyId = str(r.KmsKeyId, res, `${w}.KmsKeyId`);
      return o;
    });
  }
  if (p.Tags !== undefined) input.Tags = tags(p.Tags, `${where}.Tags`);
  let generate: Record<string, unknown> | undefined;
  let template: SecretStep['template'];
  if (p.GenerateSecretString !== undefined) {
    const g = p.GenerateSecretString;
    const w = `${where}.GenerateSecretString`;
    if (!isObj(g)) throw new MapperError(`${w}: not an object`);
    only(g, [...GEN_FIELDS_BOOL, 'ExcludeCharacters', 'PasswordLength', 'SecretStringTemplate', 'GenerateStringKey'], w);
    generate = {};
    for (const k of GEN_FIELDS_BOOL) if (g[k] !== undefined) generate[k] = bool(g[k], `${w}.${k}`);
    if (g.ExcludeCharacters !== undefined) generate.ExcludeCharacters = str(g.ExcludeCharacters, res, `${w}.ExcludeCharacters`);
    if (g.PasswordLength !== undefined) generate.PasswordLength = num(g.PasswordLength, `${w}.PasswordLength`);
    if ((g.SecretStringTemplate === undefined) !== (g.GenerateStringKey === undefined)) {
      throw new MapperError(`${w}: SecretStringTemplate without GenerateStringKey (or the reverse) is rejected by the CloudFormation handler`);
    }
    if (g.SecretStringTemplate !== undefined) {
      const raw = str(g.SecretStringTemplate, res, `${w}.SecretStringTemplate`);
      let json: unknown;
      try { json = JSON.parse(raw); } catch { throw new MapperError(`${w}.SecretStringTemplate: not JSON, rejected by the CloudFormation handler`); }
      if (!isObj(json)) throw new MapperError(`${w}.SecretStringTemplate: not a JSON object`);
      template = { json, key: str(g.GenerateStringKey, res, `${w}.GenerateStringKey`) };
    }
  }
  return { kind: 'secret', id, input, ...(generate ? { generate } : {}), ...(template ? { template } : {}) };
}

function mapPolicy(id: string, p: Record<string, any>, res: Resources): PolicyStep {
  const where = `${id}.Properties`;
  only(p, ['SecretId', 'ResourcePolicy', 'BlockPublicPolicy'], where);
  if (p.SecretId === undefined || p.ResourcePolicy === undefined) throw new MapperError(`${where}: SecretId and ResourcePolicy are required`);
  const input: Record<string, unknown> = { SecretId: str(p.SecretId, res, `${where}.SecretId`) };
  input.ResourcePolicy = typeof p.ResourcePolicy === 'string' ? p.ResourcePolicy : JSON.stringify(policyJson(p.ResourcePolicy, res, `${where}.ResourcePolicy`));
  if (p.BlockPublicPolicy !== undefined) input.BlockPublicPolicy = bool(p.BlockPublicPolicy, `${where}.BlockPublicPolicy`);
  return { kind: 'policy', id, input };
}

function mapRotation(id: string, p: Record<string, any>, res: Resources): RotationStep {
  const where = `${id}.Properties`;
  if (p.HostedRotationLambda !== undefined) throw new MapperError(`${where}.HostedRotationLambda: expanded by the AWS::SecretsManager transform, not one API call`);
  only(p, ['SecretId', 'RotationLambdaARN', 'RotationRules', 'RotateImmediatelyOnUpdate'], where);
  if (p.SecretId === undefined) throw new MapperError(`${where}.SecretId: required`);
  const input: Record<string, unknown> = { SecretId: str(p.SecretId, res, `${where}.SecretId`) };
  if (p.RotationLambdaARN !== undefined) input.RotationLambdaARN = str(p.RotationLambdaARN, res, `${where}.RotationLambdaARN`);
  if (p.RotationRules !== undefined) {
    const r = p.RotationRules;
    const w = `${where}.RotationRules`;
    if (!isObj(r)) throw new MapperError(`${w}: not an object`);
    only(r, ['AutomaticallyAfterDays', 'ScheduleExpression', 'Duration'], w);
    const o: Record<string, unknown> = {};
    if (r.AutomaticallyAfterDays !== undefined) o.AutomaticallyAfterDays = num(r.AutomaticallyAfterDays, `${w}.AutomaticallyAfterDays`);
    if (r.ScheduleExpression !== undefined) o.ScheduleExpression = str(r.ScheduleExpression, res, `${w}.ScheduleExpression`);
    if (r.Duration !== undefined) o.Duration = str(r.Duration, res, `${w}.Duration`);
    input.RotationRules = o;
  }
  if (p.RotateImmediatelyOnUpdate !== undefined) input.RotateImmediately = bool(p.RotateImmediatelyOnUpdate, `${where}.RotateImmediatelyOnUpdate`);
  return { kind: 'rotation', id, input };
}

function mapFunction(id: string, p: Record<string, any>, res: Resources): FunctionStep {
  const where = `${id}.Properties`;
  only(p, ['Runtime', 'Handler', 'Role', 'Code', 'Timeout', 'MemorySize'], where);
  if (!isObj(p.Code) || typeof p.Code.ZipFile !== 'string') throw new MapperError(`${where}.Code: only an inline ZipFile is mapped`);
  only(p.Code, ['ZipFile'], `${where}.Code`);
  const runtime = str(p.Runtime, res, `${where}.Runtime`);
  if (!runtime.startsWith('python')) throw new MapperError(`${where}.Runtime: only python runtimes are mapped (index.py)`);
  if (str(p.Role, res, `${where}.Role`) !== TOKEN.roleArn) throw new MapperError(`${where}.Role: only a role of this template is mapped`);
  return { kind: 'function', id, input: { Runtime: runtime, Handler: str(p.Handler, res, `${where}.Handler`), Code: p.Code.ZipFile } };
}

function mapPermission(id: string, p: Record<string, any>, res: Resources): PermissionStep {
  const where = `${id}.Properties`;
  only(p, ['FunctionName', 'Action', 'Principal', 'SourceArn', 'SourceAccount'], where);
  const input: Record<string, unknown> = {};
  for (const k of ['FunctionName', 'Action', 'Principal', 'SourceArn', 'SourceAccount']) if (p[k] !== undefined) input[k] = str(p[k], res, `${where}.${k}`);
  return { kind: 'permission', id, input };
}

function mapRole(id: string, p: Record<string, any>): RoleStep {
  // ロールは接続ごとに 1 つを共有する（関数の実行ロールは RotateSecret の判定に関わらない）。中身は読むだけ。
  only(p, ['AssumeRolePolicyDocument', 'ManagedPolicyArns', 'Policies', 'Path', 'Description'], `${id}.Properties`);
  return { kind: 'role', id };
}

/** 1 つのリソースが依存するリソース（DependsOn と、プロパティ中の Ref / GetAtt / Fn::Sub の ${X}）。 */
function depsOf(r: any, res: Resources): string[] {
  const out = new Set<string>();
  const dep = r.DependsOn;
  for (const d of Array.isArray(dep) ? dep : dep !== undefined ? [dep] : []) out.add(String(d));
  const s = JSON.stringify(r.Properties ?? {});
  for (const m of s.matchAll(/"Ref":"([^"]+)"/g)) out.add(m[1]);
  for (const m of s.matchAll(/"Fn::GetAtt":\["([^"]+)"/g)) out.add(m[1]);
  for (const m of s.matchAll(/"Fn::GetAtt":"([^".]+)\./g)) out.add(m[1]);
  return [...out].filter((d) => d in res);
}

/** 依存順（同順位は論理 ID 順）。循環は MapperError。 */
export function order(res: Resources): string[] {
  const ids = Object.keys(res).sort();
  const done = new Set<string>();
  const out: string[] = [];
  while (out.length < ids.length) {
    const next = ids.find((id) => !done.has(id) && depsOf(res[id], res).every((d) => done.has(d)));
    if (!next) throw new MapperError(`dependency cycle among ${ids.filter((i) => !done.has(i)).join(', ')}`);
    done.add(next);
    out.push(next);
  }
  return out;
}

/** テンプレート -> 送る順の手順。 */
export function toApiInput(template: any): Step[] {
  if (!isObj(template)) throw new MapperError('template is not an object');
  only(template, ['AWSTemplateFormatVersion', 'Description', 'Resources'], 'template');
  const res: Resources = isObj(template.Resources) ? template.Resources : {};
  const others = Object.keys(res).filter((k) => !TYPES.includes(res[k]?.Type));
  if (others.length) throw new MapperError(`resources not mapped: ${others.map((k) => `${k} (${res[k]?.Type})`).join(', ')}`);
  if (!Object.values(res).some((r: any) => r.Type === SECRET)) throw new MapperError(`no ${SECRET} in the template`);
  return order(res).map((id): Step => {
    const r = res[id];
    only(r, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy'], id);
    const p = r.Properties ?? {};
    if (!isObj(p)) throw new MapperError(`${id}.Properties: not an object`);
    switch (r.Type) {
      case SECRET: return mapSecret(id, p, res);
      case POLICY: return mapPolicy(id, p, res);
      case ROTATION: return mapRotation(id, p, res);
      case FUNCTION: return mapFunction(id, p, res);
      case PERMISSION: return mapPermission(id, p, res);
      default: return mapRole(id, p);
    }
  });
}

// ---------------------------------------------------------------- emulator call

interface Clients { sm: SecretsManagerClient; lambda: LambdaClient; iam: IAMClient; sts: STSClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      sm: new SecretsManagerClient(clientConfig(conn)),
      lambda: new LambdaClient(clientConfig(conn)),
      iam: new IAMClient(clientConfig(conn)),
      sts: new STSClient(clientConfig(conn)),
    };
    for (const x of Object.values(c)) localOnly(x as any, host);
    clientCache.set(conn, c);
  }
  return c;
}

const ROLE_NAME = 'cdkpf-secretsmanager-rotation';
const accounts = new WeakMap<EmulatorConnection, Promise<string>>();
function account(conn: EmulatorConnection): Promise<string> {
  let a = accounts.get(conn);
  if (!a) {
    a = (async () => {
      const c = clients(conn);
      const acct = (await c.sts.send(new GetCallerIdentityCommand({}))).Account!;
      await c.iam.send(new CreateRoleCommand({
        RoleName: ROLE_NAME,
        AssumeRolePolicyDocument: JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }] }),
      })).catch((e) => { if (!/EntityAlreadyExists/.test(String(e?.name ?? ''))) throw e; });
      return acct;
    })().catch((e) => { accounts.delete(conn); throw e; });
    accounts.set(conn, a);
  }
  return a;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const rand = () => randomBytes(6).toString('hex');

/** CloudFormation の生成名と同じ形（<論理 ID>-<乱数>）。 */
export const generatedName = (id: string) => `${id}-${randomBytes(6).toString('hex')}`;

interface Made { secrets: Record<string, { arn: string; name: string }>; functions: Record<string, { name: string; arn: string }> }

export function substitute(s: string, acct: string, region: string, made: Made): string {
  return s.replace(TOKEN_RE, (m: string, kind: string, id: string) => {
    if (kind === 'account') return acct;
    if (kind === 'region') return region;
    if (kind === 'role-arn') return `arn:aws:iam::${acct}:role/${ROLE_NAME}`;
    if (kind === 'secret-arn') return made.secrets[id]?.arn ?? m;
    if (kind === 'function-arn') return made.functions[id]?.arn ?? m;
    return made.functions[id]?.name ?? m;
  });
}

function subst(v: unknown, acct: string, region: string, made: Made): any {
  if (typeof v === 'string') return substitute(v, acct, region, made);
  if (Array.isArray(v)) return v.map((x) => subst(x, acct, region, made));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, subst(x, acct, region, made)]));
  return v;
}

const parse = (s: unknown): unknown => { try { return JSON.parse(String(s)); } catch { return s; } };

/** 往復の比較（送った項目のうち、読み返しで同じ形にならなかったもの）。 */
export function secretRoundTrip(sent: Record<string, any>, step: SecretStep, desc: any, value: string | undefined): string[] {
  const out: string[] = [];
  const eq = (k: string, a: unknown, b: unknown) => { if (a !== b) out.push(`${k}: submitted ${JSON.stringify(a)} != returned ${JSON.stringify(b)}`); };
  eq('Name', sent.Name, desc?.Name);
  if (sent.Description !== undefined) eq('Description', sent.Description, desc?.Description);
  if (sent.Tags !== undefined) {
    const s = (l: any[]) => JSON.stringify((l ?? []).map((x) => [x.Key, x.Value]).sort());
    if (s(sent.Tags) !== s(desc?.Tags)) out.push(`Tags: submitted ${s(sent.Tags)} != returned ${s(desc?.Tags)}`);
  }
  if (sent.AddReplicaRegions !== undefined) {
    const s = (l: any[]) => JSON.stringify((l ?? []).map((x) => x.Region).sort());
    if (s(sent.AddReplicaRegions) !== s(desc?.ReplicationStatus)) out.push(`ReplicaRegions: submitted ${s(sent.AddReplicaRegions)} != returned ${s(desc?.ReplicationStatus)}`);
  }
  if (step.input.SecretString !== undefined) eq('SecretString', sent.SecretString, value);
  if (step.template) {
    const got = parse(value);
    if (!isObj(got)) out.push(`SecretString: not a JSON object: ${JSON.stringify(value)?.slice(0, 80)}`);
    else {
      out.push(...subsetMismatches(Object.fromEntries(Object.entries(step.template.json).filter(([k]) => k !== step.template!.key)), got, 'SecretString.'));
      if (typeof got[step.template.key] !== 'string') out.push(`SecretString.${step.template.key}: generated password missing`);
    }
  } else if (step.generate && typeof step.generate.PasswordLength === 'number' && value?.length !== step.generate.PasswordLength) {
    out.push(`SecretString: length ${value?.length} != PasswordLength ${step.generate.PasswordLength}`);
  }
  return out;
}

export function rotationRoundTrip(sent: Record<string, any>, desc: any): string[] {
  const out: string[] = [];
  if (desc?.RotationEnabled !== true) out.push(`RotationEnabled: ${JSON.stringify(desc?.RotationEnabled)}`);
  if (sent.RotationLambdaARN !== undefined && sent.RotationLambdaARN !== desc?.RotationLambdaARN) {
    out.push(`RotationLambdaARN: submitted ${JSON.stringify(sent.RotationLambdaARN)} != returned ${JSON.stringify(desc?.RotationLambdaARN)}`);
  }
  if (sent.RotationRules !== undefined) out.push(...subsetMismatches(sent.RotationRules, desc?.RotationRules ?? {}, 'RotationRules.'));
  return out;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let steps: Step[];
  try {
    steps = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = clients(conn);
  const made: Made = { secrets: {}, functions: {} };
  const tried: string[] = [];
  const inconclusive = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  /** テンプレートのリソースへの呼び出し。拒否なら EmulatorOutcome、受理なら undefined。 */
  const judged = async (stage: string, f: () => Promise<unknown>): Promise<EmulatorOutcome | undefined> => {
    try {
      await f();
      return undefined;
    } catch (e) {
      const se = serviceError(e);
      if (!se) return inconclusive(stage, e);
      if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
      return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
    }
  };
  let acct: string;
  try {
    acct = await account(conn);
  } catch (e) {
    return inconclusive('account', e);
  }
  const region = conn.region;
  const sentSecrets: Record<string, Record<string, any>> = {};
  const sentPolicies: Record<string, Record<string, any>> = {};
  const sentRotations: Record<string, Record<string, any>> = {};
  try {
    for (const s of steps) {
      if (s.kind === 'role') continue;
      if (s.kind === 'function') {
        const name = `cdkpf-sm-${rand()}-${s.id}`.slice(0, 64);
        try {
          const r = await c.lambda.send(new CreateFunctionCommand({
            FunctionName: name,
            Runtime: s.input.Runtime as any,
            Handler: s.input.Handler,
            Role: `arn:aws:iam::${acct}:role/${ROLE_NAME}`,
            Code: { ZipFile: zipOne('index.py', s.input.Code) },
          }));
          made.functions[s.id] = { name, arn: r.FunctionArn! };
          for (let i = 0; i < 20; i++) {
            const st = (await c.lambda.send(new GetFunctionCommand({ FunctionName: name }))).Configuration?.State;
            if (st === 'Active') break;
            await sleep(250);
          }
        } catch (e) {
          return inconclusive(`${s.id} create-function`, e);
        }
        continue;
      }
      if (s.kind === 'permission') {
        const input = subst(s.input, acct, region, made);
        const r = await judged(`${s.id} add-permission`, () => c.lambda.send(new AddPermissionCommand({ StatementId: `cdkpf-${s.id}`, ...input })));
        if (r) return r.outcome === 'rejected' ? { ...r, outcome: 'inconclusive', stage: `${s.id} add-permission` } : r;
        continue;
      }
      if (s.kind === 'secret') {
        const input = subst(s.input, acct, region, made);
        if (input.Name === TOKEN.generated) input.Name = generatedName(s.id);
        else {
          // 前の実行の残り（中断など）があれば消しておく。名前は CreateSecret の判定対象なので変えない
          await c.sm.send(new DeleteSecretCommand({ SecretId: input.Name, ForceDeleteWithoutRecovery: true })).catch(() => undefined);
        }
        if (s.generate) {
          let pw: string | undefined;
          const r = await judged(`${s.id} get-random-password`, async () => { pw = (await c.sm.send(new GetRandomPasswordCommand(s.generate as any))).RandomPassword; });
          if (r) return r;
          input.SecretString = s.template ? JSON.stringify({ ...s.template.json, [s.template.key]: pw }) : pw;
        }
        tried.push(input.Name);
        let arn: string | undefined;
        let r: EmulatorOutcome | undefined;
        // ForceDeleteWithoutRecovery は非同期で、消した直後の同じ名前は「削除予定」として断られる（本物の AWS も同じ）。
        // 前の呼び出しの後片付けを待つだけなので、テンプレートの判定にはしない
        for (let i = 0; i < 40; i++) {
          r = await judged(`${s.id} create-secret`, async () => { arn = (await c.sm.send(new CreateSecretCommand(input))).ARN; });
          if (!(r?.outcome === 'rejected' && /scheduled for deletion/.test(r.errorMessage ?? ''))) break;
          await sleep(250);
        }
        if (r) return r;
        made.secrets[s.id] = { arn: arn!, name: input.Name };
        sentSecrets[s.id] = input;
        continue;
      }
      if (s.kind === 'policy') {
        const input = subst(s.input, acct, region, made);
        const r = await judged(`${s.id} put-resource-policy`, () => c.sm.send(new PutResourcePolicyCommand(input)));
        if (r) return r;
        sentPolicies[s.id] = input;
        continue;
      }
      const input = subst(s.input, acct, region, made);
      const r = await judged(`${s.id} rotate-secret`, () => c.sm.send(new RotateSecretCommand(input)));
      if (r) return r;
      sentRotations[s.id] = input;
    }
    // 往復
    const mismatches: string[] = [];
    try {
      for (const s of steps) {
        if (s.kind === 'secret') {
          const sent = sentSecrets[s.id];
          const desc = await c.sm.send(new DescribeSecretCommand({ SecretId: made.secrets[s.id].arn }));
          const value = sent.SecretString === undefined ? undefined
            : (await c.sm.send(new GetSecretValueCommand({ SecretId: made.secrets[s.id].arn, VersionStage: 'AWSCURRENT' }))).SecretString;
          mismatches.push(...secretRoundTrip(sent, s, desc, value).map((m) => `${s.id}.${m}`));
        } else if (s.kind === 'policy') {
          const sent = sentPolicies[s.id];
          const got = await c.sm.send(new GetResourcePolicyCommand({ SecretId: sent.SecretId }));
          const a = JSON.stringify(canonicalJson(parse(sent.ResourcePolicy)));
          const b = JSON.stringify(canonicalJson(parse(got.ResourcePolicy)));
          if (a !== b) mismatches.push(`${s.id}.ResourcePolicy: submitted ${a.slice(0, 200)} != returned ${b.slice(0, 200)}`);
        } else if (s.kind === 'rotation') {
          const sent = sentRotations[s.id];
          const desc = await c.sm.send(new DescribeSecretCommand({ SecretId: sent.SecretId }));
          mismatches.push(...rotationRoundTrip(sent, desc).map((m) => `${s.id}.${m}`));
        }
      }
    } catch (e) {
      return inconclusive('describe', e);
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const name of [...new Set(tried)]) {
      try {
        const d = await c.sm.send(new DescribeSecretCommand({ SecretId: name }));
        const regions = (d.ReplicationStatus ?? []).map((x) => x.Region!).filter(Boolean);
        if (regions.length) await c.sm.send(new RemoveRegionsFromReplicationCommand({ SecretId: name, RemoveReplicaRegions: regions }));
        await c.sm.send(new DeleteSecretCommand({ SecretId: name, ForceDeleteWithoutRecovery: true }));
        for (let i = 0; i < 40; i++) {
          await sleep(100);
          await c.sm.send(new DescribeSecretCommand({ SecretId: name }));
        }
      } catch { /* 作られていない、または消えた */ }
    }
    for (const f of Object.values(made.functions)) await c.lambda.send(new DeleteFunctionCommand({ FunctionName: f.name })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異させる対象: そのタイプの論理 ID `S` / `R`（無ければ論理 ID 順で最初のもの）。 */
export function targetOf(template: any, type: string): string | undefined {
  const res: Resources = template?.Resources ?? {};
  const ids = Object.keys(res).filter((k) => res[k]?.Type === type).sort();
  const pref = type === ROTATION ? 'R' : 'S';
  return ids.includes(pref) ? pref : ids[0];
}

export function withProps(template: any, id: string, props: Record<string, any>): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- mutants

type Props = Record<string, any>;
type Gen = Iterable<readonly [string, Props]>;

const sub = (s: string) => ({ 'Fn::Sub': s });
const KEY_ID = '11111111-2222-3333-4444-555555555555';

export const NAMES: string[] = [
  'cdkpf-a', 'cdkpf/a_b+c=d.e@f!g', 'cdkpf a', 'cdkpf:a', 'cdkpf#a', 'cdkpf*a', 'cdkpf%a', 'cdkpf,a', 'cdkpf?a', 'cdkpfテスト',
  'cdkpf-abcdef', 'cdkpf-ABCDEF', '/cdkpf/a', 'cdkpf/', 'a', 'a'.repeat(256), 'a'.repeat(512), 'a'.repeat(513), '',
];

export const KMS_KEYS: unknown[] = [
  'alias/aws/secretsmanager', 'alias/aws/s3', 'alias/aws/ebs', 'alias/cdkpf-missing', 'not-a-key', '',
  sub(`arn:\${AWS::Partition}:kms:\${AWS::Region}:\${AWS::AccountId}:key/${KEY_ID}`),
  sub(`arn:\${AWS::Partition}:kms:eu-west-1:\${AWS::AccountId}:key/${KEY_ID}`),
  `arn:aws:kms:us-east-1:111122223333:key/${KEY_ID}`,
  KEY_ID,
];

export const REPLICAS: unknown[] = [
  [], [{ Region: 'us-west-2' }], [{ Region: { Ref: 'AWS::Region' } }], [{ Region: 'tokyo' }], [{ Region: 'US-WEST-2' }],
  [{ Region: 'xx-west-9' }], [{ Region: 'us-west-2' }, { Region: 'us-west-2' }], [{ Region: 'us-west-2' }, { Region: 'eu-west-1' }],
  [{ Region: 'us-west-2', KmsKeyId: 'alias/aws/secretsmanager' }], [{ Region: 'us-west-2', KmsKeyId: 'alias/aws/s3' }],
  [{ Region: 'us-west-2', KmsKeyId: sub(`arn:\${AWS::Partition}:kms:eu-west-1:\${AWS::AccountId}:key/${KEY_ID}`) }],
  [{}],
];

const tagList = (n: number) => Array.from({ length: n }, (_, i) => ({ Key: `k${i}`, Value: 'v' }));
export const TAGS: unknown[] = [
  [], [{ Key: 'k', Value: 'v' }], [{ Key: 'k', Value: '' }], [{ Key: '', Value: 'v' }], [{ Key: 'k'.repeat(128), Value: 'v' }], [{ Key: 'k'.repeat(129), Value: 'v' }],
  [{ Key: 'k', Value: 'v'.repeat(256) }], [{ Key: 'k', Value: 'v'.repeat(257) }], [{ Key: 'aws:x', Value: 'v' }], [{ Key: 'k#', Value: 'v' }],
  [{ Key: 'k', Value: 'a' }, { Key: 'k', Value: 'b' }], tagList(50), tagList(51),
];

export const GENERATE: Props[] = [
  {}, { PasswordLength: 0 }, { PasswordLength: 1 }, { PasswordLength: 3 }, { PasswordLength: 4 }, { PasswordLength: 32 }, { PasswordLength: 4096 }, { PasswordLength: 4097 },
  { PasswordLength: 1, RequireEachIncludedType: false }, { PasswordLength: 3, RequireEachIncludedType: false }, { PasswordLength: 3, RequireEachIncludedType: true },
  { PasswordLength: 4, IncludeSpace: true }, { PasswordLength: 5, IncludeSpace: true }, { PasswordLength: 5, IncludeSpace: true, RequireEachIncludedType: true },
  { ExcludeCharacters: '' }, { ExcludeCharacters: 'abc' }, { ExcludeCharacters: '!'.repeat(4096) }, { ExcludeCharacters: '!'.repeat(4097) },
  { ExcludeCharacters: '0123456789' }, { ExcludeCharacters: '012345678' }, { ExcludeCharacters: 'abcdefghijklmnopqrstuvwxyz' },
  { ExcludeCharacters: '0123456789', RequireEachIncludedType: false }, { ExcludeCharacters: '0123456789', ExcludeNumbers: true },
  { ExcludeLowercase: true, ExcludeUppercase: true, ExcludeNumbers: true, ExcludePunctuation: true },
  { ExcludeLowercase: true, ExcludeUppercase: true, ExcludeNumbers: true, ExcludePunctuation: true, IncludeSpace: true },
  { ExcludeLowercase: true, ExcludeUppercase: true, ExcludeNumbers: true },
  { ExcludeLowercase: true, ExcludeUppercase: true, ExcludeNumbers: true, ExcludeCharacters: '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~' },
  { ExcludeLowercase: 'true' }, { PasswordLength: '32' },
  { SecretStringTemplate: '{}', GenerateStringKey: 'password' },
  { SecretStringTemplate: '{"username":"admin"}', GenerateStringKey: 'username' },
  { SecretStringTemplate: '{"username":"admin"}', GenerateStringKey: '' },
  { SecretStringTemplate: '{"a":{"b":1},"c":[1]}', GenerateStringKey: 'password' },
  { SecretStringTemplate: `{"u":"${'a'.repeat(65500)}"}`, GenerateStringKey: 'password', PasswordLength: 32 },
  { SecretStringTemplate: `{"u":"${'a'.repeat(65500)}"}`, GenerateStringKey: 'password', PasswordLength: 64 },
];

export const SECRET_STRINGS: string[] = ['x', '', ' ', '{"a":"b"}', 'a'.repeat(65536), 'a'.repeat(65537), 'テ'.repeat(21845), 'テ'.repeat(21846)];

const doc = (stmt: Props, top: Props = { Version: '2012-10-17' }) => ({ ...top, Statement: [stmt] });
const ALLOW = { Effect: 'Allow', Principal: { AWS: sub('arn:${AWS::Partition}:iam::${AWS::AccountId}:root') }, Action: 'secretsmanager:GetSecretValue', Resource: '*' };
export const POLICIES: { doc: unknown; block?: boolean }[] = [
  { doc: doc(ALLOW) },
  { doc: doc(ALLOW), block: true },
  { doc: doc({ ...ALLOW, Principal: '*' }) },
  { doc: doc({ ...ALLOW, Principal: '*' }), block: true },
  { doc: doc({ ...ALLOW, Principal: '*' }), block: false },
  { doc: doc({ ...ALLOW, Principal: { AWS: '*' } }), block: true },
  { doc: doc({ ...ALLOW, Principal: '*', Condition: { StringEquals: { 'aws:PrincipalAccount': sub('${AWS::AccountId}') } } }), block: true },
  { doc: doc({ ...ALLOW, Principal: { AWS: '111122223333' } }) },
  { doc: doc({ ...ALLOW, Principal: { AWS: 'arn:aws:iam::111122223333:root' } }), block: true },
  { doc: doc({ ...ALLOW, Principal: { AWS: sub('arn:${AWS::Partition}:iam::${AWS::AccountId}:role/cdkpf-missing') } }) },
  { doc: doc({ ...ALLOW, Principal: { Service: 'lambda.amazonaws.com' } }) },
  { doc: doc({ ...ALLOW, Principal: { Federated: 'cognito-identity.amazonaws.com' } }) },
  { doc: doc({ ...ALLOW, Action: 's3:GetObject' }) },
  { doc: doc({ ...ALLOW, Action: 'secretsmanager:*' }) },
  { doc: doc({ ...ALLOW, Action: '*' }) },
  { doc: doc({ ...ALLOW, Action: 'secretsmanager:GetSecretValu' }) },
  { doc: doc({ ...ALLOW, Action: [] }) },
  { doc: doc({ ...ALLOW, Resource: 'arn:aws:s3:::cdkpf' }) },
  { doc: doc({ ...ALLOW, Resource: undefined }) },
  { doc: doc({ ...ALLOW, Effect: 'Deny' }) },
  { doc: doc({ ...ALLOW, Effect: 'allow' }) },
  { doc: doc({ ...ALLOW, Effect: undefined }) },
  { doc: doc({ ...ALLOW, Principal: undefined }) },
  { doc: doc({ ...ALLOW, Principal: undefined, NotPrincipal: { AWS: sub('arn:${AWS::Partition}:iam::${AWS::AccountId}:root') }, Effect: 'Deny' }) },
  { doc: doc({ ...ALLOW, Sid: 'a b' }) },
  { doc: doc({ ...ALLOW, Condition: { Foo: { 'aws:x': 'y' } } }) },
  { doc: doc(ALLOW, {}) },
  { doc: doc(ALLOW, { Version: '2008-10-17' }) },
  { doc: doc(ALLOW, { Version: '2012-10-18' }) },
  { doc: { Version: '2012-10-17', Statement: [] } },
  { doc: {} },
  { doc: 'not json' },
  { doc: doc({ ...ALLOW, Sid: 'a'.repeat(20300) }) },
  { doc: doc({ ...ALLOW, Sid: 'a'.repeat(20600) }) },
];

function* gSecretOmission(base: Props): Gen {
  for (const k of Object.keys(base)) { const c = clone(base); delete c[k]; yield ['omission', c]; }
}

function* gSecretValues(base: Props): Gen {
  const set = (k: string, v: unknown, kind = `value-${k}`): [string, Props] => { const c = clone(base); c[k] = clone(v); return [kind, c]; };
  for (const v of NAMES) yield set('Name', v);
  for (const v of ['d', '', 'a'.repeat(2048), 'a'.repeat(2049)]) yield set('Description', v);
  for (const v of KMS_KEYS) yield set('KmsKeyId', v);
  for (const v of REPLICAS) yield set('ReplicaRegions', v);
  for (const v of TAGS) yield set('Tags', v);
  for (const g of GENERATE) { const c = clone(base); delete c.SecretString; c.GenerateSecretString = clone(g); yield ['generate', c]; }
  for (const s of SECRET_STRINGS) { const c = clone(base); delete c.GenerateSecretString; c.SecretString = s; yield ['secret-string', c]; }
  // 置き場と鍵の組み合わせ
  for (const k of ['alias/aws/s3', 'alias/aws/secretsmanager']) {
    yield ['kms-replica', { ...clone(base), KmsKeyId: k, ReplicaRegions: [{ Region: 'us-west-2' }] }];
  }
}

function* gRotation(base: Props): Gen {
  const rules = (r: Props): [string, Props] => ['rotation-rules', { ...clone(base), RotationRules: r }];
  for (const d of [0, 1, 4, 1000, 1001]) yield rules({ AutomaticallyAfterDays: d });
  for (const e of [
    'rate(4 hours)', 'rate(3 hours)', 'rate(23 hours)', 'rate(24 hours)', 'rate(1 day)', 'rate(1 days)', 'rate(2 day)', 'rate(999 days)', 'rate(1000 days)', 'rate(1001 days)',
    'rate(0 days)', 'rate(60 minutes)', 'rate(240 minutes)', 'rate(1 week)', 'rate(4 Hours)',
    'cron(0 0 ? * SUN *)', 'cron(0 1,3 * * ? *)', 'cron(0 1,5 * * ? *)', 'cron(0 */4 * * ? *)', 'cron(0 */3 * * ? *)', 'cron(30 1 ? * SUN *)',
    'cron(0 0 * * * *)', 'cron(0 0 1 * ? 2030)', 'cron(0 0 ? * SUN)', 'cron(0 0 L * ? *)', 'cron(0 0 ? * 2#1 *)', 'cron(0 23 ? * SUN *)',
    'rate(5 days)', '', 'every day',
  ]) yield rules({ ScheduleExpression: e });
  for (const [e, d] of [
    ['cron(0 0 ? * SUN *)', '24h'], ['cron(0 1 ? * SUN *)', '24h'], ['cron(0 1 ? * SUN *)', '23h'], ['cron(0 0 ? * SUN *)', '25h'], ['cron(0 0 ? * SUN *)', '0h'],
    ['cron(0 0 ? * SUN *)', '1h'], ['cron(0 0 ? * SUN *)', '90m'], ['cron(0 0 ? * SUN *)', '1d'], ['cron(0 0 ? * SUN *)', '2H'],
    ['rate(4 hours)', '4h'], ['rate(4 hours)', '5h'], ['rate(4 hours)', '3h'], ['rate(1 days)', '24h'], ['rate(1 days)', '23h'], ['rate(2 days)', '24h'],
  ]) yield rules({ ScheduleExpression: e, Duration: d });
  yield rules({ AutomaticallyAfterDays: 5, ScheduleExpression: 'rate(5 days)' });
  yield rules({ AutomaticallyAfterDays: 5, Duration: '2h' });
  yield rules({ Duration: '2h' });
  yield rules({});
  { const c = clone(base); delete c.RotationRules; yield ['omission', c]; }
  { const c = clone(base); delete c.RotationLambdaARN; yield ['omission', c]; }
  for (const a of [
    'cdkpf-probe-rot',
    sub('arn:${AWS::Partition}:lambda:eu-west-1:${AWS::AccountId}:function:cdkpf-probe-rot'),
    sub('arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:cdkpf-missing'),
    'arn:aws:lambda:us-east-1:111122223333:function:cdkpf-probe-rot',
  ]) yield ['value-RotationLambdaARN', { ...clone(base), RotationLambdaARN: a }];
  for (const v of [true, false]) yield ['added-RotateImmediatelyOnUpdate', { ...clone(base), RotateImmediatelyOnUpdate: v }];
}

/** テンプレート全体を変える変異（リソースを足す・外す）。 */
function* gTemplate(pass: any, secretId: string, rotationId: string | undefined): Iterable<Mutant> {
  for (const p of POLICIES) {
    const t = clone(pass);
    const props: Props = { SecretId: { Ref: secretId }, ResourcePolicy: clone(p.doc) };
    if (p.block !== undefined) props.BlockPublicPolicy = p.block;
    t.Resources.RP = { Type: POLICY, Properties: props };
    yield ['added-resource-policy', t];
  }
  if (rotationId) {
    const res = pass.Resources;
    for (const id of Object.keys(res).filter((k) => res[k].Type === PERMISSION)) {
      const t = clone(pass);
      delete t.Resources[id];
      for (const r of Object.values<any>(t.Resources)) {
        if (Array.isArray(r.DependsOn)) { r.DependsOn = r.DependsOn.filter((d: string) => d !== id); if (!r.DependsOn.length) delete r.DependsOn; } else if (r.DependsOn === id) delete r.DependsOn;
      }
      yield ['removed-permission', t];
      for (const principal of ['lambda.amazonaws.com', 'secretsmanager.amazonaws.com']) {
        for (const action of ['lambda:InvokeFunction', 'lambda:GetFunction', 'lambda:*']) {
          const u = clone(pass);
          u.Resources[id].Properties = { ...u.Resources[id].Properties, Principal: principal, Action: action };
          yield ['permission-shape', u];
        }
      }
      const v = clone(pass);
      v.Resources[id].Properties = { ...v.Resources[id].Properties, SourceAccount: '111122223333' };
      yield ['permission-shape', v];
    }
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const P = 'pf-secretsmanager-';
const ROTATION_RULES = new Set([`${P}rotation-lambda`, `${P}rotation-lambda-permission`, `${P}rotation-rules`, `${P}hosted-rotation`, `${P}rotation-schedule-unique`]);

export const secretsmanagerSecret: ApiFamily = {
  name: 'secretsmanager-secret',
  resourceTypes: TYPES,
  selectRules: (ids) => ids.filter((id) => id.startsWith(P)).sort(),
  translationLoss: {},
  notApplicable: {
    [`${P}secret-string-exclusive`]: 'GenerateSecretString is not an API input: the CloudFormation handler rejects it next to SecretString before any call, so no Secrets Manager call judges it',
    [`${P}hosted-rotation`]: 'HostedRotationLambda is expanded by the AWS::SecretsManager transform into a nested stack (a serverless application), not one API call',
    [`${P}rotation-schedule-unique`]: 'needs two RotateSecret calls on the same secret and the state of the first, asynchronous rotation',
    [`${P}target-attachment`]: 'AWS::SecretsManager::SecretTargetAttachment reads the attached database (RDS, Redshift, DocumentDB) and rewrites the secret value; no single Secrets Manager call judges it',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail) {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const sid = targetOf(pass, SECRET)!;
    const rid = targetOf(pass, ROTATION);
    if (ROTATION_RULES.has(ruleId) && rid) {
      for (const [kind, c] of gRotation(pass.Resources[rid].Properties ?? {})) yield [kind, withProps(pass, rid, c)];
    } else {
      const base = pass.Resources[sid].Properties ?? {};
      for (const g of [gSecretOmission, gSecretValues]) for (const [kind, c] of g(base)) yield [kind, withProps(pass, sid, c)];
    }
    yield* gTemplate(pass, sid, rid);
  },
  *removalCandidates(template): Iterable<Mutant> {
    const res: Resources = template.Resources ?? {};
    for (const [id, r] of Object.entries<any>(res)) {
      if (r.Type !== SECRET && r.Type !== ROTATION && r.Type !== POLICY) continue;
      const props = r.Properties ?? {};
      for (const k of Object.keys(props)) {
        if (k === 'SecretId' || k === 'ResourcePolicy') continue; // 必須
        const n = clone(props); delete n[k]; yield [`remove ${id}.${k}`, withProps(template, id, n)];
      }
      for (const sub2 of ['GenerateSecretString', 'RotationRules']) {
        if (!isObj(props[sub2])) continue;
        for (const k of Object.keys(props[sub2])) { const n = clone(props); delete n[sub2][k]; yield [`remove ${id}.${sub2}.${k}`, withProps(template, id, n)]; }
      }
      if (Array.isArray(props.Tags) && props.Tags.length > 1) {
        const n = clone(props); n.Tags = n.Tags.slice(0, Math.ceil(n.Tags.length / 2)); yield [`halve ${id}.Tags`, withProps(template, id, n)];
      }
    }
    // ほかの論理 ID から参照されていない Secret / RotationSchedule / ResourcePolicy を外す
    const s = JSON.stringify(template);
    for (const [id, r] of Object.entries<any>(res)) {
      if (![SECRET, ROTATION, POLICY].includes(r.Type)) continue;
      const others = { ...res }; delete others[id];
      if (JSON.stringify(others).includes(`"${id}"`)) continue;
      if (Object.values(res).filter((x: any) => x.Type === SECRET).length < 2 && r.Type === SECRET) continue;
      const t = clone(template); delete t.Resources[id];
      if (t && s) yield [`remove resource ${id}`, t];
    }
  },
  focus: (template) => toApiInput(template).filter((s) => s.kind !== 'role' && s.kind !== 'function'),
};
