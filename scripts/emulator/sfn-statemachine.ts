/**
 * emulator-sweep の Step Functions ステートマシン ファミリー（AWS::StepFunctions::StateMachine -> CreateStateMachine、
 * AWS::StepFunctions::Activity -> CreateActivity、往復は DescribeStateMachine / DescribeActivity / ListTagsForResource）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの Activity をテンプレート順にすべて CreateActivity し、続けて
 * StateMachine をすべて CreateStateMachine する。どれか 1 つでも拒否されればテンプレートとして拒否。
 *
 * ステートマシンが参照する前提リソースは、先にエミュレータの中へ作る（テンプレートにあるものは参照の有無によらず全部）:
 *   - AWS::IAM::Role -> CreateRole（AssumeRolePolicyDocument）+ Policies ごとに PutRolePolicy。エミュレータ 1.0.1111 は
 *     ロギングつきの CreateStateMachine でロールのポリシーを評価する（ポリシーが無いと "The state machine IAM Role is not
 *     authorized to access the Log Destination"、実測）ので、インラインポリシーは省けない
 *   - AWS::Logs::LogGroup -> CreateLogGroup（+ RetentionInDays があれば PutRetentionPolicy）
 *   - AWS::KMS::Key -> CreateKey（KeyPolicy / Description / KeySpec / KeyUsage）。エミュレータは KMS キーを 500 個までしか
 *     持たない（scripts/emulator/kms-key.ts）ので、同じ入力のキーは接続ごとに 1 度だけ作って使い回し、消さない
 * それ以外のリソースタイプは MapperError。名前が無ければ `cdkpf-<LogicalId>`（ステートマシンは CloudFormation と同じく
 * `<LogicalId>-<乱数>` の形で、決定的に `<LogicalId>-cdkpf`）。
 *
 * 組み込み関数は Ref / Fn::GetAtt / Fn::Sub（文字列）/ Fn::Join を、上の前提リソース・Activity・ステートマシンと
 * 疑似パラメータ（AWS::AccountId はエミュレータのアカウント）についてだけ解く。KMS キーの ID は作るまで分からないので、
 * 入力にはトークン `cdkpf-key-<LogicalId>` を置き、呼び出しの直前に本物の ID に置き換える。
 *
 * 項目の写し方（CloudFormation -> CreateStateMachine）:
 *   StateMachineName -> name、RoleArn -> roleArn、StateMachineType -> type
 *   DefinitionString（文字列、または上の組み込み関数）/ Definition（オブジェクト、詰めた JSON にする）-> definition。
 *     DefinitionSubstitutions は CloudFormation と同じく definition の中の `${キー}` を置き換える。
 *     両方とも無ければ definition を送らない。両方あるとき、DefinitionS3Location は MapperError
 *     （CloudFormation のハンドラが API を呼ぶ前に拒否する区別で、API の入力には書けない）
 *   LoggingConfiguration{Level, IncludeExecutionData, Destinations[{CloudWatchLogsLogGroup{LogGroupArn}}]}
 *     -> loggingConfiguration{level, includeExecutionData, destinations[{cloudWatchLogsLogGroup{logGroupArn}}]}
 *   TracingConfiguration{Enabled} -> tracingConfiguration{enabled}
 *   EncryptionConfiguration{Type, KmsKeyId, KmsDataKeyReusePeriodSeconds} -> encryptionConfiguration{type, kmsKeyId, kmsDataKeyReusePeriodSeconds}
 *   Tags[{Key, Value}] -> tags[{key, value}]
 * Activity は Name -> name、EncryptionConfiguration と Tags は上と同じ。
 * 整数・真偽値は CloudFormation と同じく文字列リテラルも受けて型をそろえる。
 */
import { randomBytes } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
// scripts/ は開発時だけ走る（client-sfn / iam / kms / cloudwatch-logs は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateLogGroupCommand, CloudWatchLogsClient, DeleteLogGroupCommand, PutRetentionPolicyCommand } from '@aws-sdk/client-cloudwatch-logs';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, DeleteRoleCommand, DeleteRolePolicyCommand, IAMClient, PutRolePolicyCommand } from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateKeyCommand, KMSClient } from '@aws-sdk/client-kms';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateActivityCommand,
  CreateStateMachineCommand,
  DeleteActivityCommand,
  DeleteStateMachineCommand,
  DescribeActivityCommand,
  DescribeStateMachineCommand,
  ListTagsForResourceCommand,
  SFNClient,
} from '@aws-sdk/client-sfn';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

export const STATE_MACHINE = 'AWS::StepFunctions::StateMachine';
export const ACTIVITY = 'AWS::StepFunctions::Activity';
export const ROLE = 'AWS::IAM::Role';
export const LOG_GROUP = 'AWS::Logs::LogGroup';
export const KEY = 'AWS::KMS::Key';
/** エミュレータのアカウント（ARN に現れる値。1.0.1111 で実測）。 */
export const EMULATOR_ACCOUNT = '000000000000';
export const REGION = 'us-east-1';
export const STACK_NAME = 'cdkpf-emu';
/** KMS キー ID の代わりに入力へ置くトークン（呼び出しの直前に本物の ID に置き換える）。 */
export const keyToken = (id: string) => `cdkpf-key-${id}`;

// ---------------------------------------------------------------- mapper

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

export type Prereq =
  | { readonly kind: 'role'; readonly name: string; readonly assumeRolePolicyDocument: string; readonly description?: string;
    readonly policies?: { name: string; document: string }[]; }
  | { readonly kind: 'logGroup'; readonly name: string; readonly retentionInDays?: number }
  | { readonly kind: 'key'; readonly token: string; readonly input: Record<string, unknown> };

export interface ActivityCall { readonly logicalId: string; readonly input: Record<string, unknown> }
export interface StateMachineCall { readonly logicalId: string; readonly input: Record<string, unknown> }

export interface SfnApiInput {
  readonly Prerequisites?: Record<string, Prereq>;
  readonly Activities?: ActivityCall[];
  readonly StateMachines: StateMachineCall[];
}

const SM_FIELDS = ['Definition', 'DefinitionString', 'DefinitionSubstitutions', 'EncryptionConfiguration', 'LoggingConfiguration',
  'RoleArn', 'StateMachineName', 'StateMachineType', 'Tags', 'TracingConfiguration'];

/** CloudFormation がステートマシン名を生成するときの決定的な代わり（実物は `<LogicalId>-<乱数 12 文字>`）。 */
export const generatedName = (id: string) => `${id}-cdkpf`;

export class Mapper {
  readonly resources: Record<string, any>;
  readonly prereqs: Record<string, Prereq> = {};

  constructor(template: any) {
    this.resources = isObj(template?.Resources) ? template.Resources : {};
    for (const [id, res] of Object.entries(this.resources)) {
      if (!isObj(res)) throw new MapperError(`${id}: not an object`);
      only(res, ['Type', 'Properties', 'DependsOn'], id);
      if (res.Type === STATE_MACHINE || res.Type === ACTIVITY) continue;
      const p = res.Properties ?? {};
      if (!isObj(p)) throw new MapperError(`${id}.Properties: not an object`);
      this.prereqs[id] = this.prereq(id, res.Type, p);
    }
  }

  private prereq(id: string, type: string, p: Record<string, any>): Prereq {
    const w = `${id}.Properties`;
    switch (type) {
      case ROLE: {
        only(p, ['AssumeRolePolicyDocument', 'RoleName', 'Description', 'Policies'], w);
        if (!isObj(p.AssumeRolePolicyDocument)) throw new MapperError(`${w}.AssumeRolePolicyDocument: not an object`);
        let policies: { name: string; document: string }[] | undefined;
        if (p.Policies !== undefined) {
          if (!Array.isArray(p.Policies)) throw new MapperError(`${w}.Policies: not a list`);
          policies = p.Policies.map((x: unknown, i: number) => {
            const pw = `${w}.Policies[${i}]`;
            if (!isObj(x)) throw new MapperError(`${pw}: not an object`);
            only(x, ['PolicyName', 'PolicyDocument'], pw);
            if (!isObj(x.PolicyDocument)) throw new MapperError(`${pw}.PolicyDocument: not an object`);
            return { name: this.str(x.PolicyName, `${pw}.PolicyName`), document: JSON.stringify(this.json(x.PolicyDocument, `${pw}.PolicyDocument`)) };
          });
        }
        return {
          kind: 'role',
          name: p.RoleName !== undefined ? this.str(p.RoleName, `${w}.RoleName`) : `cdkpf-${id}`,
          assumeRolePolicyDocument: JSON.stringify(this.json(p.AssumeRolePolicyDocument, `${w}.AssumeRolePolicyDocument`)),
          ...(p.Description !== undefined ? { description: this.str(p.Description, `${w}.Description`) } : {}),
          ...(policies ? { policies } : {}),
        };
      }
      case LOG_GROUP: {
        only(p, ['LogGroupName', 'RetentionInDays'], w);
        return {
          kind: 'logGroup',
          name: p.LogGroupName !== undefined ? this.str(p.LogGroupName, `${w}.LogGroupName`) : `cdkpf-${id}`,
          ...(p.RetentionInDays !== undefined ? { retentionInDays: this.int(p.RetentionInDays, `${w}.RetentionInDays`) } : {}),
        };
      }
      case KEY: {
        // PendingWindowInDays は削除のときだけ効く（キーは使い回して消さないので送る先が無い）
        only(p, ['KeyPolicy', 'Description', 'KeySpec', 'KeyUsage', 'PendingWindowInDays'], w);
        const input: Record<string, unknown> = {};
        if (p.KeyPolicy !== undefined) {
          input.Policy = typeof p.KeyPolicy === 'string' ? p.KeyPolicy : JSON.stringify(this.json(p.KeyPolicy, `${w}.KeyPolicy`));
        }
        for (const k of ['Description', 'KeySpec', 'KeyUsage']) if (p[k] !== undefined) input[k] = this.str(p[k], `${w}.${k}`);
        if (p.PendingWindowInDays !== undefined) this.int(p.PendingWindowInDays, `${w}.PendingWindowInDays`);
        return { kind: 'key', token: keyToken(id), input };
      }
      default:
        throw new MapperError(`${id}: resource type ${type} is not mapped`);
    }
  }

  private nameOf(id: string): string {
    const res = this.resources[id];
    const p = isObj(res?.Properties) ? res.Properties : {};
    if (res?.Type === ACTIVITY) return this.str(p.Name, `${id}.Properties.Name`);
    return p.StateMachineName !== undefined ? this.str(p.StateMachineName, `${id}.Properties.StateMachineName`) : generatedName(id);
  }

  /** 前提リソース・Activity・ステートマシンの属性（Ref は attr undefined）。 */
  private attr(id: string, attr: string | undefined, where: string): string {
    const A = EMULATOR_ACCOUNT;
    const res = this.resources[id];
    if (res?.Type === ACTIVITY || res?.Type === STATE_MACHINE) {
      const name = this.nameOf(id);
      const arn = `arn:aws:states:${REGION}:${A}:${res.Type === ACTIVITY ? 'activity' : 'stateMachine'}:${name}`;
      const v = ({ '': arn, Arn: arn, Name: name } as Record<string, string>)[attr ?? ''];
      if (v === undefined) throw new MapperError(`${where}: attribute ${attr} of ${id} is not mapped`);
      return v;
    }
    const p = this.prereqs[id];
    if (!p) throw new MapperError(`${where}: ${id} is not a resource of the template`);
    let table: Record<string, string>;
    if (p.kind === 'role') table = { '': p.name, Arn: `arn:aws:iam::${A}:role/${p.name}` };
    else if (p.kind === 'logGroup') table = { '': p.name, Arn: `arn:aws:logs:${REGION}:${A}:log-group:${p.name}:*` };
    else table = { '': p.token, KeyId: p.token, Arn: `arn:aws:kms:${REGION}:${A}:key/${p.token}` };
    const v = table[attr ?? ''];
    if (v === undefined) throw new MapperError(`${where}: ${attr === undefined ? 'Ref' : `attribute ${attr}`} of ${id} (${p.kind}) is not mapped`);
    return v;
  }

  private pseudo(name: string, where: string): string {
    switch (name) {
      case 'AWS::AccountId': return EMULATOR_ACCOUNT;
      case 'AWS::Region': return REGION;
      case 'AWS::Partition': return 'aws';
      case 'AWS::StackName': return STACK_NAME;
      case 'AWS::URLSuffix': return 'amazonaws.com';
      default: throw new MapperError(`${where}: pseudo parameter ${name} is not mapped`);
    }
  }

  /** 組み込み関数なら解いた文字列、そうでなければ undefined。 */
  private intrinsic(v: Record<string, any>, where: string): string | undefined {
    const keys = Object.keys(v);
    if (keys.length !== 1) return undefined;
    const [k] = keys;
    const x = v[k];
    if (k === 'Ref') {
      if (typeof x !== 'string') throw new MapperError(`${where}: Ref to a non-string`);
      return x.startsWith('AWS::') ? this.pseudo(x, where) : this.attr(x, undefined, where);
    }
    if (k === 'Fn::GetAtt') {
      const [id, a] = Array.isArray(x) ? x : typeof x === 'string' ? x.split('.') : [];
      if (typeof id !== 'string' || typeof a !== 'string') throw new MapperError(`${where}: malformed Fn::GetAtt`);
      return this.attr(id, a, where);
    }
    if (k === 'Fn::Sub') {
      if (typeof x !== 'string') throw new MapperError(`${where}: Fn::Sub with a variable map is not mapped`);
      return x.replace(/\$\{([^}!][^}]*)\}/g, (_m, name: string) => {
        if (name.startsWith('AWS::')) return this.pseudo(name, where);
        const [id, a] = name.split('.');
        return this.attr(id, a, where);
      }).replace(/\$\{!/g, '${');
    }
    if (k === 'Fn::Join') {
      if (!Array.isArray(x) || x.length !== 2 || typeof x[0] !== 'string' || !Array.isArray(x[1])) throw new MapperError(`${where}: malformed Fn::Join`);
      return x[1].map((p: unknown, i: number) => this.str(p, `${where}[${i}]`)).join(x[0]);
    }
    if (k.startsWith('Fn::') || k === 'Condition') throw new MapperError(`${where}: intrinsic ${k} is not mapped`);
    return undefined;
  }

  scalar(v: unknown, where: string): string | number | boolean {
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v;
    if (isObj(v)) {
      const r = this.intrinsic(v, where);
      if (r !== undefined) return r;
    }
    throw new MapperError(`${where}: not a scalar: ${JSON.stringify(v)}`);
  }

  str(v: unknown, where: string): string {
    const s = this.scalar(v, where);
    if (typeof s !== 'string') throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
    return s;
  }

  int(v: unknown, where: string): number {
    const s = this.scalar(v, where);
    if (typeof s === 'number' && Number.isInteger(s)) return s;
    if (typeof s === 'string' && /^-?\d+$/.test(s)) return Number(s);
    throw new MapperError(`${where}: not an integer: ${JSON.stringify(v)}`);
  }

  bool(v: unknown, where: string): boolean {
    const s = this.scalar(v, where);
    if (typeof s === 'boolean') return s;
    if (s === 'true' || s === 'false') return s === 'true';
    throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
  }

  /** 任意の JSON（ASL の Definition、ポリシー）。値の位置の組み込み関数だけ解く。 */
  json(v: unknown, where: string): unknown {
    if (v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v;
    if (Array.isArray(v)) return v.map((x, i) => this.json(x, `${where}[${i}]`));
    if (isObj(v)) {
      const r = this.intrinsic(v, where);
      if (r !== undefined) return r;
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, this.json(x, `${where}.${k}`)]));
    }
    throw new MapperError(`${where}: not JSON: ${String(v)}`);
  }

  private tags(v: unknown, where: string): { key: string; value: string }[] {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((t, i) => {
      const tw = `${where}[${i}]`;
      if (!isObj(t)) throw new MapperError(`${tw}: not an object`);
      only(t, ['Key', 'Value'], tw);
      return { key: this.str(t.Key, `${tw}.Key`), value: this.str(t.Value, `${tw}.Value`) };
    });
  }

  private encryption(v: unknown, where: string): Record<string, unknown> {
    if (!isObj(v) || this.intrinsic(v, where) !== undefined) throw new MapperError(`${where}: not an object`);
    only(v, ['Type', 'KmsKeyId', 'KmsDataKeyReusePeriodSeconds'], where);
    const out: Record<string, unknown> = {};
    if (v.Type !== undefined) out.type = this.str(v.Type, `${where}.Type`);
    if (v.KmsKeyId !== undefined) out.kmsKeyId = this.str(v.KmsKeyId, `${where}.KmsKeyId`);
    if (v.KmsDataKeyReusePeriodSeconds !== undefined) out.kmsDataKeyReusePeriodSeconds = this.int(v.KmsDataKeyReusePeriodSeconds, `${where}.KmsDataKeyReusePeriodSeconds`);
    return out;
  }

  private logging(v: unknown, where: string): Record<string, unknown> {
    if (!isObj(v) || this.intrinsic(v, where) !== undefined) throw new MapperError(`${where}: not an object`);
    only(v, ['Level', 'IncludeExecutionData', 'Destinations'], where);
    const out: Record<string, unknown> = {};
    if (v.Level !== undefined) out.level = this.str(v.Level, `${where}.Level`);
    if (v.IncludeExecutionData !== undefined) out.includeExecutionData = this.bool(v.IncludeExecutionData, `${where}.IncludeExecutionData`);
    if (v.Destinations !== undefined) {
      if (!Array.isArray(v.Destinations)) throw new MapperError(`${where}.Destinations: not a list`);
      out.destinations = v.Destinations.map((d: unknown, i: number) => {
        const dw = `${where}.Destinations[${i}]`;
        if (!isObj(d)) throw new MapperError(`${dw}: not an object`);
        only(d, ['CloudWatchLogsLogGroup'], dw);
        const o: Record<string, unknown> = {};
        if (d.CloudWatchLogsLogGroup !== undefined) {
          const g = d.CloudWatchLogsLogGroup;
          const gw = `${dw}.CloudWatchLogsLogGroup`;
          if (!isObj(g) || this.intrinsic(g, gw) !== undefined) throw new MapperError(`${gw}: not an object`);
          only(g, ['LogGroupArn'], gw);
          o.cloudWatchLogsLogGroup = g.LogGroupArn !== undefined ? { logGroupArn: this.str(g.LogGroupArn, `${gw}.LogGroupArn`) } : {};
        }
        return o;
      });
    }
    return out;
  }

  /** CloudFormation の定義（DefinitionString / Definition + DefinitionSubstitutions）-> definition。 */
  private definition(p: Record<string, any>, w: string): string | undefined {
    const hasS = p.DefinitionString !== undefined;
    const hasO = p.Definition !== undefined;
    if (hasS && hasO) throw new MapperError(`${w}: both Definition and DefinitionString (the resource handler rejects this before calling the API)`);
    let def: string | undefined;
    if (hasS) def = this.str(p.DefinitionString, `${w}.DefinitionString`);
    if (hasO) {
      if (!isObj(p.Definition)) throw new MapperError(`${w}.Definition: not an object`);
      def = JSON.stringify(this.json(p.Definition, `${w}.Definition`));
    }
    if (p.DefinitionSubstitutions !== undefined) {
      const subs = p.DefinitionSubstitutions;
      if (!isObj(subs)) throw new MapperError(`${w}.DefinitionSubstitutions: not an object`);
      if (def !== undefined) {
        for (const [k, x] of Object.entries(subs)) {
          const s = String(this.scalar(x, `${w}.DefinitionSubstitutions.${k}`));
          def = def.split(`\${${k}}`).join(s);
        }
      }
    }
    return def;
  }

  activity(id: string): ActivityCall {
    const p = this.resources[id].Properties ?? {};
    const w = `${id}.Properties`;
    if (!isObj(p)) throw new MapperError(`${w}: not an object`);
    only(p, ['Name', 'EncryptionConfiguration', 'Tags'], w);
    const input: Record<string, unknown> = { name: this.str(p.Name, `${w}.Name`) };
    if (p.EncryptionConfiguration !== undefined) input.encryptionConfiguration = this.encryption(p.EncryptionConfiguration, `${w}.EncryptionConfiguration`);
    if (p.Tags !== undefined) input.tags = this.tags(p.Tags, `${w}.Tags`);
    return { logicalId: id, input };
  }

  stateMachine(id: string): StateMachineCall {
    const p = this.resources[id].Properties ?? {};
    const w = `${id}.Properties`;
    if (!isObj(p)) throw new MapperError(`${w}: not an object`);
    only(p, SM_FIELDS, w);
    const input: Record<string, unknown> = { name: this.nameOf(id) };
    const def = this.definition(p, w);
    if (def !== undefined) input.definition = def;
    if (p.RoleArn !== undefined) input.roleArn = this.str(p.RoleArn, `${w}.RoleArn`);
    if (p.StateMachineType !== undefined) input.type = this.str(p.StateMachineType, `${w}.StateMachineType`);
    if (p.LoggingConfiguration !== undefined) input.loggingConfiguration = this.logging(p.LoggingConfiguration, `${w}.LoggingConfiguration`);
    if (p.TracingConfiguration !== undefined) {
      const t = p.TracingConfiguration;
      const tw = `${w}.TracingConfiguration`;
      if (!isObj(t)) throw new MapperError(`${tw}: not an object`);
      only(t, ['Enabled'], tw);
      input.tracingConfiguration = t.Enabled !== undefined ? { enabled: this.bool(t.Enabled, `${tw}.Enabled`) } : {};
    }
    if (p.EncryptionConfiguration !== undefined) input.encryptionConfiguration = this.encryption(p.EncryptionConfiguration, `${w}.EncryptionConfiguration`);
    if (p.Tags !== undefined) input.tags = this.tags(p.Tags, `${w}.Tags`);
    return { logicalId: id, input };
  }
}

export function toApiInput(template: any): SfnApiInput {
  const m = new Mapper(template);
  const of = (type: string) => Object.keys(m.resources).filter((k) => m.resources[k]?.Type === type);
  const sms = of(STATE_MACHINE);
  const acts = of(ACTIVITY);
  if (!sms.length && !acts.length) throw new MapperError(`no ${STATE_MACHINE} or ${ACTIVITY} in the template`);
  return {
    ...(Object.keys(m.prereqs).length ? { Prerequisites: m.prereqs } : {}),
    ...(acts.length ? { Activities: acts.map((id) => m.activity(id)) } : {}),
    StateMachines: sms.map((id) => m.stateMachine(id)),
  };
}

/** 入力の文字列の中のトークンを置き換える。 */
export function replaceTokens<T>(v: T, map: Record<string, string>): T {
  const keys = Object.keys(map);
  if (!keys.length) return v;
  const walk = (x: unknown): unknown => {
    if (typeof x === 'string') return keys.reduce((acc, k) => acc.split(k).join(map[k]), x);
    if (Array.isArray(x)) return x.map(walk);
    if (isObj(x)) return Object.fromEntries(Object.entries(x).map(([k, y]) => [k, walk(y)]));
    return x;
  };
  return walk(v) as T;
}

/**
 * 往復比較用の正規化。definition は JSON として比べる（DescribeStateMachine は送った文字列を返すが、空白は問わない）。
 * 読めない definition は文字列のまま比べる。
 */
const parseOr = (s: unknown): unknown => {
  if (typeof s !== 'string') return s;
  try { return JSON.parse(s); } catch { return s; }
};

// ---------------------------------------------------------------- emulator call

interface Clients { sfn: SFNClient; iam: IAMClient; logs: CloudWatchLogsClient; kms: KMSClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      sfn: new SFNClient(clientConfig(conn)),
      iam: new IAMClient({ ...clientConfig(conn), region: 'us-east-1' }),
      logs: new CloudWatchLogsClient(clientConfig(conn)),
      kms: new KMSClient(clientConfig(conn)),
    };
    for (const x of Object.values(c)) localOnly(x, host);
    clientCache.set(conn, c);
  }
  return c;
}

/**
 * テンプレートが名前を書いたステートマシンは、前の呼び出しで消した同名のものが消えきるまで待つ
 * （エミュレータは削除の直後に StateMachineDeleting を返す、実測）。
 */
async function retryDeleting<T>(f: () => Promise<T>): Promise<T> {
  for (let i = 0; ; i++) {
    try {
      return await f();
    } catch (e) {
      if (i >= 40 || serviceError(e)?.code !== 'StateMachineDeleting') throw e;
      await new Promise((r) => setTimeout(r, 250));
    }
  }
}

/** 入力が同じ KMS キーは接続ごとに 1 つだけ作る（冒頭のコメント）。 */
const keyCache = new WeakMap<EmulatorConnection, Map<string, string>>();

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: SfnApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = clients(conn);
  const cleanup: (() => Promise<unknown>)[] = [];
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  try {
    const tokens: Record<string, string> = {};
    for (const [id, p] of Object.entries(input.Prerequisites ?? {})) {
      try {
        if (p.kind === 'role') {
          await c.iam.send(new CreateRoleCommand({ RoleName: p.name, AssumeRolePolicyDocument: p.assumeRolePolicyDocument, Description: p.description }));
          cleanup.push(() => c.iam.send(new DeleteRoleCommand({ RoleName: p.name })));
          for (const pol of p.policies ?? []) {
            await c.iam.send(new PutRolePolicyCommand({ RoleName: p.name, PolicyName: pol.name, PolicyDocument: pol.document }));
            cleanup.push(() => c.iam.send(new DeleteRolePolicyCommand({ RoleName: p.name, PolicyName: pol.name })));
          }
        } else if (p.kind === 'logGroup') {
          await c.logs.send(new CreateLogGroupCommand({ logGroupName: p.name }));
          cleanup.push(() => c.logs.send(new DeleteLogGroupCommand({ logGroupName: p.name })));
          if (p.retentionInDays !== undefined) await c.logs.send(new PutRetentionPolicyCommand({ logGroupName: p.name, retentionInDays: p.retentionInDays }));
        } else {
          let cache = keyCache.get(conn);
          if (!cache) { cache = new Map(); keyCache.set(conn, cache); }
          const k = JSON.stringify(canonicalJson(p.input));
          let keyId = cache.get(k);
          if (!keyId) {
            const r = await c.kms.send(new CreateKeyCommand(p.input as any));
            keyId = String(r.KeyMetadata?.KeyId);
            cache.set(k, keyId);
          }
          tokens[p.token] = keyId;
        }
      } catch (e) {
        return fail(`prerequisite ${id}`, e);
      }
    }
    // 生成した名前は呼び出しごとに一意にする（DeleteStateMachine は非同期で、同じ名前はしばらく StateMachineDeleting になる）
    const hex = randomBytes(4).toString('hex');
    for (const s of input.StateMachines) if (s.input.name === generatedName(s.logicalId)) tokens[generatedName(s.logicalId)] = `${generatedName(s.logicalId)}${hex}`;
    const acts = replaceTokens(input.Activities ?? [], tokens);
    const sms = replaceTokens(input.StateMachines, tokens);
    const created: { kind: 'activity' | 'sm'; call: ActivityCall | StateMachineCall; arn: string }[] = [];
    for (const a of acts) {
      let arn: string;
      try {
        arn = String((await retryDeleting(() => c.sfn.send(new CreateActivityCommand(a.input as any)))).activityArn);
      } catch (e) {
        return reject(e, `create_activity ${a.logicalId}`);
      }
      cleanup.push(() => c.sfn.send(new DeleteActivityCommand({ activityArn: arn })));
      created.push({ kind: 'activity', call: a, arn });
    }
    for (const s of sms) {
      let arn: string;
      try {
        arn = String((await retryDeleting(() => c.sfn.send(new CreateStateMachineCommand(s.input as any)))).stateMachineArn);
      } catch (e) {
        return reject(e, `create_state_machine ${s.logicalId}`);
      }
      cleanup.push(() => c.sfn.send(new DeleteStateMachineCommand({ stateMachineArn: arn })));
      created.push({ kind: 'sm', call: s, arn });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      const { tags, ...sent } = x.call.input as Record<string, unknown>;
      try {
        let got: Record<string, unknown>;
        if (x.kind === 'activity') {
          const { $metadata: _m, ...r } = await c.sfn.send(new DescribeActivityCommand({ activityArn: x.arn }));
          got = r;
        } else {
          const { $metadata: _m, ...r } = await c.sfn.send(new DescribeStateMachineCommand({ stateMachineArn: x.arn }));
          got = r;
          if ('definition' in sent) {
            sent.definition = parseOr(sent.definition);
            got.definition = parseOr(got.definition);
          }
        }
        mismatches.push(...subsetMismatches(canonicalJson(sent), canonicalJson(got), `${x.call.logicalId}.`));
        if (Array.isArray(tags) && tags.length) {
          const t = await c.sfn.send(new ListTagsForResourceCommand({ resourceArn: x.arn }));
          const byKey = (xs: any[]) => [...xs].sort((a, b) => String(a.key).localeCompare(String(b.key)));
          mismatches.push(...subsetMismatches(canonicalJson(byKey(tags)), canonicalJson(byKey(t.tags ?? [])), `${x.call.logicalId}.tags.`));
        }
      } catch (e) {
        return fail('get', e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にするステートマシン（最初のもの）。 */
export function targetStateMachine(template: any): string | undefined {
  return Object.keys(template?.Resources ?? {}).find((k) => template.Resources[k]?.Type === STATE_MACHINE);
}

export function propsOf(template: any): Record<string, any> {
  const id = targetStateMachine(template);
  return id ? clone(template.Resources[id].Properties ?? {}) : {};
}

export function withProps(template: any, props: Record<string, any>): any {
  const t = clone(template);
  const id = targetStateMachine(t);
  if (id) t.Resources[id].Properties = props;
  return t;
}

/** 対象ステートマシンの ASL（DefinitionString が文字列の JSON のときだけ）。 */
export function aslOf(template: any): Record<string, any> | undefined {
  const p = propsOf(template);
  if (typeof p.DefinitionString !== 'string') return isObj(p.Definition) ? p.Definition : undefined;
  try {
    const a = JSON.parse(p.DefinitionString);
    return isObj(a) ? a : undefined;
  } catch {
    return undefined;
  }
}

export function withAsl(template: any, asl: unknown): any {
  const p = propsOf(template);
  if (isObj(p.Definition) && p.DefinitionString === undefined) p.Definition = asl;
  else p.DefinitionString = JSON.stringify(asl);
  return withProps(template, p);
}

// ---------------------------------------------------------------- mutants

type Asl = Record<string, any>;
type Gen = Iterable<readonly [string, Asl]>;
type Path = (string | number)[];

/** ASL の中のすべてのオブジェクト / 配列の位置（深さ優先、根を含む）。 */
function nodes(v: unknown, at: Path = []): [Path, any][] {
  const out: [Path, any][] = [];
  if (isObj(v)) {
    out.push([at, v]);
    for (const [k, x] of Object.entries(v)) out.push(...nodes(x, [...at, k]));
  } else if (Array.isArray(v)) {
    out.push([at, v]);
    v.forEach((x, i) => out.push(...nodes(x, [...at, i])));
  }
  return out;
}

function getAt(v: any, at: Path): any {
  return at.reduce((acc, k) => acc?.[k], v);
}

/** 状態オブジェクトの位置（States / Branches[].States / ItemProcessor.States / Iterator.States の値）。 */
function statesOf(asl: Asl): [Path, Record<string, any>, string[]][] {
  const out: [Path, Record<string, any>, string[]][] = [];
  for (const [at, v] of nodes(asl)) {
    if (!isObj(v) || !isObj(v.States)) continue;
    const names = Object.keys(v.States);
    for (const n of names) if (isObj(v.States[n])) out.push([[...at, 'States', n], v.States[n], names]);
  }
  return out;
}

const TYPES = ['Pass', 'Task', 'Choice', 'Wait', 'Succeed', 'Fail', 'Parallel', 'Map', 'pass', 'Unknown'];
const QLS = ['JSONPath', 'JSONata', 'jsonata', 'XPath', ''];
const NUMBERS: unknown[] = [0, -1, 1, 2, 1.5, 60, 99999999, 100000000, 2147483647, '1', null];
const PATHS: unknown[] = ['$', '$.a', '$$.Execution.Id', '$.a[0]', '$.a[*]', '$..a', 'a', '', '$.a b', '{% $states.input %}', null];
const ARNS = ['arn:aws:states:::lambda:invoke', 'arn:aws:states:::lambda:invoke.waitForTaskToken', 'arn:aws:states:::sqs:sendMessage',
  'arn:aws:states:::states:startExecution.sync:2', 'arn:aws:lambda:us-east-1:123456789012:function:F', 'arn:aws:states:us-east-1:123456789012:activity:act',
  'arn:aws:states:::s3:getObject', 'arn:aws:states:::aws-sdk:s3:listBuckets', 'arn:aws:states:::http:invoke', 'lambda:invoke', ''];
const TIMESTAMPS = ['2026-01-01T00:00:00Z', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00+09:00', '2026-01-01 00:00:00Z', '2026-01-01', 'now'];
const NUM_KEYS = new Set(['TimeoutSeconds', 'HeartbeatSeconds', 'Seconds', 'IntervalSeconds', 'MaxAttempts', 'BackoffRate', 'MaxDelaySeconds',
  'MaxConcurrency', 'ToleratedFailurePercentage', 'ToleratedFailureCount', 'MaxItems', 'MaxItemsPerBatch', 'MaxInputBytesPerBatch',
  'NumericEquals', 'NumericLessThan', 'NumericGreaterThan', 'NumericLessThanEquals', 'NumericGreaterThanEquals']);

/** 状態に足してみる項目（値は代表 1 つ。Next / Default / Catch は同じスコープの別の状態を指す）。 */
function fieldSamples(other: string): Record<string, unknown> {
  return {
    Comment: 'c', InputPath: '$', OutputPath: '$', ResultPath: '$.r', Parameters: { 'a.$': '$' }, ResultSelector: { 'a.$': '$' },
    Retry: [{ ErrorEquals: ['States.ALL'] }], Catch: [{ ErrorEquals: ['States.ALL'], Next: other }], TimeoutSeconds: 10, HeartbeatSeconds: 5,
    TimeoutSecondsPath: '$.t', Next: other, End: true, Resource: 'arn:aws:states:::lambda:invoke', Arguments: { a: 1 }, Output: { a: 1 },
    Assign: { x: 1 }, QueryLanguage: 'JSONata', Seconds: 1, SecondsPath: '$.s', Timestamp: '2026-01-01T00:00:00Z', ItemsPath: '$',
    Items: '{% $states.input %}', ItemSelector: { a: 1 }, MaxConcurrency: 1, Error: 'E', Cause: 'C', ErrorPath: '$.e', Default: other,
    Choices: [{ Variable: '$.a', StringEquals: 'x', Next: other }], Credentials: { RoleArn: 'arn:aws:iam::000000000000:role/x' },
    Branches: [{ StartAt: 'B', States: { B: { Type: 'Pass', End: true } } }],
    ItemProcessor: { StartAt: 'B', States: { B: { Type: 'Pass', End: true } } }, Result: { a: 1 }, Iterator: { StartAt: 'B', States: { B: { Type: 'Pass', End: true } } },
  };
}

function* gOmission(asl: Asl, kind = 'omission'): Gen {
  for (const [at, v] of nodes(asl)) {
    if (isObj(v)) {
      for (const k of Object.keys(v)) { const w = clone(asl); delete getAt(w, at)[k]; yield [kind, w]; }
    } else if (Array.isArray(v) && v.length) {
      for (let i = 0; i < v.length; i++) { const w = clone(asl); getAt(w, at).splice(i, 1); yield [kind, w]; }
    }
  }
}

function* gEmpty(asl: Asl): Gen {
  for (const [at, v] of nodes(asl)) {
    if (!at.length) continue;
    if (isObj(v) && Object.keys(v).length) { const w = clone(asl); getAt(w, at.slice(0, -1))[at[at.length - 1]] = {}; yield ['empty', w]; }
    if (Array.isArray(v) && v.length) { const w = clone(asl); getAt(w, at.slice(0, -1))[at[at.length - 1]] = []; yield ['empty', w]; }
  }
}

function* gTypes(asl: Asl): Gen {
  for (const [at, st] of statesOf(asl)) {
    for (const t of TYPES) {
      if (st.Type === t) continue;
      const w = clone(asl); getAt(w, at).Type = t; yield ['state-type', w];
    }
  }
}

function* gFields(asl: Asl): Gen {
  for (const [at, st, names] of statesOf(asl)) {
    const name = String(at[at.length - 1]);
    const other = names.find((n) => n !== name) ?? name;
    for (const [k, v] of Object.entries(fieldSamples(other))) {
      if (k in st) continue;
      const w = clone(asl); getAt(w, at)[k] = clone(v); yield ['field-added', w];
    }
    // Next と End の入れ替え
    if ('End' in st && names.length > 1) { const w = clone(asl); const s = getAt(w, at); delete s.End; s.Next = other; yield ['next-end', w]; }
    if ('Next' in st) { const w = clone(asl); const s = getAt(w, at); delete s.Next; s.End = true; yield ['next-end', w]; }
    { const w = clone(asl); getAt(w, at).Next = 'MISSING'; yield ['next-end', w]; }
  }
  for (const [k, v] of Object.entries({ Comment: 'c', TimeoutSeconds: 60, Version: '1.0', QueryLanguage: 'JSONata' })) {
    if (k in asl) continue;
    const w = clone(asl); w[k] = v; yield ['top-field', w];
  }
}

/** 葉の値を、その項目の値域の代表で置き換える。 */
function* gScalars(asl: Asl): Gen {
  for (const [at, v] of nodes(asl)) {
    if (!isObj(v)) continue;
    for (const [k, x] of Object.entries(v)) {
      if (isObj(x) || Array.isArray(x)) continue;
      const set = (val: unknown, kind: string): readonly [string, Asl] => { const w = clone(asl); getAt(w, at)[k] = val; return [kind, w]; };
      if (NUM_KEYS.has(k) || (typeof x === 'number' && k !== 'Result')) for (const n of NUMBERS) yield set(n, 'number');
      else if (k === 'QueryLanguage') for (const q of QLS) yield set(q, 'query-language');
      else if (k === 'Resource') for (const r of ARNS) yield set(r, 'resource');
      else if (k === 'Timestamp' || k === 'TimestampEquals') for (const ts of TIMESTAMPS) yield set(ts, 'timestamp');
      else if (/Path$/.test(k) || k === 'Variable' || k.endsWith('.$')) for (const p of PATHS) yield set(p, 'path');
      else if (typeof x === 'boolean') for (const b of [!x, 'true', 1]) yield set(b, 'boolean');
      else if (k === 'StartAt' || k === 'Next' || k === 'Default') for (const s of ['MISSING', '', 'a'.repeat(81)]) yield set(s, 'transition');
      else if (typeof x === 'string') for (const s of ['', ' ', 'a'.repeat(81), '{% $states.input %}']) yield set(s, 'string');
    }
  }
}

/** 状態名の長さ・文字（80 の両側、制御文字、空）。 */
function* gStateNames(asl: Asl): Gen {
  if (!isObj(asl.States) || typeof asl.StartAt !== 'string' || !(asl.StartAt in asl.States)) return;
  for (const name of ['a'.repeat(80), 'a'.repeat(81), '', ' ', 'a b', 'a\u0001', 'é', '$', 'a.b']) {
    const w = clone(asl);
    const old = w.StartAt;
    const text = JSON.stringify(w).split(`"${old}"`).join(JSON.stringify(name));
    yield ['state-name', JSON.parse(text)];
  }
}

const ASL_GENS = [gOmission, gEmpty, gTypes, gFields, gScalars, gStateNames];

const LOG_ROLE_POLICY = {
  PolicyName: 'logs',
  PolicyDocument: {
    Version: '2012-10-17',
    Statement: [{
      Effect: 'Allow',
      Action: ['logs:CreateLogDelivery', 'logs:GetLogDelivery', 'logs:UpdateLogDelivery', 'logs:DeleteLogDelivery', 'logs:ListLogDeliveries',
        'logs:PutLogEvents', 'logs:PutResourcePolicy', 'logs:DescribeResourcePolicies', 'logs:DescribeLogGroups', 'logs:CreateLogStream'],
      Resource: '*',
    }],
  },
};

/** ステートマシンの ASL 以外の項目（名前・種類・トレース・ロギング・暗号化）。 */
function* gProps(template: any): Iterable<Mutant> {
  const p = propsOf(template);
  const put = (kind: string, props: Record<string, any>): Mutant => [kind, withProps(template, props)];
  for (const t of ['STANDARD', 'EXPRESS', 'express', 'SYNC']) yield put('state-machine-type', { ...p, StateMachineType: t });
  for (const n of ['a', 'a'.repeat(80), 'a'.repeat(81), 'a b', 'a-b_c.d', 'テスト', 'a/b', 'a:b', 'a*b', 'a\u0001', '']) {
    yield put('state-machine-name', { ...p, StateMachineName: n });
  }
  for (const e of [true, false, 'true']) yield put('tracing', { ...p, TracingConfiguration: { Enabled: e } });
  yield put('tracing', { ...p, TracingConfiguration: {} });
  for (const enc of [{ Type: 'AWS_OWNED_KEY' }, { Type: 'AWS_OWNED_KEY', KmsDataKeyReusePeriodSeconds: 300 }, { Type: 'CUSTOMER_MANAGED_KMS_KEY' },
    { Type: 'CUSTOMER_MANAGED_KMS_KEY', KmsKeyId: 'alias/x' }, { Type: 'CUSTOMER_MANAGED_KMS_KEY', KmsKeyId: 'arn:aws:kms:eu-west-1:000000000000:key/11111111-1111-1111-1111-111111111111' },
    { Type: 'aws_owned_key' }, {}]) {
    yield put('encryption', { ...p, EncryptionConfiguration: enc });
  }
  if (isObj(p.EncryptionConfiguration) && p.EncryptionConfiguration.KmsKeyId !== undefined) {
    for (const s of [59, 60, 300, 900, 901, 0]) {
      yield put('reuse-period', { ...p, EncryptionConfiguration: { ...p.EncryptionConfiguration, KmsDataKeyReusePeriodSeconds: s } });
    }
  }
  // ロギング: ロググループとロギング権限のあるロールをテンプレートに足して、レベルと宛先を振る
  const t = clone(template);
  const roleId = Object.keys(t.Resources).find((k) => t.Resources[k].Type === ROLE);
  if (roleId && !Object.values<any>(t.Resources).some((r) => r.Type === LOG_GROUP)) {
    t.Resources[roleId].Properties.Policies = [...(t.Resources[roleId].Properties.Policies ?? []), clone(LOG_ROLE_POLICY)];
    t.Resources.CdkpfLogs = { Type: LOG_GROUP, Properties: { RetentionInDays: 1 } };
  }
  const lgId = Object.keys(t.Resources).find((k) => t.Resources[k].Type === LOG_GROUP);
  if (lgId) {
    const arn = { 'Fn::GetAtt': [lgId, 'Arn'] };
    const dest = (a: unknown) => [{ CloudWatchLogsLogGroup: { LogGroupArn: a } }];
    const variants: Record<string, unknown>[] = [];
    for (const level of ['ALL', 'ERROR', 'FATAL', 'OFF', 'all']) {
      variants.push({ Level: level, Destinations: dest(arn) }, { Level: level, IncludeExecutionData: true, Destinations: dest(arn) });
    }
    variants.push({ Level: 'ALL' }, { Level: 'OFF' }, { Level: 'ALL', Destinations: [] }, { Level: 'ALL', Destinations: [...dest(arn), ...dest(arn)] },
      { Level: 'ALL', Destinations: [{}] }, { Level: 'ALL', Destinations: [{ CloudWatchLogsLogGroup: {} }] },
      { Level: 'ALL', Destinations: dest({ 'Fn::Sub': `arn:aws:logs:\${AWS::Region}:\${AWS::AccountId}:log-group:\${${lgId}}` }) },
      { Level: 'ALL', Destinations: dest({ 'Fn::Sub': `arn:aws:logs:\${AWS::Region}:\${AWS::AccountId}:log-group:\${${lgId}}:*` }) },
      { Level: 'ALL', Destinations: dest('arn:aws:logs:us-east-1:000000000000:log-group:missing:*') },
      { IncludeExecutionData: true, Destinations: dest(arn) }, {});
    const tp = propsOf(t);
    for (const lc of variants) yield ['logging', withProps(t, { ...tp, LoggingConfiguration: lc })];
    for (const n of ['a'.repeat(80), 'a'.repeat(81), 'テスト', 'a b', 'a.b']) {
      yield ['logging-name', withProps(t, { ...tp, StateMachineName: n, LoggingConfiguration: { Level: 'ALL', Destinations: dest(arn) } })];
    }
  }
  // 定義の持ち方
  const asl = aslOf(template);
  if (asl) {
    { const { DefinitionString: _d, ...noString } = p; yield put('definition-form', { ...noString, Definition: asl }); }
    const { DefinitionString: _s, ...rest } = p;
    yield put('definition-form', rest);
    yield put('definition-form', { ...p, DefinitionString: '' });
    yield put('definition-form', { ...p, DefinitionString: 'not json' });
    yield put('definition-form', { ...p, DefinitionString: '[]' });
    yield put('definition-form', { ...p, DefinitionString: JSON.stringify(asl).replace(/"End":true/, '"End":${e}'), DefinitionSubstitutions: { e: true } });
  }
  const { RoleArn: _r, ...noRole } = p;
  yield put('role', noRole);
  yield put('role', { ...p, RoleArn: 'arn:aws:iam::000000000000:role/missing' });
  yield put('role', { ...p, RoleArn: 'not-an-arn' });
  yield put('tags', { ...p, Tags: [{ Key: 'k', Value: 'v' }] });
  yield put('tags', { ...p, Tags: [{ Key: 'aws:k', Value: 'v' }] });
}

/** Activity の名前と暗号化。 */
function* gActivity(template: any): Iterable<Mutant> {
  const t = clone(template);
  const id = Object.keys(t.Resources).find((k) => t.Resources[k].Type === ACTIVITY);
  if (!id) return;
  const base = t.Resources[id].Properties ?? {};
  const put = (kind: string, props: Record<string, any>): Mutant => { const x = clone(t); x.Resources[id].Properties = props; return [kind, x]; };
  for (const n of ['a', 'a'.repeat(80), 'a'.repeat(81), 'a b', 'a/b', 'テスト', 'a-b_c.d', '']) yield put('activity-name', { ...base, Name: n });
  for (const enc of [{ Type: 'AWS_OWNED_KEY' }, { Type: 'AWS_OWNED_KEY', KmsDataKeyReusePeriodSeconds: 300 }, { Type: 'CUSTOMER_MANAGED_KMS_KEY' }, {}]) {
    yield put('activity-encryption', { ...base, EncryptionConfiguration: enc });
  }
}

/** 分岐ごとの fail テンプレート（templates/fail.<name>.template.json）も対照に入れる。 */
function branchFails(ruleId: string): Mutant[] {
  const dir = path.join(__dirname, '..', '..', 'rules', 'stepfunctions', ruleId, 'templates');
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter((f) => /^fail\..+\.template\.json$/.test(f)).sort()
    .map((f) => [`base-${f.replace(/\.template\.json$/, '')}`, JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'))] as const);
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const P = 'pf-sfn-';

export const sfnStateMachine: ApiFamily = {
  name: 'sfn-statemachine',
  resourceTypes: [STATE_MACHINE, ACTIVITY, ROLE, LOG_GROUP, KEY],
  selectRules: (ids) => ids.filter((id) => id.startsWith(P)).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail) {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    yield* branchFails(ruleId);
    const asl = aslOf(pass);
    if (asl) for (const g of ASL_GENS) for (const [kind, a] of g(asl)) yield [kind, withAsl(pass, a)];
    // fail 側の ASL から 1 つずつ外す（違反がどこまで本質かを見る）
    const failAsl = aslOf(fail);
    if (failAsl) for (const [kind, a] of gOmission(failAsl, 'fail-omission')) yield [kind, withAsl(fail, a)];
    yield* gProps(pass);
    yield* gActivity(pass);
    yield* gActivity(fail);
  },
  *removalCandidates(template): Iterable<Mutant> {
    const p = propsOf(template);
    for (const k of Object.keys(p)) {
      if (k === 'DefinitionString' || k === 'Definition') continue;
      const n = clone(p); delete n[k]; yield [`remove ${k}`, withProps(template, n)];
    }
    const asl = aslOf(template);
    if (asl) for (const [, a] of gOmission(asl)) yield ['remove ASL field', withAsl(template, a)];
    // 使われていない前提リソースを外す
    const text = JSON.stringify(Object.values<any>(template.Resources).filter((r) => r.Type === STATE_MACHINE || r.Type === ACTIVITY));
    for (const id of Object.keys(template.Resources)) {
      const type = template.Resources[id].Type;
      if (type === STATE_MACHINE || type === ACTIVITY) {
        if (Object.keys(template.Resources).filter((k) => [STATE_MACHINE, ACTIVITY].includes(template.Resources[k].Type)).length < 2) continue;
      } else if (text.includes(`"${id}"`) || text.includes(`\${${id}`)) continue;
      const t = clone(template);
      delete t.Resources[id];
      for (const r of Object.values(t.Resources) as any[]) if (r.DependsOn === id) delete r.DependsOn;
      yield [`remove resource ${id}`, t];
    }
  },
  focus: (template) => toApiInput(template),
};
