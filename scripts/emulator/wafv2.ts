/**
 * emulator-sweep の WAFv2 ファミリー（AWS::WAFv2::IPSet / RegexPatternSet / RuleGroup / WebACL / LoggingConfiguration /
 * WebACLAssociation）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの `AWS::Logs::LogGroup`（ログの送り先。エミュレータの
 * PutLoggingConfiguration はロググループを引く、2026-12-14 に実測）をエミュレータの CloudWatch Logs に作り、続けて
 * `CreateIPSet` / `CreateRegexPatternSet` / `CreateRuleGroup` / `CreateWebACL` / `PutLoggingConfiguration` /
 * `AssociateWebACL` を参照される側から順に送る（同じ種類の中は論理 ID 順）。読み戻しは `GetIPSet` / `GetRegexPatternSet` /
 * `GetRuleGroup` / `GetWebACL` / `ListTagsForResource` / `GetLoggingConfiguration` / `GetWebACLForResource`。後片付けは逆順。
 *
 * プロパティの名前と形は CloudFormation と API でほぼ同じ（PascalCase）。CloudFormation のレジストリスキーマ
 * （aws-wafv2-*.json）と SDK のモデル（client-wafv2 3.1189.0）を 2026-12-14 に機械的に突き合わせた違いは次だけで、
 * ここで写す: `*ReferenceStatement.Arn` -> `ARN`、`ByteMatchStatement.SearchString`（文字列）/ `SearchStringBase64` ->
 * SDK の blob `SearchString`、RegexPatternSet の `RegularExpressionList`（文字列の list）-> `[{ RegexString }]`、
 * LoggingConfiguration の本体は `PutLoggingConfiguration` の `LoggingConfiguration` に包む。読み取り専用の
 * `Arn` / `Id` / `Capacity`（WebACL）/ `LabelNamespace` / `AvailableLabels` / `ConsumedLabels` /
 * `ManagedByFirewallManager` と、SDK にしか無い項目（`LogType` / `LogScope` など）は MapperError にする。
 * それ以外は SDK のスキーマに沿って歩き、スキーマに無い項目は MapperError にする（黙って捨てない）。
 *
 * 名前（WAF の Name と LogGroupName）は呼び出しごとに英数字を同じ種類の乱数の文字に置き換える（長さ・記号・大小の
 * 関係は保つ。`aws-waf-logs-` の接頭辞はそのまま）。WAF の名前はスコープ内で一意で、消し損ねがあると次の呼び出しが
 * WAFDuplicateItemException になるため。テンプレートの中で同じ名前は同じ名前に置き換わる（重複の判定は残る）。
 * 書かれていなければ CloudFormation と同じく生成する。
 *
 * API Gateway の RestApi / Method / Deployment / Stage は呼ばない代役（Ref と GetAtt の値の形だけ正しい）。
 * エミュレータ 1.0.1111 の AssociateWebACL は API Gateway のステージを引かない（存在しないステージの ARN が通る、
 * 2026-12-14 に実測）ので、関連付けの判定はできる。ALB / Lambda / SQS / EC2 などほかのリソースは MapperError。
 * 参照: Ref / Fn::GetAtt（作ったリソースの値はトークンにして呼び出し時に置き換える）/ Fn::Sub / Fn::Join /
 * Fn::Select / Fn::Split（`AWS::StackId` は固定の値）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as apigw from '@aws-sdk/client-api-gateway';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as cwl from '@aws-sdk/client-cloudwatch-logs';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as waf from '@aws-sdk/client-wafv2';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

export const IPSET = 'AWS::WAFv2::IPSet';
export const REGEX = 'AWS::WAFv2::RegexPatternSet';
export const RG = 'AWS::WAFv2::RuleGroup';
export const ACL = 'AWS::WAFv2::WebACL';
export const LOGCFG = 'AWS::WAFv2::LoggingConfiguration';
export const ASSOC = 'AWS::WAFv2::WebACLAssociation';
export const LG = 'AWS::Logs::LogGroup';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const STACK_ID = `arn:aws:cloudformation:${REGION}:${EMULATOR_ACCOUNT}:stack/cdkpf/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0`;

type Kind = 'lg' | 'api' | 'apim' | 'apid' | 'apis' | 'ipset' | 'regex' | 'rg' | 'acl' | 'log' | 'assoc';
type WafKind = 'ipset' | 'regex' | 'rg' | 'acl';
/** 作る順（参照される側が先）。 */
const KINDS: readonly Kind[] = ['lg', 'api', 'apim', 'apid', 'apis', 'ipset', 'regex', 'rg', 'acl', 'log', 'assoc'];
const KIND_OF: Readonly<Record<string, Kind>> = {
  [LG]: 'lg',
  'AWS::ApiGateway::RestApi': 'api',
  'AWS::ApiGateway::Method': 'apim',
  'AWS::ApiGateway::Deployment': 'apid',
  'AWS::ApiGateway::Stage': 'apis',
  [IPSET]: 'ipset',
  [REGEX]: 'regex',
  [RG]: 'rg',
  [ACL]: 'acl',
  [LOGCFG]: 'log',
  [ASSOC]: 'assoc',
};
export const WAF_TYPES: readonly string[] = [IPSET, REGEX, RG, ACL, LOGCFG, ASSOC];
/** Ref と Fn::GetAtt で返る値。 */
const ATTRS: Readonly<Record<Kind, readonly string[]>> = {
  lg: ['Ref', 'Arn'],
  api: ['Ref', 'RootResourceId'],
  apim: ['Ref'],
  apid: ['Ref'],
  apis: ['Ref'],
  ipset: ['Ref', 'Arn', 'Id'],
  regex: ['Ref', 'Arn', 'Id'],
  rg: ['Ref', 'Arn', 'Id', 'LabelNamespace'],
  acl: ['Ref', 'Arn', 'Id', 'LabelNamespace'],
  log: ['Ref'],
  assoc: ['Ref'],
};
const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Uint8Array);

// ---------------------------------------------------------------- tokens and intrinsics

/** 呼び出しのときにしか決まらない値はトークンにしておく（API 入力は決定的、call が置き換える）。 */
export const attToken = (id: string, attr: string) => `\${cdkpf:att:${id}.${attr}}`;
const TOKEN_RE = /\$\{cdkpf:att:([^.}]+)\.([^}]+)\}/g;
/** 書かれていない名前（CloudFormation が生成する）。 */
export const genName = (id: string) => `cdkpf-${id}-GEN`;

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
  'AWS::StackId': STACK_ID,
};

export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (typeof v === 'string') {
    if (v.includes('{{resolve:')) throw new MapperError(`${where}: dynamic reference ${v} is not mapped`);
    return v;
  }
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const ref = (id: string, attr?: string): string | undefined => {
    const k = KIND_OF[resources[id]?.Type];
    if (k === undefined) return undefined;
    const a = attr ?? 'Ref';
    return ATTRS[k].includes(a) ? attToken(id, a) : undefined;
  };
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    const r = typeof v.Ref === 'string' ? ref(v.Ref) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    const r = typeof id === 'string' && typeof attr === 'string' ? ref(id, attr) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, attr] = name.split('.');
      const r = ref(id, attr);
      if (r !== undefined) return r;
      throw new MapperError(`${where}: Fn::Sub variable \${${name}} cannot be resolved`);
    });
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = resolveValue(j[1], resources, `${where}.Fn::Join`);
    if (!Array.isArray(parts)) throw new MapperError(`${where}: Fn::Join of a non-list`);
    return parts.map((p, i) => { if (typeof p !== 'string') throw new MapperError(`${where}.Fn::Join[${i}]: not a string`); return p; }).join(j[0]);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Split') {
    const s = v['Fn::Split'];
    if (!Array.isArray(s) || s.length !== 2 || typeof s[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Split`);
    const str = resolveValue(s[1], resources, `${where}.Fn::Split`);
    if (typeof str !== 'string') throw new MapperError(`${where}: Fn::Split of a non-string`);
    return str.split(s[0]);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Select') {
    const s = v['Fn::Select'];
    if (!Array.isArray(s) || s.length !== 2) throw new MapperError(`${where}: malformed Fn::Select`);
    const list = resolveValue(s[1], resources, `${where}.Fn::Select`);
    const i = Number(s[0]);
    if (!Array.isArray(list) || !Number.isInteger(i) || i < 0 || i >= list.length) throw new MapperError(`${where}: Fn::Select out of range`);
    return list[i];
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], resources, `${where}.${k}`);
  return out;
}

// ---------------------------------------------------------------- SDK-schema-driven mapping

const deref = (s: any): any => {
  let x = s;
  while (typeof x === 'function') x = x();
  if (Array.isArray(x) && x.length === 2 && typeof x[0] === 'function') return deref(x[0]);
  if (Array.isArray(x) && x[0] === 0 && x.length === 5 && typeof x[4] === 'number') return x[4];
  return x;
};

const BLOB = 21;

function toBlob(v: unknown, where: string): Uint8Array {
  if (typeof v !== 'string') throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
  return new Uint8Array(Buffer.from(v, 'utf8'));
}

/**
 * CloudFormation の値を SDK スキーマの型に写す。知らない項目は MapperError。
 * 名前の違いは 2 つだけ: `Arn` -> `ARN`（参照ステートメント）、`SearchStringBase64` -> blob の `SearchString`。
 */
export function toShape(v: unknown, schema: any, where: string): unknown {
  const s = deref(schema);
  if (typeof s === 'number') {
    if (s & 64) {
      if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
      return v.map((x, i) => toShape(x, s & ~64, `${where}[${i}]`));
    }
    if (s & 128) {
      if (!isObj(v)) throw new MapperError(`${where}: not a map`);
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, s & ~128, `${where}.${k}`)]));
    }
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
    if (s === BLOB) return toBlob(v, where);
    throw new MapperError(`${where}: unsupported schema type ${s}`);
  }
  if (Array.isArray(s) && (s[0] === 3 || s[0] === 4)) {
    if (!isObj(v)) throw new MapperError(`${where}: not an object`);
    const names: string[] = s[4];
    const types: any[] = s[5];
    const out: Record<string, unknown> = {};
    if ('SearchStringBase64' in v && 'SearchString' in v) throw new MapperError(`${where}: both SearchString and SearchStringBase64`);
    for (const [k, x] of Object.entries(v)) {
      if (k === 'SearchStringBase64' && names.includes('SearchString')) {
        if (typeof x !== 'string') throw new MapperError(`${where}.${k}: not a string`);
        out.SearchString = new Uint8Array(Buffer.from(x, 'base64'));
        continue;
      }
      const name = k === 'Arn' && names.includes('ARN') ? 'ARN' : k;
      const i = names.indexOf(name);
      if (i < 0) throw new MapperError(`unhandled fields in ${where}: ${k}`);
      out[name] = toShape(x, types[i], `${where}.${k}`);
    }
    return out;
  }
  if (Array.isArray(s) && s[0] === 1) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => toShape(x, s[4], `${where}[${i}]`));
  }
  if (Array.isArray(s) && s[0] === 2) {
    if (!isObj(v)) throw new MapperError(`${where}: not a map`);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toShape(x, s[5], `${where}.${k}`)]));
  }
  throw new MapperError(`${where}: unsupported schema ${JSON.stringify(s)?.slice(0, 60)}`);
}

const SCHEMA: Readonly<Record<WafKind | 'log', any>> = {
  ipset: (waf as any)['CreateIPSetRequest$'],
  regex: (waf as any)['CreateRegexPatternSetRequest$'],
  rg: (waf as any)['CreateRuleGroupRequest$'],
  acl: (waf as any)['CreateWebACLRequest$'],
  log: (waf as any)['LoggingConfiguration$'],
};
/** CloudFormation で書けない項目（読み取り専用か、SDK にしか無い）。書かれていたら MapperError。 */
const FORBIDDEN: Readonly<Record<WafKind | 'log', readonly string[]>> = {
  ipset: ['Arn', 'Id'],
  regex: ['Arn', 'Id'],
  rg: ['Arn', 'Id', 'LabelNamespace', 'AvailableLabels', 'ConsumedLabels'],
  acl: ['Arn', 'Id', 'Capacity', 'LabelNamespace'],
  log: ['ManagedByFirewallManager', 'LogType', 'LogScope'],
};
/** CloudFormation の RedactedFields に書ける FieldToMatch（レジストリスキーマ）。 */
const REDACTED_FIELDS = ['Method', 'QueryString', 'SingleHeader', 'UriPath'];

// ---------------------------------------------------------------- mapper

export interface ResourceCall { readonly logicalId: string; readonly kind: Kind; readonly input: Record<string, unknown> }

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const p = props === undefined ? {} : props;
  const where = `${logicalId}.Properties`;
  if (!isObj(p)) throw new MapperError(`${where}: not an object`);
  const r = resolveValue(p, resources, where) as Record<string, any>;
  if (kind === 'lg') {
    only(r, ['LogGroupName', 'RetentionInDays', 'Tags'], where);
    if (r.LogGroupName !== undefined && typeof r.LogGroupName !== 'string') throw new MapperError(`${where}.LogGroupName: not a string`);
    return { logicalId, kind, input: { logGroupName: r.LogGroupName ?? genName(logicalId) } };
  }
  if (kind === 'api') {
    only(r, ['Name', 'Description'], where);
    return { logicalId, kind, input: { name: r.Name ?? genName(logicalId) } };
  }
  if (kind === 'apim') {
    only(r, ['RestApiId', 'ResourceId', 'HttpMethod', 'AuthorizationType', 'Integration', 'MethodResponses'], where);
    if (r.Integration !== undefined) {
      if (!isObj(r.Integration)) throw new MapperError(`${where}.Integration: not an object`);
      only(r.Integration, ['Type', 'RequestTemplates', 'IntegrationResponses'], `${where}.Integration`);
      if (r.Integration.Type !== 'MOCK') throw new MapperError(`${where}.Integration.Type: only MOCK is mapped`);
    }
    return {
      logicalId,
      kind,
      input: {
        restApiId: r.RestApiId,
        resourceId: r.ResourceId,
        httpMethod: r.HttpMethod,
        authorizationType: r.AuthorizationType ?? 'NONE',
        ...(r.Integration ? { integration: { type: 'MOCK', requestTemplates: r.Integration.RequestTemplates } } : {}),
      },
    };
  }
  if (kind === 'apid') {
    only(r, ['RestApiId', 'StageName', 'Description'], where);
    return { logicalId, kind, input: { restApiId: r.RestApiId, ...(r.StageName !== undefined ? { stageName: r.StageName } : {}) } };
  }
  if (kind === 'apis') {
    only(r, ['RestApiId', 'StageName', 'DeploymentId', 'Description'], where);
    return { logicalId, kind, input: { restApiId: r.RestApiId, stageName: r.StageName, deploymentId: r.DeploymentId } };
  }
  if (kind === 'assoc') {
    only(r, ['ResourceArn', 'WebACLArn'], where);
    for (const k of ['ResourceArn', 'WebACLArn']) if (typeof r[k] !== 'string') throw new MapperError(`${where}.${k}: not a string`);
    return { logicalId, kind, input: { ResourceArn: r.ResourceArn, WebACLArn: r.WebACLArn } };
  }
  const bad = Object.keys(r).filter((k) => FORBIDDEN[kind].includes(k));
  if (bad.length) throw new MapperError(`unhandled fields in ${where}: ${bad.join(', ')}`);
  if (kind === 'log') {
    if (Array.isArray(r.RedactedFields)) {
      r.RedactedFields.forEach((f: unknown, i: number) => { if (isObj(f)) only(f, REDACTED_FIELDS, `${where}.RedactedFields[${i}]`); });
    }
    return { logicalId, kind, input: { LoggingConfiguration: toShape(r, SCHEMA.log, where) } };
  }
  let rest = r;
  if (kind === 'regex' && Array.isArray(r.RegularExpressionList)) {
    rest = {
      ...r,
      RegularExpressionList: r.RegularExpressionList.map((x: unknown, i: number) => {
        if (typeof x !== 'string') throw new MapperError(`${where}.RegularExpressionList[${i}]: not a string`);
        return { RegexString: x };
      }),
    };
  }
  const input = toShape(rest, SCHEMA[kind], where) as Record<string, unknown>;
  if (input.Name === undefined) input.Name = genName(logicalId);
  return { logicalId, kind, input };
}

export function toApiInput(template: any): ResourceCall[] {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Record<string, any> = template.Resources;
  const calls: ResourceCall[] = [];
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    calls.push(mapResource(String(r.Type), r.Properties, id, resources));
  }
  if (!calls.some((c) => WAF_TYPES.includes(resources[c.logicalId].Type))) throw new MapperError('no AWS::WAFv2 resource');
  calls.sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  return calls;
}

// ---------------------------------------------------------------- names and tokens at call time

const WAF_LOG_PREFIX = 'aws-waf-logs-';

/**
 * 名前の英数字を呼び出しごとの鍵で同じ種類の文字にずらす（位置ごとに同じずらし幅なので、長さ・記号・大小の関係と
 * 「同じ名前は同じ名前」が保たれる）。`aws-waf-logs-` の接頭辞は残す。
 */
export function scramble(name: string, key: Uint8Array): string {
  const keep = name.toLowerCase().startsWith(WAF_LOG_PREFIX) ? WAF_LOG_PREFIX.length : 0;
  let out = name.slice(0, keep);
  for (let i = keep; i < name.length; i++) {
    const c = name[i];
    const k = key[i % key.length];
    if (c >= 'a' && c <= 'z') out += String.fromCharCode(97 + ((c.charCodeAt(0) - 97 + k) % 26));
    else if (c >= 'A' && c <= 'Z') out += String.fromCharCode(65 + ((c.charCodeAt(0) - 65 + k) % 26));
    else if (c >= '0' && c <= '9') out += String.fromCharCode(48 + ((c.charCodeAt(0) - 48 + k) % 10));
    else out += c;
  }
  return out;
}

/** 値の中の名前（文字列全体、または ARN の `:` / `/` 区切りの 1 区切り）を置き換える。 */
export function renameIn<T>(v: T, names: ReadonlyMap<string, string>): T {
  const s = (x: string): string => {
    const whole = names.get(x);
    if (whole !== undefined) return whole;
    if (!/[:/]/.test(x)) return x;
    return x.split(/([:/])/).map((seg) => names.get(seg) ?? seg).join('');
  };
  const walk = (x: unknown): unknown => {
    if (typeof x === 'string') return s(x);
    if (x instanceof Uint8Array) return x;
    if (Array.isArray(x)) return x.map(walk);
    if (isObj(x)) return Object.fromEntries(Object.entries(x).map(([k, y]) => [k, walk(y)]));
    return x;
  };
  return walk(v) as T;
}

/** トークンを実際の値に置き換える。 */
export function replaceTokens<T>(v: T, values: Record<string, Record<string, string>>): T {
  const s = (x: string) => x.replace(TOKEN_RE, (m, id: string, attr: string) => {
    const y = values[id]?.[attr];
    if (y === undefined) throw new MapperError(`unresolved ${m}`);
    return y;
  });
  const walk = (x: unknown): unknown => {
    if (typeof x === 'string') return s(x);
    if (x instanceof Uint8Array) return x;
    if (Array.isArray(x)) return x.map(walk);
    if (isObj(x)) return Object.fromEntries(Object.entries(x).map(([k, y]) => [k, walk(y)]));
    return x;
  };
  return walk(v) as T;
}

/** IPv6 の CIDR を省略なしの小文字に（エミュレータは `2001:db8::/32` を `2001:0db8:0000:...:0000/32` で返す）。 */
export function expandCidr(cidr: string): string {
  const [ip, len] = cidr.split('/');
  if (!ip.includes(':')) return cidr;
  const [head, tail] = ip.includes('::') ? ip.split('::') : [ip, undefined];
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const groups = tail === undefined ? h : [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t];
  const full = groups.map((g) => g.toLowerCase().padStart(4, '0')).join(':');
  return len === undefined ? full : `${full}/${len}`;
}

/**
 * 比較用: blob は base64 に、ロググループの ARN の末尾 `:*` は落とし、IP セットの Addresses は順序を問わない
 * （エミュレータは並べ替えて返す）。
 */
export function comparable(v: unknown): unknown {
  if (v instanceof Uint8Array) return Buffer.from(v).toString('base64');
  if (typeof v === 'string') return /^arn:[^:]+:logs:.*:log-group:.*:\*$/.test(v) ? v.slice(0, -2) : v;
  if (Array.isArray(v)) return v.map(comparable);
  if (isObj(v)) {
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k,
      k === 'Addresses' && Array.isArray(x) && x.every((y) => typeof y === 'string') ? x.map(expandCidr).sort() : comparable(x)]));
  }
  return v;
}

// ---------------------------------------------------------------- emulator call

interface Clients { readonly waf: waf.WAFV2Client; readonly logs: cwl.CloudWatchLogsClient; readonly apigw: apigw.APIGatewayClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const cfg = clientConfig(conn);
    const host = new URL(conn.endpoint).hostname;
    c = { waf: new waf.WAFV2Client(cfg), logs: new cwl.CloudWatchLogsClient(cfg), apigw: new apigw.APIGatewayClient(cfg) };
    localOnly(c.waf, host);
    localOnly(c.apigw, host);
    localOnly(c.logs, host);
    clientCache.set(conn, c);
  }
  return c;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const randomId = (n: number) => Array.from(randomBytes(n), (b) => 'abcdefghijklmnopqrstuvwxyz0123456789'[b % 36]).join('');

interface Made { readonly arn: string; readonly id: string; readonly name: string; readonly scope: string; readonly labelNamespace?: string }

async function createWaf(c: waf.WAFV2Client, kind: WafKind, input: Record<string, unknown>): Promise<Made> {
  const cmd = kind === 'ipset' ? new waf.CreateIPSetCommand(input as any)
    : kind === 'regex' ? new waf.CreateRegexPatternSetCommand(input as any)
      : kind === 'rg' ? new waf.CreateRuleGroupCommand(input as any)
        : new waf.CreateWebACLCommand(input as any);
  const r: any = await c.send(cmd as any);
  const s = r.Summary;
  return { arn: s.ARN, id: s.Id, name: s.Name, scope: String(input.Scope) };
}

async function getWaf(c: waf.WAFV2Client, kind: WafKind, m: Made): Promise<{ body: any; lockToken: string }> {
  const q = { Name: m.name, Scope: m.scope as waf.Scope, Id: m.id };
  if (kind === 'ipset') { const r = await c.send(new waf.GetIPSetCommand(q)); return { body: r.IPSet, lockToken: r.LockToken! }; }
  if (kind === 'regex') { const r = await c.send(new waf.GetRegexPatternSetCommand(q)); return { body: r.RegexPatternSet, lockToken: r.LockToken! }; }
  if (kind === 'rg') { const r = await c.send(new waf.GetRuleGroupCommand(q)); return { body: r.RuleGroup, lockToken: r.LockToken! }; }
  const r = await c.send(new waf.GetWebACLCommand(q));
  return { body: r.WebACL, lockToken: r.LockToken! };
}

/** 消す。使用中（参照する側がまだ消えきっていない）なら少し待ってやり直す。 */
async function removeWaf(c: waf.WAFV2Client, kind: WafKind, m: Made): Promise<void> {
  for (let i = 0; i < 10; i++) {
    try {
      const { lockToken } = await getWaf(c, kind, m);
      const q = { Name: m.name, Scope: m.scope as waf.Scope, Id: m.id, LockToken: lockToken };
      if (kind === 'ipset') await c.send(new waf.DeleteIPSetCommand(q));
      else if (kind === 'regex') await c.send(new waf.DeleteRegexPatternSetCommand(q));
      else if (kind === 'rg') await c.send(new waf.DeleteRuleGroupCommand(q));
      else await c.send(new waf.DeleteWebACLCommand(q));
      return;
    } catch (e) {
      const se = serviceError(e);
      if (se?.code === 'WAFNonexistentItemException') return;
      if (!['WAFAssociatedItemException', 'WAFOptimisticLockException', 'WAFUnavailableEntityException', 'ThrottlingException'].includes(se?.code ?? '')) throw e;
      await sleep(300);
    }
  }
}

/** API Gateway の前提（ステージは AssociateWebACL が引く）。Ref / GetAtt の値を返す。 */
async function createApi(c: apigw.APIGatewayClient, kind: 'api' | 'apim' | 'apid' | 'apis', send: Record<string, any>, cleanup: (() => Promise<unknown>)[]): Promise<Record<string, string>> {
  if (kind === 'api') {
    const r = await c.send(new apigw.CreateRestApiCommand({ name: String(send.name) }));
    cleanup.push(() => c.send(new apigw.DeleteRestApiCommand({ restApiId: r.id! })));
    return { Ref: r.id!, RootResourceId: r.rootResourceId! };
  }
  if (kind === 'apim') {
    const { integration, ...m } = send;
    await c.send(new apigw.PutMethodCommand(m as any));
    if (integration) await c.send(new apigw.PutIntegrationCommand({ restApiId: m.restApiId, resourceId: m.resourceId, httpMethod: m.httpMethod, ...integration }));
    return { Ref: randomId(10) };
  }
  if (kind === 'apid') {
    const r = await c.send(new apigw.CreateDeploymentCommand(send as any));
    return { Ref: r.id! };
  }
  await c.send(new apigw.CreateStageCommand(send as any));
  return { Ref: String(send.stageName) };
}

/** 往復比較の見え方（送ったもののうち Get の本体に戻るはずの部分）。 */
export function roundTripView(input: Record<string, unknown>): Record<string, unknown> {
  const { Scope: _s, Tags: _t, ...rest } = input;
  return rest;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let calls: ResourceCall[];
  try {
    calls = toApiInput(template);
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
    if (se.status >= 500) return fail(stage, e);
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  // 名前（書かれた値 -> 呼び出しごとの値）
  const key = randomBytes(64);
  const names = new Map<string, string>();
  for (const r of calls) {
    const n = r.kind === 'lg' ? r.input.logGroupName : (r.kind === 'ipset' || r.kind === 'regex' || r.kind === 'rg' || r.kind === 'acl') ? r.input.Name : undefined;
    if (typeof n !== 'string' || names.has(n)) continue;
    names.set(n, n === genName(r.logicalId) ? `cdkpf-${r.logicalId}-${randomId(8)}` : scramble(n, key));
  }
  const values: Record<string, Record<string, string>> = {};
  const created: { kind: WafKind; logicalId: string; input: Record<string, unknown>; made: Made }[] = [];
  const logs: { logicalId: string; input: Record<string, unknown>; resourceArn: string }[] = [];
  const assocs: { logicalId: string; resourceArn: string; webAclArn: string }[] = [];
  try {
    for (const r of calls) {
      let send: Record<string, unknown>;
      try {
        send = renameIn(replaceTokens(r.input, values), names);
      } catch (e) {
        return fail('tokens', e);
      }
      if (r.kind === 'lg') {
        const name = String(send.logGroupName);
        try {
          await c.logs.send(new cwl.CreateLogGroupCommand({ logGroupName: name }));
        } catch (e) {
          return fail(`log group ${r.logicalId}`, e);
        }
        cleanup.push(() => c.logs.send(new cwl.DeleteLogGroupCommand({ logGroupName: name })));
        values[r.logicalId] = { Ref: name, Arn: `arn:aws:logs:${REGION}:${EMULATOR_ACCOUNT}:log-group:${name}:*` };
        continue;
      }
      if (r.kind === 'api' || r.kind === 'apim' || r.kind === 'apid' || r.kind === 'apis') {
        try {
          values[r.logicalId] = await createApi(c.apigw, r.kind, send, cleanup);
        } catch (e) {
          return fail(`api gateway ${r.logicalId}`, e);
        }
        continue;
      }
      if (r.kind === 'log') {
        try {
          await c.waf.send(new waf.PutLoggingConfigurationCommand(send as any));
        } catch (e) {
          return reject(e, `log ${r.logicalId}`);
        }
        const arn = String((send.LoggingConfiguration as any).ResourceArn);
        cleanup.push(() => c.waf.send(new waf.DeleteLoggingConfigurationCommand({ ResourceArn: arn })));
        values[r.logicalId] = { Ref: arn };
        logs.push({ logicalId: r.logicalId, input: send.LoggingConfiguration as Record<string, unknown>, resourceArn: arn });
        continue;
      }
      if (r.kind === 'assoc') {
        try {
          await c.waf.send(new waf.AssociateWebACLCommand(send as any));
        } catch (e) {
          return reject(e, `assoc ${r.logicalId}`);
        }
        const ra = String(send.ResourceArn);
        cleanup.push(() => c.waf.send(new waf.DisassociateWebACLCommand({ ResourceArn: ra })));
        values[r.logicalId] = { Ref: `${ra}|${String(send.WebACLArn)}` };
        assocs.push({ logicalId: r.logicalId, resourceArn: ra, webAclArn: String(send.WebACLArn) });
        continue;
      }
      const kind = r.kind;
      let made: Made;
      try {
        made = await createWaf(c.waf, kind, send);
      } catch (e) {
        return reject(e, `create ${kind} ${r.logicalId}`);
      }
      cleanup.push(() => removeWaf(c.waf, kind, made));
      let labelNamespace = '';
      if (kind === 'rg' || kind === 'acl') {
        try {
          labelNamespace = String((await getWaf(c.waf, kind, made)).body?.LabelNamespace ?? '');
        } catch (e) {
          return fail('get', e);
        }
      }
      values[r.logicalId] = { Ref: `${made.name}|${made.id}|${made.scope}`, Arn: made.arn, Id: made.id, LabelNamespace: labelNamespace };
      created.push({ kind, logicalId: r.logicalId, input: send, made });
    }
    const mismatches: string[] = [];
    for (const x of created) {
      let body: any;
      let tags: any[] | undefined;
      try {
        body = (await getWaf(c.waf, x.kind, x.made)).body;
        if (x.input.Tags !== undefined) tags = (await c.waf.send(new waf.ListTagsForResourceCommand({ ResourceARN: x.made.arn }))).TagInfoForResource?.TagList;
      } catch (e) {
        return fail('get', e);
      }
      mismatches.push(...subsetMismatches(canonicalJson(comparable(roundTripView(x.input))), canonicalJson(comparable(body)), `${x.logicalId}.`));
      if (x.input.Tags !== undefined) mismatches.push(...subsetMismatches(canonicalJson(x.input.Tags), canonicalJson(tags ?? []), `${x.logicalId}.Tags.`));
    }
    for (const x of logs) {
      let got: any;
      try {
        got = (await c.waf.send(new waf.GetLoggingConfigurationCommand({ ResourceArn: x.resourceArn }))).LoggingConfiguration;
      } catch (e) {
        return fail('get', e);
      }
      mismatches.push(...subsetMismatches(canonicalJson(comparable(x.input)), canonicalJson(comparable(got)), `${x.logicalId}.`));
    }
    for (const x of assocs) {
      let got: string | undefined;
      try {
        got = (await c.waf.send(new waf.GetWebACLForResourceCommand({ ResourceArn: x.resourceArn }))).WebACL?.ARN;
      } catch (e) {
        return fail('get', e);
      }
      if (got !== x.webAclArn) mismatches.push(`${x.logicalId}.WebACLArn: submitted ${x.webAclArn} != returned ${got}`);
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にするリソース（WAFv2 のリソース、論理 ID 順）。 */
export function targetsOf(template: any): string[] {
  const rs: Record<string, any> = template?.Resources ?? {};
  return Object.keys(rs).sort().filter((id) => WAF_TYPES.includes(rs[id]?.Type));
}

const propsAt = (template: any, id: string): Record<string, any> => {
  const p = template.Resources[id].Properties;
  return isObj(p) ? p : {};
};

function withProps(template: any, id: string, props: P): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type PathT = (string | number)[];
type Gen = Iterable<readonly [string, P]>;

const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));
/** 長い list は先頭 2 つと末尾だけ掘る（100 ルールの Web ACL で変異体が爆発しないように）。 */
const listIndices = (v: unknown[]): number[] => (v.length <= 4 ? v.map((_x, i) => i) : [0, 1, v.length - 1]);

function leaves(v: unknown, at: PathT = [], depth = 0): [PathT, unknown][] {
  if (depth > 16 || intrinsic(v)) return [];
  if (Array.isArray(v)) return listIndices(v).flatMap((i) => leaves(v[i], [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: PathT = [], depth = 0): [PathT, unknown][] {
  if (depth > 16) return [];
  const here: [PathT, unknown][] = at.length ? [[at, v]] : [];
  if (intrinsic(v)) return here;
  if (Array.isArray(v)) return [...here, ...listIndices(v).flatMap((i) => nodes(v[i], [...at, i], depth + 1))];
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
const ENUMS: Record<string, unknown[]> = {
  Scope: ['REGIONAL', 'CLOUDFRONT', 'regional'],
  IPAddressVersion: ['IPV4', 'IPV6', 'ipv4'],
  PositionalConstraint: ['EXACTLY', 'STARTS_WITH', 'ENDS_WITH', 'CONTAINS', 'CONTAINS_WORD', 'contains'],
  ComparisonOperator: ['EQ', 'NE', 'LE', 'LT', 'GE', 'GT', 'eq'],
  AggregateKeyType: ['IP', 'FORWARDED_IP', 'CUSTOM_KEYS', 'CONSTANT', 'ip'],
  OversizeHandling: ['CONTINUE', 'MATCH', 'NO_MATCH', 'continue'],
  MatchScope: ['ALL', 'KEY', 'VALUE', 'all'],
  InvalidFallbackBehavior: ['MATCH', 'NO_MATCH', 'EVALUATE_AS_STRING'],
  FallbackBehavior: ['MATCH', 'NO_MATCH', 'match'],
  Position: ['FIRST', 'LAST', 'ANY', 'first'],
  SensitivityLevel: ['LOW', 'HIGH', 'low'],
  Behavior: ['KEEP', 'DROP', 'keep'],
  Requirement: ['MEETS_ALL', 'MEETS_ANY', 'meets_all'],
  DefaultBehavior: ['KEEP', 'DROP', 'keep'],
  ContentType: ['TEXT_PLAIN', 'TEXT_HTML', 'APPLICATION_JSON', 'text_plain'],
  DefaultSizeInspectionLimit: ['KB_16', 'KB_32', 'KB_48', 'KB_64', 'KB_8'],
  Type: ['NONE', 'LOWERCASE', 'URL_DECODE', 'BASE64_DECODE', 'COMPRESS_WHITE_SPACE', 'HTML_ENTITY_DECODE', 'CMD_LINE', 'none'],
  Action: ['ALLOW', 'BLOCK', 'COUNT', 'CAPTCHA', 'CHALLENGE', 'EXCLUDED_AS_COUNT', 'allow'],
  CountryCodes: ['US', 'JP', 'XX', 'us'],
  VendorName: ['AWS', 'aws', 'NotAVendor'],
};

function numberSamples(key: string, v: number): number[] {
  const extra: Record<string, number[]> = {
    Priority: [0, -1, 2147483647],
    Limit: [9, 10, 100, 2000000000, 2000000001],
    EvaluationWindowSec: [60, 120, 300, 600, 30],
    ImmunityTime: [59, 60, 259200, 259201],
    Size: [0, 8192, 21474836480, 21474836481],
    Capacity: [1, 0, 5000, 5001],
    ResponseCode: [199, 200, 404, 599, 600],
    HeaderLimit: [0, 1, 100, 101],
  };
  return [...new Set([v - 1, v + 1, 0, -1, v * 2, ...(extra[key] ?? [])])].filter((x) => x !== v);
}

const STRING_SAMPLES: Record<string, string[]> = {
  Addresses: ['10.0.0.0/8', '10.0.0.0/33', '10.0.0.1/8', '::/0', '1.2.3.4/0', '1.2.3.4', 'abc', ''],
  RegexString: ['(', 'a'.repeat(201), '^a$', '(?<x>a)', ''],
  RegularExpressionList: ['(', 'a'.repeat(201), '^a$', '(?<x>a)', ''],
  MetricName: ['', 'a b', 'a'.repeat(256), 'a'.repeat(255), 'All', 'Default_Action', 'a-b_c'],
  Name: ['', 'a b', 'a'.repeat(128), 'a'.repeat(129)],
  LabelName: ['', 'a:b', 'awswaf:x', 'a b', 'a'.repeat(1025)],
  Key: ['', 'a:b', 'awswaf:x', 'a b'],
  Value: ['', 'a'.repeat(257)],
  TokenDomains: ['example.com', '*.example.com', 'bad domain', 'localhost', ''],
  SearchString: ['', 'a'.repeat(200), 'a'.repeat(201)],
  Content: ['', 'a'.repeat(10241)],
  CustomResponseBodyKey: ['', 'missing-key', 'a b'],
  HeaderName: ['', 'a b', 'x-amzn-waf-a'],
  Version: ['Version_1.0', 'Version_999.0', ''],
  Description: ['', 'a'.repeat(257)],
};

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    if (typeof v === 'number') for (const n of numberSamples(key, v)) yield ['number', setAt(base, at, n)];
    const enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    const strs = STRING_SAMPLES[key];
    if (typeof v === 'string' && strs) for (const s of strs) if (s !== v) yield ['string', setAt(base, at, s)];
    if (typeof v === 'string' && v !== '' && !enums && !strs) yield ['empty-string', setAt(base, at, '')];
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

const VIS = { SampledRequestsEnabled: false, CloudWatchMetricsEnabled: false, MetricName: 'm' };
const ruleWith = (statement: unknown, extra: P = { Action: { Block: {} } }) => ({ Name: 'cdkpf-add', Priority: 999, Statement: statement, VisibilityConfig: VIS, ...extra });
const FTM = { UriPath: {} };
const TT = [{ Priority: 0, Type: 'NONE' }];

/** 足す変異（テンプレートが書いていない、制約に関わる項目）。 */
const ADDITIONS: Record<string, [string, unknown][]> = {
  [ACL]: [
    ['Description', 'd'.repeat(257)],
    ['Tags', [{ Key: 'k', Value: 'v' }]],
    ['Tags', [{ Key: 'aws:x', Value: 'v' }]],
    ['CaptchaConfig', { ImmunityTimeProperty: { ImmunityTime: 59 } }],
    ['ChallengeConfig', { ImmunityTimeProperty: { ImmunityTime: 300 } }],
    ['TokenDomains', ['example.com']],
    ['TokenDomains', ['*.example.com']],
    ['CustomResponseBodies', { b: { ContentType: 'TEXT_PLAIN', Content: 'x' } }],
    ['CustomResponseBodies', { 'a b': { ContentType: 'TEXT_PLAIN', Content: 'x' } }],
    ['AssociationConfig', { RequestBody: { CLOUDFRONT: { DefaultSizeInspectionLimit: 'KB_64' } } }],
    ['AssociationConfig', { RequestBody: { API_GATEWAY: { DefaultSizeInspectionLimit: 'KB_32' } } }],
    ['DataProtectionConfig', { DataProtections: [{ Field: { FieldType: 'SINGLE_HEADER', FieldKeys: ['x'] }, Action: 'SUBSTITUTION' }] }],
  ],
  [RG]: [
    ['Description', 'd'.repeat(257)],
    ['Tags', [{ Key: 'k', Value: 'v' }]],
    ['CustomResponseBodies', { b: { ContentType: 'TEXT_PLAIN', Content: 'x' } }],
  ],
  [IPSET]: [
    ['Description', 'd'.repeat(257)],
    ['Tags', [{ Key: 'k', Value: 'v' }]],
  ],
  [REGEX]: [
    ['Description', 'd'.repeat(257)],
  ],
  [LOGCFG]: [
    ['RedactedFields', [{ UriPath: {} }]],
    ['RedactedFields', [{ SingleHeader: { Name: 'authorization' } }]],
    ['LoggingFilter', { DefaultBehavior: 'KEEP', Filters: [{ Behavior: 'DROP', Requirement: 'MEETS_ANY', Conditions: [{ ActionCondition: { Action: 'ALLOW' } }] }] }],
    ['LoggingFilter', { DefaultBehavior: 'KEEP', Filters: [{ Behavior: 'DROP', Requirement: 'MEETS_ANY', Conditions: [{ LabelNameCondition: { LabelName: 'awswaf:managed:aws:x' } }] }] }],
  ],
};

/** Web ACL / ルールグループに足すルール（ステートメントの形ごとに 1 つ）。 */
const ADDED_RULES: unknown[] = [
  ruleWith({ ByteMatchStatement: { SearchString: 'a', FieldToMatch: FTM, TextTransformations: TT, PositionalConstraint: 'CONTAINS' } }),
  ruleWith({ ByteMatchStatement: { SearchString: 'a', FieldToMatch: { SingleHeader: { Name: 'x' } }, TextTransformations: TT, PositionalConstraint: 'EXACTLY' } }),
  ruleWith({ SqliMatchStatement: { FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } }, TextTransformations: TT, SensitivityLevel: 'HIGH' } }),
  ruleWith({ XssMatchStatement: { FieldToMatch: { JsonBody: { MatchPattern: { All: {} }, MatchScope: 'ALL' } }, TextTransformations: TT } }),
  ruleWith({ SizeConstraintStatement: { FieldToMatch: FTM, ComparisonOperator: 'GT', Size: 100, TextTransformations: TT } }),
  ruleWith({ GeoMatchStatement: { CountryCodes: ['US'] } }),
  ruleWith({ GeoMatchStatement: { CountryCodes: ['US'], ForwardedIPConfig: { HeaderName: 'X-Forwarded-For', FallbackBehavior: 'MATCH' } } }),
  ruleWith({ LabelMatchStatement: { Scope: 'LABEL', Key: 'a:b' } }),
  ruleWith({ RegexMatchStatement: { RegexString: '^a', FieldToMatch: FTM, TextTransformations: TT } }),
  ruleWith({ RateBasedStatement: { Limit: 100, AggregateKeyType: 'IP' } }),
  ruleWith({ RateBasedStatement: { Limit: 100, AggregateKeyType: 'CUSTOM_KEYS', CustomKeys: [{ IP: {} }] } }),
  ruleWith({ RateBasedStatement: { Limit: 100, AggregateKeyType: 'FORWARDED_IP', ForwardedIPConfig: { HeaderName: 'X-Forwarded-For', FallbackBehavior: 'MATCH' } } }),
  ruleWith({ NotStatement: { Statement: { GeoMatchStatement: { CountryCodes: ['US'] } } } }),
  ruleWith({ AndStatement: { Statements: [{ GeoMatchStatement: { CountryCodes: ['US'] } }, { LabelMatchStatement: { Scope: 'LABEL', Key: 'a' } }] } }),
  ruleWith({ OrStatement: { Statements: [{ GeoMatchStatement: { CountryCodes: ['US'] } }] } }),
  ruleWith({ GeoMatchStatement: { CountryCodes: ['US'] } }, { Action: { Captcha: {} } }),
  ruleWith({ GeoMatchStatement: { CountryCodes: ['US'] } }, { Action: { Challenge: {} } }),
  ruleWith({ GeoMatchStatement: { CountryCodes: ['US'] } }, { Action: { Block: { CustomResponse: { ResponseCode: 403 } } } }),
  ruleWith({ GeoMatchStatement: { CountryCodes: ['US'] } }, { Action: { Count: {} }, RuleLabels: [{ Name: 'a:b' }] }),
  ruleWith({ ManagedRuleGroupStatement: { VendorName: 'AWS', Name: 'AWSManagedRulesCommonRuleSet' } }, { OverrideAction: { None: {} } }),
  ruleWith({ ManagedRuleGroupStatement: { VendorName: 'AWS', Name: 'AWSManagedRulesBotControlRuleSet', ManagedRuleGroupConfigs: [{ AWSManagedRulesBotControlRuleSet: { InspectionLevel: 'COMMON' } }] } }, { OverrideAction: { None: {} } }),
];

function* gAdditions(type: string, base: P): Gen {
  for (const [k, v] of ADDITIONS[type] ?? []) if (JSON.stringify(base[k]) !== JSON.stringify(v)) yield ['addition', { ...clone(base), [k]: clone(v) }];
  if ((type === ACL || type === RG) && (base.Rules === undefined || Array.isArray(base.Rules))) {
    for (const r of ADDED_RULES) yield ['addition', { ...clone(base), Rules: [...clone(base.Rules ?? []), clone(r)] }];
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const wafv2: ApiFamily = {
  name: 'wafv2',
  resourceTypes: WAF_TYPES,
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-wafv2-')).sort(),
  translationLoss: {},
  notApplicable: {
    'pf-wafv2-scope-region':
      'the constraint is the Region the stack is deployed in (CLOUDFRONT scope outside us-east-1); the family calls the emulator in us-east-1 only',
    'pf-wafv2-logging-unique':
      'two AWS::WAFv2::LoggingConfiguration resources on one web ACL are refused by the CloudFormation handler ("already exists in stack"); PutLoggingConfiguration overwrites',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: (x) => canonicalJson(comparable(x)),
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    for (const id of targetsOf(pass)) {
      const type = pass.Resources[id].Type;
      const base = clone(propsAt(pass, id));
      if (fail?.Resources?.[id]?.Type === type) for (const [kind, p] of gFromFail(base, propsAt(fail, id))) yield [kind, withProps(pass, id, p)];
      for (const g of [gOmission, gValues, gDuplicates]) for (const [kind, p] of g(base)) yield [kind, withProps(pass, id, p)];
      for (const [kind, p] of gAdditions(type, base)) yield [kind, withProps(pass, id, p)];
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of targetsOf(template)) {
      const props = propsAt(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    const ids = targetsOf(template);
    if (!ids.length) return 'no AWS::WAFv2 resource';
    return Object.fromEntries(ids.map((id) => [id, propsAt(template, id)]));
  },
};
