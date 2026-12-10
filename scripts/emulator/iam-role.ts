/**
 * emulator-sweep の IAM ファミリー（AWS::IAM::Role とその周りを IAM API に写す）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの IAM リソースを参照の順に作り、Get で往復を確かめ、
 * 最後に逆順で片付ける（付けたものを外してから消す）。どれか 1 つでもサービスが拒否すれば rejected:
 *   - AWS::IAM::Role            -> CreateRole（AssumeRolePolicyDocument / Path / Description / MaxSessionDuration /
 *                                  PermissionsBoundary / Tags。境界は CloudFormation と同じく CreateRole に載せる）、
 *                                  Policies[] ごとに PutRolePolicy、ManagedPolicyArns ごとに AttachRolePolicy
 *   - AWS::IAM::User            -> CreateUser（Path / PermissionsBoundary / Tags）、PutUserPolicy / AttachUserPolicy /
 *                                  Groups ごとに AddUserToGroup（LoginProfile は MapperError）
 *   - AWS::IAM::Group           -> CreateGroup（Path）、PutGroupPolicy / AttachGroupPolicy
 *   - AWS::IAM::ManagedPolicy   -> CreatePolicy（Path / Description / PolicyDocument）、Roles / Users / Groups に Attach*Policy
 *   - AWS::IAM::Policy          -> Roles / Users / Groups ごとに Put*Policy（3 つとも空なら MapperError: API に呼ぶものが無い）
 *   - AWS::IAM::RolePolicy / UserPolicy / GroupPolicy -> Put*Policy
 *   - AWS::IAM::InstanceProfile -> CreateInstanceProfile（Path）、Roles ごとに AddRoleToInstanceProfile
 *   - AWS::IAM::OIDCProvider    -> CreateOpenIDConnectProvider（Url / ClientIdList / ThumbprintList / Tags）
 *   - AWS::IAM::ServiceLinkedRole -> CreateServiceLinkedRole（AWSServiceName / CustomSuffix / Description）
 * 読み戻し: GetRole / GetRolePolicy / ListAttachedRolePolicies / GetUser / GetUserPolicy / ListAttachedUserPolicies /
 * GetGroup / GetGroupPolicy / ListAttachedGroupPolicies / GetPolicy + GetPolicyVersion / GetInstanceProfile /
 * GetOpenIDConnectProvider。ポリシー文書は URL エンコードを戻して JSON として比べる。
 *
 * 名前: IAM の名前はアカウント全体で一つなので、テンプレートが書いた名前は英数字だけ乱数に替えて送る（長さ・記号・
 * 英数字以外の文字は保つので、名前の形の検証はそのまま効く）。書いていなければ CloudFormation の生成名と同じ形
 * `cdkpf-<論理 ID>-<乱数>` を付ける。エラー文面の中の送った名前は元の名前（生成名は `<generated:<id>>`）に戻す。
 * 別リソースがテンプレートの書いた名前を文字列で指していれば（Policy.Roles: ["my-role"]）、その名前の参照として扱う。
 *
 * 参照: Ref / Fn::GetAtt（Arn / RoleId / PolicyArn）/ Fn::Sub（擬似パラメータとテンプレートの IAM リソース）/
 * リテラルだけの Fn::Join / Fn::Split / Fn::Select（AWS::StackId は固定の形の ARN）はトークンにして、作ったリソースの値に置き換える（アカウントはエミュレータのもの）。
 * それ以外の組み込み関数、未知のプロパティ、IAM 以外のリソースは MapperError（黙って捨てると、送っていない入力を
 * エミュレータが「受理した」ことになる）。ただし bench のプローブ（Custom::CdkpfProbe と、その ServiceToken が指す
 * Lambda 関数）は外す: プローブはテンプレートの IAM リソースと同じ API 呼び出しをするだけで、マッパーはそれを直接送る。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-iam / client-sts は emulator-sweep の他ファミリーと共用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as iam from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { GetCallerIdentityCommand, STSClient } from '@aws-sdk/client-sts';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- types and tokens

export const ROLE = 'AWS::IAM::Role';
export const USER = 'AWS::IAM::User';
export const GROUP = 'AWS::IAM::Group';
export const MANAGED = 'AWS::IAM::ManagedPolicy';
export const POLICY = 'AWS::IAM::Policy';
export const ROLE_POLICY = 'AWS::IAM::RolePolicy';
export const USER_POLICY = 'AWS::IAM::UserPolicy';
export const GROUP_POLICY = 'AWS::IAM::GroupPolicy';
export const PROFILE = 'AWS::IAM::InstanceProfile';
export const OIDC = 'AWS::IAM::OIDCProvider';
export const SLR = 'AWS::IAM::ServiceLinkedRole';
const PROBE = 'Custom::CdkpfProbe';
const TYPES = [ROLE, USER, GROUP, MANAGED, POLICY, ROLE_POLICY, USER_POLICY, GROUP_POLICY, PROFILE, OIDC, SLR];
const REGION = 'us-east-1';

/** エミュレータのアカウント ID に置き換えるトークン。 */
export const ACCOUNT_TOKEN = '${cdkpf:account}';
export const nameToken = (id: string) => `\${cdkpf:name:${id}}`;
export const arnToken = (id: string) => `\${cdkpf:arn:${id}}`;
export const idToken = (id: string) => `\${cdkpf:id:${id}}`;
const TOKEN_RE = /\$\{cdkpf:(name|arn|id):([^}]+)\}/g;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': ACCOUNT_TOKEN, 'AWS::Region': REGION, 'AWS::Partition': 'aws', 'AWS::URLSuffix': 'amazonaws.com',
  // 名前は call が英数字を乱数に替えるので、スタック ID の UUID も呼ぶたびに別になる
  'AWS::StackId': `arn:aws:cloudformation:${REGION}:${ACCOUNT_TOKEN}:stack/cdkpf/00000000-0000-0000-0000-000000000000`,
  'AWS::StackName': 'cdkpf',
};

/** Ref で返るもの（CloudFormation の各リソースの戻り値）。 */
function refOf(type: string, id: string): string {
  if (type === MANAGED || type === OIDC) return arnToken(id);
  return nameToken(id);
}

/** Fn::GetAtt で読める属性。 */
function getAttOf(type: string, id: string, attr: string): string | undefined {
  if (attr === 'Arn' && [ROLE, USER, GROUP, PROFILE, OIDC].includes(type)) return arnToken(id);
  if (attr === 'PolicyArn' && type === MANAGED) return arnToken(id);
  if (attr === 'RoleId' && type === ROLE) return idToken(id);
  return undefined;
}

/** 値の中の組み込み関数を解決する（擬似パラメータとテンプレートの IAM リソースへの参照だけ）。 */
export function resolveValue(v: unknown, resources: Record<string, any>, where: string): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  const typeOf = (id: unknown): string | undefined => (typeof id === 'string' && TYPES.includes(resources[id]?.Type) ? resources[id].Type : undefined);
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    const t = typeOf(v.Ref);
    if (t) return refOf(t, v.Ref);
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? ga.split('.') : [];
    const t = typeOf(id);
    const r = t ? getAttOf(t, id, attr) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const [id, attr] = name.split('.');
      const t = typeOf(id);
      const r = t === undefined ? undefined : attr === undefined ? refOf(t, id) : getAttOf(t, id, attr);
      if (r !== undefined) return r;
      throw new MapperError(`${where}: Fn::Sub variable \${${name}} cannot be resolved`);
    });
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string' || !Array.isArray(j[1])) throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = j[1].map((x: unknown, i: number) => resolveValue(x, resources, `${where}.Fn::Join[${i}]`));
    if (!parts.every((x: unknown) => typeof x === 'string')) throw new MapperError(`${where}: Fn::Join of non-strings`);
    return parts.join(j[0]);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Split') {
    const sp = v['Fn::Split'];
    const src = Array.isArray(sp) && sp.length === 2 && typeof sp[0] === 'string' ? resolveValue(sp[1], resources, `${where}.Fn::Split[1]`) : undefined;
    if (typeof src !== 'string') throw new MapperError(`${where}: Fn::Split of a non-string`);
    return src.split(sp[0]);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Select') {
    const se = v['Fn::Select'];
    const xs = Array.isArray(se) && se.length === 2 ? resolveValue(se[1], resources, `${where}.Fn::Select[1]`) : undefined;
    const i = Array.isArray(se) ? Number(se[0]) : NaN;
    if (!Array.isArray(xs) || !Number.isInteger(i) || i < 0 || i >= xs.length) throw new MapperError(`${where}: malformed Fn::Select`);
    return xs[i];
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], resources, `${where}.${k}`);
  return out;
}

function str(v: unknown, resources: Record<string, any>, where: string): string {
  const r = resolveValue(v, resources, where);
  if (typeof r === 'string') return r;
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

function int(v: unknown, where: string): number {
  if (typeof v === 'number' && Number.isInteger(v)) return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not an integer literal: ${JSON.stringify(v)}`);
}

function list(v: unknown, where: string): unknown[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v;
}

/** ポリシー文書: オブジェクトは詰めた JSON に、文字列はそのまま（壊れた JSON を拒否するのはサービス）。 */
export function policyDoc(v: unknown, resources: Record<string, any>, where: string): string {
  if (typeof v === 'string') return v;
  if (!isObj(v)) throw new MapperError(`${where}: not an object or a JSON string`);
  return JSON.stringify(resolveValue(v, resources, where));
}

function tags(v: unknown, resources: Record<string, any>, where: string): { Key: string; Value: string }[] {
  return list(v, where).map((t, i) => {
    const w = `${where}[${i}]`;
    if (!isObj(t)) throw new MapperError(`${w}: not an object`);
    only(t, ['Key', 'Value'], w);
    return { Key: str(t.Key, resources, `${w}.Key`), Value: str(t.Value, resources, `${w}.Value`) };
  });
}

// ---------------------------------------------------------------- plan

/** IAM API の 1 呼び出し。値の中のトークンは call が作ったリソースの値に置き換える。 */
export interface Op {
  readonly op: string;
  /** どのリソースの呼び出しか（論理 ID）。 */
  readonly id: string;
  readonly input: Record<string, unknown>;
}

/** 名前を持つリソース（call が送る名前を決める）。 */
export interface Named {
  readonly type: string;
  /** テンプレートが書いた名前（無ければ生成名）。 */
  readonly written?: string;
  /** 生成名の最大長。 */
  readonly max: number;
}

export interface IamPlan {
  readonly ops: readonly Op[];
  readonly named: Readonly<Record<string, Named>>;
}

const NAME_FIELD: Record<string, [string, number]> = {
  [ROLE]: ['RoleName', 64], [USER]: ['UserName', 64], [GROUP]: ['GroupName', 128], [MANAGED]: ['ManagedPolicyName', 128], [PROFILE]: ['InstanceProfileName', 128],
};

const tokensIn = (s: string): string[] => [...s.matchAll(TOKEN_RE)].map((m) => m[2]);
const tokensOf = (v: unknown): string[] => tokensIn(JSON.stringify(v));

/** bench のプローブ（Custom::CdkpfProbe と ServiceToken が指す関数）を外したリソース。 */
export function withoutProbes(resources: Record<string, any>): Record<string, any> {
  const out = { ...resources };
  for (const [id, r] of Object.entries(resources)) {
    if (r?.Type !== PROBE) continue;
    delete out[id];
    const st = r.Properties?.ServiceToken;
    const fn = isObj(st) && Array.isArray(st['Fn::GetAtt']) ? st['Fn::GetAtt'][0] : undefined;
    if (typeof fn !== 'string' || resources[fn]?.Type !== 'AWS::Lambda::Function') continue;
    delete out[fn];
    // 関数の実行ロールも、ほかに誰も指していなければプローブの一部
    const role = resources[fn].Properties?.Role;
    const rid = isObj(role) && Array.isArray(role['Fn::GetAtt']) ? role['Fn::GetAtt'][0] : undefined;
    if (typeof rid === 'string' && resources[rid]?.Type === ROLE) {
      const others = Object.entries(out).filter(([k]) => k !== rid).map(([, r]) => JSON.stringify(r));
      if (!others.some((t) => t.includes(`"${rid}"`))) delete out[rid];
    }
  }
  return out;
}

export function plan(template: any): IamPlan {
  const all: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const resources = withoutProbes(all);
  const ids = Object.keys(resources).sort();
  const named: Record<string, Named> = {};
  for (const id of ids) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    only(r, ['Type', 'Properties', 'DependsOn'], id);
    if (!TYPES.includes(r.Type)) throw new MapperError(`resource ${id} (${r.Type}) is not an IAM resource this family maps`);
    if (r.Properties !== undefined && !isObj(r.Properties)) throw new MapperError(`${id}.Properties: not an object`);
    const nf = NAME_FIELD[r.Type];
    if (nf) {
      const w = r.Properties?.[nf[0]];
      named[id] = { type: r.Type, max: nf[1], ...(w === undefined ? {} : { written: str(w, resources, `${id}.Properties.${nf[0]}`) }) };
    }
  }
  /** Roles / Users / Groups / RoleName などの参照: テンプレートが書いた名前のリテラルは、その名前の参照にする。 */
  const principalRef = (v: unknown, type: string, where: string): string => {
    const s = str(v, resources, where);
    const hit = Object.entries(named).find(([, n]) => n.type === type && n.written === s);
    return hit ? nameToken(hit[0]) : s;
  };
  const byId: Record<string, Op[]> = {};
  const deps: Record<string, Set<string>> = {};
  for (const id of ids) {
    const r = resources[id];
    const p: Record<string, any> = r.Properties ?? {};
    const w = `${id}.Properties`;
    const ops: Op[] = [];
    const inline = (kind: 'Role' | 'User' | 'Group', principal: string) => {
      if (p.Policies === undefined) return;
      for (const [i, pol] of list(p.Policies, `${w}.Policies`).entries()) {
        const pw = `${w}.Policies[${i}]`;
        if (!isObj(pol)) throw new MapperError(`${pw}: not an object`);
        only(pol, ['PolicyName', 'PolicyDocument'], pw);
        ops.push({ op: `Put${kind}Policy`, id, input: {
          [`${kind}Name`]: principal, PolicyName: str(pol.PolicyName, resources, `${pw}.PolicyName`), PolicyDocument: policyDoc(pol.PolicyDocument, resources, `${pw}.PolicyDocument`),
        } });
      }
    };
    const attached = (kind: 'Role' | 'User' | 'Group', principal: string) => {
      if (p.ManagedPolicyArns === undefined) return;
      for (const [i, a] of list(p.ManagedPolicyArns, `${w}.ManagedPolicyArns`).entries()) {
        ops.push({ op: `Attach${kind}Policy`, id, input: { [`${kind}Name`]: principal, PolicyArn: str(a, resources, `${w}.ManagedPolicyArns[${i}]`) } });
      }
    };
    const optional = (keys: string[]): Record<string, unknown> => {
      const o: Record<string, unknown> = {};
      for (const k of keys) {
        if (p[k] === undefined) continue;
        o[k] = k === 'MaxSessionDuration' ? int(p[k], `${w}.${k}`) : k === 'Tags' ? tags(p[k], resources, `${w}.Tags`) : str(p[k], resources, `${w}.${k}`);
      }
      return o;
    };
    switch (r.Type) {
      case ROLE: {
        only(p, ['AssumeRolePolicyDocument', 'Description', 'ManagedPolicyArns', 'MaxSessionDuration', 'Path', 'PermissionsBoundary', 'Policies', 'RoleName', 'Tags'], w);
        ops.push({ op: 'CreateRole', id, input: {
          RoleName: nameToken(id),
          ...(p.AssumeRolePolicyDocument === undefined ? {} : { AssumeRolePolicyDocument: policyDoc(p.AssumeRolePolicyDocument, resources, `${w}.AssumeRolePolicyDocument`) }),
          ...optional(['Path', 'Description', 'MaxSessionDuration', 'PermissionsBoundary', 'Tags']),
        } });
        inline('Role', nameToken(id));
        attached('Role', nameToken(id));
        break;
      }
      case USER: {
        only(p, ['Groups', 'ManagedPolicyArns', 'Path', 'PermissionsBoundary', 'Policies', 'Tags', 'UserName'], w);
        ops.push({ op: 'CreateUser', id, input: { UserName: nameToken(id), ...optional(['Path', 'PermissionsBoundary', 'Tags']) } });
        inline('User', nameToken(id));
        attached('User', nameToken(id));
        if (p.Groups !== undefined) {
          for (const [i, g] of list(p.Groups, `${w}.Groups`).entries()) {
            ops.push({ op: 'AddUserToGroup', id, input: { UserName: nameToken(id), GroupName: principalRef(g, GROUP, `${w}.Groups[${i}]`) } });
          }
        }
        break;
      }
      case GROUP: {
        only(p, ['GroupName', 'ManagedPolicyArns', 'Path', 'Policies'], w);
        ops.push({ op: 'CreateGroup', id, input: { GroupName: nameToken(id), ...optional(['Path']) } });
        inline('Group', nameToken(id));
        attached('Group', nameToken(id));
        break;
      }
      case MANAGED: {
        only(p, ['Description', 'Groups', 'ManagedPolicyName', 'Path', 'PolicyDocument', 'Roles', 'Users'], w);
        ops.push({ op: 'CreatePolicy', id, input: {
          PolicyName: nameToken(id), ...optional(['Path', 'Description']),
          ...(p.PolicyDocument === undefined ? {} : { PolicyDocument: policyDoc(p.PolicyDocument, resources, `${w}.PolicyDocument`) }),
        } });
        for (const [field, kind, type] of [['Roles', 'Role', ROLE], ['Users', 'User', USER], ['Groups', 'Group', GROUP]] as const) {
          if (p[field] === undefined) continue;
          for (const [i, x] of list(p[field], `${w}.${field}`).entries()) {
            ops.push({ op: `Attach${kind}Policy`, id, input: { [`${kind}Name`]: principalRef(x, type, `${w}.${field}[${i}]`), PolicyArn: arnToken(id) } });
          }
        }
        break;
      }
      case POLICY: {
        only(p, ['Groups', 'PolicyDocument', 'PolicyName', 'Roles', 'Users'], w);
        const doc = policyDoc(p.PolicyDocument, resources, `${w}.PolicyDocument`);
        const name = str(p.PolicyName, resources, `${w}.PolicyName`);
        for (const [field, kind, type] of [['Roles', 'Role', ROLE], ['Users', 'User', USER], ['Groups', 'Group', GROUP]] as const) {
          if (p[field] === undefined) continue;
          for (const [i, x] of list(p[field], `${w}.${field}`).entries()) {
            ops.push({ op: `Put${kind}Policy`, id, input: { [`${kind}Name`]: principalRef(x, type, `${w}.${field}[${i}]`), PolicyName: name, PolicyDocument: doc } });
          }
        }
        if (!ops.length) throw new MapperError(`${w}: no Roles, Users or Groups (CloudFormation rejects it; the API has nothing to call)`);
        break;
      }
      case ROLE_POLICY: case USER_POLICY: case GROUP_POLICY: {
        const kind = r.Type === ROLE_POLICY ? 'Role' : r.Type === USER_POLICY ? 'User' : 'Group';
        const type = kind === 'Role' ? ROLE : kind === 'User' ? USER : GROUP;
        only(p, [`${kind}Name`, 'PolicyName', 'PolicyDocument'], w);
        ops.push({ op: `Put${kind}Policy`, id, input: {
          [`${kind}Name`]: principalRef(p[`${kind}Name`], type, `${w}.${kind}Name`),
          PolicyName: str(p.PolicyName, resources, `${w}.PolicyName`),
          ...(p.PolicyDocument === undefined ? {} : { PolicyDocument: policyDoc(p.PolicyDocument, resources, `${w}.PolicyDocument`) }),
        } });
        break;
      }
      case PROFILE: {
        only(p, ['InstanceProfileName', 'Path', 'Roles'], w);
        ops.push({ op: 'CreateInstanceProfile', id, input: { InstanceProfileName: nameToken(id), ...optional(['Path']) } });
        if (p.Roles !== undefined) {
          for (const [i, x] of list(p.Roles, `${w}.Roles`).entries()) {
            ops.push({ op: 'AddRoleToInstanceProfile', id, input: { InstanceProfileName: nameToken(id), RoleName: principalRef(x, ROLE, `${w}.Roles[${i}]`) } });
          }
        }
        break;
      }
      case OIDC: {
        only(p, ['ClientIdList', 'Tags', 'ThumbprintList', 'Url'], w);
        const strs = (k: string) => list(p[k], `${w}.${k}`).map((x, i) => str(x, resources, `${w}.${k}[${i}]`));
        ops.push({ op: 'CreateOpenIDConnectProvider', id, input: {
          ...(p.Url === undefined ? {} : { Url: str(p.Url, resources, `${w}.Url`) }),
          ...(p.ClientIdList === undefined ? {} : { ClientIDList: strs('ClientIdList') }),
          ...(p.ThumbprintList === undefined ? {} : { ThumbprintList: strs('ThumbprintList') }),
          ...optional(['Tags']),
        } });
        break;
      }
      case SLR: {
        only(p, ['AWSServiceName', 'CustomSuffix', 'Description'], w);
        ops.push({ op: 'CreateServiceLinkedRole', id, input: optional(['AWSServiceName', 'CustomSuffix', 'Description']) });
        break;
      }
      default:
        throw new MapperError(`resource ${id} (${r.Type}) is not mapped`);
    }
    byId[id] = ops;
    const d = new Set<string>(tokensOf(ops).filter((t) => t !== id));
    const dependsOn = r.DependsOn;
    for (const x of dependsOn === undefined ? [] : Array.isArray(dependsOn) ? dependsOn : [dependsOn]) if (resources[x]) d.add(x);
    deps[id] = d;
  }
  if (!ids.length) throw new MapperError('no IAM resource in the template');
  const order: string[] = [];
  const visit = (id: string, path: string[]) => {
    if (order.includes(id)) return;
    if (path.includes(id)) throw new MapperError(`reference cycle: ${[...path, id].join(' -> ')}`);
    for (const d of [...deps[id]].sort()) {
      if (!byId[d]) throw new MapperError(`${id}: references ${d}, which is not a mapped resource`);
      visit(d, [...path, id]);
    }
    order.push(id);
  };
  for (const id of ids) visit(id, []);
  return { ops: order.flatMap((id) => byId[id]), named };
}

export const toApiInput = (template: any): unknown => {
  const p = plan(template);
  return {
    ops: p.ops.map((o) => ({ op: o.op, id: o.id, input: o.input })),
    names: Object.fromEntries(Object.entries(p.named).map(([id, n]) => [id, n.written ?? null])),
  };
};

// ---------------------------------------------------------------- emulator call

interface Clients { readonly iam: iam.IAMClient; readonly sts: STSClient }
const clients = new WeakMap<EmulatorConnection, Clients>();
function clientsOf(conn: EmulatorConnection): Clients {
  let c = clients.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = { iam: new iam.IAMClient(clientConfig(conn)), sts: new STSClient(clientConfig(conn)) };
    localOnly(c.iam, host);
    localOnly(c.sts, host);
    clients.set(conn, c);
  }
  return c;
}

const accounts = new WeakMap<EmulatorConnection, Promise<string>>();
function accountOf(conn: EmulatorConnection): Promise<string> {
  let a = accounts.get(conn);
  if (!a) {
    a = (async () => {
      const account = (await clientsOf(conn).sts.send(new GetCallerIdentityCommand({}))).Account;
      if (!account || !/^\d{12}$/.test(account)) throw new Error(`emulator-sweep: cannot read the emulator account (${account})`);
      return account;
    })();
    accounts.set(conn, a);
  }
  return a;
}

const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

/** 名前の英数字を乱数の英数字に替える。長さと英数字以外の文字はそのまま（名前の形の検証が同じように効く）。 */
export function renameLiteral(name: string): string {
  const bytes = randomBytes(name.length);
  return name.replace(/[A-Za-z0-9]/g, (_c: string, i: number) => ALNUM[bytes[i] % ALNUM.length]);
}

/** CloudFormation の生成名と同じ形（<スタック>-<論理 ID>-<乱数>、最大長まで）。 */
export function generatedName(id: string, max: number): string {
  const suffix = randomBytes(6).toString('hex').toUpperCase();
  return `${`cdkpf-${id}`.slice(0, max - suffix.length - 1)}-${suffix}`;
}

interface Made { name?: string; arn?: string; id?: string }

export function substitute(s: string, account: string, made: Readonly<Record<string, Made>>): string {
  return s.split(ACCOUNT_TOKEN).join(account).replace(TOKEN_RE, (m: string, kind: string, id: string) => {
    const x = made[id];
    const v = kind === 'name' ? x?.name : kind === 'arn' ? x?.arn : x?.id;
    return v ?? m;
  });
}

const deep = <T>(v: T, f: (s: string) => string): T => JSON.parse(JSON.stringify(v), (_k, x) => (typeof x === 'string' ? f(x) : x));

/** IAM が返すポリシー文書（URL エンコードされた JSON）を読む。読めなければ文字列のまま。 */
export function decodeDoc(s: unknown): unknown {
  if (typeof s !== 'string') return s;
  let t = s;
  if (/%[0-9A-Fa-f]{2}/.test(t) && !t.trimStart().startsWith('{')) {
    try { t = decodeURIComponent(t); } catch { /* そのまま */ }
  }
  try { return JSON.parse(t); } catch { return s; }
}

const tagMap = (ts: { Key?: string; Value?: string }[] | undefined) => Object.fromEntries((ts ?? []).map((t) => [t.Key, t.Value]));

/** 作成系の呼び出しの答えから、名前・ARN・ID を読む。 */
function madeFrom(op: string, out: any): Made {
  switch (op) {
    case 'CreateRole': return { name: out.Role?.RoleName, arn: out.Role?.Arn, id: out.Role?.RoleId };
    case 'CreateUser': return { name: out.User?.UserName, arn: out.User?.Arn, id: out.User?.UserId };
    case 'CreateGroup': return { name: out.Group?.GroupName, arn: out.Group?.Arn, id: out.Group?.GroupId };
    case 'CreatePolicy': return { name: out.Policy?.PolicyName, arn: out.Policy?.Arn, id: out.Policy?.PolicyId };
    case 'CreateInstanceProfile': return { name: out.InstanceProfile?.InstanceProfileName, arn: out.InstanceProfile?.Arn, id: out.InstanceProfile?.InstanceProfileId };
    case 'CreateOpenIDConnectProvider': return { arn: out.OpenIDConnectProviderArn };
    case 'CreateServiceLinkedRole': return { name: out.Role?.RoleName, arn: out.Role?.Arn, id: out.Role?.RoleId };
    default: return {};
  }
}

/** 呼び出しを取り消す呼び出し（片付けは逆順に）。 */
function undoOf(op: string, input: Record<string, any>, made: Made): any | undefined {
  const C: Record<string, any> = iam;
  switch (op) {
    case 'CreateRole': return new C.DeleteRoleCommand({ RoleName: made.name });
    case 'CreateUser': return new C.DeleteUserCommand({ UserName: made.name });
    case 'CreateGroup': return new C.DeleteGroupCommand({ GroupName: made.name });
    case 'CreatePolicy': return new C.DeletePolicyCommand({ PolicyArn: made.arn });
    case 'CreateInstanceProfile': return new C.DeleteInstanceProfileCommand({ InstanceProfileName: made.name });
    case 'CreateOpenIDConnectProvider': return new C.DeleteOpenIDConnectProviderCommand({ OpenIDConnectProviderArn: made.arn });
    case 'CreateServiceLinkedRole': return new C.DeleteServiceLinkedRoleCommand({ RoleName: made.name });
    case 'PutRolePolicy': return new C.DeleteRolePolicyCommand({ RoleName: input.RoleName, PolicyName: input.PolicyName });
    case 'PutUserPolicy': return new C.DeleteUserPolicyCommand({ UserName: input.UserName, PolicyName: input.PolicyName });
    case 'PutGroupPolicy': return new C.DeleteGroupPolicyCommand({ GroupName: input.GroupName, PolicyName: input.PolicyName });
    case 'AttachRolePolicy': return new C.DetachRolePolicyCommand({ RoleName: input.RoleName, PolicyArn: input.PolicyArn });
    case 'AttachUserPolicy': return new C.DetachUserPolicyCommand({ UserName: input.UserName, PolicyArn: input.PolicyArn });
    case 'AttachGroupPolicy': return new C.DetachGroupPolicyCommand({ GroupName: input.GroupName, PolicyArn: input.PolicyArn });
    case 'AddUserToGroup': return new C.RemoveUserFromGroupCommand({ UserName: input.UserName, GroupName: input.GroupName });
    case 'AddRoleToInstanceProfile': return new C.RemoveRoleFromInstanceProfileCommand({ InstanceProfileName: input.InstanceProfileName, RoleName: input.RoleName });
    default: return undefined;
  }
}

/** 送った入力と読み戻しの組（往復の比較に使う）。 */
async function readBack(client: iam.IAMClient, op: string, input: Record<string, any>, made: Made): Promise<[unknown, unknown] | undefined> {
  const doc = (d: unknown) => decodeDoc(d);
  const pick = (o: Record<string, any>, keys: string[]) => Object.fromEntries(keys.filter((k) => o[k] !== undefined).map((k) => [k, o[k]]));
  switch (op) {
    case 'CreateRole': {
      const r = (await client.send(new iam.GetRoleCommand({ RoleName: made.name }))).Role ?? {} as any;
      const want: Record<string, unknown> = { ...pick(input, ['Path', 'Description', 'MaxSessionDuration']) };
      const got: Record<string, unknown> = { ...pick(r, ['Path', 'Description', 'MaxSessionDuration']) };
      if (input.AssumeRolePolicyDocument !== undefined) { want.AssumeRolePolicyDocument = doc(input.AssumeRolePolicyDocument); got.AssumeRolePolicyDocument = doc(r.AssumeRolePolicyDocument); }
      if (input.PermissionsBoundary !== undefined) { want.PermissionsBoundary = input.PermissionsBoundary; got.PermissionsBoundary = r.PermissionsBoundary?.PermissionsBoundaryArn; }
      if (input.Tags !== undefined) { want.Tags = tagMap(input.Tags); got.Tags = tagMap(r.Tags); }
      return [want, got];
    }
    case 'CreateUser': {
      const u = (await client.send(new iam.GetUserCommand({ UserName: made.name }))).User ?? {} as any;
      const want: Record<string, unknown> = pick(input, ['Path']);
      const got: Record<string, unknown> = pick(u, ['Path']);
      if (input.PermissionsBoundary !== undefined) { want.PermissionsBoundary = input.PermissionsBoundary; got.PermissionsBoundary = u.PermissionsBoundary?.PermissionsBoundaryArn; }
      if (input.Tags !== undefined) { want.Tags = tagMap(input.Tags); got.Tags = tagMap(u.Tags); }
      return [want, got];
    }
    case 'CreateGroup': {
      const g = (await client.send(new iam.GetGroupCommand({ GroupName: made.name }))).Group ?? {} as any;
      return [pick(input, ['Path']), pick(g, ['Path'])];
    }
    case 'CreatePolicy': {
      const pol = (await client.send(new iam.GetPolicyCommand({ PolicyArn: made.arn }))).Policy ?? {} as any;
      const v = (await client.send(new iam.GetPolicyVersionCommand({ PolicyArn: made.arn, VersionId: pol.DefaultVersionId }))).PolicyVersion ?? {} as any;
      return [{ ...pick(input, ['Path', 'Description']), Document: doc(input.PolicyDocument) }, { ...pick(pol, ['Path', 'Description']), Document: doc(v.Document) }];
    }
    case 'PutRolePolicy': case 'PutUserPolicy': case 'PutGroupPolicy': {
      const kind = op.slice(3, -6) as 'Role' | 'User' | 'Group';
      const cmd = kind === 'Role' ? new iam.GetRolePolicyCommand({ RoleName: input.RoleName, PolicyName: input.PolicyName })
        : kind === 'User' ? new iam.GetUserPolicyCommand({ UserName: input.UserName, PolicyName: input.PolicyName })
          : new iam.GetGroupPolicyCommand({ GroupName: input.GroupName, PolicyName: input.PolicyName });
      const got = await client.send(cmd as any) as any;
      return [doc(input.PolicyDocument), doc(got.PolicyDocument)];
    }
    case 'AttachRolePolicy': case 'AttachUserPolicy': case 'AttachGroupPolicy': {
      const kind = op.slice(6, -6) as 'Role' | 'User' | 'Group';
      const cmd = kind === 'Role' ? new iam.ListAttachedRolePoliciesCommand({ RoleName: input.RoleName, MaxItems: 1000 })
        : kind === 'User' ? new iam.ListAttachedUserPoliciesCommand({ UserName: input.UserName, MaxItems: 1000 })
          : new iam.ListAttachedGroupPoliciesCommand({ GroupName: input.GroupName, MaxItems: 1000 });
      const got = await client.send(cmd as any) as any;
      const arns = (got.AttachedPolicies ?? []).map((x: any) => x.PolicyArn);
      return [true, arns.includes(input.PolicyArn)];
    }
    case 'AddUserToGroup': {
      const got = await client.send(new iam.ListGroupsForUserCommand({ UserName: input.UserName }));
      return [true, (got.Groups ?? []).some((g) => g.GroupName === input.GroupName)];
    }
    case 'CreateInstanceProfile': {
      const ip = (await client.send(new iam.GetInstanceProfileCommand({ InstanceProfileName: made.name }))).InstanceProfile ?? {} as any;
      return [pick(input, ['Path']), pick(ip, ['Path'])];
    }
    case 'AddRoleToInstanceProfile': {
      const ip = (await client.send(new iam.GetInstanceProfileCommand({ InstanceProfileName: input.InstanceProfileName }))).InstanceProfile ?? {} as any;
      return [true, (ip.Roles ?? []).some((r: any) => r.RoleName === input.RoleName)];
    }
    case 'CreateOpenIDConnectProvider': {
      const o = await client.send(new iam.GetOpenIDConnectProviderCommand({ OpenIDConnectProviderArn: made.arn }));
      const want: Record<string, unknown> = {};
      const got: Record<string, unknown> = {};
      // Url は https:// を外して返る（本物の AWS も同じ）
      if (input.Url !== undefined) { want.Url = String(input.Url).replace(/^https:\/\//, ''); got.Url = String(o.Url ?? '').replace(/^https:\/\//, ''); }
      if (input.ClientIDList !== undefined) { want.ClientIDList = [...input.ClientIDList].sort(); got.ClientIDList = [...(o.ClientIDList ?? [])].sort(); }
      if (input.ThumbprintList !== undefined) { want.ThumbprintList = [...input.ThumbprintList].map((x: string) => x.toLowerCase()).sort(); got.ThumbprintList = [...(o.ThumbprintList ?? [])].map((x) => x.toLowerCase()).sort(); }
      if (input.Tags !== undefined) { want.Tags = tagMap(input.Tags); got.Tags = tagMap(o.Tags); }
      return [want, got];
    }
    case 'CreateServiceLinkedRole': {
      const r = (await client.send(new iam.GetRoleCommand({ RoleName: made.name }))).Role ?? {} as any;
      return [pick(input, ['Description']), pick(r, ['Description'])];
    }
    default: return undefined;
  }
}

const COMMANDS: Record<string, any> = {
  CreateRole: iam.CreateRoleCommand,
  CreateUser: iam.CreateUserCommand,
  CreateGroup: iam.CreateGroupCommand,
  CreatePolicy: iam.CreatePolicyCommand,
  CreateInstanceProfile: iam.CreateInstanceProfileCommand,
  CreateOpenIDConnectProvider: iam.CreateOpenIDConnectProviderCommand,
  CreateServiceLinkedRole: iam.CreateServiceLinkedRoleCommand,
  PutRolePolicy: iam.PutRolePolicyCommand,
  PutUserPolicy: iam.PutUserPolicyCommand,
  PutGroupPolicy: iam.PutGroupPolicyCommand,
  AttachRolePolicy: iam.AttachRolePolicyCommand,
  AttachUserPolicy: iam.AttachUserPolicyCommand,
  AttachGroupPolicy: iam.AttachGroupPolicyCommand,
  AddUserToGroup: iam.AddUserToGroupCommand,
  AddRoleToInstanceProfile: iam.AddRoleToInstanceProfileCommand,
};

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let p: IamPlan;
  try {
    p = plan(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const client = clientsOf(conn).iam;
  let account: string;
  try {
    account = await accountOf(conn);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'account', errorMessage: String((e as Error).message) };
  }
  const inconclusive = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  // 送る名前: 書いた名前は英数字だけ乱数に、無ければ生成名
  const made: Record<string, Made> = {};
  for (const [id, n] of Object.entries(p.named)) made[id] = { name: n.written === undefined ? generatedName(id, n.max) : renameLiteral(n.written) };
  /** エラー文面の送った名前を元に戻す（資格判定の差分と最小化が、呼ぶたびに違う文面にならないように）。 */
  const unname = (o: EmulatorOutcome): EmulatorOutcome => {
    let m = o.errorMessage ?? '';
    for (const [id, n] of Object.entries(p.named)) {
      const sent = made[id]?.name;
      if (sent && sent.length >= 3) m = m.split(sent).join(n.written ?? `<generated:${id}>`);
    }
    m = m.replace(/[A-Z0-9]{21}/g, (x) => (/^(AROA|AIDA|AGPA|ANPA|AIPA)/.test(x) ? '<id>' : x));
    return o.errorMessage === undefined ? o : { ...o, errorMessage: m };
  };
  const undo: any[] = [];
  const done: { op: string; input: Record<string, any>; id: string }[] = [];
  try {
    for (const o of p.ops) {
      const input = deep(o.input, (s) => substitute(s, account, made));
      let out: any;
      try {
        out = await client.send(new COMMANDS[o.op](input));
      } catch (e) {
        const se = serviceError(e);
        if (!se) return inconclusive(`${o.op} ${o.id}`, e);
        if (se.status === 501 || se.code === 'NotImplemented' || se.code === 'UnknownOperationException') {
          return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        }
        if (se.status >= 500) return unname(inconclusive(`${o.op} ${o.id}`, e));
        return unname({ outcome: 'rejected', stage: `${o.op} ${o.id}`, errorCode: se.code, errorMessage: se.message });
      }
      if (o.op.startsWith('Create')) made[o.id] = { ...made[o.id], ...Object.fromEntries(Object.entries(madeFrom(o.op, out)).filter(([, v]) => v !== undefined)) };
      const u = undoOf(o.op, input, made[o.id] ?? {});
      if (u) undo.push(u);
      done.push({ op: o.op, input, id: o.id });
    }
    const expected: unknown[] = [];
    const actual: unknown[] = [];
    try {
      for (const d of done) {
        const rb = await readBack(client, d.op, d.input, made[d.id] ?? {});
        if (!rb) continue;
        expected.push({ [`${d.op} ${d.id}`]: rb[0] });
        actual.push({ [`${d.op} ${d.id}`]: rb[1] });
      }
    } catch (e) {
      return inconclusive('read-back', e);
    }
    return { outcome: 'accepted', roundTripMismatches: subsetMismatches(canonicalJson(expected), canonicalJson(actual)) };
  } finally {
    for (const u of undo.reverse()) await client.send(u).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 文書の場所（テンプレートの中のパス）と、それが信頼ポリシーか。 */
export interface DocAt { readonly path: (string | number)[]; readonly trust: boolean }

export function docsOf(template: any): DocAt[] {
  const out: DocAt[] = [];
  const res: Record<string, any> = withoutProbes(isObj(template?.Resources) ? template.Resources : {});
  for (const id of Object.keys(res).sort()) {
    const r = res[id];
    const p = r?.Properties;
    if (!isObj(p) || !TYPES.includes(r.Type)) continue;
    if (r.Type === ROLE && isObj(p.AssumeRolePolicyDocument)) out.push({ path: ['Resources', id, 'Properties', 'AssumeRolePolicyDocument'], trust: true });
    if (Array.isArray(p.Policies)) {
      p.Policies.forEach((x: any, i: number) => { if (isObj(x?.PolicyDocument)) out.push({ path: ['Resources', id, 'Properties', 'Policies', i, 'PolicyDocument'], trust: false }); });
    }
    if (isObj(p.PolicyDocument)) out.push({ path: ['Resources', id, 'Properties', 'PolicyDocument'], trust: false });
  }
  return out;
}

const getAt = (t: any, path: (string | number)[]) => path.reduce((o, k) => (o == null ? undefined : o[k]), t);
function setAt(t: any, path: (string | number)[], v: unknown): any {
  const c = clone(t);
  let o = c;
  for (const k of path.slice(0, -1)) o = o[k];
  if (v === undefined) {
    if (Array.isArray(o)) o.splice(Number(path[path.length - 1]), 1); else delete o[path[path.length - 1]];
  } else {
    o[path[path.length - 1]] = v;
  }
  return c;
}

// ---------------------------------------------------------------- mutants

type D = Record<string, any>;
type Gen = Iterable<readonly [string, any]>;

const stmts = (doc: D): D[] => (Array.isArray(doc.Statement) ? doc.Statement : isObj(doc.Statement) ? [doc.Statement] : []);
/** 文書の最初の文を f で書き換えた文書（Statement がオブジェクトならオブジェクトのまま）。 */
function withS0(doc: D, f: (s: D) => void): D {
  const d = clone(doc);
  if (Array.isArray(d.Statement) && isObj(d.Statement[0])) f(d.Statement[0]);
  else if (isObj(d.Statement)) f(d.Statement);
  return d;
}
const setS0 = (doc: D, k: string, v: unknown) => withS0(doc, (s) => { if (v === undefined) delete s[k]; else s[k] = v; });

export const ACTIONS: unknown[] = ['*', 's3:*', 's3:GetObject', 's3:Get*', 's3:*Object', 's3:G?tObject', 's3GetObject', 's3:', 's3::GetObject', 's3:Get:Object',
  ':GetObject', '*:GetObject', 's*:GetObject', 's?:GetObject', 'S3:GETOBJECT', 's3:NoSuchAction', 'nosuchservice:GetObject', ' s3:GetObject', 's3 :GetObject',
  's3:Get Object', '', [], ['s3:GetObject', 's3:GetObject'], ['s3:GetObject', 'sqs:SendMessage'], 'iam:PassRole', 'sts:AssumeRole', `s3:${'G'.repeat(200)}`];
export const RESOURCES: unknown[] = ['*', 'arn:aws:s3:::cdkpf-b', 'arn:aws:s3:::cdkpf-b/*', 'cdkpf-b', 'arn:aws:s3:us-east-1::cdkpf-b', 'arn:aws:s3::123456789012:cdkpf-b',
  'arn:aws:s3:us-east-1:123456789012:cdkpf-b', 'arn:aws-cn:s3:::cdkpf-b', 'arn:aws-us-gov:s3:::cdkpf-b', 'arn:aws-xx:s3:::cdkpf-b', 'arn:aws:s3*:::cdkpf-b', 'arn:*:s3:::cdkpf-b',
  'arn:aws:*:*:*:*', 'arn:aws:*:::*', 'arn:aws:iam::123456789012:role/x', 'arn:aws:iam:us-east-1:123456789012:role/x', 'arn:aws:iam::aws:policy/ReadOnlyAccess',
  'arn:aws:sqs:us-east-1:123456789012:q', 'arn:aws:sqs:*:*:q', 'arn:aws:sqs:us-east-1:123456789012', 'arn:aws:sqs:::q', 'arn:aws:dynamodb:us-east-1:123456789012:table/t',
  'arn:aws:route53:::hostedzone/Z1', 'arn:aws:route53:us-east-1::hostedzone/Z1', 'arn:aws:cloudfront::123456789012:distribution/E1',
  'arn:aws:cloudfront:us-east-1:123456789012:distribution/E1', 'arn:aws:sts::123456789012:assumed-role/r/s', 'arn:aws:lambda:us-east-1:123456789012:function:f',
  'arn', 'arn:aws', 'arn:aws:s3', 'arn:aws:s3::', 'arn:aws:s3:::', 'ARN:aws:s3:::cdkpf-b', '', [], ['*', '*'], 'arn:aws:s3:::${aws:username}/*', 'arn:aws:s3:::b?c',
  'arn:aws:s3:::cdkpf b', 'arn:aws:ec2:us-east-1:123456789012:instance/*', 'arn:aws:ec2:us-east-1::image/ami-1', 'arn:aws:logs:us-east-1:123456789012:log-group:g:*'];
export const SIDS: unknown[] = ['S1', 'a b', 'a-b', 'a_b', 'a.b', '', 'x'.repeat(100), 'ü', 123, 'Abc123'];
export const CONDITIONS: unknown[] = [
  { StringEquals: { 'aws:username': 'x' } },
  { StringEquals: { 'aws:username': ['x', 'y'] } },
  { StringEquals: { 'aws:username': 1 } },
  { StringEquals: { 'aws:username': true } },
  { StringEquals: { 'aws:username': { a: 1 } } },
  { StringEquals: { 'aws:username': [] } },
  { StringEquals: { 'aws:username': null } },
  { StringEquals: { 'aws:username': [['x']] } },
  { StringEquals: {} },
  {},
  { StringEqual: { 'aws:username': 'x' } },
  { stringequals: { 'aws:username': 'x' } },
  { StringEqualsIfExists: { 'aws:username': 'x' } },
  { StringEqualsIgnoreCaseIfExists: { 'aws:username': 'x' } },
  { 'ForAllValues:StringEquals': { 'aws:TagKeys': ['a'] } },
  { 'ForAnyValue:StringLike': { 'aws:TagKeys': ['a*'] } },
  { 'ForAllValue:StringEquals': { 'aws:TagKeys': ['a'] } },
  { 'ForAnyValue:Null': { 'aws:TagKeys': 'true' } },
  { ArnLike: { 'aws:SourceArn': 'arn:aws:sns:us-east-1:123456789012:t' } },
  { ArnLike: { 'aws:SourceArn': 'not-an-arn' } },
  { ArnEquals: { 'aws:SourceArn': '*' } },
  { ArnEquals: { 'aws:SourceArn': 'arn:aws:sns' } },
  { IpAddress: { 'aws:SourceIp': '10.0.0.0/8' } },
  { IpAddress: { 'aws:SourceIp': '10.0.0.300/8' } },
  { IpAddress: { 'aws:SourceIp': '10.0.0.0/33' } },
  { IpAddress: { 'aws:SourceIp': 'not-ip' } },
  { IpAddress: { 'aws:SourceIp': '2001:db8::/32' } },
  { IpAddress: { 'aws:SourceIp': '10.0.0.1' } },
  { NotIpAddress: { 'aws:SourceIp': '' } },
  { NumericLessThan: { 's3:max-keys': '10' } },
  { NumericLessThan: { 's3:max-keys': 'abc' } },
  { NumericLessThan: { 's3:max-keys': 10 } },
  { NumericLessThan: { 's3:max-keys': '1.5' } },
  { NumericLessThan: { 's3:max-keys': '' } },
  { DateGreaterThan: { 'aws:CurrentTime': '2020-01-01T00:00:00Z' } },
  { DateGreaterThan: { 'aws:CurrentTime': '2020-01-01' } },
  { DateGreaterThan: { 'aws:CurrentTime': 'not-a-date' } },
  { DateGreaterThan: { 'aws:CurrentTime': 1577836800 } },
  { DateGreaterThan: { 'aws:CurrentTime': '1577836800' } },
  { DateGreaterThan: { 'aws:CurrentTime': '2020-13-01T00:00:00Z' } },
  { Bool: { 'aws:SecureTransport': 'true' } },
  { Bool: { 'aws:SecureTransport': true } },
  { Bool: { 'aws:SecureTransport': 'yes' } },
  { BinaryEquals: { 'aws:username': 'QmluYXJ5' } },
  { BinaryEquals: { 'aws:username': 'not base64!!' } },
  { Null: { 'aws:TokenIssueTime': 'true' } },
  { Null: { 'aws:TokenIssueTime': 'maybe' } },
  { NullIfExists: { 'aws:TokenIssueTime': 'true' } },
  { StringLike: { username: 'x' } },
  { StringLike: { '': 'x' } },
  { StringLike: { 'aws:username': 'x'.repeat(2000) } },
];
export const PRINCIPALS: unknown[] = [
  { Service: 'lambda.amazonaws.com' }, { Service: 'lambda' }, { Service: 'LAMBDA.amazonaws.com' }, { Service: '*.amazonaws.com' }, { Service: 'lambda.*' },
  { Service: 'nosuchservice.amazonaws.com' }, { Service: ['lambda.amazonaws.com', 'ec2.amazonaws.com'] }, { Service: [] }, { Service: '' },
  { Service: 'states.us-east-1.amazonaws.com' }, { Service: 'logs.us-east-1.amazonaws.com' }, { Service: 'ec2.amazonaws.com.cn' }, { Service: 'arn:aws:iam::aws:service/lambda' },
  { AWS: '*' }, '*', 'lambda.amazonaws.com', { AWS: '123456789012' }, { AWS: 'arn:aws:iam::123456789012:root' }, { AWS: 'arn:aws:iam::123456789012:role/cdkpf-missing' },
  { AWS: 'arn:aws:iam::123456789012:user/cdkpf-missing' }, { AWS: 'arn:aws:sts::123456789012:assumed-role/r/s' }, { AWS: 'arn:aws:iam::123456789012:role/*' },
  { AWS: 'arn:aws:iam::123456789012:group/g' }, { AWS: '12345678901' }, { AWS: 'not-an-arn' }, { AWS: { 'Fn::Sub': 'arn:${AWS::Partition}:iam::${AWS::AccountId}:root' } },
  { AWS: { 'Fn::Sub': '${AWS::AccountId}' } }, { Federated: 'cognito-identity.amazonaws.com' }, { Federated: 'accounts.google.com' },
  { Federated: 'arn:aws:iam::123456789012:saml-provider/x' }, { Federated: 'arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com' },
  { CanonicalUser: '79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be' }, { Foo: 'x' }, {}, { Service: 'lambda.amazonaws.com', AWS: '*' },
];
export const TRUST_ACTIONS: unknown[] = ['sts:AssumeRole', 'sts:TagSession', ['sts:AssumeRole', 'sts:TagSession'], 'sts:SetSourceIdentity', 'sts:SetContext',
  'sts:AssumeRoleWithWebIdentity', 'sts:AssumeRoleWithSAML', 'sts:*', '*', 'sts:AssumeRole*', 's3:GetObject', ['sts:AssumeRole', 's3:GetObject'], 'sts:assumerole',
  'sts:NoSuchAction', 'STS:AssumeRole', 'sts:GetCallerIdentity', ''];

/** IAM の文字数（空白を数えない）でちょうど n の文書（文 1 つ、Resource を伸ばす）。 */
export function docOfSize(n: number, base: D = {}): D {
  const mk = (len: number): D => ({ Version: '2012-10-17', ...base, Statement: [{ Effect: 'Allow', Action: 's3:GetObject', Resource: `arn:aws:s3:::${'a'.repeat(len)}` }] });
  const fixed = JSON.stringify(mk(0)).replace(/\s/g, '').length;
  return mk(Math.max(1, n - fixed));
}

function* docMutants(doc: D, trust: boolean): Gen {
  const s0 = stmts(doc)[0] ?? {};
  // 上位
  for (const v of [undefined, '2008-10-17', '2012-10-18', '', '2012-10-17 ', 20121017]) {
    const d = clone(doc); if (v === undefined) delete d.Version; else d.Version = v; yield ['version', d];
  }
  for (const [k, v] of [['Id', 'x'], ['Id', 'a b'], ['Id', ''], ['Foo', 1], ['version', '2012-10-17'], ['statement', []]] as const) yield ['toplevel-field', { ...clone(doc), [k]: v }];
  { const d = clone(doc); delete d.Statement; yield ['statement-shape', d]; }
  yield ['statement-shape', { ...clone(doc), Statement: [] }];
  yield ['statement-shape', { ...clone(doc), Statement: clone(s0) }];
  yield ['statement-shape', { ...clone(doc), Statement: [clone(s0), clone(s0)] }];
  yield ['statement-shape', { ...clone(doc), Statement: [{ ...clone(s0), Sid: 'Same' }, { ...clone(s0), Sid: 'Same' }] }];
  yield ['statement-shape', { ...clone(doc), Statement: [{ ...clone(s0), Sid: 'One' }, { ...clone(s0), Sid: 'Two' }] }];
  yield ['statement-shape', { ...clone(doc), Statement: [{ ...clone(s0), Sid: 'same' }, { ...clone(s0), Sid: 'SAME' }] }];
  yield ['statement-shape', { ...clone(doc), Statement: 'x' }];
  yield ['statement-shape', { ...clone(doc), Statement: [{}] }];
  // 文の項目
  for (const k of Object.keys(s0)) yield ['statement-omission', setS0(doc, k, undefined)];
  for (const v of ['Allow', 'Deny', 'allow', 'deny', 'ALLOW', '', 'Permit', true]) yield ['effect', setS0(doc, 'Effect', v)];
  for (const v of SIDS) yield ['sid', setS0(doc, 'Sid', v)];
  for (const [k, v] of [['Foo', 1], ['effect', 'Allow'], ['Actions', 's3:GetObject'], ['Resources', '*'], ['Id', 'x']] as const) yield ['statement-field', setS0(doc, k, v)];
  for (const c of CONDITIONS) yield ['condition', setS0(doc, 'Condition', c)];
  if (!trust) {
    for (const v of ACTIONS) yield ['action', setS0(doc, 'Action', v)];
    for (const v of RESOURCES) yield ['resource', setS0(doc, 'Resource', v)];
    yield ['not-action', withS0(doc, (s) => { s.NotAction = s.Action ?? 's3:GetObject'; delete s.Action; })];
    yield ['not-action', withS0(doc, (s) => { s.NotAction = 's3:PutObject'; })];
    yield ['not-resource', withS0(doc, (s) => { s.NotResource = s.Resource ?? '*'; delete s.Resource; })];
    yield ['not-resource', withS0(doc, (s) => { s.NotResource = 'arn:aws:s3:::x'; })];
    for (const v of [{ AWS: '*' }, '*', { Service: 'lambda.amazonaws.com' }]) yield ['principal-in-identity', setS0(doc, 'Principal', v)];
    yield ['principal-in-identity', setS0(doc, 'NotPrincipal', { AWS: '*' })];
    for (const n of [2048, 2049, 5120, 5121, 6144, 6145, 10240, 10241]) yield ['size', docOfSize(n)];
  } else {
    for (const v of PRINCIPALS) yield ['principal', setS0(doc, 'Principal', v)];
    for (const v of TRUST_ACTIONS) yield ['trust-action', setS0(doc, 'Action', v)];
    for (const v of ['*', 'arn:aws:iam::123456789012:role/x']) yield ['trust-resource', setS0(doc, 'Resource', v)];
    yield ['trust-resource', withS0(doc, (s) => { s.NotResource = '*'; })];
    yield ['trust-not-principal', withS0(doc, (s) => { s.NotPrincipal = s.Principal ?? { AWS: '*' }; delete s.Principal; })];
    yield ['trust-not-action', withS0(doc, (s) => { s.NotAction = 'sts:AssumeRole'; delete s.Action; })];
    const cognito = { Federated: 'cognito-identity.amazonaws.com' };
    for (const c of [undefined, { StringEquals: { 'cognito-identity.amazonaws.com:aud': 'us-east-1:11111111-2222-3333-4444-555555555555' } },
      { 'ForAnyValue:StringLike': { 'cognito-identity.amazonaws.com:amr': 'authenticated' } }, { StringEquals: { 'aws:username': 'x' } }, {}]) {
      for (const a of ['sts:AssumeRoleWithWebIdentity', 'sts:AssumeRole', ['sts:AssumeRoleWithWebIdentity', 'sts:TagSession']]) {
        yield ['trust-cognito', withS0(doc, (s) => { s.Principal = cognito; s.Action = a; if (c === undefined) delete s.Condition; else s.Condition = c; })];
      }
    }
    for (const c of [{ StringEquals: { 'sts:ExternalId': 'x' } }, { StringEquals: { 'aws:SourceAccount': '123456789012' } }, { StringEquals: { 'sts:ExternalId': 'x'.repeat(1300) } }]) {
      yield ['trust-condition', setS0(doc, 'Condition', c)];
    }
    for (const n of [2048, 2049, 4096]) yield ['trust-size', withS0(doc, (s) => { s.Condition = { StringEquals: { 'sts:ExternalId': 'x'.repeat(Math.max(1, n - JSON.stringify(doc).length - 50)) } }; })];
  }
}

export const MANAGED_ARNS = ['AmazonS3ReadOnlyAccess', 'AmazonEC2ReadOnlyAccess', 'AmazonSQSReadOnlyAccess', 'AmazonSNSReadOnlyAccess', 'AmazonDynamoDBReadOnlyAccess',
  'CloudWatchReadOnlyAccess', 'AWSLambda_ReadOnlyAccess', 'AmazonRDSReadOnlyAccess', 'AmazonRoute53ReadOnlyAccess', 'AWSCloudTrail_ReadOnlyAccess', 'AmazonKinesisReadOnlyAccess',
  'AmazonECS_FullAccess', 'AmazonSSMReadOnlyAccess', 'IAMReadOnlyAccess', 'AWSCloudFormationReadOnlyAccess', 'AmazonVPCReadOnlyAccess', 'AWSStepFunctionsReadOnlyAccess',
  'AmazonAthenaFullAccess', 'AmazonEventBridgeReadOnlyAccess', 'AWSKeyManagementServicePowerUser', 'AmazonCognitoReadOnly', 'AmazonSESReadOnlyAccess', 'AWSXrayReadOnlyAccess',
].map((n) => `arn:aws:iam::aws:policy/${n}`);

const NAMES = (max: number): unknown[] => ['a', 'a'.repeat(max), 'a'.repeat(max + 1), 'a+=,.@_-b', 'a b', 'a/b', 'a:b', 'テスト', '', 'A1'];
const PATHS: unknown[] = ['/', '/a/', '/a/b/', 'a/', '/a', '//', '/aws-service-role/', '/aws-service-role/x/', '/service-role/', `/${'a'.repeat(510)}/`, `/${'a'.repeat(511)}/`, '/a b/', '', '/a_b-c.d/'];
const BOUNDARIES: unknown[] = ['arn:aws:iam::aws:policy/ReadOnlyAccess', 'arn:aws:iam::aws:policy/NoSuchPolicy', { 'Fn::Sub': 'arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/cdkpf-missing' },
  'arn:aws:iam::111122223333:policy/boundary', 'arn:aws:iam::111122223333:role/boundary', 'arn:aws-cn:iam::aws:policy/ReadOnlyAccess', 'ReadOnlyAccess', '',
  'arn:aws:iam::aws:policy/aws-service-role/AmazonECSServiceRolePolicy', 'arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole'];
const TAGS = (): unknown[] => {
  const tag = (k: string, v = 'v') => ({ Key: k, Value: v });
  return [[tag('k')], [], Array.from({ length: 50 }, (_, i) => tag(`k${i}`)), Array.from({ length: 51 }, (_, i) => tag(`k${i}`)), [tag('k'.repeat(128))], [tag('k'.repeat(129))],
    [tag('k', 'v'.repeat(256))], [tag('k', 'v'.repeat(257))], [tag('aws:x')], [tag('')], [tag('k', '')], [tag('a*b')], [tag('k'), tag('k', 'w')], [tag('k'), tag('K')]];
};

function* attachedMutants(p: D): Gen {
  const arns = (n: number) => MANAGED_ARNS.slice(0, n);
  for (const n of [0, 1, 10, 11, 20, 21]) yield ['managed-count', { ...clone(p), ManagedPolicyArns: arns(n) }];
  for (const v of [[MANAGED_ARNS[0], MANAGED_ARNS[0]], ['arn:aws:iam::aws:policy/NoSuchPolicy'], ['arn:aws-cn:iam::aws:policy/ReadOnlyAccess'], ['ReadOnlyAccess'],
    ['arn:aws:iam::aws:policy/aws-service-role/AmazonECSServiceRolePolicy'], ['arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole'],
    ['arn:aws:iam::123456789012:policy/cdkpf-missing'], [''], ['arn:aws:iam::aws:policy/readonlyaccess']]) yield ['managed-arn', { ...clone(p), ManagedPolicyArns: v }];
}

function* inlineMutants(p: D): Gen {
  const doc = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 's3:GetObject', Resource: '*' }] };
  const pol = (name: unknown, d: unknown = doc) => ({ PolicyName: name, PolicyDocument: clone(d) });
  for (const n of ['a'.repeat(128), 'a'.repeat(129), 'a b', '', 'a:b', 'a+=,.@-_b', 'テスト']) yield ['inline-name', { ...clone(p), Policies: [pol(n)] }];
  yield ['inline-list', { ...clone(p), Policies: [] }];
  yield ['inline-list', { ...clone(p), Policies: [pol('same'), pol('same')] }];
  yield ['inline-list', { ...clone(p), Policies: [pol('same'), pol('SAME')] }];
  yield ['inline-list', { ...clone(p), Policies: [{ PolicyName: 'p' }] }];
  for (const n of [5120, 5121, 10240, 10241]) yield ['inline-total-size', { ...clone(p), Policies: [pol('p1', docOfSize(Math.floor(n / 2))), pol('p2', docOfSize(Math.ceil(n / 2)))] }];
  for (const n of [2048, 2049, 6144, 10240, 10241]) yield ['inline-size', { ...clone(p), Policies: [pol('p', docOfSize(n))] }];
}

/** リソースのプロパティの変異（型ごと）。 */
function* propMutants(type: string, p: D): Gen {
  const v = (kind: string, k: string, vals: unknown[]) => vals.map((x) => [kind, { ...clone(p), [k]: x }] as const);
  for (const k of Object.keys(p)) { const q = clone(p); delete q[k]; yield ['omission', q]; }
  if (type === ROLE) {
    yield* v('role-name', 'RoleName', NAMES(64));
    yield* v('path', 'Path', PATHS);
    yield* v('max-session', 'MaxSessionDuration', [3599, 3600, 43200, 43201, '3600', 0]);
    yield* v('description', 'Description', ['', 'x'.repeat(1000), 'x'.repeat(1001), 'ü', '\t', 'a\u0000b']);
    yield* v('boundary', 'PermissionsBoundary', BOUNDARIES);
    yield* v('tags', 'Tags', TAGS());
    yield* attachedMutants(p);
    yield* inlineMutants(p);
  } else if (type === USER) {
    yield* v('user-name', 'UserName', NAMES(64));
    yield* v('path', 'Path', PATHS);
    yield* v('boundary', 'PermissionsBoundary', BOUNDARIES);
    yield* v('tags', 'Tags', TAGS());
    yield* attachedMutants(p);
    yield* inlineMutants(p);
  } else if (type === GROUP) {
    yield* v('group-name', 'GroupName', NAMES(128));
    yield* v('path', 'Path', PATHS);
    yield* attachedMutants(p);
    yield* inlineMutants(p);
  } else if (type === MANAGED) {
    yield* v('policy-name', 'ManagedPolicyName', NAMES(128));
    yield* v('path', 'Path', PATHS);
    yield* v('description', 'Description', ['', 'x'.repeat(1000), 'x'.repeat(1001), 'ü']);
  } else if (type === POLICY || type === ROLE_POLICY || type === USER_POLICY || type === GROUP_POLICY) {
    yield* v('policy-name', 'PolicyName', ['a'.repeat(128), 'a'.repeat(129), 'a b', '', 'a:b', 'a+=,.@-_b']);
  } else if (type === PROFILE) {
    yield* v('profile-name', 'InstanceProfileName', NAMES(128));
    yield* v('path', 'Path', PATHS);
  } else if (type === OIDC) {
    yield* v('oidc-url', 'Url', ['https://example.com', 'http://example.com', 'example.com', 'https://example.com/path', 'https://example.com:443', 'https://EXAMPLE.com',
      'https://example.com/', 'https://example.com?x=1', 'https://example.com#f', `https://${'a'.repeat(250)}.com`, '', 'https://']);
    const ids = (n: number, len = 4) => Array.from({ length: n }, (_, i) => `${'c'.repeat(Math.max(0, len - String(i).length))}${i}`);
    yield* v('oidc-client-ids', 'ClientIdList', [[], ids(1), ids(100), ids(101), ['c'.repeat(255)], ['c'.repeat(256)], ['a', 'a'], [''], ['a b']]);
    const tp = (c: string, n = 40) => c.repeat(n);
    yield* v('oidc-thumbprints', 'ThumbprintList', [[], [tp('a')], Array.from({ length: 5 }, (_, i) => tp(String(i))), Array.from({ length: 6 }, (_, i) => tp(String(i))),
      [tp('a', 39)], [tp('a', 41)], [tp('g')], [tp('A')], [tp('a'), tp('a')]]);
    yield* v('tags', 'Tags', TAGS());
  } else if (type === SLR) {
    yield* v('slr-service', 'AWSServiceName', ['elasticloadbalancing.amazonaws.com', 'elasticloadbalancing', 'autoscaling.amazonaws.com', 'nosuchservice.amazonaws.com', '',
      'ecs.amazonaws.com', 'ELASTICLOADBALANCING.amazonaws.com', 'lambda.amazonaws.com', 'elasticbeanstalk.amazonaws.com']);
    yield* v('slr-suffix', 'CustomSuffix', ['x', 'a'.repeat(64), 'a b', '']);
    yield* v('description', 'Description', ['', 'x'.repeat(1000), 'x'.repeat(1001)]);
  }
}

/** テンプレートの構成を変える変異（参照先リソースの足し引き）。 */
function* structureMutants(pass: any): Gen {
  const res: Record<string, any> = withoutProbes(pass.Resources ?? {});
  const roles = Object.keys(res).filter((k) => res[k]?.Type === ROLE);
  const trust = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }] };
  const doc = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 's3:GetObject', Resource: '*' }] };
  if (roles.length) {
    const r = roles[0];
    // 2 つ目のロールと、それを指す信頼ポリシー / インスタンスプロファイル / 管理ポリシー
    const t = (extra: Record<string, any>) => ({ ...clone(pass), Resources: { ...clone(pass.Resources), ...extra } });
    yield ['structure', t({ CdkpfRole2: { Type: ROLE, Properties: { AssumeRolePolicyDocument: { ...trust, Statement: [{ ...trust.Statement[0], Principal: { AWS: { 'Fn::GetAtt': [r, 'Arn'] } } }] } } } })];
    for (const n of [0, 1, 2]) {
      const extra: Record<string, any> = { CdkpfProfile: { Type: PROFILE, Properties: { Roles: [{ Ref: r }, { Ref: 'CdkpfRole2' }].slice(0, n) } } };
      if (n === 2) extra.CdkpfRole2 = { Type: ROLE, Properties: { AssumeRolePolicyDocument: trust } };
      yield ['structure-profile', t(extra)];
    }
    yield ['structure-profile', t({ CdkpfProfile: { Type: PROFILE, Properties: { Roles: [{ Ref: r }, { Ref: r }] } } })];
    yield ['structure-managed', t({ CdkpfManaged: { Type: MANAGED, Properties: { PolicyDocument: doc, Roles: [{ Ref: r }] } } })];
    yield ['structure-managed', t({ CdkpfManaged: { Type: MANAGED, Properties: { PolicyDocument: doc, Roles: [{ Ref: r }, { Ref: r }] } } })];
    yield ['structure-managed', t({ CdkpfManaged: { Type: MANAGED, Properties: { PolicyDocument: docOfSize(6145), Roles: [{ Ref: r }] } } })];
    yield ['structure-policy', t({ CdkpfPolicy: { Type: POLICY, Properties: { PolicyName: 'p', PolicyDocument: doc, Roles: [{ Ref: r }] } } })];
    yield ['structure-policy', t({ CdkpfPolicy: { Type: POLICY, Properties: { PolicyName: 'p', PolicyDocument: docOfSize(10241), Roles: [{ Ref: r }] } } })];
    yield ['structure-policy', t({ CdkpfPolicy: { Type: POLICY, Properties: { PolicyName: 'p', PolicyDocument: doc, Roles: [] } } })];
    yield ['structure-policy', t({ CdkpfPolicy: { Type: ROLE_POLICY, Properties: { RoleName: { Ref: r }, PolicyName: 'p', PolicyDocument: doc } } })];
    yield ['structure-boundary', t({ CdkpfBoundary: { Type: MANAGED, Properties: { PolicyDocument: doc } },
      [r]: { ...clone(res[r]), Properties: { ...clone(res[r].Properties), PermissionsBoundary: { Ref: 'CdkpfBoundary' } } } })];
    yield ['structure-boundary', t({ [r]: { ...clone(res[r]), Properties: { ...clone(res[r].Properties), ManagedPolicyArns: [{ Ref: 'CdkpfBoundary' }] } },
      CdkpfBoundary: { Type: MANAGED, Properties: { PolicyDocument: doc } } })];
  }
  const users = Object.keys(res).filter((k) => res[k]?.Type === USER);
  if (users.length) {
    const u = users[0];
    const t = (extra: Record<string, any>) => ({ ...clone(pass), Resources: { ...clone(pass.Resources), ...extra } });
    for (const n of [1, 10, 11]) {
      const extra: Record<string, any> = {};
      for (let i = 0; i < n; i++) extra[`CdkpfGroup${i}`] = { Type: GROUP, Properties: {} };
      extra[u] = { ...clone(res[u]), Properties: { ...clone(res[u].Properties), Groups: Array.from({ length: n }, (_, i) => ({ Ref: `CdkpfGroup${i}` })) } };
      yield ['structure-groups', t(extra)];
    }
    for (const n of [2048, 2049]) yield ['structure-user-policy', t({ CdkpfUserPolicy: { Type: USER_POLICY, Properties: { UserName: { Ref: u }, PolicyName: 'p', PolicyDocument: docOfSize(n) } } })];
  }
}

const GENERIC_TYPES = TYPES;

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const I = 'pf-iam-';

export const iamRole: ApiFamily = {
  name: 'iam-role',
  resourceTypes: TYPES,
  selectRules: (ids) => ids.filter((id) => id.startsWith(I)).sort(),
  translationLoss: {},
  notApplicable: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    for (const at of docsOf(pass)) {
      for (const [kind, d] of docMutants(getAt(pass, at.path), at.trust)) yield [kind, setAt(pass, at.path, d)];
    }
    const res: Record<string, any> = withoutProbes(isObj(pass?.Resources) ? pass.Resources : {});
    for (const id of Object.keys(res).sort()) {
      const r = res[id];
      if (!GENERIC_TYPES.includes(r?.Type)) continue;
      const p = isObj(r.Properties) ? r.Properties : {};
      for (const [kind, q] of propMutants(r.Type, p)) yield [kind, setAt(pass, ['Resources', id, 'Properties'], q)];
    }
    yield* structureMutants(pass);
  },
  *removalCandidates(template): Iterable<Mutant> {
    const res: Record<string, any> = withoutProbes(isObj(template?.Resources) ? template.Resources : {});
    for (const id of Object.keys(res).sort()) {
      const p = res[id]?.Properties;
      if (!isObj(p)) continue;
      for (const k of Object.keys(p)) yield [`remove ${id}.${k}`, setAt(template, ['Resources', id, 'Properties', k], undefined)];
      for (const k of ['Policies', 'ManagedPolicyArns', 'Roles', 'Users', 'Groups', 'ClientIdList', 'ThumbprintList', 'Tags']) {
        if (Array.isArray(p[k]) && p[k].length > 1) {
          for (let i = 0; i < p[k].length; i++) yield [`remove ${id}.${k}[${i}]`, setAt(template, ['Resources', id, 'Properties', k, i], undefined)];
        }
      }
    }
    for (const at of docsOf(template)) {
      const doc = getAt(template, at.path);
      const ss = Array.isArray(doc.Statement) ? doc.Statement : [];
      if (ss.length > 1) for (let i = 0; i < ss.length; i++) yield [`remove ${at.path.join('.')}.Statement[${i}]`, setAt(template, [...at.path, 'Statement', i], undefined)];
      for (const [i, s] of ss.entries()) {
        if (!isObj(s)) continue;
        for (const k of Object.keys(s)) yield [`remove ${at.path.join('.')}.Statement[${i}].${k}`, setAt(template, [...at.path, 'Statement', i, k], undefined)];
        if (isObj(s.Condition)) {
          for (const op of Object.keys(s.Condition)) yield [`remove ...Statement[${i}].Condition.${op}`, setAt(template, [...at.path, 'Statement', i, 'Condition', op], undefined)];
        }
      }
    }
    for (const id of Object.keys(res)) {
      if (Object.keys(res).length < 2) break;
      const t = clone(template);
      delete t.Resources[id];
      for (const r of Object.values<any>(t.Resources)) {
        if (r.DependsOn === id) delete r.DependsOn;
        else if (Array.isArray(r.DependsOn)) r.DependsOn = r.DependsOn.filter((x: string) => x !== id);
      }
      yield [`remove resource ${id}`, t];
    }
  },
  focus: (template) => toApiInput(template),
};
