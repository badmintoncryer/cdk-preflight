/**
 * emulator-sweep の Cognito ユーザープール クライアント ファミリー。ユーザープールの下に作るリソースを、
 * エミュレータの中に作ったユーザープールに対して API で作る:
 *   AWS::Cognito::UserPoolClient          -> CreateUserPoolClient    （往復: DescribeUserPoolClient）
 *   AWS::Cognito::UserPoolResourceServer  -> CreateResourceServer    （往復: DescribeResourceServer）
 *   AWS::Cognito::UserPoolDomain          -> CreateUserPoolDomain    （往復: DescribeUserPoolDomain）
 * ユーザープールはテンプレートの AWS::Cognito::UserPool から cognito-userpool ファミリーのマッパー（mapUserPool）で作る。
 * UserPoolId が Ref / Fn::GetAtt [<pool>, UserPoolId] でなく文字列リテラルなら、最小のユーザープールを 1 つ作って使う。
 * 作る順は CloudFormation の依存と同じ: ユーザープール -> リソースサーバー（クライアントのスコープが参照する）->
 * ドメイン -> クライアント（それぞれ論理 ID 順）。どれか 1 つでも拒否されれば拒否（スタックと同じ）。後片付けは
 * ドメインを消してからユーザープールを消す（本物の Cognito はドメインのあるプールを消せない）。
 *
 * マッパーは手書き。CloudFormation と API は同じ名前・同じ形で、違うのは次だけ:
 *   UserPoolId           -> 作ったユーザープールの Id（入力の比較用には "pool:<論理 ID>" と書く）
 *   ClientName（無いとき）-> CloudFormation と同じく名前を作って送る（API では必須）
 *   読み取り専用の Name / ClientId / ClientSecret、API に無い Routing などは MapperError。
 * 整数・真偽値の項目に文字列リテラル（"60"、"true"）が書かれていれば、CloudFormation と同じく型を直して送る。
 * Fn::Sub は擬似パラメータだけなら展開する（cognito-userpool の literal）。それ以外の組み込み関数は MapperError。
 *
 * 変異は、テンプレートにあるクライアント / リソースサーバー / ドメインそれぞれ（型ごとに最初の 1 つ）に 1 側面ずつ掛ける。
 * ユーザープールは層（UserPoolTier）とカスタム属性だけを変える（ドメインの ManagedLoginVersion、読み書き属性と組で効く）。
 */
// scripts/ は開発時だけ走る（client-cognito-identity-provider は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CognitoIdentityProviderClient,
  CreateResourceServerCommand,
  CreateUserPoolClientCommand,
  CreateUserPoolCommand,
  CreateUserPoolDomainCommand,
  DeleteUserPoolCommand,
  DeleteUserPoolDomainCommand,
  DescribeResourceServerCommand,
  DescribeUserPoolClientCommand,
  DescribeUserPoolCommand,
  DescribeUserPoolDomainCommand,
  SetUserPoolMfaConfigCommand,
} from '@aws-sdk/client-cognito-identity-provider';
import {
  bool, GENERATED_NAME as GENERATED_POOL_NAME, inconclusive, int, isObj, literal, mapUserPool, only, rejection,
  roundTripMismatches as poolRoundTrip, ruleResourceTypes, str, strList, UserPoolInput,
} from './cognito-userpool';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, subsetMismatches,
} from './family';

export const POOL = 'AWS::Cognito::UserPool';
export const CLIENT = 'AWS::Cognito::UserPoolClient';
export const RESOURCE_SERVER = 'AWS::Cognito::UserPoolResourceServer';
export const DOMAIN = 'AWS::Cognito::UserPoolDomain';
const CHILD_TYPES = [RESOURCE_SERVER, DOMAIN, CLIENT] as const;
type ChildType = typeof CHILD_TYPES[number];
const OP: Record<ChildType, string> = { [RESOURCE_SERVER]: 'resource_server', [DOMAIN]: 'domain', [CLIENT]: 'client' };

// ---------------------------------------------------------------- mapper

type Kind = 's' | 'i' | 'b' | 'sl' | Shape | ['list', Shape];
interface Shape { readonly [k: string]: Kind }

/** CloudFormation の形（= API の形）。UserPoolId は別扱い。ここに無い項目は MapperError。 */
export const SHAPES: Record<ChildType, Shape> = {
  [CLIENT]: {
    ClientName: 's', GenerateSecret: 'b', RefreshTokenValidity: 'i', AccessTokenValidity: 'i', IdTokenValidity: 'i',
    TokenValidityUnits: { AccessToken: 's', IdToken: 's', RefreshToken: 's' },
    ReadAttributes: 'sl', WriteAttributes: 'sl', ExplicitAuthFlows: 'sl', SupportedIdentityProviders: 'sl',
    CallbackURLs: 'sl', LogoutURLs: 'sl', DefaultRedirectURI: 's', AllowedOAuthFlows: 'sl', AllowedOAuthScopes: 'sl',
    AllowedOAuthFlowsUserPoolClient: 'b',
    AnalyticsConfiguration: { ApplicationId: 's', ApplicationArn: 's', RoleArn: 's', ExternalId: 's', UserDataShared: 'b' },
    PreventUserExistenceErrors: 's', EnableTokenRevocation: 'b', EnablePropagateAdditionalUserContextData: 'b',
    AuthSessionValidity: 'i', RefreshTokenRotation: { Feature: 's', RetryGracePeriodSeconds: 'i' },
  },
  [RESOURCE_SERVER]: { Identifier: 's', Name: 's', Scopes: ['list', { ScopeName: 's', ScopeDescription: 's' }] },
  [DOMAIN]: { Domain: 's', CustomDomainConfig: { CertificateArn: 's', SecurityPolicy: 's' }, ManagedLoginVersion: 'i' },
};

function mapValue(kind: Kind, raw: unknown, where: string): unknown {
  const v = literal(raw, where);
  if (kind === 's') return str(v, where);
  if (kind === 'i') return int(v, where);
  if (kind === 'b') return bool(v, where);
  if (kind === 'sl') return strList(v, where);
  if (Array.isArray(kind)) {
    if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
    return v.map((x, i) => mapValue(kind[1], x, `${where}[${i}]`));
  }
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  only(v, Object.keys(kind), where);
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) out[k] = mapValue(kind[k], x, `${where}.${k}`);
  return out;
}

/** クライアントの名前が無いときに送る名前（決定的にしておく。重複排除のため）。 */
export const GENERATED_CLIENT_NAME = 'pfcfn-generated-client';
/** UserPoolId がリテラルのときに作る最小のユーザープールの論理 ID（入力の比較用）。 */
export const IMPLICIT_POOL = '(implicit)';

/** UserPoolId -> ユーザープールの論理 ID。リテラルなら IMPLICIT_POOL。 */
export function poolRef(v: unknown, pools: ReadonlySet<string>, where: string): string {
  if (typeof v === 'string') return IMPLICIT_POOL;
  if (isObj(v) && Object.keys(v).length === 1) {
    const id = typeof v.Ref === 'string' ? v.Ref
      : Array.isArray(v['Fn::GetAtt']) && v['Fn::GetAtt'][1] === 'UserPoolId' ? v['Fn::GetAtt'][0]
        : typeof v['Fn::GetAtt'] === 'string' && v['Fn::GetAtt'].endsWith('.UserPoolId') ? v['Fn::GetAtt'].slice(0, -'.UserPoolId'.length) : undefined;
    if (typeof id === 'string') {
      if (!pools.has(id)) throw new MapperError(`${where}: ${id} is not an ${POOL} of the template`);
      return id;
    }
  }
  throw new MapperError(`${where}: not a reference to a user pool: ${JSON.stringify(v)}`);
}

export interface ChildInput {
  readonly id: string;
  readonly type: ChildType;
  /** ユーザープールの論理 ID（IMPLICIT_POOL を含む）。 */
  readonly pool: string;
  /** API の入力（UserPoolId を除く）。 */
  readonly input: Record<string, any>;
}

/** CloudFormation の子リソース 1 つ -> API の入力。 */
export function mapChild(type: ChildType, props: unknown, pools: ReadonlySet<string>, id = 'X'): ChildInput {
  if (props === undefined) props = {};
  if (!isObj(props)) throw new MapperError(`${id}.Properties: not an object`);
  only(props, ['UserPoolId', ...Object.keys(SHAPES[type])], `${id}.Properties`);
  if (props.UserPoolId === undefined) throw new MapperError(`${id}.UserPoolId: missing`);
  const pool = poolRef(props.UserPoolId, pools, `${id}.UserPoolId`);
  const input: Record<string, any> = {};
  for (const k of Object.keys(SHAPES[type])) if (props[k] !== undefined) input[k] = mapValue(SHAPES[type][k], props[k], `${id}.${k}`);
  if (type === CLIENT && input.ClientName === undefined) input.ClientName = GENERATED_CLIENT_NAME;
  return { id, type, pool, input };
}

export interface Plan {
  readonly pools: { readonly id: string; readonly input: UserPoolInput }[];
  /** 作る順（リソースサーバー -> ドメイン -> クライアント、それぞれ論理 ID 順）。 */
  readonly children: ChildInput[];
}

const byId = ([a]: [string, any], [b]: [string, any]) => (a < b ? -1 : a > b ? 1 : 0);

/** テンプレート -> 作る計画。対象外のリソースタイプは MapperError（写さずに捨てることになる）。 */
export function toApiInput(template: any): Plan {
  const res = Object.entries<any>(template?.Resources ?? {}).sort(byId);
  const others = res.filter(([, r]) => r?.Type !== POOL && !(CHILD_TYPES as readonly string[]).includes(r?.Type));
  if (others.length) throw new MapperError(`unsupported resources: ${others.map(([, r]) => r?.Type).join(', ')}`);
  const poolRes = res.filter(([, r]) => r.Type === POOL);
  const poolIds = new Set(poolRes.map(([id]) => id));
  const children: ChildInput[] = [];
  for (const t of CHILD_TYPES) for (const [id, r] of res.filter(([, x]) => x.Type === t)) children.push(mapChild(t, r.Properties, poolIds, id));
  if (children.length === 0) throw new MapperError(`no ${CHILD_TYPES.join(' / ')}`);
  const pools = poolRes.map(([id, r]) => ({ id, input: mapUserPool(r.Properties) }));
  if (children.some((c) => c.pool === IMPLICIT_POOL)) pools.push({ id: IMPLICIT_POOL, input: { create: { PoolName: GENERATED_POOL_NAME } } });
  return { pools, children };
}

// ---------------------------------------------------------------- round trip

/** 順序に意味の無い文字列リスト（Cognito は並べ替えて返すことがある）。 */
const SET_FIELDS = new Set([
  'ReadAttributes', 'WriteAttributes', 'ExplicitAuthFlows', 'SupportedIdentityProviders', 'CallbackURLs', 'LogoutURLs',
  'AllowedOAuthFlows', 'AllowedOAuthScopes',
]);
const byName = (a: any, b: any) => (String(a?.ScopeName) < String(b?.ScopeName) ? -1 : String(a?.ScopeName) > String(b?.ScopeName) ? 1 : 0);
/** 集合として比べるリストを並べ替える（リソースサーバーの Scopes はエミュレータが順不同で返す。1.0.1111 で実測）。 */
const sortSets = (o: Record<string, any>) => Object.fromEntries(Object.entries(o).map(([k, v]) => [
  k, !Array.isArray(v) ? v : SET_FIELDS.has(k) ? [...v].sort() : k === 'Scopes' ? [...v].sort(byName) : v,
]));

/** 送った入力が Describe の答えに入っているか。GenerateSecret は ClientSecret の有無で見る。 */
export function childRoundTrip(type: ChildType, sent: Record<string, any>, described: Record<string, any>): string[] {
  const view = clone(sent);
  const out: string[] = [];
  if (type === CLIENT) {
    const gen = view.GenerateSecret;
    delete view.GenerateSecret;
    if (gen === true && !described.ClientSecret) out.push('GenerateSecret: no ClientSecret in Describe response');
    if (gen === false && described.ClientSecret) out.push('GenerateSecret: false but Describe response has a ClientSecret');
  }
  // 空のリストは Describe に出てこない（LogoutURLs: [] など。1.0.1111 で実測）。無いのと同じに扱う
  for (const [k, v] of Object.entries(view)) if (Array.isArray(v) && v.length === 0 && !(k in described)) delete view[k];
  out.push(...subsetMismatches(canonicalJson(sortSets(view)), canonicalJson(sortSets(described))));
  return out;
}

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, CognitoIdentityProviderClient>();
function idp(conn: EmulatorConnection): CognitoIdentityProviderClient {
  let c = clients.get(conn);
  if (!c) {
    c = new CognitoIdentityProviderClient(clientConfig(conn));
    localOnly(c, new URL(conn.endpoint).hostname);
    clients.set(conn, c);
  }
  return c;
}

/** 拒否に段（どのリソースで止まったか）を付ける。 */
const at = (stage: string, e: any): EmulatorOutcome => {
  const o = rejection(stage, e);
  return o.outcome === 'rejected' ? { ...o, stage } : o;
};

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let plan: Plan;
  try {
    plan = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const client = idp(conn);
  const poolIds = new Map<string, string>();
  const domains: { pool: string; domain: string }[] = [];
  const mismatches: string[] = [];
  try {
    for (const p of plan.pools) {
      let id: string | undefined;
      try {
        id = (await client.send(new CreateUserPoolCommand(p.input.create as any))).UserPool?.Id;
      } catch (e) {
        return at(`create_pool:${p.id}`, e);
      }
      if (!id) return inconclusive(`create_pool:${p.id}`, new Error('CreateUserPool returned no Id'));
      poolIds.set(p.id, id);
      if (p.input.mfa) {
        try {
          await client.send(new SetUserPoolMfaConfigCommand({ UserPoolId: id, ...p.input.mfa } as any));
        } catch (e) {
          return at(`set_mfa:${p.id}`, e);
        }
      }
      try {
        const d = (await client.send(new DescribeUserPoolCommand({ UserPoolId: id }))).UserPool ?? {};
        mismatches.push(...poolRoundTrip(p.input.create, d).map((m) => `${p.id}.${m}`));
      } catch (e) {
        return inconclusive(`describe_pool:${p.id}`, e);
      }
    }
    for (const c of plan.children) {
      const UserPoolId = poolIds.get(c.pool)!;
      const stage = `create_${OP[c.type]}:${c.id}`;
      let described: Record<string, any>;
      let clientId: string | undefined;
      try {
        if (c.type === RESOURCE_SERVER) {
          await client.send(new CreateResourceServerCommand({ UserPoolId, ...c.input } as any));
        } else if (c.type === DOMAIN) {
          await client.send(new CreateUserPoolDomainCommand({ UserPoolId, ...c.input } as any));
          domains.push({ pool: UserPoolId, domain: c.input.Domain });
        } else {
          const r = await client.send(new CreateUserPoolClientCommand({ UserPoolId, ...c.input } as any));
          clientId = r.UserPoolClient?.ClientId;
        }
      } catch (e) {
        return at(stage, e);
      }
      const dstage = `describe_${OP[c.type]}:${c.id}`;
      try {
        if (c.type === RESOURCE_SERVER) {
          described = (await client.send(new DescribeResourceServerCommand({ UserPoolId, Identifier: c.input.Identifier }))).ResourceServer ?? {};
        } else if (c.type === DOMAIN) {
          described = (await client.send(new DescribeUserPoolDomainCommand({ Domain: c.input.Domain }))).DomainDescription ?? {};
        } else {
          const ClientId = clientId;
          if (!ClientId) return inconclusive(stage, new Error('CreateUserPoolClient returned no ClientId'));
          described = (await client.send(new DescribeUserPoolClientCommand({ UserPoolId, ClientId }))).UserPoolClient ?? {};
        }
      } catch (e) {
        return inconclusive(dstage, e);
      }
      mismatches.push(...childRoundTrip(c.type, c.input, described).map((m) => `${c.id}.${m}`));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const d of domains) await client.send(new DeleteUserPoolDomainCommand({ UserPoolId: d.pool, Domain: d.domain })).catch(() => undefined);
    for (const id of poolIds.values()) await client.send(new DeleteUserPoolCommand({ UserPoolId: id })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- rule selection

const FAMILY_TYPES = new Set<string>([POOL, ...CHILD_TYPES]);

/** resourceTypes がユーザープールとその子（クライアント / リソースサーバー / ドメイン）だけで、子を 1 つ以上含むルール。 */
export function selectClientRules(ids: readonly string[]): string[] {
  return ids.filter((id) => {
    if (!id.startsWith('pf-cognito-')) return false;
    const types = ruleResourceTypes(id);
    return types.length > 0 && types.every((t) => FAMILY_TYPES.has(t)) && types.some((t) => t !== POOL);
  }).sort();
}

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type Gen = Iterable<readonly [string, P]>;

function setAt(o: P, p: readonly string[], v: unknown): P {
  const w = clone(o);
  let x: any = w;
  for (const k of p.slice(0, -1)) { if (!isObj(x[k])) x[k] = {}; x = x[k]; }
  if (v === undefined) delete x[p[p.length - 1]]; else x[p[p.length - 1]] = clone(v);
  return w;
}

const long = (n: number, c = 'a') => c.repeat(n);
const urls = (n: number) => Array.from({ length: n }, (_, i) => `https://example.com/cb${i}`);
const PINPOINT = (region: string) => `arn:aws:mobiletargeting:${region}:123456789012:apps/abcdef01234567890abcdef012345678`;
const ROLE = 'arn:aws:iam::123456789012:role/pfprobe-analytics';
const CERT = (region: string) => `arn:aws:acm:${region}:123456789012:certificate/11111111-2222-3333-4444-555555555555`;
const scopes = (n: number) => Array.from({ length: n }, (_, i) => ({ ScopeName: `s${i}`, ScopeDescription: 'd' }));

/** 型ごとの、経路 -> 値域の代表（境界の両側、列挙の外、大小文字、空、重複）。 */
export const VALUES: Record<ChildType, Record<string, readonly unknown[]>> = {
  [CLIENT]: {
    'ClientName': ['c', 'my client', 'a+b=c,d.e@f-g_h', 'テスト', 'a/b', 'a\tb', long(128), long(129), ''],
    'ExplicitAuthFlows': [[], ['ALLOW_USER_SRP_AUTH', 'ALLOW_REFRESH_TOKEN_AUTH'], ['ALLOW_USER_AUTH', 'ALLOW_REFRESH_TOKEN_AUTH'],
      ['ALLOW_USER_SRP_AUTH'], ['ADMIN_NO_SRP_AUTH'], ['USER_PASSWORD_AUTH'], ['ADMIN_NO_SRP_AUTH', 'ALLOW_USER_SRP_AUTH'],
      ['CUSTOM_AUTH_FLOW_ONLY', 'ALLOW_REFRESH_TOKEN_AUTH'], ['ALLOW_USER_SRP_AUTH', 'ALLOW_USER_SRP_AUTH'], ['allow_user_srp_auth']],
    'AllowedOAuthFlows': [[], ['code'], ['implicit'], ['client_credentials'], ['code', 'implicit'], ['code', 'client_credentials'],
      ['implicit', 'client_credentials'], ['code', 'code'], ['CODE']],
    'AllowedOAuthFlowsUserPoolClient': [true, false],
    'AllowedOAuthScopes': [[], ['openid'], ['email'], ['email', 'openid'], ['phone'], ['phone', 'openid'], ['profile'],
      ['aws.cognito.signin.user.admin'], ['api/read'], ['nosuch'], ['OPENID'], ['openid', 'openid'], Array.from({ length: 51 }, (_, i) => `x${i}/s`)],
    'CallbackURLs': [[], ['https://example.com/cb'], ['http://example.com/cb'], ['http://localhost/cb'], ['http://localhost:3000/cb'],
      ['http://127.0.0.1/cb'], ['https://example.com/cb#frag'], ['https://example.com/cb?q=1'], ['myapp://cb'], ['not a url'],
      [`https://example.com/${long(1000)}`], [`https://example.com/${long(1030)}`], urls(100), urls(101),
      ['https://example.com/cb', 'https://example.com/cb'], ['HTTP://example.com/cb']],
    'LogoutURLs': [[], ['https://example.com/out'], ['http://example.com/out'], ['http://localhost/out'], ['https://example.com/out#f'],
      ['myapp://out'], urls(100), urls(101)],
    'DefaultRedirectURI': ['https://example.com/cb', 'https://other.example.com/cb', 'http://example.com/cb', 'http://localhost/cb',
      'https://example.com/cb#frag', ''],
    'SupportedIdentityProviders': [[], ['COGNITO'], ['cognito'], ['Google'], ['NoSuch'], ['COGNITO', 'COGNITO']],
    'ReadAttributes': [[], ['email'], ['email_verified'], ['sub'], ['custom:tenant'], ['custom:nosuch'], ['nosuch'], ['email', 'email'], ['EMAIL']],
    'WriteAttributes': [[], ['email'], ['email_verified'], ['phone_number_verified'], ['sub'], ['custom:tenant'], ['custom:nosuch'], ['nosuch']],
    'GenerateSecret': [true, false],
    'EnablePropagateAdditionalUserContextData': [true, false],
    'EnableTokenRevocation': [true, false],
    'PreventUserExistenceErrors': ['ENABLED', 'LEGACY', 'enabled'],
    'AuthSessionValidity': [2, 3, 15, 16],
    'RefreshTokenRotation': [{ Feature: 'ENABLED' }, { Feature: 'ENABLED', RetryGracePeriodSeconds: 60 },
      { Feature: 'ENABLED', RetryGracePeriodSeconds: 61 }, { Feature: 'DISABLED', RetryGracePeriodSeconds: 10 }, { Feature: 'enabled' }],
    'AnalyticsConfiguration': [
      { ApplicationArn: PINPOINT('us-east-1') }, { ApplicationArn: PINPOINT('ap-northeast-1') }, { ApplicationArn: PINPOINT('us-west-2') },
      { ApplicationArn: PINPOINT('us-east-1'), UserDataShared: true },
      { ApplicationId: 'abcdef01234567890abcdef012345678', RoleArn: ROLE, ExternalId: 'x' },
      { ApplicationId: 'abcdef01234567890abcdef012345678', RoleArn: ROLE },
      { ApplicationId: 'abcdef01234567890abcdef012345678' },
      { ApplicationArn: PINPOINT('us-east-1'), ApplicationId: 'abcdef01234567890abcdef012345678', RoleArn: ROLE, ExternalId: 'x' },
      { ApplicationArn: PINPOINT('us-east-1'), RoleArn: ROLE },
      { ApplicationArn: 'not-an-arn' },
    ],
  },
  [RESOURCE_SERVER]: {
    'Identifier': ['api', 'pf-rs', 'https://api.example.com', 'my api', 'api/x', 'api:x', 'a\tb', 'api#x', long(256), long(257), ''],
    'Name': ['api', 'my api', long(256), long(257), ''],
    'Scopes': [[], [{ ScopeName: 'read', ScopeDescription: 'r' }], [{ ScopeName: 'read all', ScopeDescription: 'r' }],
      [{ ScopeName: 'read/all', ScopeDescription: 'r' }], [{ ScopeName: 'read:all', ScopeDescription: 'r' }],
      [{ ScopeName: long(256), ScopeDescription: 'r' }], [{ ScopeName: long(257), ScopeDescription: 'r' }], [{ ScopeName: '', ScopeDescription: 'r' }],
      [{ ScopeName: 'read', ScopeDescription: '' }], [{ ScopeName: 'read', ScopeDescription: long(256) }], [{ ScopeName: 'read', ScopeDescription: long(257) }],
      [{ ScopeName: 'read', ScopeDescription: 'r' }, { ScopeName: 'read', ScopeDescription: 'r' }], scopes(100), scopes(101)],
  },
  [DOMAIN]: {
    'Domain': ['pfprobe-abc', 'a', '1abc', long(63), long(64), 'My-Prefix', 'my_prefix', '-abc', 'abc-', 'aws-x', 'x-amazon-y', 'cognito-x',
      'auth.example.com', 'auth.example.com.', 'example', 'localhost', ''],
    'ManagedLoginVersion': [0, 1, 2, 3],
    'CustomDomainConfig': [{ CertificateArn: CERT('us-east-1') }, { CertificateArn: CERT('ap-northeast-1') }, { CertificateArn: 'not-an-arn' }, {}],
  },
};

/** 子リソースの値の組み合わせ（1 項目では作れない制約: OAuth の組、トークン有効期間と単位、カスタムドメイン）。 */
function* gCombos(type: ChildType, base: P): Gen {
  if (type === CLIENT) {
    const oauth = (flows: string[], sc: string[], cb: string[] | undefined, secret: boolean) => {
      let b = setAt(base, ['AllowedOAuthFlowsUserPoolClient'], true);
      b = setAt(setAt(setAt(b, ['AllowedOAuthFlows'], flows), ['AllowedOAuthScopes'], sc), ['CallbackURLs'], cb);
      return setAt(b, ['GenerateSecret'], secret);
    };
    for (const flows of [['code'], ['implicit'], ['client_credentials'], ['code', 'client_credentials']]) {
      for (const sc of [['openid'], ['aws.cognito.signin.user.admin']]) {
        for (const cb of [undefined, ['https://example.com/cb']]) for (const secret of [false, true]) yield ['oauth-combo', oauth(flows, sc, cb, secret)];
      }
    }
    yield ['oauth-combo', setAt(setAt(base, ['AllowedOAuthFlowsUserPoolClient'], true), ['AllowedOAuthFlows'], undefined)];
    yield ['oauth-combo', setAt(setAt(base, ['AllowedOAuthFlowsUserPoolClient'], false), ['AllowedOAuthFlows'], ['code'])];
    yield ['oauth-combo', setAt(setAt(base, ['GenerateSecret'], false), ['EnablePropagateAdditionalUserContextData'], true)];
    yield ['oauth-combo', setAt(setAt(base, ['GenerateSecret'], true), ['EnablePropagateAdditionalUserContextData'], true)];
    const cb = ['https://example.com/cb', 'https://example.com/other'];
    for (const d of ['https://example.com/cb', 'https://example.com/nope']) yield ['oauth-combo', setAt(setAt(base, ['CallbackURLs'], cb), ['DefaultRedirectURI'], d)];
    // トークン: 単位ごとの下限・上限と、アクセス/ID <= リフレッシュ
    const units: Record<string, [number, number]> = { seconds: [300, 86400], minutes: [5, 1440], hours: [1, 24], days: [1, 1] };
    for (const [u, [lo, hi]] of Object.entries(units)) {
      for (const tok of ['AccessToken', 'IdToken']) {
        for (const v of [lo - 1, lo, hi, hi + 1]) {
          yield ['token-validity', setAt(setAt(base, ['TokenValidityUnits'], { [tok]: u }), [`${tok}Validity`], v)];
        }
      }
    }
    const refresh: Record<string, [number, number]> = { seconds: [3600, 315360000], minutes: [60, 5256000], hours: [1, 87600], days: [1, 3650] };
    for (const [u, [lo, hi]] of Object.entries(refresh)) {
      for (const v of [lo - 1, lo, hi, hi + 1]) yield ['token-validity', setAt(setAt(base, ['TokenValidityUnits'], { RefreshToken: u }), ['RefreshTokenValidity'], v)];
    }
    for (const [a, r] of [[60, 1], [24, 1], [1, 1]] as const) {
      const b = setAt(base, ['TokenValidityUnits'], { AccessToken: 'hours', IdToken: 'hours', RefreshToken: 'hours' });
      yield ['token-order', setAt(setAt(b, ['AccessTokenValidity'], a), ['RefreshTokenValidity'], r)];
      yield ['token-order', setAt(setAt(b, ['IdTokenValidity'], a), ['RefreshTokenValidity'], r)];
    }
  }
  if (type === DOMAIN) {
    for (const d of ['auth.example.com', 'example.com', 'pfprobe-abc']) {
      yield ['custom-domain', setAt(setAt(base, ['Domain'], d), ['CustomDomainConfig'], { CertificateArn: CERT('us-east-1') })];
    }
  }
}

/** 子リソースのプロパティの変異。tops = pass / fail が触る最上位キー（+ 組で効くもの）。 */
function* gChild(type: ChildType, base: P, tops: Set<string>): Gen {
  const walk = function* (o: any, p: string[]): Generator<readonly [string, P]> {
    if (!isObj(o)) return;
    for (const k of Object.keys(o)) {
      if (p.length === 0 && k === 'UserPoolId') continue;
      yield ['omission', setAt(base, [...p, k], undefined)];
      if (isObj(o[k])) yield* walk(o[k], [...p, k]);
    }
  };
  yield* walk(base, []);
  for (const [p, vs] of Object.entries(VALUES[type])) {
    if (!tops.has(p.split('.')[0])) continue;
    for (const v of vs) yield [`value:${p}`, setAt(base, p.split('.'), v)];
  }
  yield* gCombos(type, base);
}

/** 最上位キー（UserPoolId は除く。名前は pass と fail で違うときだけ）。 */
function relevantTops(type: ChildType, pass: P | undefined, fail: P | undefined): Set<string> {
  const tops = new Set([...Object.keys(pass ?? {}), ...Object.keys(fail ?? {})]);
  tops.delete('UserPoolId');
  for (const k of ['ClientName', 'Name']) if (JSON.stringify(pass?.[k]) === JSON.stringify(fail?.[k])) tops.delete(k);
  if (type === CLIENT) {
    const oauth = ['AllowedOAuthFlows', 'AllowedOAuthScopes', 'AllowedOAuthFlowsUserPoolClient', 'CallbackURLs', 'LogoutURLs', 'DefaultRedirectURI', 'SupportedIdentityProviders'];
    if (oauth.some((k) => tops.has(k))) for (const k of oauth) tops.add(k);
    if (['AccessTokenValidity', 'IdTokenValidity', 'RefreshTokenValidity', 'TokenValidityUnits'].some((k) => tops.has(k))) tops.add('TokenValidityUnits');
    if (tops.has('GenerateSecret') || tops.has('EnablePropagateAdditionalUserContextData')) { tops.add('GenerateSecret'); tops.add('EnablePropagateAdditionalUserContextData'); }
  }
  return tops;
}

/** 型ごとに最初の（論理 ID 順の）子リソース。 */
function firstOf(template: any, type: string): [string, P] | undefined {
  const e = Object.entries<any>(template?.Resources ?? {}).sort(byId).find(([, r]) => r?.Type === type);
  return e ? [e[0], e[1].Properties ?? {}] : undefined;
}

function withResourceProps(template: any, id: string, props: P): any {
  const t = clone(template);
  t.Resources[id] = { ...t.Resources[id], Properties: clone(props) };
  return t;
}

const RS_FOR_SCOPES = { Identifier: 'api', Name: 'api', Scopes: [{ ScopeName: 'read', ScopeDescription: 'r' }] };

// ---------------------------------------------------------------- family

export const cognitoUserPoolClient: ApiFamily = {
  name: 'cognito-userpoolclient',
  resourceTypes: [POOL, ...CHILD_TYPES],
  selectRules: selectClientRules,
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail) {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    for (const tpl of [pass, fail]) {
      for (const type of CHILD_TYPES) {
        const own = firstOf(tpl, type);
        if (!own) continue;
        const [id, props] = own;
        const tops = relevantTops(type, firstOf(pass, type)?.[1], firstOf(fail, type)?.[1]);
        for (const [kind, p] of gChild(type, props, tops)) yield [kind, withResourceProps(tpl, id, p)];
        // スコープはリソースサーバーと組で効く: 無ければ足して、そのスコープ / 無いスコープを名指す
        if (type === CLIENT && !firstOf(tpl, RESOURCE_SERVER)) {
          const poolProp = props.UserPoolId;
          const t = clone(tpl);
          t.Resources.PfRs = { Type: RESOURCE_SERVER, Properties: { UserPoolId: clone(poolProp), ...RS_FOR_SCOPES } };
          for (const sc of [['api/read'], ['api/write'], ['other/read'], ['api/read', 'openid'], ['api']]) {
            const flows = props.AllowedOAuthFlows ?? ['code'];
            let p = setAt(setAt(props, ['AllowedOAuthScopes'], sc), ['AllowedOAuthFlowsUserPoolClient'], true);
            p = setAt(p, ['AllowedOAuthFlows'], flows);
            if (!p.CallbackURLs && !flows.includes('client_credentials')) p = setAt(p, ['CallbackURLs'], ['https://example.com/cb']);
            yield ['scope-rs', withResourceProps(t, id, p)];
          }
        }
        // ドメインはユーザープールの層と組で効く
        if (type === DOMAIN) {
          const pool = firstOf(tpl, POOL);
          if (pool) {
            for (const tier of [undefined, 'LITE', 'ESSENTIALS', 'PLUS']) {
              for (const v of [undefined, 1, 2]) {
                const t = withResourceProps(tpl, pool[0], setAt(pool[1], ['UserPoolTier'], tier));
                yield ['tier-domain', withResourceProps(t, id, setAt(props, ['ManagedLoginVersion'], v))];
              }
            }
          }
        }
        // 読み書き属性はユーザープールのスキーマと組で効く
        if (type === CLIENT && (props.ReadAttributes !== undefined || props.WriteAttributes !== undefined)) {
          const pool = firstOf(tpl, POOL);
          if (pool) {
            const schemas = [
              [{ Name: 'tenant', AttributeDataType: 'String', Mutable: true }],
              [{ Name: 'tenant', AttributeDataType: 'String', Mutable: false }],
            ];
            for (const s of schemas) {
              const t = withResourceProps(tpl, pool[0], setAt(pool[1], ['Schema'], s));
              for (const k of ['ReadAttributes', 'WriteAttributes']) {
                for (const v of [['custom:tenant'], ['tenant'], ['custom:other']]) yield ['schema-attrs', withResourceProps(t, id, setAt(props, [k], v))];
              }
            }
          }
        }
      }
    }
    void ruleId;
  },
  *removalCandidates(template): Iterable<Mutant> {
    const res = Object.entries<any>(template?.Resources ?? {}).sort(byId);
    for (const [id, r] of res) {
      const props = r?.Properties;
      if (!isObj(props)) continue;
      const walk = function* (o: any, p: string[]): Generator<Mutant> {
        if (!isObj(o)) {
          if (Array.isArray(o) && o.length > 1) {
            for (let i = 0; i < o.length; i++) {
              const n = clone(o); n.splice(i, 1);
              yield [`remove ${id}.${p.join('.')}[${i}]`, withResourceProps(template, id, setAt(props, p, n))];
            }
          }
          return;
        }
        for (const k of Object.keys(o)) {
          if (p.length === 0 && ['UserPoolId', 'UserPoolName', 'ClientName', 'Domain', 'Identifier', 'Name'].includes(k)) continue;
          yield [`remove ${id}.${[...p, k].join('.')}`, withResourceProps(template, id, setAt(props, [...p, k], undefined))];
          yield* walk(o[k], [...p, k]);
        }
      };
      yield* walk(props, []);
    }
  },
  focus: (template) => Object.fromEntries(Object.entries<any>(template?.Resources ?? {}).sort(byId).map(([id, r]) => [id, r?.Properties ?? {}])),
};
