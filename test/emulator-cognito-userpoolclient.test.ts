// emulator-sweep の Cognito ユーザープール クライアント マッパー（scripts/emulator/cognito-userpoolclient.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  childRoundTrip, CLIENT, cognitoUserPoolClient, DOMAIN, GENERATED_CLIENT_NAME, IMPLICIT_POOL, mapChild, RESOURCE_SERVER,
  selectClientRules, toApiInput,
} from '../scripts/emulator/cognito-userpoolclient';
import { MapperError } from '../scripts/emulator/family';

const POOLS = new Set(['UP']);
const tpl = (children: Record<string, any>) => ({
  Resources: { UP: { Type: 'AWS::Cognito::UserPool', Properties: { UserPoolName: 'p' } }, ...children },
});

describe('emulator-sweep Cognito user pool client mapper', () => {
  test('client properties keep their names, strings are converted, a missing ClientName is generated', () => {
    expect(mapChild(CLIENT, { UserPoolId: { Ref: 'UP' }, ClientName: 'c', AccessTokenValidity: '60', GenerateSecret: 'true' }, POOLS))
      .toEqual({ id: 'X', type: CLIENT, pool: 'UP', input: { ClientName: 'c', AccessTokenValidity: 60, GenerateSecret: true } });
    expect(mapChild(CLIENT, { UserPoolId: { 'Fn::GetAtt': ['UP', 'UserPoolId'] } }, POOLS).input).toEqual({ ClientName: GENERATED_CLIENT_NAME });
  });

  test('a literal UserPoolId gets a minimal pool of its own', () => {
    const plan = toApiInput({ Resources: { C: { Type: CLIENT, Properties: { UserPoolId: 'us-east-1_abc', ClientName: 'c' } } } });
    expect(plan.pools.map((p) => p.id)).toEqual([IMPLICIT_POOL]);
    expect(plan.children[0].pool).toBe(IMPLICIT_POOL);
  });

  test('children are created resource servers first, then domains, then clients', () => {
    const plan = toApiInput(tpl({
      A: { Type: CLIENT, Properties: { UserPoolId: { Ref: 'UP' } } },
      B: { Type: DOMAIN, Properties: { UserPoolId: { Ref: 'UP' }, Domain: 'x' } },
      C: { Type: RESOURCE_SERVER, Properties: { UserPoolId: { Ref: 'UP' }, Identifier: 'api', Name: 'api' } },
    }));
    expect(plan.children.map((c) => c.id)).toEqual(['C', 'B', 'A']);
    expect(plan.pools.map((p) => p.input.create.PoolName)).toEqual(['p']);
  });

  test('unknown fields, read-only fields, intrinsics, wrong types and other resources are errors, never dropped', () => {
    const ref = { UserPoolId: { Ref: 'UP' } };
    expect(() => mapChild(CLIENT, { ...ref, ClientSecret: 'x' }, POOLS)).toThrow(MapperError);
    expect(() => mapChild(CLIENT, { ...ref, TokenValidityUnits: { Access: 'hours' } }, POOLS)).toThrow(MapperError);
    expect(() => mapChild(CLIENT, { ...ref, CallbackURLs: 'https://x' }, POOLS)).toThrow(MapperError);
    expect(() => mapChild(CLIENT, { ...ref, ClientName: { Ref: 'Name' } }, POOLS)).toThrow(MapperError);
    expect(() => mapChild(DOMAIN, { ...ref, Domain: 'x', Routing: { Failover: {} } }, POOLS)).toThrow(MapperError);
    expect(() => mapChild(RESOURCE_SERVER, { ...ref, Identifier: 'a', Name: 'a', Scopes: [{ ScopeName: 'r', Desc: 'd' }] }, POOLS)).toThrow(MapperError);
    expect(() => mapChild(CLIENT, { UserPoolId: { Ref: 'Other' } }, POOLS)).toThrow(MapperError);
    expect(() => mapChild(CLIENT, {}, POOLS)).toThrow(MapperError);
    expect(() => toApiInput(tpl({ F: { Type: 'AWS::Lambda::Function', Properties: {} } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({}))).toThrow(MapperError);
  });

  test('round trip: string lists and scopes compare as sets, an empty list may be absent, GenerateSecret is the presence of ClientSecret', () => {
    const sent = { ClientName: 'c', GenerateSecret: true, CallbackURLs: ['https://b', 'https://a'] };
    expect(childRoundTrip(CLIENT, sent, { ClientName: 'c', ClientSecret: 's', CallbackURLs: ['https://a', 'https://b'] })).toEqual([]);
    expect(childRoundTrip(CLIENT, sent, { ClientName: 'c', CallbackURLs: ['https://a', 'https://b'] }))
      .toEqual(['GenerateSecret: no ClientSecret in Describe response']);
    expect(childRoundTrip(CLIENT, { ClientName: 'c', LogoutURLs: [] }, { ClientName: 'c' })).toEqual([]);
    const rs = { Identifier: 'api', Scopes: [{ ScopeName: 'a', ScopeDescription: 'd' }, { ScopeName: 'b', ScopeDescription: 'd' }] };
    expect(childRoundTrip(RESOURCE_SERVER, rs, { ...rs, Scopes: [...rs.Scopes].reverse() })).toEqual([]);
  });

  test('selects rules on the pool children, not the pool alone nor other Cognito types', () => {
    const ids = ['pf-cognito-user-pool-name', 'pf-cognito-client-name', 'pf-cognito-read-attributes-exists', 'pf-cognito-managed-login-version-tier',
      'pf-cognito-supported-identity-providers-exists', 'pf-cognito-ui-customization-requires-domain', 'pf-s3-bucket-name'];
    expect(selectClientRules(ids)).toEqual(['pf-cognito-client-name', 'pf-cognito-managed-login-version-tier', 'pf-cognito-read-attributes-exists']);
  });

  test('mutants of every target rule map, and cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'cognito');
    const ids = selectClientRules(fs.readdirSync(dir));
    expect(ids.length).toBeGreaterThanOrEqual(29);
    const seen: any[] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => cognitoUserPoolClient.toApiInput(read(k))).not.toThrow();
      for (const [, t] of cognitoUserPoolClient.mutants(id, read('pass'), read('fail'))) {
        try { seen.push(toApiInput(t)); } catch (e) { if (!(e instanceof MapperError)) throw e; }
      }
    }
    const child = (type: string, pred: (i: any) => boolean) => seen.some((p) => p.children.some((c: any) => c.type === type && pred(c.input)));
    expect(child(CLIENT, (i) => i.CallbackURLs?.length === 101)).toBe(true);
    expect(child(CLIENT, (i) => i.TokenValidityUnits?.AccessToken === 'minutes' && i.AccessTokenValidity === 4)).toBe(true);
    expect(child(CLIENT, (i) => i.AllowedOAuthFlows?.includes('client_credentials') && i.GenerateSecret === false)).toBe(true);
    expect(child(CLIENT, (i) => i.ExplicitAuthFlows?.includes('ADMIN_NO_SRP_AUTH') && i.ExplicitAuthFlows?.includes('ALLOW_USER_SRP_AUTH'))).toBe(true);
    expect(child(RESOURCE_SERVER, (i) => i.Scopes?.length === 101)).toBe(true);
    expect(child(DOMAIN, (i) => i.Domain === 'x-amazon-y')).toBe(true);
    expect(seen.some((p) => p.pools[0]?.input.create.UserPoolTier === 'LITE' && p.children.some((c: any) => c.input.ManagedLoginVersion === 2))).toBe(true);
    expect(seen.some((p) => p.children.some((c: any) => c.type === RESOURCE_SERVER) && p.children.some((c: any) => c.input.AllowedOAuthScopes?.includes('api/write')))).toBe(true);
  });
});
