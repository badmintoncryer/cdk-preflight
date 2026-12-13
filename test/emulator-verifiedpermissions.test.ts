// emulator-sweep の Verified Permissions マッパー（scripts/emulator/verifiedpermissions.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  arnToken, errorText, idToken, mapResource, replaceTokens, roundTripView, schemaVariants, statementVariants, storeOfToken, toApiInput,
  verifiedpermissions,
} from '../scripts/emulator/verifiedpermissions';

const NS = 'AWS::VerifiedPermissions::';

describe('emulator-sweep Verified Permissions mapper', () => {
  test('names are lower-cased at the first letter, Schema goes to PutSchema and Tags become a map', () => {
    const s = mapResource(`${NS}PolicyStore`, {
      ValidationSettings: { Mode: 'STRICT' },
      Description: 'd',
      DeletionProtection: { Mode: 'ENABLED' },
      Schema: { CedarJson: '{"A":{"entityTypes":{},"actions":{}}}' },
      Tags: [{ Key: 'k', Value: 'v' }],
      EncryptionSettings: { KmsEncryptionSettings: { Key: 'arn:aws:kms:us-east-1:000000000000:key/x', EncryptionContext: { a: 'b' } } },
    }, 'Store');
    expect(s.input).toEqual({
      validationSettings: { mode: 'STRICT' },
      description: 'd',
      deletionProtection: 'ENABLED',
      tags: { k: 'v' },
      encryptionSettings: { kmsEncryptionSettings: { key: 'arn:aws:kms:us-east-1:000000000000:key/x', encryptionContext: { a: 'b' } } },
    });
    expect(s.schema).toBe('{"A":{"entityTypes":{},"actions":{}}}');
    expect(mapResource(`${NS}Policy`, {
      PolicyStoreId: 'ps',
      Name: 'n',
      Definition: { TemplateLinked: { PolicyTemplateId: 't', Principal: { EntityType: 'A::U', EntityId: 'u' } } },
    }, 'Pol').input).toEqual({ policyStoreId: 'ps', name: 'n', definition: { templateLinked: { policyTemplateId: 't', principal: { entityType: 'A::U', entityId: 'u' } } } });
    expect(mapResource(`${NS}IdentitySource`, {
      PolicyStoreId: 'ps',
      PrincipalEntityType: 'A::U',
      Configuration: { OpenIdConnectConfiguration: { Issuer: 'https://x', TokenSelection: { AccessTokenOnly: { Audiences: ['a'], PrincipalIdClaim: 'sub' } } } },
    }, 'Id').input).toEqual({
      policyStoreId: 'ps',
      principalEntityType: 'A::U',
      configuration: { openIdConnectConfiguration: { issuer: 'https://x', tokenSelection: { accessTokenOnly: { audiences: ['a'], principalIdClaim: 'sub' } } } },
    });
  });

  test('unknown fields, API spellings, empty or double unions and non-string schemas are errors, never dropped', () => {
    expect(() => mapResource(`${NS}PolicyStore`, { ValidationSettings: { Mode: 'OFF' }, Foo: 1 }, 'S')).toThrow(MapperError);
    expect(() => mapResource(`${NS}PolicyStore`, { validationSettings: { mode: 'OFF' } }, 'S')).toThrow(MapperError);
    expect(() => mapResource(`${NS}PolicyStore`, { ValidationSettings: { Mode: 'OFF' }, ClientToken: 'x' }, 'S')).toThrow(MapperError);
    expect(() => mapResource(`${NS}PolicyStore`, { ValidationSettings: { Mode: 'OFF' }, Schema: { CedarJson: {} } }, 'S')).toThrow(MapperError);
    expect(() => mapResource(`${NS}PolicyStore`, { ValidationSettings: { Mode: 'OFF' }, Schema: {} }, 'S')).toThrow(MapperError);
    expect(() => mapResource(`${NS}PolicyStore`, { ValidationSettings: { Mode: 'OFF' }, DeletionProtection: 'ENABLED' }, 'S')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Policy`, { PolicyStoreId: 'p', Definition: {} }, 'P')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Policy`, { PolicyStoreId: 'p', Definition: { Static: { Statement: 's' }, TemplateLinked: { PolicyTemplateId: 't' } } }, 'P')).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { S: { Type: `${NS}PolicyStore`, Properties: { ValidationSettings: { Mode: 'OFF' } }, Condition: 'C' } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { R: { Type: 'AWS::Cognito::UserPool', Properties: {} } } })).toThrow(MapperError);
  });

  test('Ref is the composite primary identifier, GetAtt the single id; creation follows references', () => {
    const { calls } = toApiInput({
      Resources: {
        Pol: {
          Type: `${NS}Policy`,
          Properties: { PolicyStoreId: { Ref: 'Store' }, Definition: { TemplateLinked: { PolicyTemplateId: { Ref: 'Tpl' } } } },
        },
        Pol2: {
          Type: `${NS}Policy`,
          Properties: { PolicyStoreId: { 'Fn::GetAtt': ['Store', 'PolicyStoreId'] }, Definition: { TemplateLinked: { PolicyTemplateId: { 'Fn::GetAtt': ['Tpl', 'PolicyTemplateId'] } } } },
        },
        Tpl: { Type: `${NS}PolicyTemplate`, Properties: { PolicyStoreId: { Ref: 'Store' }, Statement: 'permit(principal == ?principal, action, resource);', Description: { 'Fn::GetAtt': ['Store', 'Arn'] } } },
        Store: { Type: `${NS}PolicyStore`, Properties: { ValidationSettings: { Mode: 'OFF' } } },
      },
    });
    expect(calls.map((c) => c.logicalId)).toEqual(['Store', 'Tpl', 'Pol', 'Pol2']);
    expect((calls[2].input.definition as any).templateLinked.policyTemplateId).toBe(`${storeOfToken('Tpl')}|${idToken('Tpl')}`);
    expect((calls[3].input.definition as any).templateLinked.policyTemplateId).toBe(idToken('Tpl'));
    expect(calls[1].input.description).toBe(arnToken('Store'));
    expect(() => toApiInput({ Resources: { P: { Type: `${NS}Policy`, Properties: { PolicyStoreId: { Ref: 'Missing' } } } } })).toThrow(MapperError);
  });

  test('tokens are replaced with what the call created', () => {
    const v = { a: idToken('S'), b: arnToken('S'), c: `${storeOfToken('T')}|${idToken('T')}` };
    expect(replaceTokens(v, { id: { S: 'ps1', T: 't1' }, arn: { S: 'arn:x' }, store: { T: 'ps1' } })).toEqual({ a: 'ps1', b: 'arn:x', c: 'ps1|t1' });
    expect(() => replaceTokens({ a: idToken('X') }, { id: {}, arn: {}, store: {} })).toThrow(MapperError);
  });

  test('the field list is written the way CloudFormation reports it', () => {
    expect(errorText({ fieldList: [{ path: '/definition/static/statement', message: 'Failed to validate policy body' }] }, 'Invalid input'))
      .toBe('Invalid input. At /definition/static/statement: Failed to validate policy body');
    expect(errorText({}, 'x')).toBe('x');
  });

  test('round trip view drops what Get does not echo', () => {
    expect(roundTripView('store', { validationSettings: { mode: 'OFF' }, tags: { a: 'b' }, encryptionSettings: {} })).toEqual({ validationSettings: { mode: 'OFF' } });
    expect(roundTripView('alias', { aliasName: 'a', policyStoreId: 'p' })).toEqual({ policyStoreId: 'p' });
  });

  test('statement and schema variants change one thing and never repeat the input', () => {
    const s = 'permit(principal, action, resource);';
    const vs = statementVariants(s);
    expect(vs).toContain('permit(principal, action, resource)');
    expect(vs).toContain('forbid(principal, action, resource);');
    expect(vs).not.toContain(s);
    const j = '{"A":{"entityTypes":{"U":{}},"actions":{"v":{}}}}';
    const js = schemaVariants(j);
    expect(js).toContain('{"A":{"actions":{"v":{}}}}');
    expect(js).not.toContain(j);
  });

  test('selects every Verified Permissions rule', () => {
    expect(verifiedpermissions.selectRules(['pf-avp-policy-trailing-semicolon', 'pf-cognito-x'])).toEqual(['pf-avp-policy-trailing-semicolon']);
  });

  test('every pass and fail template of the Verified Permissions rules maps, and mutants start with the base pass', () => {
    const root = path.join(__dirname, '..', 'rules', 'verifiedpermissions');
    for (const id of fs.readdirSync(root).filter((x) => x.startsWith('pf-avp-'))) {
      const dir = path.join(root, id, 'templates');
      for (const f of fs.readdirSync(dir)) expect(() => toApiInput(JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')))).not.toThrow();
      const pass = JSON.parse(fs.readFileSync(path.join(dir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(dir, 'fail.template.json'), 'utf8'));
      const ms = [...verifiedpermissions.mutants(id, pass, fail)];
      expect(ms[0][0]).toBe('base-pass');
      expect(ms.length).toBeGreaterThan(2);
    }
  });
});
