// emulator-sweep の OpenSearch Serverless マッパー（scripts/emulator/aoss.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { aoss, mapResource, openPolicy, roundTripView, toApiInput } from '../scripts/emulator/aoss';
import { MapperError } from '../scripts/emulator/family';

const P = 'AWS::OpenSearchServerless::';

describe('emulator-sweep OpenSearch Serverless mapper', () => {
  test('names get a lower-case first letter, OCU limits and tags are renamed, numbers and booleans are typed', () => {
    expect(mapResource('CollectionGroup', {
      Name: 'cg',
      StandbyReplicas: 'ENABLED',
      Generation: 'NEXTGEN',
      Tags: [{ Key: 'k', Value: 'v' }],
      CapacityLimits: { MinIndexingCapacityInOcu: 0, MaxIndexingCapacityInOcu: '2', MinSearchCapacityInOcu: 0, MaxSearchCapacityInOcu: 16 },
    })).toEqual({
      name: 'cg',
      standbyReplicas: 'ENABLED',
      generation: 'NEXTGEN',
      tags: [{ key: 'k', value: 'v' }],
      capacityLimits: { minIndexingCapacityInOCU: 0, maxIndexingCapacityInOCU: 2, minSearchCapacityInOCU: 0, maxSearchCapacityInOCU: 16 },
    });
    expect(mapResource('Collection', {
      Name: 'c1',
      Type: 'VECTORSEARCH',
      VectorOptions: { ServerlessVectorAcceleration: 'ENABLED' },
      EncryptionConfig: { AWSOwnedKey: 'false', KmsKeyArn: { 'Fn::Sub': 'arn:aws:kms:${AWS::Region}:${AWS::AccountId}:key/x' } },
      DeletionProtection: 'ENABLED',
    })).toEqual({
      name: 'c1',
      type: 'VECTORSEARCH',
      vectorOptions: { ServerlessVectorAcceleration: 'ENABLED' },
      encryptionConfig: { aWSOwnedKey: false, kmsKeyArn: 'arn:aws:kms:us-east-1:000000000000:key/x' },
      deletionProtection: 'ENABLED',
    });
    expect(mapResource('SecurityConfig', { Name: 's', Type: 'saml', SamlOptions: { Metadata: '<x/>', SessionTimeout: '720' } }))
      .toEqual({ name: 's', type: 'saml', samlOptions: { metadata: '<x/>', sessionTimeout: 720 } });
  });

  test('policies are sent as the JSON string the template writes, with pseudo parameters resolved', () => {
    const doc = '[{"Rules":[{"ResourceType":"collection","Resource":["collection/a"],"Permission":["aoss:*"]}],"Principal":["arn:aws:iam::${AWS::AccountId}:root"]}]';
    expect(mapResource('AccessPolicy', { Name: 'ap', Type: 'data', Policy: { 'Fn::Sub': doc } }))
      .toEqual({ name: 'ap', type: 'data', policy: doc.replace('${AWS::AccountId}', '000000000000') });
    expect(() => mapResource('SecurityPolicy', { Name: 'p', Type: 'encryption', Policy: { Rules: [] } })).toThrow(MapperError);
  });

  test('unknown, read-only and API-only fields, handler-refused omissions and other resources are errors, never dropped', () => {
    expect(() => mapResource('Collection', { Name: 'c', Foo: 1 })).toThrow(MapperError);
    expect(() => mapResource('Collection', { Name: 'c', KmsKeyArn: 'arn' })).toThrow(MapperError);
    expect(() => mapResource('Collection', { name: 'c' })).toThrow(MapperError);
    expect(() => mapResource('CollectionGroup', { Name: 'g', StandbyReplicas: 'ENABLED', CapacityLimits: { MaxIndexingCapacityInOCU: 2 } })).toThrow(MapperError);
    expect(() => mapResource('SecurityConfig', { Name: 's', Type: 'iamidentitycenter', IamIdentityCenterOptions: { InstanceArn: 'a', ApplicationArn: 'b' } })).toThrow(MapperError);
    expect(() => mapResource('SecurityConfig', { Type: 'saml', SamlOptions: { Metadata: 'm' } })).toThrow(/without Name/);
    expect(() => mapResource('SecurityConfig', { Name: 's', SamlOptions: { Metadata: 'm' } })).toThrow(/without Type/);
    expect(() => mapResource('CollectionGroup', { Name: 'g', StandbyReplicas: 'ENABLED', CapacityLimits: { MaxIndexingCapacityInOcu: 'many' } })).toThrow(MapperError);
    expect(() => mapResource('Collection', { Name: { Ref: 'Other' } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { I: { Type: `${P}Index`, Properties: { IndexName: 'i', CollectionEndpoint: 'https://x' } } } })).toThrow(/data plane/);
    expect(() => toApiInput({ Resources: { R: { Type: 'AWS::IAM::Role', Properties: {} } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: {} })).toThrow(MapperError);
  });

  test('calls go in dependency order: policies before collections, then logical id', () => {
    const input = toApiInput({
      Resources: {
        A: { Type: `${P}Collection`, DependsOn: 'Z', Properties: { Name: 'c' } },
        Z: { Type: `${P}SecurityPolicy`, Properties: { Name: 'z', Type: 'encryption', Policy: '{}' } },
        B: { Type: `${P}SecurityPolicy`, Properties: { Name: 'b', Type: 'network', Policy: '[]' } },
        G: { Type: `${P}CollectionGroup`, Properties: { Name: 'g', StandbyReplicas: 'ENABLED' } },
        S: { Type: `${P}SecurityConfig`, Properties: { Name: 's', Type: 'saml', SamlOptions: { Metadata: 'm' } } },
      },
    });
    expect(input.calls.map((c) => c.logicalId)).toEqual(['S', 'B', 'Z', 'G', 'A']);
  });

  test('round trip leaves out the policy text (compared as JSON), tags, the write-only encryption config and the security config name', () => {
    expect(roundTripView('Collection', { name: 'c', tags: [], encryptionConfig: { aWSOwnedKey: true } })).toEqual({ name: 'c' });
    expect(roundTripView('SecurityConfig', { name: 's', type: 'saml', samlOptions: { metadata: 'm' } })).toEqual({ type: 'saml', samlOptions: { metadata: 'm' } });
    expect(roundTripView('SecurityPolicy', { name: 'p', type: 'network', policy: '[]' })).toEqual({ name: 'p', type: 'network' });
  });

  test('every pass and fail template of the aoss rules maps, except the two handler-refused omissions', () => {
    const dir = path.join(__dirname, '..', 'rules', 'aoss');
    let n = 0;
    for (const rule of fs.readdirSync(dir)) {
      const tdir = path.join(dir, rule, 'templates');
      for (const f of fs.readdirSync(tdir)) {
        const t = JSON.parse(fs.readFileSync(path.join(tdir, f), 'utf8'));
        if (aoss.notApplicable?.[rule] && f.startsWith('fail')) expect(() => toApiInput(t)).toThrow(MapperError);
        else expect(() => toApiInput(t)).not.toThrow();
        n++;
      }
    }
    expect(n).toBeGreaterThan(60);
  });

  test('mutants change one aspect, start with the two base templates, and reach inside the policy document', () => {
    const pol = (r: string) => ({ 'Fn::Sub': `{"Rules":[{"ResourceType":"index","Resource":["index/c/*"],"MinIndexRetention":"${r}"}]}` });
    const tpl = (r: string) => ({ Resources: { L: { Type: `${P}LifecyclePolicy`, Properties: { Name: 'lp', Type: 'retention', Policy: pol(r) } } } });
    const pass = tpl('24h');
    const fail = tpl('23h');
    const ms = [...aoss.mutants('pf-aoss-lifecycle-retention', pass, fail)];
    expect(ms[0]).toEqual(['base-pass', pass]);
    expect(ms[1]).toEqual(['base-fail', fail]);
    const kinds = new Set(ms.map(([k]) => k));
    for (const k of ['fail-diff', 'omission', 'enum', 'name', 'policy-enum', 'policy-omission', 'policy-shape', 'policy-not-json']) expect(kinds.has(k)).toBe(true);
    const retentions = ms.filter(([k]) => k === 'policy-enum')
      .map(([, t]) => (openPolicy(t.Resources.L.Properties.Policy)!.doc as any).Rules[0].MinIndexRetention).filter((x) => x !== undefined);
    expect(retentions).toEqual(expect.arrayContaining(['3650d', '3651d', '87600h', '87601h']));
    expect(aoss.selectRules(['pf-aoss-a', 'pf-opensearch-b'])).toEqual(['pf-aoss-a']);
  });
});
