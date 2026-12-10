// emulator-sweep の OpenSearch Service ドメイン マッパー（scripts/emulator/opensearch-domain.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  mapDomain, NAME_TOKEN, opensearchDomain, ownLogGroups, roundTripView, substitute, toApiInput,
} from '../scripts/emulator/opensearch-domain';

const DOMAIN = 'AWS::OpenSearchService::Domain';
const tpl = (props: unknown, extra: Record<string, unknown> = {}) => ({ Resources: { D: { Type: DOMAIN, Properties: props }, ...extra } });

describe('emulator-sweep OpenSearch domain mapper', () => {
  test('names are kept, numbers and booleans are typed, Tags become TagList and AccessPolicies a JSON string', () => {
    const policy = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: '*' }, Action: 'es:*', Resource: '*' }] };
    expect(mapDomain({
      DomainName: 'd1x',
      EngineVersion: 'OpenSearch_2.19',
      ClusterConfig: { InstanceType: 't3.small.search', InstanceCount: '1', ZoneAwarenessEnabled: 'false' },
      EBSOptions: { EBSEnabled: true, VolumeSize: 10 },
      AdvancedOptions: { 'rest.action.multi.allow_explicit_index': 'true' },
      LogPublishingOptions: { SEARCH_SLOW_LOGS: { Enabled: true, CloudWatchLogsLogGroupArn: 'arn:aws:logs:us-east-1:000000000000:log-group:/x' } },
      AccessPolicies: policy,
      Tags: [{ Key: 'k', Value: 'v' }],
    })).toEqual({
      DomainName: 'd1x',
      EngineVersion: 'OpenSearch_2.19',
      ClusterConfig: { InstanceType: 't3.small.search', InstanceCount: 1, ZoneAwarenessEnabled: false },
      EBSOptions: { EBSEnabled: true, VolumeSize: 10 },
      AdvancedOptions: { 'rest.action.multi.allow_explicit_index': 'true' },
      LogPublishingOptions: { SEARCH_SLOW_LOGS: { Enabled: true, CloudWatchLogsLogGroupArn: 'arn:aws:logs:us-east-1:000000000000:log-group:/x' } },
      AccessPolicies: JSON.stringify(policy),
      TagList: [{ Key: 'k', Value: 'v' }],
    });
  });

  test('CloudFormation-only fields are dropped, an omitted DomainName is generated, pseudo parameters resolve', () => {
    const input = toApiInput(tpl({
      SkipShardMigrationWait: true,
      EncryptionAtRestOptions: { Enabled: true, KmsKeyId: { 'Fn::Sub': 'arn:aws:kms:${AWS::Region}:${AWS::AccountId}:key/11111111-2222-3333-4444-555555555555' } },
    }));
    expect(input.domains.map((d) => d.logicalId)).toEqual(['D']);
    expect(input.domains[0].input).toEqual({
      DomainName: NAME_TOKEN,
      EncryptionAtRestOptions: { Enabled: true, KmsKeyId: 'arn:aws:kms:us-east-1:000000000000:key/11111111-2222-3333-4444-555555555555' },
    });
  });

  test('unknown fields, API-only spellings, read-only attributes, wrong types and other resources are errors, never dropped', () => {
    const bad = (p: unknown) => () => mapDomain(p);
    expect(bad({ Foo: 1 })).toThrow(MapperError);
    expect(bad({ TagList: [] })).toThrow(MapperError);
    expect(bad({ AdvancedSecurityOptions: { AnonymousAuthDisableDate: '2026-01-01' } })).toThrow(MapperError);
    expect(bad({ ClusterConfig: { instanceType: 't3.small.search' } })).toThrow(MapperError);
    expect(bad({ ClusterConfig: { InstanceCount: 'many' } })).toThrow(MapperError);
    expect(bad({ VPCOptions: { SubnetIds: 'subnet-1' } })).toThrow(MapperError);
    expect(bad({ DomainName: { Ref: 'Other' } })).toThrow(MapperError);
    expect(() => toApiInput(tpl({}, { R: { Type: 'AWS::IAM::Role', Properties: {} } }))).toThrow(MapperError);
    expect(() => toApiInput({ Resources: {} })).toThrow(MapperError);
    expect(() => toApiInput(tpl({ DomainName: 'same' }, { E: { Type: DOMAIN, Properties: { DomainName: 'same' } } }))).toThrow(MapperError);
    expect(toApiInput(tpl({ DomainName: 'abc' }, { E: { Type: DOMAIN, Properties: { DomainName: 'abd' } } })).domains.map((d) => d.logicalId)).toEqual(['D', 'E']);
  });

  test('account state the template names in its own account and Region is swapped for what the call created; other Regions and accounts are kept', () => {
    const sh = { kmsKeyArn: 'arn:aws:kms:us-east-1:000000000000:key/real', userPoolId: 'us-east-1_REAL', certArn: 'arn:aws:acm:us-east-1:000000000000:certificate/real' };
    const sent = substitute({
      DomainName: NAME_TOKEN,
      EncryptionAtRestOptions: { Enabled: true, KmsKeyId: 'arn:aws:kms:us-east-1:000000000000:key/11111111-2222-3333-4444-555555555555' },
      CognitoOptions: { Enabled: true, UserPoolId: 'us-east-1_abcd1234', IdentityPoolId: 'us-east-1:x', RoleArn: 'arn:aws:iam::000000000000:role/r' },
      DomainEndpointOptions: { CustomEndpointEnabled: true, CustomEndpoint: 'search.appnao.com', CustomEndpointCertificateArn: '{{resolve:ssm:/cdkpf/fixtures/acm/wildcard-appnao-com}}' },
    }, sh, 'cdkpf-abc');
    expect(sent.DomainName).toBe('cdkpf-abc');
    expect(sent.EncryptionAtRestOptions.KmsKeyId).toBe(sh.kmsKeyArn);
    expect(sent.CognitoOptions.UserPoolId).toBe(sh.userPoolId);
    expect(sent.DomainEndpointOptions.CustomEndpointCertificateArn).toBe(sh.certArn);
    const kept = substitute({
      DomainName: 'keep',
      EncryptionAtRestOptions: { Enabled: true, KmsKeyId: 'arn:aws:kms:ap-northeast-1:000000000000:key/11111111-2222-3333-4444-555555555555' },
      CognitoOptions: { Enabled: true, UserPoolId: 'ap-northeast-1_abcd1234' },
      DomainEndpointOptions: { CustomEndpointCertificateArn: 'arn:aws:acm:us-east-1:999999999999:certificate/x' },
    }, sh, 'cdkpf-abc');
    expect(kept.DomainName).toBe('keep');
    expect(kept.EncryptionAtRestOptions.KmsKeyId).toMatch(/ap-northeast-1/);
    expect(kept.CognitoOptions.UserPoolId).toBe('ap-northeast-1_abcd1234');
    expect(kept.DomainEndpointOptions.CustomEndpointCertificateArn).toMatch(/999999999999/);
    expect(() => substitute({ AdvancedOptions: { x: '{{resolve:ssm:/other}}' } }, sh, 'n')).toThrow(MapperError);
  });

  test('own-account log groups are created by name, other Regions are not', () => {
    expect(ownLogGroups({
      LogPublishingOptions: {
        A: { CloudWatchLogsLogGroupArn: 'arn:aws:logs:us-east-1:000000000000:log-group:/aws/os/a' },
        B: { CloudWatchLogsLogGroupArn: 'arn:aws:logs:us-east-1:000000000000:log-group:/aws/os/b:*' },
        C: { CloudWatchLogsLogGroupArn: 'arn:aws:logs:ap-northeast-1:000000000000:log-group:/aws/os/c' },
      },
    })).toEqual(['/aws/os/a', '/aws/os/b']);
  });

  test('round trip leaves out the write-only fields, the policy document and the tags', () => {
    expect(roundTripView({
      DomainName: 'd',
      AccessPolicies: '{}',
      TagList: [{ Key: 'k', Value: 'v' }],
      AdvancedSecurityOptions: {
        Enabled: true,
        MasterUserOptions: { MasterUserName: 'u', MasterUserPassword: 'p' },
        SAMLOptions: { Enabled: true, MasterUserName: 'm', MasterBackendRole: 'r', RolesKey: 'k' },
        JWTOptions: { Enabled: true, PublicKey: 'pk', SubjectKey: 's' },
      },
    })).toEqual({
      DomainName: 'd',
      AdvancedSecurityOptions: { Enabled: true, SAMLOptions: { Enabled: true, RolesKey: 'k' }, JWTOptions: { Enabled: true, SubjectKey: 's' } },
    });
  });

  test('every pass and fail template of the OpenSearch rules maps', () => {
    const dir = path.join(__dirname, '..', 'rules', 'opensearch');
    let n = 0;
    for (const rule of fs.readdirSync(dir)) {
      if (!rule.startsWith('pf-opensearch-')) continue;
      const tdir = path.join(dir, rule, 'templates');
      for (const f of fs.readdirSync(tdir)) {
        expect(() => toApiInput(JSON.parse(fs.readFileSync(path.join(tdir, f), 'utf8')))).not.toThrow();
        n++;
      }
    }
    expect(n).toBeGreaterThan(100);
  });

  test('mutants change one aspect, start with the two base templates, and include the boundary names', () => {
    const pass = tpl({ DomainName: 'pfos-x', ClusterConfig: { InstanceType: 't3.small.search', InstanceCount: 1 }, EBSOptions: { EBSEnabled: true, VolumeType: 'gp3', VolumeSize: 10 } });
    const fail = tpl({ DomainName: 'pfos-x', ClusterConfig: { InstanceType: 't3.small.search', InstanceCount: 0 }, EBSOptions: { EBSEnabled: true, VolumeType: 'gp3', VolumeSize: 10 } });
    const ms = [...opensearchDomain.mutants('pf-opensearch-instance-count-min', pass, fail)];
    expect(ms[0]).toEqual(['base-pass', pass]);
    expect(ms[1]).toEqual(['base-fail', fail]);
    const kinds = new Set(ms.map(([k]) => k));
    for (const k of ['fail-diff', 'omission', 'number', 'enum', 'name', 'boolean']) expect(kinds.has(k)).toBe(true);
    const names = ms.filter(([k]) => k === 'name').map(([, t]) => t.Resources.D.Properties.DomainName);
    expect(names).toEqual(expect.arrayContaining(['ab', 'abc', 'a'.repeat(28), 'a'.repeat(29)]));
    expect(opensearchDomain.selectRules(['pf-opensearch-a', 'pf-aoss-b'])).toEqual(['pf-opensearch-a']);
  });
});
