// emulator-sweep の Amazon Managed Grafana マッパー（scripts/emulator/grafana.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import { grafana, kvMap, localizeAccounts, mapWorkspace, resolveValue, toApiInput } from '../scripts/emulator/grafana';

const TYPE = 'AWS::Grafana::Workspace';
const BASE = {
  Name: 'w',
  AccountAccessType: 'CURRENT_ACCOUNT',
  AuthenticationProviders: ['SAML'],
  PermissionType: 'CUSTOMER_MANAGED',
  RoleArn: { 'Fn::Sub': 'arn:aws:iam::${AWS::AccountId}:role/r' },
};

describe('emulator-sweep Grafana mapper', () => {
  test('a workspace maps to CreateWorkspace, with SamlConfiguration split off for UpdateWorkspaceAuthentication', () => {
    const c = mapWorkspace({
      ...BASE,
      Description: 'd',
      DataSources: ['CLOUDWATCH'],
      NotificationDestinations: ['SNS'],
      GrafanaVersion: '10.4',
      PluginAdminEnabled: true,
      Tags: [{ Key: 'k', Value: 'v' }],
      NetworkAccessControl: { PrefixListIds: ['pl-1'], VpceIds: ['vpce-1'] },
      VpcConfiguration: { SecurityGroupIds: ['sg-1'], SubnetIds: ['subnet-1', 'subnet-2'] },
      SamlConfiguration: {
        IdpMetadata: { Url: 'https://example.com/m.xml' },
        AssertionAttributes: { Role: 'role' },
        RoleValues: { Admin: ['a'] },
        LoginValidityDuration: 60,
      },
    }, 'Ws');
    expect(c.create).toEqual({
      workspaceName: 'w',
      accountAccessType: 'CURRENT_ACCOUNT',
      authenticationProviders: ['SAML'],
      permissionType: 'CUSTOMER_MANAGED',
      workspaceRoleArn: 'arn:aws:iam::000000000000:role/r',
      workspaceDescription: 'd',
      workspaceDataSources: ['CLOUDWATCH'],
      workspaceNotificationDestinations: ['SNS'],
      grafanaVersion: '10.4',
      configuration: '{"plugins":{"pluginAdminEnabled":true}}',
      tags: { k: 'v' },
      networkAccessControl: { prefixListIds: ['pl-1'], vpceIds: ['vpce-1'] },
      vpcConfiguration: { securityGroupIds: ['sg-1'], subnetIds: ['subnet-1', 'subnet-2'] },
    });
    expect(c.saml).toEqual({
      idpMetadata: { url: 'https://example.com/m.xml' },
      assertionAttributes: { role: 'role' },
      roleValues: { admin: ['a'] },
      loginValidityDuration: 60,
    });
  });

  test('unknown, read-only and unresolvable fields are mapper errors', () => {
    expect(() => mapWorkspace({ ...BASE, Bogus: 1 }, 'W')).toThrow(MapperError);
    expect(() => mapWorkspace({ ...BASE, Id: 'g-0123456789' }, 'W')).toThrow(/read-only/);
    expect(() => mapWorkspace({ ...BASE, SamlConfiguration: { IdpMetadata: { Url: 'u', Nope: 1 } } }, 'W')).toThrow(/unhandled fields in W\.SamlConfiguration\.IdpMetadata: Nope/);
    expect(() => mapWorkspace({ ...BASE, RoleArn: { 'Fn::GetAtt': ['R', 'Arn'] } }, 'W')).toThrow(/unsupported intrinsic/);
    expect(() => kvMap([{ Key: 'a', Value: '1' }, { Key: 'a', Value: '2' }], 'Tags')).toThrow(/duplicate Key/);
    expect(() => toApiInput({ Resources: { R: { Type: 'AWS::IAM::Role', Properties: {} } } })).toThrow(/unsupported resources/);
  });

  test('the template account becomes the emulator one; pseudo parameters resolve', () => {
    expect(localizeAccounts('arn:aws:iam::123456789012:role/r')).toBe('arn:aws:iam::000000000000:role/r');
    expect(resolveValue({ 'Fn::Sub': 'arn:${AWS::Partition}:iam::${AWS::AccountId}:role/r' }, 'x')).toBe('arn:aws:iam::000000000000:role/r');
  });

  test('every template of the Grafana rules maps', () => {
    const root = path.join(__dirname, '..', 'rules', 'grafana');
    let n = 0;
    for (const r of fs.readdirSync(root)) {
      for (const f of fs.readdirSync(path.join(root, r, 'templates'))) {
        expect(() => toApiInput(JSON.parse(fs.readFileSync(path.join(root, r, 'templates', f), 'utf8')))).not.toThrow();
        n++;
      }
    }
    expect(n).toBeGreaterThanOrEqual(15);
  });

  test('mutants change one aspect and start with the two controls', () => {
    const pass = { Resources: { Ws: { Type: TYPE, Properties: { ...BASE, DataSources: ['CLOUDWATCH'] } } } };
    const fail = { Resources: { Ws: { Type: TYPE, Properties: { ...BASE, DataSources: ['FOO'] } } } };
    const ms = [...grafana.mutants('r', pass, fail)];
    expect(ms[0][0]).toBe('base-pass');
    expect(ms[1][0]).toBe('base-fail');
    expect(ms.some(([k, t]) => k === 'enum' && t.Resources.Ws.Properties.DataSources[0] === 'XRAY')).toBe(true);
    expect(ms.some(([k, t]) => k === 'add' && t.Resources.Ws.Properties.SamlConfiguration?.IdpMetadata?.Xml !== undefined)).toBe(true);
    expect(ms.some(([k, t]) => k === 'string' && t.Resources.Ws.Properties.Name === 'a'.repeat(256))).toBe(true);
  });
});

describe('emulator-sweep Grafana known gaps', () => {
  test('a NetworkAccessControl missing a list is a known gap when the emulator asks for it', () => {
    const gap = grafana.knownGaps.find((g) => g.id === 'nac-missing-list')!;
    const input = toApiInput({ Resources: { Ws: { Type: TYPE, Properties: { ...BASE, NetworkAccessControl: { PrefixListIds: [] } } } } });
    const rejected = { outcome: 'rejected' as const, errorMessage: "Value null at 'networkAccessControl.vpceIds' failed to satisfy constraint" };
    expect(gap.matches(input, rejected)).toBe(true);
    const full = toApiInput({ Resources: { Ws: { Type: TYPE, Properties: { ...BASE, NetworkAccessControl: { PrefixListIds: [], VpceIds: [] } } } } });
    expect(gap.matches(full, rejected)).toBe(false);
  });
});
