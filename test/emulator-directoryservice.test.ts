// emulator-sweep の Directory Service マッパー（scripts/emulator/directoryservice.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { directoryservice, mapDirectory, refToken, replaceTokens, roundTrip, targetOf, toApiInput } from '../scripts/emulator/directoryservice';

const MSAD = 'AWS::DirectoryService::MicrosoftAD';
const SIMPLEAD = 'AWS::DirectoryService::SimpleAD';
const VPC_SETTINGS = { VpcId: { Ref: 'Vpc' }, SubnetIds: [{ Ref: 'A' }, { Ref: 'B' }] };
const NET = {
  Vpc: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16', InstanceTenancy: 'default' } },
  A: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'Vpc' }, CidrBlock: '10.0.1.0/24', AvailabilityZone: { 'Fn::Select': [0, { 'Fn::GetAZs': '' }] } } },
  B: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'Vpc' }, CidrBlock: '10.0.2.0/24', AvailabilityZone: { 'Fn::Select': [1, { 'Fn::GetAZs': '' }] } } },
};
const BASE = { Name: 'corp.example.com', Password: 'Passw0rd#2026', Edition: 'Standard', VpcSettings: VPC_SETTINGS };

describe('emulator-sweep Directory Service mapper', () => {
  test('MicrosoftAD maps to CreateMicrosoftAD with VPC and subnet tokens; CreateAlias / EnableSso become follow-up calls', () => {
    const c = mapDirectory(MSAD, { ...BASE, ShortName: 'CORP', CreateAlias: 'true', EnableSso: true }, 'D', NET);
    expect(c).toEqual({
      logicalId: 'D',
      kind: 'msad',
      input: {
        Name: 'corp.example.com',
        Password: 'Passw0rd#2026',
        Edition: 'Standard',
        ShortName: 'CORP',
        VpcSettings: { VpcId: refToken('Vpc'), SubnetIds: [refToken('A'), refToken('B')] },
      },
      createAlias: true,
      enableSso: true,
    });
  });

  test('SimpleAD keeps Size, Description and Tags; MicrosoftAD has no Tags or Description in CloudFormation', () => {
    const c = mapDirectory(SIMPLEAD, { Name: 'corp.example.com', Password: 'Passw0rd#2026', Size: 'Small', Description: 'd', Tags: [{ Key: 'k', Value: 'v' }], VpcSettings: VPC_SETTINGS }, 'S', NET);
    expect(c.input).toMatchObject({ Size: 'Small', Description: 'd', Tags: [{ Key: 'k', Value: 'v' }] });
    expect(c.createAlias).toBe(false);
    expect(() => mapDirectory(MSAD, { ...BASE, Tags: [] }, 'D', NET)).toThrow(/unhandled fields/);
    expect(() => mapDirectory(MSAD, { ...BASE, Description: 'd' }, 'D', NET)).toThrow(/unhandled fields/);
  });

  test('unknown fields, read-only fields, unresolvable intrinsics, other types and conditions are mapper errors', () => {
    expect(() => mapDirectory(MSAD, { ...BASE, Bogus: 1 }, 'D', NET)).toThrow(/unhandled fields/);
    expect(() => mapDirectory(MSAD, { ...BASE, Alias: 'x' }, 'D', NET)).toThrow(/unhandled fields/);
    expect(() => mapDirectory(MSAD, { ...BASE, VpcSettings: { ...VPC_SETTINGS, Extra: 1 } }, 'D', NET)).toThrow(/unhandled fields/);
    expect(() => mapDirectory(MSAD, { ...BASE, Password: { Ref: 'Pw' } }, 'D', NET)).toThrow(/cannot be resolved/);
    expect(() => mapDirectory(MSAD, { ...BASE, EnableSso: 'yes' }, 'D', NET)).toThrow(/not a boolean/);
    expect(() => toApiInput({ Resources: { ...NET, K: { Type: 'AWS::KMS::Key', Properties: {} } } })).toThrow(/not mapped/);
    expect(() => toApiInput({ Resources: { ...NET, D: { Type: MSAD, Condition: 'X', Properties: BASE } } })).toThrow(/Condition/);
    expect(() => toApiInput({ Resources: { ...NET, Vpc: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16', Ipv4IpamPoolId: 'x' } } } })).toThrow(/unhandled fields/);
  });

  test('VPC and subnets are created first and their tokens are replaced with the ids', () => {
    const input = toApiInput({ Resources: { ...NET, D: { Type: MSAD, Properties: BASE } } });
    expect(input.prereqs.map((p) => p.logicalId)).toEqual(['Vpc', 'A', 'B']);
    expect(input.prereqs[0].input).toEqual({ CidrBlock: '10.0.0.0/16', InstanceTenancy: 'default' });
    expect(input.prereqs[2].input.AvailabilityZone).toBe('us-east-1b');
    expect(replaceTokens(input.calls[0].input, { Vpc: 'vpc-1', A: 'subnet-a', B: 'subnet-b' }).VpcSettings).toEqual({ VpcId: 'vpc-1', SubnetIds: ['subnet-a', 'subnet-b'] });
    expect(() => replaceTokens(input.calls[0].input, {})).toThrow(/unresolved/);
  });

  test('round trip compares names, VPC settings (subnets unordered), alias, SSO and tags', () => {
    const call = { input: { Name: 'a.b', ShortName: 'CORP', Edition: 'Standard', VpcSettings: { VpcId: 'v', SubnetIds: ['s2', 's1'] }, Tags: [{ Key: 'k', Value: 'v' }] }, createAlias: true, enableSso: true };
    expect(roundTrip(call, { Name: 'a.b', ShortName: 'corp', Edition: 'Enterprise', VpcSettings: { VpcId: 'v', SubnetIds: ['s1', 's2'] }, Alias: 'x', SsoEnabled: false }, [{ Key: 'k', Value: 'w' }], 'x'))
      .toEqual(['Edition: submitted "Standard" != returned "Enterprise"', 'SsoEnabled: submitted true != returned false', 'Tags.k: submitted "v" != returned "w"']);
  });

  test('every Directory Service fixture maps', () => {
    const dir = path.join(__dirname, '..', 'rules', 'directoryservice');
    const errors: string[] = [];
    for (const r of fs.readdirSync(dir)) {
      for (const f of fs.readdirSync(path.join(dir, r, 'templates'))) {
        try {
          toApiInput(JSON.parse(fs.readFileSync(path.join(dir, r, 'templates', f), 'utf8')));
        } catch (e) {
          errors.push(`${r}/${f}: ${(e as Error).message}`);
        }
      }
    }
    expect(errors).toEqual([]);
  });

  test('mutants target the directory the fail template changes and keep the rest of the template', () => {
    const pass = { Resources: { ...NET, A1: { Type: MSAD, Properties: BASE }, B1: { Type: MSAD, Properties: { ...BASE, Name: 'b.example.com' } } } };
    const fail = { Resources: { ...pass.Resources, B1: { Type: MSAD, Properties: { ...BASE, Name: 'b.example.com', ShortName: 'A.B' } } } };
    expect(targetOf(pass, fail)).toBe('B1');
    expect(targetOf(pass)).toBe('A1');
    const ms = [...directoryservice.mutants('pf-ds-x', pass, fail)];
    expect(ms[0]).toEqual(['base-pass', pass]);
    expect(ms.some(([k, t]) => k === 'fail-diff' && t.Resources.B1.Properties.ShortName === 'A.B')).toBe(true);
    for (const [, t] of ms) expect(t.Resources.A1).toEqual(pass.Resources.A1);
  });
});
