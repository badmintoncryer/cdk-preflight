// emulator-sweep の Route 53 Profiles マッパー（scripts/emulator/route53profiles.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import { mapProfiles, route53profiles, sameProperties, toApiInput } from '../scripts/emulator/route53profiles';
import { TOKEN } from '../scripts/emulator/route53resolver';

const NS = 'AWS::Route53Profiles::';

describe('emulator-sweep Route 53 Profiles mapper', () => {
  test('names are the CloudFormation names, numbers are typed', () => {
    expect(mapProfiles(`${NS}Profile`, 'P', { Name: 'p', Tags: [{ Key: 'k', Value: 'v' }] }).input).toEqual({ Name: 'p', Tags: [{ Key: 'k', Value: 'v' }] });
    expect(mapProfiles(`${NS}ProfileAssociation`, 'A', { ProfileId: 'rp-1', ResourceId: 'vpc-1', Name: 'a', Priority: '101' }).input)
      .toEqual({ ProfileId: 'rp-1', ResourceId: 'vpc-1', Name: 'a', Priority: 101 });
    expect(mapProfiles(`${NS}ProfileResourceAssociation`, 'R', { ProfileId: 'rp-1', ResourceArn: 'arn:x', Name: 'r', ResourceProperties: '{"priority": 101}' }).input)
      .toEqual({ ProfileId: 'rp-1', ResourceArn: 'arn:x', Name: 'r', ResourceProperties: '{"priority": 101}' });
  });

  test('unknown, read-only and missing required fields are errors, never dropped', () => {
    expect(() => mapProfiles(`${NS}Profile`, 'P', { Name: 'p', ClientToken: 'x' })).toThrow(MapperError);
    expect(() => mapProfiles(`${NS}Profile`, 'P', {})).toThrow(MapperError);
    expect(() => mapProfiles(`${NS}ProfileAssociation`, 'A', { ProfileId: 'rp-1', ResourceId: 'vpc-1', Name: 'a', Arn: 'x' })).toThrow(MapperError);
    expect(() => mapProfiles(`${NS}ProfileAssociation`, 'A', { ProfileId: 'rp-1', Name: 'a' })).toThrow(MapperError);
    expect(() => mapProfiles(`${NS}ProfileResourceAssociation`, 'R', { ProfileId: 'rp-1', ResourceArn: 'a', Name: 'r', ResourceType: 'X' })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { H: { Type: 'AWS::Route53::HostedZone', Properties: {} } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { V: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } } } })).toThrow(MapperError);
  });

  test('references become tokens, prerequisites and the profile come first, the template account is localized', () => {
    const { steps } = toApiInput({
      Resources: {
        Ra: { Type: `${NS}ProfileResourceAssociation`, Properties: { ProfileId: { Ref: 'Profile' }, ResourceArn: { 'Fn::GetAtt': ['Rg', 'Arn'] }, Name: 'r' } },
        Rb: { Type: `${NS}ProfileResourceAssociation`, Properties: { ProfileId: { 'Fn::GetAtt': ['Profile', 'Id'] }, ResourceArn: 'arn:aws:sns:us-east-1:123456789012:x', Name: 'r2' } },
        Pa: { Type: `${NS}ProfileAssociation`, Properties: { ProfileId: { Ref: 'Profile' }, ResourceId: { Ref: 'Vpc' }, Name: 'a' } },
        Profile: { Type: `${NS}Profile`, Properties: { Name: { 'Fn::Join': ['', ['p-', { 'Fn::Select': [2, { 'Fn::Split': ['/', { Ref: 'AWS::StackId' }] }] }]] } } },
        Rg: { Type: 'AWS::Route53Resolver::FirewallRuleGroup', Properties: { Name: 'g' } },
        Vpc: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
      },
    });
    expect(steps.map((s) => s.id)).toEqual(['Vpc', 'Rg', 'Profile', 'Pa', 'Ra', 'Rb']);
    expect(steps[3].input).toEqual({ ProfileId: TOKEN.ref('Profile'), ResourceId: TOKEN.ref('Vpc'), Name: 'a' });
    expect(steps[4].input.ResourceArn).toBe(TOKEN.att('Rg', 'Arn'));
    expect(steps[5].input.ProfileId).toBe(TOKEN.att('Profile', 'Id'));
    expect(steps[5].input.ResourceArn).toBe('arn:aws:sns:us-east-1:000000000000:x');
    expect(steps[2].input.Name).toBe('p-${cdkpf:stack}');
  });

  test('ResourceProperties compare as JSON', () => {
    expect(sameProperties('{"priority": 101}', '{"priority":101}')).toBe(true);
    expect(sameProperties('{"priority": 101}', '{"priority":102}')).toBe(false);
    expect(sameProperties('priority=101', 'priority=101')).toBe(true);
  });

  test('every pass and fail template of the family maps (or is a deliberate mapper error)', () => {
    const dir = path.join(__dirname, '..', 'rules', 'route53profiles');
    for (const id of fs.readdirSync(dir)) {
      for (const f of fs.readdirSync(path.join(dir, id, 'templates'))) {
        const t = JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', f), 'utf8'));
        expect(() => toApiInput(t)).not.toThrow();
      }
    }
  });

  test('mutants change one Profiles resource at a time and include clones', () => {
    const pass = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'rules', 'route53profiles',
      'pf-route53profiles-profileresourceassociation-resourceproperties-json', 'templates', 'pass.template.json'), 'utf8'));
    const ms = [...route53profiles.mutants('x', pass, pass)];
    expect(ms.length).toBeGreaterThan(30);
    for (const [, t] of ms) {
      expect(t.Resources.Dl).toEqual(pass.Resources.Dl);
      expect(t.Resources.Rg).toEqual(pass.Resources.Rg);
    }
    expect(ms.some(([k, t]) => k === 'clone-same' && t.Resources.ResAssocDup !== undefined)).toBe(true);
    expect(ms.some(([k, t]) => k === 'format' && t.Resources.ResAssoc.Properties.ResourceProperties === '{"priority": 9900}')).toBe(true);
  });
});
