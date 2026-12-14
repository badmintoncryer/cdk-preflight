// emulator-sweep の WAFv2 マッパー（scripts/emulator/wafv2.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  attToken, comparable, expandCidr, genName, mapResource, renameIn, replaceTokens, scramble, toApiInput, wafv2,
} from '../scripts/emulator/wafv2';

const VIS = { SampledRequestsEnabled: false, CloudWatchMetricsEnabled: false, MetricName: 'w' };
const acl = (rules: unknown[] = []) => ({ Type: 'AWS::WAFv2::WebACL', Properties: { Name: 'cdkpf-w', Scope: 'REGIONAL', DefaultAction: { Allow: {} }, VisibilityConfig: VIS, Rules: rules } });

describe('emulator-sweep WAFv2 mapper', () => {
  test('web ACL properties keep their CloudFormation names', () => {
    const c = mapResource('AWS::WAFv2::WebACL', acl().Properties, 'W');
    expect(c.kind).toBe('acl');
    expect(c.input).toEqual(acl().Properties);
  });

  test('a missing name is generated, as CloudFormation does', () => {
    const { Name: _n, ...p } = acl().Properties;
    expect(mapResource('AWS::WAFv2::WebACL', p, 'W').input.Name).toBe(genName('W'));
  });

  test('reference statements: Arn becomes ARN; references become tokens', () => {
    const t = {
      Resources: {
        IP: { Type: 'AWS::WAFv2::IPSet', Properties: { Name: 'ip', Scope: 'REGIONAL', IPAddressVersion: 'IPV4', Addresses: ['10.0.0.0/8'] } },
        W: acl([{ Name: 'r', Priority: 0, Statement: { IPSetReferenceStatement: { Arn: { 'Fn::GetAtt': ['IP', 'Arn'] } } }, Action: { Block: {} }, VisibilityConfig: VIS }]),
      },
    };
    const calls = toApiInput(t);
    expect(calls.map((c) => c.logicalId)).toEqual(['IP', 'W']);
    expect((calls[1].input.Rules as any)[0].Statement).toEqual({ IPSetReferenceStatement: { ARN: attToken('IP', 'Arn') } });
  });

  test('SearchString becomes a blob; SearchStringBase64 is decoded; both is a mapper error', () => {
    const bm = (x: object) => acl([{ Name: 'r', Priority: 0, Statement: { ByteMatchStatement: { ...x, FieldToMatch: { UriPath: {} }, TextTransformations: [{ Priority: 0, Type: 'NONE' }], PositionalConstraint: 'CONTAINS' } }, Action: { Block: {} }, VisibilityConfig: VIS }]);
    const get = (x: object) => (mapResource('AWS::WAFv2::WebACL', bm(x).Properties, 'W').input.Rules as any)[0].Statement.ByteMatchStatement.SearchString;
    expect(Buffer.from(get({ SearchString: 'abc' })).toString()).toBe('abc');
    expect(Buffer.from(get({ SearchStringBase64: Buffer.from('xyz').toString('base64') })).toString()).toBe('xyz');
    expect(() => get({ SearchString: 'a', SearchStringBase64: 'YQ==' })).toThrow(MapperError);
  });

  test('regex pattern set list becomes RegexString objects', () => {
    const c = mapResource('AWS::WAFv2::RegexPatternSet', { Name: 'r', Scope: 'REGIONAL', RegularExpressionList: ['^a', 'b$'] }, 'R');
    expect(c.input.RegularExpressionList).toEqual([{ RegexString: '^a' }, { RegexString: 'b$' }]);
  });

  test('logging configuration is wrapped; CloudFormation-only redacted fields are checked', () => {
    const t = {
      Resources: {
        LG: { Type: 'AWS::Logs::LogGroup', Properties: { LogGroupName: 'aws-waf-logs-x' } },
        L: { Type: 'AWS::WAFv2::LoggingConfiguration', Properties: { ResourceArn: { 'Fn::GetAtt': ['W', 'Arn'] }, LogDestinationConfigs: [{ 'Fn::GetAtt': ['LG', 'Arn'] }], RedactedFields: [{ UriPath: {} }] } },
        W: acl(),
      },
    };
    const calls = toApiInput(t);
    expect(calls.map((c) => c.kind)).toEqual(['lg', 'acl', 'log']);
    expect(calls[2].input).toEqual({ LoggingConfiguration: { ResourceArn: attToken('W', 'Arn'), LogDestinationConfigs: [attToken('LG', 'Arn')], RedactedFields: [{ UriPath: {} }] } });
    const bad = { ...t, Resources: { ...t.Resources, L: { ...t.Resources.L, Properties: { ...t.Resources.L.Properties, RedactedFields: [{ Body: {} }] } } } };
    expect(() => toApiInput(bad)).toThrow(MapperError);
  });

  test('read-only, SDK-only and unknown fields are mapper errors', () => {
    expect(() => mapResource('AWS::WAFv2::WebACL', { ...acl().Properties, Capacity: 1 }, 'W')).toThrow(MapperError);
    expect(() => mapResource('AWS::WAFv2::WebACL', { ...acl().Properties, Bogus: 1 }, 'W')).toThrow(MapperError);
    expect(() => mapResource('AWS::WAFv2::LoggingConfiguration', { ResourceArn: 'a', LogDestinationConfigs: ['b'], LogType: 'WAF_LOGS' }, 'L')).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { F: { Type: 'AWS::Lambda::Function', Properties: {} }, W: acl() } })).toThrow(MapperError);
  });

  test('Fn::Join / Fn::Select / Fn::Split over AWS::StackId resolve', () => {
    const name = { 'Fn::Join': ['', ['w-', { 'Fn::Select': [2, { 'Fn::Split': ['/', { Ref: 'AWS::StackId' }] }] }]] };
    const c = mapResource('AWS::WAFv2::WebACL', { ...acl().Properties, Name: name }, 'W');
    expect(c.input.Name).toMatch(/^w-[0-9a-f-]{36}$/);
  });

  test('scramble keeps length, punctuation, case relations and the aws-waf-logs- prefix', () => {
    const key = new Uint8Array([3, 7, 11, 1, 2, 5, 9, 4]);
    const a = scramble('Cdkpf-W1', key);
    expect(a).toHaveLength(8);
    expect(a[5]).toBe('-');
    expect(scramble('cdkpf-w1', key)).toBe(a.toLowerCase());
    expect(scramble('aws-waf-logs-x', key).startsWith('aws-waf-logs-')).toBe(true);
  });

  test('names are replaced whole and inside ARNs; tokens are replaced', () => {
    const names = new Map([['aws-waf-logs-x', 'aws-waf-logs-q']]);
    const lg = 'arn:aws:logs:us-east-1:0:log-group:aws-waf-logs-x:*';
    expect(renameIn({ a: 'aws-waf-logs-x', b: lg, c: 'aws-waf-logs-xy' }, names))
      .toEqual({ a: 'aws-waf-logs-q', b: 'arn:aws:logs:us-east-1:0:log-group:aws-waf-logs-q:*', c: 'aws-waf-logs-xy' });
    expect(replaceTokens({ x: `${attToken('W', 'Arn')}/s` }, { W: { Arn: 'arn:w' } })).toEqual({ x: 'arn:w/s' });
  });

  test('comparison ignores address order and IPv6 spelling, and the log group ARN suffix', () => {
    expect(expandCidr('2001:db8::/32')).toBe('2001:0db8:0000:0000:0000:0000:0000:0000/32');
    expect(comparable({ Addresses: ['10.0.0.0/8', '1.0.0.0/8'] })).toEqual({ Addresses: ['1.0.0.0/8', '10.0.0.0/8'] });
    expect(comparable(['arn:aws:logs:us-east-1:0:log-group:aws-waf-logs-x:*'])).toEqual(['arn:aws:logs:us-east-1:0:log-group:aws-waf-logs-x']);
  });

  test('every wafv2 pass template maps, except those that name resources outside the family', () => {
    const dir = path.join(__dirname, '..', 'rules', 'wafv2');
    for (const id of fs.readdirSync(dir)) {
      const t = JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', 'pass.template.json'), 'utf8'));
      expect(() => toApiInput(t)).not.toThrow();
    }
    expect(wafv2.selectRules(['pf-wafv2-capacity', 'pf-s3-x'])).toEqual(['pf-wafv2-capacity']);
  });
});
