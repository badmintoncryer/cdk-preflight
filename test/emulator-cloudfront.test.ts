// emulator-sweep の CloudFront マッパー（scripts/emulator/cloudfront.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  attToken, cloudfront, DIST, mapResource, replaceTokens, roundTripView, scrambleName, toApiInput,
} from '../scripts/emulator/cloudfront';
import { MapperError } from '../scripts/emulator/family';

const dist = (dc: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({
  Resources: { D: { Type: DIST, Properties: { DistributionConfig: dc } }, ...extra },
});
const ORIGIN = { Id: 'o1', DomainName: 'example.com', CustomOriginConfig: { OriginProtocolPolicy: 'https-only' } };
const BEHAVIOR = { TargetOriginId: 'o1', ViewerProtocolPolicy: 'allow-all', CachePolicyId: 'cp' };
const dcOf = (t: any) => (toApiInput(t).steps[0].input as any).DistributionConfig;

describe('emulator-sweep CloudFront mapper', () => {
  test('lists become { Quantity, Items }, and API-required defaults are filled as CloudFormation does', () => {
    const dc = dcOf(dist({ Enabled: true, Aliases: ['a.example.com'], Origins: [ORIGIN], DefaultCacheBehavior: BEHAVIOR }));
    expect(dc).toEqual({
      CallerReference: '${cdkpf:caller-ref}',
      Origins: { Quantity: 1, Items: [{ Id: 'o1', DomainName: 'example.com', CustomOriginConfig: { HTTPPort: 80, HTTPSPort: 443, OriginProtocolPolicy: 'https-only' } }] },
      DefaultCacheBehavior: { TargetOriginId: 'o1', ViewerProtocolPolicy: 'allow-all', CachePolicyId: 'cp' },
      Comment: '',
      Enabled: true,
      Aliases: { Quantity: 1, Items: ['a.example.com'] },
    });
  });

  test('the renamed and reshaped fields (measured against the registry schema) map to their API names', () => {
    const dc = dcOf(dist({
      Enabled: true,
      IPV6Enabled: true,
      Origins: [{ ...ORIGIN, OriginCustomHeaders: [{ HeaderName: 'X-A', HeaderValue: 'b' }], CustomOriginConfig: { OriginProtocolPolicy: 'https-only', OriginSSLProtocols: ['TLSv1.2'] } }],
      DefaultCacheBehavior: { ...BEHAVIOR, AllowedMethods: ['GET', 'HEAD', 'OPTIONS'], CachedMethods: ['GET', 'HEAD'], TrustedKeyGroups: ['kg'] },
      ViewerCertificate: { AcmCertificateArn: 'arn:aws:acm:us-east-1:123456789012:certificate/x', SslSupportMethod: 'sni-only', MinimumProtocolVersion: 'TLSv1.2_2021' },
      Restrictions: { GeoRestriction: { RestrictionType: 'whitelist', Locations: ['JP', 'US'] } },
      Logging: { Bucket: 'b.s3.amazonaws.com' },
      CustomErrorResponses: [{ ErrorCode: 404, ResponseCode: 200, ResponsePagePath: '/e.html' }],
    }));
    expect(dc.IsIPV6Enabled).toBe(true);
    expect(dc.Origins.Items[0].CustomHeaders).toEqual({ Quantity: 1, Items: [{ HeaderName: 'X-A', HeaderValue: 'b' }] });
    expect(dc.Origins.Items[0].CustomOriginConfig.OriginSslProtocols).toEqual({ Quantity: 1, Items: ['TLSv1.2'] });
    expect(dc.DefaultCacheBehavior.AllowedMethods).toEqual({ Quantity: 3, Items: ['GET', 'HEAD', 'OPTIONS'], CachedMethods: { Quantity: 2, Items: ['GET', 'HEAD'] } });
    expect(dc.DefaultCacheBehavior.TrustedKeyGroups).toEqual({ Enabled: true, Quantity: 1, Items: ['kg'] });
    expect(dc.ViewerCertificate).toEqual({ ACMCertificateArn: 'arn:aws:acm:us-east-1:${cdkpf:account}:certificate/x', SSLSupportMethod: 'sni-only', MinimumProtocolVersion: 'TLSv1.2_2021' });
    expect(dc.Restrictions).toEqual({ GeoRestriction: { RestrictionType: 'whitelist', Quantity: 2, Items: ['JP', 'US'] } });
    expect(dc.Logging).toEqual({ Enabled: true, IncludeCookies: false, Bucket: 'b.s3.amazonaws.com', Prefix: '' });
    expect(dc.CustomErrorResponses.Items[0]).toEqual({ ErrorCode: 404, ResponsePagePath: '/e.html', ResponseCode: '200' });
  });

  test('a legacy behaviour gets MinTTL 0 and Cookies none, a cache-policy behaviour gets nothing', () => {
    const legacy = dcOf(dist({ Enabled: true, Origins: [ORIGIN], DefaultCacheBehavior: { TargetOriginId: 'o1', ViewerProtocolPolicy: 'allow-all', ForwardedValues: { QueryString: false } } }));
    expect(legacy.DefaultCacheBehavior.ForwardedValues).toEqual({ QueryString: false, Cookies: { Forward: 'none' } });
    expect(legacy.DefaultCacheBehavior.MinTTL).toBe(0);
    expect(dcOf(dist({ Enabled: true, Origins: [ORIGIN], DefaultCacheBehavior: BEHAVIOR })).DefaultCacheBehavior.MinTTL).toBeUndefined();
  });

  test('a Quantity the template writes is sent as written, except Members.Quantity, which CloudFormation recounts', () => {
    const dc = dcOf(dist({
      Enabled: true,
      Origins: [ORIGIN, { ...ORIGIN, Id: 'o2' }],
      OriginGroups: { Quantity: 1, Items: [{ Id: 'g', FailoverCriteria: { StatusCodes: { Quantity: 2, Items: [500] } }, Members: { Quantity: 2, Items: [{ OriginId: 'o1' }, { OriginId: 'o2' }] } }] },
      DefaultCacheBehavior: BEHAVIOR,
    }));
    expect(dc.OriginGroups.Items[0].FailoverCriteria.StatusCodes).toEqual({ Quantity: 2, Items: [500] });
    expect(dc.OriginGroups.Items[0].Members.Quantity).toBe(2);
    const three = dcOf(dist({
      Enabled: true,
      Origins: [ORIGIN, { ...ORIGIN, Id: 'o2' }],
      OriginGroups: { Quantity: 1, Items: [{ Id: 'g', FailoverCriteria: { StatusCodes: { Quantity: 1, Items: [500] } }, Members: { Quantity: 3, Items: [{ OriginId: 'o1' }, { OriginId: 'o2' }] } }] },
      DefaultCacheBehavior: BEHAVIOR,
    }));
    expect(three.OriginGroups.Items[0].Members.Quantity).toBe(2);
  });

  test('unknown fields, API names, legacy forms and unsupported types are errors, never dropped', () => {
    const base = { Enabled: true, Origins: [ORIGIN], DefaultCacheBehavior: BEHAVIOR };
    expect(() => toApiInput(dist({ ...base, Foo: 1 }))).toThrow(MapperError);
    expect(() => toApiInput(dist({ ...base, IsIPV6Enabled: true }))).toThrow(MapperError);
    expect(() => toApiInput(dist({ ...base, CNAMEs: ['a.example.com'] }))).toThrow(MapperError);
    expect(() => toApiInput(dist({ ...base, Restrictions: { GeoRestriction: { RestrictionType: 'none', Items: [] } } }))).toThrow(MapperError);
    expect(() => toApiInput(dist({ ...base, DefaultCacheBehavior: { ...BEHAVIOR, CachedMethods: ['GET'] } }))).toThrow(MapperError);
    expect(() => toApiInput(dist({ ...base, Comment: { 'Fn::ImportValue': 'x' } }))).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { T: { Type: 'AWS::CloudFront::TrustStore', Properties: {} } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket', Properties: {} } } })).toThrow(MapperError);
    expect(() => mapResource('P', { Type: 'AWS::CloudFront::ContinuousDeploymentPolicy', Properties: { ContinuousDeploymentPolicyConfig: { Enabled: true, StagingDistributionDnsNames: ['a'], Type: 'SingleWeight' } } }, {}))
      .toThrow(MapperError);
  });

  test('references become tokens, resources are ordered by reference, stand-ins are not created', () => {
    const api = toApiInput({
      Resources: {
        A: { Type: DIST, Properties: { DistributionConfig: { Enabled: true, Origins: [ORIGIN], DefaultCacheBehavior: { ...BEHAVIOR, CachePolicyId: { Ref: 'P' } } } } },
        P: { Type: 'AWS::CloudFront::CachePolicy', Properties: { CachePolicyConfig: { Name: 'p', MinTTL: 0, DefaultTTL: 0, MaxTTL: 0, ParametersInCacheKeyAndForwardedToOrigin: { EnableAcceptEncodingGzip: false, HeadersConfig: { HeaderBehavior: 'none' }, CookiesConfig: { CookieBehavior: 'none' }, QueryStringsConfig: { QueryStringBehavior: 'none' } } } } },
        Role: { Type: 'AWS::IAM::Role', Properties: {} },
      },
    });
    expect(api.steps.map((s) => s.id)).toEqual(['P', 'A']);
    expect((api.steps[1].input as any).DistributionConfig.DefaultCacheBehavior.CachePolicyId).toBe(attToken('P', 'Id'));
    expect(replaceTokens({ x: attToken('P', 'Id'), a: 'arn:aws:x::${cdkpf:account}:y' }, { 'P.Id': 'id-1' }, '000000000000'))
      .toEqual({ x: 'id-1', a: 'arn:aws:x::000000000000:y' });
    expect(() => replaceTokens({ x: attToken('Q', 'Id') }, {}, '0')).toThrow(MapperError);
  });

  test('names keep their length and non-alphanumeric characters', () => {
    const n = scrambleName('My-policy_01.x');
    expect(n).toHaveLength(14);
    expect(n).toMatch(/^[A-Z][a-z]-[a-z]{6}_\d\d\.[a-z]$/);
    expect(scrambleName('テスト用')).toBe('テスト用');
  });

  test('round trip: set-like lists are compared in order, CallerReference is not compared', () => {
    expect(roundTripView({ CallerReference: 'r', AllowedMethods: { Items: ['HEAD', 'GET'] }, Origins: { Items: [{ Id: 'b' }, { Id: 'a' }] } }))
      .toEqual({ AllowedMethods: { Items: ['GET', 'HEAD'] }, Origins: { Items: [{ Id: 'b' }, { Id: 'a' }] } });
  });

  test('selects only CloudFront rules', () => {
    expect(cloudfront.selectRules(['pf-cloudfront-ttl-order', 'pf-s3-bucket-name', 'pf-cloudfront-price-class-enum']))
      .toEqual(['pf-cloudfront-price-class-enum', 'pf-cloudfront-ttl-order']);
  });

  test('every fixture maps, and the mutants cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'cloudfront');
    const ids = fs.readdirSync(dir).filter((d: string) => d.startsWith('pf-cloudfront-'));
    expect(ids.length).toBeGreaterThanOrEqual(90);
    const seen: any[] = [];
    for (const id of ids) {
      const tdir = path.join(dir, id, 'templates');
      const read = (f: string) => JSON.parse(fs.readFileSync(path.join(tdir, f), 'utf8'));
      for (const f of fs.readdirSync(tdir)) expect(() => toApiInput(read(f))).not.toThrow();
      for (const [, t] of cloudfront.mutants(id, read('pass.template.json'), read('fail.template.json'))) {
        try { seen.push(toApiInput(t)); } catch (e) { if (!(e instanceof MapperError)) throw e; }
      }
    }
    const dcs = seen.flatMap((a) => a.steps.filter((s: any) => s.type === DIST).map((s: any) => s.input.DistributionConfig));
    const behaviors = dcs.map((dc) => dc.DefaultCacheBehavior).filter((b) => b !== undefined);
    expect(behaviors.some((b) => b.AllowedMethods?.CachedMethods?.Items?.includes('POST'))).toBe(true);
    expect(behaviors.some((b) => b.ViewerProtocolPolicy === 'HTTPS-ONLY')).toBe(true);
    expect(dcs.some((dc) => (dc.Origins?.Items ?? []).some((o: any) => o.CustomOriginConfig?.HTTPPort === 0))).toBe(true);
    expect(dcs.some((dc) => dc.Origins?.Quantity === 2 && dc.Origins.Items[0].Id === dc.Origins.Items[1].Id)).toBe(true);
    expect(dcs.some((dc) => dc.HttpVersion === 'http1.0')).toBe(true);
  });
});
