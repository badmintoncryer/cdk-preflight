// emulator-sweep の S3 ウェブサイト マッパー（scripts/emulator/s3-website.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { canonicalJson, MapperError, subsetMismatches } from '../scripts/emulator/family';
import { mapRoutingRule, mapWebsite, roundTripView, s3Website, websiteOf } from '../scripts/emulator/s3-website';

const bucket = (wc: unknown) => ({ Resources: { B: { Type: 'AWS::S3::Bucket', Properties: { WebsiteConfiguration: wc } } } });

describe('emulator-sweep S3 website mapper', () => {
  test('documents become IndexDocument.Suffix and ErrorDocument.Key', () => {
    expect(mapWebsite({ IndexDocument: 'index.html', ErrorDocument: 'error.html' }))
      .toEqual({ IndexDocument: { Suffix: 'index.html' }, ErrorDocument: { Key: 'error.html' } });
  });

  test('RoutingRuleCondition -> Condition and RedirectRule -> Redirect, every field kept', () => {
    expect(mapRoutingRule({
      RoutingRuleCondition: { KeyPrefixEquals: 'docs/', HttpErrorCodeReturnedEquals: '404' },
      RedirectRule: { HostName: 'example.com', HttpRedirectCode: '301', Protocol: 'https', ReplaceKeyPrefixWith: 'new/', ReplaceKeyWith: 'a.html' },
    })).toEqual({
      Condition: { KeyPrefixEquals: 'docs/', HttpErrorCodeReturnedEquals: '404' },
      Redirect: { HostName: 'example.com', HttpRedirectCode: '301', Protocol: 'https', ReplaceKeyPrefixWith: 'new/', ReplaceKeyWith: 'a.html' },
    });
  });

  test('RedirectAllRequestsTo keeps its names', () => {
    expect(mapWebsite({ RedirectAllRequestsTo: { HostName: 'example.net', Protocol: 'https' } }))
      .toEqual({ RedirectAllRequestsTo: { HostName: 'example.net', Protocol: 'https' } });
  });

  test('empty objects and lists are sent as empty elements, absent ones are not invented', () => {
    expect(mapRoutingRule({ RoutingRuleCondition: {}, RedirectRule: {} })).toEqual({ Condition: {}, Redirect: {} });
    expect(mapRoutingRule({ RedirectRule: { HostName: 'e' } })).toEqual({ Redirect: { HostName: 'e' } });
    expect(mapRoutingRule({ RoutingRuleCondition: { KeyPrefixEquals: 'a/' } })).toEqual({ Condition: { KeyPrefixEquals: 'a/' } });
    expect(mapWebsite({ IndexDocument: 'i.html', RoutingRules: [] })).toEqual({ IndexDocument: { Suffix: 'i.html' }, RoutingRules: [] });
    expect(mapWebsite({})).toEqual({});
    expect(mapWebsite({ IndexDocument: '' })).toEqual({ IndexDocument: { Suffix: '' } });
  });

  test('integer HTTP codes become strings, as CloudFormation sends them', () => {
    expect(mapRoutingRule({ RoutingRuleCondition: { HttpErrorCodeReturnedEquals: 404 }, RedirectRule: { HttpRedirectCode: 301 } }))
      .toEqual({ Condition: { HttpErrorCodeReturnedEquals: '404' }, Redirect: { HttpRedirectCode: '301' } });
  });

  test('unknown fields, S3 API names, intrinsics and non-strings are errors, never dropped', () => {
    expect(() => mapWebsite({ IndexDocument: 'i.html', Foo: 1 })).toThrow(MapperError);
    expect(() => mapWebsite({ IndexDocument: { Suffix: 'i.html' } })).toThrow(MapperError);
    expect(() => mapWebsite({ IndexDocument: { Ref: 'P' } })).toThrow(MapperError);
    expect(() => mapWebsite({ RoutingRules: {} })).toThrow(MapperError);
    expect(() => mapRoutingRule({ Condition: { KeyPrefixEquals: 'a/' }, RedirectRule: { HostName: 'e' } })).toThrow(MapperError);
    expect(() => mapRoutingRule({ Redirect: { HostName: 'e' } })).toThrow(MapperError);
    expect(() => mapRoutingRule({ RedirectRule: { HostName: 'e', ReplaceKey: 'x' } })).toThrow(MapperError);
    expect(() => mapRoutingRule({ RoutingRuleCondition: { KeyPrefixEquals: 'a/', Extra: 1 } })).toThrow(MapperError);
    expect(() => mapRoutingRule({ RedirectRule: { HttpRedirectCode: 301.5 } })).toThrow(MapperError);
    expect(() => mapWebsite({ RedirectAllRequestsTo: { HostName: 'e', ReplaceKeyWith: 'x' } })).toThrow(MapperError);
    expect(() => mapWebsite({ RedirectAllRequestsTo: 'example.net' })).toThrow(MapperError);
  });

  test('the template helper finds the bucket and refuses other types', () => {
    expect(s3Website.toApiInput(bucket({ IndexDocument: 'i.html' }))).toEqual({ IndexDocument: { Suffix: 'i.html' } });
    expect(() => websiteOf({ Resources: { B: { Type: 'AWS::S3::Bucket', Properties: {} } } })).toThrow(MapperError);
    expect(() => websiteOf({ Resources: { X: { Type: 'AWS::Foo::Bar', Properties: { WebsiteConfiguration: {} } } } })).toThrow(MapperError);
  });

  test('round trip: an empty RoutingRules list is compared as absent, everything else must come back', () => {
    const sent = mapWebsite({ IndexDocument: 'i.html', RoutingRules: [] });
    expect(subsetMismatches(canonicalJson(roundTripView(sent)), canonicalJson({ IndexDocument: { Suffix: 'i.html' } }))).toEqual([]);
    expect(sent.RoutingRules).toEqual([]); // the view does not change what is sent
    const rules = mapWebsite({ IndexDocument: 'i.html', RoutingRules: [{ RedirectRule: { HostName: 'e' } }] });
    expect(subsetMismatches(canonicalJson(roundTripView(rules)), canonicalJson({ IndexDocument: { Suffix: 'i.html' } })))
      .toEqual(['RoutingRules: missing in Get response']);
  });

  test('selects only website rules', () => {
    const ids = ['pf-s3-website-empty-condition', 'pf-s3-website-redirect-exclusive', 'pf-s3-lifecycle-days-order', 'pf-s3-bucket-name'];
    expect(s3Website.selectRules(ids)).toEqual(['pf-s3-website-empty-condition', 'pf-s3-website-redirect-exclusive']);
  });

  test('mutants of every target rule map, and cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 's3');
    const ids = fs.readdirSync(dir).filter((d: string) => d.startsWith('pf-s3-website-'));
    expect(ids.length).toBeGreaterThanOrEqual(5);
    const seen: unknown[] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => s3Website.toApiInput(read(k))).not.toThrow();
      for (const [, t] of s3Website.mutants(id, read('pass'), read('fail'))) seen.push(s3Website.toApiInput(t));
    }
    const has = (pred: (wc: any) => boolean) => seen.some(pred);
    const rr = (wc: any): any[] => wc.RoutingRules ?? [];
    expect(has((wc) => rr(wc).some((r) => r.Condition && Object.keys(r.Condition).length === 0))).toBe(true);
    expect(has((wc) => rr(wc).some((r) => r.Redirect?.ReplaceKeyWith !== undefined && r.Redirect?.ReplaceKeyPrefixWith !== undefined))).toBe(true);
    expect(has((wc) => rr(wc).some((r) => r.Redirect && Object.keys(r.Redirect).length === 0))).toBe(true);
    for (const k of ['IndexDocument', 'ErrorDocument', 'RoutingRules']) expect(has((wc) => wc.RedirectAllRequestsTo && k in wc)).toBe(true);
    for (const c of ['200', '600', '4xx', '']) expect(has((wc) => rr(wc).some((r) => r.Condition?.HttpErrorCodeReturnedEquals === c))).toBe(true);
    for (const p of ['HTTP', 'ftp', '']) expect(has((wc) => rr(wc).some((r) => r.Redirect?.Protocol === p) || wc.RedirectAllRequestsTo?.Protocol === p)).toBe(true);
    expect(has((wc) => wc.RedirectAllRequestsTo?.HostName === '')).toBe(true);
    expect(has((wc) => rr(wc).length === 51)).toBe(true);
  });
});
