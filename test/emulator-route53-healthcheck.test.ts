// emulator-sweep の Route 53 ヘルスチェック マッパー（scripts/emulator/route53-healthcheck.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  ALARM, baseFor, CHILD, mapConfig, plan, resolveChildren, route53HealthCheck, STACK_NAME, targetOf, TYPES, withConfig,
} from '../scripts/emulator/route53-healthcheck';

const HC = 'AWS::Route53::HealthCheck';
const hc = (cfg: unknown, extra: Record<string, unknown> = {}) => ({
  Resources: { HC: { Type: HC, Properties: { HealthCheckConfig: cfg } }, ...extra },
});
const http = { Type: 'HTTP', FullyQualifiedDomainName: 'example.com', Port: 80 };

describe('emulator-sweep Route 53 health check mapper', () => {
  test('every field keeps its name; integer and boolean strings are typed as CloudFormation does', () => {
    expect(mapConfig({
      Type: 'HTTPS_STR_MATCH',
      FullyQualifiedDomainName: 'example.com',
      IPAddress: '8.8.8.8',
      Port: '443',
      ResourcePath: '/h',
      SearchString: 'ok',
      RequestInterval: 10,
      FailureThreshold: '3',
      EnableSNI: 'true',
      MeasureLatency: false,
      Inverted: true,
      Regions: ['us-east-1', 'us-west-1', 'eu-west-1'],
    })).toEqual({
      Type: 'HTTPS_STR_MATCH',
      FullyQualifiedDomainName: 'example.com',
      IPAddress: '8.8.8.8',
      Port: 443,
      ResourcePath: '/h',
      SearchString: 'ok',
      RequestInterval: 10,
      FailureThreshold: 3,
      EnableSNI: true,
      MeasureLatency: false,
      Inverted: true,
      Regions: ['us-east-1', 'us-west-1', 'eu-west-1'],
    });
  });

  test('empty strings and lists are sent as written, absent ones are not invented', () => {
    expect(mapConfig({ Type: 'HTTP', FullyQualifiedDomainName: '' })).toEqual({ Type: 'HTTP', FullyQualifiedDomainName: '' });
    expect(mapConfig({ Type: 'CALCULATED', ChildHealthChecks: [], Regions: [] })).toEqual({ Type: 'CALCULATED', ChildHealthChecks: [], Regions: [] });
    expect(mapConfig({})).toEqual({});
  });

  test('alarm references become the alarm name, AWS::Region becomes us-east-1', () => {
    const resources = {
      A: { Type: 'AWS::CloudWatch::Alarm', Properties: { AlarmName: { 'Fn::Sub': '${AWS::StackName}-alarm' } } },
      B: { Type: 'AWS::CloudWatch::Alarm', Properties: {} },
    };
    expect(mapConfig({ AlarmIdentifier: { Name: { Ref: 'A' }, Region: { Ref: 'AWS::Region' } } }, resources))
      .toEqual({ AlarmIdentifier: { Name: `${STACK_NAME}-alarm`, Region: 'us-east-1' } });
    expect(mapConfig({ AlarmIdentifier: { Name: { Ref: 'B' } } }, resources)).toEqual({ AlarmIdentifier: { Name: `${STACK_NAME}-B` } });
    expect(mapConfig({ AlarmIdentifier: { Name: 'literal', Region: 'us-east-1a' } })).toEqual({ AlarmIdentifier: { Name: 'literal', Region: 'us-east-1a' } });
  });

  test('child references are created first, in dependency order, and resolved to their ids', () => {
    const t = {
      Resources: {
        Leaf: { Type: HC, Properties: { HealthCheckConfig: http } },
        Mid: { Type: HC, Properties: { HealthCheckConfig: { Type: 'CALCULATED', ChildHealthChecks: [{ Ref: 'Leaf' }] } } },
        HC: { Type: HC, Properties: { HealthCheckConfig: { Type: 'CALCULATED', ChildHealthChecks: [{ 'Fn::GetAtt': ['Mid', 'HealthCheckId'] }, 'literal-id'] } } },
      },
    };
    const p = plan(t);
    expect(p.order).toEqual(['Leaf', 'Mid', 'HC']);
    expect(p.configs.HC.ChildHealthChecks).toEqual([{ ref: 'Mid' }, { literal: 'literal-id' }]);
    expect(resolveChildren(p.configs.HC, { Mid: 'id-mid' }).ChildHealthChecks).toEqual(['id-mid', 'literal-id']);
    expect(route53HealthCheck.toApiInput(t)).toEqual({
      HealthCheckConfig: { Type: 'CALCULATED', ChildHealthChecks: [{ ref: 'Mid' }, { literal: 'literal-id' }] },
      Prerequisites: { Leaf: http, Mid: { Type: 'CALCULATED', ChildHealthChecks: [{ ref: 'Leaf' }] } },
    });
  });

  test('the target is HC, else the one health check nobody references', () => {
    expect(targetOf({ Resources: { X: { Type: HC, Properties: { HealthCheckConfig: http } } } })).toBe('X');
    expect(() => targetOf({ Resources: { X: { Type: HC }, Y: { Type: HC } } })).toThrow(MapperError);
    expect(() => targetOf({ Resources: {} })).toThrow(MapperError);
  });

  test('unknown fields, tags, intrinsics, unreferenced resources and cycles are errors, never dropped', () => {
    expect(() => mapConfig({ ...http, Foo: 1 })).toThrow(MapperError);
    expect(() => mapConfig({ ...http, Port: 80.5 })).toThrow(MapperError);
    expect(() => mapConfig({ ...http, Port: { Ref: 'P' } })).toThrow(MapperError);
    expect(() => mapConfig({ ...http, EnableSNI: 'yes' })).toThrow(MapperError);
    expect(() => mapConfig({ ...http, Disabled: false })).toThrow(MapperError); // API-only, not in the CloudFormation schema
    expect(() => mapConfig({ ChildHealthChecks: [{ Ref: 'Nope' }] })).toThrow(MapperError);
    expect(() => mapConfig({ AlarmIdentifier: { Name: 'a', Extra: 1 } })).toThrow(MapperError);
    expect(() => mapConfig({ AlarmIdentifier: { Name: { 'Fn::Sub': '${Other}' } } })).toThrow(MapperError);
    expect(() => plan({ Resources: { HC: { Type: HC, Properties: { HealthCheckConfig: http, HealthCheckTags: [] } } } })).toThrow(MapperError);
    expect(() => plan(hc(http, { Q: { Type: 'AWS::SQS::Queue', Properties: {} } }))).toThrow(MapperError);
    expect(() => plan({
      Resources: {
        A: { Type: HC, Properties: { HealthCheckConfig: { Type: 'CALCULATED', ChildHealthChecks: [{ Ref: 'B' }] } } },
        B: { Type: HC, Properties: { HealthCheckConfig: { Type: 'CALCULATED', ChildHealthChecks: [{ Ref: 'A' }] } } },
        HC: { Type: HC, Properties: { HealthCheckConfig: { Type: 'CALCULATED', ChildHealthChecks: [{ Ref: 'A' }] } } },
      },
    })).toThrow(MapperError);
    // an alarm the health check does not watch adds nothing to the CreateHealthCheck input
    expect(() => plan(hc(http, { A: { Type: 'AWS::CloudWatch::Alarm', Properties: {} } }))).not.toThrow();
  });

  test('withConfig adds the helper child or alarm it needs and drops what is no longer referenced', () => {
    const base = hc({ Type: 'CALCULATED', ChildHealthChecks: [{ Ref: 'Child' }] }, { Child: { Type: HC, Properties: { HealthCheckConfig: http } } });
    const toCw = withConfig(base, baseFor('CLOUDWATCH_METRIC'));
    expect(Object.keys(toCw.Resources).sort()).toEqual([ALARM, 'HC']);
    const toCalc = withConfig(hc(http), baseFor('CALCULATED'));
    expect(Object.keys(toCalc.Resources).sort()).toEqual([CHILD, 'HC']);
    for (const t of TYPES) expect(() => plan(withConfig(base, baseFor(t)))).not.toThrow();
  });

  test('selects only health check rules', () => {
    const ids = ['pf-route53-healthcheck-type-enum', 'pf-route53-ttl-range', 'pf-route53-healthcheck-port-calculated'];
    expect(route53HealthCheck.selectRules(ids)).toEqual(['pf-route53-healthcheck-port-calculated', 'pf-route53-healthcheck-type-enum']);
  });

  test('templates of every target rule map, and mutants cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'route53');
    const ids = fs.readdirSync(dir).filter((d: string) => d.startsWith('pf-route53-healthcheck-'));
    expect(ids.length).toBeGreaterThanOrEqual(30);
    const seen: any[] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => route53HealthCheck.toApiInput(read(k))).not.toThrow();
      for (const [, t] of route53HealthCheck.mutants(id, read('pass'), read('fail'))) {
        try {
          seen.push(route53HealthCheck.toApiInput(t));
        } catch (e) {
          if (!(e instanceof MapperError)) throw e;
        }
      }
    }
    const has = (pred: (c: any) => boolean) => seen.some((s) => pred(s.HealthCheckConfig));
    for (const t of TYPES) {
      for (const k of ['Port', 'IPAddress', 'ResourcePath', 'SearchString', 'EnableSNI', 'Regions', 'HealthThreshold', 'ChildHealthChecks', 'AlarmIdentifier', 'MeasureLatency', 'RequestInterval', 'FailureThreshold']) {
        expect([t, k, has((c) => c.Type === t && k in c)]).toEqual([t, k, true]);
      }
    }
    for (const v of [20, 0]) expect(has((c) => c.RequestInterval === v)).toBe(true);
    expect(has((c) => c.FullyQualifiedDomainName === '')).toBe(true);
    expect(has((c) => c.IPAddress === '10.0.0.10')).toBe(true);
    expect(has((c) => Array.isArray(c.ChildHealthChecks) && c.ChildHealthChecks.length === 2
      && JSON.stringify(c.ChildHealthChecks[0]) === JSON.stringify(c.ChildHealthChecks[1]))).toBe(true);
  });
});
