// emulator-sweep の CloudWatch（アラーム以外）マッパー（scripts/emulator/cloudwatch-misc.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  cloudwatchMisc, EMULATOR_ACCOUNT, roundTripView, sameJsonText, toCalls,
} from '../scripts/emulator/cloudwatch-misc';
import { canonicalJson, MapperError, subsetMismatches } from '../scripts/emulator/family';

const tpl = (resources: Record<string, unknown>) => ({ Resources: resources });
const res = (Type: string, Properties: Record<string, unknown>) => ({ Type, Properties });
const BODY = JSON.stringify({ widgets: [{ type: 'text', x: 0, y: 0, width: 6, height: 6, properties: { markdown: 'hi' } }] });

describe('emulator-sweep CloudWatch dashboard / anomaly detector / insight rule / metric stream mapper', () => {
  test('dashboards and metric streams without a name get a deterministic one; RuleBody becomes RuleDefinition', () => {
    const calls = toCalls(tpl({
      D: res('AWS::CloudWatch::Dashboard', { DashboardBody: BODY }),
      R: res('AWS::CloudWatch::InsightRule', { RuleName: 'r', RuleState: 'ENABLED', RuleBody: '{}', ApplyOnTransformedLogs: 'true' }),
      S: res('AWS::CloudWatch::MetricStream', { FirehoseArn: 'f', RoleArn: 'r', OutputFormat: 'json' }),
    }));
    expect(calls.map((c) => c.api)).toEqual(['PutDashboard', 'PutInsightRule', 'PutMetricStream']);
    expect(calls[0].input).toEqual({ DashboardName: 'cdkpf-D', DashboardBody: BODY });
    expect(calls[1].input).toEqual({ RuleName: 'r', RuleState: 'ENABLED', RuleDefinition: '{}', ApplyOnTransformedLogs: true });
    expect(calls[2].input).toEqual({ Name: 'cdkpf-S', FirehoseArn: 'f', RoleArn: 'r', OutputFormat: 'json' });
  });

  test('anomaly detector: MetricTimeZone is renamed and excluded time ranges become dates (UTC without a zone)', () => {
    const [c] = toCalls(tpl({
      A: res('AWS::CloudWatch::AnomalyDetector', {
        SingleMetricAnomalyDetector: { Namespace: 'AWS/EC2', MetricName: 'CPUUtilization', Stat: 'Average' },
        Configuration: { MetricTimeZone: 'UTC', ExcludedTimeRanges: [{ StartTime: '2026-01-01T00:00:00', EndTime: '2026-02-01T00:00:00+09:00' }] },
        MetricCharacteristics: { PeriodicSpikes: true },
      }),
    }));
    expect(c.api).toBe('PutAnomalyDetector');
    expect(c.input.Configuration.MetricTimezone).toBe('UTC');
    expect(c.input.Configuration.ExcludedTimeRanges[0].StartTime).toEqual(new Date('2026-01-01T00:00:00Z'));
    expect(c.input.Configuration.ExcludedTimeRanges[0].EndTime).toEqual(new Date('2026-01-31T15:00:00Z'));
    expect(() => toCalls(tpl({ A: res('AWS::CloudWatch::AnomalyDetector', { Configuration: { ExcludedTimeRanges: [{ StartTime: 'yesterday', EndTime: 'today' }] } }) })))
      .toThrow(MapperError);
  });

  test('intrinsics: pseudo parameters in Ref / Fn::Sub and string Fn::Join; other references are errors', () => {
    const [c] = toCalls(tpl({
      S: res('AWS::CloudWatch::MetricStream', {
        FirehoseArn: { 'Fn::Sub': 'arn:${AWS::Partition}:firehose:${AWS::Region}:${AWS::AccountId}:deliverystream/x' },
        RoleArn: { 'Fn::Join': [':', ['arn:aws:iam:', { Ref: 'AWS::AccountId' }, 'role/r']] },
        OutputFormat: 'json',
      }),
    }));
    expect(c.input.FirehoseArn).toBe(`arn:aws:firehose:us-east-1:${EMULATOR_ACCOUNT}:deliverystream/x`);
    expect(c.input.RoleArn).toBe(`arn:aws:iam::${EMULATOR_ACCOUNT}:role/r`);
    expect(() => toCalls(tpl({ S: res('AWS::CloudWatch::MetricStream', { FirehoseArn: { 'Fn::GetAtt': ['F', 'Arn'] } }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ S: res('AWS::CloudWatch::MetricStream', { FirehoseArn: { Ref: 'F' } }) }))).toThrow(MapperError);
  });

  test('unknown and read-only fields, other resource types and an empty template are errors, never dropped', () => {
    expect(() => toCalls(tpl({ D: res('AWS::CloudWatch::Dashboard', { DashboardBody: BODY, Foo: 1 }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ A: res('AWS::CloudWatch::AnomalyDetector', { Id: 'x' }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ R: res('AWS::CloudWatch::InsightRule', { RuleName: 'r', RuleBody: '{}', Arn: 'x' }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ S: res('AWS::CloudWatch::MetricStream', { State: 'running' }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ A: res('AWS::CloudWatch::AnomalyDetector', { Configuration: { MetricTimezone: 'UTC' } }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ X: res('AWS::CloudWatch::Alarm', {}) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({}))).toThrow(MapperError);
  });

  test('round trip: bodies are compared as JSON, tags separately, insight rules by their described names', () => {
    expect(sameJsonText('{"a":1,"b":[1]}', '{ "b": [1], "a": 1 }')).toBe(true);
    expect(sameJsonText('{"a":1}', '{"a":2}')).toBe(false);
    const [d, r, a] = toCalls(tpl({
      D: res('AWS::CloudWatch::Dashboard', { DashboardBody: BODY, Tags: [{ Key: 'k', Value: 'v' }] }),
      R: res('AWS::CloudWatch::InsightRule', { RuleName: 'r', RuleState: 'DISABLED', RuleBody: '{}' }),
      A: res('AWS::CloudWatch::AnomalyDetector', {
        SingleMetricAnomalyDetector: { Namespace: 'AWS/EC2', MetricName: 'CPUUtilization', Stat: 'Average' },
        Configuration: { ExcludedTimeRanges: [{ StartTime: '2026-01-01T00:00:00', EndTime: '2026-02-01T00:00:00' }] },
      }),
    }));
    expect(roundTripView(d)).toEqual({});
    expect(d.input.Tags).toEqual([{ Key: 'k', Value: 'v' }]);
    expect(roundTripView(r)).toEqual({ Name: 'r', State: 'DISABLED' });
    const described = {
      SingleMetricAnomalyDetector: { AccountId: EMULATOR_ACCOUNT, Namespace: 'AWS/EC2', MetricName: 'CPUUtilization', Stat: 'Average', Dimensions: [] },
      Configuration: { ExcludedTimeRanges: [{ StartTime: new Date('2026-01-01T00:00:00Z'), EndTime: new Date('2026-02-01T00:00:00Z') }] },
    };
    expect(subsetMismatches(canonicalJson(roundTripView(a)), canonicalJson(described))).toEqual([]);
  });

  test('selects the cloudwatch rules whose resourceTypes name one of the four types (not alarms)', () => {
    const ids = ['pf-cloudwatch-alarm-period', 'pf-cloudwatch-dashboard-body-json', 'pf-cloudwatch-metric-stream-firehose-account', 'pf-s3-bucket-name'];
    expect(cloudwatchMisc.selectRules(ids)).toEqual(['pf-cloudwatch-dashboard-body-json', 'pf-cloudwatch-metric-stream-firehose-account']);
  });

  test('every target rule template maps, and the mutants map and cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'cloudwatch');
    const ids = cloudwatchMisc.selectRules(fs.readdirSync(dir));
    expect(ids.length).toBeGreaterThanOrEqual(33);
    const seen: any[] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => cloudwatchMisc.toApiInput(read(k))).not.toThrow();
      for (const [, t] of cloudwatchMisc.mutants(id, read('pass'), read('fail'))) seen.push(...(cloudwatchMisc.toApiInput(t) as any[]));
    }
    const safe = (t: string) => { try { return JSON.parse(t); } catch { return undefined; } };
    const has = (api: string, pred: (i: any) => boolean) => seen.some((c) => c.api === api && pred(c.input));
    const widgets = (i: any): any[] => {
      const w = safe(i.DashboardBody)?.widgets;
      return Array.isArray(w) ? w : [];
    };
    expect(has('PutDashboard', (i) => widgets(i)?.some((w: any) => w.x === 24))).toBe(true);
    expect(has('PutDashboard', (i) => widgets(i)?.some((w: any) => w.height === 1001))).toBe(true);
    expect(has('PutDashboard', (i) => widgets(i)?.some((w: any) => w.properties?.period === 45))).toBe(true);
    expect(has('PutDashboard', (i) => widgets(i)?.length === 501)).toBe(true);
    expect(has('PutDashboard', (i) => i.DashboardName === 'bad/name here')).toBe(true);
    expect(has('PutAnomalyDetector', (i) => i.SingleMetricAnomalyDetector?.Stat === 'TM(10%:90%)')).toBe(true);
    expect(has('PutAnomalyDetector', (i) => i.SingleMetricAnomalyDetector && i.MetricMathAnomalyDetector)).toBe(true);
    expect(has('PutAnomalyDetector', (i) => i.MetricMathAnomalyDetector?.MetricDataQueries?.length === 11)).toBe(true);
    expect(has('PutAnomalyDetector', (i) => i.Configuration?.MetricTimezone === 'Bogus/Zone')).toBe(true);
    expect(has('PutInsightRule', (i) => safe(i.RuleDefinition)?.Contribution?.Keys?.length === 5)).toBe(true);
    expect(has('PutInsightRule', (i) => i.RuleState === 'enabled')).toBe(true);
    expect(has('PutMetricStream', (i) => i.OutputFormat === 'opentelemetry1.0' && i.StatisticsConfigurations?.[0]?.AdditionalStatistics?.[0] === 'IQM')).toBe(true);
    expect(has('PutMetricStream', (i) => i.IncludeFilters && i.ExcludeFilters)).toBe(true);
    expect(has('PutMetricStream', (i) => i.RoleArn?.includes('999988887777'))).toBe(true);
  });
});
