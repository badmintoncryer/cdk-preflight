// emulator-sweep の CloudWatch アラーム マッパー（scripts/emulator/cloudwatch-alarm.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  _internal, alarmArn, alarmNameOf, cloudwatchAlarm, EMULATOR_ACCOUNT, PLACEHOLDER_INSTANCE_ID, roundTripView, ruleAlarmNames, toCalls,
} from '../scripts/emulator/cloudwatch-alarm';
import { canonicalJson, MapperError, subsetMismatches } from '../scripts/emulator/family';

const metric = (props: Record<string, unknown> = {}) => ({
  Type: 'AWS::CloudWatch::Alarm',
  Properties: {
    ComparisonOperator: 'GreaterThanThreshold',
    EvaluationPeriods: 1,
    MetricName: 'CPUUtilization',
    Namespace: 'AWS/EC2',
    Statistic: 'Average',
    Period: 60,
    Threshold: 1,
    ...props,
  },
});
const tpl = (resources: Record<string, unknown>) => ({ Resources: resources });

describe('emulator-sweep CloudWatch alarm mapper', () => {
  test('CloudFormation names are the API names; an unnamed alarm gets a deterministic name', () => {
    const [c] = toCalls(tpl({ A: metric({ Dimensions: [{ Name: 'InstanceId', Value: 'i-1' }], TreatMissingData: 'ignore' }) }));
    expect(c.api).toBe('PutMetricAlarm');
    expect(c.input).toEqual({
      AlarmName: 'cdkpf-A',
      ComparisonOperator: 'GreaterThanThreshold',
      EvaluationPeriods: 1,
      MetricName: 'CPUUtilization',
      Namespace: 'AWS/EC2',
      Statistic: 'Average',
      Period: 60,
      Threshold: 1,
      Dimensions: [{ Name: 'InstanceId', Value: 'i-1' }],
      TreatMissingData: 'ignore',
    });
    expect(toCalls(tpl({ A: metric({ AlarmName: 'mine' }) }))[0].input.AlarmName).toBe('mine');
  });

  test('numeric and boolean strings are converted as CloudFormation does', () => {
    const [c] = toCalls(tpl({ A: metric({ Period: '60', Threshold: '1.5', ActionsEnabled: 'false' }) }));
    expect(c.input).toMatchObject({ Period: 60, Threshold: 1.5, ActionsEnabled: false });
    expect(() => toCalls(tpl({ A: metric({ Period: '6O' }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ A: metric({ EvaluationPeriods: 1.5 }) }))).toThrow(MapperError);
  });

  test('intrinsics: pseudo parameters, Ref / GetAtt to alarms, EC2 instance placeholder; others are errors', () => {
    const calls = toCalls(tpl({
      I: { Type: 'AWS::EC2::Instance', Properties: {} },
      Child: metric({
        AlarmActions: [{ 'Fn::Sub': 'arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:t' }],
        Dimensions: [{ Name: 'InstanceId', Value: { Ref: 'I' } }],
      }),
      C: {
        Type: 'AWS::CloudWatch::CompositeAlarm',
        Properties: {
          AlarmRule: { 'Fn::Sub': 'ALARM(${Child})' },
          ActionsSuppressor: { 'Fn::GetAtt': ['Child', 'Arn'] },
          ActionsSuppressorWaitPeriod: 60,
          ActionsSuppressorExtensionPeriod: 60,
        },
      },
    }));
    expect(calls.map((c) => c.logicalId)).toEqual(['Child', 'C']);
    expect(calls[0].input.AlarmActions).toEqual([`arn:aws:sns:us-east-1:${EMULATOR_ACCOUNT}:t`]);
    expect(calls[0].input.Dimensions).toEqual([{ Name: 'InstanceId', Value: PLACEHOLDER_INSTANCE_ID }]);
    expect(calls[1]).toMatchObject({ api: 'PutCompositeAlarm', input: { AlarmRule: 'ALARM(cdkpf-Child)', ActionsSuppressor: alarmArn('cdkpf-Child') } });
    expect(() => toCalls(tpl({ A: metric({ AlarmActions: [{ Ref: 'Topic' }] }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ A: metric({ AlarmActions: [{ 'Fn::Join': ['', ['a']] }] }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ A: metric({ AlarmName: { Ref: 'AWS::StackName' } }) }))).toThrow(MapperError);
  });

  test('unknown fields, the read-only Arn, other resource types and a missing alarm are errors, never dropped', () => {
    expect(() => toCalls(tpl({ A: metric({ Foo: 1 }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ A: metric({ Arn: 'x' }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ A: metric({ Metrics: [{ Id: 'm1', MetricStat: { Metric: { Foo: 1 }, Period: 60, Stat: 'Average' } }] }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ A: metric({ ActionConfiguration: { AlarmTagsPropagation: { Enabled: true, Other: [] } } }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ C: { Type: 'AWS::CloudWatch::CompositeAlarm', Properties: { AlarmRule: 'TRUE', Period: 60 } } }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ T: { Type: 'AWS::SNS::Topic', Properties: {} }, A: metric() }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ I: { Type: 'AWS::EC2::Instance', Properties: {} } }))).toThrow(MapperError);
  });

  test('alarms the AlarmRule or ActionsSuppressor names outside the template are created first; own names and other accounts are not', () => {
    expect([...ruleAlarmNames('ALARM("a") OR NOT OK(\'b\') AND INSUFFICIENT_DATA(c) OR AT_LEAST(1, ALARM, ("d", e))')].sort())
      .toEqual(['a', 'b', 'c', 'd', 'e']);
    expect(alarmNameOf(alarmArn('x'))).toBe('x');
    expect(alarmNameOf('arn:aws:cloudwatch:us-east-1:123456789012:alarm:x')).toBeUndefined();
    expect(alarmNameOf('arn:aws:sns:us-east-1:000000000000:t')).toBeUndefined();
    const calls = toCalls(tpl({
      C: {
        Type: 'AWS::CloudWatch::CompositeAlarm',
        Properties: {
          AlarmName: 'self', AlarmRule: 'ALARM("self") OR ALARM("ext")', ActionsSuppressor: 'supp',
        },
      },
    }));
    expect(calls.map((c) => c.input.AlarmName)).toEqual(['ext', 'supp', 'self']);
    expect(calls[0].api).toBe('PutMetricAlarm');
  });

  test('round trip compares everything but Tags (DescribeAlarms has none; they are read with ListTagsForResource)', () => {
    const [c] = toCalls(tpl({ A: metric({ Tags: [{ Key: 'k', Value: 'v' }] }) }));
    const described: Record<string, unknown> = { ...c.input, StateValue: 'OK' };
    delete described.Tags;
    expect(subsetMismatches(canonicalJson(roundTripView(c.input)), canonicalJson(described))).toEqual([]);
    expect(c.input.Tags).toEqual([{ Key: 'k', Value: 'v' }]); // the view does not change what is sent
    expect(subsetMismatches(canonicalJson(roundTripView(c.input)), canonicalJson({ ...described, Period: 300 }))).not.toEqual([]);
  });

  test('selects the cloudwatch rules whose resourceTypes name an alarm or a composite alarm', () => {
    const ids = ['pf-cloudwatch-alarm-period', 'pf-cloudwatch-composite-self-reference', 'pf-cloudwatch-dashboard-body-json', 'pf-s3-bucket-name'];
    const picked = cloudwatchAlarm.selectRules(ids);
    expect(picked).toEqual(['pf-cloudwatch-alarm-period', 'pf-cloudwatch-composite-self-reference']);
  });

  test('every target rule template maps, and the mutants map and cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'cloudwatch');
    const ids = cloudwatchAlarm.selectRules(fs.readdirSync(dir));
    expect(ids.length).toBeGreaterThanOrEqual(26);
    const seen: any[] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => cloudwatchAlarm.toApiInput(read(k))).not.toThrow();
      for (const [, t] of cloudwatchAlarm.mutants(id, read('pass'), read('fail'))) seen.push(...(cloudwatchAlarm.toApiInput(t) as any[]));
    }
    const has = (pred: (i: any) => boolean) => seen.some((c) => pred(c.input));
    for (const p of [10, 45, 86401]) expect(has((i) => i.Period === p)).toBe(true);
    expect(has((i) => i.Metrics?.some((m: any) => m.MetricStat?.Period === 45))).toBe(true);
    for (const s of ['p101', 'p100.01', 'TM(10%:90%)']) expect(has((i) => i.ExtendedStatistic === s)).toBe(true);
    expect(has((i) => i.AlarmActions?.length === 6)).toBe(true);
    expect(has((i) => i.AlarmActions?.includes('arn:aws:s3:::pf-bucket'))).toBe(true);
    expect(has((i) => i.Metrics?.length === 11)).toBe(true);
    expect(has((i) => i.AlarmRule === 'GARBAGE(not a rule')).toBe(true);
    expect(has((i) => typeof i.AlarmRule === 'string' && i.AlarmRule.startsWith('AT_LEAST('))).toBe(true);
    expect(has((i) => i.ActionsSuppressorWaitPeriod !== undefined && i.ActionsSuppressor === undefined)).toBe(true);
    const propagation = (i: any) => i.ActionConfiguration?.AlarmTagsPropagation ?? {};
    expect(has((i) => propagation(i).IncludedTagKeys && propagation(i).ExcludedTagKeys)).toBe(true);
    expect(_internal.withChild(tpl({})).Resources.CdkpfChild.Properties.AlarmName).toBe(_internal.CHILD_NAME);
  });
});
