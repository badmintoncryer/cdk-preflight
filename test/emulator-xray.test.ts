// emulator-sweep の X-Ray マッパー（scripts/emulator/xray.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import { ruleView, toApiInput, xray } from '../scripts/emulator/xray';

const t = (resources: Record<string, unknown>) => ({ Resources: resources });
const RULE = { RuleName: 'r', Priority: 1, FixedRate: 0.05, ReservoirSize: 1, Host: '*', HTTPMethod: '*', URLPath: '*', ServiceName: '*', ServiceType: '*', ResourceARN: '*', Version: 1 };

describe('emulator-sweep X-Ray mapper', () => {
  test('a group keeps its field names; string booleans become booleans', () => {
    expect(toApiInput(t({
      G: {
        Type: 'AWS::XRay::Group',
        Properties: {
          GroupName: 'g', FilterExpression: 'service("a")', InsightsConfiguration: { InsightsEnabled: 'true', NotificationsEnabled: false }, Tags: [{ Key: 'k', Value: 'v' }],
        },
      },
    }))).toEqual([{
      id: 'G',
      kind: 'group',
      input: {
        GroupName: 'g', FilterExpression: 'service("a")', InsightsConfiguration: { InsightsEnabled: true, NotificationsEnabled: false }, Tags: [{ Key: 'k', Value: 'v' }],
      },
    }]);
    expect(toApiInput(t({ G: { Type: 'AWS::XRay::Group', Properties: { GroupName: 'g' } } }))[0].input).toEqual({ GroupName: 'g' });
  });

  test('a sampling rule is sent as written, numbers from strings, the template account read as the emulator account', () => {
    const [c] = toApiInput(t({
      R: {
        Type: 'AWS::XRay::SamplingRule',
        Properties: {
          SamplingRule: { ...RULE, Priority: '7', RuleARN: 'arn:aws:xray:us-east-1:123456789012:sampling-rule/r', Attributes: { k: 'v' }, SamplingRateBoost: { MaxRate: 0.5, CooldownWindowMinutes: 1 } },
          Tags: [{ Key: 'k', Value: 'v' }],
        },
      },
    }));
    expect(c.input).toEqual({
      SamplingRule: { ...RULE, Priority: 7, RuleARN: 'arn:aws:xray:us-east-1:000000000000:sampling-rule/r', Attributes: { k: 'v' }, SamplingRateBoost: { MaxRate: 0.5, CooldownWindowMinutes: 1 } },
      Tags: [{ Key: 'k', Value: 'v' }],
    });
    // Version を省略したテンプレートは省略のまま送る（足さない）
    const { Version: _v, ...noVersion } = RULE;
    expect(toApiInput(t({ R: { Type: 'AWS::XRay::SamplingRule', Properties: { SamplingRule: noVersion } } }))[0].input.SamplingRule).toEqual(noVersion);
    expect(ruleView({ RuleName: 'r', RuleARN: 'x' })).toEqual({ RuleName: 'r' });
    expect(ruleView({ RuleARN: 'x' })).toEqual({ RuleARN: 'x' });
  });

  test('resource policy and transaction search', () => {
    expect(toApiInput(t({ P: { Type: 'AWS::XRay::ResourcePolicy', Properties: { PolicyName: 'p', PolicyDocument: '{}', BypassPolicyLockoutCheck: 'true' } } }))[0].input)
      .toEqual({ PolicyName: 'p', PolicyDocument: '{}', BypassPolicyLockoutCheck: true });
    expect(toApiInput(t({ S: { Type: 'AWS::XRay::TransactionSearchConfig', Properties: { IndexingPercentage: 10, CloudWatchLogsConfiguration: { SpansLogGroupKmsKeyId: 'k' } } } })))
      .toEqual([{ id: 'S', kind: 'search', input: { Destination: 'CloudWatchLogs', CloudWatchLogsConfiguration: { SpansLogGroupKmsKeyId: 'k' } }, indexing: 10 }]);
    expect(toApiInput(t({ S: { Type: 'AWS::XRay::TransactionSearchConfig' } }))).toEqual([{ id: 'S', kind: 'search', input: { Destination: 'CloudWatchLogs' } }]);
  });

  test('calls are ordered destination, groups, rules, policies', () => {
    const calls = toApiInput(t({
      A: { Type: 'AWS::XRay::ResourcePolicy', Properties: { PolicyName: 'p', PolicyDocument: '{}' } },
      B: { Type: 'AWS::XRay::SamplingRule', Properties: { SamplingRule: RULE } },
      C: { Type: 'AWS::XRay::Group', Properties: { GroupName: 'g' } },
      D: { Type: 'AWS::XRay::TransactionSearchConfig', Properties: {} },
    }));
    expect(calls.map((c) => c.kind)).toEqual(['search', 'group', 'rule', 'policy']);
  });

  test('unknown fields, legacy top-level fields, read-only fields, intrinsics and other resources are errors', () => {
    const bad: Record<string, unknown>[] = [
      { G: { Type: 'AWS::XRay::Group', Properties: { GroupName: 'g', Foo: 1 } } },
      { G: { Type: 'AWS::XRay::Group', Properties: { FilterExpression: 'x' } } },
      { G: { Type: 'AWS::XRay::Group', Properties: { GroupName: { Ref: 'AWS::StackName' } } } },
      { G: { Type: 'AWS::XRay::Group', Properties: { GroupName: 'g', InsightsConfiguration: { InsightsEnabled: 'yes' } } } },
      { G: { Type: 'AWS::XRay::Group', Condition: 'C', Properties: { GroupName: 'g' } } },
      { R: { Type: 'AWS::XRay::SamplingRule', Properties: { SamplingRule: RULE, RuleName: 'r' } } },
      { R: { Type: 'AWS::XRay::SamplingRule', Properties: { SamplingRuleUpdate: RULE } } },
      { R: { Type: 'AWS::XRay::SamplingRule', Properties: { SamplingRule: { ...RULE, Bogus: 1 } } } },
      { R: { Type: 'AWS::XRay::SamplingRule', Properties: { SamplingRule: { ...RULE, SamplingRateBoost: { MaxRate: 1, X: 1 } } } } },
      { R: { Type: 'AWS::XRay::SamplingRule', Properties: { SamplingRule: { ...RULE, Priority: 'high' } } } },
      { P: { Type: 'AWS::XRay::ResourcePolicy', Properties: { PolicyName: 'p', PolicyDocument: { Version: '2012-10-17' } } } },
      { S: { Type: 'AWS::XRay::TransactionSearchConfig', Properties: { AccountId: '123456789012' } } },
      { Q: { Type: 'AWS::SQS::Queue', Properties: {} }, G: { Type: 'AWS::XRay::Group', Properties: { GroupName: 'g' } } },
      {},
    ];
    for (const b of bad) expect(() => toApiInput(t(b))).toThrow(MapperError);
  });

  test('selects only X-Ray rules', () => {
    expect(xray.selectRules(['pf-xray-a', 'pf-s3-b', 'pf-xray-c'])).toEqual(['pf-xray-a', 'pf-xray-c']);
  });

  test('templates of every target rule map, and mutants cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'xray');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-xray-'));
    expect(ids.length).toBeGreaterThanOrEqual(10);
    const seen: any[] = [];
    let mapped = 0;
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => toApiInput(read(k))).not.toThrow();
      for (const [, m] of xray.mutants(id, read('pass'), read('fail'))) {
        try { seen.push(...toApiInput(m)); mapped++; } catch (e) { expect(e).toBeInstanceOf(MapperError); }
      }
    }
    expect(mapped).toBeGreaterThan(500);
    const has = (pred: (c: any) => boolean) => seen.some(pred);
    expect(has((c) => c.kind === 'rule' && c.input.SamplingRule.Version === undefined)).toBe(true);
    expect(has((c) => c.kind === 'rule' && c.input.SamplingRule.RuleName === undefined && c.input.SamplingRule.RuleARN !== undefined)).toBe(true);
    expect(has((c) => c.kind === 'rule' && c.input.SamplingRule.SamplingRateBoost?.MaxRate === 1.1)).toBe(true);
    expect(has((c) => c.kind === 'group' && c.input.FilterExpression === undefined)).toBe(true);
    expect(has((c) => c.kind === 'group' && c.input.GroupName === 'a'.repeat(33))).toBe(true);
    expect(has((c) => c.kind === 'policy' && c.input.PolicyName === 'p 1')).toBe(true);
    expect(has((c) => c.kind === 'search' && c.indexing === 101)).toBe(true);
    expect(has((c) => c.kind === 'search' && c.input.CloudWatchLogsConfiguration?.SpansLogGroupKmsKeyId?.includes(':alias/'))).toBe(true);
  });
});
