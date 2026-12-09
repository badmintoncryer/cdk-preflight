// emulator-sweep の EventBridge ルール マッパー（scripts/emulator/events-rule.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  EMULATOR_ACCOUNT, eventsRule, HELPERS, Mapper, propsOf, RULE_IDS, targetRule, TARGET_KINDS, toApiInput, uniqueQueueNames, withProps,
} from '../scripts/emulator/events-rule';
import { MapperError } from '../scripts/emulator/family';

const RULE = 'AWS::Events::Rule';
const rule = (props: unknown, extra: Record<string, unknown> = {}) => ({ Resources: { R1: { Type: RULE, Properties: props }, ...extra } });
const A = EMULATOR_ACCOUNT;

describe('emulator-sweep EventBridge rule mapper', () => {
  test('rule fields map to PutRule; an object pattern becomes a JSON string with its references resolved', () => {
    const t = rule({
      Description: 'd',
      EventPattern: { source: ['x'], resources: [{ Ref: 'T' }], detail: { q: [{ 'Fn::GetAtt': ['Q', 'Arn'] }] } },
      State: 'DISABLED',
      Tags: [{ Key: 'k', Value: 'v' }],
    }, { T: { Type: 'AWS::SNS::Topic', Properties: {} }, Q: { Type: 'AWS::SQS::Queue', Properties: { FifoQueue: true } } });
    const input = toApiInput(t);
    expect(input.Rules).toEqual([{
      logicalId: 'R1',
      rule: {
        Name: 'cdkpf-R1',
        Description: 'd',
        State: 'DISABLED',
        EventPattern: JSON.stringify({
          source: ['x'],
          resources: [`arn:aws:sns:us-east-1:${A}:cdkpf-T`],
          detail: { q: [`arn:aws:sqs:us-east-1:${A}:cdkpf-Q.fifo`] },
        }),
        Tags: [{ Key: 'k', Value: 'v' }],
      },
    }]);
    expect(input.Prerequisites).toEqual({
      T: { kind: 'topic', name: 'cdkpf-T' },
      Q: { kind: 'queue', name: 'cdkpf-Q.fifo', attributes: { FifoQueue: 'true' } },
    });
  });

  test('a string pattern is sent as written; an empty object pattern is dropped as CloudFormation does', () => {
    expect(toApiInput(rule({ EventPattern: 'not json' })).Rules[0].rule.EventPattern).toBe('not json');
    expect(toApiInput(rule({ EventPattern: {}, ScheduleExpression: 'rate(5 minutes)' })).Rules[0].rule).toEqual({ Name: 'cdkpf-R1', ScheduleExpression: 'rate(5 minutes)' });
  });

  test('targets keep their names except the ECS ones the API spells differently; numbers and booleans are typed', () => {
    const t = rule({
      EventPattern: { source: ['x'] },
      Targets: [{
        Id: 't1',
        Arn: { 'Fn::Sub': 'arn:aws:ecs:${AWS::Region}:${AWS::AccountId}:cluster/C' },
        RoleArn: { 'Fn::GetAtt': ['Role', 'Arn'] },
        EcsParameters: {
          TaskDefinitionArn: 'td',
          TaskCount: '2',
          EnableExecuteCommand: 'true',
          NetworkConfiguration: { AwsVpcConfiguration: { Subnets: ['s'], AssignPublicIp: 'ENABLED' } },
          PlacementStrategies: [{ Type: 'random' }],
          TagList: [{ Key: 'k', Value: 'v' }],
        },
        RetryPolicy: { MaximumRetryAttempts: '3' },
      }],
    }, { Role: HELPERS.CdkpfRole });
    expect(toApiInput(t).Rules[0].targets).toEqual([{
      Id: 't1',
      Arn: `arn:aws:ecs:us-east-1:${A}:cluster/C`,
      RoleArn: `arn:aws:iam::${A}:role/cdkpf-Role`,
      EcsParameters: {
        TaskDefinitionArn: 'td',
        TaskCount: 2,
        EnableExecuteCommand: true,
        NetworkConfiguration: { awsvpcConfiguration: { Subnets: ['s'], AssignPublicIp: 'ENABLED' } },
        PlacementStrategy: [{ Type: 'random' }],
        Tags: [{ Key: 'k', Value: 'v' }],
      },
      RetryPolicy: { MaximumRetryAttempts: 3 },
    }]);
    // no Targets / an empty list -> no PutTargets
    expect(toApiInput(rule({ EventPattern: { source: ['x'] }, Targets: [] })).Rules[0].targets).toBeUndefined();
  });

  test('buses, roles and every rule of the template are mapped; the bus ARN reads back as its name', () => {
    const t = {
      Resources: {
        Bus: { Type: 'AWS::Events::EventBus', Properties: { Name: 'b' } },
        R0: { Type: RULE, Properties: { Name: 'n', EventPattern: { source: ['a'] }, EventBusName: { 'Fn::GetAtt': ['Bus', 'Arn'] } } },
        R1: { Type: RULE, Properties: { Name: 'n', EventPattern: { source: ['b'] }, EventBusName: { Ref: 'Bus' } }, DependsOn: 'Bus' },
      },
    };
    const input = toApiInput(t);
    expect(input.Rules.map((r) => r.rule.EventBusName)).toEqual([`arn:aws:events:us-east-1:${A}:event-bus/b`, 'b']);
    expect(input.Prerequisites).toEqual({ Bus: { kind: 'bus', name: 'b' } });
  });

  test('queue names get a per-call suffix everywhere they appear', () => {
    const t = rule({
      EventPattern: { resources: [{ 'Fn::GetAtt': ['Q', 'Arn'] }] },
      Targets: [{ Id: 't', Arn: { 'Fn::GetAtt': ['Q', 'Arn'] }, DeadLetterConfig: { Arn: { 'Fn::GetAtt': ['F', 'Arn'] } } }],
    }, { Q: { Type: 'AWS::SQS::Queue', Properties: {} }, F: { Type: 'AWS::SQS::Queue', Properties: { FifoQueue: 'true' } } });
    const u = uniqueQueueNames(toApiInput(t), 'abc');
    expect(u.Prerequisites).toEqual({
      Q: { kind: 'queue', name: 'cdkpf-Q-abc' },
      F: { kind: 'queue', name: 'cdkpf-F-abc.fifo', attributes: { FifoQueue: 'true' } },
    });
    expect(u.Rules[0].targets).toEqual([{
      Id: 't', Arn: `arn:aws:sqs:us-east-1:${A}:cdkpf-Q-abc`, DeadLetterConfig: { Arn: `arn:aws:sqs:us-east-1:${A}:cdkpf-F-abc.fifo` },
    }]);
    expect(u.Rules[0].rule.EventPattern).toBe(JSON.stringify({ resources: [`arn:aws:sqs:us-east-1:${A}:cdkpf-Q-abc`] }));
  });

  test('unknown fields, unmapped intrinsics and resource types are errors, never dropped', () => {
    expect(() => toApiInput(rule({ EventPattern: { source: ['x'] }, Foo: 1 }))).toThrow(MapperError);
    expect(() => toApiInput(rule({ EventPattern: { source: ['x'] }, Targets: [{ Id: 't', Arn: 'a', Bogus: 1 }] }))).toThrow(MapperError);
    expect(() => toApiInput(rule({ EventPattern: { source: ['x'] }, Targets: [{ Id: 't', Arn: 'a', EcsParameters: { TaskDefinitionArn: 'x', Foo: 1 } }] }))).toThrow(MapperError);
    expect(() => toApiInput(rule({ EventPattern: { source: ['x'] }, Targets: [{ Id: 't', Arn: 'a', RetryPolicy: { MaximumRetryAttempts: 1.5 } }] }))).toThrow(MapperError);
    expect(() => toApiInput(rule({ EventPattern: { source: ['x'] }, Targets: [{ Id: 't', Arn: { 'Fn::ImportValue': 'x' } }] }))).toThrow(MapperError);
    expect(() => toApiInput(rule({ EventPattern: { source: ['x'] }, RoleArn: { Ref: 'Nope' } }))).toThrow(MapperError);
    expect(() => toApiInput(rule({ EventPattern: { source: ['x'] } }, { F: { Type: 'AWS::Lambda::Function', Properties: {} } }))).toThrow(MapperError);
    expect(() => toApiInput(rule({ EventPattern: { source: ['x'] } }, { Q: { Type: 'AWS::SQS::Queue', Properties: { RedrivePolicy: {} } } }))).toThrow(MapperError);
    expect(() => toApiInput({ Resources: {} })).toThrow(MapperError);
    expect(() => new Mapper(rule({}, { Q: { Type: 'AWS::SQS::Queue', Properties: {}, Condition: 'C' } }))).toThrow(MapperError);
  });

  test('withProps adds the helper resources a mutant references and drops the ones it no longer does', () => {
    const base = rule({ EventPattern: { source: ['x'] } });
    const t = withProps(base, { ...propsOf(base), Targets: [TARGET_KINDS.sqsFifo, TARGET_KINDS.ecs] });
    expect(Object.keys(t.Resources).sort()).toEqual(['CdkpfFifoQueue', 'CdkpfRole', 'R1']);
    expect(Object.keys(withProps(t, propsOf(base)).Resources)).toEqual(['R1']);
    const b = withProps(base, { ...propsOf(base), EventBusName: 'cdkpf-emu-bus' });
    expect(b.Resources.CdkpfBus).toBeDefined();
    expect(b.Resources.R1.DependsOn).toBe('CdkpfBus');
    for (const k of Object.values(TARGET_KINDS)) expect(() => toApiInput(withProps(base, { ...propsOf(base), Targets: [k] }))).not.toThrow();
  });

  test('the mutated rule is R1, R or Rule, else the last rule', () => {
    expect(targetRule({ Resources: { R0: { Type: RULE }, X: { Type: RULE } } })).toBe('X');
    expect(targetRule({ Resources: { R0: { Type: RULE }, R1: { Type: RULE } } })).toBe('R1');
    expect(() => targetRule({ Resources: {} })).toThrow(MapperError);
  });

  test('selects only AWS::Events::Rule rules', () => {
    const ids = ['pf-events-pattern-empty', 'pf-events-bus-name', 'pf-eventsv2-subscriber-jsonata-config', 'pf-events-target-dlq'];
    expect(eventsRule.selectRules(ids)).toEqual(['pf-events-pattern-empty', 'pf-events-target-dlq']);
  });

  test('every Events::Rule rule of the pack is listed, and templates of every applicable rule map', () => {
    const dir = path.join(__dirname, '..', 'rules', 'events');
    const onRule = fs.readdirSync(dir).filter((d) => /resourceTypes: \[AWS::Events::Rule/.test(fs.readFileSync(path.join(dir, d, 'meta.yaml'), 'utf8')));
    expect([...RULE_IDS].sort()).toEqual(onRule.sort());
    const seen: any[] = [];
    for (const id of RULE_IDS) {
      if (eventsRule.notApplicable?.[id]) continue;
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => toApiInput(read(k))).not.toThrow();
      for (const [, t] of eventsRule.mutants(id, read('pass'), read('fail'))) {
        try {
          seen.push(toApiInput(t));
        } catch (e) {
          if (!(e instanceof MapperError)) throw e;
        }
      }
    }
    const rules = seen.flatMap((s) => s.Rules.map((r: any) => r.rule));
    const targets = seen.flatMap((s) => s.Rules.flatMap((r: any) => r.targets ?? []));
    expect(rules.some((r) => typeof r.EventPattern === 'string' && r.EventPattern.includes('"anything-but":{"wildcard"'))).toBe(true);
    expect(rules.some((r) => typeof r.EventPattern === 'string' && r.EventPattern.includes('"numeric":[">",5000000001]'))).toBe(true);
    expect(rules.some((r) => r.ScheduleExpression === 'cron(0 0 ? * 2#6 *)')).toBe(true);
    expect(rules.some((r) => r.ScheduleExpression && r.EventBusName === 'cdkpf-emu-bus')).toBe(true);
    expect(targets.some((t) => t.EcsParameters?.TaskCount === 11)).toBe(true);
    expect(targets.some((t) => t.BatchParameters?.ArrayProperties?.Size === 10001)).toBe(true);
    expect(targets.some((t) => t.RetryPolicy?.MaximumEventAgeInSeconds === 59)).toBe(true);
    expect(targets.some((t) => t.InputTransformer && Object.keys(t.InputTransformer.InputPathsMap ?? {}).length === 101)).toBe(true);
    expect(seen.some((s) => s.Rules.some((r: any) => (r.targets ?? []).length === 6))).toBe(true);
  });
});
