// emulator-sweep の Application Auto Scaling マッパー（scripts/emulator/applicationautoscaling.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  applicationautoscaling, ecsIds, emulatorResourceId, mapPolicy, mapTarget, prereqOf, SHARED_CLUSTER, targetView, toApiInput,
} from '../scripts/emulator/applicationautoscaling';
import { MapperError } from '../scripts/emulator/family';

const NS = 'AWS::ApplicationAutoScaling::';
const T = { MaxCapacity: 2, MinCapacity: 1, ResourceId: 'table/t1', ScalableDimension: 'dynamodb:table:ReadCapacityUnits', ServiceNamespace: 'dynamodb' };

describe('emulator-sweep Application Auto Scaling mapper', () => {
  test('a scalable target keeps the CloudFormation names; Tags become a map and ScheduledActions separate calls', () => {
    const t = mapTarget({
      ...T,
      MinCapacity: '1',
      SuspendedState: { DynamicScalingInSuspended: 'true' },
      Tags: [{ Key: 'k', Value: 'v' }],
      ScheduledActions: [{ ScheduledActionName: 'a', Schedule: 'rate(5 minutes)', StartTime: '2030-01-01T00:00:00Z', ScalableTargetAction: { MinCapacity: 1 }, Timezone: 'UTC' }],
    }, 'Target');
    expect(t.input).toEqual({ ...T, SuspendedState: { DynamicScalingInSuspended: true }, Tags: { k: 'v' } });
    expect(t.scheduled).toEqual([{
      ServiceNamespace: 'dynamodb',
      ResourceId: 'table/t1',
      ScalableDimension: 'dynamodb:table:ReadCapacityUnits',
      ScheduledActionName: 'a',
      Schedule: 'rate(5 minutes)',
      StartTime: new Date('2030-01-01T00:00:00Z'),
      ScalableTargetAction: { MinCapacity: 1 },
      Timezone: 'UTC',
    }]);
    expect(targetView({ ...t.input, RoleARN: 'arn:aws:iam::1:role/r' })).toEqual({ ...T, SuspendedState: { DynamicScalingInSuspended: true } });
  });

  test('a scaling policy opens ScalingTargetId (the Ref of a target) into the three API fields', () => {
    const resources = { Target: { Type: `${NS}ScalableTarget`, Properties: T } };
    const p = mapPolicy({
      PolicyName: 'p',
      PolicyType: 'StepScaling',
      ScalingTargetId: { Ref: 'Target' },
      StepScalingPolicyConfiguration: { AdjustmentType: 'ChangeInCapacity', StepAdjustments: [{ MetricIntervalLowerBound: 0, ScalingAdjustment: 1 }] },
    }, 'Policy', resources);
    expect(p.input).toEqual({
      PolicyName: 'p',
      PolicyType: 'StepScaling',
      ResourceId: 'table/t1',
      ScalableDimension: 'dynamodb:table:ReadCapacityUnits',
      ServiceNamespace: 'dynamodb',
      StepScalingPolicyConfiguration: { AdjustmentType: 'ChangeInCapacity', StepAdjustments: [{ MetricIntervalLowerBound: 0, ScalingAdjustment: 1 }] },
    });
    expect(mapPolicy({ PolicyName: 'p', PolicyType: 'StepScaling', ScalingTargetId: 'a/b|d|ns' }, 'P').input)
      .toMatchObject({ ResourceId: 'a/b', ScalableDimension: 'd', ServiceNamespace: 'ns' });
  });

  test('unknown fields, handler-only shapes and unreadable timestamps are errors, never dropped', () => {
    expect(() => mapTarget({ ...T, Foo: 1 }, 'T')).toThrow(MapperError);
    expect(() => mapTarget({ ...T, ScheduledActions: [{ ScheduledActionName: 'a', Schedule: 'rate(5 minutes)', ResourceId: 'x' }] }, 'T')).toThrow(MapperError);
    expect(() => mapTarget({ ...T, ScheduledActions: [{ ScheduledActionName: 'a', Schedule: 'rate(5 minutes)', StartTime: 'tomorrow' }] }, 'T')).toThrow(MapperError);
    expect(() => mapTarget({ ...T, Tags: { k: 'v' } }, 'T')).toThrow(MapperError);
    expect(() => mapPolicy({ PolicyName: 'p', PolicyType: 'StepScaling', ScalingTargetId: 'a|b|c', ResourceId: 'a' }, 'P')).toThrow(MapperError);
    expect(() => mapPolicy({ PolicyName: 'p', PolicyType: 'StepScaling', ResourceId: 'a' }, 'P')).toThrow(MapperError);
    expect(() => mapPolicy({ PolicyName: 'p', PolicyType: 'StepScaling', ScalingTargetId: 'a|b|c', StepScalingPolicyConfiguration: { Foo: 1 } }, 'P')).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket' }, X: { Type: `${NS}ScalableTarget`, Properties: T } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { X: { Type: `${NS}ScalableTarget`, Properties: T, Condition: 'C' } } })).toThrow(MapperError);
  });

  test('scale targets are built from the ResourceId, DynamoDB tables from the template definition when it has one', () => {
    const table = { Type: 'AWS::DynamoDB::Table', Properties: { TableName: 't1', BillingMode: 'PAY_PER_REQUEST', KeySchema: [{ AttributeName: 'a', KeyType: 'HASH' }], AttributeDefinitions: [{ AttributeName: 'a', AttributeType: 'S' }], Tags: [] } };
    expect(prereqOf('table/t1', { Table: table })).toEqual({
      kind: 'dynamodb', table: 't1', spec: { BillingMode: 'PAY_PER_REQUEST', KeySchema: [{ AttributeName: 'a', KeyType: 'HASH' }], AttributeDefinitions: [{ AttributeName: 'a', AttributeType: 'S' }] },
    });
    expect(prereqOf('table/t2/index/gsi', {})).toMatchObject({ kind: 'dynamodb', table: 't2', spec: { GlobalSecondaryIndexes: [{ IndexName: 'gsi' }] } });
    expect(prereqOf('function:f:live', {})).toEqual({ kind: 'lambda', fn: 'f', qualifier: 'live' });
    expect(prereqOf('replication-group/rg', {})).toEqual({ kind: 'elasticache', group: 'rg' });
    expect(prereqOf('instancegroup/j-1/ig-1', {})).toBeUndefined();
    expect(prereqOf('t1', {})).toBeUndefined();
  });

  test('ECS service ids go to the shared cluster and the pooled services, in order of appearance', () => {
    const ids = ecsIds(['service/c/a', 'table/t', 'service/c/b', 'service/c/a']);
    expect(ids).toEqual(['service/c/a', 'service/c/b']);
    expect(emulatorResourceId('service/c/b', ids)).toBe(`service/${SHARED_CLUSTER}/cdkpf-aas-svc-2`);
    expect(emulatorResourceId('table/t', ids)).toBe('table/t');
    const input = toApiInput({
      Resources: {
        Svc: { Type: 'AWS::ECS::Service', Properties: { ServiceName: 's' } },
        Target: { Type: `${NS}ScalableTarget`, Properties: { ...T, ResourceId: { 'Fn::Join': ['/', ['service', 'c', { 'Fn::GetAtt': ['Svc', 'Name'] }]] }, ServiceNamespace: 'ecs', ScalableDimension: 'ecs:service:DesiredCount' } },
      },
    });
    expect(input.targets[0].input.ResourceId).toBe('service/c/s');
    expect(input.prereqs).toEqual([{ kind: 'ecs', n: 1 }]);
  });

  test('every pass and fail template of the family maps, and mutants stay within the family', () => {
    const dir = path.join(__dirname, '..', 'rules', 'applicationautoscaling');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-'));
    expect(applicationautoscaling.selectRules(ids)).toEqual(ids.sort());
    for (const id of ids) {
      for (const f of fs.readdirSync(path.join(dir, id, 'templates'))) {
        const t = JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', f), 'utf8'));
        expect(() => toApiInput(t)).not.toThrow();
      }
    }
    const pass = JSON.parse(fs.readFileSync(path.join(dir, 'pf-appautoscaling-step-adjustment-gap', 'templates', 'pass.template.json'), 'utf8'));
    const fail = JSON.parse(fs.readFileSync(path.join(dir, 'pf-appautoscaling-step-adjustment-gap', 'templates', 'fail.template.json'), 'utf8'));
    const kinds = new Set([...applicationautoscaling.mutants('x', pass, fail)].map(([k]) => k));
    expect([...kinds]).toEqual(expect.arrayContaining(['base-pass', 'fail-diff', 'steps', 'number', 'omission', 'add']));
  });
});
