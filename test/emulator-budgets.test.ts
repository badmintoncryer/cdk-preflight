// emulator-sweep の AWS Budgets マッパー（scripts/emulator/budgets.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { budgetMismatches, budgets, date, mapAction, mapBudgetData, mapNotification, notificationKey, targetOf, toApiInput, topicArn } from '../scripts/emulator/budgets';

const BUDGET = 'AWS::Budgets::Budget';
const ACTION = 'AWS::Budgets::BudgetsAction';
const DATA = { BudgetType: 'COST', TimeUnit: 'MONTHLY', BudgetLimit: { Amount: 100, Unit: 'USD' } };

describe('emulator-sweep AWS Budgets mapper', () => {
  test('Budget data keeps the CloudFormation names; amounts become strings and time periods dates', () => {
    expect(mapBudgetData({
      ...DATA,
      BudgetName: 'b1',
      CostTypes: { UseBlended: true },
      PlannedBudgetLimits: { 1798761600: { Amount: 5, Unit: 'USD' } },
      TimePeriod: { Start: '2027-01-01T00:00:00Z', End: '1830297600' },
      CostFilters: { Service: ['x'] },
      AutoAdjustData: { AutoAdjustType: 'HISTORICAL', HistoricalOptions: { BudgetAdjustmentPeriod: '3' } },
      FilterExpression: { And: [{ Dimensions: { Key: 'SERVICE', Values: ['a'] } }, { Not: { Tags: { Key: 'k' } } }] },
    }, 'B')).toEqual({
      BudgetType: 'COST',
      TimeUnit: 'MONTHLY',
      BudgetName: 'b1',
      BudgetLimit: { Amount: '100', Unit: 'USD' },
      CostTypes: { UseBlended: true },
      PlannedBudgetLimits: { 1798761600: { Amount: '5', Unit: 'USD' } },
      TimePeriod: { Start: new Date('2027-01-01T00:00:00Z'), End: new Date('2028-01-01T00:00:00Z') },
      CostFilters: { Service: ['x'] },
      AutoAdjustData: { AutoAdjustType: 'HISTORICAL', HistoricalOptions: { BudgetAdjustmentPeriod: 3 } },
      FilterExpression: { And: [{ Dimensions: { Key: 'SERVICE', Values: ['a'] } }, { Not: { Tags: { Key: 'k' } } }] },
    });
    // StackId から作る名前は送らない（生成する）
    expect(mapBudgetData({ ...DATA, BudgetName: { 'Fn::Join': ['', ['a', { Ref: 'AWS::StackId' }]] } }, 'B').BudgetName).toBeUndefined();
  });

  test('unknown fields, intrinsics, bad dates, other types and conditions are mapper errors', () => {
    expect(() => mapBudgetData({ ...DATA, Bogus: 1 }, 'B')).toThrow(/unhandled fields/);
    expect(() => mapBudgetData({ ...DATA, CostTypes: { UseFoo: true } }, 'B')).toThrow(/unhandled fields/);
    expect(() => mapBudgetData({ ...DATA, BudgetName: { Ref: 'P' } }, 'B')).toThrow(/intrinsic/);
    expect(() => date('soon', 'X')).toThrow(/not a date/);
    expect(() => toApiInput({ Resources: { K: { Type: 'AWS::KMS::Key', Properties: {} } } })).toThrow(/not mapped/);
    expect(() => toApiInput({ Resources: { B: { Type: BUDGET, Condition: 'X', Properties: { Budget: DATA } } } })).toThrow(/Condition/);
    expect(() => toApiInput({ Resources: { T: { Type: 'AWS::SNS::Topic' } } })).toThrow(/no AWS::Budgets/);
  });

  test('a Ref to a topic of the template becomes a topic ARN; other intrinsics in an address are mapper errors', () => {
    const n = { Notification: { NotificationType: 'ACTUAL', ComparisonOperator: 'GREATER_THAN', Threshold: '80' }, Subscribers: [{ SubscriptionType: 'SNS', Address: { Ref: 'T' } }] };
    expect(mapNotification(n, 'N', new Set(['T']))).toEqual({ ...n, Notification: { ...n.Notification, Threshold: 80 }, Subscribers: [{ SubscriptionType: 'SNS', Address: topicArn('T') }] });
    expect(() => mapNotification(n, 'N', new Set())).toThrow(/intrinsic/);
  });

  test('BudgetsAction names are renamed to the API, ApprovalModel defaults to AUTOMATIC, budget and role references are kept', () => {
    const r = mapAction({
      BudgetName: { Ref: 'B' },
      NotificationType: 'ACTUAL',
      ActionType: 'RUN_SSM_DOCUMENTS',
      ActionThreshold: { Value: 80, Type: 'PERCENTAGE' },
      ExecutionRoleArn: { 'Fn::GetAtt': ['R', 'Arn'] },
      Subscribers: [{ Type: 'EMAIL', Address: 'a@example.com' }],
      Definition: { SsmActionDefinition: { Subtype: 'STOP_EC2_INSTANCES', Region: 'us-east-1', InstanceIds: ['i-1'] } },
    }, 'A', new Set(['B']), new Set(['R']), new Set());
    expect(r).toEqual({
      budgetRef: 'B',
      roleRef: 'R',
      input: {
        NotificationType: 'ACTUAL',
        ActionType: 'RUN_SSM_DOCUMENTS',
        ApprovalModel: 'AUTOMATIC',
        ActionThreshold: { ActionThresholdValue: 80, ActionThresholdType: 'PERCENTAGE' },
        Subscribers: [{ SubscriptionType: 'EMAIL', Address: 'a@example.com' }],
        Definition: { SsmActionDefinition: { ActionSubType: 'STOP_EC2_INSTANCES', Region: 'us-east-1', InstanceIds: ['i-1'] } },
      },
    });
    expect(() => mapAction({ Bogus: 1 }, 'A', new Set(), new Set(), new Set())).toThrow(/unhandled fields/);
  });

  test('the plan creates only the roles an action uses, and the mutation target is the resource the fail template changes', () => {
    const tpl = {
      Resources: {
        R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Statement: [] } } },
        B: { Type: BUDGET, Properties: { Budget: DATA } },
        C: { Type: BUDGET, Properties: { Budget: DATA } },
        A: { Type: ACTION, Properties: { BudgetName: { Ref: 'B' }, ExecutionRoleArn: { 'Fn::GetAtt': ['R', 'Arn'] } } },
      },
    };
    const plan = toApiInput(tpl);
    expect(plan.roles.map((r) => r.logicalId)).toEqual(['R']);
    expect(plan.budgets.map((b) => b.logicalId)).toEqual(['B', 'C']);
    const fail = JSON.parse(JSON.stringify(tpl));
    fail.Resources.C.Properties.Budget.TimeUnit = 'WEEKLY';
    expect(targetOf(tpl, fail)).toBe('C');
    expect(targetOf(tpl)).toBe('B');
  });

  test('round trip compares amounts as numbers and dates to the second; notifications are keyed with PERCENTAGE as the default', () => {
    expect(budgetMismatches({ BudgetLimit: { Amount: '100', Unit: 'USD' }, TimePeriod: { Start: new Date('2027-01-01T00:00:00Z') } },
      { BudgetLimit: { Amount: '100.0', Unit: 'USD' }, TimePeriod: { Start: new Date('2027-01-01T00:00:00.400Z') }, CostTypes: {} })).toEqual([]);
    expect(budgetMismatches({ TimeUnit: 'MONTHLY' }, { TimeUnit: 'DAILY' })).toEqual(['TimeUnit: submitted "MONTHLY" != returned "DAILY"']);
    expect(notificationKey({ NotificationType: 'ACTUAL', ComparisonOperator: 'GREATER_THAN', Threshold: 80 }))
      .toBe(notificationKey({ NotificationType: 'ACTUAL', ComparisonOperator: 'GREATER_THAN', Threshold: 80.0, ThresholdType: 'PERCENTAGE' }));
  });

  test('every Budgets fixture maps, and mutants are generated', () => {
    const dir = path.join(__dirname, '..', 'rules', 'budgets');
    const errors: string[] = [];
    for (const r of fs.readdirSync(dir)) {
      const read = (f: string) => JSON.parse(fs.readFileSync(path.join(dir, r, 'templates', f), 'utf8'));
      for (const f of fs.readdirSync(path.join(dir, r, 'templates'))) {
        try {
          toApiInput(read(f));
        } catch (e) {
          errors.push(`${r}/${f}: ${(e as Error).message}`);
        }
      }
      expect([...budgets.mutants(r, read('pass.template.json'), read('fail.template.json'))].length).toBeGreaterThan(2);
    }
    expect(errors).toEqual([]);
  });
});
