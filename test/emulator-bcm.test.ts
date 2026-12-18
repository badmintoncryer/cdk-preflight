// emulator-sweep の AWS Billing Conductor マッパー（scripts/emulator/bcm.ts）。エミュレータは要らない。
import {
  account, bcm, billingPeriods, echoed, GROUP, ITEM, mapGroup, mapItem, mapPlan, mapRule, PLAN, resolveRefs, RULE, RULE_ID, targetOf, toApiInput,
} from '../scripts/emulator/bcm';

const TEMPLATE = {
  Resources: {
    Rule: { Type: RULE, Properties: { Name: 'r1', Scope: 'SERVICE', Type: 'MARKUP', ModifierPercentage: '10', Service: 'AmazonEC2', Tags: [{ Key: 'a', Value: 'b' }] } },
    Plan: { Type: PLAN, Properties: { Name: 'p1', PricingRuleArns: [{ 'Fn::GetAtt': ['Rule', 'Arn'] }] } },
    Group: {
      Type: GROUP,
      Properties: {
        Name: 'g1',
        PrimaryAccountId: { Ref: 'AWS::AccountId' },
        AccountGrouping: { LinkedAccountIds: ['123456789012'], AutoAssociate: 'false' },
        ComputationPreference: { PricingPlanArn: { Ref: 'Plan' } },
      },
    },
    Item: {
      Type: ITEM,
      Properties: {
        Name: 'c1',
        BillingGroupArn: { Ref: 'Group' },
        CustomLineItemChargeDetails: { Type: 'FEE', Percentage: { PercentageValue: 5, ChildAssociatedResources: [{ Ref: 'Group' }] } },
      },
    },
  },
};

describe('emulator-sweep AWS Billing Conductor mapper', () => {
  test('calls come in reference order; tags become a map, numbers and booleans are parsed, references are kept', () => {
    const calls = toApiInput(TEMPLATE);
    expect(calls.map((c) => [c.kind, c.logicalId])).toEqual([[RULE, 'Rule'], [PLAN, 'Plan'], [GROUP, 'Group'], [ITEM, 'Item']]);
    expect(calls[0].input).toEqual({ Name: 'r1', Scope: 'SERVICE', Type: 'MARKUP', ModifierPercentage: 10, Service: 'AmazonEC2', Tags: { a: 'b' } });
    expect(calls[1].input).toEqual({ Name: 'p1', PricingRuleArns: [{ $ref: 'Rule' }] });
    expect(calls[2].input).toEqual({
      Name: 'g1',
      PrimaryAccountId: '000000000000',
      AccountGrouping: { LinkedAccountIds: ['000000000000'], AutoAssociate: false },
      ComputationPreference: { PricingPlanArn: { $ref: 'Plan' } },
    });
    // CustomLineItemChargeDetails -> ChargeDetails, ChildAssociatedResources -> AssociatedValues
    expect(calls[3].input).toEqual({
      Name: 'c1',
      BillingGroupArn: { $ref: 'Group' },
      ChargeDetails: { Type: 'FEE', Percentage: { PercentageValue: 5, AssociatedValues: [{ $ref: 'Group' }] } },
    });
    expect(resolveRefs(calls[3].input, new Map([['Group', 'arn:g']]))).toEqual({
      Name: 'c1', BillingGroupArn: 'arn:g', ChargeDetails: { Type: 'FEE', Percentage: { PercentageValue: 5, AssociatedValues: ['arn:g'] } },
    });
  });

  test('tiering, line item filters, billing periods and presentation details are mapped field by field', () => {
    expect(mapRule({
      Name: 'r',
      Scope: 'SKU',
      Type: 'TIERING',
      Service: 'AmazonEC2',
      UsageType: 'u',
      Operation: 'o',
      Tiering: { FreeTier: { Activated: true }, CustomTiers: [{ BeginRangeInclusive: 0, EndRangeExclusive: '10', RateValue: 1 }] },
    }, 'R')).toEqual({
      Name: 'r',
      Scope: 'SKU',
      Type: 'TIERING',
      Service: 'AmazonEC2',
      UsageType: 'u',
      Operation: 'o',
      Tiering: { FreeTier: { Activated: true }, CustomTiers: [{ BeginRangeInclusive: 0, EndRangeExclusive: 10, RateValue: 1 }] },
    });
    expect(mapItem({
      Name: 'c',
      Description: 'd',
      BillingGroupArn: 'arn:aws:billingconductor::123456789012:billinggroup/0123456789',
      AccountId: '123456789012',
      ComputationRule: 'ITEMIZED',
      PresentationDetails: { Service: 'AmazonEC2' },
      BillingPeriodRange: { InclusiveStartBillingPeriod: '2026-11', ExclusiveEndBillingPeriod: '2026-12' },
      CustomLineItemChargeDetails: { Type: 'CREDIT', Flat: { ChargeValue: 1 }, LineItemFilters: [{ Attribute: 'SERVICE', MatchOption: 'NOT_EQUAL', AttributeValues: ['AmazonEC2'] }] },
    }, 'I', new Map())).toEqual({
      Name: 'c',
      Description: 'd',
      BillingGroupArn: 'arn:aws:billingconductor::123456789012:billinggroup/0123456789',
      AccountId: '000000000000',
      ComputationRule: 'ITEMIZED',
      PresentationDetails: { Service: 'AmazonEC2' },
      BillingPeriodRange: { InclusiveStartBillingPeriod: '2026-11', ExclusiveEndBillingPeriod: '2026-12' },
      ChargeDetails: { Type: 'CREDIT', Flat: { ChargeValue: 1 }, LineItemFilters: [{ Attribute: 'SERVICE', MatchOption: 'NOT_EQUAL', AttributeValues: ['AmazonEC2'] }] },
    });
    // ほかのアカウントは書かれたまま
    expect(account('111111111111', 'X')).toBe('111111111111');
  });

  test('unknown and read-only fields, unsupported intrinsics, other types and conditions are mapper errors', () => {
    expect(() => mapRule({ Name: 'r', Scope: 'GLOBAL', Type: 'MARKUP', Bogus: 1 }, 'R')).toThrow(/unhandled fields/);
    expect(() => mapRule({ Name: 'r', Arn: 'x' }, 'R')).toThrow(/unhandled fields in R: Arn/);
    expect(() => mapItem({ Name: 'c', CurrencyCode: 'USD' }, 'I', new Map())).toThrow(/unhandled fields/);
    expect(() => mapGroup({ Name: 'g', Size: 1 }, 'G', new Map())).toThrow(/unhandled fields/);
    expect(() => mapRule({ Name: { Ref: 'P' } }, 'R')).toThrow(/intrinsic/);
    // 価格ルールの場所に請求グループの参照
    expect(() => mapPlan({ Name: 'p', PricingRuleArns: [{ Ref: 'G' }] }, 'P', new Map([['G', GROUP]]))).toThrow(/not supported/);
    expect(() => toApiInput({ Resources: { K: { Type: 'AWS::KMS::Key', Properties: {} } } })).toThrow(/not mapped/);
    expect(() => toApiInput({ Resources: { R: { Type: RULE, Condition: 'X', Properties: {} } } })).toThrow(/Condition/);
    expect(() => toApiInput({ Resources: {} })).toThrow(/no AWS::BillingConductor/);
    expect(() => resolveRefs({ $ref: 'Later' }, new Map())).toThrow(/before it was created/);
  });

  test('round trip compares only what the List calls echo', () => {
    expect(echoed(ITEM, { Name: 'c', Tags: { a: 'b' }, BillingPeriodRange: {}, ChargeDetails: { Type: 'FEE', Percentage: { PercentageValue: 5, AssociatedValues: ['x'] } } }))
      .toEqual({ Name: 'c', ChargeDetails: { Type: 'FEE', Percentage: { PercentageValue: 5 } } });
    expect(echoed(GROUP, { Name: 'g', AccountGrouping: { LinkedAccountIds: ['1'] }, PrimaryAccountId: '0' })).toEqual({ Name: 'g', PrimaryAccountId: '0' });
  });

  test('billing periods are the current, previous, older and next UTC months', () => {
    expect(billingPeriods(new Date('2026-01-15T00:00:00Z'))).toEqual({ current: '2026-01', previous: '2025-12', older: '2025-10', next: '2026-02' });
  });

  test('rule selection takes Billing Conductor ids only, not the BCM Dashboards rules', () => {
    expect(bcm.selectRules(['pf-bcm-scheduled-report-cron-fields', 'pf-bcm-pricing-rule-scope-service', 'pf-billingconductor-x', 'pf-budgets-y']))
      .toEqual(['pf-bcm-pricing-rule-scope-service', 'pf-billingconductor-x']);
    expect(RULE_ID.test('pf-bcm-custom-line-item-one-charge')).toBe(true);
  });

  test('mutants change the differing resource one aspect at a time; removal candidates cover every node', () => {
    const fail = JSON.parse(JSON.stringify(TEMPLATE));
    delete fail.Resources.Rule.Properties.Service;
    expect(targetOf(TEMPLATE, fail)).toBe('Rule');
    expect(targetOf(TEMPLATE)).toBe('Item');
    const ms = [...bcm.mutants('pf-x', TEMPLATE, fail)];
    expect(ms[0][0]).toBe('base-pass');
    expect(ms.some(([k, t]) => k === 'fail-diff' && t.Resources.Rule.Properties.Service === undefined)).toBe(true);
    expect(ms.some(([k, t]) => k === 'enum' && t.Resources.Rule.Properties.Scope === 'GLOBAL')).toBe(true);
    expect(ms.some(([k, t]) => k === 'custom-tiers' && Array.isArray(t.Resources.Rule.Properties.Tiering.CustomTiers))).toBe(true);
    // 変異は対象のリソースだけを変える
    for (const [, t] of ms) expect(t.Resources.Item).toEqual(TEMPLATE.Resources.Item);
    const itemMs = [...bcm.mutants('pf-x', TEMPLATE, TEMPLATE)];
    expect(itemMs.some(([k, t]) => k === 'charge-details' && t.Resources.Item.Properties.CustomLineItemChargeDetails.Flat)).toBe(true);
    const rm = [...bcm.removalCandidates(TEMPLATE)].map(([k]) => k);
    expect(rm).toContain('remove Rule.Service');
    expect(rm).toContain('remove Item.CustomLineItemChargeDetails.Percentage.PercentageValue');
    expect(Object.keys(bcm.focus(TEMPLATE) as object)).toEqual(['Rule', 'Plan', 'Group', 'Item']);
  });
});
