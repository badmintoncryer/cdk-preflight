// emulator-sweep の CloudWatch Logs マッパー（scripts/emulator/logs.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { canonicalJson, MapperError } from '../scripts/emulator/family';
import {
  _internal, DELIVERY_ROLE_ARN, EMULATOR_ACCOUNT, isTargetRule, localize, localizeDestination, localizeRole, logGroupArn, logGroupView, logs, toCalls,
} from '../scripts/emulator/logs';

const tpl = (resources: Record<string, unknown>) => ({ Resources: resources });
const group = (props: Record<string, unknown> = {}) => ({ Type: 'AWS::Logs::LogGroup', Properties: props });
const metricFilter = (props: Record<string, unknown> = {}) => ({
  Type: 'AWS::Logs::MetricFilter',
  Properties: {
    LogGroupName: { Ref: 'LG' },
    FilterPattern: '{ $.a = "x" }',
    MetricTransformations: [{ MetricName: 'm', MetricNamespace: 'ns', MetricValue: '1' }],
    ...props,
  },
});
const subscription = (props: Record<string, unknown> = {}) => ({
  Type: 'AWS::Logs::SubscriptionFilter',
  Properties: { LogGroupName: { Ref: 'LG' }, FilterPattern: '', DestinationArn: 'arn:aws:lambda:us-east-1:123456789012:function:pf-fn', ...props },
});

describe('emulator-sweep CloudWatch Logs mapper', () => {
  test('a log group becomes CreateLogGroup followed by one call per configured aspect', () => {
    const calls = toCalls(tpl({
      LG: group({
        LogGroupName: '/pf/x',
        RetentionInDays: '7',
        LogGroupClass: 'STANDARD',
        DeletionProtectionEnabled: 'true',
        Tags: [{ Key: 'k', Value: 'v' }],
        DataProtectionPolicy: { Name: 'n', Version: '2021-06-01', Statement: [] },
        FieldIndexPolicies: [{ Fields: ['a'] }],
        ResourcePolicyDocument: { Version: '2012-10-17', Statement: [] },
        BearerTokenAuthenticationEnabled: false,
      }),
    }));
    expect(calls.map((c) => c.api)).toEqual(['CreateLogGroup', 'PutRetentionPolicy', 'PutDataProtectionPolicy', 'PutIndexPolicy', 'PutResourcePolicy',
      'PutBearerTokenAuthentication']);
    expect(calls[0].input).toEqual({ logGroupName: '/pf/x', tags: { k: 'v' }, logGroupClass: 'STANDARD', deletionProtectionEnabled: true });
    expect(calls[1].input).toEqual({ logGroupName: '/pf/x', retentionInDays: 7 });
    expect(JSON.parse(calls[2].input.policyDocument)).toEqual({ Name: 'n', Version: '2021-06-01', Statement: [] });
    expect(calls[3].input).toEqual({ logGroupIdentifier: '/pf/x', policyDocument: '{"Fields":["a"]}' });
    expect(calls[4].input.resourceArn).toBe(`arn:aws:logs:us-east-1:${EMULATOR_ACCOUNT}:log-group:/pf/x`);
  });

  test('unknown fields, types, intrinsics and inexpressible shapes are mapper errors', () => {
    expect(() => toCalls(tpl({ LG: group({ Arn: 'x' }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ X: { Type: 'AWS::SNS::Topic', Properties: {} } }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ LG: group({ FieldIndexPolicies: [{ Fields: ['a'] }, { Fields: ['b'] }] }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ LG: group({ Tags: [{ Key: 'k', Value: 'a' }, { Key: 'k', Value: 'b' }] }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ LG: group(), MF: metricFilter({ Bogus: 1 }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ LG: group(), MF: metricFilter({ FilterPattern: { 'Fn::Join': ['', ['a']] } }) }))).toThrow(MapperError);
    expect(() => toCalls(tpl({ MF: metricFilter() }))).toThrow(MapperError); // Ref LG が無い
    expect(() => toCalls(tpl({ LG: group({ RetentionInDays: 'seven' }) }))).toThrow(MapperError);
  });

  test('metric filter: CloudFormation names -> API names, Dimensions list -> map, default names, external group placeholder', () => {
    const calls = toCalls(tpl({
      LG: group(),
      MF: metricFilter({
        MetricTransformations: [{ MetricName: 'm', MetricNamespace: 'ns', MetricValue: '$.v', Unit: 'Count', Dimensions: [{ Key: 'd', Value: '$.a' }] }],
        FieldSelectionCriteria: '@aws.region = "us-east-1"',
        EmitSystemFieldDimensions: ['@aws.region'],
        ApplyOnTransformedLogs: 'false',
      }),
      Ext: metricFilter({ LogGroupName: '/existing', FilterName: 'f' }),
    }));
    expect(calls.map((c) => [c.logicalId, c.api])).toEqual([
      ['(existing /existing)', 'CreateLogGroup'], ['LG', 'CreateLogGroup'], ['MF', 'PutMetricFilter'], ['Ext', 'PutMetricFilter'],
    ]);
    expect(calls[2].input).toEqual({
      logGroupName: 'cdkpf-LG',
      filterName: 'cdkpf-MF',
      filterPattern: '{ $.a = "x" }',
      metricTransformations: [{ metricName: 'm', metricNamespace: 'ns', metricValue: '$.v', unit: 'Count', dimensions: { d: '$.a' } }],
      fieldSelectionCriteria: '@aws.region = "us-east-1"',
      emitSystemFieldDimensions: ['@aws.region'],
      applyOnTransformedLogs: false,
    });
    expect(calls[3].input.filterName).toBe('f');
  });

  test('subscription filter: intrinsics resolve; destinations and roles are localized only when sent', () => {
    const calls = toCalls(tpl({
      LG: group(),
      Role: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: {} } },
      SF: subscription({
        DestinationArn: { 'Fn::Sub': 'arn:aws:kinesis:${AWS::Region}:${AWS::AccountId}:stream/s' },
        RoleArn: { 'Fn::GetAtt': ['Role', 'Arn'] },
        Distribution: 'Random',
      }),
    }));
    const sf = calls.find((c) => c.api === 'PutSubscriptionFilter')!;
    expect(sf.input).toEqual({
      logGroupName: 'cdkpf-LG',
      filterName: 'cdkpf-SF',
      filterPattern: '',
      distribution: 'Random',
      destinationArn: `arn:aws:kinesis:us-east-1:${EMULATOR_ACCOUNT}:stream/s`,
      roleArn: DELIVERY_ROLE_ARN,
    });
    const literal = toCalls(tpl({ LG: group(), SF: subscription({ RoleArn: 'arn:aws:iam::123456789012:role/r' }) }));
    expect(literal[1].input.destinationArn).toBe('arn:aws:lambda:us-east-1:123456789012:function:pf-fn');
    const { calls: sent, dests } = localize(literal);
    expect(sent[1].input.destinationArn).toBe(`arn:aws:lambda:us-east-1:${EMULATOR_ACCOUNT}:function:pf-fn`);
    expect(sent[1].input.roleArn).toBe(DELIVERY_ROLE_ARN);
    expect(dests).toEqual([{ kind: 'lambda', name: 'pf-fn' }]);
    expect(literal[1].input.roleArn).toBe('arn:aws:iam::123456789012:role/r'); // 元の列は変えない
  });

  test('localization leaves other shapes alone', () => {
    expect(localizeDestination('arn:aws:sns:us-east-1:123456789012:t')).toEqual({ arn: 'arn:aws:sns:us-east-1:123456789012:t' });
    expect(localizeDestination('arn:aws:lambda:eu-west-1:123456789012:function:f').dest).toBeUndefined();
    expect(localizeDestination('arn:aws:lambda:us-east-1:123456789012:function:f:live').dest).toBeUndefined();
    expect(localizeDestination('arn:aws:firehose:us-east-1:123456789012:deliverystream/d').dest).toEqual({ kind: 'firehose', name: 'd' });
    expect(localizeRole('not-an-arn')).toBe('not-an-arn');
    expect(localizeRole('arn:aws:iam::123456789012:user/u')).toBe('arn:aws:iam::123456789012:user/u');
  });

  test('log group round-trip view and ARN', () => {
    expect(logGroupView({ logGroupName: 'g', tags: { a: 'b' }, logGroupClass: 'STANDARD' }, 7, true)).toEqual({
      logGroupName: 'g', logGroupClass: 'STANDARD', retentionInDays: 7, bearerTokenAuthenticationEnabled: true,
    });
    expect(logGroupArn('g')).toBe(`arn:aws:logs:us-east-1:${EMULATOR_ACCOUNT}:log-group:g:*`);
  });

  test('targets the logs rules for log groups and filters only', () => {
    expect(isTargetRule('pf-logs-filter-pattern-bracket')).toBe(true);
    expect(isTargetRule('pf-logs-data-protection-policy-version')).toBe(true);
    expect(isTargetRule('pf-logs-account-policy-document-json')).toBe(false);
    expect(isTargetRule('pf-logs-infrequent-access-transformer')).toBe(false);
    expect(isTargetRule('pf-s3-website-redirect-exclusive')).toBe(false);
  });

  test('every target rule template maps, and every mutant either maps or is a MapperError', () => {
    const dir = path.join(__dirname, '..', 'rules', 'logs');
    const ids = fs.readdirSync(dir).filter(isTargetRule);
    expect(ids.length).toBeGreaterThanOrEqual(18);
    for (const id of ids) {
      const read = (n: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${n}.template.json`), 'utf8'));
      const pass = read('pass');
      const fail = read('fail');
      expect(() => toCalls(pass)).not.toThrow();
      expect(() => toCalls(fail)).not.toThrow();
      const seen = new Set<string>();
      for (const [, t] of logs.mutants(id, pass, fail)) {
        try {
          seen.add(JSON.stringify(canonicalJson(toCalls(t))));
        } catch (e) {
          expect(e).toBeInstanceOf(MapperError);
        }
      }
      expect(seen.size).toBeGreaterThan(20);
    }
  });

  test('mutant catalogs keep the boundary values', () => {
    expect(_internal.FIELD_INDEX).toContainEqual({ Fields: Array.from({ length: 21 }, (_, i) => `f${i}`) });
    expect(_internal.DATA_PROTECTION.length).toBeGreaterThan(20);
  });
});
