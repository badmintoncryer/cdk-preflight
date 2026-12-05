/**
 * Condition の三値評価（src/private/conditions.ts）。証明できた false だけがリソースを外す。
 */
import { forceConditionalBranches, inactiveResources, specializeTemplate, undecidedConditions } from '../src/private/conditions';
import { conditionAssignments } from '../src/private/enforce';

const sub = (condition: string) => ({ Type: 'AWS::SNS::Subscription', Condition: condition, Properties: {} });

function inactive(t: { Parameters?: object; Conditions: object; Mappings?: object }, pseudo = { region: 'us-east-1', accountId: '123456789012' }): string[] {
  const resources = Object.fromEntries(Object.keys(t.Conditions).map((c) => [`R${c}`, sub(c)]));
  return [...inactiveResources({ ...t, Resources: resources }, pseudo)].sort();
}

describe('inactiveResources', () => {
  test('issue #408: an empty slot of a CommaDelimitedList default switches the resource off', () => {
    expect(inactive({
      Parameters: { Emails: { Type: 'CommaDelimitedList', Default: 'admin@example.com,' } },
      Conditions: {
        Has0: { 'Fn::Not': [{ 'Fn::Equals': [{ 'Fn::Select': [0, { Ref: 'Emails' }] }, ''] }] },
        Has1: { 'Fn::Not': [{ 'Fn::Equals': [{ 'Fn::Select': [1, { Ref: 'Emails' }] }, ''] }] },
        // 範囲外の Select は CloudFormation ではエラーだが、ここでは判定しない（不明）
        Has2: { 'Fn::Not': [{ 'Fn::Equals': [{ 'Fn::Select': [2, { Ref: 'Emails' }] }, ''] }] },
      },
    })).toEqual(['RHas1']);
  });

  test('a parameter without a default, or an SSM parameter type, is unknown and keeps the resource', () => {
    expect(inactive({
      Parameters: {
        NoDefault: { Type: 'String' },
        Ssm: { Type: 'AWS::SSM::Parameter::Value<String>', Default: '/x' },
      },
      Conditions: {
        A: { 'Fn::Equals': [{ Ref: 'NoDefault' }, 'x'] },
        B: { 'Fn::Equals': [{ Ref: 'Ssm' }, 'x'] },
        C: { 'Fn::Not': [{ 'Fn::Equals': [{ Ref: 'NoDefault' }, 'x'] }] },
      },
    })).toEqual([]);
  });

  test('And / Or are short-circuited on a proven operand even when another is unknown', () => {
    expect(inactive({
      Parameters: { Env: { Type: 'String', Default: 'dev' }, X: { Type: 'String' } },
      Conditions: {
        IsProd: { 'Fn::Equals': [{ Ref: 'Env' }, 'prod'] },
        AndFalse: { 'Fn::And': [{ Condition: 'IsProd' }, { 'Fn::Equals': [{ Ref: 'X' }, 'a'] }] },
        AndUnknown: { 'Fn::And': [{ 'Fn::Not': [{ Condition: 'IsProd' }] }, { 'Fn::Equals': [{ Ref: 'X' }, 'a'] }] },
        OrTrue: { 'Fn::Or': [{ 'Fn::Not': [{ Condition: 'IsProd' }] }, { 'Fn::Equals': [{ Ref: 'X' }, 'a'] }] },
        OrUnknown: { 'Fn::Or': [{ Condition: 'IsProd' }, { 'Fn::Equals': [{ Ref: 'X' }, 'a'] }] },
      },
    })).toEqual(['RAndFalse', 'RIsProd']);
  });

  test('pseudo parameters count only when the stack environment is concrete', () => {
    const t = {
      Conditions: {
        // CDK の CDKMetadataAvailable と同じ形
        CnOnly: { 'Fn::Or': [{ 'Fn::Equals': [{ Ref: 'AWS::Region' }, 'cn-north-1'] }, { 'Fn::Equals': [{ Ref: 'AWS::Region' }, 'cn-northwest-1'] }] },
        Partition: { 'Fn::Equals': [{ Ref: 'AWS::Partition' }, 'aws-cn'] },
        Account: { 'Fn::Equals': [{ Ref: 'AWS::AccountId' }, '999999999999'] },
      },
    };
    expect(inactive(t)).toEqual(['RAccount', 'RCnOnly', 'RPartition']);
    expect(inactive(t, { region: '${Token[AWS.Region.1]}', accountId: '${Token[AWS.AccountId.2]}' })).toEqual([]);
  });

  test('issue #440: the sovereign and ISO regions are concrete and get their partition', () => {
    const t = {
      Conditions: {
        Eusc: { 'Fn::Equals': [{ Ref: 'AWS::Partition' }, 'aws-eusc'] },
        Commercial: { 'Fn::Equals': [{ Ref: 'AWS::Partition' }, 'aws'] },
      },
    };
    expect(inactive(t, { region: 'eusc-de-east-1' })).toEqual(['RCommercial']);
    expect(inactive(t, { region: 'eu-isoe-west-1' })).toEqual(['RCommercial', 'REusc']);
  });

  test('Join, Split and FindInMap are evaluated; unmodelled intrinsics are unknown', () => {
    expect(inactive({
      Parameters: { Stage: { Type: 'String', Default: 'dev' } },
      Mappings: { M: { dev: { On: 'no' } } },
      Conditions: {
        Joined: { 'Fn::Equals': [{ 'Fn::Join': ['-', ['a', { Ref: 'Stage' }]] }, 'a-prod'] },
        Split: { 'Fn::Equals': [{ 'Fn::Select': [1, { 'Fn::Split': [',', 'x,'] }] }, 'y'] },
        Mapped: { 'Fn::Equals': [{ 'Fn::FindInMap': ['M', { Ref: 'Stage' }, 'On'] }, 'yes'] },
        Sub: { 'Fn::Equals': [{ 'Fn::Sub': '${Stage}' }, 'prod'] },
        GetAtt: { 'Fn::Equals': [{ 'Fn::GetAtt': ['X', 'Y'] }, 'prod'] },
      },
    })).toEqual(['RJoined', 'RMapped', 'RSplit']);
  });

  test('a numeric default compares as its string form, as CloudFormation does', () => {
    expect(inactive({
      Parameters: { N: { Type: 'Number', Default: 3 } },
      Conditions: { Three: { 'Fn::Equals': [{ Ref: 'N' }, '3'] }, Four: { 'Fn::Equals': [{ Ref: 'N' }, 4] } },
    })).toEqual(['RFour']);
  });

  test('a missing or cyclic condition is unknown, and so is a malformed template', () => {
    expect(inactive({ Conditions: { A: { Condition: 'B' }, B: { Condition: 'A' }, C: { Condition: 'Nope' } } })).toEqual([]);
    expect([...inactiveResources(null)]).toEqual([]);
    expect([...inactiveResources({ Resources: { R: { Type: 'X', Condition: 'Missing' } } })]).toEqual([]);
  });
});

describe('specializeTemplate', () => {
  const params = { Parameters: { Flag: { Type: 'String', Default: 'off' }, Free: { Type: 'String' } } };
  const conditions = {
    On: { 'Fn::Equals': [{ Ref: 'Flag' }, 'on'] },
    Off: { 'Fn::Equals': [{ Ref: 'Flag' }, 'off'] },
    Maybe: { 'Fn::Equals': [{ Ref: 'Free' }, 'x'] },
  };

  test('takes the decided Fn::If branch, drops a taken AWS::NoValue, keeps an undecided Fn::If', () => {
    const out = specializeTemplate({
      ...params,
      Conditions: conditions,
      Resources: {
        R: {
          Type: 'AWS::SNS::Topic',
          Properties: {
            A: { 'Fn::If': ['On', 'bad', 'good'] },
            B: { 'Fn::If': ['On', 'x', { Ref: 'AWS::NoValue' }] },
            C: [{ 'Fn::If': ['Off', { Ref: 'AWS::NoValue' }, 'y'] }, 'z'],
            D: { 'Fn::If': ['Maybe', 1, 2] },
          },
        },
      },
    }) as any;
    expect(out.Resources.R.Properties).toEqual({ A: 'good', C: ['z'], D: { 'Fn::If': ['Maybe', 1, 2] } });
  });

  test('drops a bare AWS::NoValue, as CloudFormation does', () => {
    // cfn-lint's good fixture exclusive.yaml: CidrIp: !Ref AWS::NoValue next to SourceSecurityGroupId
    // made pf-ec2-sg-source-exclusive count two sources.
    const out = specializeTemplate({
      ...params,
      Conditions: conditions,
      Resources: {
        Ingress: {
          Type: 'AWS::EC2::SecurityGroupIngress',
          Properties: {
            GroupId: 'sg-abc1234567',
            IpProtocol: '-1',
            SourceSecurityGroupId: 'sg-abc12345',
            CidrIp: { Ref: 'AWS::NoValue' },
            Tags: [{ Ref: 'AWS::NoValue' }, { Key: 'k', Value: 'v' }],
            // an undecided Fn::If keeps its AWS::NoValue branch
            Description: { 'Fn::If': ['Maybe', 'd', { Ref: 'AWS::NoValue' }] },
          },
        },
      },
    }) as any;
    expect(out.Resources.Ingress.Properties).toEqual({
      GroupId: 'sg-abc1234567',
      IpProtocol: '-1',
      SourceSecurityGroupId: 'sg-abc12345',
      Tags: [{ Key: 'k', Value: 'v' }],
      Description: { 'Fn::If': ['Maybe', 'd', { Ref: 'AWS::NoValue' }] },
    });
  });

  test('removes switched-off resources and outputs, and the DependsOn entries that point at them', () => {
    const out = specializeTemplate({
      ...params,
      Conditions: conditions,
      Resources: {
        Gone: { Type: 'AWS::SNS::Topic', Condition: 'On' },
        Kept: { Type: 'AWS::SNS::Topic', Condition: 'Maybe', DependsOn: ['Gone', 'Other'] },
        Other: { Type: 'AWS::SNS::Topic', DependsOn: 'Gone' },
      },
      Outputs: { O1: { Condition: 'On', Value: { Ref: 'Gone' } }, O2: { Value: { 'Fn::If': ['On', { Ref: 'Gone' }, 'none'] } } },
    }) as any;
    expect(Object.keys(out.Resources)).toEqual(['Kept', 'Other']);
    expect(out.Resources.Kept.DependsOn).toEqual(['Other']);
    expect(out.Resources.Other.DependsOn).toBeUndefined();
    expect(out.Outputs).toEqual({ O2: { Value: 'none' } });
  });

  test('a template with nothing decided is left alone', () => {
    expect(specializeTemplate({
      ...params,
      Conditions: conditions,
      Resources: { R: { Type: 'AWS::SNS::Topic', Condition: 'Maybe', Properties: { A: { 'Fn::If': ['Maybe', 1, 2] } } } },
    })).toBeUndefined();
  });
});

describe('forceConditionalBranches (issue #276)', () => {
  const tpl = {
    Resources: {
      R: {
        Type: 'AWS::SNS::Topic',
        Properties: {
          A: { 'Fn::If': ['C', 'x', 'y'] },
          L: ['k', { 'Fn::If': ['C', 'v', { Ref: 'AWS::NoValue' }] }, { 'Fn::If': ['D', { Ref: 'AWS::NoValue' }, 'w'] }],
        },
      },
    },
    Outputs: { O: { Value: { 'Fn::If': ['C', 'a', 'b'] } } },
  };

  test('forces every Fn::If to one branch and drops a taken AWS::NoValue', () => {
    const t = forceConditionalBranches(tpl, true) as any;
    expect(t.Resources.R.Properties).toEqual({ A: 'x', L: ['k', 'v'] });
    expect(t.Outputs.O.Value).toBe('a');
    const f = forceConditionalBranches(tpl, false) as any;
    expect(f.Resources.R.Properties).toEqual({ A: 'y', L: ['k', 'w'] });
    expect(f.Outputs.O.Value).toBe('b');
  });

  test('issue #434: a function picks the branch per condition name', () => {
    const t = forceConditionalBranches(tpl, (c) => c === 'D') as any;
    expect(t.Resources.R.Properties).toEqual({ A: 'y', L: ['k'] });
  });

  test('issue #434: undecidedConditions lists each condition once', () => {
    expect(undecidedConditions(tpl)).toEqual(['C', 'D']);
  });

  test('issue #434: few conditions get every combination, many get all-true, all-false and one-flips', () => {
    expect(conditionAssignments(['A', 'B']).map((m) => [m.get('A'), m.get('B')]))
      .toEqual([[false, false], [true, false], [false, true], [true, true]]);
    expect(conditionAssignments(['A', 'B', 'C', 'D', 'E'])).toHaveLength(12);
  });

  test('a template without Fn::If gives undefined', () => {
    expect(forceConditionalBranches({ Resources: { R: { Type: 'AWS::SNS::Topic', Properties: { A: 'x' } } } }, true)).toBeUndefined();
  });
});
