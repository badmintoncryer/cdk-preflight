/**
 * Condition の三値評価（src/private/conditions.ts）。証明できた false だけがリソースを外す。
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  forceConditionalBranches, inactiveResources, specializeTemplate, templateUnder, transformedResources, undecidedComparisons, undecidedConditions,
} from '../src/private/conditions';
import { conditionAssignments, PreflightEnforcePlugin } from '../src/private/enforce';
import { BUNDLED_RULES } from '../src/rules.generated';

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

const P = { P: { Type: 'String' } };
const C = { On: { 'Fn::Equals': [{ Ref: 'P' }, 'x'] }, Off: { 'Fn::Not': [{ Condition: 'On' }] } };

/** What the plugin reports for a template: `<rule> <severity>`. */
function report(template: object, region = 'us-east-1'): string[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cdkpf-cond-'));
  const file = path.join(dir, 't.template.json');
  fs.writeFileSync(file, JSON.stringify(template));
  try {
    const st = { templatePath: file, stackConstructPath: 'S', region, accountId: '123456789012' };
    return new PreflightEnforcePlugin(BUNDLED_RULES, false).validate({ stackTemplates: [st] } as any).violations
      .map((v) => `${v.ruleName} ${v.severity}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const nacl = (extra: object) => ({
  Type: 'AWS::EC2::NetworkAclEntry',
  Properties: { NetworkAclId: { Ref: 'Acl' }, RuleNumber: 100, Egress: false, Protocol: -1, RuleAction: 'allow', CidrBlock: '10.0.0.0/8' },
  ...extra,
});

const acl = { Acl: { Type: 'AWS::EC2::NetworkAcl', Properties: { VpcId: 'vpc-0123456789abcdef0' } } };

describe('conditions the defaults leave open', () => {
  test('two resources of which only one is ever created are not duplicates', () => {
    expect(report({ Parameters: P, Conditions: C, Resources: { ...acl, A: nacl({ Condition: 'On' }), B: nacl({ Condition: 'Off' }) } })).toEqual([]);
  });

  test('a duplicate that some deployment has is a warning, one that every deployment has is an error', () => {
    const some = report({ Parameters: P, Conditions: C, Resources: { ...acl, A: nacl({}), B: nacl({ Condition: 'On' }) } });
    expect(some.filter((s) => s.startsWith('pf-ec2-nacl-rule-number-unique'))).not.toEqual([]);
    expect(report({ Resources: { ...acl, A: nacl({}), B: nacl({}) } })).toContain('pf-ec2-nacl-rule-number-unique error');
  });

  test('a mistake in a conditional resource stays an error', () => {
    const q = { Type: 'AWS::EC2::NetworkAclEntry', Condition: 'On', Properties: { ...nacl({}).Properties } };
    const both = report({ Parameters: P, Conditions: C, Resources: { ...acl, A: q, B: { ...q } } });
    expect(both).toContain('pf-ec2-nacl-rule-number-unique error');
  });

  test('a finding that no branch has is not reported', () => {
    const vars = (v: object) => ({ Type: 'AWS::Lambda::Function', Properties: { Code: { ZipFile: 'exports.h = 1' }, Handler: 'index.h', Role: 'arn:aws:iam::123456789012:role/r', Runtime: 'nodejs22.x', Environment: { Variables: v } } });
    expect(report({ Parameters: P, Conditions: C, Resources: { F: vars({ 'Fn::If': ['On', { STAGE: 'a' }, { STAGE: 'b' }] }) } })).toEqual([]);
  });

  test('a mistake in every branch stays an error when the branches move its index', () => {
    const topic = (name: string, length: number) => ({ Name: name, Type: 'DENY', Definition: 'x'.repeat(length) });
    const none = { Ref: 'AWS::NoValue' };
    const topics = [{ 'Fn::If': ['On', topic('a', 9), none] }, { 'Fn::If': ['Off', topic('b', 9), none] }, topic('c', 201)];
    const guardrail = { Type: 'AWS::Bedrock::Guardrail', Properties: { Name: 'g', BlockedInputMessaging: 'i', BlockedOutputsMessaging: 'o', TopicPolicyConfig: { TopicsConfig: topics } } };
    expect(report({ Parameters: P, Conditions: C, Resources: { G: guardrail } })).toEqual(['pf-bedrock-guardrail-topic-definition-length error']);
  });

  test('IsProd and Not(IsProd) hang on one comparison', () => {
    const t = { Parameters: P, Conditions: C, Resources: { A: { Type: 'X', Condition: 'On' }, B: { Type: 'X', Condition: 'Off' } } };
    const atoms = undecidedComparisons(t);
    expect(atoms).toHaveLength(1);
    expect(Object.keys(templateUnder(t, {}, new Map([[atoms[0], true]])).Resources)).toEqual(['A']);
    expect(Object.keys(templateUnder(t, {}, new Map([[atoms[0], false]])).Resources)).toEqual(['B']);
  });
});

test('what Fn::Transform fills in is not claimed to be missing', () => {
  const inc = { 'Fn::Transform': { Name: 'AWS::Include', Parameters: { Location: 's3://b/k' } } };
  expect([...transformedResources({ Resources: { A: { Type: 'X', Properties: { P: { L: [1, inc] } } }, B: { Type: 'X' } } })]).toEqual(['A']);
  const doc = (d: object) => ({ Resources: { R: { Type: 'AWS::IAM::ManagedPolicy', Properties: { PolicyDocument: d } } } });
  expect(report(doc(inc)).filter((s) => s.endsWith(' error'))).toEqual([]);
  expect(report(doc({ Version: '2012-10-17' }))).toContain('pf-iam-policy-statement-required error');
});

test('AWS::Partition is the real one in the partitions the engine does not know', () => {
  const t = (arn: unknown) => ({ Resources: { R: { Type: 'AWS::IAM::Role', Properties: { ManagedPolicyArns: [arn] } } } });
  const arn = { 'Fn::Sub': 'arn:${AWS::Partition}:iam::aws:policy/ReadOnlyAccess' };
  expect(specializeTemplate(t(arn), { region: 'eusc-de-east-1' })).toEqual(t({ 'Fn::Sub': 'arn:aws-eusc:iam::aws:policy/ReadOnlyAccess' }));
  expect(specializeTemplate(t(arn), { region: 'us-east-1' })).toBeUndefined();
});

test('outputs of a nested stack and attributes of a custom resource are unknown values, each its own', () => {
  const t = (arn: unknown) => ({ Resources: { N: { Type: 'AWS::CloudFormation::Stack', Properties: { TemplateURL: 'https://s3.amazonaws.com/b/k' } }, Pw: { Type: 'Custom::Password', Properties: { ServiceToken: 'arn:aws:lambda:us-east-1:123456789012:function:f' } }, X: { Type: 'X', Properties: { V: arn } } } });
  const value = (v: unknown) => (specializeTemplate(t(v)) as any)?.Resources.X.Properties.V;
  expect(value({ 'Fn::GetAtt': ['N', 'Outputs.A'] })).toEqual({ 'Fn::ImportValue': 'N.Outputs.A' });
  expect(value({ 'Fn::GetAtt': 'Pw.Value' })).toEqual({ 'Fn::ImportValue': 'Pw.Value' });
  expect(value({ Ref: 'Pw' })).toEqual({ 'Fn::ImportValue': 'Pw' });
  expect(value({ Ref: 'N' })).toBeUndefined();
});

test('a parameter without a default has no value, whatever it allows', () => {
  const t = (p: object) => ({ Parameters: { P: p }, Resources: { X: { Type: 'X' } } });
  expect(specializeTemplate(t({ Type: 'String', AllowedValues: ['a', 'b'] }))).toEqual(t({ Type: 'String' }));
  expect(specializeTemplate(t({ Type: 'String', AllowedValues: ['a', 'b'], Default: 'b' }))).toBeUndefined();
});
