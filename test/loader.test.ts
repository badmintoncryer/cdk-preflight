/**
 * ローダ（Preflight.apply）の CDK 統合テスト。
 * synth を実際に実行し、validation-report.json / 例外で検証する。
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { App, CfnCondition, CfnParameter, CfnResource, Fn, NestedStack, Stack, Stage, Validations, aws_apigateway as apigateway, aws_ec2 as ec2, aws_eks as eks, aws_iam as iam, aws_kinesis as kinesis, aws_logs as logs, aws_sns as sns, aws_sqs as sqs } from 'aws-cdk-lib';
import { Preflight } from '../src';
import {
  ENGINE_ERROR_RULE,
  PreflightEnforcePlugin,
  compareVersions,
  engineVersion,
  fallbackFormat,
  installEnforceGate,
  isSuperseded,
  loadFormatter,
  mergeRuleModules,
  observePluginCached,
  prune,
  templateResourceTypes,
  validateTemplate,
  withLibs,
} from '../src/private/enforce';
import { BUNDLED_LIBS, BUNDLED_RULES, type BundledRuleData } from '../src/rules.generated';

function tmpOut(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'cdk-preflight-test-'));
}

function makeApp(context: Record<string, unknown> = {}): App {
  return new App({
    outdir: tmpOut(),
    context: { '@aws-cdk/core:validationReportJson': true, ...context },
  });
}

interface ReportViolation {
  ruleName: string;
  severity: string;
}

function readReport(app: App): ReportViolation[] {
  const p = path.join(app.outdir, 'validation-report.json');
  if (!fs.existsSync(p)) return [];
  const report = JSON.parse(fs.readFileSync(p, 'utf8'));
  return report.pluginReports.flatMap((r: any) => r.violations ?? []);
}

/** pf-ec2-sg-port-range に違反する SG（組み込みエンジンは検出しないことを実測済み） */
function addBadSecurityGroup(stack: Stack): void {
  const vpc = new ec2.CfnVPC(stack, 'Vpc', { cidrBlock: '10.0.0.0/16' });
  new ec2.CfnSecurityGroup(stack, 'SG', {
    groupDescription: 'cdk-preflight loader test',
    vpcId: vpc.ref,
    securityGroupIngress: [{ ipProtocol: 'tcp', fromPort: 99999, toPort: 99999, cidrIp: '10.0.0.0/8' }],
  });
}

/**
 * pf-iam-policy-version に違反するロール。このルールはエンジン 1.8.0-beta から E3510 と重複する
 * （meta.yaml#supersededBy）ので、既定の enforce 以外では省かれる。
 */
function addSupersededViolation(stack: Stack): void {
  new iam.CfnRole(stack, 'R', {
    assumeRolePolicyDocument: {
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }],
    },
    policies: [{
      policyName: 'p',
      policyDocument: { Version: '2012-10-18', Statement: [{ Effect: 'Allow', Action: 's3:GetObject', Resource: '*' }] },
    }],
  });
}

/**
 * WARN のルール（pf-apigw-resource-path-part）に違反するリソース。
 */
function addWarnViolation(stack: Stack): void {
  const api = new apigateway.CfnRestApi(stack, 'Api', { name: 'p' });
  new apigateway.CfnResource(stack, 'R', { restApiId: api.ref, parentId: api.attrRootResourceId, pathPart: 'bad path!' });
}

/** 組み込みエンジンだけが検出する違反（enum 外の RetentionInDays → W3030） */
function addBuiltInOnlyViolation(stack: Stack): void {
  new logs.CfnLogGroup(stack, 'L', { retentionInDays: 4 });
}

describe('observe mode (enforce: false)', () => {
  test('reports bundled rule violations alongside built-in findings', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: false });
    const stack = new Stack(app, 'S');
    addBadSecurityGroup(stack);
    addBuiltInOnlyViolation(stack);
    app.synth(); // must not throw
    const rules = readReport(app).map((v) => v.ruleName);
    expect(rules).toContain('pf-ec2-sg-port-range');
    // 組み込みルール（スキーマ enum 検証）が失われていないこと
    expect(rules).toContain('W3030');
  });

  // エンジンは使い回すが、載せるルールは出てきたリソースタイプの分だけ。前の App に無かったタイプでも鳴ること
  test('a later app with other resource types is checked against their rules', () => {
    const first = makeApp();
    Preflight.apply(first, { enforce: false });
    new sqs.CfnQueue(new Stack(first, 'S'), 'Q', { queueName: 'orders.fifo' });
    first.synth();
    expect(readReport(first).map((v) => v.ruleName)).toContain('pf-sqs-fifo-name-suffix');

    const second = makeApp();
    Preflight.apply(second, { enforce: false });
    const stack = new Stack(second, 'S', { env: { region: 'us-east-1', account: '123456789012' } });
    addBadSecurityGroup(stack);
    new sqs.CfnQueue(stack, 'Q', { queueName: 'orders.fifo' });
    second.synth();
    const rules = readReport(second).map((v) => v.ruleName);
    expect(rules).toContain('pf-ec2-sg-port-range');
    expect(rules).toContain('pf-sqs-fifo-name-suffix');
  });

  test('issue #432: reports a violation inside a NestedStack', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: false });
    addBadSecurityGroup(new NestedStack(new Stack(app, 'S'), 'Child'));
    app.synth();
    expect(readReport(app).map((v) => v.ruleName)).toContain('pf-ec2-sg-port-range');
  });

  test('clean stacks produce no preflight findings', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: false });
    const stack = new Stack(app, 'S');
    const vpc = new ec2.CfnVPC(stack, 'Vpc', { cidrBlock: '10.0.0.0/16' });
    new ec2.CfnSecurityGroup(stack, 'SG', {
      groupDescription: 'cdk-preflight loader test',
      vpcId: vpc.ref,
      securityGroupIngress: [{ ipProtocol: 'tcp', fromPort: 443, toPort: 443, cidrIp: '10.0.0.0/8' }],
    });
    app.synth();
    const mine = readReport(app).filter((v) => v.ruleName.startsWith('pf-'));
    expect(mine).toHaveLength(0);
  });

  test('exclude removes a rule', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: false, exclude: ['pf-ec2-sg-port-range'] });
    addBadSecurityGroup(new Stack(app, 'S'));
    app.synth();
    const rules = readReport(app).map((v) => v.ruleName);
    expect(rules).not.toContain('pf-ec2-sg-port-range');
  });

  test('includeUpstreamPending: false keeps non-pending rules active', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: false, includeUpstreamPending: false });
    addBadSecurityGroup(new Stack(app, 'S'));
    app.synth();
    const rules = readReport(app).map((v) => v.ruleName);
    // pf-ec2-sg-port-range は pending-engine ではないので、この切り替えでは落ちない
    expect(rules).toContain('pf-ec2-sg-port-range');
  });
});

// pf-iam-policy-version は meta.yaml#supersededBy でエンジン 1.8.0-beta（E3510）以降は重複と記録してある。
// 省くのは、省いても synth の止まり方が変わらないときだけ（AGENTS.md「Rule lifecycle」）。
describe('rules the bundled engine already covers (supersededBy)', () => {
  const superseded = 'pf-iam-policy-version';

  test('the fixture rule is recorded as superseded by this engine', () => {
    expect(isSuperseded(BUNDLED_RULES.find((r) => r.id === superseded)!, engineVersion())).toBe(true);
  });

  test('observe mode drops it: the engine reports the same finding', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: false });
    addSupersededViolation(new Stack(app, 'S'));
    app.synth();
    const rules = readReport(app).map((v) => v.ruleName);
    expect(rules).not.toContain(superseded);
    expect(rules).toContain('E3510');
  });

  test('default enforce keeps it: the CDK downgrades the engine finding to a warning', () => {
    const app = makeApp();
    Preflight.apply(app);
    addSupersededViolation(new Stack(app, 'S'));
    expect(() => app.synth()).toThrow();
    expect(readReport(app).map((v) => v.ruleName)).toContain(superseded);
  });

  test('strict drops it and the engine finding still fails synthesis', () => {
    const app = makeApp();
    Preflight.apply(app, { strict: true });
    addSupersededViolation(new Stack(app, 'S'));
    expect(() => app.synth()).toThrow();
    const rules = readReport(app).map((v) => v.ruleName);
    expect(rules).not.toContain(superseded);
    expect(rules).toContain('E3510');
  });

  test('validateAgainstDefaultRules drops it and the CDK itself fails synthesis', () => {
    const app = makeApp({ '@aws-cdk/core:validateAgainstDefaultRules': true });
    Preflight.apply(app);
    addSupersededViolation(new Stack(app, 'S'));
    expect(() => app.synth()).toThrow();
    const rules = readReport(app).map((v) => v.ruleName);
    expect(rules).not.toContain(superseded);
    expect(rules).toContain('E3510');
  });

  test('validateAgainstDefaultRules keeps it when CDK_VALIDATION=false switches the built-in off', () => {
    process.env.CDK_VALIDATION = 'false';
    try {
      const app = makeApp({ '@aws-cdk/core:validateAgainstDefaultRules': true });
      Preflight.apply(app);
      addSupersededViolation(new Stack(app, 'S'));
      expect(() => app.synth()).toThrow();
      expect(readReport(app).map((v) => v.ruleName)).toContain(superseded);
    } finally {
      delete process.env.CDK_VALIDATION;
    }
  });

  test('an unreadable engine version drops nothing', () => {
    expect(isSuperseded(BUNDLED_RULES.find((r) => r.id === superseded)!, undefined)).toBe(false);
  });
});

describe('compareVersions', () => {
  test.each([
    ['1.12.1', '1.11.0', 1],
    ['1.9.0-beta', '1.10.0', -1],
    ['1.9.0-beta', '1.9.0', -1],
    ['1.9.0', '1.9.0-beta', 1],
    ['1.8.0-beta', '1.8.0-beta', 0],
    ['2.271.0', '2.268.0', 1],
  ])('%s vs %s', (a, b, sign) => {
    expect(Math.sign(compareVersions(a, b)!)).toBe(sign);
  });

  test('an unparsable version compares as undefined', () => {
    expect(compareVersions('unknown', '1.0.0')).toBeUndefined();
  });
});

describe('input validation', () => {
  test('rejects unknown rule ids in exclude', () => {
    const app = makeApp();
    expect(() => Preflight.apply(app, { exclude: ['no-such-rule'] })).toThrow(/unknown rule id/);
  });

  test('rejects non-App/Stage scopes', () => {
    const app = makeApp();
    const stack = new Stack(app, 'S');
    expect(() => Preflight.apply(stack as any)).toThrow(/App or a Stage/);
  });
});

describe('enforce mode (default)', () => {
  test('is the default: synthesis fails on a bundled rule violation', () => {
    const app = makeApp();
    Preflight.apply(app);
    addBadSecurityGroup(new Stack(app, 'S'));
    expect(() => app.synth()).toThrow(/pf-ec2-sg-port-range|Validation failed/);
  });

  test('fails synthesis on a bundled rule violation', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: true });
    addBadSecurityGroup(new Stack(app, 'S'));
    expect(() => app.synth()).toThrow(/pf-ec2-sg-port-range|Validation failed/);
  });

  test('issue #432: a violation inside a NestedStack (and its nested stacks) fails synthesis', () => {
    const app = makeApp();
    Preflight.apply(app);
    addBadSecurityGroup(new NestedStack(new NestedStack(new Stack(app, 'S'), 'Child'), 'Grandchild'));
    expect(() => app.synth()).toThrow(/pf-ec2-sg-port-range|Validation failed/);
  });

  test('carries the fix the rule wrote into the report, as the observe mode does', () => {
    const app = makeApp();
    Preflight.apply(app);
    addBadSecurityGroup(new Stack(app, 'S'));
    expect(() => app.synth()).toThrow();
    const v = readReport(app).find((x) => x.ruleName === 'pf-ec2-sg-port-range') as any;
    expect(v.suggestedFix).toBe('Use a port between 0 and 65535 with FromPort <= ToPort');
  });

  test('exclude lets an otherwise-violating stack synthesize', () => {
    const app = makeApp();
    Preflight.apply(app, { exclude: ['pf-ec2-sg-port-range'] });
    addBadSecurityGroup(new Stack(app, 'S'));
    expect(() => app.synth()).not.toThrow();
  });

  test('a WARN rule is reported as a warning and does not fail synthesis', () => {
    const app = makeApp();
    Preflight.apply(app);
    addWarnViolation(new Stack(app, 'S'));
    expect(() => app.synth()).not.toThrow();
    const v = readReport(app).filter((x) => x.ruleName === 'pf-apigw-resource-path-part');
    expect(v).toHaveLength(1);
    expect(v[0].severity).toBe('warning');
  });

  test('an error-severity rule still fails synthesis when a warning is present too', () => {
    const app = makeApp();
    Preflight.apply(app);
    const stack = new Stack(app, 'S');
    addWarnViolation(stack);
    addBadSecurityGroup(stack);
    expect(() => app.synth()).toThrow(/cdk-preflight/);
  });

  // context.region / accountId は全スタックが同じ環境のときしか入らない。スタックごとの値で
  // 評価しないと、環境の違うスタックを 1 つ足しただけでリージョン依存ルールが全部黙る。
  describe('each stack is checked against its own region and account', () => {
    /** pf-kinesis-encryption-key-region: キーが us-east-1 にあるストリーム */
    const addStream = (stack: Stack) => new kinesis.CfnStream(stack, 'K', {
      shardCount: 1,
      streamEncryption: { encryptionType: 'KMS', keyId: 'arn:aws:kms:us-east-1:123456789012:key/abc' },
    });
    const regionFindings = (app: App) => readReport(app)
      .filter((v) => v.ruleName === 'pf-kinesis-encryption-key-region')
      .flatMap((v: any) => v.violatingConstructs ?? [])
      .map((r: any) => String(r.constructPath));

    test('a stack in another region still gets its region rules', () => {
      const app = makeApp();
      Preflight.apply(app);
      addStream(new Stack(app, 'East', { env: { account: '123456789012', region: 'us-east-1' } }));
      addStream(new Stack(app, 'Tokyo', { env: { account: '123456789012', region: 'ap-northeast-1' } }));
      expect(() => app.synth()).toThrow(/cdk-preflight/);
      const where = regionFindings(app);
      expect(where.some((p) => p.startsWith('Tokyo'))).toBe(true);
      expect(where.some((p) => p.startsWith('East'))).toBe(false);
    });

    test('issue #433: observe mode gets region rules too, per stack', () => {
      const app = makeApp();
      Preflight.apply(app, { enforce: false });
      addStream(new Stack(app, 'East', { env: { account: '123456789012', region: 'us-east-1' } }));
      addStream(new Stack(app, 'Tokyo', { env: { account: '123456789012', region: 'ap-northeast-1' } }));
      app.synth(); // warnings only
      const where = regionFindings(app);
      expect(where.some((p) => p.startsWith('Tokyo'))).toBe(true);
      expect(where.some((p) => p.startsWith('East'))).toBe(false);
    });

    test('a stack in another account still gets its account rules', () => {
      const app = makeApp();
      Preflight.apply(app);
      // pf-eks-cluster-role-arn-account: アカウント 111111111111 のロールを渡すクラスタ。
      // A では同じアカウントなので黙り、B では別アカウントなので発火する。
      for (const [id, account] of [['A', '111111111111'], ['B', '222222222222']]) {
        const stack = new Stack(app, id, { env: { account, region: 'ap-northeast-1' } });
        new eks.CfnCluster(stack, 'C', {
          roleArn: 'arn:aws:iam::111111111111:role/eks-cluster',
          resourcesVpcConfig: { subnetIds: ['subnet-0a', 'subnet-0b'] },
        });
      }
      expect(() => app.synth()).toThrow(/cdk-preflight/);
      const where = readReport(app)
        .filter((v) => v.ruleName === 'pf-eks-cluster-role-arn-account')
        .flatMap((v: any) => v.violatingConstructs ?? [])
        .map((r: any) => String(r.constructPath));
      expect(where.some((p) => p.startsWith('B'))).toBe(true);
      expect(where.some((p) => p.startsWith('A'))).toBe(false);
    });
  });

  test('issue #408: a finding on a resource whose Condition is false under the parameter defaults is dropped', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: true });
    const stack = new Stack(app, 'S', { env: { region: 'us-east-1', account: '123456789012' } });
    const emails = new CfnParameter(stack, 'Emails', { type: 'CommaDelimitedList', default: 'admin@example.com,' });
    const topic = new sns.CfnTopic(stack, 'Topic');
    for (const i of [0, 1]) {
      const endpoint = Fn.select(i, emails.valueAsList);
      const cond = new CfnCondition(stack, `Has${i}`, { expression: Fn.conditionNot(Fn.conditionEquals(endpoint, '')) });
      const s = new sns.CfnSubscription(stack, `Sub${i}`, { protocol: 'email', topicArn: topic.ref, endpoint });
      s.cfnOptions.condition = cond;
    }
    expect(() => app.synth()).not.toThrow();
  });

  test('a resource whose Condition cannot be decided is still checked', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: true });
    const stack = new Stack(app, 'S', { env: { region: 'us-east-1', account: '123456789012' } });
    const flag = new CfnParameter(stack, 'Flag', { type: 'String' });
    const cond = new CfnCondition(stack, 'On', { expression: Fn.conditionEquals(flag.valueAsString, 'yes') });
    const vpc = new ec2.CfnVPC(stack, 'Vpc', { cidrBlock: '10.0.0.0/16' });
    const sg = new ec2.CfnSecurityGroup(stack, 'SG', {
      groupDescription: 'cdk-preflight loader test',
      vpcId: vpc.ref,
      securityGroupIngress: [{ ipProtocol: 'tcp', fromPort: 99999, toPort: 99999, cidrIp: '10.0.0.0/8' }],
    });
    sg.cfnOptions.condition = cond;
    expect(() => app.synth()).toThrow(/pf-ec2-sg-port-range|Validation failed/);
  });

  // エンジンは Fn::If の両方の分岐を見る。既定値で通らないと決まる分岐の値に立つ指摘は誤検知
  function sgWithIf(stack: Stack, badWhenOn: boolean): void {
    const flag = new CfnParameter(stack, 'Flag', { type: 'String', default: 'off' });
    const on = new CfnCondition(stack, 'On', { expression: Fn.conditionEquals(flag.valueAsString, 'on') });
    const bad = [{ IpProtocol: 'tcp', FromPort: 99999, ToPort: 99999, CidrIp: '10.0.0.0/8' }];
    const good = [{ IpProtocol: 'tcp', FromPort: 443, ToPort: 443, CidrIp: '10.0.0.0/8' }];
    const vpc = new ec2.CfnVPC(stack, 'Vpc', { cidrBlock: '10.0.0.0/16' });
    const sg = new ec2.CfnSecurityGroup(stack, 'SG', { groupDescription: 'cdk-preflight loader test', vpcId: vpc.ref });
    sg.addPropertyOverride('SecurityGroupIngress', Fn.conditionIf(on.logicalId, badWhenOn ? bad : good, badWhenOn ? good : bad));
  }

  test('a value in an Fn::If branch that the defaults never take is not checked', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: true });
    sgWithIf(new Stack(app, 'S', { env: { region: 'us-east-1', account: '123456789012' } }), true);
    expect(() => app.synth()).not.toThrow();
  });

  test('the Fn::If branch that the defaults take is still checked', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: true });
    sgWithIf(new Stack(app, 'S', { env: { region: 'us-east-1', account: '123456789012' } }), false);
    expect(() => app.synth()).toThrow(/pf-ec2-sg-port-range|Validation failed/);
  });

  // issue #276: 既定値で決まらない Fn::If は、真偽どちらに倒しても成り立つ指摘だけが synth を止める
  function sgWithUndecidedIf(stack: Stack, badOnBothBranches: boolean): void {
    const flag = new CfnParameter(stack, 'Flag', { type: 'String' });
    const on = new CfnCondition(stack, 'On', { expression: Fn.conditionEquals(flag.valueAsString, 'on') });
    const bad = [{ IpProtocol: 'tcp', FromPort: 99999, ToPort: 99999, CidrIp: '10.0.0.0/8' }];
    const good = [{ IpProtocol: 'tcp', FromPort: 443, ToPort: 443, CidrIp: '10.0.0.0/8' }];
    const vpc = new ec2.CfnVPC(stack, 'Vpc', { cidrBlock: '10.0.0.0/16' });
    const sg = new ec2.CfnSecurityGroup(stack, 'SG', { groupDescription: 'cdk-preflight loader test', vpcId: vpc.ref });
    sg.addPropertyOverride('SecurityGroupIngress', Fn.conditionIf(on.logicalId, bad, badOnBothBranches ? bad : good));
  }

  test('issue #276: a finding that holds on only one branch of an undecided Fn::If is a warning', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: true });
    sgWithUndecidedIf(new Stack(app, 'S', { env: { region: 'us-east-1', account: '123456789012' } }), false);
    expect(() => app.synth()).not.toThrow();
    const mine = readReport(app).filter((v) => v.ruleName === 'pf-ec2-sg-port-range');
    expect(mine.length).toBeGreaterThan(0);
    expect(mine.every((v) => v.severity === 'warning')).toBe(true);
  });

  test('issue #276: a finding that holds on both branches of an undecided Fn::If still fails synthesis', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: true });
    sgWithUndecidedIf(new Stack(app, 'S', { env: { region: 'us-east-1', account: '123456789012' } }), true);
    expect(() => app.synth()).toThrow(/pf-ec2-sg-port-range|Validation failed/);
  });

  // issue #434: 独立した条件が 2 つあると、全部真・全部偽のどちらでも鳴るのにデプロイできる組み合わせが残る
  function scalableTargetWithTwoIfs(stack: Stack, minIfFalse: number): void {
    const cond = (id: string) => new CfnCondition(stack, id, {
      expression: Fn.conditionEquals(new CfnParameter(stack, `P${id}`, { type: 'String' }).valueAsString, 'yes'),
    });
    const a = cond('A');
    const b = cond('B');
    new CfnResource(stack, 'T', {
      type: 'AWS::ApplicationAutoScaling::ScalableTarget',
      properties: {
        MinCapacity: Fn.conditionIf(a.logicalId, 10, minIfFalse),
        MaxCapacity: Fn.conditionIf(b.logicalId, 5, 0),
        ResourceId: 'table/x',
        ScalableDimension: 'dynamodb:table:ReadCapacityUnits',
        ServiceNamespace: 'dynamodb',
      },
    });
  }

  test('issue #434: a finding that a combination of independent conditions avoids is a warning', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: true });
    // A 偽 × B 真 なら Min 1 / Max 5 でデプロイできる
    scalableTargetWithTwoIfs(new Stack(app, 'S', { env: { region: 'us-east-1', account: '123456789012' } }), 1);
    expect(() => app.synth()).not.toThrow();
    const mine = readReport(app).filter((v) => v.ruleName === 'pf-appautoscaling-min-max-capacity');
    expect(mine.length).toBeGreaterThan(0);
    expect(mine.every((v) => v.severity === 'warning')).toBe(true);
  });

  test('issue #434: a finding that holds in every combination still fails synthesis', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: true });
    // Min は 10 か 6、Max は 5 か 0: どの組み合わせでも Min > Max
    scalableTargetWithTwoIfs(new Stack(app, 'S', { env: { region: 'us-east-1', account: '123456789012' } }), 6);
    expect(() => app.synth()).toThrow(/pf-appautoscaling-min-max-capacity|Validation failed/);
  });

  test('issue #276: list counts over mutually exclusive undecided Fn::If elements do not fail synthesis', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: true });
    const stack = new Stack(app, 'S', { env: { region: 'us-east-1', account: '123456789012' } });
    const flag = new CfnParameter(stack, 'Flag', { type: 'String' });
    const on = new CfnCondition(stack, 'On', { expression: Fn.conditionEquals(flag.valueAsString, 'on') });
    const off = new CfnCondition(stack, 'Off', { expression: Fn.conditionNot(on) });
    const kvs = (n: string) => ({ KeyValueStoreARN: `arn:aws:cloudfront::111122223333:key-value-store/${n}1111111-2222-3333-4444-555555555555` });
    const fn = new CfnResource(stack, 'F', {
      type: 'AWS::CloudFront::Function',
      properties: { Name: 'f1', AutoPublish: true, FunctionCode: 'x', FunctionConfig: { Comment: 'c', Runtime: 'cloudfront-js-2.0' } },
    });
    fn.addPropertyOverride('FunctionConfig.KeyValueStoreAssociations', [
      Fn.conditionIf(on.logicalId, kvs('a'), Fn.ref('AWS::NoValue')),
      Fn.conditionIf(off.logicalId, kvs('b'), Fn.ref('AWS::NoValue')),
    ]);
    expect(() => app.synth()).not.toThrow();
  });

  test('observe mode drops findings on switched-off resources too, and reports the original template', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: false });
    const stack = new Stack(app, 'S', { env: { region: 'us-east-1', account: '123456789012' } });
    const flag = new CfnParameter(stack, 'Flag', { type: 'String', default: 'off' });
    const on = new CfnCondition(stack, 'On', { expression: Fn.conditionEquals(flag.valueAsString, 'on') });
    addBadSecurityGroup(stack);
    (stack.node.findChild('SG') as ec2.CfnSecurityGroup).cfnOptions.condition = on;
    const live = new Stack(app, 'Live');
    addBadSecurityGroup(live);
    app.synth();
    const mine = readReport(app).filter((v) => v.ruleName === 'pf-ec2-sg-port-range') as any[];
    const where = mine.flatMap((v) => v.violatingConstructs.map((c: any) => `${c.constructPath} ${c.cloudFormationResource?.templatePath}`));
    expect([...new Set(where)]).toEqual(['Live/SG Live.template.json']);
  });

  test('passes synthesis for clean stacks', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: true });
    const stack = new Stack(app, 'S');
    const vpc = new ec2.CfnVPC(stack, 'Vpc', { cidrBlock: '10.0.0.0/16' });
    new ec2.CfnSecurityGroup(stack, 'SG', {
      groupDescription: 'cdk-preflight loader test',
      vpcId: vpc.ref,
      securityGroupIngress: [{ ipProtocol: 'tcp', fromPort: 443, toPort: 443, cidrIp: '10.0.0.0/8' }],
    });
    expect(() => app.synth()).not.toThrow();
  });

  test('strict: true additionally blocks built-in error-class findings', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: true, strict: true });
    const stack = new Stack(app, 'S');
    // どの pf- ルールにも触れないが、組み込みスキーマ検証がエラークラス（F3034/FATAL）で
    // 検出する値（SQS の範囲はエンジン同梱スキーマに min/max がある）
    new sqs.CfnQueue(stack, 'Q', { visibilityTimeout: 99999 });
    expect(() => app.synth()).toThrow(/Validation failed|F3034|3034/);
  });

  test('strict: true does not block warn-class built-in findings', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: true, strict: true });
    const stack = new Stack(app, 'S');
    // enum 違反はエンジン上 W3030（WARN クラス）なので strict でもブロックしない
    new logs.CfnLogGroup(stack, 'L', { retentionInDays: 4 });
    expect(() => app.synth()).not.toThrow();
  });

  test('strict: false lets built-in findings stay warnings', () => {
    const app = makeApp();
    Preflight.apply(app, { enforce: true, strict: false });
    const stack = new Stack(app, 'S');
    new sqs.CfnQueue(stack, 'Q', { visibilityTimeout: 99999 });
    expect(() => app.synth()).not.toThrow();
  });
});

describe('enforce gate (CDK CLI takes over validation reporting)', () => {
  // CLI 2.1128.1 以降は app にこのコンテキストを渡してライブラリ側の報告を止め、
  // 自分で validation-report.json を読む。その絞り込みが Stage 内スタックの違反を
  // 取りこぼすため（issue #113）、cdk-preflight 側で synth を止め直す。
  const cliHandlesReporting = { '@aws-cdk/core:failSynthOnValidationErrors': false };
  let stderr: jest.SpyInstance;

  beforeEach(() => {
    stderr = jest.spyOn(console, 'error').mockImplementation(() => {});
  });
  afterEach(() => {
    stderr.mockRestore();
  });

  test('fails synthesis for a violation inside a Stage', () => {
    const app = makeApp(cliHandlesReporting);
    Preflight.apply(app);
    const stage = new Stage(app, 'MyStage');
    addBadSecurityGroup(new Stack(stage, 'S'));
    expect(() => app.synth()).toThrow(/cdk-preflight: validation failed/);
    expect(stderr.mock.calls.join('\n')).toContain('pf-ec2-sg-port-range');
  });

  test('fails synthesis for a violation in a top-level stack', () => {
    const app = makeApp(cliHandlesReporting);
    Preflight.apply(app);
    addBadSecurityGroup(new Stack(app, 'S'));
    expect(() => app.synth()).toThrow(/cdk-preflight: validation failed/);
  });

  test('reports findings of other plugins too, since the CLI output is preempted', () => {
    const app = makeApp(cliHandlesReporting);
    Preflight.apply(app);
    const stack = new Stack(app, 'S');
    addBadSecurityGroup(stack);
    addBuiltInOnlyViolation(stack);
    expect(() => app.synth()).toThrow(/cdk-preflight: validation failed/);
    const printed = stderr.mock.calls.join('\n');
    expect(printed).toContain('pf-ec2-sg-port-range');
    expect(printed).toContain('W3030');
  });

  test('stays silent when only other plugins have findings', () => {
    const app = makeApp(cliHandlesReporting);
    Preflight.apply(app);
    // 組み込みエンジンだけが出す finding は CLI が正しく扱えるので、こちらは介入しない
    addBuiltInOnlyViolation(new Stack(app, 'S'));
    expect(() => app.synth()).not.toThrow();
    expect(stderr).not.toHaveBeenCalled();
  });

  test('passes clean apps', () => {
    const app = makeApp(cliHandlesReporting);
    Preflight.apply(app);
    new Stack(app, 'S');
    expect(() => app.synth()).not.toThrow();
  });

  test('an acknowledged finding does not fail synthesis', () => {
    const app = makeApp(cliHandlesReporting);
    Preflight.apply(app);
    const stage = new Stage(app, 'MyStage');
    const stack = new Stack(stage, 'S');
    addBadSecurityGroup(stack);
    Validations.of(stack).acknowledge({ id: 'cdk-preflight::pf-ec2-sg-port-range', reason: 'known' });
    expect(() => app.synth()).not.toThrow();
  });

  test('observe mode is not gated', () => {
    const app = makeApp(cliHandlesReporting);
    Preflight.apply(app, { enforce: false });
    addBadSecurityGroup(new Stack(app, 'S'));
    expect(() => app.synth()).not.toThrow();
  });
});

describe('report formatting', () => {
  const reports = [{
    pluginName: 'cdk-preflight',
    conclusion: 'failure',
    violations: [{
      ruleName: 'pf-ec2-sg-port-range',
      description: 'port 99999 is out of range',
      severity: 'error',
      violatingConstructs: [{
        constructPath: 'MyStage/S/SG',
        constructFqn: 'aws-cdk-lib.aws_ec2.CfnSecurityGroup',
        cloudFormationResource: { logicalId: 'SG' },
      }],
    }],
  }];

  test('the borrowed CDK formatter resolves exactly on the aws-cdk-lib versions that ship it', () => {
    // 解決できなくなったら fallbackFormat に落ちる。壊れたことに気づくための番人。
    // aws-cdk-lib 2.275.0 で core/lib/validation/private/modern-formatter.js が消え、
    // それ以降は fallbackFormat が唯一の整形になる（2026-11-20、2.274.0 / 2.275.0 の tarball で確認）。
    const [, minor] = (JSON.parse(fs.readFileSync(require.resolve('aws-cdk-lib/package.json'), 'utf8')).version as string).split('.').map(Number);
    if (minor < 275) {
      expect(loadFormatter()).toBeDefined();
    } else {
      expect(loadFormatter()).toBeUndefined();
    }
  });

  test('fallback formatting stays readable without the CDK formatter', () => {
    const out = fallbackFormat(reports);
    expect(out).toContain('port 99999 is out of range');
    expect(out).toContain('MyStage/S/SG');
    expect(out).toContain("Acknowledge with 'cdk-preflight::pf-ec2-sg-port-range'");
  });

  test('fallback formatting shows the suggested fix between the construct and the acknowledge line', () => {
    const withFix = [{ ...reports[0], violations: [{ ...reports[0].violations[0], suggestedFix: 'Use a port between 0 and 65535' }] }];
    const out = fallbackFormat(withFix);
    expect(out).toMatch(/MyStage\/S\/SG .*\n {3}Suggested fix: Use a port between 0 and 65535\n {3}Acknowledge with/);
    expect(fallbackFormat(reports)).not.toContain('Suggested fix');
  });

  test('fallback formatting tolerates an empty report', () => {
    expect(fallbackFormat([])).toBe('');
  });
});

describe('metadata', () => {
  test('ruleIds returns all bundled rule ids', () => {
    const ids = Preflight.ruleIds();
    expect(ids.length).toBeGreaterThanOrEqual(9);
    expect(ids).toContain('pf-cloudfront-ttl-order');
    expect(new Set(ids).size).toBe(ids.length);
  });
});

describe('a rule pack that cannot run fails synthesis instead of passing silently', () => {
  // CDK はプラグインが throw すると conclusion: failure / violations: [] のレポートを
  // 書くだけで、CLI 経由ではそれが握り潰されて synth が緑のまま通る（issue #151）。
  // ルールが 1 本も走らなかったことは violation として立てる。
  const cliHandlesReporting = { '@aws-cdk/core:failSynthOnValidationErrors': false };

  /** 評価時に必ずエンジンを落とす rego（スカラーの `some .. in` は hard error）。 */
  const brokenRule: BundledRuleData = {
    id: 'pf-broken-for-test',
    service: 'test',
    severity: 'ERROR',
    title: 'deliberately broken',
    upstream: 'none',
    resourceTypes: [],
    rego: [
      'package cdk_preflight',
      '',
      'import rego.v1',
      '',
      'violation contains make_diag_full("pf-broken-for-test", "ERROR", "X", "(template)",',
      '\t"boom", "fix", "https://example.com") if {',
      '\tsome _ in true',
      '}',
      '',
    ].join('\n'),
  };

  function appWithBrokenRules(strict: boolean): App {
    const app = makeApp(cliHandlesReporting);
    Validations.of(app).addPlugins(new PreflightEnforcePlugin([brokenRule], strict));
    installEnforceGate(app);
    return app;
  }

  let stderr: jest.SpyInstance;
  beforeEach(() => {
    stderr = jest.spyOn(console, 'error').mockImplementation(() => {});
  });
  afterEach(() => {
    stderr.mockRestore();
  });

  test('when nothing can be evaluated (strict: the built-in rules are left), reports pf-engine-error and stops synthesis', () => {
    // 落ちた service を外すと strict では組み込みルールの分しか残らず、それは外して走らせる手段が無い
    const app = appWithBrokenRules(true);
    new sqs.CfnQueue(new Stack(app, 'S'), 'Q', {});
    expect(() => app.synth()).toThrow(/cdk-preflight: validation failed/);

    const violations = readReport(app);
    expect(violations.map((v) => v.ruleName)).toContain(ENGINE_ERROR_RULE);
    const engineError = violations.find((v) => v.ruleName === ENGINE_ERROR_RULE) as any;
    // エンジンは Error ではなく素の文字列を投げることがある。`undefined` に潰さない。
    expect(engineError.description).toMatch(/no preflight rule ran for it: .+/);
    expect(engineError.description).not.toMatch(/undefined/);
  });

  test('without strict, a broken rule that is the only one left is skipped with a warning', () => {
    const app = appWithBrokenRules(false);
    new sqs.CfnQueue(new Stack(app, 'S'), 'Q', {});
    expect(() => app.synth()).not.toThrow();
    expect(readReport(app).map((v) => [v.ruleName, v.severity])).toEqual([[ENGINE_ERROR_RULE, 'warning']]);
  });

  test('a broken rule on one stack does not stop the rules on another', () => {
    // QueueName を持つスタックだけでエンジンが落ちるルール。同じプラグインの
    // もう 1 枚（SG のスタック）では通常どおりルールが走ることを見る。
    const brokenForQueueNames: BundledRuleData = {
      ...brokenRule,
      id: 'pf-broken-for-queue-names',
      rego: [
        'package cdk_preflight',
        '',
        'import rego.v1',
        '',
        'violation contains make_diag_full("pf-broken-for-queue-names", "ERROR", name, "(template)",',
        '\t"boom", "fix", "https://example.com") if {',
        '\tsome name in resources_of_type("AWS::SQS::Queue")',
        '\tsome _ in resolve(name, "Properties.QueueName")',
        '}',
        '',
      ].join('\n'),
    };
    const sgRule = BUNDLED_RULES.find((r) => r.id === 'pf-ec2-sg-port-range')!;

    const app = makeApp(cliHandlesReporting);
    Validations.of(app).addPlugins(new PreflightEnforcePlugin([brokenForQueueNames, sgRule], false));
    installEnforceGate(app);
    new sqs.CfnQueue(new Stack(app, 'Broken'), 'Q', { queueName: 'q' });
    addBadSecurityGroup(new Stack(app, 'Good'));

    expect(() => app.synth()).toThrow(/cdk-preflight: validation failed/);
    const rules = readReport(app).map((v) => v.ruleName);
    expect(new Set(rules)).toEqual(new Set([ENGINE_ERROR_RULE, 'pf-ec2-sg-port-range']));
    expect(rules.filter((r) => r === ENGINE_ERROR_RULE)).toHaveLength(1);
  });

  describe('a rule that errors at run time costs its own service, not the template', () => {
    // 1 つの service モジュールの実行時エラーはテンプレート全体の評価を止める。それはルール側の
    // バグなので、その service だけ外して残りのルールを走らせ、外したことは warning で残す。
    const brokenForQueueNames: BundledRuleData = {
      ...brokenRule,
      id: 'pf-broken-for-queue-names',
      rego: [
        'package cdk_preflight',
        '',
        'import rego.v1',
        '',
        'violation contains make_diag_full("pf-broken-for-queue-names", "ERROR", name, "(template)",',
        '\t"boom", "fix", "https://example.com") if {',
        '\tsome name in resources_of_type("AWS::SQS::Queue")',
        '\tsome _ in resolve(name, "Properties.QueueName")',
        '}',
        '',
      ].join('\n'),
    };
    const sgRule = BUNDLED_RULES.find((r) => r.id === 'pf-ec2-sg-port-range')!;

    function appWith(addSg: (stack: Stack) => void): App {
      const app = makeApp(cliHandlesReporting);
      Validations.of(app).addPlugins(new PreflightEnforcePlugin([brokenForQueueNames, sgRule], false));
      installEnforceGate(app);
      const stack = new Stack(app, 'S');
      new sqs.CfnQueue(stack, 'Q', { queueName: 'q' });
      addSg(stack);
      return app;
    }

    test('the other services still block what they find', () => {
      const app = appWith(addBadSecurityGroup);
      expect(() => app.synth()).toThrow(/cdk-preflight: validation failed/);
      const violations = readReport(app) as any[];
      expect(new Set(violations.map((v) => v.ruleName))).toEqual(new Set([ENGINE_ERROR_RULE, 'pf-ec2-sg-port-range']));
      const skipped = violations.find((v) => v.ruleName === ENGINE_ERROR_RULE);
      expect(skipped.severity).toBe('warning');
      expect(skipped.description).toMatch(/its test rules on this template/);
    });

    test('issue #441: after skipping a service, a one-branch finding of an undecided Fn::If is still a warning', () => {
      const app = appWith((stack) => {
        const flag = new CfnParameter(stack, 'Flag', { type: 'String' });
        const on = new CfnCondition(stack, 'On', { expression: Fn.conditionEquals(flag.valueAsString, 'on') });
        const vpc = new ec2.CfnVPC(stack, 'Vpc', { cidrBlock: '10.0.0.0/16' });
        const sg = new ec2.CfnSecurityGroup(stack, 'SG', { groupDescription: 'cdk-preflight loader test', vpcId: vpc.ref });
        sg.addPropertyOverride('SecurityGroupIngress', Fn.conditionIf(on.logicalId,
          [{ IpProtocol: 'tcp', FromPort: 99999, ToPort: 99999, CidrIp: '10.0.0.0/8' }],
          [{ IpProtocol: 'tcp', FromPort: 443, ToPort: 443, CidrIp: '10.0.0.0/8' }]));
      });
      expect(() => app.synth()).not.toThrow();
      const sg = readReport(app).filter((v) => v.ruleName === 'pf-ec2-sg-port-range');
      expect(sg.length).toBeGreaterThan(0);
      expect(sg.every((v) => v.severity === 'warning')).toBe(true);
    });

    test('a template the other services accept synthesizes, with a warning', () => {
      const app = appWith(() => {});
      expect(() => app.synth()).not.toThrow();
      expect(readReport(app).map((v) => [v.ruleName, v.severity])).toEqual([[ENGINE_ERROR_RULE, 'warning']]);
    });
  });
});

describe('validateTemplate works on every engine version', () => {
  const report = { diagnostics: [] };
  const config = { disableBuiltinRules: true };

  test.each([
    ['1.7.0-beta to 1.9.0-beta: validateDetailed only', { validateDetailed: jest.fn(() => report) }],
    ['1.10.0: validateTemplate only', { validateTemplate: jest.fn(() => report) }],
  ])('%s', (_label, eng: Record<string, jest.Mock>) => {
    expect(validateTemplate(eng, 'tpl', config)).toBe(report);
    expect(Object.values(eng)[0]).toHaveBeenCalledWith('tpl', config);
  });

  test('prefers validateTemplate over the deprecated validateDetailed (1.11.0+)', () => {
    const eng = { validateTemplate: jest.fn(() => report), validateDetailed: jest.fn() };
    validateTemplate(eng, 'tpl', config);
    expect(eng.validateDetailed).not.toHaveBeenCalled();
  });

  test('names the missing method instead of "is not a function"', () => {
    expect(() => validateTemplate({}, 'tpl', config)).toThrow(/neither validateTemplate nor validateDetailed/);
  });
});

describe('resource-type pruning', () => {
  function writeTemplate(template: unknown): string {
    const file = path.join(tmpOut(), 'x.template.json');
    fs.writeFileSync(file, JSON.stringify(template));
    return file;
  }

  test('collects the types of every template', () => {
    const a = writeTemplate({ Resources: { Q: { Type: 'AWS::SQS::Queue' } } });
    const b = writeTemplate({ Resources: { T: { Type: 'AWS::SNS::Topic' } } });
    expect(templateResourceTypes([a, b])).toEqual(new Set(['AWS::SQS::Queue', 'AWS::SNS::Topic']));
  });

  test('keeps only the rules that name a type in the templates', () => {
    const rules: BundledRuleData[] = [
      { id: 'a', service: 's', severity: 'ERROR', title: 't', upstream: 'none', resourceTypes: ['AWS::SQS::Queue'], rego: '' },
      { id: 'b', service: 's', severity: 'ERROR', title: 't', upstream: 'none', resourceTypes: ['AWS::SNS::Topic'], rego: '' },
      // 複数タイプのルールは 1 つでも出てくれば残す（相手側が import されている構成のため）
      { id: 'c', service: 's', severity: 'ERROR', title: 't', upstream: 'none', resourceTypes: ['AWS::SNS::Topic', 'AWS::SQS::Queue'], rego: '' },
    ];
    const types = new Set(['AWS::SQS::Queue']);
    expect(prune(rules, types).map((r) => r.id)).toEqual(['a', 'c']);
  });

  test('keeps a rule that declares the "*" wildcard', () => {
    const anyResource: BundledRuleData = {
      id: 'a',
      service: 'tags',
      severity: 'ERROR',
      title: 't',
      upstream: 'none',
      resourceTypes: ['*'],
      rego: '',
    };
    expect(prune([anyResource], new Set(['AWS::SQS::Queue'])).map((r) => r.id)).toEqual(['a']);
  });

  // 以下は「刈り込みを諦める」ケース。判断材料が無いまま刈るとルールが黙って
  // 発火しなくなるので、全ルールを載せる側に倒す。
  test('gives up on a template it cannot read', () => {
    expect(templateResourceTypes([path.join(tmpOut(), 'missing.json')])).toBeUndefined();
  });

  test('gives up on a transformed template', () => {
    const file = writeTemplate({ Transform: 'AWS::Serverless-2016-10-31', Resources: {} });
    expect(templateResourceTypes([file])).toBeUndefined();
  });

  test('gives up when a resource type is not a static string', () => {
    const file = writeTemplate({ Resources: { 'Fn::ForEach::X': ['x', ['a'], {}] } });
    expect(templateResourceTypes([file])).toBeUndefined();
  });

  test('pruning off means every rule stays', () => {
    expect(prune(BUNDLED_RULES, undefined)).toHaveLength(BUNDLED_RULES.length);
  });

  test('a violation is still reported after pruning (end to end)', () => {
    const app = makeApp();
    Preflight.apply(app);
    addBadSecurityGroup(new Stack(app, 'S'));
    expect(() => app.synth()).toThrow(/pf-ec2-sg-port-range/);
  });
});

describe('service-level rule modules', () => {
  const rule = (id: string, service: string, rego: string): BundledRuleData => ({
    id, service, severity: 'ERROR', title: id, upstream: 'none', resourceTypes: [], rego,
  });
  const body = (id: string) => `package cdk_preflight\n\nimport rego.v1\n\n_pf_${id} := 1\n`;

  test('one module per service, with a single header', () => {
    const modules = mergeRuleModules([
      rule('a', 'sqs', body('a')),
      rule('b', 'sqs', body('b')),
      rule('c', 'logs', body('c')),
    ]);
    expect(modules.map((m) => m.name)).toEqual(['_pf_service_sqs', '_pf_service_logs']);
    const merged = modules[0].content;
    expect(merged.match(/^package /gm)).toHaveLength(1);
    expect(merged.match(/^import /gm)).toHaveLength(1);
    expect(merged).toContain('_pf_a := 1');
    expect(merged).toContain('_pf_b := 1');
  });

  test('only the header is stripped: an indented import-like line survives', () => {
    const [m] = mergeRuleModules([rule('a', 'sqs', 'package cdk_preflight\n\nimport rego.v1\n\n_pf_a := "\timport x"\n')]);
    expect(m.content).toContain('_pf_a := "\timport x"');
  });

  test('every bundled rule body survives the merge', () => {
    const merged = mergeRuleModules(BUNDLED_RULES).map((m) => m.content).join('\n');
    for (const r of BUNDLED_RULES) expect(merged).toContain(`"${r.id}"`);
  });
});

describe('shared helpers', () => {
  const defines = (rego: string) => [...rego.matchAll(/^(?:default\s+)?(_pf_\w+)/gm)].map((m) => m[1]);
  const owner = new Map(BUNDLED_LIBS.flatMap((l) => defines(l.rego).map((n) => [n, l.name] as const)));

  // 足りないヘルパーがあると、そのルールは評価できない。どのモジュールでも、使う名前の定義が揃っていること
  test('every helper that a module or its helpers name is loaded', () => {
    for (const m of mergeRuleModules(BUNDLED_RULES)) {
      const loaded = withLibs([m]);
      const names = new Set(loaded.map((l) => l.name));
      const used = loaded.flatMap((l) => l.content.match(/_pf_\w+/g) ?? []);
      const missing = [...new Set(used)].filter((n) => owner.has(n) && !names.has(owner.get(n)!));
      expect([m.name, missing]).toEqual([m.name, []]);
      expect(loaded[loaded.length - 1]).toBe(m);
    }
  });

  test('helpers that nothing names are left out', () => {
    const [sqsRules] = mergeRuleModules(BUNDLED_RULES.filter((r) => r.service === 'sqs'));
    expect(withLibs([sqsRules]).length).toBeLessThan(BUNDLED_LIBS.length / 2);
  });
});

describe('fixed cost', () => {
  // 素直な CDK アプリ 1 スタックが吐くリソースタイプ。ルールパックの固定費はほぼ全部が
  // Rego のコンパイルで、コンパイル対象の本数にそのまま比例する（実測: 7 タイプに
  // 刈り込んだ 133 本で 1.3-1.6s、刈り込まず全 1918 本を載せると 12-15s）。
  const ORDINARY_APP_TYPES = new Set([
    'AWS::SQS::Queue',
    'AWS::IAM::Role',
    'AWS::IAM::Policy',
    'AWS::Lambda::Function',
    'AWS::Logs::LogGroup',
    'AWS::Logs::MetricFilter',
    'AWS::CloudWatch::Alarm',
  ]);

  // ルールは増え続ける前提のパックなので、壁時計ではなく「何本コンパイルするか」で縛る。
  // 刈り込みが壊れて全ルールが載るようになったら、ここが真っ先に落ちる。
  // 上限に当たったら、まず刈り込みが効いているかを疑うこと。上の 7 タイプにルールが
  // 正当に増えて当たったのなら、実測し直したうえで引き上げる。
  const MAX_SHARE = 0.15;

  test('an ordinary app compiles only a small share of the pack', () => {
    const kept = prune(BUNDLED_RULES, ORDINARY_APP_TYPES);
    // 0 本だとこのテストが素通りしてしまうので、刈り込みすぎの側も見る
    expect(kept.length).toBeGreaterThan(0);
    expect(kept.length / BUNDLED_RULES.length).toBeLessThan(MAX_SHARE);
  });

  // 観測モードが乗る CDK 組み込みプラグインは、コンストラクタでエンジンを作って free() しない。
  // App ごとに作り直すと同一プロセスでインスタンスが積み上がり、同じルールセットで 4 回
  // synth しただけで 36s -> 95s -> 131s -> 178s まで悪化する（実測 2026-09-13）。
  // ルールセットが違えば作り直すことは 'exclude removes a rule' が担保している。
  test('observe mode builds one plugin per rule set, not one per app', () => {
    expect(observePluginCached(BUNDLED_RULES)).toBe(observePluginCached(BUNDLED_RULES));
  });
});
