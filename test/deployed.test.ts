import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { App, Stack, aws_ec2 as ec2 } from 'aws-cdk-lib';
import { canonical, DEPLOYED_SKIPPED_RULE, type DeployedFacts, referencedIds, REPORT_URL, sameAsDeployed } from '../src/private/deployed';
import { PreflightEnforcePlugin } from '../src/private/enforce';
import { flushQuotaCache, type QuotaRequest } from '../src/private/quota';
import { BUNDLED_RULES } from '../src/rules.generated';

const ACCOUNT = '123456789012';
const RULE = 'pf-ec2-sg-port-range';
const sgRule = BUNDLED_RULES.find((r) => r.id === RULE)!;

function badSg(stack: Stack, port = 99999): void {
  const vpc = new ec2.CfnVPC(stack, 'Vpc', { cidrBlock: '10.0.0.0/16' });
  new ec2.CfnSecurityGroup(stack, 'SG', {
    groupDescription: 'cdk-preflight deployed test',
    vpcId: vpc.ref,
    securityGroupIngress: [{ ipProtocol: 'tcp', fromPort: port, toPort: port, cidrIp: '10.0.0.0/8' }],
  });
}

/** スタック S を合成して、そのテンプレートと検証の context を返す。 */
function synth(build: (s: Stack) => void) {
  const app = new App({ outdir: fs.mkdtempSync(path.join(os.tmpdir(), 'pf-deployed-')) });
  build(new Stack(app, 'S', { env: { account: ACCOUNT, region: 'us-east-1' } }));
  const asm = app.synth({ validateOnSynthesis: false } as any);
  const st = asm.getStackByName('S');
  return {
    template: JSON.parse(fs.readFileSync(st.templateFullPath, 'utf8')),
    context: {
      stackTemplates: [{ stackConstructPath: 'S', templatePath: st.templateFullPath, accountId: ACCOUNT, region: 'us-east-1' }],
    } as any,
  };
}

function validate(build: (s: Stack) => void, deployed: (local: any) => Partial<DeployedFacts> | Error) {
  const { template, context } = synth(build);
  const calls: QuotaRequest[] = [];
  const fetch = (req: QuotaRequest): DeployedFacts => {
    calls.push(req);
    const d = deployed(template);
    if (d instanceof Error) throw d;
    return { region: 'us-east-1', callerAccount: ACCOUNT, templates: { S: null }, statuses: {}, ...d };
  };
  const plugin = new PreflightEnforcePlugin([sgRule], false, undefined, { ttlMs: 0, fetch });
  const report = plugin.validate(context);
  flushQuotaCache();
  return {
    report,
    calls, // SG のルールは FromPort と ToPort で 2 件立つので、ルール × severity で畳む
    found: [...new Set(report.violations.map((v) => `${v.ruleName}:${v.severity}`))],
  };
}

const asDeployed = (status = 'UPDATE_COMPLETE') => (local: any) => ({ templates: { S: local }, statuses: { S: status } });

test('a finding on a resource deployed with the same properties is reported as a warning', () => {
  const { report, calls } = validate(badSg, asDeployed());
  expect(report.success).toBe(true);
  const v = report.violations.find((x) => x.ruleName === RULE)!;
  expect(v.severity).toBe('warning');
  expect(v.description).toContain('S/SG is already deployed in 123456789012/us-east-1');
  expect(v.description).toContain(REPORT_URL);
  expect(calls).toEqual([{ region: 'us-east-1', stackNames: ['S'], onlyTemplates: true }]);
});

test.each(['CREATE_COMPLETE', 'IMPORT_COMPLETE'])('%s counts as deployed', (status) => {
  expect(validate(badSg, asDeployed(status)).found).toEqual([`${RULE}:warning`]);
});

test.each(['ROLLBACK_COMPLETE', 'UPDATE_ROLLBACK_COMPLETE', 'UPDATE_IN_PROGRESS', 'CREATE_FAILED'])(
  'a stack in %s proves nothing: the finding still fails synth', (status) => {
    expect(validate(badSg, asDeployed(status)).found).toEqual([`${RULE}:error`]);
  });

test('a stack that does not exist yet leaves the finding an error without a warning', () => {
  const { report, found } = validate(badSg, () => ({}));
  expect(report.success).toBe(false);
  expect(found).toEqual([`${RULE}:error`]);
});

test('a different value in the deployed stack leaves the finding an error', () => {
  const { found } = validate(badSg, (local) => {
    const old = JSON.parse(JSON.stringify(local));
    old.Resources.SG.Properties.SecurityGroupIngress[0].FromPort = 443;
    old.Resources.SG.Properties.SecurityGroupIngress[0].ToPort = 443;
    return { templates: { S: old }, statuses: { S: 'UPDATE_COMPLETE' } };
  });
  expect(found).toEqual([`${RULE}:error`]);
});

test('a changed resource the flagged one references leaves the finding an error', () => {
  const { found } = validate(badSg, (local) => {
    const old = JSON.parse(JSON.stringify(local));
    old.Resources.Vpc.Properties.CidrBlock = '10.1.0.0/16';
    return { templates: { S: old }, statuses: { S: 'UPDATE_COMPLETE' } };
  });
  expect(found).toEqual([`${RULE}:error`]);
});

test('credentials for another account prove nothing about this one', () => {
  const { found } = validate(badSg, (local) => ({ ...asDeployed()(local), callerAccount: '210987654321' }));
  expect(found).toEqual([`${RULE}:error`]);
});

test('when AWS cannot be asked, the finding stays an error and a warning says why', () => {
  const { report, found } = validate(badSg, () => new Error('no credentials'));
  expect(report.success).toBe(false);
  expect(found).toEqual([`${RULE}:error`, `${DEPLOYED_SKIPPED_RULE}:warning`]);
  expect(report.violations.find((v) => v.ruleName === DEPLOYED_SKIPPED_RULE)!.description).toContain('no credentials');
});

test('without findings, AWS is not asked', () => {
  const { calls, found } = validate((s) => badSg(s, 443), asDeployed());
  expect(found).toEqual([]);
  expect(calls).toEqual([]);
});

describe('sameAsDeployed', () => {
  const tpl = (over: any = {}) => ({
    Resources: {
      A: { Type: 'X::A', Properties: { B: { Ref: 'B' }, N: 1 }, Metadata: { 'aws:cdk:path': 'S/A' } },
      B: { Type: 'X::B', Properties: { V: 1 } },
      C: { Type: 'X::C', Properties: { V: 1 } },
      ...over,
    },
  });
  test('ignores Metadata and unrelated resources', () => {
    expect(sameAsDeployed(tpl(), tpl({ A: { ...tpl().Resources.A, Metadata: {} }, C: { Type: 'X::C', Properties: { V: 2 } } }), 'A')).toBe(true);
  });
  test('compares the type, the properties and the referenced resources', () => {
    expect(sameAsDeployed(tpl(), tpl({ A: { ...tpl().Resources.A, Type: 'X::Other' } }), 'A')).toBe(false);
    expect(sameAsDeployed(tpl(), tpl({ A: { ...tpl().Resources.A, Properties: { B: { Ref: 'B' }, N: 2 } } }), 'A')).toBe(false);
    expect(sameAsDeployed(tpl(), tpl({ B: { Type: 'X::B', Properties: { V: 2 } } }), 'A')).toBe(false);
    expect(sameAsDeployed(tpl(), { Resources: {} }, 'A')).toBe(false);
  });
});

test('referencedIds follows Ref, Fn::GetAtt, Fn::Sub and DependsOn', () => {
  expect(referencedIds({
    Properties: { a: { Ref: 'A' }, b: { 'Fn::GetAtt': ['B', 'Arn'] }, c: { 'Fn::GetAtt': 'C.Arn' }, d: { 'Fn::Sub': '${D}-${E.Arn}-${AWS::Region}' } },
    DependsOn: ['F'],
  }).sort()).toEqual(['A', 'B', 'C', 'D', 'E', 'F']);
});

test('canonical ignores key order', () => {
  expect(canonical({ a: 1, b: [{ d: 1, c: 2 }] })).toBe(canonical({ b: [{ c: 2, d: 1 }], a: 1 }));
});
