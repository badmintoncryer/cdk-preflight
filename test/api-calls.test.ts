import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  App, CfnCondition, CfnParameter, Fn, NestedStack, Stack, Stage, Token, aws_dynamodb as ddb, aws_s3 as s3, custom_resources as cr,
} from 'aws-cdk-lib';
import { Preflight, type PreflightOptions } from '../src';
import { API_CALL_INVALID_RULE as INVALID, API_CALL_SUSPECT_RULE as SUSPECT, checkApiCalls } from '../src/private/api-calls';

const policy = cr.AwsCustomResourcePolicy.fromSdkCalls({ resources: ['*'] });
const physicalResourceId = cr.PhysicalResourceId.of('x');
const call = (service: string, action: string, parameters: any, more: Partial<cr.AwsSdkCall> = {}): cr.AwsSdkCall => (
  { service, action, parameters, physicalResourceId, ...more });
const custom = (scope: Stack, onUpdate: cr.AwsSdkCall, id = 'Call') => new cr.AwsCustomResource(scope, id, { policy, onUpdate, installLatestAwsSdk: false });
const PUT = { Name: '/a', Value: 'v', Type: 'String' };

function app() {
  return new App({ outdir: fs.mkdtempSync(path.join(os.tmpdir(), 'pf-calls-')), analyticsReporting: false });
}
/** 検査だけを直接呼ぶ。[rule, severity, 説明] */
function check(build: (stack: Stack) => void, exclude: string[] = []) {
  const a = app();
  const stack = new Stack(a, 'S');
  build(stack);
  const file = path.join(a.synth().directory, stack.templateFile);
  return checkApiCalls(JSON.parse(fs.readFileSync(file, 'utf8')), file, exclude).map((v) => [v.ruleName, v.severity, v.description]);
}

describe('the limits of the API', () => {
  test('a good call says nothing, whatever name the service is written with', () => {
    for (const service of ['SSM', 'ssm', '@aws-sdk/client-ssm']) {
      expect(check((s) => custom(s, call(service, 'putParameter', { ...PUT, Description: 'a'.repeat(1024) })))).toEqual([]);
    }
    expect(check((s) => custom(s, call('ssm', 'PutParameterCommand', PUT)))).toEqual([]);
    expect(check((s) => custom(s, call('CloudWatchLogs', 'putRetentionPolicy', { logGroupName: 'a', retentionInDays: 7 })))).toEqual([]);
    expect(check((s) => custom(s, call('CognitoIdentityServiceProvider', 'listUserPools', { MaxResults: 1 })))).toEqual([]);
  });

  // 2026-12-29 に us-east-1 でデプロイが落ちたもの
  test.each([
    ['a missing parameter', { ...PUT, Value: undefined }, 'needs Value'],
    ['a text that is too long', { ...PUT, Description: 'a'.repeat(1025) }, 'Description has 1025 characters, and the API takes 0 to 1024'],
    ['a map for a list', { ...PUT, Tags: { a: 'b' } }, 'Tags takes a list, not {"a":"b"}'],
  ])('%s is an error', (_name, parameters, message) => {
    expect(check((s) => custom(s, call('SSM', 'putParameter', parameters)))).toEqual([
      [INVALID, 'error', `ssm PutParameter: ${message}. The call runs when the resource is created.`],
    ]);
  });

  test('numbers, patterns and places deep in the input', () => {
    const [[, , a], [, , b]] = check((s) => custom(s, call('SSM', 'putParameter', { ...PUT, KeyId: '<key here>', Tags: [{ Key: '', Value: 'v' }] })));
    expect(a).toContain('KeyId is "<key here>", which does not match');
    expect(b).toContain('Tags[0].Key has 0 characters, and the API takes 1 to 128');
    expect(check((s) => custom(s, call('CognitoIdentityServiceProvider', 'listUserPools', { MaxResults: 61 })))[0][2]).toContain('MaxResults is 61');
  });

  test('a pattern for a part of the value takes the rest as well', () => {
    const sms = (SmsVerificationMessage: string) => (s: Stack) => custom(
      s, call('CognitoIdentityServiceProvider', 'createUserPool', { PoolName: 'p', SmsVerificationMessage }));
    expect(check(sms('Your code is {####}.'))).toEqual([]);
    expect(check(sms('Your code'))[0][0]).toBe(INVALID);
    // API の定義の方が間違っているもの（aws-preflight-rules の model/api-wrong.yaml）
    expect(check((s) => custom(s, call('CognitoIdentityServiceProvider', 'createUserPoolDomain', { UserPoolId: 'us-east-1_a', Domain: 'auth.example.com' })))).toEqual([]);
  });

  test.each([
    ['a service', 'ParameterStore', 'putParameter', PUT, 'The AWS SDK may have no service parameterstore'],
    ['an API', 'SSM', 'putParam', PUT, 'ssm has no API putParam'],
    ['a parameter', 'SSM', 'putParameter', { ...PUT, description: 'x' }, 'has no parameter description; it is written Description, and the SDK drops it'],
    ['a value', 'SSM', 'putParameter', { ...PUT, Type: 'string' }, 'Type is "string"; it is written String'],
  ])('an unknown name of %s is a warning, because AWS may have added it', (_name, service, action, parameters, message) => {
    const found = check((s) => custom(s, call(service, action, parameters)));
    expect(found.map((f) => f.slice(0, 2))).toEqual([[SUSPECT, 'warning']]);
    expect(found[0][2]).toContain(message);
  });

  test('a value that the template does not settle is left alone', () => {
    expect(check((s) => {
      const bucket = new s3.Bucket(s, 'B');
      const number = new CfnParameter(s, 'N', { type: 'Number' });
      custom(s, call('SSM', 'putParameter', {
        ...PUT, Name: bucket.bucketName, KeyId: `<${bucket.bucketName}>`, Policies: new cr.PhysicalResourceIdReference(), Overwrite: Token.asAny(number.value),
      }));
      custom(s, call('CognitoIdentityServiceProvider', 'listUserPools', { MaxResults: number.valueAsNumber }), 'Number');
    })).toEqual([]);
  });

  test('a call that ignores errors and a call on delete do not stop the deployment', () => {
    const bad = { ...PUT, Value: undefined };
    expect(check((s) => custom(s, call('SSM', 'putParameter', bad, { ignoreErrorCodesMatching: '.*' }))).map((f) => f[1])).toEqual(['warning']);
    const [[, severity, text]] = check((s) => new cr.AwsCustomResource(s, 'C', { policy, onDelete: call('SSM', 'deleteParameter', {}) }));
    expect(severity).toBe('warning');
    expect(text).toContain('needs Name. The call runs when the resource is deleted.');
  });
});

/** Preflight.apply したアプリの報告。[plugin, rule, severity, コンストラクトのパス, 場所] */
function report(build: (a: App) => void, options: PreflightOptions = {}) {
  const a = app();
  Preflight.apply(a, options);
  build(a);
  const silent = [jest.spyOn(console, 'error').mockImplementation(), jest.spyOn(process.stderr, 'write').mockImplementation(() => true)];
  let threw = false;
  try {
    a.synth();
  } catch {
    threw = true;
  } finally {
    silent.forEach((s) => s.mockRestore());
    process.exitCode = undefined;
  }
  const file = path.join(a.outdir, 'validation-report.json');
  const { pluginReports } = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : { pluginReports: [] };
  const ours = pluginReports.filter((r: any) => r.pluginName.startsWith('cdk-preflight'));
  return {
    threw,
    found: ours.flatMap((r: any) => (r.violations ?? []).map(({ ruleName, severity, violatingConstructs: [c] }: any) => [
      r.pluginName, ruleName, severity, c.constructPath, c.cloudFormationResource?.propertyPaths?.[0],
    ])),
  };
}
const bad = call('SSM', 'putParameter', { Name: '/a' });

describe('Preflight.apply', () => {
  test('enforce stops synth, also in a stage and in a nested stack', () => {
    const { threw, found } = report((a) => {
      custom(new Stack(new Stage(a, 'Prod'), 'S'), bad);
      custom(new NestedStack(new Stack(a, 'Outer'), 'Inner') as Stack, bad);
    });
    expect(threw).toBe(true);
    expect(found.map((f: string[]) => f.slice(0, 2))).toEqual([['cdk-preflight', INVALID], ['cdk-preflight', INVALID]]);
  });

  test('enforce: false only warns, and exclude takes the ids', () => {
    const build = (a: App) => void custom(new Stack(a, 'S'), bad);
    const { threw, found } = report(build, { enforce: false });
    expect(threw).toBe(false);
    expect(found.map((f: string[]) => f.slice(0, 3))).toEqual([['cdk-preflight-api-calls', INVALID, 'warning']]);
    expect(report(build, { exclude: [INVALID, SUSPECT] })).toEqual({ threw: false, found: [] });
  });

  test('a resource that is never made is not checked', () => {
    expect(report((a) => {
      const s = new Stack(a, 'S');
      const off = new CfnCondition(s, 'Off', { expression: Fn.conditionEquals('a', 'b') });
      const c = custom(s, bad);
      (c.node.findChild('Resource').node.defaultChild as any).cfnOptions.condition = off;
    }).threw).toBe(false);
  });

  // bench 2026-12-29 us-east-1: "One or more parameter values were invalid: Missing the key sk in the item"
  test('a rule about a type that CloudFormation does not have reads the call, together with the rest of the stack', () => {
    const item = (Item: object, options?: PreflightOptions, open = false) => report((a) => {
      const s = new Stack(a, 'S');
      const table = new ddb.Table(s, 'T', {
        partitionKey: { name: 'pk', type: ddb.AttributeType.STRING }, sortKey: { name: 'sk', type: ddb.AttributeType.STRING },
      });
      const c = custom(s, call('DynamoDB', 'putItem', { TableName: table.tableName, Item }));
      if (open) {
        const on = new CfnCondition(s, 'On', { expression: Fn.conditionEquals(new CfnParameter(s, 'P').valueAsString, 'x') });
        (c.node.findChild('Resource').node.defaultChild as any).cfnOptions.condition = on;
      }
    }, options);
    const { threw, found } = item({ pk: { S: 'x' } });
    expect(threw).toBe(true);
    expect(found).toEqual([['cdk-preflight', 'pf-dynamodb-item-key-schema', 'error', 'S/Call/Resource/Default', 'Properties.Create']]);
    expect(item({ pk: { S: 'x' }, sk: { S: 'y' } })).toEqual({ threw: false, found: [] });
    expect(item({ pk: { S: 'x' } }, { exclude: ['pf-dynamodb-item-key-schema'] }).threw).toBe(false);
    // 既定値では決まらない Condition が付いていても、作られるときは必ず落ちる
    expect(item({ pk: { S: 'x' } }, {}, true)).toEqual({ threw, found });
  });
});
