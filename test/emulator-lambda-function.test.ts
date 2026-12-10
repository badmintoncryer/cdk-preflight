// emulator-sweep の Lambda 関数マッパー（scripts/emulator/lambda-function.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  ACCOUNT_TOKEN, functionView, lambdaFunction, order, REGION_TOKEN, splitQualifier, Step, substitute, targetsOf, tok, toApiInput, zipFileName,
} from '../scripts/emulator/lambda-function';

const tpl = (resources: Record<string, unknown>) => ({ Resources: resources });
const ROLE = {
  Type: 'AWS::IAM::Role',
  Properties: {
    AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }] },
    Policies: [{ PolicyName: 'p', PolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 'sqs:*', Resource: '*' }] } }],
  },
};
const fn = (props: Record<string, unknown> = {}) => ({
  Type: 'AWS::Lambda::Function',
  Properties: { Role: { 'Fn::GetAtt': ['R', 'Arn'] }, Runtime: 'python3.12', Handler: 'index.handler', Code: { ZipFile: 'def handler(e, c):\n  return 0\n' }, ...props },
});
const byId = (steps: Step[]) => Object.fromEntries(steps.map((s) => [s.id, s]));

describe('emulator-sweep Lambda function mapper', () => {
  test('a function maps to CreateFunction; ZipFile is named like the CloudFormation handler, Tags become a map, side calls are split out', () => {
    const s = byId(toApiInput(tpl({
      R: ROLE,
      F: fn({
        Timeout: '30',
        MemorySize: 256,
        KmsKeyArn: { 'Fn::Sub': 'arn:${AWS::Partition}:kms:${AWS::Region}:${AWS::AccountId}:key/k' },
        Environment: { Variables: { A: 'b' } },
        Tags: [{ Key: 'k', Value: 'v' }],
        ReservedConcurrentExecutions: 5,
        RecursiveLoop: 'Allow',
        RuntimeManagementConfig: { UpdateRuntimeOn: 'Auto' },
      }),
    })));
    expect(s.R.kind).toBe('role');
    expect(s.F.input).toEqual({
      Role: tok('R', 'Arn'),
      Runtime: 'python3.12',
      Handler: 'index.handler',
      Timeout: 30,
      MemorySize: 256,
      KMSKeyArn: `arn:aws:kms:${REGION_TOKEN}:${ACCOUNT_TOKEN}:key/k`,
      Environment: { Variables: { A: 'b' } },
      Tags: { k: 'v' },
      Code: { ZipFile: { name: 'index.py', text: 'def handler(e, c):\n  return 0\n' } },
    });
    expect(s.F.extra).toEqual({ concurrency: { ReservedConcurrentExecutions: 5 }, recursion: { RecursiveLoop: 'Allow' }, runtime: { UpdateRuntimeOn: 'Auto' } });
    expect(s.F.generatedName).toBe(true);
    expect(zipFileName('nodejs22.x', 'x')).toBe('index.js');
    expect(() => zipFileName('java21', 'x')).toThrow(MapperError);
  });

  test('alias weights become the API map, url target becomes FunctionName, layer permission and ESM keep their fields', () => {
    const s = byId(toApiInput(tpl({
      R: ROLE,
      F: fn(),
      V: { Type: 'AWS::Lambda::Version', Properties: { FunctionName: { Ref: 'F' }, ProvisionedConcurrencyConfig: { ProvisionedConcurrentExecutions: 1 } } },
      A: {
        Type: 'AWS::Lambda::Alias',
        Properties: { FunctionName: { Ref: 'F' }, FunctionVersion: { 'Fn::GetAtt': ['V', 'Version'] }, Name: 'live', RoutingConfig: { AdditionalVersionWeights: [{ FunctionVersion: '2', FunctionWeight: 0.5 }] } },
      },
      U: { Type: 'AWS::Lambda::Url', Properties: { TargetFunctionArn: { 'Fn::GetAtt': ['F', 'Arn'] }, AuthType: 'NONE', Qualifier: 'live' }, DependsOn: 'A' },
      Q: { Type: 'AWS::SQS::Queue', Properties: { FifoQueue: true } },
      E: { Type: 'AWS::Lambda::EventSourceMapping', Properties: { FunctionName: { Ref: 'F' }, EventSourceArn: { 'Fn::GetAtt': ['Q', 'Arn'] }, BatchSize: '10', StartingPositionTimestamp: 1 } },
    })));
    expect(s.V.extra).toEqual({ provisioned: { ProvisionedConcurrentExecutions: 1 } });
    expect(s.A.input).toEqual({ FunctionName: tok('F', 'Ref'), FunctionVersion: tok('V', 'Version'), Name: 'live', RoutingConfig: { AdditionalVersionWeights: { 2: 0.5 } } });
    expect(s.U.input).toEqual({ FunctionName: tok('F', 'Arn'), AuthType: 'NONE', Qualifier: 'live' });
    expect(s.E.input).toEqual({ FunctionName: tok('F', 'Ref'), EventSourceArn: tok('Q', 'Arn'), BatchSize: 10, StartingPositionTimestamp: 1 });
    expect(s.Q.input).toEqual({ FifoQueue: true });
  });

  test('unknown fields, other resources, dynamic references and unmapped attributes are errors, never dropped', () => {
    expect(() => toApiInput(tpl({ R: ROLE, F: fn({ Foo: 1 }) }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ R: ROLE, F: fn({ TracingConfig: { Mode: 'Active', X: 1 } }) }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ R: ROLE, F: fn(), K: { Type: 'AWS::KMS::Key', Properties: {} } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ R: ROLE, F: fn({ Description: '{{resolve:ssm:/x}}' }) }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ R: ROLE, F: fn({ Description: { 'Fn::GetAtt': ['R', 'Foo'] } }) }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ R: ROLE, F: fn({ Runtime: 'java21' }) }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ R: ROLE }))).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { R: ROLE, F: fn() }, Outputs: {} })).toThrow(MapperError);
  });

  test('resources are sent in dependency order, Fn::Sub ${X.Attr} included', () => {
    const res = {
      R: ROLE,
      F: fn(),
      P: { Type: 'AWS::Lambda::Permission', Properties: { FunctionName: { 'Fn::Sub': '${F.Arn}' }, Action: 'lambda:InvokeFunction', Principal: 's3.amazonaws.com' } },
      A: { Type: 'AWS::Lambda::Alias', Properties: { FunctionName: { Ref: 'F' }, FunctionVersion: '$LATEST', Name: 'x' } },
    };
    expect(order(res)).toEqual(['R', 'F', 'A', 'P']);
    expect(byId(toApiInput(tpl(res))).P.input.FunctionName).toBe(tok('F', 'Arn'));
  });

  test('tokens are substituted with what the call made', () => {
    const made = { F: { Ref: 'fn', Arn: 'arn:aws:lambda:us-east-1:000000000000:function:fn' } };
    expect(substitute(`${tok('F', 'Arn')}:live`, '000000000000', 'us-east-1', made)).toBe('arn:aws:lambda:us-east-1:000000000000:function:fn:live');
    expect(substitute(`${ACCOUNT_TOKEN}/${REGION_TOKEN}`, '1', 'r', made)).toBe('1/r');
  });

  test('read-back views and qualifier splitting', () => {
    expect(functionView({ FunctionName: 'f', Code: {}, Tags: {}, Layers: ['arn:l:1'], ImageConfig: { Command: ['a'] }, Timeout: 3 }))
      .toEqual({ Layers: [{ Arn: 'arn:l:1' }], ImageConfigResponse: { ImageConfig: { Command: ['a'] } }, Timeout: 3 });
    expect(splitQualifier('f:live')).toEqual({ FunctionName: 'f', Qualifier: 'live' });
    expect(splitQualifier('arn:aws:lambda:us-east-1:000000000000:function:f:1')).toEqual({ FunctionName: 'arn:aws:lambda:us-east-1:000000000000:function:f', Qualifier: '1' });
    expect(splitQualifier('f')).toEqual({ FunctionName: 'f' });
  });

  test('mutants change the resource that differs between pass and fail', () => {
    const pass = tpl({ R: ROLE, F: fn({ Timeout: 3 }) });
    const fail = tpl({ R: ROLE, F: fn({ Timeout: 901 }) });
    expect(targetsOf(pass, fail)).toEqual(['F']);
    const ms = [...lambdaFunction.mutants('pf-lambda-timeout-max', pass, fail)];
    expect(ms[0][0]).toBe('base-pass');
    expect(ms.some(([k, t]) => k === 'value-Timeout' && t.Resources.F.Properties.Timeout === 1800)).toBe(true);
  });

  test('every fixture of a mapped family rule maps or fails with a MapperError', () => {
    const dir = path.join(__dirname, '..', 'rules', 'lambda');
    let mapped = 0;
    for (const id of fs.readdirSync(dir)) {
      for (const kind of ['pass', 'fail']) {
        const t = JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${kind}.template.json`), 'utf8'));
        try { lambdaFunction.toApiInput(t); mapped++; } catch (e) { expect(e).toBeInstanceOf(MapperError); }
      }
    }
    expect(mapped).toBeGreaterThan(150);
  });
});
