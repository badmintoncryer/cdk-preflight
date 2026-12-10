// emulator-sweep の Step Functions ステートマシン マッパー（scripts/emulator/sfn-statemachine.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import { generatedName, keyToken, replaceTokens, sfnStateMachine, toApiInput } from '../scripts/emulator/sfn-statemachine';

const SM = 'AWS::StepFunctions::StateMachine';
const ROLE = {
  Type: 'AWS::IAM::Role',
  Properties: {
    AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'states.amazonaws.com' }, Action: 'sts:AssumeRole' }] },
  },
};
const ASL = { StartAt: 'A', States: { A: { Type: 'Pass', End: true } } };
const tpl = (props: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({
  Resources: { Role: ROLE, SM: { Type: SM, Properties: { RoleArn: { 'Fn::GetAtt': ['Role', 'Arn'] }, ...props } }, ...extra },
});

describe('emulator-sweep Step Functions state machine mapper', () => {
  test('state machine fields map to CreateStateMachine, the name is generated when omitted', () => {
    const t = tpl({
      DefinitionString: JSON.stringify(ASL),
      StateMachineType: 'EXPRESS',
      TracingConfiguration: { Enabled: 'true' },
      Tags: [{ Key: 'k', Value: 'v' }],
      LoggingConfiguration: { Level: 'ALL', IncludeExecutionData: true, Destinations: [{ CloudWatchLogsLogGroup: { LogGroupArn: { 'Fn::GetAtt': ['Logs', 'Arn'] } } }] },
    }, { Logs: { Type: 'AWS::Logs::LogGroup', Properties: { RetentionInDays: 1 } } });
    const input = toApiInput(t);
    expect(input.StateMachines).toEqual([{
      logicalId: 'SM',
      input: {
        name: generatedName('SM'),
        definition: JSON.stringify(ASL),
        roleArn: 'arn:aws:iam::000000000000:role/cdkpf-Role',
        type: 'EXPRESS',
        tracingConfiguration: { enabled: true },
        tags: [{ key: 'k', value: 'v' }],
        loggingConfiguration: {
          level: 'ALL',
          includeExecutionData: true,
          destinations: [{ cloudWatchLogsLogGroup: { logGroupArn: 'arn:aws:logs:us-east-1:000000000000:log-group:cdkpf-Logs:*' } }],
        },
      },
    }]);
    expect(input.Prerequisites?.Logs).toEqual({ kind: 'logGroup', name: 'cdkpf-Logs', retentionInDays: 1 });
    expect((toApiInput(tpl({ DefinitionString: '{}', StateMachineName: 'n' })).StateMachines[0].input as any).name).toBe('n');
  });

  test('Definition objects are serialized, substitutions are applied, both forms or unknown fields are errors', () => {
    expect(toApiInput(tpl({ Definition: ASL })).StateMachines[0].input.definition).toBe(JSON.stringify(ASL));
    const sub = toApiInput(tpl({ DefinitionString: '{"StartAt":"${s}","X":${n}}', DefinitionSubstitutions: { s: 'A', n: 3 } }));
    expect(sub.StateMachines[0].input.definition).toBe('{"StartAt":"A","X":3}');
    expect('definition' in toApiInput(tpl({})).StateMachines[0].input).toBe(false);
    expect(() => toApiInput(tpl({ Definition: ASL, DefinitionString: '{}' }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ DefinitionS3Location: { Bucket: 'b', Key: 'k' } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ DefinitionString: '{}', Foo: 1 }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ DefinitionString: '{}' }, { Q: { Type: 'AWS::SQS::Queue', Properties: {} } }))).toThrow(MapperError);
  });

  test('KMS keys become tokens, activities map to CreateActivity', () => {
    const t = tpl({
      DefinitionString: '{}',
      EncryptionConfiguration: { Type: 'CUSTOMER_MANAGED_KMS_KEY', KmsKeyId: { 'Fn::GetAtt': ['Key', 'Arn'] }, KmsDataKeyReusePeriodSeconds: '60' },
    }, {
      Key: { Type: 'AWS::KMS::Key', Properties: { PendingWindowInDays: 7, KeyPolicy: { Statement: [{ Principal: { AWS: { 'Fn::Sub': 'arn:${AWS::Partition}:iam::${AWS::AccountId}:root' } } }] } } },
      Act: { Type: 'AWS::StepFunctions::Activity', Properties: { Name: 'a', EncryptionConfiguration: { Type: 'AWS_OWNED_KEY' } } },
    });
    const input = toApiInput(t);
    const enc = input.StateMachines[0].input.encryptionConfiguration as any;
    expect(enc).toEqual({ type: 'CUSTOMER_MANAGED_KMS_KEY', kmsKeyId: `arn:aws:kms:us-east-1:000000000000:key/${keyToken('Key')}`, kmsDataKeyReusePeriodSeconds: 60 });
    expect(replaceTokens(enc, { [keyToken('Key')]: 'k-1' }).kmsKeyId).toBe('arn:aws:kms:us-east-1:000000000000:key/k-1');
    expect((input.Prerequisites?.Key as any).input.Policy).toContain('arn:aws:iam::000000000000:root');
    expect(input.Activities).toEqual([{ logicalId: 'Act', input: { name: 'a', encryptionConfiguration: { type: 'AWS_OWNED_KEY' } } }]);
  });

  test('templates of every target rule map, and mutants reach the ASL, the properties and the branch templates', () => {
    const dir = path.join(__dirname, '..', 'rules', 'stepfunctions');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-sfn-'));
    expect(ids.length).toBeGreaterThanOrEqual(20);
    expect(sfnStateMachine.selectRules(ids)).toEqual([...ids].sort());
    const kinds = new Set<string>();
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => toApiInput(read(k))).not.toThrow();
      for (const [kind, t] of sfnStateMachine.mutants(id, read('pass'), read('fail'))) {
        kinds.add(kind.startsWith('base-fail.') ? 'base-fail.*' : kind);
        expect(() => toApiInput(t)).not.toThrow();
      }
    }
    for (const k of ['base-fail.*', 'omission', 'state-type', 'field-added', 'path', 'number', 'logging', 'encryption', 'state-machine-name', 'activity-name']) {
      expect(kinds).toContain(k);
    }
  });
});
