// emulator-sweep の EventBridge Pipes マッパー（scripts/emulator/pipes.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  EMULATOR_ACCOUNT, HELPERS, KEY_ARN_TOKEN, KEY_ID_TOKEN, literalSource, pipes, propsOf, streamToken, targetPipe, toApiInput, uniqueNames, withProps,
} from '../scripts/emulator/pipes';

const PIPE = 'AWS::Pipes::Pipe';
const A = EMULATOR_ACCOUNT;
const ROLE = { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [] } } };
const pipe = (props: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({
  Resources: {
    P1: { Type: PIPE, Properties: { RoleArn: { 'Fn::GetAtt': ['Role', 'Arn'] }, Source: { 'Fn::GetAtt': ['Q', 'Arn'] }, Target: 'arn:aws:sqs:us-east-1:000000000000:t', ...props } },
    Role: ROLE,
    Q: { Type: 'AWS::SQS::Queue' },
    ...extra,
  },
});

describe('emulator-sweep EventBridge Pipes mapper', () => {
  test('pipe fields keep their names, references resolve, a missing Name is generated, values are typed', () => {
    const input = toApiInput(pipe({
      Description: 'd',
      DesiredState: 'STOPPED',
      SourceParameters: { SqsQueueParameters: { BatchSize: '10', MaximumBatchingWindowInSeconds: 1 }, FilterCriteria: { Filters: [{ Pattern: '{"body":{"a":["b"]}}' }] } },
      TargetParameters: { InputTemplate: '{"v": <aws.pipes.pipe-name>}' },
      Tags: { k: 'v' },
    }));
    expect(input.pipes).toEqual([{
      logicalId: 'P1',
      input: {
        Name: 'cdkpf-P1',
        RoleArn: `arn:aws:iam::${A}:role/cdkpf-Role`,
        Source: `arn:aws:sqs:us-east-1:${A}:cdkpf-Q`,
        Target: 'arn:aws:sqs:us-east-1:000000000000:t',
        Description: 'd',
        DesiredState: 'STOPPED',
        SourceParameters: { SqsQueueParameters: { BatchSize: 10, MaximumBatchingWindowInSeconds: 1 }, FilterCriteria: { Filters: [{ Pattern: '{"body":{"a":["b"]}}' }] } },
        TargetParameters: { InputTemplate: '{"v": <aws.pipes.pipe-name>}' },
        Tags: { k: 'v' },
      },
    }]);
    expect(input.prereqs.map((p) => [p.logicalId, p.kind, p.name])).toEqual([['Q', 'queue', 'cdkpf-Q'], ['Role', 'role', 'cdkpf-Role']]);
  });

  test('ECS fields the API spells in lower case are renamed; the API spelling itself is an error', () => {
    const input = toApiInput(pipe({
      TargetParameters: {
        EcsTaskParameters: {
          TaskDefinitionArn: 'td',
          TaskCount: 1,
          NetworkConfiguration: { AwsvpcConfiguration: { Subnets: ['s'], AssignPublicIp: 'ENABLED' } },
          CapacityProviderStrategy: [{ CapacityProvider: 'FARGATE', Weight: 1 }],
          PlacementStrategy: [{ Type: 'random' }],
          Overrides: { EphemeralStorage: { SizeInGiB: 21 }, ContainerOverrides: [{ Name: 'c', Environment: [{ Name: 'k', Value: 'v' }] }] },
        },
      },
    }));
    expect(input.pipes[0].input.TargetParameters).toEqual({
      EcsTaskParameters: {
        TaskDefinitionArn: 'td',
        TaskCount: 1,
        NetworkConfiguration: { awsvpcConfiguration: { Subnets: ['s'], AssignPublicIp: 'ENABLED' } },
        CapacityProviderStrategy: [{ capacityProvider: 'FARGATE', weight: 1 }],
        PlacementStrategy: [{ type: 'random' }],
        Overrides: { EphemeralStorage: { sizeInGiB: 21 }, ContainerOverrides: [{ Name: 'c', Environment: [{ name: 'k', value: 'v' }] }] },
      },
    });
    expect(() => toApiInput(pipe({ TargetParameters: { EcsTaskParameters: { TaskDefinitionArn: 'td', NetworkConfiguration: { awsvpcConfiguration: { Subnets: ['s'] } } } } }))).toThrow(MapperError);
    expect(() => toApiInput(pipe({ TargetParameters: { EcsTaskParameters: { TaskDefinitionArn: 'td', PlacementStrategy: [{ type: 'random' }] } } }))).toThrow(MapperError);
  });

  test('a starting timestamp becomes a Date; streams, tables and keys become prerequisites and tokens', () => {
    const t = pipe({
      Source: { 'Fn::GetAtt': ['T', 'StreamArn'] },
      SourceParameters: { DynamoDBStreamParameters: { StartingPosition: 'LATEST' } },
      Target: { 'Fn::GetAtt': ['S', 'Arn'] },
      KmsKeyIdentifier: { Ref: 'K' },
    }, { T: HELPERS.CdkpfTable, S: HELPERS.CdkpfStream, K: HELPERS.CdkpfKey });
    const input = toApiInput(t);
    expect(input.pipes[0].input.Source).toBe(streamToken('T'));
    expect(input.pipes[0].input.Target).toBe(`arn:aws:kinesis:us-east-1:${A}:stream/cdkpf-S`);
    expect(input.pipes[0].input.KmsKeyIdentifier).toBe(KEY_ID_TOKEN);
    expect(toApiInput(pipe({ KmsKeyIdentifier: { 'Fn::GetAtt': ['K', 'Arn'] } }, { K: HELPERS.CdkpfKey })).pipes[0].input.KmsKeyIdentifier).toBe(KEY_ARN_TOKEN);
    expect((input.prereqs.find((p) => p.logicalId === 'T')!.table as any).StreamSpecification).toEqual({ StreamEnabled: true, StreamViewType: 'NEW_AND_OLD_IMAGES' });
    const ts = toApiInput(pipe({ SourceParameters: { KinesisStreamParameters: { StartingPosition: 'AT_TIMESTAMP', StartingPositionTimestamp: '2026-01-01T00:00:00Z' } } }));
    expect((ts.pipes[0].input.SourceParameters as any).KinesisStreamParameters.StartingPositionTimestamp).toEqual(new Date('2026-01-01T00:00:00Z'));
    expect(pipes.canonical(ts)).toMatchObject({ pipes: [{ input: { SourceParameters: { KinesisStreamParameters: { StartingPositionTimestamp: '2026-01-01T00:00:00Z' } } } }] });
  });

  test('stand-ins give shaped ARNs for resources the emulator does not look up', () => {
    const input = toApiInput(pipe({
      Target: { 'Fn::GetAtt': ['F', 'Arn'] },
      Enrichment: { Ref: 'SM' },
      LogConfiguration: { Level: 'INFO', CloudwatchLogsLogDestination: { LogGroupArn: { 'Fn::GetAtt': ['LG', 'Arn'] } } },
    }, {
      F: { Type: 'AWS::Lambda::Function', Properties: { FunctionName: 'fn' } },
      SM: { Type: 'AWS::StepFunctions::StateMachine', Properties: {} },
      LG: { Type: 'AWS::Logs::LogGroup', Properties: { LogGroupName: '/x' } },
    }));
    expect(input.pipes[0].input).toMatchObject({
      Target: `arn:aws:lambda:us-east-1:${A}:function:fn`,
      Enrichment: `arn:aws:states:us-east-1:${A}:stateMachine:cdkpf-SM`,
      LogConfiguration: { Level: 'INFO', CloudwatchLogsLogDestination: { LogGroupArn: `arn:aws:logs:us-east-1:${A}:log-group:/x:*` } },
    });
  });

  test('queue, stream and table names get a per-call suffix everywhere they appear', () => {
    const t = pipe({ Target: { 'Fn::GetAtt': ['S', 'Arn'] } }, {
      S: HELPERS.CdkpfStream,
      Role: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: {}, Policies: [{ PolicyName: 'p', PolicyDocument: { Statement: [{ Resource: { 'Fn::GetAtt': ['Q', 'Arn'] } }] } }] } },
    });
    const u = uniqueNames(toApiInput(t), 'abc');
    expect(u.pipes[0].input.Source).toBe(`arn:aws:sqs:us-east-1:${A}:cdkpf-Q-abc`);
    expect(u.pipes[0].input.Target).toBe(`arn:aws:kinesis:us-east-1:${A}:stream/cdkpf-S-abc`);
    expect(u.prereqs.find((p) => p.kind === 'role')!.policies![0].document).toContain('cdkpf-Q-abc');
    expect(u.pipes[0].input.Name).toBe('cdkpf-P1');
  });

  test('literal source ARNs of the emulator account are account state', () => {
    expect(literalSource(`arn:aws:sqs:us-west-2:${A}:Q`)).toEqual({ service: 'sqs', region: 'us-west-2', name: 'Q' });
    expect(literalSource(`arn:aws:kinesis:us-east-1:${A}:stream/S`)).toEqual({ service: 'kinesis', region: 'us-east-1', name: 'S' });
    expect(literalSource('arn:aws:sqs:us-east-1:111111111111:q')).toBeUndefined();
    expect(literalSource(`arn:aws:dynamodb:us-east-1:${A}:table/T/stream/x`)).toBeUndefined();
  });

  test('unknown fields, read-only fields, unmapped intrinsics and resource types are errors, never dropped', () => {
    expect(() => toApiInput(pipe({ Foo: 1 }))).toThrow(MapperError);
    expect(() => toApiInput(pipe({ Arn: 'x' }))).toThrow(MapperError);
    expect(() => toApiInput(pipe({ SourceParameters: { SqsQueueParameters: { Bogus: 1 } } }))).toThrow(MapperError);
    expect(() => toApiInput(pipe({ SourceParameters: { SqsQueueParameters: { BatchSize: 1.5 } } }))).not.toThrow();
    expect(() => toApiInput(pipe({ SourceParameters: { SqsQueueParameters: { BatchSize: 'x' } } }))).toThrow(MapperError);
    expect(() => toApiInput(pipe({ SourceParameters: { KinesisStreamParameters: { StartingPositionTimestamp: 'yesterday' } } }))).toThrow(MapperError);
    expect(() => toApiInput(pipe({ Target: { 'Fn::ImportValue': 'x' } }))).toThrow(MapperError);
    expect(() => toApiInput(pipe({ Target: { Ref: 'Nope' } }))).toThrow(MapperError);
    expect(() => toApiInput(pipe({}, { X: { Type: 'AWS::EC2::VPC', Properties: {} } }))).toThrow(MapperError);
    expect(() => toApiInput(pipe({}, { Q: { Type: 'AWS::SQS::Queue', Properties: { RedrivePolicy: {} } } }))).toThrow(MapperError);
    expect(() => toApiInput(pipe({}, { C: { Type: 'AWS::SQS::Queue', Condition: 'X' } }))).toThrow(MapperError);
  });

  test('withProps adds the helpers a mutant references and drops unused ones', () => {
    const base = pipe({});
    const t = withProps(base, { ...propsOf(base), RoleArn: { 'Fn::GetAtt': ['CdkpfRole', 'Arn'] }, Source: { 'Fn::GetAtt': ['CdkpfStream', 'Arn'] } });
    expect(Object.keys(t.Resources).sort()).toEqual(['CdkpfRole', 'CdkpfStream', 'P1', 'Q', 'Role']);
    const back = withProps(t, propsOf(base));
    expect(Object.keys(back.Resources).sort()).toEqual(['P1', 'Q', 'Role']);
    expect(targetPipe(base)).toBe('P1');
  });

  test('every committed Pipes pass and fail template maps, and the mutants stay mappable', () => {
    const root = path.join(__dirname, '..', 'rules', 'pipes');
    const ids = fs.readdirSync(root).filter((d) => fs.existsSync(path.join(root, d, 'templates')));
    expect(pipes.selectRules(ids)).toEqual(ids.sort());
    for (const id of ids) {
      const dir = path.join(root, id, 'templates');
      const pass = JSON.parse(fs.readFileSync(path.join(dir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(dir, 'fail.template.json'), 'utf8'));
      for (const f of fs.readdirSync(dir)) expect(() => toApiInput(JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')))).not.toThrow();
      let n = 0;
      for (const [kind, m] of pipes.mutants(id, pass, fail)) {
        n++;
        try {
          toApiInput(m);
        } catch (e) {
          if (!(e instanceof MapperError)) throw e;
          throw new Error(`${id} ${kind}: ${(e as Error).message}`);
        }
      }
      expect(n).toBeGreaterThan(20);
    }
  });
});
