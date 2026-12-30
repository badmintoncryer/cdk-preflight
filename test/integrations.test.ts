import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  App, CfnParameter, Duration, Stack, Stage, aws_ecs as ecs, aws_ec2 as ec2, aws_s3 as s3, aws_scheduler as scheduler,
  aws_scheduler_targets as targets, aws_sqs as sqs, aws_stepfunctions as sfn, aws_stepfunctions_tasks as tasks,
} from 'aws-cdk-lib';
import { Preflight, type PreflightOptions } from '../src';
import { API_CALL_INVALID_RULE as INVALID, API_CALL_SUSPECT_RULE as SUSPECT } from '../src/private/api-calls';
import { checkIntegrations, javaName } from '../src/private/integrations';

const app = () => new App({ outdir: fs.mkdtempSync(path.join(os.tmpdir(), 'pf-integrations-')), analyticsReporting: false });
/** 検査だけを直接呼ぶ。[rule, severity, 説明] */
function check(build: (stack: Stack) => void, stage = false) {
  const a = app();
  const stack = new Stack(stage ? new Stage(a, 'Prod') : a, 'S');
  build(stack);
  a.synth();
  const file = path.join(stage ? path.join(a.outdir, 'assembly-Prod') : a.outdir, stack.templateFile);
  return checkIntegrations(JSON.parse(fs.readFileSync(file, 'utf8')), file).map((v) => [v.ruleName, v.severity, v.description]);
}
const machine = (s: Stack, definition: object | string) => new sfn.CfnStateMachine(s, 'M', {
  roleArn: 'arn:aws:iam::111122223333:role/x', ...(typeof definition === 'string' ? { definitionString: definition } : { definition }),
});
const PUT = { Name: '/a', Value: 'v', Type: 'String' };
const SSM = 'arn:aws:states:::aws-sdk:ssm:putParameter';
const one = (Resource: string, Parameters: object) => ({ StartAt: 'A', States: { A: { Type: 'Task', Resource, Parameters, End: true } } });
const say = (Resource: string, Parameters: object) => check((s) => void machine(s, JSON.stringify(one(Resource, Parameters))));

const REFUSED = 'AWS turns the state machine down when it is deployed.';
const LATE = 'The state machine is created, and the call fails when it runs.';

describe('Step Functions', () => {
  // bench 2026-12-30 us-east-1: どれも ValidateStateMachineDefinition が通し、putParameter は TestState でも通った
  test.each([
    ['an SDK call', SSM, { ...PUT, Overwrite: true }],
    ['an object for a text', SSM, { ...PUT, Value: { a: 1 } }],
    ['text for true', SSM, { ...PUT, Overwrite: 'true' }],
    ['values that are known when it runs', SSM, { 'Name.$': '$.name', 'Value.$': 'States.Format(\'{}\', $.v)', 'Type': 'String' }],
    ['names as the SDK for Java writes them', 'arn:aws:states:::aws-sdk:rds:deleteDBCluster', { DbClusterIdentifier: 'a', SkipFinalSnapshot: true }],
    ['a service with another name', 'arn:aws:states:::aws-sdk:config:deleteConfigRule', { ConfigRuleName: 'a' }],
    ['a call that waits', 'arn:aws:states:::aws-sdk:ssm:putParameter.waitForTaskToken', { ...PUT, 'Value.$': '$$.Task.Token' }],
    ['no input', 'arn:aws:states:::aws-sdk:sts:getCallerIdentity', {}],
    ['an integration of its own', 'arn:aws:states:::ecs:runTask.sync', { Cluster: 'a', TaskDefinition: 'b', NetworkConfiguration: { AwsvpcConfiguration: { Subnets: ['s'] } } }],
    ['short DynamoDB values', 'arn:aws:states:::dynamodb:updateItem', {
      TableName: 'abc', Key: { pk: { S: 'a' } }, UpdateExpression: 'SET a = :a', ExpressionAttributeValues: { ':a': { L: ['x'] } },
    }],
    ['a lambda payload', 'arn:aws:states:::lambda:invoke', { FunctionName: 'f', Payload: { any: ['thing'] } }],
    ['an integration that is not in the table', 'arn:aws:states:::eks:call', { Anything: 1 }],
    ['a function', 'arn:aws:lambda:us-east-1:111122223333:function:f', { anything: 1 }],
  ])('%s says nothing', (_name, resource, parameters) => expect(say(resource, parameters)).toEqual([]));

  // bench 2026-12-30 us-east-1: どれも ValidateStateMachineDefinition が落とした
  test.each([
    ['a missing parameter', SSM, { Name: '/a' }, 'ssm putParameter: needs Value'],
    ['one that the API can do without', 'arn:aws:states:::aws-sdk:efs:createFileSystem', { Encrypted: true }, 'efs createFileSystem: needs CreationToken'],
    ['a number for a text', SSM, { ...PUT, Value: 1 }, 'Value takes a string, not 1'],
    ['text for a number', 'arn:aws:states:::aws-sdk:cloudwatchlogs:putRetentionPolicy', { LogGroupName: 'a', RetentionInDays: '7' }, 'RetentionInDays takes a number, not "7"'],
    ['a map for a list', SSM, { ...PUT, Tags: { a: 'b' } }, 'Tags takes a list, not {"a":"b"}'],
    ['a name as in the CLI', 'arn:aws:states:::aws-sdk:cloudwatchlogs:putRetentionPolicy', { logGroupName: 'a', RetentionInDays: 7 }, 'has no parameter logGroupName; Step Functions writes it LogGroupName'],
    ['a name as in the API', 'arn:aws:states:::aws-sdk:rds:deleteDBCluster', { DBClusterIdentifier: 'a' }, 'Step Functions writes it DbClusterIdentifier'],
    ['an API with a capital', 'arn:aws:states:::aws-sdk:ssm:PutParameter', PUT, 'ssm has no API PutParameter; it is written putParameter'],
    ['a service with capitals', 'arn:aws:states:::aws-sdk:DynamoDB:putItem', {}, 'Step Functions has no service DynamoDB; it is written dynamodb'],
    ['an API that it cannot call', 'arn:aws:states:::aws-sdk:sts:assumeRole', {}, 'Step Functions cannot call sts assumeRole'],
    ['an integration of its own', 'arn:aws:states:::ecs:runTask', { cluster: 'a', TaskDefinition: 'b' }, 'ecs runTask: has no parameter cluster; Step Functions writes it Cluster'],
  ])('%s is an error', (_name, resource, parameters, message) => {
    const [[rule, severity, text], ...rest] = say(resource, parameters);
    expect([rule, severity, rest]).toEqual([INVALID, 'error', []]);
    expect(text!.endsWith(REFUSED)).toBe(true);
    expect(text).toContain(message);
  });

  // bench 2026-12-30 us-east-1: ValidateStateMachineDefinition は通り、TestState で同じ文面の ValidationException になった
  test.each([
    ['a text that is too long', SSM, { ...PUT, Description: 'a'.repeat(1025) }, INVALID, 'Description has 1025 characters, and the API takes 0 to 1024'],
    ['a pattern', SSM, { ...PUT, KeyId: '<k>' }, INVALID, 'KeyId is "<k>", which does not match'],
    ['a value', SSM, { ...PUT, Type: 'string' }, SUSPECT, 'Type is "string"; it is written String'],
    ['a missing parameter deeper down', SSM, { ...PUT, Tags: [{ Key: 'a' }] }, INVALID, 'Tags[0] needs Value'],
    ['a range', 'arn:aws:states:::aws-sdk:cognitoidentityprovider:listUserPools', { MaxResults: 61 }, INVALID, 'MaxResults is 61, and the API takes'],
    ['the case of a name with a path', SSM, { ...PUT, 'description.$': '$.x' }, INVALID, 'has no parameter description; Step Functions writes it Description'],
  ])('%s is a warning: the state machine is made and the call fails', (_name, resource, parameters, rule, message) => {
    const found = say(resource, parameters);
    expect(found.map((f) => f.slice(0, 2))).toEqual([[rule, 'warning']]);
    expect(found[0][2]).toContain(message);
    expect(found[0][2]).toContain(LATE);
  });

  test('a name that nobody knows is a warning, because AWS may have added it', () => {
    expect(say(SSM, { ...PUT, Foo: 1 })).toEqual([[SUSPECT, 'warning',
      'State "A": ssm putParameter: has no parameter Foo, and Step Functions turns down what it does not know. AWS may have added it since.']]);
    expect(say('arn:aws:states:::aws-sdk:ssm:putParam', {}).map((f) => f[1])).toEqual(['warning']);
    expect(say('arn:aws:states:::aws-sdk:parameterstore:putParameter', {}).map((f) => f[1])).toEqual(['warning']);
  });

  test('JSONata: a whole value in {% %} is left alone, the rest is checked', () => {
    const task = (Arguments: any) => check((s) => void machine(s, JSON.stringify({
      QueryLanguage: 'JSONata', StartAt: 'A', States: { A: { Type: 'Task', Resource: SSM, Arguments, End: true } },
    })));
    expect(task({ ...PUT, Value: '{% $states.input.v %}', Overwrite: '{% true %}', Tags: '{% $tags %}' })).toEqual([]);
    expect(task('{% $states.input %}')).toEqual([]);
    expect(task({ ...PUT, Value: 1 })[0][2]).toContain('Value takes a string, not 1');
  });

  test('Map and Parallel, and a definition that is an object', () => {
    const bad = one(SSM, { Name: '/a' });
    const found = check((s) => void machine(s, {
      StartAt: 'Map',
      States: {
        Map: { Type: 'Map', ItemProcessor: { ...bad, States: { InMap: bad.States.A } }, Next: 'Both' },
        Both: { Type: 'Parallel', Branches: [{ ...bad, States: { InBranch: bad.States.A } }], End: true },
      },
    }));
    expect(found.map((f) => f[2]!.split(':')[0])).toEqual(['State "InMap"', 'State "InBranch"']);
  });

  test('a value that the template does not settle is left alone', () => {
    expect(check((s) => {
      const bucket = new s3.Bucket(s, 'B');
      const number = new CfnParameter(s, 'N', { type: 'Number' });
      machine(s, s.toJsonString(one('arn:aws:states:::aws-sdk:s3:putObject', {
        Bucket: bucket.bucketName, Key: `<${bucket.bucketName}>`, Body: {}, ContentLength: number.valueAsNumber,
      })));
    })).toEqual([]);
    expect(check((s) => void new sfn.CfnStateMachine(s, 'M', {
      roleArn: 'arn:aws:iam::111122223333:role/x',
      definitionSubstitutions: { Name: 'x' },
      definitionString: JSON.stringify(one(SSM, { ...PUT, KeyId: '${Name}' })),
    }))).toEqual([]);
  });

  test('the constructs of CDK, on either side', () => {
    const chain = (s: Stack, iamResources: string[], parameters: any) => new sfn.StateMachine(s, 'M', {
      definitionBody: sfn.DefinitionBody.fromChainable(new tasks.CallAwsService(s, 'Call', { service: 'ssm', action: 'putParameter', iamResources, parameters })
        .next(new tasks.SqsSendMessage(s, 'Send', { queue: new sqs.Queue(s, 'Q'), messageBody: sfn.TaskInput.fromObject({ a: 1 }) }))
        .next(new tasks.EcsRunTask(s, 'Run', {
          cluster: new ecs.Cluster(s, 'C', { vpc: new ec2.Vpc(s, 'V', { maxAzs: 1 }) }),
          launchTarget: new tasks.EcsFargateLaunchTarget(),
          taskDefinition: (() => {
            const t = new ecs.FargateTaskDefinition(s, 'T');
            t.addContainer('c', { image: ecs.ContainerImage.fromRegistry('x') });
            return t;
          })(),
        }))),
    });
    expect(check((s) => void chain(s, ['*'], { ...PUT, Value: sfn.JsonPath.stringAt('$.v') }))).toEqual([]);
    const [[, severity, text]] = check((s) => void chain(s, ['*'], { ...PUT, Value: 1 }));
    expect([severity, text]).toEqual(['error', `State "Call": ssm putParameter: Value takes a string, not 1. ${REFUSED}`]);
  });

  test.each([false, true])('a definition in a file (in a stage: %s)', (stage) => {
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'pf-asl-')), 'm.asl.json');
    fs.writeFileSync(file, JSON.stringify(one(SSM, { Name: '/a' })));
    const found = check((s) => void new sfn.StateMachine(s, 'M', { definitionBody: sfn.DefinitionBody.fromFile(file) }), stage);
    expect(found.map((f) => f[2])).toEqual([`State "A": ssm putParameter: needs Value. ${REFUSED}`]);
  });

  test.each(['not json', '{"States": 1}', '[]', 'null', '{"StartAt":"A","States":{"A":null,"B":{"Type":"Task"},"C":{"Type":"Parallel","Branches":1}}}'])(
    'a definition that cannot be read is left to others: %s', (text) => expect(check((s) => void machine(s, text))).toEqual([]));
});

describe('EventBridge Scheduler', () => {
  const schedule = (arn: string, input: object | string | undefined) => check((s) => void new scheduler.CfnSchedule(s, 'S', {
    flexibleTimeWindow: { mode: 'OFF' },
    scheduleExpression: 'rate(1 day)',
    target: { arn, roleArn: 'arn:aws:iam::111122223333:role/x', input: typeof input === 'object' ? JSON.stringify(input) : input },
  }));
  const PUT_ARN = 'arn:aws:scheduler:::aws-sdk:ssm:putParameter';
  const refused = 'AWS turns the schedule down when it is deployed.';

  // bench 2026-12-30 us-east-1: UpdateSchedule（DISABLED）の答え
  test('good calls say nothing', () => {
    expect(schedule(PUT_ARN, PUT)).toEqual([]);
    expect(schedule(PUT_ARN, { ...PUT, Value: '<aws.scheduler.scheduled-time>' })).toEqual([]);
    expect(schedule('arn:aws:scheduler:::aws-sdk:ec2:stopInstances', { InstanceIds: ['i-1'] })).toEqual([]);
    expect(schedule('arn:aws:lambda:us-east-1:111122223333:function:f', { any: 1 })).toEqual([]);
    expect(check((s) => void new scheduler.Schedule(s, 'S', {
      schedule: scheduler.ScheduleExpression.rate(Duration.days(1)),
      target: new targets.Universal({ service: 'rds', action: 'stopDBCluster', input: scheduler.ScheduleTargetInput.fromObject({ DbClusterIdentifier: 'a' }) }),
    }))).toEqual([]);
  });

  test.each([
    ['a missing parameter', PUT_ARN, { Name: '/a' }, 'ssm putParameter: needs Value'],
    ['an object for a text', PUT_ARN, { ...PUT, Value: { a: 1 } }, 'Value takes a string, not {"a":1}'],
    ['a name as in the API', 'arn:aws:scheduler:::aws-sdk:rds:stopDBCluster', { DBClusterIdentifier: 'a' }, 'EventBridge Scheduler writes it DbClusterIdentifier'],
    ['an API that only reads', 'arn:aws:scheduler:::aws-sdk:dynamodb:scan', { TableName: 'abc' }, 'dynamodb scan only reads, and a schedule cannot call it'],
  ])('%s is an error', (_name, arn, input, message) => {
    const [[rule, severity, text], ...rest] = schedule(arn, input);
    expect([rule, severity, rest]).toEqual([INVALID, 'error', []]);
    expect(text).toContain(message);
    expect(text).toContain(refused);
  });

  test('what fails only when it runs is a warning', () => {
    const [[rule, severity, text]] = schedule(PUT_ARN, { ...PUT, Description: 'a'.repeat(1025) });
    expect([rule, severity]).toEqual([INVALID, 'warning']);
    expect(text).toContain('The schedule is created, and the call fails when it runs.');
  });
});

test('javaName', () => expect(['kmsKeyId', 'DBClusterIdentifier', 'ResourceARN', 'BOOL', 'package'].map(javaName))
  .toEqual(['KmsKeyId', 'DbClusterIdentifier', 'ResourceARN', 'Bool', 'PackageValue']));

describe('Preflight.apply', () => {
  function report(parameters: object, options: PreflightOptions = {}) {
    const a = app();
    Preflight.apply(a, options);
    machine(new Stack(a, 'S'), JSON.stringify(one(SSM, parameters)));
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
    return [threw, ours.flatMap((r: any) => (r.violations ?? []).map(({ ruleName, severity, violatingConstructs: [c] }: any) => (
      [ruleName, severity, c.constructPath, c.cloudFormationResource?.propertyPaths?.[0]])))];
  }

  test('an error stops synth, a late failure does not, and both can be turned down', () => {
    const at = ['S/M', 'Properties.DefinitionString'];
    expect(report({ Name: '/a' })).toEqual([true, [[INVALID, 'error', ...at]]]);
    expect(report({ ...PUT, Description: 'a'.repeat(1025) })).toEqual([false, [[INVALID, 'warning', ...at]]]);
    expect(report({ Name: '/a' }, { enforce: false })).toEqual([false, [[INVALID, 'warning', ...at]]]);
    expect(report({ Name: '/a' }, { exclude: [INVALID] })).toEqual([false, []]);
  });
});
