// emulator-sweep の IoT Core マッパー（scripts/emulator/iot.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { canonicalJson, MapperError, subsetMismatches } from '../scripts/emulator/family';
import { iotFamily, IotApiInput, replaceTokens, roundTripView, scramble, STACK_TOKEN, toApiInput, TOKEN } from '../scripts/emulator/iot';

const tpl = (resources: Record<string, unknown>) => ({ Resources: resources });
const step = (t: any, id: string) => (toApiInput(t) as IotApiInput).steps.find((s) => s.id === id)!;

describe('emulator-sweep IoT mapper', () => {
  test('topic rule payload is walked along the SDK model, Tags become the query string', () => {
    const s = step(tpl({
      R: {
        Type: 'AWS::IoT::TopicRule',
        Properties: {
          RuleName: 'r_1',
          TopicRulePayload: {
            Sql: "SELECT * FROM 'a/b'",
            AwsIotSqlVersion: '2016-03-23',
            RuleDisabled: 'false',
            Actions: [{ Republish: { RoleArn: 'arn:aws:iam::000000000000:role/x', Topic: 't', Qos: 1 } }, { DynamoDBv2: { RoleArn: 'r', PutItem: { TableName: 't' } } }],
          },
          Tags: [{ Key: 'a b', Value: 'c' }, { Key: 'k', Value: 'v' }],
        },
      },
    }), 'R');
    expect(s.input).toEqual({
      ruleName: 'r_1',
      topicRulePayload: {
        sql: "SELECT * FROM 'a/b'",
        awsIotSqlVersion: '2016-03-23',
        ruleDisabled: false,
        actions: [{ republish: { roleArn: 'arn:aws:iam::000000000000:role/x', topic: 't', qos: 1 } }, { dynamoDBv2: { roleArn: 'r', putItem: { tableName: 't' } } }],
      },
      tags: 'a%20b=c&k=v',
    });
  });

  test('empty and doubled actions are sent as written (the API judges the union)', () => {
    const s = step(tpl({ R: { Type: 'AWS::IoT::TopicRule', Properties: { TopicRulePayload: { Sql: 's', Actions: [{}, { Sqs: { QueueUrl: 'u', RoleArn: 'r' }, Republish: { Topic: 't', RoleArn: 'r' } }] } } } }), 'R');
    expect(s.input.topicRulePayload.actions).toEqual([{}, { sqs: { queueUrl: 'u', roleArn: 'r' }, republish: { topic: 't', roleArn: 'r' } }]);
    expect(s.input.ruleName).toBe(TOKEN.gen('R'));
  });

  test('policy documents become JSON strings, names follow each type', () => {
    expect(step(tpl({ P: { Type: 'AWS::IoT::Policy', Properties: { PolicyName: 'p', PolicyDocument: { Version: '2012-10-17', Statement: [] } } } }), 'P').input)
      .toEqual({ policyName: 'p', policyDocument: '{"Version":"2012-10-17","Statement":[]}' });
    expect(step(tpl({ A: { Type: 'AWS::IoT::Authorizer', Properties: { AuthorizerName: 'a', AuthorizerFunctionArn: 'f', TokenSigningPublicKeys: { k: 'v' }, SigningDisabled: true } } }), 'A').input)
      .toEqual({ authorizerName: 'a', authorizerFunctionArn: 'f', tokenSigningPublicKeys: { k: 'v' }, signingDisabled: true });
  });

  test('the renames: job template retry and rollout, provisioning template type, destination properties, command parameter values', () => {
    expect(step(tpl({
      J: {
        Type: 'AWS::IoT::JobTemplate',
        Properties: {
          JobTemplateId: 'j',
          Description: 'd',
          Document: '{}',
          JobExecutionsRetryConfig: { RetryCriteriaList: [{ FailureType: 'FAILED', NumberOfRetries: 1 }] },
          JobExecutionsRolloutConfig: {
            ExponentialRolloutRate: { BaseRatePerMinute: 1, IncrementFactor: 2, RateIncreaseCriteria: { NumberOfNotifiedThings: 1 } },
          },
        },
      },
    }), 'J').input).toEqual({
      jobTemplateId: 'j',
      description: 'd',
      document: '{}',
      jobExecutionsRetryConfig: { criteriaList: [{ failureType: 'FAILED', numberOfRetries: 1 }] },
      jobExecutionsRolloutConfig: {
        exponentialRate: { baseRatePerMinute: 1, incrementFactor: 2, rateIncreaseCriteria: { numberOfNotifiedThings: 1 } },
      },
    });
    const pt = { TemplateName: 't', TemplateBody: '{}', ProvisioningRoleArn: 'r', TemplateType: 'JIT' };
    expect(step(tpl({ T: { Type: 'AWS::IoT::ProvisioningTemplate', Properties: pt } }), 'T').input)
      .toEqual({ templateName: 't', templateBody: '{}', provisioningRoleArn: 'r', type: 'JIT' });
    const d = step(tpl({ D: { Type: 'AWS::IoT::TopicRuleDestination', Properties: { HttpUrlProperties: { ConfirmationUrl: 'https://x' }, Status: 'ENABLED' } } }), 'D');
    expect(d.input).toEqual({ destinationConfiguration: { httpUrlConfiguration: { confirmationUrl: 'https://x' } } });
    expect(d.status).toBe('ENABLED');
    expect(step(tpl({ D: { Type: 'AWS::IoT::TopicRuleDestination', Properties: {} } }), 'D').input).toEqual({ destinationConfiguration: {} });
    const c = step(tpl({
      C: { Type: 'AWS::IoT::Command', Properties: { CommandId: 'c', Namespace: 'AWS-IoT', Payload: { Content: 'eyJhIjoxfQ==' }, MandatoryParameters: [{ Name: 'p', DefaultValue: { S: 'x', BIN: 'eA==' } }] } },
    }), 'C');
    expect(c.input).toEqual({
      commandId: 'c',
      namespace: 'AWS-IoT',
      payload: { content: { $blob: 'eyJhIjoxfQ==' } },
      mandatoryParameters: [{ name: 'p', defaultValue: { S: 'x', BIN: { $blob: 'eA==' } } }],
    });
  });

  test('certificates follow the handler\'s three combinations; any other is not an API input', () => {
    const pem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----';
    const cert = (p: Record<string, unknown>) => step(tpl({ C: { Type: 'AWS::IoT::Certificate', Properties: p } }), 'C');
    expect(cert({ CertificateSigningRequest: 'csr', Status: 'ACTIVE' })).toMatchObject({ op: 'csr', input: { certificateSigningRequest: 'csr', setAsActive: true } });
    expect(cert({ CertificateMode: 'SNI_ONLY', CertificatePem: pem, Status: 'INACTIVE' })).toMatchObject({ op: 'withoutca', input: { certificatePem: pem, status: 'INACTIVE' } });
    expect(cert({ CertificatePem: pem, CACertificatePem: pem, Status: 'ACTIVE' })).toMatchObject({ op: 'register', input: { certificatePem: pem, caCertificatePem: pem, status: 'ACTIVE' } });
    expect(() => cert({ CertificateMode: 'SNI_ONLY', CertificatePem: pem, CACertificatePem: pem })).toThrow(MapperError);
    expect(() => cert({ CertificateSigningRequest: 'csr', CertificatePem: pem })).toThrow(MapperError);
  });

  test('thing groups: QueryString makes a dynamic group, with a parent it is no API input', () => {
    const g = step(tpl({ G: { Type: 'AWS::IoT::ThingGroup', Properties: { ThingGroupName: 'g', QueryString: 'thingName:a*' } } }), 'G');
    expect(g).toMatchObject({ op: 'dynamic', input: { thingGroupName: 'g', queryString: 'thingName:a*' } });
    expect(() => toApiInput(tpl({ G: { Type: 'AWS::IoT::ThingGroup', Properties: { ParentGroupName: 'p', QueryString: 'q' } } }))).toThrow(MapperError);
  });

  test('references become tokens, prerequisites come first, stand-ins and the stack name resolve at call time', () => {
    const api = toApiInput(tpl({
      Job: { Type: 'AWS::IoT::Job', Properties: { JobId: { 'Fn::Sub': '${AWS::StackName}-job' }, Targets: [{ 'Fn::GetAtt': ['Thing', 'Arn'] }], DocumentSource: { 'Fn::Sub': 'https://${B.RegionalDomainName}/j.json' } } },
      Thing: { Type: 'AWS::IoT::Thing' },
      B: { Type: 'AWS::S3::Bucket', DeletionPolicy: 'Delete' },
    }));
    expect(api.steps.map((s) => s.id)).toEqual(['B', 'Thing', 'Job']);
    const job = api.steps[2];
    expect(job.input.jobId).toBe(`${STACK_TOKEN}-job`);
    const sent = replaceTokens(job.input, { 'att:Thing.Arn': 'arn:t', 'att:B.RegionalDomainName': 'b.s3' }, {}, 'stk');
    expect(sent).toEqual({ jobId: 'stk-job', targets: ['arn:t'], documentSource: 'https://b.s3/j.json' });
  });

  test('written names are scrambled per call keeping length and non-alphanumerics, everywhere they appear', () => {
    const n = scramble('cdkpf270_sqltf_p1=a,b@c-テスト');
    expect(n).toHaveLength('cdkpf270_sqltf_p1=a,b@c-テスト'.length);
    expect(n.replace(/[a-z0-9]/g, '')).toBe('__=,@-テスト');
    expect(replaceTokens({ a: 'cdkpf-x', b: 'arn:aws:lambda:us-east-1:0:function:cdkpf-x', c: 'cdkpf-xy' }, {}, { 'cdkpf-x': 'zzzzz-q' }, 's'))
      .toEqual({ a: 'zzzzz-q', b: 'arn:aws:lambda:us-east-1:0:function:zzzzz-q', c: 'cdkpf-xy' });
  });

  test('unknown fields, read-only fields, API names, custom resources and unknown types are errors, never dropped', () => {
    const bad: Record<string, unknown>[] = [
      { R: { Type: 'AWS::IoT::TopicRule', Properties: { TopicRulePayload: { Sql: 's', Actions: [], Foo: 1 } } } },
      { R: { Type: 'AWS::IoT::TopicRule', Properties: { TopicRulePayload: { sql: 's', Actions: [] } } } },
      { R: { Type: 'AWS::IoT::TopicRule', Properties: { TopicRulePayload: { Sql: 's', Actions: [{ Nope: {} }] } } } },
      { R: { Type: 'AWS::IoT::Policy', Properties: { PolicyName: 'p', PolicyDocument: {}, Arn: 'x' } } },
      { R: { Type: 'AWS::IoT::Thing', Properties: { ThingName: 't', Tags: [] } } },
      { R: { Type: 'AWS::IoT::Command', Properties: { CommandId: 'c', Deprecated: true } } },
      { R: { Type: 'AWS::IoT::Command', Properties: { CommandId: 'c', Payload: { Content: 'not base64!' } } } },
      { R: { Type: 'AWS::IoT::DomainConfiguration', Properties: { DomainType: 'AWS_MANAGED' } } },
      { R: { Type: 'AWS::IoT::FleetMetric', Properties: {} } },
      { R: { Type: 'AWS::IoT::Thing' }, P: { Type: 'Custom::CdkpfProbe', Properties: {} } },
      { R: { Type: 'AWS::IoT::Thing', Properties: { ThingName: { Ref: 'Nope' } } } },
      { R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: {}, MaxSessionDuration: 3600 } } },
      { Q: { Type: 'AWS::SQS::Queue' } },
    ];
    for (const r of bad) expect(() => toApiInput(tpl(r))).toThrow(MapperError);
  });

  test('round trip views: the payload against GetTopicRule, documents as JSON, destinations under their read names', () => {
    const tr = step(tpl({ R: { Type: 'AWS::IoT::TopicRule', Properties: { RuleName: 'r', TopicRulePayload: { Sql: 's', Actions: [] } } } }), 'R');
    expect(subsetMismatches(canonicalJson(roundTripView('topicrule', tr.input)), canonicalJson({ ruleName: 'r', sql: 's', actions: [], awsIotSqlVersion: '2015-10-08' }))).toEqual([]);
    expect(roundTripView('policy', { policyName: 'p', policyDocument: '{"a":1}' })).toEqual({ policyDocument: { a: 1 } });
    expect(roundTripView('trd', { destinationConfiguration: { httpUrlConfiguration: { confirmationUrl: 'u' } } })).toEqual({ httpUrlProperties: { confirmationUrl: 'u' } });
  });

  test('selects only IoT rules', () => {
    expect(iotFamily.selectRules(['pf-iot-thing-attribute-count', 'pf-iotevents-x', 'pf-s3-bucket-name'])).toEqual(['pf-iot-thing-attribute-count']);
  });

  test('every applicable rule maps, and the mutants cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'iot');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-iot-') && iotFamily.notApplicable?.[d] === undefined);
    expect(ids.length).toBeGreaterThanOrEqual(30);
    const seen: any[] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => iotFamily.toApiInput(read(k))).not.toThrow();
      for (const [, t] of iotFamily.mutants(id, read('pass'), read('fail'))) {
        try { seen.push(...(iotFamily.toApiInput(t) as IotApiInput).steps); } catch (e) { if (!(e instanceof MapperError)) throw e; }
      }
    }
    const has = (pred: (s: any) => boolean) => seen.some(pred);
    expect(has((s) => s.kind === 'thing' && Object.keys(s.input.attributePayload?.attributes ?? {}).length === 4)).toBe(true);
    expect(has((s) => s.kind === 'thinggroup' && Object.keys(s.input.thingGroupProperties?.attributePayload?.attributes ?? {}).length === 51)).toBe(true);
    expect(has((s) => s.kind === 'topicrule' && s.input.topicRulePayload?.sql === "SELECT * FROM 'a/#/b'")).toBe(true);
    expect(has((s) => s.kind === 'topicrule' && s.input.topicRulePayload?.awsIotSqlVersion === '2015-10-08-beta')).toBe(true);
    expect(has((s) => s.kind === 'domainconfig' && s.input.serviceType === 'JOBS')).toBe(true);
    expect(has((s) => s.kind === 'scheduledaudit' && s.input.frequency === 'DAILY' && s.input.dayOfWeek !== undefined)).toBe(true);
    expect(has((s) => s.kind === 'jobtemplate' && s.input.abortConfig?.criteriaList?.[0]?.thresholdPercentage === 0)).toBe(true);
    expect(has((s) => s.kind === 'authorizer' && s.input.authorizerName === 'a b')).toBe(true);
  });
});
