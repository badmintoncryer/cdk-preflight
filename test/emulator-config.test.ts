// emulator-sweep の AWS Config マッパー（scripts/emulator/config.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { arnToken, config, mapResource, nameToken, replaceTokens, resolveValue, ruleView, toApiInput } from '../scripts/emulator/config';
import { MapperError } from '../scripts/emulator/family';

const NS = 'AWS::Config::';
const ROLE = {
  Type: 'AWS::IAM::Role',
  Properties: {
    AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'config.amazonaws.com' }, Action: 'sts:AssumeRole' }] },
    ManagedPolicyArns: ['arn:aws:iam::aws:policy/service-role/AWS_ConfigRole'],
  },
};

describe('emulator-sweep AWS Config mapper', () => {
  test('a recorder becomes PutConfigurationRecorder with camelCase groups and modes', () => {
    const c = mapResource(`${NS}ConfigurationRecorder`, {
      RoleARN: { 'Fn::GetAtt': ['Role', 'Arn'] },
      RecordingGroup: { AllSupported: false, ResourceTypes: ['AWS::S3::Bucket'], RecordingStrategy: { UseOnly: 'INCLUSION_BY_RESOURCE_TYPES' }, ExclusionByResourceTypes: { ResourceTypes: [] } },
      RecordingMode: { RecordingFrequency: 'CONTINUOUS', RecordingModeOverrides: [{ RecordingFrequency: 'DAILY', ResourceTypes: ['AWS::CloudTrail::Trail'], Description: 'd' }] },
    }, 'Rec', { Role: ROLE });
    expect(c.kind).toBe('recorder');
    expect(c.deps).toEqual(['Role']);
    expect(c.steps).toEqual([{
      op: 'PutConfigurationRecorder',
      input: {
        ConfigurationRecorder: {
          name: nameToken('Rec'),
          roleARN: `arn:aws:iam::000000000000:role/${nameToken('Role')}`,
          recordingGroup: { allSupported: false, resourceTypes: ['AWS::S3::Bucket'], recordingStrategy: { useOnly: 'INCLUSION_BY_RESOURCE_TYPES' }, exclusionByResourceTypes: { resourceTypes: [] } },
          recordingMode: { recordingFrequency: 'CONTINUOUS', recordingModeOverrides: [{ recordingFrequency: 'DAILY', resourceTypes: ['AWS::CloudTrail::Trail'], description: 'd' }] },
        },
      },
    }]);
  });

  test('a rule keeps the PascalCase names; an object InputParameters is sent as JSON and compared as JSON', () => {
    const c = mapResource(`${NS}ConfigRule`, {
      ConfigRuleName: 'r',
      Source: { Owner: 'AWS', SourceIdentifier: 'S3_BUCKET_VERSIONING_ENABLED' },
      Scope: { TagKey: 'k', TagValue: 'v' },
      InputParameters: { a: 1 },
      EvaluationModes: [{ Mode: 'DETECTIVE' }],
    }, 'Rule');
    const r = (c.steps[0].input as any).ConfigRule;
    expect(r).toEqual({
      ConfigRuleName: 'r',
      Source: { Owner: 'AWS', SourceIdentifier: 'S3_BUCKET_VERSIONING_ENABLED' },
      Scope: { TagKey: 'k', TagValue: 'v' },
      InputParameters: '{"a":1}',
      EvaluationModes: [{ Mode: 'DETECTIVE' }],
    });
    expect(ruleView(r).InputParameters).toEqual({ a: 1 });
  });

  test('a remediation is one PutRemediationConfigurations entry; the rule name follows the Ref', () => {
    const resources = { Rule: { Type: `${NS}ConfigRule`, Properties: { Source: { Owner: 'AWS', SourceIdentifier: 'X' } } } };
    const c = mapResource(`${NS}RemediationConfiguration`, {
      ConfigRuleName: { Ref: 'Rule' },
      TargetType: 'SSM_DOCUMENT',
      TargetId: 'AWS-PublishSNSNotification',
      Automatic: 'true',
      MaximumAutomaticAttempts: '5',
      Parameters: { Message: { ResourceValue: { Value: 'RESOURCE_ID' } }, TopicArn: { StaticValue: { Values: ['t'] } } },
      ExecutionControls: { SsmControls: { ErrorPercentage: 10 } },
    }, 'Rem', resources);
    expect(c.deps).toEqual(['Rule']);
    expect((c.steps[0].input as any).RemediationConfigurations).toEqual([{
      ConfigRuleName: nameToken('Rule'),
      TargetType: 'SSM_DOCUMENT',
      TargetId: 'AWS-PublishSNSNotification',
      Automatic: true,
      MaximumAutomaticAttempts: 5,
      Parameters: { Message: { ResourceValue: { Value: 'RESOURCE_ID' } }, TopicArn: { StaticValue: { Values: ['t'] } } },
      ExecutionControls: { SsmControls: { ErrorPercentage: 10 } },
    }]);
  });

  test('unknown fields, other resource types and unmapped options are mapper errors', () => {
    expect(() => mapResource(`${NS}ConfigRule`, { Source: {}, Bogus: 1 }, 'R')).toThrow(/unhandled fields in R\.Properties: Bogus/);
    expect(() => mapResource(`${NS}ConfigRule`, { Source: {}, Compliance: { Type: 'COMPLIANT' } }, 'R')).toThrow(MapperError);
    expect(() => mapResource(`${NS}ConfigurationRecorder`, { RoleARN: 'r', StartedOnCreate: true }, 'R')).toThrow(/StartedOnCreate/);
    expect(() => mapResource(`${NS}ConformancePack`, { ConformancePackName: 'p', TemplateS3Uri: 's3://b/k' }, 'P')).toThrow(/TemplateS3Uri/);
    expect(() => toApiInput({ Resources: { O: { Type: `${NS}OrganizationConfigRule`, Properties: {} } } })).toThrow(/not mapped/);
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket' } } })).toThrow(/no AWS::Config resource/);
    expect(() => resolveValue({ 'Fn::GetAtt': ['Rec', 'Arn'] }, { Rec: { Type: `${NS}ConfigurationRecorder` } }, 'x')).toThrow(/cannot be resolved/);
  });

  test('calls are ordered prerequisites, recorder, channel, rule, remediation; a stand-in recorder only when the template has none', () => {
    const t = JSON.parse(fs.readFileSync(path.join(__dirname, '../rules/config/pf-config-remediation-resource-value-allowed/templates/pass.template.json'), 'utf8'));
    const api = toApiInput(t);
    const order = api.calls.map((c) => c.kind);
    expect(order.indexOf('recorder')).toBeLessThan(order.indexOf('channel'));
    expect(order.indexOf('bucketpolicy')).toBeLessThan(order.indexOf('channel'));
    expect(order.indexOf('rule')).toBeLessThan(order.indexOf('remediation'));
    expect(api.standInRecorder).toBe(false);
    expect(toApiInput({ Resources: { R: { Type: `${NS}ConfigRule`, Properties: { Source: { Owner: 'AWS', SourceIdentifier: 'X' } } } } }).standInRecorder).toBe(true);
    expect(toApiInput({ Resources: { A: { Type: `${NS}ConfigurationAggregator`, Properties: {} } } }).standInRecorder).toBe(false);
  });

  test('tokens are replaced with the values made at call time', () => {
    expect(replaceTokens({ a: `x/${nameToken('B')}`, b: arnToken('R') }, { name: { B: 'bucket' }, arn: { R: 'arn' } })).toEqual({ a: 'x/bucket', b: 'arn' });
    expect(() => replaceTokens({ a: nameToken('Z') }, { name: {}, arn: {} })).toThrow(/unresolved/);
  });

  test('every pass and fail template of the config rules maps', () => {
    const root = path.join(__dirname, '../rules/config');
    for (const id of fs.readdirSync(root)) {
      for (const f of fs.readdirSync(path.join(root, id, 'templates'))) {
        const t = JSON.parse(fs.readFileSync(path.join(root, id, 'templates', f), 'utf8'));
        expect(() => toApiInput(t)).not.toThrow();
      }
    }
  });

  test('mutants change one aspect of a Config resource and keep the rest', () => {
    const dir = path.join(__dirname, '../rules/config/pf-config-rule-scope-tag-value-requires-tag-key/templates');
    const pass = JSON.parse(fs.readFileSync(path.join(dir, 'pass.template.json'), 'utf8'));
    const fail = JSON.parse(fs.readFileSync(path.join(dir, 'fail.template.json'), 'utf8'));
    const ms = [...config.mutants('pf-config-rule-scope-tag-value-requires-tag-key', pass, fail)];
    expect(ms[0][0]).toBe('base-pass');
    expect(ms.some(([k, t]) => k === 'omission' && t.Resources.Rule.Properties.Scope?.TagKey === undefined && t.Resources.Rule.Properties.Scope?.TagValue === 'cdkpf')).toBe(true);
    for (const [, t] of ms.slice(2)) expect(t.Resources.Bucket).toEqual(pass.Resources.Bucket);
  });
});
