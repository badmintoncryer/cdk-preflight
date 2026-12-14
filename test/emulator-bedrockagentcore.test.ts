// emulator-sweep の Bedrock AgentCore コントロールプレーン マッパー（scripts/emulator/bedrockagentcore.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  attToken, bedrockagentcore, dropTimes, errorText, mapResource, replaceTokens, roundTripView, tagMap, toApiInput, UNIMPLEMENTED,
} from '../scripts/emulator/bedrockagentcore';
import { MapperError } from '../scripts/emulator/family';

const NS = 'AWS::BedrockAgentCore::';
const role = { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Statement: [] } } };

describe('emulator-sweep Bedrock AgentCore mapper', () => {
  test('names are lower-cased at the first letter, maps of structures and documents are walked', () => {
    expect(mapResource(`${NS}Runtime`, {
      AgentRuntimeName: 'rt',
      RoleArn: 'arn:aws:iam::000000000000:role/r',
      NetworkConfiguration: { NetworkMode: 'PUBLIC' },
      AgentRuntimeArtifact: { ContainerConfiguration: { ContainerUri: 'x/y:z' } },
      EnvironmentVariables: { A: 'b' },
      Tags: { k: 'v' },
    }, 'R').input).toEqual({
      agentRuntimeName: 'rt',
      roleArn: 'arn:aws:iam::000000000000:role/r',
      networkConfiguration: { networkMode: 'PUBLIC' },
      agentRuntimeArtifact: { containerConfiguration: { containerUri: 'x/y:z' } },
      environmentVariables: { A: 'b' },
      tags: { k: 'v' },
    });
    const t = mapResource(`${NS}GatewayTarget`, {
      GatewayIdentifier: 'gw',
      Name: 'tools',
      TargetConfiguration: { Mcp: { Lambda: { LambdaArn: 'arn:l', ToolSchema: { InlinePayload: [{ Name: 'n', Description: 'd', InputSchema: { Type: 'object', Properties: { city: { Type: 'string' } }, Required: ['city'] } }] } } } },
    }, 'T').input as any;
    expect(t.targetConfiguration.mcp.lambda.toolSchema.inlinePayload[0].inputSchema).toEqual({ type: 'object', properties: { city: { type: 'string' } }, required: ['city'] });
    const b = mapResource(`${NS}ConfigurationBundle`, { BundleName: 'b', Components: { harness: { Configuration: { model: { Any: 1 } } } } }, 'B').input as any;
    expect(b.components.harness.configuration).toEqual({ model: { Any: 1 } });
  });

  test('Tags lists become maps, ExecutionStatus becomes enableOnCreate, an object resource policy is serialized', () => {
    expect(tagMap([{ Key: 'a', Value: 'b' }], 'T')).toEqual({ a: 'b' });
    expect(tagMap({ a: 'b' }, 'T')).toEqual({ a: 'b' });
    expect(() => tagMap([{ Key: 'a', Value: 1 }], 'T')).toThrow(MapperError);
    const oec = (p: Record<string, unknown>) => mapResource(`${NS}OnlineEvaluationConfig`, {
      OnlineEvaluationConfigName: 'o', EvaluationExecutionRoleArn: 'arn:r', Rule: { SamplingConfig: { SamplingPercentage: 10 } }, ...p,
    }, 'O').input;
    expect(oec({ ExecutionStatus: 'DISABLED' }).enableOnCreate).toBe(false);
    expect(oec({}).enableOnCreate).toBe(true);
    expect(() => oec({ ExecutionStatus: 'PAUSED' })).toThrow(MapperError);
    expect(mapResource(`${NS}ResourcePolicy`, { ResourceArn: 'arn:x', Policy: { Version: '2012-10-17' } }, 'P').input)
      .toEqual({ resourceArn: 'arn:x', policy: '{"Version":"2012-10-17"}' });
  });

  test('unions with zero or two members are sent as written, so the API judges them', () => {
    const r = mapResource(`${NS}Runtime`, {
      AgentRuntimeName: 'rt', RoleArn: 'arn:r', AgentRuntimeArtifact: { ContainerConfiguration: { ContainerUri: 'u' }, CodeConfiguration: { EntryPoint: ['a.py'] } },
    }, 'R').input as any;
    expect(Object.keys(r.agentRuntimeArtifact).sort()).toEqual(['codeConfiguration', 'containerConfiguration']);
  });

  test('unknown fields, API spellings, read-only fields and unimplemented or foreign types are errors, never dropped', () => {
    expect(() => mapResource(`${NS}Memory`, { Name: 'm', EventExpiryDuration: 30, Foo: 1 }, 'M')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Memory`, { name: 'm' }, 'M')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Memory`, { Name: 'm', ClientToken: 'x' }, 'M')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Memory`, { Name: 'm', MemoryStrategies: [{ SemanticMemoryStrategy: { Name: 's', RecordExpiryDurationDays: 3 } }] }, 'M')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Gateway`, { Name: 'g', WafConfiguration: {} }, 'G')).toThrow(MapperError);
    expect(() => mapResource(`${NS}BrowserCustom`, { Name: 'b', RecordingConfig: {} }, 'B')).toThrow(MapperError);
    for (const k of Object.keys(UNIMPLEMENTED)) expect(() => mapResource(`${NS}${k}`, {}, 'X')).toThrow(/not implemented by emulator/);
    expect(() => toApiInput({ Resources: { C: { Type: 'AWS::CloudFormation::CustomResource', Properties: {} }, M: { Type: `${NS}Memory`, Properties: { Name: 'm' } } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { M: { Type: `${NS}Memory`, Properties: { Name: 'm' }, Condition: 'C' } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { R: role } })).toThrow(MapperError);
  });

  test('GetAtt and Ref become tokens, stand-ins are shaped values, creation follows references', () => {
    const { calls } = toApiInput({
      Resources: {
        Target: {
          Type: `${NS}GatewayTarget`,
          DependsOn: 'Fn',
          Properties: { GatewayIdentifier: { 'Fn::GetAtt': ['Gw', 'GatewayIdentifier'] }, Name: 't', Description: { Ref: 'Key' } },
        },
        Gw: { Type: `${NS}Gateway`, Properties: { Name: 'g', RoleArn: { 'Fn::GetAtt': ['Role', 'Arn'] }, AuthorizerType: 'AWS_IAM', ProtocolType: 'MCP' } },
        Role: role,
        Fn: { Type: 'AWS::Lambda::Function', Properties: { FunctionName: 'f' } },
        Key: { Type: 'AWS::KMS::Key', Properties: {} },
        Ref: { Type: `${NS}Memory`, Properties: { Name: { 'Fn::Sub': '${Gw}-${AWS::AccountId}' } } },
      },
    });
    expect(calls.map((c) => c.logicalId)).toEqual(['Role', 'Fn', 'Gw', 'Ref', 'Target']);
    expect(calls[2].input.roleArn).toBe(attToken('Role', 'Arn'));
    expect(calls[3].input.name).toBe(`${attToken('Gw', 'GatewayIdentifier')}-000000000000`);
    expect(calls[4].input.gatewayIdentifier).toBe(attToken('Gw', 'GatewayIdentifier'));
    expect(calls[4].input.description).toBe('1234abcd-12ab-34cd-56ef-1234567890ab');
    expect(calls[4].deps.sort()).toEqual(['Fn', 'Gw']);
    expect(() => toApiInput({ Resources: { G: { Type: `${NS}Gateway`, Properties: { Name: { 'Fn::GetAtt': ['Role', 'Nope'] } } }, Role: role } })).toThrow(MapperError);
  });

  test('tokens are replaced with what the call created', () => {
    expect(replaceTokens({ a: attToken('G', 'GatewayIdentifier'), b: `x-${attToken('R', '')}` }, { G: { GatewayIdentifier: 'gw-1' }, R: { '': 'r1' } }))
      .toEqual({ a: 'gw-1', b: 'x-r1' });
    expect(() => replaceTokens({ a: attToken('X', 'Arn') }, {})).toThrow(MapperError);
  });

  test('round trip view drops what Get does not echo, including the parent identifiers', () => {
    expect(roundTripView('GatewayTarget', { gatewayIdentifier: 'g', name: 't', clientToken: 'c', tags: {} }, ['gatewayIdentifier', 'targetId']))
      .toEqual({ name: 't' });
    expect(roundTripView('ApiKeyCredentialProvider', { name: 'n', apiKey: 'k' }, ['name'])).toEqual({ name: 'n' });
  });

  test('time fields are dropped before the SDK reads a response, and the field list is kept in the message', () => {
    expect(dropTimes({ createdAt: 1, a: { updatedAt: 'x', b: 1 }, c: [{ lastUpdatedTime: 2 }] })).toEqual({ a: { b: 1 }, c: [{}] });
    expect(errorText({ fieldList: [{ name: 'n', message: 'm' }] }, 'bad')).toBe('bad (n: m)');
    expect(errorText({}, 'x')).toBe('x');
  });

  test('selects every AgentCore rule', () => {
    expect(bedrockagentcore.selectRules(['pf-agentcore-runtime-name', 'pf-avp-x'])).toEqual(['pf-agentcore-runtime-name']);
  });

  test('every template of the AgentCore rules maps (or names its unmapped type), and mutants start with the base pass', () => {
    const root = path.join(__dirname, '..', 'rules', 'bedrock-agentcore');
    for (const id of fs.readdirSync(root).filter((x) => x.startsWith('pf-agentcore-'))) {
      const dir = path.join(root, id, 'templates');
      for (const f of fs.readdirSync(dir)) {
        const t = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
        try {
          toApiInput(t);
        } catch (e) {
          expect(String((e as Error).message)).toMatch(/not implemented by emulator|AWS::CloudFormation::CustomResource is not mapped/);
        }
      }
      const pass = JSON.parse(fs.readFileSync(path.join(dir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(dir, 'fail.template.json'), 'utf8'));
      const ms = [...bedrockagentcore.mutants(id, pass, fail)];
      expect(ms[0][0]).toBe('base-pass');
      // 実装されていない型だけのテンプレート（PaymentCredentialProvider）には変異の対象が無い
      if (!id.startsWith('pf-agentcore-payment-')) expect(ms.length).toBeGreaterThan(2);
    }
  });
});
