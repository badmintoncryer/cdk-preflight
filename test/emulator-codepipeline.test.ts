// emulator-sweep の CodePipeline マッパー（scripts/emulator/codepipeline.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  codepipeline, EMULATOR_ACCOUNT, mapResource, nameToken, replaceNames, roundTripView, STACK_ID, toApiInput,
} from '../scripts/emulator/codepipeline';
import { MapperError } from '../scripts/emulator/family';

const PIPELINE = 'AWS::CodePipeline::Pipeline';
const CAT = 'AWS::CodePipeline::CustomActionType';
const WEBHOOK = 'AWS::CodePipeline::Webhook';

const stages = [
  {
    Name: 'Source',
    Actions: [{
      Name: 'Src',
      ActionTypeId: { Category: 'Source', Owner: 'AWS', Provider: 'S3', Version: '1' },
      Configuration: { S3Bucket: 'b', S3ObjectKey: 'src.zip', PollForSourceChanges: false },
      OutputArtifacts: [{ Name: 'A' }],
    }],
  },
  {
    Name: 'Deploy',
    Actions: [{ Name: 'Appr', ActionTypeId: { Category: 'Approval', Owner: 'AWS', Provider: 'Manual', Version: 1 }, RunOrder: '2' }],
  },
];

describe('emulator-sweep CodePipeline mapper', () => {
  test('PascalCase names become the API camelCase, Configuration values become strings, tags move out of the declaration', () => {
    const c = mapResource(PIPELINE, {
      Name: 'p',
      RoleArn: { 'Fn::Sub': 'arn:${AWS::Partition}:iam::${AWS::AccountId}:role/r' },
      ArtifactStore: { Type: 'S3', Location: 'b', EncryptionKey: { Id: 'k', Type: 'KMS' } },
      Stages: stages,
      PipelineType: 'V2',
      ExecutionMode: 'QUEUED',
      Variables: [{ Name: 'v', DefaultValue: 'd' }],
      RestartExecutionOnUpdate: true,
      Tags: [{ Key: 'Team', Value: 'x' }],
    }, 'Main');
    expect(c.input).toEqual({
      pipeline: {
        name: 'p',
        roleArn: `arn:aws:iam::${EMULATOR_ACCOUNT}:role/r`,
        artifactStore: { type: 'S3', location: 'b', encryptionKey: { id: 'k', type: 'KMS' } },
        stages: [
          {
            name: 'Source',
            actions: [{
              name: 'Src',
              actionTypeId: { category: 'Source', owner: 'AWS', provider: 'S3', version: '1' },
              configuration: { S3Bucket: 'b', S3ObjectKey: 'src.zip', PollForSourceChanges: 'false' },
              outputArtifacts: [{ name: 'A' }],
            }],
          },
          { name: 'Deploy', actions: [{ name: 'Appr', actionTypeId: { category: 'Approval', owner: 'AWS', provider: 'Manual', version: '1' }, runOrder: 2 }] },
        ],
        pipelineType: 'V2',
        executionMode: 'QUEUED',
        variables: [{ name: 'v', defaultValue: 'd' }],
      },
      tags: [{ key: 'Team', value: 'x' }],
    });
  });

  test('ArtifactStores becomes the Region map, DisableInboundStageTransitions a separate call, an omitted name a generated one', () => {
    const c = mapResource(PIPELINE, {
      RoleArn: 'arn:aws:iam::1:role/r',
      Stages: stages,
      ArtifactStores: [{ Region: 'us-east-1', ArtifactStore: { Type: 'S3', Location: 'b' } }, { Region: 'us-west-2', ArtifactStore: { Type: 'S3', Location: 'c' } }],
      DisableInboundStageTransitions: [{ StageName: 'Deploy', Reason: 'r' }],
    }, 'P');
    const p = c.input.pipeline as any;
    expect(p.name).toBe(nameToken('P'));
    expect(p.artifactStores).toEqual({ 'us-east-1': { type: 'S3', location: 'b' }, 'us-west-2': { type: 'S3', location: 'c' } });
    expect(c.disabledTransitions).toEqual([{ stageName: 'Deploy', reason: 'r' }]);
  });

  test('custom action types map one to one; AWS::StackId and Fn::Select / Fn::Split resolve', () => {
    const c = mapResource(CAT, {
      Category: 'Build',
      Provider: { 'Fn::Select': [4, { 'Fn::Split': ['-', { 'Fn::Select': [2, { 'Fn::Split': ['/', { Ref: 'AWS::StackId' }] }] }] }] },
      Version: '1',
      InputArtifactDetails: { MaximumCount: 1, MinimumCount: '0' },
      OutputArtifactDetails: { MaximumCount: 1, MinimumCount: 0 },
      ConfigurationProperties: [{ Name: 'a', Required: true, Key: false, Secret: 'false', Queryable: true }],
      Tags: [{ Key: 'k', Value: 'v' }],
    }, 'R');
    expect(c.input).toEqual({
      category: 'Build',
      provider: STACK_ID.split('/')[2].split('-')[4],
      version: '1',
      inputArtifactDetails: { maximumCount: 1, minimumCount: 0 },
      outputArtifactDetails: { maximumCount: 1, minimumCount: 0 },
      configurationProperties: [{ name: 'a', required: true, key: false, secret: false, queryable: true }],
      tags: [{ key: 'k', value: 'v' }],
    });
  });

  test('webhooks: AuthenticationConfiguration keeps its capitalised names, TargetPipelineVersion and a false RegisterWithThirdParty are dropped', () => {
    const c = mapResource(WEBHOOK, {
      Authentication: 'GITHUB_HMAC',
      AuthenticationConfiguration: { SecretToken: 't' },
      Filters: [{ JsonPath: '$.a', MatchEquals: 'x' }],
      TargetPipeline: { Ref: 'Pipe' },
      TargetAction: 'Src',
      TargetPipelineVersion: 1,
      RegisterWithThirdParty: false,
    }, 'W', { Pipe: { Type: PIPELINE } });
    expect(c.input).toEqual({
      webhook: {
        authentication: 'GITHUB_HMAC',
        authenticationConfiguration: { SecretToken: 't' },
        filters: [{ jsonPath: '$.a', matchEquals: 'x' }],
        targetPipeline: nameToken('Pipe'),
        targetAction: 'Src',
        name: nameToken('W'),
      },
    });
  });

  test('unknown fields, API spellings, read-only fields, unsupported calls and wrong types are errors, never dropped', () => {
    const bad = (p: unknown, type = PIPELINE) => () => mapResource(type, p, 'Main');
    expect(bad({ Foo: 1 })).toThrow(MapperError);
    expect(bad({ name: 'x' })).toThrow(MapperError);
    expect(bad({ Version: 1, Stages: stages })).toThrow(MapperError);
    expect(bad({ Stages: [{ Name: 's', Actions: [], Foo: 1 }] })).toThrow(MapperError);
    expect(bad({ Stages: [{ Name: 's', Actions: [{ Name: 'a', RunOrder: 'first' }] }] })).toThrow(MapperError);
    expect(bad({ Stages: [{ Name: 's', Actions: [{ Name: 'a', Configuration: { K: { nested: 1 } } }] }] })).toThrow(MapperError);
    expect(bad({ ArtifactStores: [{ Region: 'us-east-1', ArtifactStore: {} }, { Region: 'us-east-1', ArtifactStore: {} }] })).toThrow(MapperError);
    expect(bad({ ArtifactStores: [{ Region: 'us-east-1', Store: {} }] })).toThrow(MapperError);
    expect(bad({ RestartExecutionOnUpdate: 'yes' })).toThrow(MapperError);
    expect(bad({ RegisterWithThirdParty: true, TargetPipeline: 'p' }, WEBHOOK)).toThrow(MapperError);
    expect(bad({ AuthenticationConfiguration: { secretToken: 't' } }, WEBHOOK)).toThrow(MapperError);
    expect(bad({ Url: 'u' }, WEBHOOK)).toThrow(MapperError);
    expect(bad({ Category: 'Build', Id: 'x' }, CAT)).toThrow(MapperError);
    expect(bad({}, 'AWS::CodeStarConnections::Connection')).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket' }, Main: { Type: PIPELINE, Properties: {} } } })).toThrow(MapperError);
    expect(() => toApiInput({ Parameters: {}, Resources: {} })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { Main: { Type: WEBHOOK, Properties: { TargetPipeline: { Ref: 'Nope' } } } } })).toThrow(MapperError);
  });

  test('custom action types come first, then pipelines, then webhooks', () => {
    const input = toApiInput({
      Resources: {
        A: { Type: WEBHOOK, Properties: { TargetPipeline: { Ref: 'B' } } },
        B: { Type: PIPELINE, Properties: { Stages: stages } },
        C: { Type: CAT, Properties: { Category: 'Build', Provider: 'x', Version: '1' } },
      },
    });
    expect(input.calls.map((c) => [c.kind, c.logicalId])).toEqual([['cat', 'C'], ['pipeline', 'B'], ['webhook', 'A']]);
  });

  test('name tokens are replaced with what the call generated', () => {
    expect(replaceNames({ a: nameToken('Main'), b: [nameToken('Main')] }, { [nameToken('Main')]: 'cdkpf-Main-1' })).toEqual({ a: 'cdkpf-Main-1', b: ['cdkpf-Main-1'] });
  });

  test('round trip view: the pipeline declaration without tags, a webhook without its masked secret, a custom action type by its id', () => {
    expect(roundTripView('pipeline', { pipeline: { name: 'p' }, tags: [{ key: 'k', value: 'v' }] })).toEqual({ name: 'p' });
    expect(roundTripView('webhook', { webhook: { name: 'w', authenticationConfiguration: { SecretToken: 't', AllowedIPRange: '10.0.0.0/8' } } }))
      .toEqual({ name: 'w', authenticationConfiguration: { AllowedIPRange: '10.0.0.0/8' } });
    expect(roundTripView('cat', { category: 'Build', provider: 'x', version: '1', tags: [], settings: { entityUrlTemplate: 'u' }, configurationProperties: [{ name: 'a' }] }))
      .toEqual({ id: { category: 'Build', owner: 'Custom', provider: 'x', version: '1' }, settings: { entityUrlTemplate: 'u' }, actionConfigurationProperties: [{ name: 'a' }] });
  });

  test('selects every CodePipeline rule', () => {
    expect(codepipeline.selectRules(['pf-codepipeline-stage-count-max', 'pf-codebuild-project-name-length', 'pf-codepipeline-cat-queryable-max-1']))
      .toEqual(['pf-codepipeline-cat-queryable-max-1', 'pf-codepipeline-stage-count-max']);
  });

  test('every template of the CodePipeline rules maps, and their mutants stay single-aspect', () => {
    const root = path.join(__dirname, '..', 'rules', 'codepipeline');
    for (const id of fs.readdirSync(root).filter((x) => x.startsWith('pf-codepipeline-'))) {
      const dir = path.join(root, id, 'templates');
      for (const f of fs.readdirSync(dir).filter((x) => x.endsWith('.template.json'))) {
        expect(() => toApiInput(JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')))).not.toThrow();
      }
      const pass = JSON.parse(fs.readFileSync(path.join(dir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(dir, 'fail.template.json'), 'utf8'));
      const ms = [...codepipeline.mutants(id, pass, fail)];
      expect(ms[0][0]).toBe('base-pass');
      expect(ms.length).toBeGreaterThan(2);
    }
  });
});

describe('emulator-sweep CodePipeline known gaps', () => {
  test('GITHUB_HMAC without SecretToken is the handler-generated-token gap, with a token it is not', () => {
    const gap = codepipeline.knownGaps.find((g) => g.id === 'webhook-hmac-secret-token-generated')!;
    const tpl = (cfg: unknown) => codepipeline.canonical(toApiInput({
      Resources: { W: { Type: WEBHOOK, Properties: { Authentication: 'GITHUB_HMAC', AuthenticationConfiguration: cfg, TargetPipeline: 'p', TargetAction: 'a', Filters: [] } } },
    }));
    const emu = { outcome: 'rejected' as const, errorCode: 'InvalidWebhookAuthenticationParametersException' };
    expect(gap.matches(tpl({}), emu)).toBe(true);
    expect(gap.matches(tpl({ SecretToken: 't', AllowedIPRange: '10.0.0.0/8' }), emu)).toBe(false);
    expect(gap.matches(tpl({}), { outcome: 'rejected', errorCode: 'ValidationException' })).toBe(false);
  });
});
