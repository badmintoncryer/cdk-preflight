// emulator-sweep の Bedrock マッパー（scripts/emulator/bedrock.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { bedrock, mapResource, replaceTokens, substitute, toApiInput, token } from '../scripts/emulator/bedrock';
import { MapperError } from '../scripts/emulator/family';

const NS = 'AWS::Bedrock::';

describe('emulator-sweep Bedrock mapper', () => {
  test('names are lower-cased at the first letter; the guardrail renames and Tags lists become key/value lists', () => {
    const g = mapResource(`${NS}Guardrail`, {
      Name: 'g',
      BlockedInputMessaging: 'b',
      BlockedOutputsMessaging: 'b',
      KmsKeyArn: 'arn:aws:kms:us-east-1:000000000000:key/x',
      ContentPolicyConfig: { FiltersConfig: [{ Type: 'HATE', InputStrength: 'HIGH', OutputStrength: 'HIGH' }], ContentFiltersTierConfig: { TierName: 'STANDARD' } },
      TopicPolicyConfig: { TopicsConfig: [{ Name: 't', Definition: 'd', Type: 'DENY' }], TopicsTierConfig: { TierName: 'CLASSIC' } },
      CrossRegionConfig: { GuardrailProfileArn: 'arn:aws:bedrock:us-east-1:000000000000:guardrail-profile/us.guardrail.v1:0' },
      ContextualGroundingPolicyConfig: { FiltersConfig: [{ Type: 'GROUNDING', Threshold: '0.5' }] },
      Tags: [{ Key: 'k', Value: 'v' }],
    }, 'G');
    expect(g.input).toEqual({
      name: 'g',
      blockedInputMessaging: 'b',
      blockedOutputsMessaging: 'b',
      kmsKeyId: 'arn:aws:kms:us-east-1:000000000000:key/x',
      contentPolicyConfig: { filtersConfig: [{ type: 'HATE', inputStrength: 'HIGH', outputStrength: 'HIGH' }], tierConfig: { tierName: 'STANDARD' } },
      topicPolicyConfig: { topicsConfig: [{ name: 't', definition: 'd', type: 'DENY' }], tierConfig: { tierName: 'CLASSIC' } },
      crossRegionConfig: { guardrailProfileIdentifier: 'arn:aws:bedrock:us-east-1:000000000000:guardrail-profile/us.guardrail.v1:0' },
      contextualGroundingPolicyConfig: { filtersConfig: [{ type: 'GROUNDING', threshold: 0.5 }] },
      tags: [{ key: 'k', value: 'v' }],
    });
  });

  test('blueprint schema objects are serialized and KMS settings move into encryptionConfiguration', () => {
    const b = mapResource(`${NS}Blueprint`, { BlueprintName: 'b', Type: 'DOCUMENT', Schema: { class: 'c' }, KmsKeyId: 'k', KmsEncryptionContext: { a: 'b' } }, 'B');
    expect(b.input).toEqual({ blueprintName: 'b', type: 'DOCUMENT', schema: '{"class":"c"}', encryptionConfiguration: { kmsKeyId: 'k', kmsEncryptionContext: { a: 'b' } } });
    expect(() => mapResource(`${NS}DataAutomationProject`, { ProjectName: 'p', KmsEncryptionContext: { a: 'b' } }, 'P')).toThrow(MapperError);
    const p = mapResource(`${NS}DataAutomationProject`, { ProjectName: 'p', OverrideConfiguration: { ModalityRouting: { jpeg: 'DOCUMENT' } } }, 'P');
    expect(p.input).toEqual({ projectName: 'p', overrideConfiguration: { modalityRouting: { jpeg: 'DOCUMENT' } } });
  });

  test('knowledge base and data source renames', () => {
    const kb = mapResource(`${NS}KnowledgeBase`, {
      Name: 'kb',
      RoleArn: 'r',
      KnowledgeBaseConfiguration: {
        Type: 'VECTOR',
        VectorKnowledgeBaseConfiguration: {
          EmbeddingModelArn: 'm',
          SupplementalDataStorageConfiguration: { SupplementalDataStorageLocations: [{ SupplementalDataStorageLocationType: 'S3', S3Location: { URI: 's3://b' } }] },
        },
      },
      Tags: { k: 'v' },
    }, 'KB');
    expect((kb.input.knowledgeBaseConfiguration as any).vectorKnowledgeBaseConfiguration.supplementalDataStorageConfiguration)
      .toEqual({ storageLocations: [{ type: 'S3', s3Location: { uri: 's3://b' } }] });
    expect(kb.input.tags).toEqual({ k: 'v' });
    const ds = mapResource(`${NS}DataSource`, {
      KnowledgeBaseId: 'kb',
      Name: 'ds',
      DataSourceConfiguration: { Type: 'S3', S3Configuration: { BucketArn: 'arn:aws:s3:::b' } },
      VectorIngestionConfiguration: { CustomTransformationConfiguration: { IntermediateStorage: { S3Location: { URI: 's3://t/' } }, Transformations: [] } },
    }, 'DS');
    expect((ds.input.vectorIngestionConfiguration as any).customTransformationConfiguration.intermediateStorage).toEqual({ s3Location: { uri: 's3://t/' } });
  });

  test('a flow DefinitionString is parsed with its substitutions; the handler-only shapes are mapper errors', () => {
    const f = mapResource(`${NS}Flow`, {
      Name: 'f',
      ExecutionRoleArn: 'r',
      // CloudFormation の名前で書いた JSON（pf-bedrock-flow-definition-string-json の pass が実機で通った形）
      DefinitionString: '{"Nodes":[{"Name":"${N}","Type":"Input","Configuration":{"Input":{}}}],"Connections":[]}',
      DefinitionSubstitutions: { N: 'In' },
    }, 'F');
    expect(f.input.definition).toEqual({ nodes: [{ name: 'In', type: 'Input', configuration: { input: {} } }], connections: [] });
    expect(substitute('a ${x} ${x}', { x: 1 }, 'w')).toBe('a 1 1');
    expect(() => mapResource(`${NS}Flow`, { Name: 'f', ExecutionRoleArn: 'r', DefinitionString: '{' }, 'F')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Flow`, { Name: 'f', ExecutionRoleArn: 'r', Definition: {}, DefinitionString: '{}' }, 'F')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Flow`, { Name: 'f', ExecutionRoleArn: 'r', DefinitionS3Location: { Bucket: 'b', Key: 'k' } }, 'F')).toThrow(MapperError);
  });

  test('unknown fields, API spellings, unmapped types and empty unions are errors, never dropped', () => {
    expect(() => mapResource(`${NS}Prompt`, { Name: 'p', Foo: 1 }, 'P')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Prompt`, { name: 'p' }, 'P')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Prompt`, { Name: 'p', Variants: [{ Name: 'v', TemplateType: 'TEXT', TemplateConfiguration: {} }] }, 'P')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Agent`, { AgentName: 'a' }, 'A')).toThrow(MapperError);
    expect(() => mapResource('AWS::S3Vectors::VectorBucket', { VectorBucketName: 'x' }, 'VB')).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { R: { Type: 'AWS::IAM::Role', Properties: {} } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { P: { Type: `${NS}Prompt`, Properties: { Name: 'p' }, Condition: 'C' } } })).toThrow(MapperError);
  });

  test('references: prerequisites first, stand-in roles, tokens replaced by created values', () => {
    const { calls } = toApiInput({
      Resources: {
        DS: { Type: `${NS}DataSource`, Properties: { KnowledgeBaseId: { Ref: 'KB' }, Name: 'ds', DataSourceConfiguration: { Type: 'S3', S3Configuration: { BucketArn: { 'Fn::GetAtt': ['Bucket', 'Arn'] } } } } },
        KB: {
          Type: `${NS}KnowledgeBase`,
          Properties: {
            Name: 'kb',
            RoleArn: { 'Fn::GetAtt': ['Role', 'Arn'] },
            KnowledgeBaseConfiguration: { Type: 'VECTOR', VectorKnowledgeBaseConfiguration: { EmbeddingModelArn: { 'Fn::Sub': 'arn:${AWS::Partition}:bedrock:${AWS::Region}::foundation-model/m' } } },
            StorageConfiguration: { Type: 'S3_VECTORS', S3VectorsConfiguration: { IndexArn: { 'Fn::GetAtt': ['Idx', 'IndexArn'] } } },
          },
        },
        Idx: { Type: 'AWS::S3Vectors::Index', Properties: { VectorBucketArn: { 'Fn::GetAtt': ['VB', 'VectorBucketArn'] }, IndexName: 'idx', DataType: 'float32', Dimension: 1024, DistanceMetric: 'cosine' } },
        VB: { Type: 'AWS::S3Vectors::VectorBucket', Properties: {} },
        Bucket: { Type: 'AWS::S3::Bucket', Properties: {} },
        Role: { Type: 'AWS::IAM::Role', Properties: {} },
      },
    });
    expect(calls.map((c) => c.logicalId)).toEqual(['Bucket', 'VB', 'Idx', 'KB', 'DS']);
    const kb = calls[3];
    expect(kb.input.roleArn).toBe('arn:aws:iam::000000000000:role/cdkpf-Role');
    expect((kb.input.knowledgeBaseConfiguration as any).vectorKnowledgeBaseConfiguration.embeddingModelArn).toBe('arn:aws:bedrock:us-east-1::foundation-model/m');
    expect(calls[4].input.knowledgeBaseId).toBe(token('KnowledgeBaseId', 'KB'));
    expect(replaceTokens(calls[4].input, { 'KnowledgeBaseId:KB': 'K1', 'BucketName:Bucket': 'b1' }))
      .toEqual({ knowledgeBaseId: 'K1', name: 'ds', dataSourceConfiguration: { type: 'S3', s3Configuration: { bucketArn: 'arn:aws:s3:::b1' } } });
  });

  test('every bedrock rule template maps, except the two handler-only checks', () => {
    const dir = path.join(__dirname, '..', 'rules', 'bedrock');
    const errors: string[] = [];
    for (const r of fs.readdirSync(dir)) {
      for (const f of fs.readdirSync(path.join(dir, r, 'templates'))) {
        try {
          toApiInput(JSON.parse(fs.readFileSync(path.join(dir, r, 'templates', f), 'utf8')));
        } catch (e) {
          errors.push(`${r}/${f}`);
        }
      }
    }
    expect(errors.sort()).toEqual(['pf-bedrock-flow-definition-source/fail.template.json', 'pf-bedrock-flow-definition-string-json/fail.template.json']);
    expect(Object.keys(bedrock.notApplicable ?? {}).sort()).toEqual(['pf-bedrock-flow-definition-source', 'pf-bedrock-flow-definition-string-json']);
  });

  test('mutants change one aspect and keep both base templates', () => {
    const pass = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'rules', 'bedrock', 'pf-bedrock-prompt-default-variant', 'templates', 'pass.template.json'), 'utf8'));
    const fail = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'rules', 'bedrock', 'pf-bedrock-prompt-default-variant', 'templates', 'fail.template.json'), 'utf8'));
    const ms = [...bedrock.mutants('pf-bedrock-prompt-default-variant', pass, fail)];
    expect(ms[0]).toEqual(['base-pass', pass]);
    expect(ms[1]).toEqual(['base-fail', fail]);
    expect(ms.some(([k]) => k === 'omission')).toBe(true);
    expect(ms.some(([k]) => k === 'duplication')).toBe(true);
  });
});
