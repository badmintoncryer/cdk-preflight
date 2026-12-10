// emulator-sweep の ECR リポジトリ マッパー（scripts/emulator/ecr-repository.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  ecrRepository, EMULATOR_ACCOUNT, focusOf, keyToken, mapCreationTemplate, mapReplication, mapRepository, repositoryView, toPlan,
} from '../scripts/emulator/ecr-repository';
import { MapperError } from '../scripts/emulator/family';

const tpl = (type: string, props: unknown, extra: Record<string, unknown> = {}) => ({
  Resources: { R: { Type: type, Properties: props }, ...extra },
});

describe('emulator-sweep ECR repository mapper', () => {
  test('repository properties become CreateRepository input with API names; lifecycle and policy are separate calls', () => {
    expect(mapRepository({
      RepositoryName: 'r',
      EmptyOnDelete: true,
      ImageTagMutability: 'IMMUTABLE_WITH_EXCLUSION',
      ImageTagMutabilityExclusionFilters: [{ ImageTagMutabilityExclusionFilterType: 'WILDCARD', ImageTagMutabilityExclusionFilterValue: 'dev*' }],
      ImageScanningConfiguration: { ScanOnPush: true },
      EncryptionConfiguration: { EncryptionType: 'KMS', KmsKey: 'alias/aws/ecr' },
      Tags: [{ Key: 'a', Value: 'b' }],
      LifecyclePolicy: { LifecyclePolicyText: '{"rules":[]}', RegistryId: { Ref: 'AWS::AccountId' } },
      RepositoryPolicyText: { Version: '2012-10-17', Statement: [] },
    })).toEqual({
      create: {
        repositoryName: 'r',
        imageTagMutability: 'IMMUTABLE_WITH_EXCLUSION',
        imageTagMutabilityExclusionFilters: [{ filterType: 'WILDCARD', filter: 'dev*' }],
        imageScanningConfiguration: { scanOnPush: true },
        encryptionConfiguration: { encryptionType: 'KMS', kmsKey: 'alias/aws/ecr' },
        tags: [{ Key: 'a', Value: 'b' }],
      },
      lifecycle: { lifecyclePolicyText: '{"rules":[]}', registryId: EMULATOR_ACCOUNT },
      policyText: '{"Version":"2012-10-17","Statement":[]}',
    });
  });

  test('absent properties are not invented; string booleans are read as CloudFormation reads them', () => {
    expect(mapRepository({})).toEqual({ create: {} });
    expect(mapRepository({ ImageScanningConfiguration: { ScanOnPush: 'false' } }).create).toEqual({ imageScanningConfiguration: { scanOnPush: false } });
    expect(mapRepository({ ImageScanningConfiguration: {} }).create).toEqual({ imageScanningConfiguration: {} });
  });

  test('pseudo parameters and Fn::Sub resolve to the emulator account and Region', () => {
    expect(mapRepository({ EncryptionConfiguration: { EncryptionType: 'AES256', KmsKey: { 'Fn::Sub': 'arn:aws:kms:ap-northeast-1:${AWS::AccountId}:key/k' } } }).create)
      .toEqual({ encryptionConfiguration: { encryptionType: 'AES256', kmsKey: `arn:aws:kms:ap-northeast-1:${EMULATOR_ACCOUNT}:key/k` } });
    expect(mapReplication({ ReplicationConfiguration: { Rules: [{ Destinations: [{ Region: { Ref: 'AWS::Region' }, RegistryId: { Ref: 'AWS::AccountId' } }] }] } }))
      .toEqual({ replicationConfiguration: { rules: [{ destinations: [{ region: 'us-east-1', registryId: EMULATOR_ACCOUNT }] }] } });
  });

  test('replication rules keep filters and delete replication', () => {
    expect(mapReplication({
      ReplicationConfiguration: {
        Rules: [{
          Destinations: [{ Region: 'us-west-2', RegistryId: '111122223333' }],
          RepositoryFilters: [{ Filter: 'ab', FilterType: 'PREFIX_MATCH' }],
          DeleteReplication: { Enabled: true },
        }],
      },
    })).toEqual({
      replicationConfiguration: {
        rules: [{
          destinations: [{ region: 'us-west-2', registryId: '111122223333' }],
          repositoryFilters: [{ filter: 'ab', filterType: 'PREFIX_MATCH' }],
          deleteReplication: { enabled: true },
        }],
      },
    });
  });

  test('creation template properties map one to one', () => {
    expect(mapCreationTemplate({
      Prefix: 'p',
      Description: 'd',
      AppliedFor: ['PULL_THROUGH_CACHE', 'CREATE_ON_PULL'],
      ImageTagMutability: 'MUTABLE',
      RepositoryPolicy: '{}',
      LifecyclePolicy: '{"rules":[]}',
      EncryptionConfiguration: { EncryptionType: 'AES256' },
      ResourceTags: [{ Key: 'a', Value: 'b' }],
      CustomRoleArn: 'arn:aws:iam::111122223333:role/r',
    })).toEqual({
      prefix: 'p',
      description: 'd',
      appliedFor: ['PULL_THROUGH_CACHE', 'CREATE_ON_PULL'],
      imageTagMutability: 'MUTABLE',
      repositoryPolicy: '{}',
      lifecyclePolicy: '{"rules":[]}',
      encryptionConfiguration: { encryptionType: 'AES256' },
      resourceTags: [{ Key: 'a', Value: 'b' }],
      customRoleArn: 'arn:aws:iam::111122223333:role/r',
    });
  });

  test('a KMS key in the template becomes a token that the call replaces', () => {
    const plan = toPlan(tpl('AWS::ECR::Repository', { EncryptionConfiguration: { EncryptionType: 'KMS', KmsKey: { 'Fn::GetAtt': ['K', 'Arn'] } } }, { K: { Type: 'AWS::KMS::Key' } }));
    expect(plan.keys).toEqual(['K']);
    expect((plan.resources[0].input as any).create.encryptionConfiguration.kmsKey).toBe(keyToken('K', 'Arn'));
    expect(() => toPlan(tpl('AWS::ECR::Repository', {}, { K: { Type: 'AWS::KMS::Key', Properties: { KeySpec: 'RSA_2048' } } }))).toThrow(MapperError);
  });

  test('unknown fields, API names, unmapped intrinsics and other resource types are errors, never dropped', () => {
    expect(() => mapRepository({ Foo: 1 })).toThrow(MapperError);
    expect(() => mapRepository({ imageTagMutability: 'MUTABLE' })).toThrow(MapperError);
    expect(() => mapRepository({ ImageTagMutabilityExclusionFilters: [{ filterType: 'WILDCARD', filter: 'a*' }] })).toThrow(MapperError);
    expect(() => mapRepository({ LifecyclePolicy: { LifecyclePolicyText: '{}', Extra: 1 } })).toThrow(MapperError);
    expect(() => mapRepository({ LifecyclePolicy: { RegistryId: '1' } })).toThrow(MapperError);
    expect(() => mapRepository({ RepositoryName: { Ref: 'P' } })).toThrow(MapperError);
    expect(() => mapRepository({ RepositoryPolicyText: { 'Fn::Sub': 'x' } })).toThrow(MapperError);
    expect(() => mapRepository({ ImageScanningConfiguration: { ScanOnPush: 'yes' } })).toThrow(MapperError);
    expect(() => mapRepository({ EncryptionConfiguration: { EncryptionType: 'KMS', KmsKeyId: 'k' } })).toThrow(MapperError);
    expect(() => mapReplication({ ReplicationConfiguration: { Rules: [{ Destinations: [{ Region: 'us-west-2', Account: '1' }] }] } })).toThrow(MapperError);
    expect(() => mapReplication({ ReplicationConfiguration: { Rules: [], Extra: 1 } })).toThrow(MapperError);
    expect(() => mapCreationTemplate({ Prefix: 'p', AppliedFor: 'REPLICATION' })).toThrow(MapperError);
    expect(() => toPlan(tpl('AWS::ECR::PullThroughCacheRule', {}))).toThrow(MapperError);
    expect(() => toPlan({ Resources: {}, Conditions: {} })).toThrow(MapperError);
  });

  test('the round-trip view leaves out the name and tags, which DescribeRepositories does not echo', () => {
    expect(repositoryView({ repositoryName: 'r', tags: [], imageTagMutability: 'MUTABLE' })).toEqual({ imageTagMutability: 'MUTABLE' });
  });

  test('focus opens the lifecycle JSON for diffs', () => {
    expect(focusOf(tpl('AWS::ECR::Repository', { LifecyclePolicy: { LifecyclePolicyText: '{"rules":[]}' } })))
      .toEqual({ LifecyclePolicy: { LifecyclePolicyText: { rules: [] } } });
  });

  test('every rule of the family maps its pass and fail templates, and every mutant either maps or is a MapperError', () => {
    const root = path.join(__dirname, '..', 'rules', 'ecr');
    const ids = ecrRepository.selectRules(fs.readdirSync(root));
    expect(ids).toEqual(expect.arrayContaining(['pf-ecr-lifecycle-count', 'pf-ecr-encryption-configuration', 'pf-ecr-replication-destination',
      'pf-ecr-repository-creation-template-applied-for', 'pf-ecr-image-tag-mutability-filters']));
    expect(ids).not.toContain('pf-ecr-pull-through-cache-url');
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(root, id, 'templates', `${k}.template.json`), 'utf8'));
      const pass = read('pass');
      const fail = read('fail');
      expect(() => ecrRepository.toApiInput(pass)).not.toThrow();
      expect(() => ecrRepository.toApiInput(fail)).not.toThrow();
      let mapped = 0;
      for (const [, t] of ecrRepository.mutants(id, pass, fail)) {
        try {
          ecrRepository.toApiInput(t);
          mapped++;
        } catch (e) {
          expect(e).toBeInstanceOf(MapperError);
        }
      }
      expect(mapped).toBeGreaterThan(10);
      for (const [, t] of ecrRepository.removalCandidates(fail)) expect(t.Resources).toBeDefined();
    }
  });
});
