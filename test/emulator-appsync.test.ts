// emulator-sweep の AppSync マッパー（scripts/emulator/appsync.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { apiName, appsync, CODES, order, roundTripView, SCHEMAS, TAGS, TOKEN, toApiInput, VALUES } from '../scripts/emulator/appsync';
import { MapperError } from '../scripts/emulator/family';

const api = { Type: 'AWS::AppSync::GraphQLApi', Properties: { Name: 'api1', AuthenticationType: 'API_KEY' } };
const apiId = { 'Fn::GetAtt': ['Api', 'ApiId'] };
const tpl = (extra: Record<string, any>) => ({ Resources: { Api: api, ...extra } });
const step = (t: any, id: string) => toApiInput(t).find((s) => s.id === id)!;

describe('emulator-sweep AppSync mapper', () => {
  test('names: first letter lower-cased, DynamoDBConfig -> dynamodbConfig', () => {
    expect(apiName('AuthenticationType')).toBe('authenticationType');
    expect(apiName('OpenIDConnectConfig')).toBe('openIDConnectConfig');
    expect(apiName('DynamoDBConfig')).toBe('dynamodbConfig');
    expect(apiName('IatTTL')).toBe('iatTTL');
  });

  test('GraphQLApi: nested configs, tags as a map, environment variables kept apart for PutGraphqlApiEnvironmentVariables', () => {
    const t = {
      Resources: {
        Api: {
          Type: 'AWS::AppSync::GraphQLApi',
          Properties: {
            Name: 'a',
            AuthenticationType: 'AMAZON_COGNITO_USER_POOLS',
            XrayEnabled: 'true',
            QueryDepthLimit: '5',
            UserPoolConfig: { UserPoolId: 'us-east-1_x', AwsRegion: 'us-east-1', DefaultAction: 'ALLOW' },
            AdditionalAuthenticationProviders: [{ AuthenticationType: 'OPENID_CONNECT', OpenIDConnectConfig: { Issuer: 'https://e', IatTTL: 1 } }],
            Tags: [{ Key: 'k', Value: 'v' }],
            EnvironmentVariables: { A: 'v' },
          },
        },
      },
    };
    const s = step(t, 'Api');
    expect(s.input).toEqual({
      name: 'a',
      authenticationType: 'AMAZON_COGNITO_USER_POOLS',
      xrayEnabled: true,
      queryDepthLimit: 5,
      userPoolConfig: { userPoolId: 'us-east-1_x', awsRegion: 'us-east-1', defaultAction: 'ALLOW' },
      additionalAuthenticationProviders: [{ authenticationType: 'OPENID_CONNECT', openIDConnectConfig: { issuer: 'https://e', iatTTL: 1 } }],
      tags: { k: 'v' },
    });
    expect(s.env).toEqual({ A: 'v' });
  });

  test('DataSource: DynamoDB delta sync TTL strings become numbers, refs become tokens', () => {
    const t = tpl({
      Role: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: {} } },
      Ds: {
        Type: 'AWS::AppSync::DataSource',
        Properties: {
          ApiId: apiId,
          Name: 'ds1',
          Type: 'AMAZON_DYNAMODB',
          ServiceRoleArn: { 'Fn::GetAtt': ['Role', 'Arn'] },
          DynamoDBConfig: { TableName: 't', AwsRegion: { Ref: 'AWS::Region' }, Versioned: true, DeltaSyncConfig: { BaseTableTTL: '0', DeltaSyncTableName: 'd', DeltaSyncTableTTL: '60' } },
        },
      },
    });
    expect(step(t, 'Ds').input).toEqual({
      apiId: TOKEN.att('Api', 'ApiId'),
      name: 'ds1',
      type: 'AMAZON_DYNAMODB',
      serviceRoleArn: TOKEN.att('Role', 'Arn'),
      dynamodbConfig: { tableName: 't', awsRegion: TOKEN.region, versioned: true, deltaSyncConfig: { baseTableTTL: 0, deltaSyncTableName: 'd', deltaSyncTableTTL: 60 } },
    });
  });

  test('Resolver, function, cache, key, domain, association, event API and namespace keep every field', () => {
    const t = tpl({
      Ds: { Type: 'AWS::AppSync::DataSource', Properties: { ApiId: apiId, Name: 'ds1', Type: 'NONE' } },
      Fn: { Type: 'AWS::AppSync::FunctionConfiguration', Properties: { ApiId: apiId, Name: 'f', DataSourceName: 'ds1', FunctionVersion: '2018-05-29', RequestMappingTemplate: '{}', ResponseMappingTemplate: 'r', MaxBatchSize: 5 }, DependsOn: 'Ds' },
      Res: {
        Type: 'AWS::AppSync::Resolver',
        Properties: {
          ApiId: apiId,
          TypeName: 'Query',
          FieldName: 'hi',
          Kind: 'PIPELINE',
          PipelineConfig: { Functions: [{ 'Fn::GetAtt': ['Fn', 'FunctionId'] }] },
          Runtime: { Name: 'APPSYNC_JS', RuntimeVersion: '1.0.0' },
          Code: 'c',
          CachingConfig: { Ttl: 60, CachingKeys: ['$context.arguments.id'] },
          SyncConfig: { ConflictDetection: 'VERSION', ConflictHandler: 'LAMBDA', LambdaConflictHandlerConfig: { LambdaConflictHandlerArn: 'arn' } },
        },
      },
      Cache: { Type: 'AWS::AppSync::ApiCache', Properties: { ApiId: apiId, Ttl: 60, ApiCachingBehavior: 'FULL_REQUEST_CACHING', Type: 'SMALL', HealthMetricsConfig: 'ENABLED' } },
      Key: { Type: 'AWS::AppSync::ApiKey', Properties: { ApiId: apiId, Expires: 4102444800 } },
      Dom: { Type: 'AWS::AppSync::DomainName', Properties: { DomainName: 'x.example.com', CertificateArn: '{{resolve:ssm:/cdkpf/fixtures/acm/wildcard}}' } },
      Merged: { Type: 'AWS::AppSync::GraphQLApi', Properties: { Name: 'm', AuthenticationType: 'API_KEY', ApiType: 'MERGED', MergedApiExecutionRoleArn: 'arn:aws:iam::1:role/r' } },
      Assoc: { Type: 'AWS::AppSync::SourceApiAssociation', Properties: { MergedApiIdentifier: { 'Fn::GetAtt': ['Merged', 'Arn'] }, SourceApiIdentifier: { 'Fn::GetAtt': ['Api', 'Arn'] }, SourceApiAssociationConfig: { MergeType: 'AUTO_MERGE' } } },
      Ev: { Type: 'AWS::AppSync::Api', Properties: { Name: 'ev', EventConfig: { AuthProviders: [{ AuthType: 'API_KEY' }], ConnectionAuthModes: [{ AuthType: 'API_KEY' }], DefaultPublishAuthModes: [{ AuthType: 'API_KEY' }], DefaultSubscribeAuthModes: [{ AuthType: 'API_KEY' }] } } },
      Ns: { Type: 'AWS::AppSync::ChannelNamespace', Properties: { ApiId: { 'Fn::GetAtt': ['Ev', 'ApiId'] }, Name: 'ns', HandlerConfigs: { OnPublish: { Behavior: 'DIRECT', Integration: { DataSourceName: 'ds1', LambdaConfig: { InvokeType: 'EVENT' } } } } } },
    });
    const ids = order(t.Resources);
    expect(ids.indexOf('Fn')).toBeGreaterThan(ids.indexOf('Ds'));
    expect(ids.indexOf('Res')).toBeGreaterThan(ids.indexOf('Fn'));
    expect(ids.indexOf('Assoc')).toBeGreaterThan(ids.indexOf('Merged'));
    expect(step(t, 'Res').input).toEqual({
      apiId: TOKEN.att('Api', 'ApiId'),
      typeName: 'Query',
      fieldName: 'hi',
      kind: 'PIPELINE',
      pipelineConfig: { functions: [TOKEN.att('Fn', 'FunctionId')] },
      runtime: { name: 'APPSYNC_JS', runtimeVersion: '1.0.0' },
      code: 'c',
      cachingConfig: { ttl: 60, cachingKeys: ['$context.arguments.id'] },
      syncConfig: { conflictDetection: 'VERSION', conflictHandler: 'LAMBDA', lambdaConflictHandlerConfig: { lambdaConflictHandlerArn: 'arn' } },
    });
    expect(step(t, 'Fn').input).toMatchObject({ name: 'f', dataSourceName: 'ds1', functionVersion: '2018-05-29', maxBatchSize: 5 });
    expect(step(t, 'Cache').input).toMatchObject({ ttl: 60, apiCachingBehavior: 'FULL_REQUEST_CACHING', type: 'SMALL', healthMetricsConfig: 'ENABLED' });
    expect(step(t, 'Key').input).toEqual({ apiId: TOKEN.att('Api', 'ApiId'), expires: 4102444800 });
    expect(step(t, 'Dom').input).toEqual({ domainName: 'x.example.com', certificateArn: TOKEN.cert });
    expect(step(t, 'Assoc').input).toEqual({ mergedApiIdentifier: TOKEN.att('Merged', 'Arn'), sourceApiIdentifier: TOKEN.att('Api', 'Arn'), sourceApiAssociationConfig: { mergeType: 'AUTO_MERGE' } });
    expect(step(t, 'Ev').input.eventConfig.authProviders).toEqual([{ authType: 'API_KEY' }]);
    expect(step(t, 'Ns').input.handlerConfigs).toEqual({ onPublish: { behavior: 'DIRECT', integration: { dataSourceName: 'ds1', lambdaConfig: { invokeType: 'EVENT' } } } });
    expect(roundTripView('AWS::AppSync::SourceApiAssociation', step(t, 'Assoc').input)).toEqual({ sourceApiAssociationConfig: { mergeType: 'AUTO_MERGE' } });
    expect(roundTripView('AWS::AppSync::Resolver', step(t, 'Res').input).apiId).toBeUndefined();
  });

  test('unknown fields, S3 locations, missing definitions, intrinsics and other resources are errors, never dropped', () => {
    const ds = (p: any) => tpl({ Ds: { Type: 'AWS::AppSync::DataSource', Properties: { ApiId: apiId, Name: 'd', Type: 'NONE', ...p } } });
    expect(() => toApiInput(ds({ Foo: 1 }))).toThrow(MapperError);
    expect(() => toApiInput(ds({ HttpConfig: { Endpoint: 'https://e', Extra: 1 } }))).toThrow(MapperError);
    expect(() => toApiInput(ds({ Description: { 'Fn::Join': ['', ['a']] } }))).toThrow(MapperError);
    expect(() => toApiInput(ds({ Description: { Ref: 'Nope' } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ S: { Type: 'AWS::AppSync::GraphQLSchema', Properties: { ApiId: apiId, Definition: 'type Query { a: String }', DefinitionS3Location: 's3://b/k' } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ S: { Type: 'AWS::AppSync::GraphQLSchema', Properties: { ApiId: apiId } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ R: { Type: 'AWS::AppSync::Resolver', Properties: { ApiId: apiId, TypeName: 'Q', FieldName: 'f', CodeS3Location: 's3://b/k' } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ F: { Type: 'AWS::Lambda::Function', Properties: {} } }))).toThrow(MapperError);
    expect(() => TAGS([{ Key: 'k', Value: 'v' }, { Key: 'k', Value: 'w' }], {}, 'Tags')).toThrow(MapperError);
    expect(() => toApiInput(tpl({ K: { Type: 'AWS::AppSync::ApiKey', Properties: { ApiId: apiId, Expires: 'soon' } } }))).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { R: { Type: 'AWS::IAM::Role', Properties: {} } } })).toThrow(MapperError);
  });

  test('selects only AppSync rules', () => {
    expect(appsync.selectRules(['pf-appsync-cache-ttl-range', 'pf-apigwv2-x', 'pf-appsync-api-type-value'])).toEqual(['pf-appsync-api-type-value', 'pf-appsync-cache-ttl-range']);
  });

  test('every rule maps (or is declared not applicable), and the mutants cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'appsync');
    const ids = fs.readdirSync(dir).filter((d: string) => d.startsWith('pf-appsync-'));
    expect(ids.length).toBeGreaterThanOrEqual(100);
    const seen: any[] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      expect(() => appsync.toApiInput(read('pass'))).not.toThrow();
      if (!appsync.notApplicable?.[id]) expect(() => appsync.toApiInput(read('fail'))).not.toThrow();
      for (const [, t] of appsync.mutants(id, read('pass'), read('fail'))) {
        try { seen.push(...(appsync.toApiInput(t) as any[])); } catch (e) { if (!(e instanceof MapperError)) throw e; }
      }
    }
    const has = (type: string, pred: (i: any) => boolean) => seen.some((s) => s.type === `AWS::AppSync::${type}` && pred(s.input));
    for (const c of CODES.slice(0, 20)) expect(has('Resolver', (i) => i.code === c)).toBe(true);
    for (const d of SCHEMAS) expect(has('GraphQLSchema', (i) => i.definition === d)).toBe(true);
    for (const t of [-1, 0, 1, 3600, 3601]) expect(has('ApiCache', (i) => i.ttl === t)).toBe(true);
    for (const t of VALUES['AWS::AppSync::DataSource'].Type) expect(has('DataSource', (i) => i.type === t)).toBe(true);
    expect(seen.some((s) => s.env && Object.keys(s.env).length === 51)).toBe(true);
    expect(has('ApiKey', (i) => i.expires === 999999999)).toBe(true);
    expect(has('ChannelNamespace', (i) => i.handlerConfigs?.onPublish?.behavior === 'DIRECT')).toBe(true);
    expect(has('Api', (i) => i.eventConfig?.authProviders?.length === 2)).toBe(true);
    expect(has('SourceApiAssociation', (i) => i.sourceApiAssociationConfig?.mergeType === 'AUTOMERGE')).toBe(true);
  });
});
