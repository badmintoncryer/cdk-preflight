// emulator-sweep の API Gateway REST マッパー（scripts/emulator/apigateway-restapi.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  apigatewayRestApi, methodSettingPatches, patchedView, returnedView, roundTripView, STACK_NAME, Step, TAGS, toApiInput, TOKEN,
} from '../scripts/emulator/apigateway-restapi';
import { canonicalJson, MapperError, subsetMismatches } from '../scripts/emulator/family';

const G = 'AWS::ApiGateway::';
const api = (props: Record<string, unknown> = { Name: 'p' }) => ({ Type: `${G}RestApi`, Properties: props });
const tpl = (res: Record<string, unknown>) => ({ Resources: { Api: api(), ...res } });
const stepOf = (steps: Step[], id: string) => steps.find((s) => s.id === id)!;
const ROOT = { 'Fn::GetAtt': ['Api', 'RootResourceId'] };

describe('emulator-sweep API Gateway REST mapper', () => {
  test('resources are created in dependency order; CloudFormation names become the camelCase API names', () => {
    const steps = toApiInput({
      Resources: {
        St: { Type: `${G}Stage`, Properties: { RestApiId: { Ref: 'Api' }, StageName: 's', DeploymentId: { Ref: 'Dep' }, Variables: { k: 'v' } } },
        Dep: { Type: `${G}Deployment`, Properties: { RestApiId: { Ref: 'Api' } }, DependsOn: 'M' },
        M: { Type: `${G}Method`, Properties: { RestApiId: { Ref: 'Api' }, ResourceId: ROOT, HttpMethod: 'GET', Integration: { Type: 'MOCK' } } },
        Api: api({ Name: 'p', ApiKeySourceType: 'HEADER', MinimumCompressionSize: '10', Tags: [{ Key: 'k', Value: 'v' }] }),
      },
    });
    expect(steps.map((s) => s.id)).toEqual(['Api', 'M', 'Dep', 'St']);
    expect(stepOf(steps, 'Api').input).toEqual({ name: 'p', apiKeySource: 'HEADER', minimumCompressionSize: 10, tags: { k: 'v' } });
    expect(stepOf(steps, 'St').input).toEqual({ restApiId: TOKEN.ref('Api'), stageName: 's', deploymentId: TOKEN.ref('Dep'), variables: { k: 'v' } });
    expect(steps.every((s) => s.judged)).toBe(true);
  });

  test('a Method becomes PutMethod (AuthorizationType defaults to NONE), method responses, PutIntegration and integration responses', () => {
    const s = stepOf(toApiInput(tpl({
      M: {
        Type: `${G}Method`,
        Properties: {
          RestApiId: { Ref: 'Api' },
          ResourceId: ROOT,
          HttpMethod: 'GET',
          RequestParameters: { 'method.request.querystring.q': 'true' },
          MethodResponses: [{ StatusCode: '200', ResponseParameters: { 'method.response.header.x': true } }],
          Integration: { Type: 'HTTP', IntegrationHttpMethod: 'GET', Uri: 'https://example.com', TimeoutInMillis: 1000, IntegrationResponses: [{ StatusCode: '200', SelectionPattern: '2\\d{2}' }] },
        },
      },
    })), 'M');
    expect(s.input).toEqual({
      restApiId: TOKEN.ref('Api'),
      resourceId: TOKEN.att('Api', 'RootResourceId'),
      httpMethod: 'GET',
      authorizationType: 'NONE',
      requestParameters: { 'method.request.querystring.q': true },
    });
    expect(s.methodResponses).toEqual([{ statusCode: '200', responseParameters: { 'method.response.header.x': true } }]);
    expect(s.integration).toEqual({ type: 'HTTP', integrationHttpMethod: 'GET', uri: 'https://example.com', timeoutInMillis: 1000 });
    expect(s.integrationResponses).toEqual([{ statusCode: '200', selectionPattern: '2\\d{2}' }]);
  });

  test('Stage method settings and access logs become UpdateStage patches; the Get view expects them back', () => {
    const s = stepOf(toApiInput(tpl({
      St: {
        Type: `${G}Stage`,
        Properties: {
          RestApiId: { Ref: 'Api' },
          StageName: 's',
          DeploymentId: 'd',
          MethodSettings: [{ ResourcePath: '/*', HttpMethod: '*', MetricsEnabled: true }, { ResourcePath: '/~1a', HttpMethod: 'GET', CacheTtlInSeconds: 60 }],
          AccessLogSetting: { DestinationArn: 'arn:aws:logs:us-east-1:1:log-group:x', Format: '$context.requestId' },
        },
      },
    })), 'St');
    expect(s.patches).toEqual([
      { op: 'replace', path: '/accessLogSettings/destinationArn', value: 'arn:aws:logs:us-east-1:1:log-group:x' },
      { op: 'replace', path: '/accessLogSettings/format', value: '$context.requestId' },
      { op: 'replace', path: '/*/*/metrics/enabled', value: 'true' },
      { op: 'replace', path: '/~1a/GET/caching/ttlInSeconds', value: '60' },
    ]);
    expect(patchedView(s.patches!)).toEqual({
      accessLogSettings: { destinationArn: 'arn:aws:logs:us-east-1:1:log-group:x', format: '$context.requestId' },
      methodSettings: { '*/*': { metricsEnabled: true }, '~1a/GET': { cacheTtlInSeconds: 60 } },
    });
    // 書かれたとおりにつなぐ（本物の AWS のエラー文 `badpath/GET/metrics/enabled` と同じ）
    expect(methodSettingPatches([{ ResourcePath: 'badpath', HttpMethod: 'GET', MetricsEnabled: true }], {}, 'W')[0].path).toBe('badpath/GET/metrics/enabled');
  });

  test('Deployment StageDescription: create-time fields go to CreateDeployment, the rest become patches on the new stage', () => {
    const s = stepOf(toApiInput(tpl({
      D: { Type: `${G}Deployment`, Properties: { RestApiId: { Ref: 'Api' }, StageName: 'prod', StageDescription: { Description: 'd', Variables: { a: 'b' }, MetricsEnabled: true } } },
    })), 'D');
    expect(s.input).toEqual({ restApiId: TOKEN.ref('Api'), stageName: 'prod', stageDescription: 'd', variables: { a: 'b' } });
    expect(s.patches).toEqual([{ op: 'replace', path: '/*/*/metrics/enabled', value: 'true' }]);
    expect(() => toApiInput(tpl({ D: { Type: `${G}Deployment`, Properties: { RestApiId: { Ref: 'Api' }, StageDescription: { Description: 'd' } } } }))).toThrow(MapperError);
  });

  test('Tags lists become maps; JSON properties are sent as strings and compared as JSON', () => {
    expect(TAGS([{ Key: 'a', Value: 'b' }], {}, 'T')).toEqual({ a: 'b' });
    expect(() => TAGS([{ Key: 'a', Value: 'b' }, { Key: 'a', Value: 'c' }], {}, 'T')).toThrow(MapperError);
    const steps = toApiInput(tpl({ Mo: { Type: `${G}Model`, Properties: { RestApiId: { Ref: 'Api' }, Name: 'm', ContentType: 'application/json', Schema: { type: 'object' } } } }));
    expect(stepOf(steps, 'Mo').input.schema).toBe('{"type":"object"}');
    const sent = roundTripView(`${G}Model`, stepOf(steps, 'Mo').input);
    expect(subsetMismatches(canonicalJson(sent), canonicalJson(returnedView(`${G}Model`, { name: 'm', contentType: 'application/json', schema: '{\n "type": "object"\n}' })))).toEqual([]);
  });

  test('names CloudFormation generates are generated; Model names stay alphanumeric', () => {
    const steps = toApiInput(tpl({
      Mo: { Type: `${G}Model`, Properties: { RestApiId: { Ref: 'Api' }, ContentType: 'application/json' } },
      U: { Type: `${G}UsagePlan`, Properties: {} },
    }));
    expect(stepOf(steps, 'Mo').input.name).toMatch(/^[A-Za-z0-9]+$/);
    expect(stepOf(steps, 'U').input.name).toMatch(/^cdkpf-up-/);
  });

  test('pseudo parameters, Fn::Sub and stand-in resources become call-time tokens', () => {
    const steps = toApiInput({
      Resources: {
        Api: api({ Name: { Ref: 'AWS::StackName' }, EndpointConfiguration: { Types: ['PRIVATE'], VpcEndpointIds: [{ Ref: 'Ep' }] } }),
        Ep: { Type: 'AWS::EC2::VPCEndpoint', Properties: { VpcId: 'vpc-1', VpcEndpointType: 'Interface', ServiceName: { 'Fn::Sub': 'com.amazonaws.${AWS::Region}.execute-api' } } },
        L: { Type: `${G}VpcLink`, Properties: { Name: 'v', TargetArns: [{ 'Fn::Sub': 'arn:aws:elasticloadbalancing:${AWS::Region}:${AWS::AccountId}:loadbalancer/net/a/1' }] } },
      },
    });
    expect(stepOf(steps, 'Api').input).toEqual({ name: STACK_NAME, endpointConfiguration: { types: ['PRIVATE'], vpcEndpointIds: [TOKEN.ref('Ep')] } });
    expect(stepOf(steps, 'Ep')).toMatchObject({ judged: false, standIn: true });
    expect(stepOf(steps, 'L').input.targetArns).toEqual([`arn:aws:elasticloadbalancing:${TOKEN.region}:${TOKEN.account}:loadbalancer/net/a/1`]);
  });

  test('the bench certificate parameter becomes a certificate token; other dynamic references are errors', () => {
    const dn = (arn: unknown) => ({ Resources: { D: { Type: `${G}DomainName`, Properties: { DomainName: 'x.example.com', EndpointConfiguration: { Types: ['REGIONAL'] }, RegionalCertificateArn: arn } } } });
    expect(stepOf(toApiInput(dn('{{resolve:ssm:/cdkpf/fixtures/acm/wildcard-appnao-com}}')), 'D').input.regionalCertificateArn).toBe(TOKEN.cert);
    expect(() => toApiInput(dn('{{resolve:ssm:/other}}'))).toThrow(MapperError);
  });

  test('Body goes to ImportRestApi (Name follows with UpdateRestApi); BodyS3Location and other properties next to Body are errors', () => {
    const s = toApiInput({ Resources: { Api: api({ Body: { openapi: '3.0.1' }, Name: 'n', FailOnWarnings: true }) } })[0];
    expect(s).toMatchObject({ importApi: { name: 'n' }, input: { body: '{"openapi":"3.0.1"}', failOnWarnings: true } });
    expect(() => toApiInput({ Resources: { Api: api({ BodyS3Location: { Bucket: 'b', Key: 'k' } }) } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { Api: api({ Body: {}, Description: 'd' }) } })).toThrow(MapperError);
  });

  test('unknown fields, unmapped intrinsics, resources and template sections are errors, never dropped', () => {
    expect(() => toApiInput({ Resources: { Api: api({ Name: 'p', Foo: 1 }) } })).toThrow(MapperError);
    expect(() => toApiInput(tpl({ R: { Type: `${G}Resource`, Properties: { RestApiId: { Ref: 'Api' }, ParentId: ROOT, PathPart: { 'Fn::Join': ['', ['a']] } } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ R: { Type: `${G}Resource`, Properties: { RestApiId: { Ref: 'Nope' }, ParentId: ROOT, PathPart: 'a' } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ M: { Type: `${G}Method`, Properties: { RestApiId: { Ref: 'Api' }, ResourceId: ROOT, HttpMethod: 'GET', Integration: { Type: 'MOCK', Extra: 1 } } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ S: { Type: `${G}Stage`, Properties: { RestApiId: { Ref: 'Api' }, MethodSettings: [{ HttpMethod: '*', Foo: true }] } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ A: { Type: `${G}Authorizer`, Properties: { RestApiId: { Ref: 'Api' }, Name: 'a', Type: 'JWT', JwtConfiguration: {} } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ P: { Type: 'Custom::CdkpfProbe', Properties: {} } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ V: { Type: 'AWS::EC2::VPC', Properties: { Ipv4IpamPoolId: 'x' } } }))).toThrow(MapperError);
    expect(() => toApiInput({ Parameters: {}, Resources: { Api: api() } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket', Properties: {} } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { Api: api({ Name: 'p', MinimumCompressionSize: 'big' }) } })).toThrow(MapperError);
  });

  test('selects only API Gateway REST rules (not v2)', () => {
    expect(apigatewayRestApi.selectRules(['pf-apigwv2-http-route-key', 'pf-apigw-x', 'pf-s3-website-empty-condition'])).toEqual(['pf-apigw-x']);
  });

  test('every target fixture maps (or is declared not applicable), and the mutants cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'apigateway');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-apigw-'));
    expect(ids.length).toBeGreaterThanOrEqual(50);
    const seen: Step[][] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      if (apigatewayRestApi.notApplicable?.[id]) continue;
      for (const k of ['pass', 'fail']) expect(() => toApiInput(read(k))).not.toThrow();
      for (const [, t] of apigatewayRestApi.mutants(id, read('pass'), read('fail'))) {
        try { seen.push(toApiInput(t)); } catch (e) { if (!(e instanceof MapperError)) throw e; }
      }
    }
    const has = (type: string, pred: (s: Step) => boolean) => seen.some((steps) => steps.some((s) => s.type === `${G}${type}` && pred(s)));
    for (const t of [-1, 0, 3600, 3601]) expect(has('Authorizer', (s) => s.input.authorizerResultTtlInSeconds === t)).toBe(true);
    for (const t of [49, 50, 29000, 29001]) expect(has('Method', (s) => s.integration?.timeoutInMillis === t)).toBe(true);
    for (const v of ['3600', '3601']) expect(has('Stage', (s) => (s.patches ?? []).some((p) => p.path.endsWith('caching/ttlInSeconds') && p.value === v))).toBe(true);
    expect(has('Method', (s) => s.input.httpMethod === 'FOO')).toBe(true);
    expect(has('Resource', (s) => s.input.pathPart === 'a b')).toBe(true);
    expect(has('Stage', (s) => s.input.stageName === 'a-b')).toBe(true);
    expect(has('Model', (s) => s.input.name === 'm-4')).toBe(true);
    expect(has('UsagePlan', (s) => s.input.quota?.offset === 7 && s.input.quota?.period === 'WEEK')).toBe(true);
    expect(has('ApiKey', (s) => s.input.value === 'a'.repeat(19))).toBe(true);
    expect(has('RestApi', (s) => s.input.endpointConfiguration?.types?.length === 2)).toBe(true);
    expect(seen.some((steps) => steps.filter((s) => s.type === `${G}Resource`).length >= 2)).toBe(true);
    expect(seen.some((steps) => steps.some((s) => s.type === `${G}UsagePlanKey`))).toBe(true);
  });
});
