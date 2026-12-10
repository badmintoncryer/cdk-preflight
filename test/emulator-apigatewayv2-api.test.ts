// emulator-sweep の API Gateway v2 マッパー（scripts/emulator/apigatewayv2-api.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  apigatewayv2Api, order, RESPONSE_PARAMETERS, returnedView, roundTripView, STACK_NAME, Step, toApiInput, TOKEN,
} from '../scripts/emulator/apigatewayv2-api';
import { canonicalJson, MapperError, subsetMismatches } from '../scripts/emulator/family';

const V2 = 'AWS::ApiGatewayV2::';
const api = (props: Record<string, unknown> = { Name: 'h', ProtocolType: 'HTTP' }) => ({ Type: `${V2}Api`, Properties: props });
const tpl = (res: Record<string, unknown>) => ({ Resources: { Api: api(), ...res } });
const stepOf = (steps: Step[], id: string) => steps.find((s) => s.id === id)!;

describe('emulator-sweep API Gateway v2 mapper', () => {
  test('resources are created in dependency order, ties by logical id', () => {
    const t = {
      Resources: {
        Z: { Type: `${V2}Route`, Properties: { ApiId: { Ref: 'Api' }, RouteKey: 'GET /a', Target: { 'Fn::Sub': 'integrations/${In}' } } },
        In: { Type: `${V2}Integration`, Properties: { ApiId: { Ref: 'Api' }, IntegrationType: 'MOCK' } },
        Api: api(),
        St: { Type: `${V2}Stage`, Properties: { ApiId: { Ref: 'Api' }, StageName: 's' }, DependsOn: 'Z' },
      },
    };
    expect(order(t.Resources)).toEqual(['Api', 'In', 'Z', 'St']);
    const steps = toApiInput(t);
    expect(stepOf(steps, 'Z').input).toEqual({ ApiId: TOKEN.ref('Api'), RouteKey: 'GET /a', Target: `integrations/${TOKEN.ref('In')}` });
    expect(steps.every((s) => s.judged)).toBe(true);
  });

  test('CloudFormation names map to the API names; omitted properties are not invented', () => {
    const steps = toApiInput(tpl({
      X: {
        Type: `${V2}Authorizer`,
        Properties: {
          ApiId: { Ref: 'Api' },
          Name: 'a',
          AuthorizerType: 'JWT',
          IdentitySource: ['$request.header.Authorization'],
          JwtConfiguration: { Issuer: 'https://example.com', Audience: ['aud'] },
          AuthorizerResultTtlInSeconds: '0',
        },
      },
    }));
    expect(stepOf(steps, 'Api').input).toEqual({ Name: 'h', ProtocolType: 'HTTP' });
    expect(stepOf(steps, 'X').input).toEqual({
      ApiId: TOKEN.ref('Api'),
      Name: 'a',
      AuthorizerType: 'JWT',
      IdentitySource: ['$request.header.Authorization'],
      JwtConfiguration: { Issuer: 'https://example.com', Audience: ['aud'] },
      AuthorizerResultTtlInSeconds: 0,
    });
  });

  test('Integration.ResponseParameters lists become the API map; a duplicate destination is an error', () => {
    expect(RESPONSE_PARAMETERS({ 200: { ResponseParameters: [{ Destination: 'append:header.x', Source: 'y' }, { Destination: 'overwrite:statuscode', Source: '204' }] } }, {}, 'R'))
      .toEqual({ 200: { 'append:header.x': 'y', 'overwrite:statuscode': '204' } });
    expect(() => RESPONSE_PARAMETERS({ 200: { ResponseParameters: [{ Destination: 'a:header.x', Source: 'y' }, { Destination: 'a:header.x', Source: 'z' }] } }, {}, 'R'))
      .toThrow(MapperError);
  });

  test('a Model schema object is sent as JSON, a string as is; the round trip compares it as JSON', () => {
    const steps = toApiInput(tpl({ M: { Type: `${V2}Model`, Properties: { ApiId: { Ref: 'Api' }, Name: 'm', Schema: { type: 'object' } } } }));
    expect(stepOf(steps, 'M').input.Schema).toBe('{"type":"object"}');
    const sent = roundTripView(`${V2}Model`, stepOf(steps, 'M').input);
    expect(sent).toEqual({ Name: 'm', Schema: { type: 'object' } });
    expect(subsetMismatches(canonicalJson(sent), canonicalJson(returnedView(`${V2}Model`, { Name: 'm', Schema: '{\n  "type" : "object"\n}', ModelId: 'x' })))).toEqual([]);
  });

  test('pseudo parameters, Fn::Sub over resources and GetAtt become call-time tokens', () => {
    const steps = toApiInput({
      Resources: {
        Api: api({ Name: { Ref: 'AWS::StackName' }, ProtocolType: 'HTTP' }),
        Pool: { Type: 'AWS::Cognito::UserPool', Properties: { UserPoolName: 'p' } },
        X: {
          Type: `${V2}Authorizer`,
          Properties: {
            ApiId: { Ref: 'Api' },
            Name: 'a',
            AuthorizerType: 'JWT',
            IdentitySource: ['$request.header.Authorization'],
            JwtConfiguration: { Issuer: { 'Fn::Sub': 'https://cognito-idp.${AWS::Region}.amazonaws.com/${Pool}' }, Audience: [{ 'Fn::GetAtt': ['Pool', 'Arn'] }] },
          },
        },
      },
    });
    expect(stepOf(steps, 'Api').input.Name).toBe(STACK_NAME);
    expect(stepOf(steps, 'Pool')).toMatchObject({ judged: false, input: { PoolName: 'p' } });
    expect(stepOf(steps, 'X').input.JwtConfiguration).toEqual({
      Issuer: `https://cognito-idp.${TOKEN.region}.amazonaws.com/${TOKEN.ref('Pool')}`, Audience: [TOKEN.att('Pool', 'Arn')],
    });
  });

  test('VPC link subnet and security group literals are replaced, other strings are sent as written', () => {
    const steps = toApiInput({ Resources: { V: { Type: `${V2}VpcLink`, Properties: { Name: 'v', SubnetIds: ['subnet-0123456789abcdef0', 'subnet-bad'], SecurityGroupIds: ['sg-7d699f61'] } } } });
    expect(stepOf(steps, 'V').input).toEqual({ Name: 'v', SubnetIds: [TOKEN.subnet('subnet-0123456789abcdef0'), 'subnet-bad'], SecurityGroupIds: [TOKEN.sg('sg-7d699f61')] });
  });

  test('the bench certificate parameter becomes a certificate token; other dynamic references are errors', () => {
    const dn = (arn: unknown) => ({ Resources: { D: { Type: `${V2}DomainName`, Properties: { DomainName: 'x.example.com', DomainNameConfigurations: [{ CertificateArn: arn, EndpointType: 'REGIONAL' }] } } } });
    expect(stepOf(toApiInput(dn('{{resolve:ssm:/cdkpf/fixtures/acm/wildcard-appnao-com}}')), 'D').input.DomainNameConfigurations[0].CertificateArn).toBe(TOKEN.cert);
    expect(() => toApiInput(dn('{{resolve:ssm:/other}}'))).toThrow(MapperError);
  });

  test('Body goes to ImportApi; BodyS3Location and Body next to other properties are errors', () => {
    const s = toApiInput({ Resources: { Api: api({ Body: { openapi: '3.0.1' }, FailOnWarnings: true }) } })[0];
    expect(s).toMatchObject({ importApi: true, input: { Body: '{"openapi":"3.0.1"}', FailOnWarnings: true } });
    expect(() => toApiInput({ Resources: { Api: api({ BodyS3Location: { Bucket: 'b', Key: 'k' } }) } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { Api: api({ Body: {}, Name: 'n' }) } })).toThrow(MapperError);
  });

  test('unknown fields, unmapped intrinsics, resources and template sections are errors, never dropped', () => {
    expect(() => toApiInput({ Resources: { Api: api({ Name: 'h', ProtocolType: 'HTTP', Foo: 1 }) } })).toThrow(MapperError);
    expect(() => toApiInput(tpl({ R: { Type: `${V2}Route`, Properties: { ApiId: { Ref: 'Api' }, RouteKey: { 'Fn::Join': ['', ['GET /a']] } } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ R: { Type: `${V2}Route`, Properties: { ApiId: { Ref: 'Nope' }, RouteKey: 'GET /a' } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ S: { Type: `${V2}Stage`, Properties: { ApiId: { Ref: 'Api' }, StageName: 's', AccessLogSettings: { DestinationArn: 'a', Extra: 1 } } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ S: { Type: `${V2}Stage`, Properties: { ApiId: { Ref: 'Api' }, StageName: 's', AccessPolicyId: 'x' } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ L: { Type: 'AWS::ElasticLoadBalancingV2::Listener', Properties: {} } }))).toThrow(MapperError);
    expect(() => toApiInput({ Parameters: {}, Resources: { Api: api() } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { Pool: { Type: 'AWS::Cognito::UserPool', Properties: {} } } })).toThrow(MapperError);
    expect(() => toApiInput(tpl({ I: { Type: `${V2}Integration`, Properties: { ApiId: { Ref: 'Api' }, TimeoutInMillis: 'soon' } } }))).toThrow(MapperError);
  });

  test('selects only API Gateway v2 rules', () => {
    expect(apigatewayv2Api.selectRules(['pf-apigwv2-http-route-key', 'pf-apigw-x', 'pf-s3-website-empty-condition'])).toEqual(['pf-apigwv2-http-route-key']);
  });

  test('every target fixture maps (or is declared not applicable), and the mutants cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'apigatewayv2');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-apigwv2-'));
    expect(ids.length).toBeGreaterThanOrEqual(40);
    const seen: Step[][] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      if (apigatewayv2Api.notApplicable?.[id]) continue;
      for (const k of ['pass', 'fail']) expect(() => toApiInput(read(k))).not.toThrow();
      for (const [, t] of apigatewayv2Api.mutants(id, read('pass'), read('fail'))) {
        try { seen.push(toApiInput(t)); } catch (e) { if (!(e instanceof MapperError)) throw e; }
      }
    }
    const has = (type: string, pred: (input: any) => boolean) => seen.some((steps) => steps.some((s) => s.type === `${V2}${type}` && pred(s.input)));
    for (const t of [49, 50, 29000, 29001, 30000, 30001]) expect(has('Integration', (i) => i.TimeoutInMillis === t)).toBe(true);
    for (const t of [-1, 0, 3600, 3601]) expect(has('Authorizer', (i) => i.AuthorizerResultTtlInSeconds === t)).toBe(true);
    expect(has('Api', (i) => i.ProtocolType === 'WEBSOCKET' && i.RouteSelectionExpression === undefined)).toBe(true);
    expect(has('Api', (i) => i.ProtocolType === 'HTTP' && i.RouteSelectionExpression === '$request.body.action')).toBe(true);
    expect(has('Api', (i) => i.CorsConfiguration?.AllowCredentials === true && i.CorsConfiguration?.AllowOrigins?.[0] === '*')).toBe(true);
    expect(has('Route', (i) => i.RouteKey === 'BADVERB /a')).toBe(true);
    expect(has('Stage', (i) => i.StageName === 'bad stage')).toBe(true);
    expect(has('Model', (i) => i.Name === 'p-m3')).toBe(true);
    expect(has('VpcLink', (i) => Array.isArray(i.SubnetIds) && i.SubnetIds.length === 0)).toBe(true);
    expect(seen.some((steps) => steps.filter((s) => s.type === `${V2}Stage`).length >= 2)).toBe(true);
    expect(seen.some((steps) => steps.some((s) => s.type === `${V2}Deployment`))).toBe(true);
  });
});
