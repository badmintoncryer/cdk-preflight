# API Gateway v2: CreateIntegration / CreateStage / CreateAuthorizer / CreateRoute / CreateDomainName accept requests AWS rejects, and CreateApi / CreateStage / CreateIntegration reject requests AWS accepts

## What happened

The emulator's validation of the API Gateway v2 control plane differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, the reverse, or the same outcome with another message). Related but different: #608 (HTTP API RouteSelectionExpression) and #609 (WebSocket Lambda proxy PayloadFormatVersion 2.0).

**AWS rejects, the emulator accepts**

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| CreateIntegration on an HTTP API, `ConnectionType: INTERNET` (or omitted) with `ConnectionId: abc123` | BadRequestException `INTERNET ConnectionType does not support connection ids.` | accepted (stored as INTERNET + abc123) |
| CreateIntegration `HTTP_PROXY` on an HTTP API without `IntegrationMethod` | BadRequestException `HttpMethod parameter method must be specified for integrationType HTTPPROXY` | accepted |
| CreateIntegration `AWS_PROXY` subtype `SQS-SendMessage` without `CredentialsArn` | BadRequestException `Role ARN must be specified for AWS integration configuration with Subtype: SQS-SendMessage` | accepted |
| CreateIntegration subtype `EventBridge-PutEvent` (not a valid subtype) | BadRequestException `Operation: EventBridge-PutEvent is not supported.` | accepted |
| CreateIntegration `RequestParameters` key `badaction:header.x` | BadRequestException `Invalid mapping expression specified: ... [Invalid Request Actioned Parameter destination specified: badaction:header.x]` | accepted |
| CreateIntegration `ResponseParameters` `{"200":{"badaction:header.x":"y"}}` | BadRequestException `... [Invalid Response Actioned Parameter destination specified: badaction:header.x]` | accepted |
| CreateIntegration `ResponseParameters` status code `199` | BadRequestException `... [Status Code 199 is not valid.]` | accepted |
| CreateStage `AccessLogSettings.DestinationArn` a Firehose delivery stream ARN (`deliverystream/amazon-apigateway-x`) | BadRequestException `Access log destination must only contain characters a-z, A-Z, 0-9, '_', '-', '/', '.': 'deliverystream/amazon-apigateway-x'` | accepted |
| CreateStage `RouteSettings` for a route key the API does not have (`GET /nosuch`) | NotFoundException `Unable to find Route by key GET /nosuch within the provided RouteSettings` | accepted |
| CreateAuthorizer `REQUEST`, `AuthorizerResultTtlInSeconds: 1`, empty `IdentitySource` | BadRequestException `Identity source must be set if authorizer caching is enabled (TTL is greater than 0)` | accepted |
| CreateAuthorizer on an HTTP API, `IdentitySource: header.Authorization` (no `$request.`) | BadRequestException `Invalid identity source expression: header.Authorization. The source must be a request header, request querystring, stage variable or context parameter` | accepted |
| CreateAuthorizer on a WebSocket API, `IdentitySource: $request.header.Authorization` | BadRequestException `Invalid request identity source expression: $request.header.Authorization. The sources must be separated by comma, ...` | accepted |
| CreateAuthorizer `AuthorizerPayloadFormatVersion: 1.0` with `EnableSimpleResponses: true` | BadRequestException `EnableSimpleResponses can only be set for AuthorizerPayloadFormatVersion "2.0".` | accepted |
| CreateRoute `AuthorizationType: NONE` with `AuthorizationScopes: [foo]` | BadRequestException `Invalid Route authorization type specified. Authorization Scopes are only valid for COGNITO_USER_POOLS and JWT authorization types` | accepted |
| CreateDomainName `REGIONAL` with a certificate ARN in another Region (us-west-2 from us-east-1) | BadRequestException `Invalid certificate ARN: ... Certificate must be in 'us-east-1'.` | accepted |
| CreateDomainName `EndpointType: EDGE` | BadRequestException `EDGE endpoint type is not supported for APIGatewayV2 domainName` | accepted |

**AWS accepts, the emulator rejects**

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| CreateApi `Name` of 129 characters | accepted | `Invalid value for Name: must have length between 1 and 128, got 129.` |
| CreateApi `Description` of 1025 characters | accepted | `Invalid value for Description: must have length between 0 and 1024, got 1025.` |
| CreateApi `Version` of 65 characters | accepted | `Invalid value for Version: must have length between 1 and 64, got 65.` |
| CreateApi `CorsConfiguration.AllowMethods: [get]` (lower case) | accepted | `Method get is not supported` |
| CreateApi `CorsConfiguration` `AllowCredentials: true` with `AllowHeaders: [*]` (origin `https://example.com`) | accepted | `allow-credentials is not supported if 'allow-headers' is *` |
| same with `AllowMethods: [*]` | accepted | `allow-credentials is not supported if 'allow-methods' is *` |
| CreateApi WebSocket `RouteSelectionExpression: $request.header.x` or `$request.method` | accepted | `Unexpected variable in selection expression: $request.header.x` |
| CreateStage `Description` of 1025 characters | accepted | `Invalid value for Description: must have length less than or equal to 1024, got 1025.` |
| CreateStage `StageVariables: {a: "b c"}` | accepted | `Invalid value for StageVariables: the value of 'a' must match [A-Za-z0-9-._~:/?#&=,]+.` |
| CreateIntegration `PassthroughBehavior: NEVER` on an HTTP API `HTTP_PROXY` integration | accepted | `Currently, PassthroughBehavior is not permitted for APIs with a protocol type of HTTP` |

**Both reject, different message**

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| CreateIntegration `HTTP_PROXY`, `PayloadFormatVersion: 2.0` | `PayloadFormatVersion 2.0 is not supported for integration of type HTTP_PROXY` | `Unsupported PayloadFormatVersion: 2.0` |
| CreateRoute on an HTTP API, `ApiKeyRequired: true` | `ApiKeyRequired is not currently supported for HTTP APIs. Please set ApiKeyRequired to false for route null` | `Currently, ApiKeyRequired is not permitted for APIs with a protocol type of HTTP` |
| CreateIntegrationResponse on an HTTP API | `IntegrationResponses are currently not supported for this API protocol type. ...` | `Currently, Integration responses are not permitted for APIs with a protocol type of HTTP` |
| CreateRouteResponse on an HTTP API | `RouteResponses are currently not supported for this API protocol type. ...` | `Currently, Route responses are not permitted for APIs with a protocol type of HTTP` |
| CreateAuthorizer JWT, `Issuer: http://example.com` | `Invalid issuer: Issuer is not a valid URL for JWT Authorizer` | `Caught exception when connecting to http://example.com/.well-known/openid-configuration ...` |
| CreateAuthorizer `REQUEST` on an HTTP API without `AuthorizerPayloadFormatVersion` | `AuthorizerPayloadFormatVersion is a required parameter for REQUEST authorizer` | `AuthorizerPayloadFormatVersion is required for an authorizer of type REQUEST on an API whose ProtocolType is HTTP` |
| CreateAuthorizer `REQUEST` without `AuthorizerUri` | `AuthorizerUri is a required field in an Authorizer` | `AuthorizerUri is required for an authorizer of type REQUEST` |
| CreateStage `StageName: "bad stage"` | `Stage name only allows a-zA-Z0-9_` | `Invalid value for StageName: stage names can only contain alphanumeric characters, hyphens and underscores, or be the reserved name $default, got 'bad stage'.` |
| CreateStage `StageName` of 129 characters | `Stage name must be under 1024 characters` | `Invalid value for StageName: must have length between 1 and 128, got 129.` |
| CreateStage on an HTTP API, `ClientCertificateId: abc123` | `Client Certificates are currently not supported for APIs with a protocol type of HTTP` | `Currently, ClientCertificateId is not permitted for APIs with a protocol type of HTTP` |
| CreateStage `StageVariables: {a-b: v}` | `Invalid stage variable name: a-b.  Please use names with only word characters.` | `Invalid value for StageVariables: variable names can have alphanumeric and underscore characters, got 'a-b'.` |
| CreateIntegration on an HTTP API with `RequestTemplates` | `Currently, transformation templates are not supported for APIs with a protocol type of HTTP` | `Currently, RequestTemplates is not permitted for APIs with a protocol type of HTTP` |

## What you expected

The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce

Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: the same requests with the AWS CLI against API Gateway in us-east-1 on 2026-12-10 (the ConnectionId, ClientCertificateId, StageVariables name and RequestTemplates rows also through CloudFormation `AWS::ApiGatewayV2::*` deploys that rolled back with the AWS message). `ACC` is the account id; the Lambda function in the URIs need not exist.

```bash
H=$(aws apigatewayv2 create-api --name repro-h --protocol-type HTTP --query ApiId --output text)
W=$(aws apigatewayv2 create-api --name repro-w --protocol-type WEBSOCKET --route-selection-expression '$request.body.action' --query ApiId --output text)
URI="arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-1:$ACC:function:f/invocations"

# AWS rejects, the emulator accepts
aws apigatewayv2 create-integration --api-id $H --integration-type HTTP_PROXY --integration-method GET --integration-uri https://example.com --payload-format-version 1.0 --connection-type INTERNET --connection-id abc123
aws apigatewayv2 create-integration --api-id $H --integration-type HTTP_PROXY --integration-uri https://example.com --payload-format-version 1.0
aws apigatewayv2 create-integration --api-id $H --integration-type AWS_PROXY --integration-subtype SQS-SendMessage --payload-format-version 1.0 --request-parameters QueueUrl=https://q,MessageBody='$request.body'
aws apigatewayv2 create-integration --api-id $H --integration-type AWS_PROXY --integration-subtype EventBridge-PutEvent --payload-format-version 1.0 --credentials-arn arn:aws:iam::$ACC:role/r --request-parameters Detail='$request.body',DetailType=x,Source=y
aws apigatewayv2 create-integration --api-id $H --integration-type HTTP_PROXY --integration-method GET --integration-uri https://example.com --payload-format-version 1.0 --request-parameters 'badaction:header.x=y'
aws apigatewayv2 create-integration --api-id $H --integration-type HTTP_PROXY --integration-method GET --integration-uri https://example.com --payload-format-version 1.0 --response-parameters '{"200":{"badaction:header.x":"y"}}'
aws apigatewayv2 create-integration --api-id $H --integration-type HTTP_PROXY --integration-method GET --integration-uri https://example.com --payload-format-version 1.0 --response-parameters '{"199":{"append:header.x":"y"}}'
aws apigatewayv2 create-stage --api-id $H --stage-name s1 --access-log-settings "DestinationArn=arn:aws:firehose:us-east-1:$ACC:deliverystream/amazon-apigateway-x,Format=\$context.requestId"
aws apigatewayv2 create-route --api-id $H --route-key 'GET /a'
aws apigatewayv2 create-stage --api-id $H --stage-name s2 --route-settings '{"GET /nosuch":{"ThrottlingBurstLimit":1}}'
aws apigatewayv2 create-authorizer --api-id $H --name a1 --authorizer-type REQUEST --identity-source '[]' --authorizer-payload-format-version 2.0 --authorizer-result-ttl-in-seconds 1 --authorizer-uri $URI
aws apigatewayv2 create-authorizer --api-id $H --name a2 --authorizer-type REQUEST --identity-source header.Authorization --authorizer-payload-format-version 2.0 --authorizer-uri $URI
aws apigatewayv2 create-authorizer --api-id $W --name a5 --authorizer-type REQUEST --identity-source '$request.header.Authorization' --authorizer-uri $URI
aws apigatewayv2 create-authorizer --api-id $H --name a4 --authorizer-type REQUEST --identity-source '$request.header.Authorization' --authorizer-payload-format-version 1.0 --enable-simple-responses --authorizer-uri $URI
aws apigatewayv2 create-route --api-id $H --route-key 'GET /scopes' --authorization-type NONE --authorization-scopes foo
aws apigatewayv2 create-domain-name --domain-name repro1.example.com --domain-name-configurations CertificateArn=arn:aws:acm:us-west-2:$ACC:certificate/11111111-2222-3333-4444-555555555555,EndpointType=REGIONAL
aws apigatewayv2 create-domain-name --domain-name repro2.example.com --domain-name-configurations CertificateArn=arn:aws:acm:us-east-1:$ACC:certificate/11111111-2222-3333-4444-555555555555,EndpointType=EDGE

# AWS accepts, the emulator rejects
aws apigatewayv2 create-api --name $(printf 'a%.0s' $(seq 129)) --protocol-type HTTP
aws apigatewayv2 create-api --name repro-d --protocol-type HTTP --description $(printf 'a%.0s' $(seq 1025))
aws apigatewayv2 create-api --name repro-v --protocol-type HTTP --api-version $(printf 'a%.0s' $(seq 65))
aws apigatewayv2 create-api --name repro-c1 --protocol-type HTTP --cors-configuration AllowMethods=get
aws apigatewayv2 create-api --name repro-c2 --protocol-type HTTP --cors-configuration 'AllowCredentials=true,AllowHeaders=*,AllowOrigins=https://example.com'
aws apigatewayv2 create-api --name repro-c3 --protocol-type HTTP --cors-configuration 'AllowCredentials=true,AllowMethods=*,AllowOrigins=https://example.com'
aws apigatewayv2 create-api --name repro-w1 --protocol-type WEBSOCKET --route-selection-expression '$request.header.x'
aws apigatewayv2 create-stage --api-id $H --stage-name s3 --description $(printf 'a%.0s' $(seq 1025))
aws apigatewayv2 create-stage --api-id $H --stage-name s4 --stage-variables 'a=b c'
aws apigatewayv2 create-integration --api-id $H --integration-type HTTP_PROXY --integration-method GET --integration-uri https://example.com --payload-format-version 1.0 --passthrough-behavior NEVER
```

## Emulator version

```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround

We use the emulator as a first-pass oracle to screen API Gateway v2 validation rules before confirming them on AWS. Each difference either hides a real AWS rejection or reports one AWS does not make. Workaround: we confirm these cases on AWS directly.
