## What happened


The emulator's `CreateHealthCheck` validation differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, the reverse, or the message differs). AWS checks which fields each health check `Type` may carry; the emulator accepts most of them on any type.

| HealthCheckConfig (CreateHealthCheck) | AWS | Emulator 1.0.1111 |
|---|---|---|
| `Type: HTTP` + `SearchString: "ok"` | InvalidInput `HTTP health checks must not have a search string specified.` | accepted |
| `Type: TCP` + `ResourcePath: "/health"` | InvalidInput `TCP health checks must not have a resource path specified.` | accepted |
| `Type: HTTP` + `EnableSNI: true` | InvalidInput `Invalid parameter : Health checks with HTTP type must not enable SNI support.` | accepted |
| `Type: HTTP` + `HealthThreshold: 1` | InvalidInput `Invalid parameter : Only calculated health checks can have a health threshold specified.` | accepted |
| `Type: HTTP` + `ChildHealthChecks: [<live id>]` | InvalidInput `Invalid parameter : Only calculated health checks can have child health checks specified.` | accepted |
| `Type: HTTP` + `InsufficientDataHealthStatus: Healthy` | InvalidInput `Invalid parameter : Basic health checks must not have an insufficient data health state specified.` | accepted |
| `Type: HTTP` + `AlarmIdentifier: {Name, Region}` | InvalidInput `Invalid parameter : Basic health checks must not have an metric region specified.` | accepted |
| `Type: CALCULATED` + `IPAddress: "8.8.8.8"` | InvalidInput `Invalid parameter : Calculated health checks must not have an IP address specified.` | accepted |
| `Type: CALCULATED` + `Regions: [us-east-1, us-west-1, eu-west-1]` | InvalidInput `Invalid parameter : Calculated health checks must not have regions specified.` | accepted |
| `Type: CALCULATED` whose child is another live `CALCULATED` health check | InvalidInput `Invalid parameter : Child health check IDs do not exist or are deleted: <id>` | accepted |
| `Type: HTTP` + `IPAddress: "203.0.113.10"` (documentation range, RFC 5737) | InvalidInput `IPv4 address 203.0.113.10 is forbidden` | accepted (`10.0.0.10` is rejected correctly) |
| `Type: CLOUDWATCH_METRIC`, `AlarmIdentifier.Name` of an alarm that does not exist | InvalidInput `The specified CloudWatch alarm doesn't exist. Name: <name>, region: us-east-1` | accepted (the alarm is never looked up) |
| `Type: HTTP_STR_MATCH` + `SearchString: ""` | accepted | InvalidInput `Invalid request: a HTTP_STR_MATCH health check must specify HealthCheckConfig.SearchString` |
| `Type: HTTP` + `FullyQualifiedDomainName: ""` | InvalidInput `FATAL problem: DomainNameEmpty (Domain name is empty) encountered with ''` | rejected, but with `Invalid request: a HTTP health check must specify HealthCheckConfig.IPAddress or HealthCheckConfig.FullyQualifiedDomainName` |
| `Type: HTTP` with neither `IPAddress` nor `FullyQualifiedDomainName` | InvalidInput `Invalid parameter : IP address and fully qualified domain name can not be both empty.` | rejected, different message (as above) |

Related message differences: a missing `SearchString`, `AlarmIdentifier` or `RoutingControlArn`, and `Port` on a CALCULATED / CLOUDWATCH_METRIC check, are rejected by both, but the emulator's messages (`Invalid request: ... must specify HealthCheckConfig.X`, `HealthCheckConfig.Port cannot be specified for a CALCULATED health check`) differ from AWS's (`String match health checks must have a search string specified.`, `Alarm identifier must not be null.`, `Routing control ARN must not be null`, `Invalid parameter : Calculated health checks must not have a port specified.`).

## What you expected


The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce


Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: the same requests with the AWS CLI against Route 53 on 2026-12-09 (the type-specific rows also make CloudFormation `AWS::Route53::HealthCheck` deploys fail).

```bash
hc() { aws route53 create-health-check --caller-reference "repro-$RANDOM-$RANDOM" --health-check-config "$1"; }
CHILD=$(hc '{"Type":"HTTP","FullyQualifiedDomainName":"example.com","Port":80}' | jq -r .HealthCheck.Id)
CALC=$(hc "{\"Type\":\"CALCULATED\",\"HealthThreshold\":1,\"ChildHealthChecks\":[\"$CHILD\"]}" | jq -r .HealthCheck.Id)

# AWS rejects all of these; the emulator accepts them
hc '{"Type":"HTTP","FullyQualifiedDomainName":"example.com","SearchString":"ok"}'
hc '{"Type":"TCP","FullyQualifiedDomainName":"example.com","Port":80,"ResourcePath":"/health"}'
hc '{"Type":"HTTP","FullyQualifiedDomainName":"example.com","EnableSNI":true}'
hc '{"Type":"HTTP","FullyQualifiedDomainName":"example.com","HealthThreshold":1}'
hc "{\"Type\":\"HTTP\",\"FullyQualifiedDomainName\":\"example.com\",\"ChildHealthChecks\":[\"$CHILD\"]}"
hc '{"Type":"HTTP","FullyQualifiedDomainName":"example.com","InsufficientDataHealthStatus":"Healthy"}'
hc '{"Type":"HTTP","FullyQualifiedDomainName":"example.com","AlarmIdentifier":{"Name":"x","Region":"us-east-1"}}'
hc "{\"Type\":\"CALCULATED\",\"HealthThreshold\":1,\"ChildHealthChecks\":[\"$CHILD\"],\"IPAddress\":\"8.8.8.8\"}"
hc "{\"Type\":\"CALCULATED\",\"HealthThreshold\":1,\"ChildHealthChecks\":[\"$CHILD\"],\"Regions\":[\"us-east-1\",\"us-west-1\",\"eu-west-1\"]}"
hc "{\"Type\":\"CALCULATED\",\"HealthThreshold\":1,\"ChildHealthChecks\":[\"$CALC\"]}"
hc '{"Type":"HTTP","IPAddress":"203.0.113.10"}'
hc '{"Type":"CLOUDWATCH_METRIC","AlarmIdentifier":{"Name":"no-such-alarm","Region":"us-east-1"},"InsufficientDataHealthStatus":"Healthy"}'

# AWS accepts this; the emulator rejects it
hc '{"Type":"HTTP_STR_MATCH","FullyQualifiedDomainName":"example.com","SearchString":""}'

# both reject, with different messages
hc '{"Type":"HTTP","FullyQualifiedDomainName":""}'
hc '{"Type":"HTTP","Port":80}'
```

## Emulator version


```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround


We use the emulator as a first-pass oracle to screen Route 53 health check validation rules before confirming them on AWS. Because the emulator accepts the type-specific fields on any type, 17 of our 32 `AWS::Route53::HealthCheck` rules cannot be screened with it at all, and each other difference either hides a real AWS rejection or reports one AWS does not make. Workaround: we confirm these cases on AWS directly.
