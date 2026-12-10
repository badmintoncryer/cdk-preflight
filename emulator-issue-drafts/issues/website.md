## What happened


The emulator's validation differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, or the reverse, or the message differs).

| Request (PutBucketWebsite) | AWS | Emulator 1.0.1164 |
|---|---|---|
| `Redirect.HttpRedirectCode: "306"` or `"309"` (any 3xx other than 301-305, 307, 308) | InvalidRequest `The provided HTTP redirect code (306) is not valid. Valid codes are 3XX except 300.` | accepted |
| `Condition.HttpErrorCodeReturnedEquals: "418"` or `"506"` (AWS accepts only 400-417 and 500-505) | InvalidRequest `The provided HTTP error code (418) is not valid. Valid codes are 4XX or 5XX.` | accepted |
| `RoutingRules[].Redirect.HostName: ""` | `The HostName cannot be blank. To redirect within the same domain, the element should not be present.` | accepted |
| `RedirectAllRequestsTo.HostName: ""` | `A host name must be provided to redirect all requests (e.g. "example.com").` | accepted |
| `RedirectAllRequestsTo` with `RoutingRules: []` (empty `<RoutingRules/>`) | MalformedXML | accepted |
| `IndexDocument.Suffix: " "` (one space) | accepted | InvalidArgument `The IndexDocument Suffix is not well formed` |
| empty `HttpRedirectCode` / `HttpErrorCodeReturnedEquals` | message says code `(0)` | message says code `()` |

## What you expected


The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce


Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: same requests with the AWS CLI against S3 in us-east-1 on 2026-12-09 (most also confirmed through CloudFormation `AWS::S3::Bucket` deploys that rolled back with the same message).

```bash
aws s3api create-bucket --bucket website-repro
aws s3api put-bucket-website --bucket website-repro --website-configuration '{"IndexDocument":{"Suffix":"index.html"},"RoutingRules":[{"Redirect":{"HostName":"example.com","HttpRedirectCode":"306"}}]}'
aws s3api put-bucket-website --bucket website-repro --website-configuration '{"IndexDocument":{"Suffix":"index.html"},"RoutingRules":[{"Condition":{"HttpErrorCodeReturnedEquals":"418"},"Redirect":{"HostName":"example.com"}}]}'
aws s3api put-bucket-website --bucket website-repro --website-configuration '{"IndexDocument":{"Suffix":"index.html"},"RoutingRules":[{"Redirect":{"HostName":""}}]}'
aws s3api put-bucket-website --bucket website-repro --website-configuration '{"RedirectAllRequestsTo":{"HostName":""}}'
aws s3api put-bucket-website --bucket website-repro --website-configuration '{"RedirectAllRequestsTo":{"HostName":"example.com"},"RoutingRules":[]}'
aws s3api put-bucket-website --bucket website-repro --website-configuration '{"IndexDocument":{"Suffix":" "}}'
```
The first five succeed on the emulator and fail on AWS; the last fails on the emulator and succeeds on AWS.

## Emulator version


```
Version: 1.0.1164
Release date: 2026.12.09
Commit: f54c039a66e39b3fb21bf049c3128d5a9686969e
```

## Impact and workaround


We use the emulator as a first-pass oracle to screen S3 validation rules before confirming them on AWS. Each difference either hides a real AWS rejection or reports one AWS does not make. Workaround: we confirm these cases on AWS directly.
