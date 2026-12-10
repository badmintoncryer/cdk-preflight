## What happened


The emulator's validation differs from AWS for the requests below (rows where AWS rejects and the emulator accepts, or the reverse).

| Request (CreateDocument) | AWS | Emulator 1.0.1111 |
|---|---|---|
| `--document-type Command`, schema 2.2 step with `"action":"aws:doesNotExist"` | InvalidDocumentContent `Unknown plugin name: aws:doesNotExist` | accepted |
| schema 2.2 content, `--document-type` omitted | InvalidDocumentSchemaVersion `Document type is required for schema version 2.2` | accepted |
| `--document-type Command --document-format TEXT` (iCalendar content) | ValidationException `Invalid document format: TEXT` | accepted |
| `--document-type ChangeCalendar` with JSON content (default format) | InvalidDocumentContent `Document format 'JSON' is not supported.` | accepted |
| `--document-type ApplicationConfiguration` without `--requires` | ValidationException `DocumentRequires cannot be empty when creating a document of type ApplicationConfiguration` | accepted |
| `--document-type Policy`, `"schemaVersion":"1.0"` | InvalidDocumentSchemaVersion `1.0 is not a valid schema version for Policy document type` | accepted |
| `--document-type Policy`, `"schemaVersion":"2.2"` (aws:softwareInventory step) | accepted | InvalidDocumentSchemaVersion `Document schema version '2.2' isn't supported for a Policy document; the supported schema versions are 1.0, 2.0` |
| `--document-type Command`, `"schemaVersion":"1.0"` with `runtimeConfig` | accepted | InvalidDocumentSchemaVersion `Document schema version '1.0' isn't supported for a Command document; the supported schema versions are 1.2, 2.0, 2.2` |
| `--name awsx-repro` or `--name AWSEC2x-repro` | accepted (AWS rejects `aws-`, `amazon`, `amzn` prefixes: `Invalid document name amazonx-...`) | ValidationException `Name '...' is prefixed with 'aws': the prefixes aws amazon amzn AWSEC2 AWSConfigRemediation AWSSupport are reserved ...` |

## What you expected


The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce


Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: the same requests with the AWS CLI against SSM in us-east-1 on 2026-12-09 (the first five also confirmed through CloudFormation `AWS::SSM::Document` deploys that rolled back with the same message).

```bash
CMD='{"schemaVersion":"2.2","description":"d","mainSteps":[{"action":"aws:runShellScript","name":"run","inputs":{"runCommand":["echo hi"]}}]}'
CAL=$'BEGIN:VCALENDAR\r\nPRODID:-//AWS//Change Calendar 1.0//EN\r\nVERSION:2.0\r\nX-CALENDAR-TYPE:DEFAULT_OPEN\r\nX-WR-CALDESC:\r\nEND:VCALENDAR\r\n'
aws ssm create-document --name r1 --document-type Command --content '{"schemaVersion":"2.2","description":"d","mainSteps":[{"action":"aws:doesNotExist","name":"run","inputs":{}}]}'
aws ssm create-document --name r2 --content "$CMD"
aws ssm create-document --name r3 --document-type Command --document-format TEXT --content "$CAL"
aws ssm create-document --name r4 --document-type ChangeCalendar --content "$CMD"
aws ssm create-document --name r5 --document-type ApplicationConfiguration --content '{"schemaVersion":"1.0","key":"v"}'
aws ssm create-document --name r6 --document-type Policy --content '{"schemaVersion":"1.0","description":"d","mainSteps":[{"action":"aws:softwareInventory","name":"inv","inputs":{"applications":"Enabled"}}]}'
aws ssm create-document --name r7 --document-type Policy --content '{"schemaVersion":"2.2","description":"d","mainSteps":[{"action":"aws:softwareInventory","name":"inv","inputs":{"applications":"Enabled"}}]}'
aws ssm create-document --name r8 --document-type Command --content '{"schemaVersion":"1.0","description":"d","runtimeConfig":{"aws:runShellScript":{"properties":[{"runCommand":["echo hi"]}]}}}'
aws ssm create-document --name awsx-repro --document-type Command --content "$CMD"
```
r1-r6 succeed on the emulator and fail on AWS; r7, r8 and awsx-repro fail on the emulator and succeed on AWS.

## Emulator version


```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround


We use the emulator as a first-pass oracle to screen SSM document rules before confirming them on AWS. Each difference either hides a real AWS rejection or reports one AWS does not make. Workaround: we confirm these cases on AWS directly.
