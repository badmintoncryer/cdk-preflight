## What happened


The emulator's ChangeResourceRecordSets validation differs from AWS for the requests below. In every row except the last, AWS rejects the change and the emulator accepts it. In the last row, AWS accepts the change and the emulator rejects it. Each request is one `CREATE` change in a public hosted zone unless the row says otherwise.

| Request (ChangeResourceRecordSets CREATE) | AWS | Emulator 1.0.1111 |
|---|---|---|
| Name with a space (`sp ace.repro.example`) | InvalidChangeBatch `FATAL problem: UnsupportedCharacter (Value contains unsupported characters) encountered with ' '` | accepted (the record is then listed under an escaped name) |
| `SetIdentifier` + `MultiValueAnswer: false` | InvalidChangeBatch `The MultiRecordAnswer boolean may not be false if present. No changes made.` | accepted |
| CAA `0 badtag "x"` | `FATAL problem: CAARRDATAInvalidTag (Invalid tag)` | accepted |
| TLSA certificate usage `4` | `FATAL problem: TLSAInvalidValue (Invalid value ...)` | accepted |
| NAPTR with unquoted flags (`100 10 U "E2U+sip" "..." .`) | `FATAL problem: NAPTRRRDATANotValid (Invalid NAPTR ...)` | accepted |
| TXT `"\777"` (octal escape above `\377`) | `FATAL problem: UnsupportedCharacter (Value contains unsupported characters)` | accepted |
| SSHFP fingerprint type `9` | `FATAL problem: SSHFPInvalidValue (Invalid value ...)` | accepted |
| HTTPS `1 . foo=bar` (unknown SvcParam key) | `FATAL problem: SVCBInvalidFieldValue (Invalid value ...)` | accepted |
| `Failover: PRIMARY`, no alias and no `HealthCheckId` | `A non-alias primary ResourceRecordSet must have an associated health check. No changes made.` | accepted |
| Two weighted record sets (same name and type) with TTL 60 and 120 in one batch | `... cannot be created as weighted sets must contain the same TTL` | accepted |
| Two latency record sets with the same name, type and `Region` in one batch | `... cannot be created because a latency RRSet with the same name, type and region already exists` | accepted |
| `GeoProximityLocation.Coordinates.Latitude: "90.01"` | InvalidInput `cvc-pattern-valid: Value '90.01' is not facet-valid with respect to pattern '[-+]?(90\|[0-8]{0,1}[0-9](\.[0-9]{0,2})?)' for type 'Latitude'` | accepted (`"47.611"` is rejected, so only the range part of the pattern is missing) |
| `GeoProximityLocation.AWSRegion: "xx-fake-1"` | `Cannot find GeoProximityLocation with AWSRegion = xx-fake-1. No changes made.` | accepted |
| DS record with `SetIdentifier` + `Failover` (or `Weight`) | accepted | InvalidChangeBatch `[RRSet with DNS name sub.repro.example., type DS, SetIdentifier s1 cannot be created because this type of RRSet is not supported.]` |

Also accepted by the emulator and rejected by AWS (same pattern, measured through CloudFormation `AWS::Route53::RecordSet` / `RecordSetGroup` deploys): more than 100 weighted or 30 geoproximity record sets for one name and type; the 32,000-character RDATA limit of a batch; names longer than 255 octets; NS records with a wildcard name; an NS alias that targets a record in the same zone; CIDR routing in a private hosted zone; health checks on a simple record in a private hosted zone; mixed latency and non-latency record sets for one name and type; and a duplicate geolocation.

## What you expected


The AWS column above: the emulator should accept and reject the same changes as AWS, with AWS's error code and message.

## Steps to reproduce


Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: the space, MultiValueAnswer and DS rows were measured on 2026-12-09 with the same CLI calls against Route 53 in a throwaway hosted zone. The other rows come from CloudFormation deploys (2026-09 to 2026-12, us-east-1 or ap-northeast-1) that rolled back with the quoted Route 53 message.

```bash
ZID=$(aws route53 create-hosted-zone --name repro.example --caller-reference r$RANDOM --query HostedZone.Id --output text)
c() { aws route53 change-resource-record-sets --hosted-zone-id $ZID --change-batch "{\"Changes\":[{\"Action\":\"CREATE\",\"ResourceRecordSet\":$1}]}"; }
c '{"Name":"sp ace.repro.example","Type":"A","TTL":60,"ResourceRecords":[{"Value":"192.0.2.1"}]}'
c '{"Name":"m.repro.example","Type":"A","TTL":60,"ResourceRecords":[{"Value":"192.0.2.1"}],"SetIdentifier":"s1","MultiValueAnswer":false}'
c '{"Name":"caa.repro.example","Type":"CAA","TTL":60,"ResourceRecords":[{"Value":"0 badtag \"x\""}]}'
c '{"Name":"_443._tcp.repro.example","Type":"TLSA","TTL":60,"ResourceRecords":[{"Value":"4 1 1 abababababababababababababababababababababababababababababababab"}]}'
c '{"Name":"n.repro.example","Type":"NAPTR","TTL":60,"ResourceRecords":[{"Value":"100 10 U \"E2U+sip\" \"!^.*$!sip:info@example.com!\" ."}]}'
c '{"Name":"t.repro.example","Type":"TXT","TTL":60,"ResourceRecords":[{"Value":"\"\\777\""}]}'
c '{"Name":"s.repro.example","Type":"SSHFP","TTL":60,"ResourceRecords":[{"Value":"1 9 abababababababababababababababababababab"}]}'
c '{"Name":"h.repro.example","Type":"HTTPS","TTL":60,"ResourceRecords":[{"Value":"1 . foo=bar"}]}'
c '{"Name":"f.repro.example","Type":"A","TTL":60,"ResourceRecords":[{"Value":"192.0.2.1"}],"SetIdentifier":"s1","Failover":"PRIMARY"}'
c '{"Name":"g.repro.example","Type":"A","TTL":60,"ResourceRecords":[{"Value":"192.0.2.1"}],"SetIdentifier":"s1","GeoProximityLocation":{"Coordinates":{"Latitude":"90.01","Longitude":"0"}}}'
c '{"Name":"g2.repro.example","Type":"A","TTL":60,"ResourceRecords":[{"Value":"192.0.2.1"}],"SetIdentifier":"s1","GeoProximityLocation":{"AWSRegion":"xx-fake-1"}}'
c '{"Name":"sub.repro.example","Type":"DS","TTL":60,"ResourceRecords":[{"Value":"12345 8 2 abababababababababababababababababababababababababababababababab"}],"SetIdentifier":"s1","Failover":"SECONDARY"}'
# two-change batches (weighted TTL, latency Region):
aws route53 change-resource-record-sets --hosted-zone-id $ZID --change-batch '{"Changes":[{"Action":"CREATE","ResourceRecordSet":{"Name":"w.repro.example","Type":"A","TTL":60,"ResourceRecords":[{"Value":"192.0.2.1"}],"SetIdentifier":"s1","Weight":1}},{"Action":"CREATE","ResourceRecordSet":{"Name":"w.repro.example","Type":"A","TTL":120,"ResourceRecords":[{"Value":"192.0.2.1"}],"SetIdentifier":"s2","Weight":1}}]}'
aws route53 change-resource-record-sets --hosted-zone-id $ZID --change-batch '{"Changes":[{"Action":"CREATE","ResourceRecordSet":{"Name":"l.repro.example","Type":"A","TTL":60,"ResourceRecords":[{"Value":"192.0.2.1"}],"SetIdentifier":"s1","Region":"us-east-1"}},{"Action":"CREATE","ResourceRecordSet":{"Name":"l.repro.example","Type":"A","TTL":60,"ResourceRecords":[{"Value":"192.0.2.1"}],"SetIdentifier":"s2","Region":"us-east-1"}}]}'
```
On the emulator every call succeeds except the DS one. On AWS every call fails except the DS one.

## Emulator version


```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Related


#448 (an alias record without EvaluateTargetHealth is rejected) is about the same operation, but it covers a different field.

## Impact and workaround


We use the emulator as a first-pass oracle to screen Route 53 record set validation rules before confirming them on AWS. Each difference either hides a real AWS rejection or reports one AWS does not make. Workaround: we confirm these cases on AWS directly.
