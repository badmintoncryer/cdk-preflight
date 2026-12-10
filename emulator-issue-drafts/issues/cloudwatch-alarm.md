## What happened


The emulator's validation of `PutMetricAlarm` and `PutCompositeAlarm` differs from AWS for the requests below (AWS rejects and the emulator accepts, or the reverse, or the message differs).

| Request | AWS | Emulator 1.0.1111 |
|---|---|---|
| PutMetricAlarm `AlarmActions: ["arn:aws:s3:::pf-bucket"]` | `Unsupported AWS vendor s3` | accepted |
| PutMetricAlarm with `ThresholdMetricId` and an Auto Scaling policy action | `autoscaling actions not supported when ThresholdMetricId is set` | accepted |
| PutMetricAlarm, `Metrics` with 11 MetricStat queries | `Too many metrics in alarm, maximum is 10` | accepted |
| PutMetricAlarm, `Metrics` with 11 expressions | `Too many expressions in alarm, maximum is 10` | accepted |
| PutMetricAlarm `Statistic: Average` + `EvaluateLowSampleCountPercentile: ignore` | `Option evaluateLowSampleCountPercentile can not be applied with statistic Average. ...` | accepted |
| PutMetricAlarm `ActionConfiguration.AlarmTagsPropagation` with both `IncludedTagKeys` and `ExcludedTagKeys` | `IncludedTagKeys and ExcludedTagKeys cannot be specified in the same AlarmTagsPropagation` | accepted |
| PutMetricAlarm without `Threshold` (static threshold operator) | `PutMetricAlarm request should have valid Threshold parameter` | accepted |
| PutMetricAlarm `Namespace: "テスト用"` | `Namespace must not contain Non-ASCII characters.` | accepted |
| PutMetricAlarm, one `MetricDataQuery` with both `Expression` and `MetricStat` | `The parameters MetricDataQuery Expression and MetricStat are mutually exclusive and you have specified both.` | accepted |
| PutMetricAlarm `MetricStat.Stat: "Avg"` | `Invalid metrics list` | accepted |
| PutMetricAlarm `ThresholdMetricId: ad1` where `ad1` has `ReturnData: false` | `Metrics list must contain exactly one metric matching the ThresholdMetricId parameter` | accepted |
| PutMetricAlarm `MetricStat.Period: 45` | `Period must be 10, 20, 30 or a multiple of 60` | accepted (top-level `Period: 45` is rejected correctly) |
| PutMetricAlarm `ec2:stop` action with two queries in `Metrics` (MetricStat with InstanceId + expression, or two MetricStats) | `EC2 actions are not available for Metric Math monitors.` | accepted |
| PutMetricAlarm `ec2:stop` action with `Metrics` = one expression only | `EC2 actions are not available for Metric Math monitors.` | `Invalid use of EC2 action. An EC2 action can only be used if the alarm is monitoring an EC2 instance.` |
| PutMetricAlarm `ExtendedStatistic: p100.99` (or `p100.01`) | accepted | InvalidParameterValue `The value p100.99 for parameter ExtendedStatistic is not supported.` |
| PutMetricAlarm, two queries with the same `Id` | `Invalid metrics list` | `The values for parameter id in Metrics are not unique.` |
| PutMetricAlarm `Metrics: []` | `Metrics list must contain at least one metric or expression` | `Exactly one element of the metrics list should return data.` |
| PutMetricAlarm expression `METRICS()` | `Metrics expression that return multi time series are only allowed for MetricsInsights expression with an ORDER BY clause` | `the Expression of query e1 returns more than one time series, ...` |
| PutCompositeAlarm `AlarmRule: AT_LEAST(1, ALARM, ("child"))` | accepted | `Error in AlarmRule [Unsupported token 'AT_LEAST' at char 0, must be: '(', 'NOT', AT_LEAST, ...]` (the message lists AT_LEAST as allowed) |
| PutCompositeAlarm `AlarmRule: alarm("child")` (lower case) | `Error in AlarmRule [Unsupported token 'alarm' at char 0, ...]` | accepted |
| PutCompositeAlarm `ActionsSuppressorWaitPeriod: 60` without `ActionsSuppressor` | `ActionsSuppressorWaitPeriod requires an ActionSuppressor` | accepted |
| PutCompositeAlarm `ActionsSuppressor: "arn:aws:sns:us-east-1:<acct>:pf-topic"` | `ActionsSuppressor must be a valid CloudWatch Alarm ARN or an Alarm name` | `... the actions suppressor alarm [arn:aws:cloudwatch:...:alarm:arn:aws:sns:...] does not exist` (the SNS ARN is read as an alarm name) |
| PutCompositeAlarm `ActionsSuppressor` without `ActionsSuppressorExtensionPeriod` (or without `...WaitPeriod`) | `ActionsSuppressorExtensionPeriod must not be null` | `ActionsSuppressorExtensionPeriod is required when ActionsSuppressor is specified` |
| PutCompositeAlarm `AlarmRule: ALARM("child") AND` | `Error in AlarmRule [Unsupported token '<EOF>' at char 28, must be: '(', 'NOT', ...]` | `Error in AlarmRule [Unsupported token '<EOF>' at char 28]` |
| PutCompositeAlarm `AlarmRule` of 10,240 characters (`ALARM("child") OR TRUE OR TRUE ...`) | `Error in AlarmRule [Rule expression is too complex and cannot be supported]` | `AlarmRule: must not carry more than 1024 functions and operators at offset ...` |

## What you expected


The AWS column above: the emulator should accept and reject the same requests as AWS, with AWS's error code and message.

## Steps to reproduce


Freshly started emulator (`aws-emulator`, defaults), AWS CLI v2 pointed at it with `AWS_CONFIG_FILE=~/.aws/emulator/<port>/config` and `AWS_SHARED_CREDENTIALS_FILE=~/.aws/emulator/<port>/emulator_credentials`, Region us-east-1. AWS results: the same requests with the AWS CLI against CloudWatch in us-east-1 on 2026-12-09.

```bash
B='--comparison-operator GreaterThanThreshold --evaluation-periods 1 --threshold 1'
M='--metric-name CPUUtilization --namespace AWS/EC2 --statistic Average --period 60'
MS='"MetricStat":{"Metric":{"Namespace":"AWS/EC2","MetricName":"CPUUtilization"},"Period":60,"Stat":"Average"}'
aws cloudwatch put-metric-alarm --alarm-name child $B $M
# accepted by the emulator, rejected by AWS
aws cloudwatch put-metric-alarm --alarm-name r1 $B $M --alarm-actions arn:aws:s3:::pf-bucket
aws cloudwatch put-metric-alarm --alarm-name r2 $B $M --evaluate-low-sample-count-percentile ignore
aws cloudwatch put-metric-alarm --alarm-name r3 --comparison-operator GreaterThanThreshold --evaluation-periods 1 $M
aws cloudwatch put-metric-alarm --alarm-name r4 $B --metric-name m --namespace 'テスト用' --statistic Average --period 60
aws cloudwatch put-metric-alarm --alarm-name r5 $B $M --action-configuration '{"AlarmTagsPropagation":{"Enabled":true,"IncludedTagKeys":["a"],"ExcludedTagKeys":["b"]}}'
aws cloudwatch put-metric-alarm --alarm-name r6 $B --metrics '[{"Id":"m1","ReturnData":true,"MetricStat":{"Metric":{"Namespace":"AWS/EC2","MetricName":"CPUUtilization"},"Period":60,"Stat":"Avg"}}]'
aws cloudwatch put-metric-alarm --alarm-name r7 $B --metrics '[{"Id":"m1","ReturnData":true,"MetricStat":{"Metric":{"Namespace":"AWS/EC2","MetricName":"CPUUtilization"},"Period":45,"Stat":"Average"}}]'
aws cloudwatch put-metric-alarm --alarm-name r8 $B --metrics "[{\"Id\":\"m1\",\"ReturnData\":true,\"Expression\":\"RATE(m2)\",$MS},{\"Id\":\"m2\",\"ReturnData\":false,$MS}]"
aws cloudwatch put-metric-alarm --alarm-name r9 $B --alarm-actions arn:aws:automate:us-east-1:ec2:stop \
  --metrics "[{\"Id\":\"m1\",\"ReturnData\":true,$MS},{\"Id\":\"m2\",\"ReturnData\":false,$MS}]"
aws cloudwatch put-metric-alarm --alarm-name r10 --comparison-operator LessThanLowerOrGreaterThanUpperThreshold --evaluation-periods 1 \
  --threshold-metric-id ad1 --metrics "[{\"Id\":\"m1\",\"ReturnData\":true,$MS},{\"Id\":\"ad1\",\"ReturnData\":false,\"Expression\":\"ANOMALY_DETECTION_BAND(m1, 2)\"}]"
aws cloudwatch put-composite-alarm --alarm-name c1 --alarm-rule 'alarm("child")'
aws cloudwatch put-composite-alarm --alarm-name c2 --alarm-rule 'ALARM("child")' --actions-suppressor-wait-period 60
# rejected by the emulator, accepted by AWS
aws cloudwatch put-metric-alarm --alarm-name a1 --comparison-operator GreaterThanThreshold --evaluation-periods 1 --threshold 1 \
  --metric-name CPUUtilization --namespace AWS/EC2 --extended-statistic p100.99 --period 60
aws cloudwatch put-composite-alarm --alarm-name a2 --alarm-rule 'AT_LEAST(1, ALARM, ("child"))'
```

The `r*` and `c*` requests succeed on the emulator and fail on AWS; the `a*` requests fail on the emulator and succeed on AWS. The message rows of the table come from the same kind of request (11 queries in `--metrics`, two queries with one `Id`, `--metrics '[]'`, a `METRICS()` expression, a trailing `AND`, an SNS ARN or a missing period with `--actions-suppressor`).

## Emulator version


```
Version: 1.0.1111
Release date: 2026.12.07
Commit: 7d0260587a02c6a9e6674cc59cf5a1d07cc170dc
```

## Impact and workaround


We use the emulator as a first-pass oracle to screen CloudWatch alarm validation rules before confirming them on AWS. 13 of the 36 alarm rules we screen cannot use it, because it accepts their known-bad input, and the p100.99 and AT_LEAST rejections would report failures AWS does not make. Workaround: we confirm these cases on AWS directly.
