package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-backup-selection-not-resources-wildcard", "ERROR", name,
	sprintf("Properties.BackupSelection.NotResources.%d", [r.index]),
	"NotResources contains \"*\": AWS Backup does not accept the bare wildcard as an exclusion",
	"Remove \"*\" from NotResources (excluding everything would back up nothing); exclude by ARN pattern instead, e.g. arn:aws:ec2:*:*:volume/*",
	"https://docs.aws.amazon.com/aws-backup/latest/devguide/API_BackupSelection.html") if {
	some name in resources_of_type("AWS::Backup::BackupSelection")
	some r in flatten_list(name, "Properties.BackupSelection.NotResources")
	r.value == "*"
}
