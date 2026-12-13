package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-backup-restore-testing-selection-validation-window-hours", "ERROR", name,
	"Properties.ValidationWindowHours",
	sprintf("ValidationWindowHours %v is above the 168-hour (7-day) maximum", [h]),
	"Use a ValidationWindowHours of 168 or less; the restored resource is deleted when the window ends, so run longer checks from the validation step itself",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-backup-restoretestingselection.html") if {
	some name in resources_of_type("AWS::Backup::RestoreTestingSelection")
	h := _pf_bklib_num(_pf_bklib_props(name), "ValidationWindowHours")
	h > 168
}
