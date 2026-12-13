package cdk_preflight

import rego.v1

_pf_bkrtalgo_values := {"LATEST_WITHIN_WINDOW", "RANDOM_WITHIN_WINDOW"}

violation contains make_diag_full("pf-backup-restore-testing-plan-algorithm", "ERROR", name,
	"Properties.RecoveryPointSelection.Algorithm",
	sprintf("Algorithm %v is not LATEST_WITHIN_WINDOW or RANDOM_WITHIN_WINDOW (the value is case-sensitive)", [a]),
	"Use LATEST_WITHIN_WINDOW (the newest recovery point in SelectionWindowDays) or RANDOM_WITHIN_WINDOW, in upper case",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-backup-restoretestingplan-restoretestingrecoverypointselection.html") if {
	some name in resources_of_type("AWS::Backup::RestoreTestingPlan")
	sel := _pf_bklib_get(_pf_bklib_props(name), "RecoveryPointSelection")
	a := _pf_bklib_str(sel, "Algorithm")
	not a in _pf_bkrtalgo_values
}
