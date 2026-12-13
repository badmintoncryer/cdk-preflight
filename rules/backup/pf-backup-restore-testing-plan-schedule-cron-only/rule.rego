package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-backup-restore-testing-plan-schedule-cron-only", "ERROR", name,
	"Properties.ScheduleExpression",
	sprintf("ScheduleExpression must be a cron() expression, got %v: AWS Backup restore testing rejects rate() and at() schedules", [s]),
	"Express the schedule as cron(), e.g. cron(0 5 ? * * *) instead of rate(1 day); there is no one-time at() schedule for restore testing",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-backup-restoretestingplan.html") if {
	some name in resources_of_type("AWS::Backup::RestoreTestingPlan")
	s := _pf_bklib_str(_pf_bklib_props(name), "ScheduleExpression")
	not startswith(s, "cron(")
}
