package cdk_preflight

import rego.v1

# ScheduleConfig.ScheduleExpression: "This value must be a cron expression consisting of six fields
# separated by white spaces: cron(minutes hours day_of_month month day_of_week year)." Judged only
# for a literal cron(...) whose field count is not six.
violation contains make_diag_full("pf-bcm-scheduled-report-cron-fields", "ERROR", name,
	"Properties.ScheduleConfig.ScheduleExpression",
	sprintf("ScheduleExpression %s has %d fields; a scheduled report takes cron(minutes hours day_of_month month day_of_week year)", [e, n]),
	"Write the schedule as a six-field cron expression, for example cron(0 8 ? * MON *)",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-bcm-scheduledreport-scheduleconfig.html") if {
	some name in resources_of_type("AWS::BCM::ScheduledReport")
	e := _pf_lit(name, "Properties.ScheduleConfig.ScheduleExpression")
	is_string(e)
	m := regex.find_all_string_submatch_n(`^cron\((.*)\)$`, trim_space(e), 1)
	count(m) == 1
	n := count([f | some f in split(trim_space(m[0][1]), " "); f != ""])
	n != 6
}
