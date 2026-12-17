package cdk_preflight

import rego.v1

# Only the wrapper is judged (case-folded); the body of at()/cron() is left to the service.
violation contains make_diag_full("pf-redshift-scheduled-action-schedule-format", "ERROR", name,
	"Properties.Schedule",
	sprintf("Schedule '%s' is neither at(...) nor cron(...); CreateScheduledAction rejects it (\"Invalid schedule provided. The schedule expression must be encapsulated by cron() or at().\")", [s]),
	"Write at(yyyy-mm-ddThh:mm:ss) or cron(Minutes Hours Day-of-month Month Day-of-week Year)",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-redshift-scheduledaction.html") if {
	some name in resources_of_type("AWS::Redshift::ScheduledAction")
	s := _pf_redshiftlib_str(name, "Schedule")
	not regex.match(`^(at|cron)\(.+\)$`, lower(s))
}

# at(): the service takes only yyyy-mm-ddThh:mm:ss (case-folded; a zone suffix or a missing
# seconds field is refused).
violation contains make_diag_full("pf-redshift-scheduled-action-schedule-format", "ERROR", name,
	"Properties.Schedule",
	sprintf("Schedule '%s' is not at(yyyy-mm-ddThh:mm:ss); CreateScheduledAction rejects it (\"Invalid schedule format. Supported At expression format is at(yyyy-mm-ddThh:mm:ss).\")", [s]),
	"Write the time with seconds and without a zone, such as at(2031-01-01T00:00:00); the time is UTC",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-redshift-scheduledaction.html") if {
	some name in resources_of_type("AWS::Redshift::ScheduledAction")
	s := _pf_redshiftlib_str(name, "Schedule")
	startswith(lower(s), "at(")
	endswith(s, ")")
	not regex.match(`^at\(\d{4}-\d{2}-\d{2}t\d{2}:\d{2}:\d{2}\)$`, lower(s))
}

# cron(): six fields (Minutes Hours Day-of-month Month Day-of-week Year); five (Unix cron) and
# seven are refused.
violation contains make_diag_full("pf-redshift-scheduled-action-schedule-format", "ERROR", name,
	"Properties.Schedule",
	sprintf("Schedule '%s' has %d cron fields, not 6; CreateScheduledAction rejects it (\"The format for cron expressions is cron(Minutes Hours Day-of-month Month Day-of-week Year)\")", [s, n]),
	"Write six fields, ending with the year field: cron(0 10 ? * MON *)",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-redshift-scheduledaction.html") if {
	some name in resources_of_type("AWS::Redshift::ScheduledAction")
	s := _pf_redshiftlib_str(name, "Schedule")
	m := regex.find_all_string_submatch_n(`^cron\((.*)\)$`, lower(s), 1)
	count(m) == 1
	n := count([f | some f in regex.split(`\s+`, trim_space(m[0][1])); f != ""])
	n != 6
}
