package cdk_preflight

import rego.v1

# CreateInstanceEventWindow answers a 2-hour time range with "Time Ranges should have at-least
# 4 hours difference." (bench 2026-12-05); the schema bounds only each hour to 0-23. Judged only
# when all four fields of a range are literal; a range whose end is not after its start wraps the
# week and is left alone.
_pf_ec2iewl_day := {"sunday": 0, "monday": 1, "tuesday": 2, "wednesday": 3, "thursday": 4, "friday": 5, "saturday": 6}

violation contains make_diag_full("pf-ec2-instance-event-window-time-range-length", "ERROR", name,
	sprintf("Properties.TimeRanges.%d", [it.index]),
	sprintf("time range %d lasts %d hours; EC2 rejects an event window time range shorter than 4 hours", [it.index, h]),
	"Make each time range at least 4 hours long",
	"https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateInstanceEventWindow.html") if {
	some name in resources_of_type("AWS::EC2::InstanceEventWindow")
	some it in flatten_list(name, "Properties.TimeRanges")
	p := sprintf("Properties.TimeRanges.%d", [it.index])
	sd := _pf_ec2iewl_day[_pf_lit(name, sprintf("%s.StartWeekDay", [p]))]
	ed := _pf_ec2iewl_day[_pf_lit(name, sprintf("%s.EndWeekDay", [p]))]
	sh := _pf_tonum(_pf_lit(name, sprintf("%s.StartHour", [p])))
	eh := _pf_tonum(_pf_lit(name, sprintf("%s.EndHour", [p])))
	h := ((ed * 24) + eh) - ((sd * 24) + sh)
	h > 0
	h < 4
}
