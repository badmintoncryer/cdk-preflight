package cdk_preflight

import rego.v1

# An entry of the raw list that is a plain object (not an Fn::If or a token).
_pf_cdalname_entries(name) := {i: al |
	a := _pf_codedeploylib_obj(_pf_codedeploylib_props(name), "AlarmConfiguration").Alarms
	is_array(a)
	some i, al in a
	is_object(al)
	not _pf_cdalname_marker(al)
}

_pf_cdalname_marker(o) if {
	some k, _ in o
	startswith(k, "__")
}

# The check does not depend on Enabled: a disabled configuration with a nameless
# alarm is refused too (measured 2026-12-16 us-east-1).
violation contains make_diag_full("pf-codedeploy-dg-alarm-name-required", "ERROR", name,
	sprintf("Properties.AlarmConfiguration.Alarms.%d.Name", [i]),
	sprintf("Alarm %d in AlarmConfiguration has an empty Name; the deployment group create fails with \"Alarm %d does not have a name.\"", [i + 1, i + 1]),
	"Give every entry of AlarmConfiguration.Alarms the name of a CloudWatch alarm, or remove the entry",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_Alarm.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentGroup")
	some i, _ in _pf_cdalname_entries(name)
	_pf_lit(name, sprintf("Properties.AlarmConfiguration.Alarms.%d.Name", [i])) == ""
}

violation contains make_diag_full("pf-codedeploy-dg-alarm-name-required", "ERROR", name,
	sprintf("Properties.AlarmConfiguration.Alarms.%d", [i]),
	sprintf("Alarm %d in AlarmConfiguration has no Name; the deployment group create fails with \"Alarm %d does not have a name.\"", [i + 1, i + 1]),
	"Give every entry of AlarmConfiguration.Alarms the name of a CloudWatch alarm, or remove the entry",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_Alarm.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentGroup")
	some i, al in _pf_cdalname_entries(name)
	not _pf_codedeploylib_has(al, "Name")
}
