package cdk_preflight

import rego.v1

# Both monitor durations are seconds from 0 to 43200 (12 hours), inclusive
# (measured 2026-12-16 us-east-1: 0 and 43200 accepted, -1 and 43201 refused).
_pf_cdzmd_out(v) if v < 0

_pf_cdzmd_out(v) if v > 43200

violation contains make_diag_full("pf-codedeploy-config-zonal-monitor-duration-range", "ERROR", name,
	"Properties.ZonalConfig.MonitorDurationInSeconds",
	sprintf("ZonalConfig.MonitorDurationInSeconds is %v; the deployment configuration create fails with \"The value of the 'monitorDurationInSeconds' setting must not be negative and must not exceed 12 hours.\"", [v]),
	"Use 0 to 43200 seconds (12 hours) for MonitorDurationInSeconds",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_ZonalConfig.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentConfig")
	v := _pf_codedeploylib_num(_pf_lit(name, "Properties.ZonalConfig.MonitorDurationInSeconds"))
	_pf_cdzmd_out(v)
}

violation contains make_diag_full("pf-codedeploy-config-zonal-monitor-duration-range", "ERROR", name,
	"Properties.ZonalConfig.FirstZoneMonitorDurationInSeconds",
	sprintf("ZonalConfig.FirstZoneMonitorDurationInSeconds is %v; the deployment configuration create fails with \"The value of 'firstZoneMonitorDurationInSeconds' must not be negative and must not exceed 12 hours.\"", [v]),
	"Use 0 to 43200 seconds (12 hours) for FirstZoneMonitorDurationInSeconds",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_ZonalConfig.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentConfig")
	v := _pf_codedeploylib_num(_pf_lit(name, "Properties.ZonalConfig.FirstZoneMonitorDurationInSeconds"))
	_pf_cdzmd_out(v)
}
