package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-kinesisanalytics-zeppelin-log-level", "ERROR", name,
	"Properties.ApplicationConfiguration.ZeppelinApplicationConfiguration.MonitoringConfiguration",
	"the Studio MonitoringConfiguration has no LogLevel; CreateApplication fails with \"Value null at 'applicationConfiguration.zeppelinApplicationConfiguration.monitoringConfiguration.logLevel' failed to satisfy constraint: Member must not be null\"",
	"Set LogLevel (INFO, WARN, ERROR or DEBUG), or drop MonitoringConfiguration",
	"https://docs.aws.amazon.com/managed-flink/latest/apiv2/API_ZeppelinMonitoringConfiguration.html") if {
	some name in resources_of_type("AWS::KinesisAnalyticsV2::Application")
	z := _pf_kinlib_obj(_pf_kinlib_appcfg(name), "ZeppelinApplicationConfiguration")
	m := _pf_kinlib_obj(z, "MonitoringConfiguration")
	not _pf_kinzll_intrinsic(m)
	not _pf_kinlib_has(m, "LogLevel")
}

_pf_kinzll_intrinsic(o) if {
	some k, _ in o
	startswith(k, "Fn::")
}

_pf_kinzll_intrinsic(o) if _pf_kinlib_has(o, "Ref")

# the preprocessed document's markers for Ref / GetAtt / Sub / Fn::If ({"__kind"}, {"__dynamic"}, {"__conditional"})
_pf_kinzll_intrinsic(o) if {
	some k, _ in o
	startswith(k, "__")
}
