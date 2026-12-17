package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-kinesisanalytics-snapshot-runtime", "ERROR", name,
	"Properties.ApplicationConfiguration.ApplicationSnapshotConfiguration",
	sprintf("ApplicationSnapshotConfiguration enables snapshots on Studio runtime %v; CreateApplication fails with \"SnapshotsEnabled is not applicable to runtime environment : %v\"", [rt, rt]),
	"Drop ApplicationSnapshotConfiguration (or set SnapshotsEnabled to false) for Studio notebooks",
	"https://docs.aws.amazon.com/managed-flink/latest/apiv2/API_ApplicationConfiguration.html") if {
	some name in resources_of_type("AWS::KinesisAnalyticsV2::Application")
	_pf_kinlib_has(_pf_kinlib_appcfg(name), "ApplicationSnapshotConfiguration")
	# SnapshotsEnabled false is accepted on Studio runtimes (measured 2026-12-17); only true is refused
	_pf_kinsnr_enabled(name)
	rt := _pf_kinlib_runtime(name)
	_pf_kinlib_zeppelin(rt)
}

_pf_kinsnr_enabled(name) if {
	v := _pf_lit(name, "Properties.ApplicationConfiguration.ApplicationSnapshotConfiguration.SnapshotsEnabled")
	v in {true, "true"}
}
