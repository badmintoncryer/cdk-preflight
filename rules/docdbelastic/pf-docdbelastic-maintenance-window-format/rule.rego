package cdk_preflight

import rego.v1

_pf_dbemwf_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-docdbelastic-cluster.html#cfn-docdbelastic-cluster-preferredmaintenancewindow"

# Measured: the day may be any letter case and the hour and minute may be one digit (sun:5:00, sun:05:0).
violation contains make_diag_full("pf-docdbelastic-maintenance-window-format", "ERROR", name,
	"Properties.PreferredMaintenanceWindow",
	sprintf("PreferredMaintenanceWindow '%s' is not ddd:hh24:mi-ddd:hh24:mi; CreateCluster fails with \"Invalid maintenance window time ... Should be specified as a time ddd:hh24:mi (24H Clock UTC).\" or a similar format error", [w]),
	"Write PreferredMaintenanceWindow as ddd:hh24:mi-ddd:hh24:mi in UTC with a three-letter day on both ends, e.g. sun:23:00-mon:00:00",
	_pf_dbemwf_url) if {
	some name in resources_of_type("AWS::DocDBElastic::Cluster")
	w := _pf_lit(name, "Properties.PreferredMaintenanceWindow")
	is_string(w)
	not regex.match(`^(?i)(sun|mon|tue|wed|thu|fri|sat):([01]?[0-9]|2[0-3]):[0-5]?[0-9]-(sun|mon|tue|wed|thu|fri|sat):([01]?[0-9]|2[0-3]):[0-5]?[0-9]$`, w)
}
