package cdk_preflight

import rego.v1

# Measured 2026-12-17 us-east-1 with PutDashboard: a widget whose only data
# source is an alarm annotation is accepted with no region, and an
# insightRule widget with a region is accepted. A region with metrics, or an
# annotation object without alarms, is what the fail side measured.
_pf_cwmws_source(props) if is_array(object.get(props, "metrics", null))

_pf_cwmws_source(props) if is_object(object.get(props, "insightRule", null))

_pf_cwmws_source(props) if is_object(object.get(props, "annotations", null))

_pf_cwmws_ok(props) if {
	_pf_cwmws_source(props)
	is_string(object.get(props, "region", null))
}

_pf_cwmws_ok(props) if {
	ann := object.get(props, "annotations", null)
	is_object(ann)
	alarms := object.get(ann, "alarms", null)
	is_array(alarms)
	count(alarms) > 0
}

violation contains make_diag_full("pf-cloudwatch-dashboard-metric-widget-source", "ERROR", name,
	sprintf("Properties.DashboardBody (widgets[%d].properties)", [i]),
	sprintf("Metric widget %d has no region plus data source; PutDashboard fails with \"The metric widget should have specified a region and a data source or an alarm annotation\"", [i]),
	"Give the widget a region plus a metrics array or an insightRule, or an alarm annotation (annotations.alarms)",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/CloudWatch-Dashboard-Body-Structure.html") if {
	some name in resources_of_type("AWS::CloudWatch::Dashboard")
	some i, w in _pf_cwlib_widgets(name)
	_pf_cwlib_wtype(w, "metric")
	props := _pf_cwlib_wprops(w)
	not _pf_cwmws_ok(props)
}
