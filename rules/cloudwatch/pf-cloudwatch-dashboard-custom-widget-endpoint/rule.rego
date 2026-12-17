package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-cloudwatch-dashboard-custom-widget-endpoint", "ERROR", name,
	sprintf("Properties.DashboardBody (widgets[%d].properties)", [i]),
	sprintf("Custom widget %d has no endpoint; PutDashboard fails with \"Should have required property 'endpoint'\"", [i]),
	"Set properties.endpoint to the ARN of the Lambda function that renders the widget",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/CloudWatch-Dashboard-Body-Structure.html") if {
	some name in resources_of_type("AWS::CloudWatch::Dashboard")
	some i, w in _pf_cwlib_widgets(name)
	_pf_cwlib_wtype(w, "custom")
	props := _pf_cwlib_wprops(w)
	object.get(props, "endpoint", "__pf_absent") == "__pf_absent"
}
