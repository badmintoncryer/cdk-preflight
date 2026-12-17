package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-cloudwatch-dashboard-name-length", "ERROR", name,
	"Properties.DashboardName",
	sprintf("DashboardName is %d characters long; PutDashboard fails with \"The value for field DashboardName is too long. It must have length less than or equal to 255.\"", [n]),
	"Shorten DashboardName to 255 characters or fewer, or leave it out and let CloudFormation generate a name",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutDashboard.html") if {
	some name in resources_of_type("AWS::CloudWatch::Dashboard")
	dn := _pf_lit(name, "Properties.DashboardName")
	is_string(dn)
	n := count(dn)
	n > 255
}
