package cdk_preflight

import rego.v1

# Valid JSON that is not an object ([] or null) is refused with the same words
# as a syntax error, which pf-cloudwatch-dashboard-body-json covers.
violation contains make_diag_full("pf-cloudwatch-dashboard-body-object", "ERROR", name,
	"Properties.DashboardBody",
	"DashboardBody is JSON but not a JSON object; PutDashboard fails with \"The field DashboardBody must be a valid JSON object\"",
	"Make the body an object with a widgets array: {\"widgets\": [...]}",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/CloudWatch-Dashboard-Body-Structure.html") if {
	some name in resources_of_type("AWS::CloudWatch::Dashboard")
	body := resolve(name, "Properties.DashboardBody")
	is_string(body)
	not input.resources[body]
	json.is_valid(body)
	not is_object(json.unmarshal(body))
}
