package cdk_preflight

import rego.v1

# ReadCapacityUnits / WriteCapacityUnits have no minimum in the registry schema; the API
# requires at least 1 for the table and for each GSI (emulator sweep 2026-12-09,
# confirmed on AWS). The upper bound is an adjustable account quota and stays out
# (principle 6).

_pf_ddbtm_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-dynamodb-table-provisionedthroughput.html"

violation contains make_diag_full("pf-dynamodb-throughput-minimum", "ERROR", name,
	sprintf("Properties.ProvisionedThroughput.%s", [k]),
	sprintf("ProvisionedThroughput.%s is %v; CreateTable requires at least 1", [k, n]),
	"Provision at least 1 capacity unit, or use BillingMode PAY_PER_REQUEST without ProvisionedThroughput",
	_pf_ddbtm_url) if {
	some name in resources_of_type("AWS::DynamoDB::Table")
	pt := resolve(name, "Properties.ProvisionedThroughput")
	some k in ["ReadCapacityUnits", "WriteCapacityUnits"]
	n := _pf_onum(pt, k)
	n < 1
}

violation contains make_diag_full("pf-dynamodb-throughput-minimum", "ERROR", name,
	sprintf("Properties.GlobalSecondaryIndexes.%d.ProvisionedThroughput.%s", [g.index, k]),
	sprintf("GSI '%s' has ProvisionedThroughput.%s %v; CreateTable requires at least 1", [iname, k, n]),
	"Provision at least 1 capacity unit for the index, or use BillingMode PAY_PER_REQUEST without ProvisionedThroughput",
	_pf_ddbtm_url) if {
	some name in resources_of_type("AWS::DynamoDB::Table")
	some g in flatten_list(name, "Properties.GlobalSecondaryIndexes")
	pt := object.get(g.value, "ProvisionedThroughput", null)
	some k in ["ReadCapacityUnits", "WriteCapacityUnits"]
	n := _pf_onum(pt, k)
	n < 1
	iname := object.get(g.value, "IndexName", "<unnamed>")
}
