package cdk_preflight

import rego.v1

# CreateUsageLimit Amount: "The value must be a positive number." (the schema types it as a number
# with no minimum).
violation contains make_diag_full("pf-redshift-usage-limit-amount", "ERROR", name,
	"Properties.Amount",
	sprintf("Amount %v is not positive; CreateUsageLimit rejects the usage limit", [n]),
	"Set Amount to a positive number (minutes for a time limit, terabytes for a data-scanned limit)",
	"https://docs.aws.amazon.com/redshift/latest/APIReference/API_CreateUsageLimit.html") if {
	some name in resources_of_type("AWS::Redshift::UsageLimit")
	n := _pf_tonum(_pf_lit(name, "Properties.Amount"))
	n <= 0
}
