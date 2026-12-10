package cdk_preflight

import rego.v1

# CloudFormation's registry schema closes ResourceType with an enum, so the
# deploy stops at early validation; the bundled engine does not know it.
violation contains make_diag_full("pf-batch-cr-resource-type-value", "ERROR", name,
	"Properties.ResourceType",
	sprintf("ResourceType is %v, not REPLENISHABLE or NON_REPLENISHABLE", [t]),
	"Use REPLENISHABLE or NON_REPLENISHABLE, in upper case",
	"https://docs.aws.amazon.com/batch/latest/APIReference/API_CreateConsumableResource.html") if {
	some name in resources_of_type("AWS::Batch::ConsumableResource")
	t := _pf_lit(name, "Properties.ResourceType")
	is_string(t)
	not t in {"REPLENISHABLE", "NON_REPLENISHABLE"}
}
