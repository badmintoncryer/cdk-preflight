package cdk_preflight

import rego.v1

# Vector indexes exist only on on-demand tables. BillingMode left out means
# PROVISIONED, so the absent case fires too; a Ref/If BillingMode stays silent.
_pf_ddbvod_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-dynamodb-table.html"

# Presence is read from the raw document: resolve() comes back empty for a Ref
# to a parameter without a default, which must not count as "left out".
_pf_ddbvod_billing_present(name) if {
	p := input.resources[name].properties
	is_object(p)
	object.get(p, "BillingMode", "__pf_absent") != "__pf_absent"
}

_pf_ddbvod_provisioned(name) if resolve(name, "Properties.BillingMode") == "PROVISIONED"

_pf_ddbvod_provisioned(name) if not _pf_ddbvod_billing_present(name)

violation contains make_diag_full("pf-dynamodb-vector-index-on-demand-only", "ERROR", name,
	"Properties.VectorIndexes",
	"VectorIndexes on a PROVISIONED table (BillingMode left out means PROVISIONED); vector indexes are supported only in on-demand capacity mode",
	"Set BillingMode to PAY_PER_REQUEST, or remove VectorIndexes",
	_pf_ddbvod_url) if {
	some name in resources_of_type("AWS::DynamoDB::Table")
	some _ in flatten_list(name, "Properties.VectorIndexes")
	_pf_ddbvod_provisioned(name)
}
