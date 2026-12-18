package cdk_preflight

import rego.v1

# CreateServer refuses a custom identity provider type without IdentityProviderDetails
# ("IdentityProviderDetails required for IdentityProviderType: AWS_LAMBDA").
violation contains make_diag_full("pf-transfer-idp-details-required", "ERROR", name,
	"Properties.IdentityProviderDetails",
	sprintf("IdentityProviderType is %s but IdentityProviderDetails is not set; CreateServer fails with \"IdentityProviderDetails required for IdentityProviderType: %s\"", [idp, idp]),
	"Add IdentityProviderDetails: Function (the Lambda ARN) for AWS_LAMBDA, Url and InvocationRole for API_GATEWAY, DirectoryId for AWS_DIRECTORY_SERVICE",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_CreateServer.html") if {
	some name in resources_of_type("AWS::Transfer::Server")
	idp := _pf_transferlib_idp(name)
	idp in {"AWS_LAMBDA", "API_GATEWAY", "AWS_DIRECTORY_SERVICE"}
	_pf_transferlib_absent(name, "IdentityProviderDetails")
}
