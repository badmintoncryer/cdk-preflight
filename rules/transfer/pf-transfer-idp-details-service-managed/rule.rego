package cdk_preflight

import rego.v1

# CreateServer refuses IdentityProviderDetails on a service-managed server, which is also the
# default when IdentityProviderType is omitted ("Cannot specify IdentityProviderDetails for
# IdentityProviderType: SERVICE_MANAGED").
violation contains make_diag_full("pf-transfer-idp-details-service-managed", "ERROR", name,
	"Properties.IdentityProviderDetails",
	sprintf("IdentityProviderDetails is set while IdentityProviderType is SERVICE_MANAGED%s; CreateServer fails with \"Cannot specify IdentityProviderDetails for IdentityProviderType: SERVICE_MANAGED\"", [how]),
	"Set IdentityProviderType to the provider the details describe (AWS_LAMBDA for Function, API_GATEWAY for Url and InvocationRole, AWS_DIRECTORY_SERVICE for DirectoryId), or drop IdentityProviderDetails to keep service-managed users",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_CreateServer.html") if {
	some name in resources_of_type("AWS::Transfer::Server")
	not _pf_transferlib_absent(name, "IdentityProviderDetails")
	_pf_transferlib_idp(name) == "SERVICE_MANAGED"
	how := _pf_transferidpsm_how(name)
}

_pf_transferidpsm_how(name) := " (the default, IdentityProviderType is omitted)" if _pf_transferlib_absent(name, "IdentityProviderType")

_pf_transferidpsm_how(name) := "" if not _pf_transferlib_absent(name, "IdentityProviderType")
