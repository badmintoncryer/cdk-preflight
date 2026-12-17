package cdk_preflight

import rego.v1

# CreateServer refuses FTP and FTPS with the service-managed identity provider, which is also the
# default when IdentityProviderType is omitted ("FTP and FTPS protocols unsupported for
# IdentityProviderType SERVICE_MANAGED"). The registry schema allows the combination.
violation contains make_diag_full("pf-transfer-ftp-identity-provider", "ERROR", name,
	"Properties.IdentityProviderType",
	sprintf("Protocols %v with IdentityProviderType SERVICE_MANAGED%s; CreateServer fails with \"FTP and FTPS protocols unsupported for IdentityProviderType SERVICE_MANAGED\"", [sort(ftp), how]),
	"Use a custom identity provider for FTP and FTPS: IdentityProviderType AWS_LAMBDA (IdentityProviderDetails.Function), API_GATEWAY (Url and InvocationRole) or AWS_DIRECTORY_SERVICE (DirectoryId); service-managed users (SSH keys) work only over SFTP, so keep them on a separate SFTP server",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_CreateServer.html") if {
	some name in resources_of_type("AWS::Transfer::Server")
	ftp := _pf_transferlib_protocols(name) & {"FTP", "FTPS"}
	count(ftp) > 0
	_pf_transferlib_idp(name) == "SERVICE_MANAGED"
	how := _pf_transferftpidp_how(name)
}

_pf_transferftpidp_how(name) := " (the default, IdentityProviderType is omitted)" if _pf_transferlib_absent(name, "IdentityProviderType")

_pf_transferftpidp_how(name) := "" if not _pf_transferlib_absent(name, "IdentityProviderType")
