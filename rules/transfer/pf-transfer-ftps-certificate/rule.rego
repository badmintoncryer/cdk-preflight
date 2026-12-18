package cdk_preflight

import rego.v1

# CreateServer refuses an FTPS server without an ACM certificate ("Must provide a Certificate for
# FTPS protocol"). The registry schema leaves Certificate optional.
violation contains make_diag_full("pf-transfer-ftps-certificate", "ERROR", name,
	"Properties.Certificate",
	"Protocols includes FTPS but Certificate is not set; CreateServer fails with \"Must provide a Certificate for FTPS protocol\"",
	"Set Certificate to the ARN of an ACM certificate in the server's Region (RSA 2048/4096 or EC P-256/384/521) whose name the FTPS clients connect to; a private certificate from AWS Private CA works for clients on private IPs",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_CreateServer.html") if {
	some name in resources_of_type("AWS::Transfer::Server")
	"FTPS" in _pf_transferlib_protocols(name)
	_pf_transferlib_absent(name, "Certificate")
}
