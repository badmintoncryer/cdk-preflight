package cdk_preflight

import rego.v1

# CreateEndpoint takes SslMode none, require, verify-ca or verify-full, in lower
# case: "required" and "REQUIRE" are refused with "SSL mode <v> is invalid."
# (api-probe 2026-12-18). The registry schema leaves SslMode an open string.
violation contains make_diag_full("pf-dms-endpoint-ssl-mode-enum", "ERROR", name,
	path,
	sprintf("SslMode '%s' is not none, require, verify-ca or verify-full; CreateEndpoint fails with \"SSL mode %s is invalid.\"", [v, v]),
	"Write SslMode as none, require, verify-ca or verify-full, in lower case; verify-ca and verify-full also need CertificateArn",
	"https://docs.aws.amazon.com/dms/latest/userguide/CHAP_Security.SSL.html") if {
	some name in resources_of_type("AWS::DMS::Endpoint")
	path := "Properties.SslMode"
	v := _pf_lit(name, path)
	is_string(v)
	not v in {"none", "require", "verify-ca", "verify-full"}
}
