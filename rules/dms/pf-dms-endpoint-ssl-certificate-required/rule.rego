package cdk_preflight

import rego.v1

# SslMode verify-ca and verify-full check the server certificate against a CA
# certificate imported into DMS, so CreateEndpoint refuses them without
# CertificateArn: "The CertificateArn parameter is required with the requested
# SSL mode: verify-full" (api-probe 2026-12-18, postgres and mysql). Only an
# omitted CertificateArn is judged (the raw document proves the absence).
violation contains make_diag_full("pf-dms-endpoint-ssl-certificate-required", "ERROR", name,
	"Properties.SslMode",
	sprintf("SslMode is '%s' but CertificateArn is not set; CreateEndpoint fails with \"The CertificateArn parameter is required with the requested SSL mode\"", [v]),
	"Import the database's CA certificate as an AWS::DMS::Certificate (CertificatePem, or CertificateWallet for Oracle) and set CertificateArn to its Ref; or use SslMode require, which encrypts without checking the certificate",
	"https://docs.aws.amazon.com/dms/latest/userguide/CHAP_Security.SSL.html") if {
	some name in resources_of_type("AWS::DMS::Endpoint")
	v := _pf_lit(name, "Properties.SslMode")
	v in {"verify-ca", "verify-full"}
	props := input.resources[name].properties
	is_object(props)
	object.get(props, "CertificateArn", "__pf_absent") == "__pf_absent"
}
