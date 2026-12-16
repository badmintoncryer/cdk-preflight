package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-iot-certificateprovider-name-charset", "ERROR", name,
	"Properties.CertificateProviderName",
	sprintf("CertificateProviderName '%s' has characters outside [A-Za-z0-9_=,@-]; CreateCertificateProvider answers \"Value at 'certificateProviderName' failed to satisfy constraint: Member must satisfy regular expression pattern: [\\w=,@-]+\"", [n]),
	"Use only letters, digits and _ = , @ - in the certificate provider name",
	"https://docs.aws.amazon.com/iot/latest/apireference/API_CreateCertificateProvider.html") if {
	some name in resources_of_type("AWS::IoT::CertificateProvider")
	n := _pf_iotlib_lit(name, "Properties.CertificateProviderName")
	not regex.match(`^[A-Za-z0-9_=,@-]+$`, n)
}
