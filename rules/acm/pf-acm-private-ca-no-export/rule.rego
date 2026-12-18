package cdk_preflight

import rego.v1

# CertificateExport（RequestCertificate の Options.Export）は公開証明書だけのオプション。Private CA から
# 発行する証明書（CertificateAuthorityArn あり）に書くと、ENABLED でも DISABLED でも拒否される
# （実機 2026-12-18、どちらも "One or more of the options specified in the request are not supported for
# PRIVATE certificate types."）。同じ Options の CertificateTransparencyLoggingPreference は受理される。
violation contains make_diag_full("pf-acm-private-ca-no-export", "ERROR", name,
	"Properties.CertificateExport",
	sprintf("CertificateExport '%v' is set on a certificate issued by a private CA; the certificate request fails with \"One or more of the options specified in the request are not supported for PRIVATE certificate types.\"", [v]),
	"Remove CertificateExport from a certificate with CertificateAuthorityArn: a private certificate is exportable without it. Keep CertificateExport only on public certificates",
	"https://docs.aws.amazon.com/acm/latest/userguide/acm-exportable-certificates.html") if {
	some name in resources_of_type("AWS::CertificateManager::Certificate")
	_pf_acm_private_ca(name)
	v := _pf_lit(name, "Properties.CertificateExport")
	is_string(v)
}
