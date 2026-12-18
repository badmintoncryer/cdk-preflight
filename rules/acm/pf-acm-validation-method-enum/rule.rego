package cdk_preflight

import rego.v1

# ValidationMethod はスキーマに enum が無い（説明文に "DNS, EMAIL or HTTP" とあるだけ）。
# RequestCertificate は大文字小文字を区別する列挙で拒否する（dns / Email / NONE、実機 2026-12-18）。
_pf_acmvm_allowed := {"DNS", "EMAIL", "HTTP"}

violation contains make_diag_full("pf-acm-validation-method-enum", "ERROR", name,
	"Properties.ValidationMethod",
	sprintf("ValidationMethod '%v' is not one of DNS, EMAIL or HTTP; the certificate request fails with \"Member must satisfy enum value set: [HTTP, DNS, EMAIL]\"", [vm]),
	"Write ValidationMethod in upper case: DNS (with a HostedZoneId per domain in DomainValidationOptions), EMAIL or HTTP",
	"https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html") if {
	some name in resources_of_type("AWS::CertificateManager::Certificate")
	vm := _pf_lit(name, "Properties.ValidationMethod")
	is_string(vm)
	not vm in _pf_acmvm_allowed
}
