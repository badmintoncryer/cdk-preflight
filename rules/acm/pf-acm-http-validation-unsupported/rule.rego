package cdk_preflight

import rego.v1

# ValidationMethod HTTP は API の列挙にあるが、RequestCertificate を直接呼ぶ証明書には使えない
# （CloudFront など他のサービスが代わりに要求する証明書のためのもの）。AWS::CertificateManager::Certificate の
# ハンドラーは RequestCertificate を呼ぶので、HTTP を書いた証明書は作成時に拒否される（実機 2026-12-18、
# ワイルドカードでもそうでなくても同じ文面）。
violation contains make_diag_full("pf-acm-http-validation-unsupported", "ERROR", name,
	"Properties.ValidationMethod",
	"ValidationMethod is HTTP; the certificate request fails with \"HTTP validation may be used through other services such as Amazon CloudFront\"",
	"Use ValidationMethod DNS (with a HostedZoneId per domain in DomainValidationOptions) or EMAIL; HTTP validation is only available to certificates another service such as CloudFront requests for you",
	"https://docs.aws.amazon.com/acm/latest/userguide/http-validation.html") if {
	some name in resources_of_type("AWS::CertificateManager::Certificate")
	_pf_lit(name, "Properties.ValidationMethod") == "HTTP"
}
