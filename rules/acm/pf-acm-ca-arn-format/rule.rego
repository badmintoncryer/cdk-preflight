package cdk_preflight

import rego.v1

# CertificateAuthorityArn は AWS Private CA の ARN（arn:<partition>:acm-pca:<region>:<account>:certificate-authority/<id>）。
# スキーマは型が文字列なだけで、ACM の証明書 ARN を取り違えて書いても synth は通る。RequestCertificate は
# API モデルの正規表現で拒否する（実機 2026-12-18: not-an-arn も acm の証明書 ARN も同じ文面）。
# 正規表現は API モデルのもの（arn:[\w+=/,.@-]+:acm-pca:[\w+=/,.@-]*:[0-9]+:[\w+=,.@-]+(/[\w+=,.@-]+)*）を全体一致で。
_pf_acmca_pattern := `^arn:[\w+=/,.@-]+:acm-pca:[\w+=/,.@-]*:[0-9]+:[\w+=,.@-]+(/[\w+=,.@-]+)*$`

violation contains make_diag_full("pf-acm-ca-arn-format", "ERROR", name,
	"Properties.CertificateAuthorityArn",
	sprintf("CertificateAuthorityArn '%v' is not an AWS Private CA ARN; the certificate request fails with \"Value of the input at 'certificateAuthorityArn' failed to satisfy constraint: Member must satisfy regular expression pattern\"", [arn]),
	"Point CertificateAuthorityArn at the private CA (arn:aws:acm-pca:<region>:<account>:certificate-authority/<id>, the Arn of an AWS::ACMPCA::CertificateAuthority), not at an ACM certificate; omit it for a public certificate",
	"https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html") if {
	some name in resources_of_type("AWS::CertificateManager::Certificate")
	arn := _pf_lit(name, "Properties.CertificateAuthorityArn")
	_pf_acm_lit(arn)
	not regex.match(_pf_acmca_pattern, arn)
}
