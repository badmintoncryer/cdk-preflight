package cdk_preflight

import rego.v1

# DomainName と SubjectAlternativeNames の各要素は、RequestCertificate の API モデルの正規表現
# （(\*\.)?(((?!-)[A-Za-z0-9-]{0,62}[A-Za-z0-9])\.)+((?!-)[A-Za-z0-9-]{1,62}[A-Za-z0-9])、全体一致）に合う
# 名前でなければならない: 先頭のワイルドカードは 1 つだけ、ラベルは英数字とハイフン（端はハイフン不可）で 63 文字まで、
# 2 ラベル以上、最後のラベルは 2 文字以上、末尾のドットは不可。SAN はさらに 253 文字まで。スキーマは型が文字列なだけ。
# RE2 には先読みが無いので、同じ集合を「先頭と末尾が英数字」で書く。
_pf_acmfmt_pattern := `^(\*\.)?([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9][A-Za-z0-9-]{0,61}[A-Za-z0-9]$`

violation contains make_diag_full("pf-acm-domain-name-format", "ERROR", name,
	"Properties.DomainName",
	sprintf("DomainName '%v' is not a host name ACM accepts; the certificate request fails with \"Value of the input at 'domainName' failed to satisfy constraint: Member must satisfy regular expression pattern\"", [dn]),
	"Write a fully qualified name without the trailing dot (example.com, not the Route 53 zone name example.com.), with letters, digits and hyphens only and at most one leading '*.' wildcard; cover deeper levels with their own '*.sub.example.com' names",
	"https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html") if {
	some name in resources_of_type("AWS::CertificateManager::Certificate")
	dn := _pf_lit(name, "Properties.DomainName")
	_pf_acm_lit(dn)
	not regex.match(_pf_acmfmt_pattern, dn)
}

violation contains make_diag_full("pf-acm-domain-name-format", "ERROR", name,
	sprintf("Properties.SubjectAlternativeNames[%d]", [i]),
	sprintf("SubjectAlternativeNames[%d] '%v' is not a host name ACM accepts; the certificate request fails with \"Value of the input at 'subjectAlternativeNames' failed to satisfy constraint\"", [i, san]),
	"Write each name fully qualified without the trailing dot, with letters, digits and hyphens only and at most one leading '*.' wildcard; cover deeper levels with their own '*.sub.example.com' names",
	"https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html") if {
	some name in resources_of_type("AWS::CertificateManager::Certificate")
	some i, item in flatten_list(name, "Properties.SubjectAlternativeNames")
	san := item.value
	_pf_acm_lit(san)
	not regex.match(_pf_acmfmt_pattern, san)
}

violation contains make_diag_full("pf-acm-domain-name-format", "ERROR", name,
	sprintf("Properties.SubjectAlternativeNames[%d]", [i]),
	sprintf("SubjectAlternativeNames[%d] is %d characters; the certificate request fails with \"Member must have length less than or equal to 253\"", [i, count(san)]),
	"Keep each subject alternative name at 253 characters or fewer, the longest a DNS name can be",
	"https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html") if {
	some name in resources_of_type("AWS::CertificateManager::Certificate")
	some i, item in flatten_list(name, "Properties.SubjectAlternativeNames")
	san := item.value
	_pf_acm_lit(san)
	regex.match(_pf_acmfmt_pattern, san)
	count(san) > 253
}
