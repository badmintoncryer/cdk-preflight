package cdk_preflight

import rego.v1

# DomainValidationOptions の各エントリは ValidationDomain か HostedZoneId のどちらか一方を持つ。スキーマは
# 3 項目とも任意で、組み合わせを見ない。CloudFormation のハンドラーは HostedZoneId だけのエントリを自分で
# 使い（検証レコードを書く先）、それ以外を RequestCertificate に渡す:
#   - どちらも無い: ValidationDomain が null のまま渡り、API が "Member must not be null" で拒否する。
#   - 両方ある:     ハンドラー自身が "You can only have value for validationDomain or HostedZoneId but not both." で拒否する。
_pf_acmdzd_has(o, k) if object.get(o, k, "__pf_absent") != "__pf_absent"

violation contains make_diag_full("pf-acm-dvo-zone-or-domain", "ERROR", name,
	sprintf("Properties.DomainValidationOptions[%d]", [i]),
	sprintf("DomainValidationOptions[%d] has neither HostedZoneId nor ValidationDomain; the certificate request fails with \"Value null at 'domainValidationOptions.1.member.validationDomain' failed to satisfy constraint: Member must not be null\"", [i]),
	"Give the entry a HostedZoneId (the public hosted zone CloudFormation writes the DNS validation record to), or drop the entry and add the CNAME record yourself",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-certificatemanager-certificate-domainvalidationoption.html") if {
	some name in resources_of_type("AWS::CertificateManager::Certificate")
	some i, item in flatten_list(name, "Properties.DomainValidationOptions")
	o := item.value
	is_object(o)
	not _pf_marker(o)
	not _pf_acmdzd_has(o, "HostedZoneId")
	not _pf_acmdzd_has(o, "ValidationDomain")
}

violation contains make_diag_full("pf-acm-dvo-zone-or-domain", "ERROR", name,
	sprintf("Properties.DomainValidationOptions[%d]", [i]),
	sprintf("DomainValidationOptions[%d] has both HostedZoneId and ValidationDomain; the deploy fails with \"You can only have value for validationDomain or HostedZoneId but not both.\"", [i]),
	"Keep HostedZoneId for DNS validation and remove ValidationDomain, which only email validation reads",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-certificatemanager-certificate-domainvalidationoption.html") if {
	some name in resources_of_type("AWS::CertificateManager::Certificate")
	some i, item in flatten_list(name, "Properties.DomainValidationOptions")
	o := item.value
	is_object(o)
	_pf_acmdzd_has(o, "HostedZoneId")
	_pf_acmdzd_has(o, "ValidationDomain")
}
