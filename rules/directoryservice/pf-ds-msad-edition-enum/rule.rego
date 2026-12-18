package cdk_preflight

import rego.v1

# CFn スキーマは Edition を enum [Enterprise, Standard] に閉じているが、エンジンは外れた値（大文字小文字違いを含む）を
# 警告（W3030）でしか報告しない。CreateMicrosoftAD は大文字小文字を区別して ValidationException で拒否する。
violation contains make_diag_full("pf-ds-msad-edition-enum", "ERROR", name,
	"Properties.Edition",
	sprintf("Edition '%v' is not Standard or Enterprise; the value is case-sensitive and CreateMicrosoftAD rejects it", [e]),
	"Write Edition exactly as Standard or Enterprise (capitalised as shown), or omit it for Enterprise",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-directoryservice-microsoftad.html") if {
	some name in resources_of_type("AWS::DirectoryService::MicrosoftAD")
	e := _pf_lit(name, "Properties.Edition")
	is_string(e)
	not e in {"Standard", "Enterprise"}
}
