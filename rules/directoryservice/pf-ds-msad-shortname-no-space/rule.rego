package cdk_preflight

import rego.v1

# CFn スキーマの pattern ^[^\\/:*?"<>|.]+[^\\/:*?"<>|]*$ は空白を許すが、CreateMicrosoftAD は空白を含む
# NetBIOS 名を「Invalid directory short name」で拒否する（2026-12-17 に API と CloudFormation で実測）。
# 拒否文が並べる許可文字の一覧から集合を閉じることはしない（日本語の ShortName は短い名前の検査を通った）。
violation contains make_diag_full("pf-ds-msad-shortname-no-space", "ERROR", name,
	"Properties.ShortName",
	sprintf("ShortName '%v' contains a space; a NetBIOS domain name cannot contain spaces", [s]),
	"Remove the space from ShortName (for example CORPX or CORP-X instead of CORP X); it is at most 15 characters",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-directoryservice-microsoftad.html") if {
	some name in resources_of_type("AWS::DirectoryService::MicrosoftAD")
	s := _pf_lit(name, "Properties.ShortName")
	is_string(s)
	contains(s, " ")
}
