package cdk_preflight

import rego.v1

# Neptune の CreateDBSubnetGroup / CreateDBClusterParameterGroup / CreateDBParameterGroup は空文字の説明を拒否する
# （空白 1 文字は通る。2026-12-17 に実測）。スキーマは型が string なだけで長さの下限が無い。
_pf_nepdescblank_paths := {
	"AWS::Neptune::DBSubnetGroup": "Properties.DBSubnetGroupDescription",
	"AWS::Neptune::DBClusterParameterGroup": "Properties.Description",
	"AWS::Neptune::DBParameterGroup": "Properties.Description",
}

violation contains make_diag_full("pf-neptune-description-not-blank", "ERROR", name,
	path,
	sprintf("%s is an empty string; Neptune rejects it (\"The parameter %s must be provided and must not be blank.\")", [trim_prefix(path, "Properties."), trim_prefix(path, "Properties.")]),
	"Write a non-empty description (any printable ASCII text, a single word is enough)",
	"https://docs.aws.amazon.com/neptune/latest/apiref/API_CreateDBSubnetGroup.html") if {
	some type, path in _pf_nepdescblank_paths
	some name in resources_of_type(type)
	_pf_lit(name, path) == ""
}
