package cdk_preflight

import rego.v1

# Cedar の JSON スキーマでentity typeの本体に書けるキー（実測 2026-12-13 の拒否文: "unknown field `bogusKey`, expected one of `memberOfTypes`, `shape`, `tags`, `enum`, `external`, `annotations`"）。
violation contains make_diag_full("pf-avp-schema-entity-type-unknown-key", "ERROR", name, "Properties.Schema.CedarJson",
	sprintf("entity type %v in namespace %v declares %v, which is not a Cedar schema key; Verified Permissions answers \"unknown field `%v`, expected one of `memberOfTypes`, `shape`, `tags`, `enum`, `external`, `annotations`\"", [t, nsname, k, k]),
	"Remove the key. Attributes go under shape.attributes of an entity type (or appliesTo.context of an action), parents under memberOfTypes / memberOf",
	"https://docs.cedarpolicy.com/schema/json-schema.html") if {
	some [name, nsname, t, d] in _pf_avpsch_ets
	is_object(d)
	some k, _ in d
	not k in {"memberOfTypes", "shape", "tags", "enum", "external", "annotations"}
}
