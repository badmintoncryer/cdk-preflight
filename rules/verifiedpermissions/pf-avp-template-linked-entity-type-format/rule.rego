package cdk_preflight

import rego.v1

# テンプレートにリンクするポリシーの Principal / Resource の EntityType は Cedar の型名（識別子を :: でつないだもの）。
# CloudFormation のスキーマは ^.*$ で通し、CreatePolicy が拒否する（実測 2026-12-13: "its type is not a valid Cedar
# entity type: unexpected token `-`"）。空文字は CloudFormation の minLength が先に見るので扱わない。
violation contains make_diag_full("pf-avp-template-linked-entity-type-format", "ERROR", name, sprintf("Properties.Definition.TemplateLinked.%v.EntityType", [k]),
	sprintf("TemplateLinked.%v.EntityType is %v, which is not a Cedar entity type name (identifiers joined by ::)", [k, v]),
	"Write the type as Namespace::Type with letters, digits and underscores only (for example MyApp::User), matching the entity types of the policy store's schema; the entity id goes in EntityId",
	"https://docs.aws.amazon.com/verifiedpermissions/latest/apireference/API_EntityIdentifier.html") if {
	some name in resources_of_type("AWS::VerifiedPermissions::Policy")
	some k in ["Principal", "Resource"]
	v := _pf_lit(name, sprintf("Properties.Definition.TemplateLinked.%v.EntityType", [k]))
	is_string(v)
	v != ""
	not regex.match(`^[A-Za-z_][A-Za-z_0-9]*(::[A-Za-z_][A-Za-z_0-9]*)*$`, v)
}
