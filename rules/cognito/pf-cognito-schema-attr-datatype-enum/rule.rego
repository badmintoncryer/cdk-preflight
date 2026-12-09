package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-cognito-schema-attr-datatype-enum", "ERROR", name,
	sprintf("Properties.Schema.%d.AttributeDataType", [a.index]),
	sprintf("Schema attribute has AttributeDataType '%s'; the pool create fails with \"Member must satisfy enum value set: [Boolean, Number, String, DateTime]\" (the value is case-sensitive)", [v]),
	"Use String, Number, DateTime or Boolean",
	"https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_SchemaAttributeType.html") if {
	some name in resources_of_type("AWS::Cognito::UserPool")
	some a in flatten_list(name, "Properties.Schema")
	is_object(a.value)
	v := object.get(a.value, "AttributeDataType", null)
	is_string(v)
	not v in {"String", "Number", "DateTime", "Boolean"}
}
