package cdk_preflight

import rego.v1

# Two AWS::ApiGateway::Resource under the same parent with the same path part:
# the second CreateResource fails with ConflictException. The api and parent are
# compared as the template writes them (the same Ref / GetAtt is the same value);
# the path part only when it is a literal. Path parts are case-sensitive.
_pf_apgrpd_key(name) := [json.marshal(api), json.marshal(parent), p] if {
	props := input.resources[name].properties
	is_object(props)
	api := object.get(props, "RestApiId", null)
	parent := object.get(props, "ParentId", null)
	api != null
	parent != null
	p := _pf_lit(name, "Properties.PathPart")
	is_string(p)
}

violation contains make_diag_full("pf-apigw-resource-path-part-duplicate", "ERROR", name,
	"Properties.PathPart",
	sprintf("Resource '%s' has the same parent and PathPart '%s' as '%s'; the second create fails with \"Another resource with the same parent already has this name: %s\"", [name, k[2], other, k[2]]),
	sprintf("Keep one AWS::ApiGateway::Resource for '%s' under that parent and point every method at it (in CDK, call resource.getResource() or reuse the object that addResource() returned instead of calling addResource() twice)", [k[2]]),
	"https://docs.aws.amazon.com/apigateway/latest/api/API_CreateResource.html") if {
	some name in resources_of_type("AWS::ApiGateway::Resource")
	k := _pf_apgrpd_key(name)
	some other in resources_of_type("AWS::ApiGateway::Resource")
	other < name
	_pf_apgrpd_key(other) == k
}
