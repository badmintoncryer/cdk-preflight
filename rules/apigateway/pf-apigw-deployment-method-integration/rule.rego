package cdk_preflight

import rego.v1

# CreateDeployment refuses an API that has a method without an integration.
# Judged only for a method the deployment names in DependsOn (then the method
# surely exists when the deployment is created; otherwise the order is a race)
# on the same RestApiId. Absence of Integration is proven on the preprocessed
# document (see AGENTS.md).
_pf_apgdmi_no_integration(m) if {
	props := input.resources[m].properties
	is_object(props)
	object.get(props, "Integration", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-apigw-deployment-method-integration", "ERROR", name,
	"DependsOn",
	sprintf("Deployment depends on method '%s', which has no Integration; the deployment fails with \"No integration defined for method\"", [m]),
	sprintf("Give method '%s' an Integration (a MOCK integration if it only needs to answer), or remove the method (in CDK, pass an integration to addMethod() or set defaultIntegration on the RestApi)", [m]),
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-apigateway-deployment.html") if {
	some name in resources_of_type("AWS::ApiGateway::Deployment")
	deps := object.get(input.resources[name], "dependsOn", [])
	some m in deps
	m in resources_of_type("AWS::ApiGateway::Method")
	_pf_apgdmi_no_integration(m)
	api := resolve(name, "Properties.RestApiId")
	resolve(m, "Properties.RestApiId") == api
}
