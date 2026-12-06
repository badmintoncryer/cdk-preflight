package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-cognito-managed-login-branding-asset-extension", "ERROR", name,
	sprintf("Properties.Assets.%d.Extension", [a.index]),
	sprintf("asset category %s carries an ICO file; ICO is only valid for the FAVICON_ICO and IDP_BUTTON_ICON categories", [cat]),
	"Use PNG, JPEG, SVG or WEBP for page assets; ICO only for FAVICON_ICO or IDP_BUTTON_ICON",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cognito-managedloginbranding.html") if {
	some name in resources_of_type("AWS::Cognito::ManagedLoginBranding")
	some a in flatten_list(name, "Properties.Assets")
	is_object(a.value)
	cat := _pf_oval(a.value, "Category")
	_pf_oval(a.value, "Extension") == "ICO"
	not cat in {"FAVICON_ICO", "IDP_BUTTON_ICON"}
}
