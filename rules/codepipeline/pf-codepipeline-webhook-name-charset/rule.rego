package cdk_preflight

import rego.v1

# A webhook name is letters, digits, dot, at-sign, hyphen and underscore. Its
# 100-character limit is in the registry schema, so the engine already reports it.
violation contains make_diag_full("pf-codepipeline-webhook-name-charset", "ERROR", name,
	"Properties.Name",
	sprintf("webhook name '%v' has characters outside [A-Za-z0-9.@_-]; PutWebhook fails with \"Value at 'webhook.name' failed to satisfy constraint: Member must satisfy regular expression pattern: [A-Za-z0-9.@\\-_]+\"", [wn]),
	"Use only letters, digits, dot, at-sign, hyphen and underscore in the webhook name (no spaces or slashes)",
	"https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_WebhookDefinition.html") if {
	some name in resources_of_type("AWS::CodePipeline::Webhook")
	wn := _pf_cplib_get(_pf_cplib_props(name), "Name")
	_pf_cplib_lit(wn)
	wn != ""
	not regex.match(`^[A-Za-z0-9.@_-]+$`, wn)
}
