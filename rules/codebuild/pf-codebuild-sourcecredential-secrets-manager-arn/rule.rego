package cdk_preflight

import rego.v1

_pf_cbsmarn_secret(v) if _pf_codebuildlib_arn_service(v) == "secretsmanager"

violation contains make_diag_full("pf-codebuild-sourcecredential-secrets-manager-arn", "ERROR", name,
	"Properties.Token",
	"AuthType is SECRETS_MANAGER but Token is not a Secrets Manager ARN; ImportSourceCredentials fails with \"Resource for source auth type SECRETS_MANAGER is not a valid secrets manager secret arn\"",
	"Set Token to the arn:aws:secretsmanager:...:secret:... of the secret that holds the credential",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-codebuild-sourcecredential.html") if {
	some name in resources_of_type("AWS::CodeBuild::SourceCredential")
	p := _pf_codebuildlib_props(name)
	_pf_codebuildlib_str(p, "AuthType") == "SECRETS_MANAGER"
	tok := _pf_codebuildlib_str(p, "Token")
	not _pf_cbsmarn_secret(tok)
}
