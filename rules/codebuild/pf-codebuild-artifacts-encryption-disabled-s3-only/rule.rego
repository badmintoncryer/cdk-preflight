package cdk_preflight

import rego.v1

# Measured on NO_ARTIFACTS only. CODEPIPELINE takes EncryptionDisabled: true and
# keeps it (bench 2026-12-04, #456), so the rule no longer fires on every type but S3.
violation contains make_diag_full("pf-codebuild-artifacts-encryption-disabled-s3-only", "ERROR", name,
	"Properties.Artifacts.EncryptionDisabled",
	sprintf("EncryptionDisabled is set on %s artifacts; CreateProject fails with \"Invalid artifacts: artifact type %s should have null encryptionDisabled\"", [t, t]),
	"Drop EncryptionDisabled from NO_ARTIFACTS artifacts",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-codebuild-project-artifacts.html") if {
	some name in resources_of_type("AWS::CodeBuild::Project")
	a := _pf_codebuildlib_artifacts(name)
	_pf_codebuildlib_true(object.get(a, "EncryptionDisabled", null))
	t := _pf_codebuildlib_str(a, "Type")
	t == "NO_ARTIFACTS"
}
