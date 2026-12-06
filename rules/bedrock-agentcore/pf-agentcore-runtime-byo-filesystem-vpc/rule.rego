package cdk_preflight

import rego.v1

# EFS and S3 Files are reached over the runtime's VPC. The schema does not
# tie the access point entries to NetworkMode; CreateAgentRuntime fails with
# "Filesystem configurations with EFS or S3 Files access points require VPC
# network mode" before it looks the access point up. Since 2026-12 the
# message reads "...in PUBLIC network mode require platformVersion V2. Use
# platformVersion V2 or VPC network mode" (monthly run 2026-12-04, #463): a
# PUBLIC runtime on platform V2 may mount them. Only a runtime without
# PlatformVersion was measured failing, so the rule fires only there.
_pf_acbyo_kinds := {"EfsAccessPoint", "S3FilesAccessPoint"}

violation contains make_diag_full("pf-agentcore-runtime-byo-filesystem-vpc", "ERROR", name,
	sprintf("Properties.FilesystemConfigurations.%d.%s", [e.i, k]),
	sprintf("%s needs NetworkMode VPC or platform version V2, but the runtime is %s without PlatformVersion; CreateAgentRuntime fails with \"Filesystem configurations with EFS or S3 Files access points in PUBLIC network mode require platformVersion V2\"", [k, mode]),
	"Set NetworkConfiguration.NetworkMode to VPC with subnets that reach the file system, or PlatformVersion V2",
	"https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-filesystem-configurations.html") if {
	some name in resources_of_type("AWS::BedrockAgentCore::Runtime")
	mode := resolve(name, "Properties.NetworkConfiguration.NetworkMode")
	is_string(mode)
	not input.resources[mode]
	mode != "VPC"
	_pf_ll_raw(name, "Properties.PlatformVersion") == "__pf_absent"
	some e in _pf_acrt_fs(name)
	some k in _pf_acbyo_kinds
	object.get(e.v, k, "__pf_absent") != "__pf_absent"
}
