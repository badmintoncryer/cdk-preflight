package cdk_preflight

import rego.v1

# BrowserCustom と CodeInterpreterCustom の CloudFormation スキーマは Name にパターンを持たない（エンジン素通り）が、
# CreateBrowser / CreateCodeInterpreter API は [a-zA-Z][a-zA-Z0-9_]{0,47} を強制する。ハイフン入りの CDK 風命名が定番の死因。
# emulator-sweep（2026-12-14）で見つけ、実機で確かめた。値は _pf_lit で読む（Ref は論理 ID に解決されるので見ない）。
violation contains make_diag_full("pf-agentcore-browser-name", "ERROR", name,
	"Properties.Name",
	sprintf("BrowserCustom Name '%s' is invalid: it must start with a letter and contain only letters, digits, and underscores (max 48 characters, hyphens are not allowed); CreateBrowser fails at deploy time", [n]),
	"Use an underscore-separated name such as 'my_browser'",
	"https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_CreateBrowser.html") if {
	some name in resources_of_type("AWS::BedrockAgentCore::BrowserCustom")
	n := _pf_lit(name, "Properties.Name")
	is_string(n)
	not regex.match(`^[a-zA-Z][a-zA-Z0-9_]{0,47}$`, n)
}

violation contains make_diag_full("pf-agentcore-browser-name", "ERROR", name,
	"Properties.Name",
	sprintf("CodeInterpreterCustom Name '%s' is invalid: it must start with a letter and contain only letters, digits, and underscores (max 48 characters, hyphens are not allowed); CreateCodeInterpreter fails at deploy time", [n]),
	"Use an underscore-separated name such as 'my_code_interpreter'",
	"https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_CreateCodeInterpreter.html") if {
	some name in resources_of_type("AWS::BedrockAgentCore::CodeInterpreterCustom")
	n := _pf_lit(name, "Properties.Name")
	is_string(n)
	not regex.match(`^[a-zA-Z][a-zA-Z0-9_]{0,47}$`, n)
}
