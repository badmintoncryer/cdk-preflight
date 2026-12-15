package cdk_preflight

import rego.v1

# レジストリスキーマは GatewayTarget の Name を必須にしない（required は TargetConfiguration だけ）ので、エンジンも
# CloudFormation のスキーマ検証も素通りするが、ハンドラーは名前を生成せず、CreateGatewayTarget が
# "Target name is required for non-runtime targets" で落ちる（ランタイムのターゲット Http.AgentcoreRuntime だけが
# 名前を省ける）。実測は MCP の Lambda ターゲット（2026-12-14 us-east-1）なので、TargetConfiguration.Mcp だけを見る。
violation contains make_diag_full("pf-agentcore-gateway-target-name-required", "ERROR", name,
	"Properties.Name",
	"GatewayTarget has no Name; CloudFormation does not generate one and CreateGatewayTarget fails with \"Target name is required for non-runtime targets\"",
	"Set Name (letters, digits and single hyphens, up to 100 characters)",
	"https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_CreateGatewayTarget.html") if {
	some name in resources_of_type("AWS::BedrockAgentCore::GatewayTarget")
	not _pf_raw_present(name, "Properties.Name")
	_pf_raw_present(name, "Properties.TargetConfiguration.Mcp")
}
