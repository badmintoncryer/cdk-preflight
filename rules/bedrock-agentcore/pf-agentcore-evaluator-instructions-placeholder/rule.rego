package cdk_preflight

import rego.v1

# CreateEvaluator は LLM-as-a-judge の Instructions に、評価レベルごとに決まったプレースホルダー（{context} など）を
# 少なくとも 1 つ要求する（"Instructions must contain at least one of the allowed placeholders for <LEVEL> level: ..."）。
# レジストリスキーマは Instructions を自由な文字列にしているのでエンジンは素通り。2026-12-14 us-east-1 で
# 3 レベルとも直接 API で測った一覧。値は _pf_lit で読む（参照は判定しない）。
_pf_agentcore_eval_placeholders := {
	"SESSION": ["available_tools", "context", "actual_tool_trajectory", "expected_tool_trajectory", "assertions"],
	"TRACE": ["context", "assistant_turn", "expected_response", "system_instructions"],
	"TOOL_CALL": ["available_tools", "context", "tool_turn", "system_instructions", "user_message", "available_skills", "invoked_skill", "skill_content"],
}

violation contains make_diag_full("pf-agentcore-evaluator-instructions-placeholder", "ERROR", name,
	"Properties.EvaluatorConfig.LlmAsAJudge.Instructions",
	sprintf("Instructions contain none of the placeholders allowed for the %s level (%s); CreateEvaluator fails with \"Instructions must contain at least one of the allowed placeholders for %s level\"", [level, shown, level]),
	"Reference at least one placeholder of the evaluator's level in braces, e.g. {context}",
	"https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/custom-evaluators.html") if {
	some name in resources_of_type("AWS::BedrockAgentCore::Evaluator")
	level := _pf_lit(name, "Properties.Level")
	allowed := _pf_agentcore_eval_placeholders[level]
	ins := _pf_lit(name, "Properties.EvaluatorConfig.LlmAsAJudge.Instructions")
	is_string(ins)
	not _pf_agentcore_eval_has_placeholder(ins, allowed)
	shown := concat(", ", [sprintf("{%s}", [p]) | some p in allowed])
}

_pf_agentcore_eval_has_placeholder(ins, allowed) if {
	some p in allowed
	contains(ins, sprintf("{%s}", [p]))
}
