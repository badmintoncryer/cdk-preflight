package cdk_preflight

import rego.v1

# AWS CodeStar Notifications の通知ルールを読む共通部品。

# 通知ルールを付けられる資源の種類（ARN のサービス名）と、その種類のイベントタイプ ID の頭
# （ListEventTypes の EventTypeId は "<service>-<resource>-..."）。
_pf_csnlib_kinds := {"codebuild", "codecommit", "codedeploy", "codepipeline"}

_pf_csnlib_kind_of_type := {
	"AWS::CodeBuild::Project": "codebuild",
	"AWS::CodeCommit::Repository": "codecommit",
	"AWS::CodeDeploy::Application": "codedeploy",
	"AWS::CodePipeline::Pipeline": "codepipeline",
}

# 値が指すテンプレート内のリソースの論理 ID（Ref は resolve() で論理 ID の文字列、
# Fn::GetAtt はマーカーの __ref）。
_pf_csnlib_ref(v) := v if {
	is_string(v)
	input.resources[v]
}

_pf_csnlib_ref(v) := t if {
	is_object(v)
	t := object.get(v, "__ref", null)
	is_string(t)
	input.resources[t]
}

# 論理 ID のリソースタイプが tp か。
_pf_csnlib_is_type(id, tp) if id in resources_of_type(tp)

# リテラルの ARN のサービス名 / リージョン / アカウント。
_pf_csnlib_arn_part(v, i) := p if {
	_pf_is_lit(v)
	is_string(v)
	parts := split(v, ":")
	count(parts) >= 6
	parts[0] == "arn"
	p := parts[i]
}

# 通知ルールの Resource の種類: リテラルの ARN のサービス名、またはテンプレート内の
# CodeBuild / CodeCommit / CodeDeploy / CodePipeline リソースへの参照。
_pf_csnlib_resource_kind(name) := k if {
	k := _pf_csnlib_arn_part(resolve(name, "Properties.Resource"), 2)
}

_pf_csnlib_resource_kind(name) := k if {
	id := _pf_csnlib_ref(resolve(name, "Properties.Resource"))
	some tp, k in _pf_csnlib_kind_of_type
	_pf_csnlib_is_type(id, tp)
}

# Targets の i 番目のリテラルの TargetType。
_pf_csnlib_target_type(name, i) := _pf_lit(name, sprintf("Properties.Targets.%d.TargetType", [i]))
