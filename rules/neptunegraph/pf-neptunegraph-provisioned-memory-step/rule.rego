package cdk_preflight

import rego.v1

# CreateGraph は provisionedMemory を決まった m-NCU の段（16, 32, 64, 128, ...）でしか受け付けない。
# API モデルとスキーマは 1-24576 の範囲しか持たない（範囲外は同梱エンジンの F3034 も止める）。
# 段の一覧は文書に無いので、実測した「16 の倍数でない値」だけを見る（17 / 24 / 100 / 1000 が
# 「is not a valid provisioned memory value」、2026-12-18 実測）。48 のような 16 の倍数は判断しない。
violation contains make_diag_full("pf-neptunegraph-provisioned-memory-step", "ERROR", name,
	"Properties.ProvisionedMemory",
	sprintf("ProvisionedMemory %v is not a valid Neptune Analytics capacity; CreateGraph accepts only fixed m-NCU steps such as 16, 32, 64, 128 or 256", [n]),
	"Set ProvisionedMemory to one of the m-NCU steps the console offers (16, 32, 64, 128, 256, ...); the value is not rounded for you",
	"https://docs.aws.amazon.com/neptune-analytics/latest/apiref/API_CreateGraph.html") if {
	some name in resources_of_type("AWS::NeptuneGraph::Graph")
	n := _pf_num(name, "Properties.ProvisionedMemory")
	is_number(n)
	n == round(n)
	n % 16 != 0
}
