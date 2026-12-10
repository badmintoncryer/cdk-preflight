package cdk_preflight

import rego.v1

# .zip パッケージ（PackageType 省略または Zip）の関数は Handler が必須（スキーマでは任意）。
# Runtime の欠落はエンジンの F3003 が止めるのでここでは見ない。
_pf_lzhr_fix := "Set Handler (for inline code: index.<function>)"

_pf_lzhr_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-function.html"

_pf_lzhr_zip(name) if not _pf_lam_has(name, "PackageType")

_pf_lzhr_zip(name) if _pf_lit(name, "Properties.PackageType") == "Zip"

_pf_lzhr_code(code) if _pf_lam_has_key(code, "ZipFile")

_pf_lzhr_code(code) if _pf_lam_has_key(code, "S3Bucket")

violation contains make_diag_full("pf-lambda-zip-handler-required", "ERROR", name,
	"Properties.Handler",
	"a .zip function without Handler; CreateFunction rejects it (\"Runtime and Handler are mandatory parameters for functions created with deployment packages.\")",
	_pf_lzhr_fix, _pf_lzhr_url) if {
	some name in _pf_lam_fn
	props := _pf_lam_props(name)
	not _pf_lam_has(name, "Handler")
	_pf_lzhr_zip(name)
	_pf_lzhr_code(_pf_lam_obj(props, "Code"))
}
