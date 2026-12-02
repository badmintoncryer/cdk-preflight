#!/bin/bash
# フィクスチャが前提にする常設物を、今の認証情報のアカウントにそろえる。冪等。
# bench (214794239830) と月次の検証アカウント (502761806921) に同じ名前で置き、フィクスチャは
# ${AWS::AccountId} と {{resolve:ssm:/cdkpf/fixtures/...}} で自アカウントのものを指す。別アカウントの
# ものを指すと、制約より先にクロスアカウントのアクセスで倒れて見分けが付かない（#284）。
# 月次アカウントには手元から書けないので、monthly-verify の fixtures ジョブが毎回これを流す。
# 置き場所は全部 us-east-1（常設物を指すフィクスチャはどれも us-east-1 で走る）。
set -euo pipefail
cd "$(dirname "$0")"
R=us-east-1
A=$(aws sts get-caller-identity --query Account --output text)
put() { aws ssm put-parameter --region $R --name "$1" --value "$2" --type String --overwrite >/dev/null; }

# S3: 中身は bench/fixtures/。名前を cdkpf-pf- で始めないこと（sweep.sh がフィクスチャの消し残りとして消す）。
# バージョニングとポリシーは REFERENCE モードのレイヤー用: S3ObjectVersion で版を指し、lambda.amazonaws.com
# 自身がオブジェクトを読む。版 ID はアカウントごとに違うので SSM に置く
B="cdkpf-fixtures-$A"
aws s3api head-bucket --bucket "$B" --region $R >/dev/null 2>&1 ||
  aws s3api create-bucket --bucket "$B" --region $R >/dev/null
aws s3api put-bucket-versioning --bucket "$B" --region $R --versioning-configuration Status=Enabled
aws s3api put-bucket-policy --bucket "$B" --region $R --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"lambda\",\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"lambda.amazonaws.com\"},\"Action\":[\"s3:GetObject\",\"s3:GetObjectVersion\"],\"Resource\":\"arn:aws:s3:::$B/*\"}]}"
aws s3 sync fixtures "s3://$B" --region $R --only-show-errors
put /cdkpf/fixtures/s3/l.zip-version \
  "$(aws s3api head-object --bucket "$B" --key l.zip --region $R --query VersionId --output text)"

# 宣言できるもの（IAM ロール、SNS、ECR リポジトリ、Glue ジョブ）。スタック名を cdkpf- で始めないこと
# （sweep.sh が消す）。初回の作成が倒れると ROLLBACK_COMPLETE のまま更新できないので、消して作り直す
S=preflight-fixtures
if [ "$(aws cloudformation describe-stacks --stack-name $S --region $R \
      --query 'Stacks[0].StackStatus' --output text 2>/dev/null)" = ROLLBACK_COMPLETE ]; then
  aws cloudformation delete-stack --stack-name $S --region $R
  aws cloudformation wait stack-delete-complete --stack-name $S --region $R
fi
aws cloudformation deploy --stack-name $S --region $R --template-file fixtures.template.json \
  --capabilities CAPABILITY_NAMED_IAM --no-fail-on-empty-changeset

# ACM: ARN はアカウントごとに違う UUID を含むので SSM に置く（検証待ちのあいだも置く）。検証の CNAME は
# bench の appnao.com ゾーンにしか置けない（他のアカウントにはゾーンが無い）ので、ここでは出力するだけ。
# 検証待ちと出たら bench でそのレコードを足すこと
cert() { # <domain> <SSM の名前>
  local arn
  arn=$(aws acm list-certificates --region $R --certificate-statuses PENDING_VALIDATION ISSUED \
    --query "CertificateSummaryList[?DomainName=='$1'].CertificateArn | [0]" --output text)
  if [ "$arn" = None ]; then
    arn=$(aws acm request-certificate --region $R --domain-name "$1" --validation-method DNS \
      --query CertificateArn --output text)
    sleep 10 # 検証レコードが載るまで数秒かかる
  fi
  put "$2" "$arn"
  aws acm describe-certificate --region $R --certificate-arn "$arn" --output text --query \
    'Certificate.[DomainName, Status, DomainValidationOptions[0].ResourceRecord.Name, DomainValidationOptions[0].ResourceRecord.Value]'
}
cert '*.appnao.com' /cdkpf/fixtures/acm/wildcard-appnao-com
cert cdkpf.appnao.com /cdkpf/fixtures/acm/cdkpf-appnao-com

# 別リージョンの実物: リージョン違いを見る elbv2 のフィクスチャ（証明書、トラストストア）は、存在しない ARN を
# 指すと「存在しない」と「リージョン違い」が同じ文面になって見分けられない（#296）。probe がこの実物で
# CreateListener を呼ぶ。トラストストアは同じリージョンのバケットからしか読めないので、そのリージョンにも置く。
# 証明書は自己署名をその場で作って取り込む（鍵はコミットしない）。どちらも課金なし
# 落ちてもこの先（既定 VPC、ECR など）は止めない。値が取れなかったときは SSM を書き換えない
xregion() {
  local X=ap-northeast-1 XB ts xc k
  XB="cdkpf-fixtures-$A-$X"
  aws s3api head-bucket --bucket "$XB" --region $X >/dev/null 2>&1 ||
    aws s3api create-bucket --bucket "$XB" --region $X --create-bucket-configuration LocationConstraint=$X >/dev/null ||
    return 1
  aws s3 cp fixtures/ca.pem "s3://$XB/ca.pem" --region $X --only-show-errors || return 1
  ts=$(aws elbv2 describe-trust-stores --region $X --names cdkpf-xregion \
    --query 'TrustStores[0].TrustStoreArn' --output text 2>/dev/null) ||
    ts=$(aws elbv2 create-trust-store --region $X --name cdkpf-xregion --ca-certificates-bundle-s3-bucket "$XB" \
      --ca-certificates-bundle-s3-key ca.pem --query 'TrustStores[0].TrustStoreArn' --output text) || return 1
  case "$ts" in arn:*) put /cdkpf/fixtures/xregion/truststore "$ts" ;; *) return 1 ;; esac
  xc=$(aws acm list-certificates --region $X --includes keyTypes=RSA_2048 \
    --query "CertificateSummaryList[?DomainName=='cdkpf-xregion.invalid'].CertificateArn | [0]" --output text) || return 1
  if [ "$xc" = None ]; then
    k=$(mktemp -d)
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=cdkpf-xregion.invalid \
      -keyout "$k/key.pem" -out "$k/cert.pem" 2>/dev/null &&
      xc=$(aws acm import-certificate --region $X --certificate "fileb://$k/cert.pem" \
        --private-key "fileb://$k/key.pem" --query CertificateArn --output text)
    rm -rf "$k"
  fi
  case "$xc" in arn:*) put /cdkpf/fixtures/xregion/acm "$xc" ;; *) return 1 ;; esac
}
xregion || echo "!! xregion: could not set up the ap-northeast-1 certificate or trust store in $A — the cross-Region elbv2 fixtures will be INCONCLUSIVE"

# 既定 VPC: bench の既定 VPC を直書きしたフィクスチャは、verify-rule.sh がここの ID に読み替える
[ "$(aws ec2 describe-vpcs --region $R --filters Name=is-default,Values=true \
    --query 'Vpcs[0].VpcId' --output text)" != None ] ||
  aws ec2 create-default-vpc --region $R >/dev/null
# bench の既定 VPC には Amazon の IPv6 CIDR が付いていて、use1-az2 の既定サブネット（bench の subnet-2e0a500f）にも
# IPv6 がある。dualstack の LB を建てる elbv2 の fail（8 本）はそのサブネットに建つので、ほかのアカウントでも同じにする。
# 無いと制約より先に "You must specify subnets with an associated IPv6 CIDR block" で倒れる（2026-09-29 の月次で 2 本）
ipv6() {
  local vpc v6 sub has i q='Vpcs[0].Ipv6CidrBlockAssociationSet[?Ipv6CidrBlockState.State==`associated`].Ipv6CidrBlock | [0]'
  vpc=$(aws ec2 describe-vpcs --region $R --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text) || return 1
  v6=$(aws ec2 describe-vpcs --region $R --vpc-ids "$vpc" --query "$q" --output text) || return 1
  if [ "$v6" = None ]; then
    aws ec2 associate-vpc-cidr-block --region $R --vpc-id "$vpc" --amazon-provided-ipv6-cidr-block >/dev/null || return 1
    for i in 1 2 3 4 5 6 7 8 9 10; do # 割り当ては数秒かかる
      sleep 3
      v6=$(aws ec2 describe-vpcs --region $R --vpc-ids "$vpc" --query "$q" --output text) || return 1
      [ "$v6" != None ] && break
    done
    [ "$v6" != None ] || return 1
  fi
  read -r sub has <<<"$(aws ec2 describe-subnets --region $R --filters Name=vpc-id,Values="$vpc" \
    Name=availability-zone-id,Values=use1-az2 Name=default-for-az,Values=true \
    --query 'Subnets[0].[SubnetId, Ipv6CidrBlockAssociationSet[0].Ipv6CidrBlock]' --output text)"
  case "$sub" in subnet-*) ;; *) return 1 ;; esac
  [ "$has" != None ] && return 0
  aws ec2 associate-subnet-cidr-block --region $R --subnet-id "$sub" --ipv6-cidr-block \
    "$(python3 -c 'import ipaddress, sys; print(next(ipaddress.ip_network(sys.argv[1]).subnets(new_prefix=64)))' "$v6")" >/dev/null
}
ipv6 || echo "!! ipv6: could not give the default subnet in use1-az2 an IPv6 CIDR in $A — the dualstack elbv2 fixtures will be INCONCLUSIVE"

# CodeCommit は新規の顧客を締め出していて、アカウントによっては作れない。スタックに入れると
# それだけで全部が巻き戻るので外に置き、落ちても先へ進む
aws codecommit get-repository --repository-name cdkpf-probe --region $R >/dev/null 2>&1 ||
  aws codecommit create-repository --repository-name cdkpf-probe --region $R >/dev/null ||
  echo "!! codecommit: cannot create cdkpf-probe in $A — the fixtures that clone it will be INCONCLUSIVE"

# ECR のイメージ: PackageType: Image の関数は作成時にイメージを実際に引くので、自アカウントの
# プライベート ECR に実物が要る（public.ecr.aws を直接指すのは pf-lambda-image-uri-private-ecr の違反そのもの）
if ! aws ecr describe-images --repository-name cdkpf-bench-image --image-ids imageTag=py313 \
     --region $R >/dev/null 2>&1; then
  I="$A.dkr.ecr.$R.amazonaws.com/cdkpf-bench-image:py313"
  aws ecr get-login-password --region $R | docker login --username AWS --password-stdin "${I%%/*}"
  docker pull --platform linux/amd64 public.ecr.aws/lambda/python:3.13
  docker tag public.ecr.aws/lambda/python:3.13 "$I"
  docker push "$I"
fi
