/**
 * omission ラチェット（scripts/omission-sweep.ts の重い検査）のシャード表。
 *
 * 全ルールを 1 テストで回すと jest 全体の最長ポールになる（CI 約424s ≒ 評価約2.6万回）ため、
 * サービス単位で 4 つに割り、CI では専用ジョブ（.projenrc.ts の omission ジョブ）が matrix で
 * 並列に回す。build の jest からは testPathIgnorePatterns で外してある。
 * 割り当ては変異体数（≒評価回数）で均等化してある（各シャード約6,580回、2026-12-10 実測）。
 * サービスを足したら、どこか 1 つのシャードに入れること。test/structure.test.ts が
 * 「全サービスがちょうど 1 回ずつ現れる」ことと「CI の matrix が全シャードを回す」ことを検査する。
 *
 * あわせて事前フィルタ（案C）のシャドー検査（scripts/omission-prefilter.ts）を回す:
 * 評価は全件実行した上で「スキーマ必須プロパティの省略で棄却される」という静的予測と
 * 実際の棄却結果を突き合わせ、集計をジョブサマリと omission-shadow-shard<N>.json
 * （CI がアーティファクトに上げる）に出す。予測で評価をスキップすることはしない。
 */
import * as fs from 'fs';
import { newShadowTally, shadowSummary } from '../scripts/omission-prefilter';
import { omissionProblemsForServices } from '../scripts/omission-sweep';

export const OMISSION_SHARD_SERVICES: readonly (readonly string[])[] = [
  ['elbv2', 'lambda', 'autoscaling', 'firehose', 'wafv2', 'mediaconvert', 'elasticbeanstalk', 'events', 'apigatewayv2', 'iot', 'synthetics', 'sns', 'cloudtrail', 'xray', 'docdb', 'efs', 'route53profiles', 'neptune', 'cloudformation', 'transfer', 'transcribe', 'tags', 'chime'],
  ['batch', 'bedrock', 'msk', 'eks', 'cognito', 'glue', 'rds', 'ec2', 'codedeploy', 'backup', 'aoss', 'aps', 'config', 'kinesisanalytics', 'athena', 'redshiftserverless', 'docdbelastic', 'kms', 'globalaccelerator', 'acm', 'fsx', 'mediaconnect'],
  ['ecs', 'cloudfront', 'dynamodb', 'vpclattice', 'cloudwatch', 'codebuild', 'networkfirewall', 'apigateway', 'route53resolver', 'servicediscovery', 'redshift', 'scheduler', 'ses', 'kinesis', 'codecommit', 'memorydb', 'sqs', 'secretsmanager', 'neptunegraph', 'eventschemas', 'codestarnotifications', 'storagegateway'],
  ['route53', 'opensearch', 'bedrock-agentcore', 's3', 'appsync', 'iam', 'applicationautoscaling', 'codepipeline', 'verifiedpermissions', 'cassandra', 'logs', 'elasticache', 'ssm', 'stepfunctions', 'directoryservice', 'ecr', 'grafana', 'pipes', 'mediatailor', 'budgets', 'bcm', 'dms'],
];

/** シャード 1 本分のラチェット。自分のサービス分の主張・宣言・ベースラインだけを突き合わせる。 */
export function describeOmissionShard(shard: number): void {
  test(`no rule claims that omitting a property fails the deploy without evidence (shard ${shard + 1}/${OMISSION_SHARD_SERVICES.length})`, () => {
    const shadow = newShadowTally();
    let problems: string[];
    try {
      problems = omissionProblemsForServices([...OMISSION_SHARD_SERVICES[shard]], shadow);
    } finally {
      // ラチェットが落ちてもシャドー集計は残す（不一致の実測が有効化判断の材料になるため）
      const label = `shard ${shard + 1}/${OMISSION_SHARD_SERVICES.length}`;
      console.log(shadowSummary(shadow, label));
      fs.writeFileSync(`omission-shadow-shard${shard + 1}.json`, JSON.stringify({ shard: shard + 1, ...shadow }, null, 2));
      if (process.env.GITHUB_STEP_SUMMARY) {
        fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${shadowSummary(shadow, label)}\n`);
      }
    }
    expect(problems).toEqual([]);
  }, 30 * 60 * 1000);
}
