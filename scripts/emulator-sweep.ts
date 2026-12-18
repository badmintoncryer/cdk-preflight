/**
 * AWS Emulator を一次スクリーニングに使った変異 sweep（誤検知・検知漏れの「疑い」を出す。報告のみ、exit は常に 0）。
 *
 * テンプレートを CloudFormation でデプロイするのではなく（エミュレータの CloudFormation は忠実度が低く、
 * 通ったことが証拠にならない）、対象プロパティをサービス API の入力に写して直接叩く（S3 ライフサイクルなら
 * PutBucketLifecycleConfiguration）。エミュレータは真実ではない: preflight との不一致はすべて「疑い」で、
 * 確定は本物の AWS（bench/verify-rule.sh、monthly-verify）でしか行わない。
 *
 *   qualify  ルールごとのオラクル資格。そのルール自身の fail テンプレートが正しく拒否され
 *            （gold = エラーコード + meta.yaml#repro.expect の文面が一致 / silver = コードだけ）、
 *            pass テンプレートが受理されて Get の往復が一致したルールだけが qualified。
 *            fail が受理されたら「エミュレータがその検証に盲目」として外すだけで、誤検知とは言わない。
 *            結果をコミット済みの bench/emulator-qualification.jsonl と突き合わせて差分を出す。
 *   mutate   qualified なルールの pass テンプレートから 1 側面ずつ変えた変異体を作る（API 入力の形で重複排除）。
 *   sweep    各変異体をパック全体（そのリソースタイプに効く全ルール）+ 同梱エンジンの組み込みルールと
 *            エミュレータの両方に掛ける。どれかのルールが鳴るか、エンジンが ERROR/FATAL を出せば「捕捉」。
 *   finish   疑い（捕捉なしで拒否 = 検知漏れの疑い / ルールが鳴ったのに受理 = 誤検知の疑い）を最小化し、
 *            既知の API と CloudFormation の差（ファミリーの knownGaps）に当たるものは known-gap に回す。
 *   all      上の 4 つを順に（既定）
 *
 * 出力: bench/out/emulator-{qualification,mutants,sweep,suspects}.jsonl
 *
 * ---- エミュレータ（版を固定する） ----
 * 資格判定はエミュレータの版ごとの事実なので、版は EMULATOR_VERSION に固定し、起動中の版が違えば警告する
 * （`aws-emulator -v` で読む。CDKPF_EMULATOR_BIN でバイナリを指定できる）。
 *   入れる:  curl -fLO https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/aws-emulator_1.0.1111-1_amd64.deb
 *            sudo apt-get install ./aws-emulator_1.0.1111-1_amd64.deb
 *            （展開後 約 1.3GB。/tmp が小さい tmpfs なら `dpkg-deb -x <deb> <広いディスク上のdir>` で展開して
 *             <dir>/opt/aws-emulator/bin/aws-emulator を直接起動してもよい）
 *   起動:    EMULATOR_TELEMETRY=off nohup aws-emulator > /tmp/emu.log 2>&1 &
 *            -> https://127.0.0.1:9297。資格情報 ~/.aws/emulator/9297/emulator_credentials、CA は同じ場所の ca.pem。
 *            状態はメモリ上だけ（再起動で消えてよい）。
 *   実行:    npx projen emulator-sweep [qualify|mutate|sweep|finish|all] [--port 9297] [--family s3-lifecycle,s3-replication]
 *            [--write-qualification]
 *            --family で回すファミリーを絞れる（既定は FAMILIES 全部）。--write-qualification は回したファミリーの行だけを
 *            書き換え、ほかのファミリーの行はコミット済みのまま残す。
 *            CDKPF_EMULATOR_OUT=<dir> で出力先（既定 bench/out）を変えられる。変異体の多いファミリーは emulator-mutants.jsonl を
 *            ルールごとに分けて複数の dir に置き、qualification と一緒に sweep を並べて回せる（同じエミュレータでよい）。
 *
 * 接続先・資格情報・CA はこのスクリプトが ~/.aws/emulator/<port>/ から明示的に読む。シェルの
 * AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_CA_BUNDLE / HTTPS_PROXY は使わない。送信直前に宛先が
 * 127.0.0.1 であることを確かめる middleware も入れてあり、本物の AWS には 1 リクエストも出ない。
 *
 * ---- 版を上げるとき（再資格判定） ----
 *   1. 新しい版を入れて起動し、EMULATOR_VERSION を書き換える。
 *   2. `emulator-sweep qualify` を回し、出力される差分（コミット済み bench/emulator-qualification.jsonl との比較）を読む。
 *      gold -> silver / not-qualified への後退、エラーコードや文面の変化は、そのルールの sweep 結果の意味を変える。
 *   3. 差分に納得したら `emulator-sweep qualify --write-qualification` でコミット済みファイルを更新し、PR に差分を載せる。
 *   4. その後で初めて `emulator-sweep mutate`、`sweep`、`finish`（または `all`）を回す。
 *
 * ---- ファミリーを足すとき ----
 * scripts/emulator/<name>.ts に ApiFamily（scripts/emulator/family.ts）を実装して FAMILIES に足す。
 * マッパーは未知のフィールドを MapperError にすること（黙って捨てない）。そのマッパーの単体テストを test/ に置く。
 */
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as https from 'https';
import * as os from 'os';
import * as path from 'path';
// scripts/ は開発時だけ走る（yaml は devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import * as YAML from 'yaml';
import { specializeTemplate } from '../src/private/conditions';
import {
  deployEnvironmentModule, engineVersion, isSuperseded, loadEngine, mergeRuleModules, prune, validateTemplate,
} from '../src/private/enforce';
import { BUNDLED_LIBS, BUNDLED_RULES } from '../src/rules.generated';
import { cloudwatchAlarm } from './emulator/cloudwatch-alarm';
import { cognitoUserPool } from './emulator/cognito-userpool';
import { cognitoUserPoolClient } from './emulator/cognito-userpoolclient';
import { ApiFamily, diffPaths, EmulatorConnection, EmulatorOutcome, MapperError } from './emulator/family';
import { dynamodbTable } from './emulator/dynamodb-table';
import { ecrRepository } from './emulator/ecr-repository';
import { eventsRule } from './emulator/events-rule';
import { kinesisStream } from './emulator/kinesis-stream';
import { lambdaFunction } from './emulator/lambda-function';
import { kmsKey } from './emulator/kms-key';
import { logs } from './emulator/logs';
import { route53HealthCheck } from './emulator/route53-healthcheck';
import { route53RecordSet } from './emulator/route53-recordset';
import { s3Lifecycle } from './emulator/s3-lifecycle';
import { s3Notification } from './emulator/s3-notification';
import { s3Replication } from './emulator/s3-replication';
import { s3Website } from './emulator/s3-website';
import { sqsQueue } from './emulator/sqs-queue';
import { snsTopic } from './emulator/sns-topic';

/** 資格判定をコミットした版。起動中の版が違えば警告する。 */
export const EMULATOR_VERSION = '1.0.1111';
import { ssmDocument } from './emulator/ssm-document';
import { secretsmanagerSecret } from './emulator/secretsmanager-secret';
import { ssmParameter } from './emulator/ssm-parameter';
import { sfnStateMachine } from './emulator/sfn-statemachine';
import { ec2SecurityGroup } from './emulator/ec2-securitygroup';
import { ec2Family } from './emulator/ec2';
import { firehoseDeliveryStream } from './emulator/firehose-deliverystream';
import { apigatewayRestApi } from './emulator/apigateway-restapi';
import { apigatewayv2Api } from './emulator/apigatewayv2-api';
import { iamRole } from './emulator/iam-role';
import { ecsTaskDefinition } from './emulator/ecs-taskdefinition';
import { elbv2 } from './emulator/elbv2';
import { appsync } from './emulator/appsync';
import { batch } from './emulator/batch';
import { autoscaling } from './emulator/autoscaling';
import { cloudfront } from './emulator/cloudfront';
import { rds } from './emulator/rds';
import { codebuild } from './emulator/codebuild';
import { eks } from './emulator/eks';
import { opensearchDomain } from './emulator/opensearch-domain';
import { vpclattice } from './emulator/vpclattice';
import { glue } from './emulator/glue';
import { elasticache } from './emulator/elasticache';
import { efs } from './emulator/efs';
import { msk } from './emulator/msk';
import { networkfirewall } from './emulator/networkfirewall';
import { servicediscovery } from './emulator/servicediscovery';
import { route53resolver } from './emulator/route53resolver';
import { verifiedpermissions } from './emulator/verifiedpermissions';
import { applicationautoscaling } from './emulator/applicationautoscaling';
import { backup } from './emulator/backup';
import { bedrock } from './emulator/bedrock';
import { wafv2 } from './emulator/wafv2';
import { mediaconvert } from './emulator/mediaconvert';
import { bedrockagentcore } from './emulator/bedrockagentcore';
import { codepipeline } from './emulator/codepipeline';
import { codedeploy } from './emulator/codedeploy';
import { iotFamily } from './emulator/iot';
import { elasticbeanstalk } from './emulator/elasticbeanstalk';
import { cloudwatchMisc } from './emulator/cloudwatch-misc';
import { aoss } from './emulator/aoss';
import { redshift } from './emulator/redshift';
import { cassandra } from './emulator/cassandra';
import { cloudtrail } from './emulator/cloudtrail';
import { kinesisanalytics } from './emulator/kinesisanalytics';
import { aps } from './emulator/aps';
import { ses } from './emulator/ses';
import { config } from './emulator/config';
import { synthetics } from './emulator/synthetics';
import { docdb } from './emulator/docdb';
import { neptune } from './emulator/neptune';
import { athena } from './emulator/athena';
import { memorydb } from './emulator/memorydb';
import { xray } from './emulator/xray';
import { pipes } from './emulator/pipes';
import { globalaccelerator } from './emulator/globalaccelerator';
import { grafana } from './emulator/grafana';
import { route53profiles } from './emulator/route53profiles';
import { docdbelastic } from './emulator/docdbelastic';
import { transfer } from './emulator/transfer';
import { mediatailor } from './emulator/mediatailor';
import { directoryservice } from './emulator/directoryservice';
import { eventschemas } from './emulator/eventschemas';
import { neptunegraph } from './emulator/neptunegraph';
import { codestarnotifications } from './emulator/codestarnotifications';
import { budgets } from './emulator/budgets';
import { acmFamily } from './emulator/acm';
import { transcribe } from './emulator/transcribe';
import { dms } from './emulator/dms';
import { bcm } from './emulator/bcm';
const FAMILIES: ApiFamily[] = [s3Lifecycle, s3Replication, s3Notification, s3Website, cloudwatchAlarm, dynamodbTable, route53HealthCheck, cognitoUserPool, sqsQueue, eventsRule, route53RecordSet, cognitoUserPoolClient, snsTopic, logs, ssmParameter, ssmDocument, kmsKey, sfnStateMachine, ecrRepository, secretsmanagerSecret, kinesisStream, lambdaFunction, ec2SecurityGroup, firehoseDeliveryStream, apigatewayv2Api, iamRole, ecsTaskDefinition, elbv2, apigatewayRestApi, appsync, batch, autoscaling, cloudfront, rds, codebuild, eks, opensearchDomain, vpclattice, glue, elasticache, efs, ec2Family, msk, networkfirewall, servicediscovery, route53resolver, verifiedpermissions, applicationautoscaling, backup, bedrock, wafv2, mediaconvert, bedrockagentcore, codepipeline, codedeploy, iotFamily, elasticbeanstalk, cloudwatchMisc, aoss, redshift, cassandra, cloudtrail, kinesisanalytics, aps, ses, config, synthetics, docdb, neptune, athena, memorydb, xray, pipes, globalaccelerator, grafana, route53profiles, docdbelastic, transfer, mediatailor, directoryservice, eventschemas, neptunegraph, codestarnotifications, budgets, acmFamily, transcribe, dms, bcm];
/** この実行で回すファミリー（--family <name>[,<name>] で絞る。既定は全部）。 */
let ACTIVE: ApiFamily[] = FAMILIES;

const ROOT = path.join(__dirname, '..');
/** 出力先。CDKPF_EMULATOR_OUT で変えられる（変異体を分けて複数のプロセスで並べて sweep するとき）。 */
const OUT = process.env.CDKPF_EMULATOR_OUT ?? path.join(ROOT, 'bench', 'out');
const COMMITTED_QUALIFICATION = path.join(ROOT, 'bench', 'emulator-qualification.jsonl');
const out = (name: string) => path.join(OUT, `emulator-${name}.jsonl`);
const REGION = 'us-east-1';
const ACCOUNT = '123456789012';
const MUTANT_CAP = 200;
const MINIMIZE_ROUNDS = 5;

// ---------------------------------------------------------------- io

const readJsonl = (file: string): any[] => fs.readFileSync(file, 'utf8').split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l));
function writeJsonl(file: string, rows: unknown[]): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, rows.map((r) => JSON.stringify(r)).join('\n') + (rows.length ? '\n' : ''));
}
const ruleDir = (id: string) => {
  const r = BUNDLED_RULES.find((x) => x.id === id);
  if (!r) throw new Error(`unknown rule ${id}`);
  return path.join(ROOT, 'rules', r.service, id);
};
const readTemplate = (id: string, kind: 'pass' | 'fail') => JSON.parse(fs.readFileSync(path.join(ruleDir(id), 'templates', `${kind}.template.json`), 'utf8'));
const familyOf = (id: string) => FAMILIES.find((f) => f.selectRules([id]).length > 0);

// ---------------------------------------------------------------- emulator connection

function iniValue(text: string, key: string): string | undefined {
  // [default] セクションの key = value（エミュレータが書くファイルはこの 1 セクションだけ）
  return new RegExp(`^\\s*${key}\\s*=\\s*(\\S+)\\s*$`, 'm').exec(text)?.[1];
}

function connection(port: number): EmulatorConnection | string {
  const dir = path.join(os.homedir(), '.aws', 'emulator', String(port));
  const credFile = path.join(dir, 'emulator_credentials');
  const caFile = path.join(dir, 'ca.pem');
  if (!fs.existsSync(credFile) || !fs.existsSync(caFile)) return `no ${credFile} / ${caFile}: is the emulator running on port ${port}?`;
  const text = fs.readFileSync(credFile, 'utf8');
  const accessKeyId = iniValue(text, 'aws_access_key_id');
  const secretAccessKey = iniValue(text, 'aws_secret_access_key');
  if (!accessKeyId || !secretAccessKey) return `${credFile} has no aws_access_key_id / aws_secret_access_key`;
  return { endpoint: `https://127.0.0.1:${port}`, region: REGION, credentials: { accessKeyId, secretAccessKey }, ca: fs.readFileSync(caFile) };
}

function health(conn: EmulatorConnection): Promise<boolean> {
  return new Promise((resolve) => {
    // https.Agent を明示 = HTTPS_PROXY を通らない
    const req = https.get(`${conn.endpoint}/__admin/health`, { agent: new https.Agent({ ca: conn.ca }), timeout: 5000 }, (res) => {
      res.resume();
      resolve(res.statusCode === 200);
    });
    req.on('error', () => resolve(false));
    req.on('timeout', () => { req.destroy(); resolve(false); });
  });
}

/** `aws-emulator -v` の Version 行。読めなければ undefined（警告して続ける）。 */
function runningVersion(): string | undefined {
  try {
    const text = execFileSync(process.env.CDKPF_EMULATOR_BIN ?? 'aws-emulator', ['-v'], { encoding: 'utf8', timeout: 20_000, stdio: ['ignore', 'pipe', 'pipe'] });
    return /Version:\s*(\S+)/.exec(text)?.[1];
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------- preflight (whole pack + built-in engine rules)

interface PfVerdict {
  /** 鳴った自前ルールの id。 */
  readonly fired: string[];
  /** 同梱エンジンの組み込み ERROR/FATAL（自前ルールが無くても deploy 前に止まる）。 */
  readonly blockers: { ruleId: string; severity: string; message: string }[];
  readonly messages: Record<string, string>;
  readonly error?: string;
}

class Preflight {
  private readonly engine = loadEngine();
  private readonly modules: { name: string; content: string }[];
  private readonly tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cdkpf-emulator-'));
  private inst: any;
  private uses = 0;
  readonly ruleCount: number;
  readonly version = engineVersion();

  constructor(resourceTypes: readonly string[]) {
    if (!this.engine) throw new Error('could not resolve @aws/cloudformation-validate');
    // enforce と同じ集合: 今のエンジンが覆う retired ルールは外し、テンプレートのリソースタイプで刈り込む
    const rules = prune(BUNDLED_RULES.filter((r) => !isSuperseded(r, this.version)), new Set(resourceTypes));
    this.ruleCount = rules.length;
    this.modules = [
      ...BUNDLED_LIBS.map((l) => ({ name: l.name, content: l.rego })),
      ...mergeRuleModules(rules),
      deployEnvironmentModule(REGION, ACCOUNT),
    ];
  }

  private reset(): void {
    this.inst?.free?.();
    this.inst = new this.engine.RegoEngine({ customRules: this.modules });
    this.uses = 0;
  }

  evaluate(template: unknown): PfVerdict {
    // WASM のメモリ対策で 500 枚ごとに、トラップしたら即座に作り直す（AGENTS.md「A WASM trap poisons the engine」）
    if (!this.inst || this.uses >= 500) this.reset();
    this.uses++;
    const file = path.join(this.tmp, 't.json');
    try {
      fs.writeFileSync(file, JSON.stringify(specializeTemplate(template) ?? template));
      const ds: any[] = validateTemplate(this.inst, new this.engine.TemplateFile(file), {
        pseudoParameterOverrides: { accountId: ACCOUNT, region: REGION },
      }).diagnostics ?? [];
      const custom = ds.filter((d) => d.source === 'CUSTOM');
      const messages: Record<string, string> = {};
      for (const d of custom) messages[d.ruleId] ??= String(d.message ?? '').replace(/\s+/g, ' ');
      return {
        fired: [...new Set(custom.map((d) => String(d.ruleId)))].sort(),
        blockers: ds.filter((d) => d.source !== 'CUSTOM' && (d.severity === 'ERROR' || d.severity === 'FATAL'))
          .map((d) => ({ ruleId: String(d.ruleId), severity: String(d.severity), message: String(d.message ?? '') })),
        messages,
      };
    } catch (e) {
      this.reset();
      return { fired: [], blockers: [], messages: {}, error: String(e).replace(/\s+/g, ' ').slice(0, 300) };
    }
  }

  close(): void {
    this.inst?.free?.();
    fs.rmSync(this.tmp, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------- qualify

interface Qualification {
  ruleId: string;
  family: string;
  emulatorVersion: string;
  resourceType: string;
  expect: string;
  /** out-of-scope = ファミリーの notApplicable（API 1 回では測れない形のルール。エミュレータは呼ばない）。 */
  qualification: 'gold' | 'silver' | 'not-qualified' | 'inconclusive' | 'out-of-scope';
  reason: string;
  failProbe?: EmulatorOutcome;
  passProbe?: EmulatorOutcome;
}

function judge(fam: ApiFamily, ruleId: string, fail: EmulatorOutcome, pass: EmulatorOutcome, expect: string): Pick<Qualification, 'qualification' | 'reason'> {
  if (fail.outcome === 'inconclusive' || pass.outcome === 'inconclusive') {
    return { qualification: 'inconclusive', reason: `fail=${fail.stage ?? fail.outcome} pass=${pass.stage ?? pass.outcome}: ${fail.errorCode ?? ''} ${pass.errorCode ?? ''}`.trim() };
  }
  if (fail.outcome === 'accepted') {
    return { qualification: 'not-qualified', reason: fam.translationLoss[ruleId] ?? 'emulator accepted the fail probe (blind to this validation)' };
  }
  if (pass.outcome === 'rejected') {
    return { qualification: 'inconclusive', reason: `pass probe rejected: ${pass.errorCode} ${(pass.errorMessage ?? '').slice(0, 120)}` };
  }
  if (pass.roundTripMismatches?.length) {
    return { qualification: 'inconclusive', reason: `round-trip mismatch: ${pass.roundTripMismatches.slice(0, 4).join('; ')}` };
  }
  const msg = fail.errorMessage ?? '';
  if (expect && msg.includes(expect.slice(0, 40))) return { qualification: 'gold', reason: `fail rejected (${fail.errorCode}), message contains expect` };
  return { qualification: 'silver', reason: `fail rejected (${fail.errorCode}) but message differs from expect: ${msg.slice(0, 120)}` };
}

async function qualify(conn: EmulatorConnection, version: string): Promise<Qualification[]> {
  const rows: Qualification[] = [];
  for (const fam of ACTIVE) {
    for (const ruleId of fam.selectRules(BUNDLED_RULES.map((r) => r.id))) {
      const meta = YAML.parse(fs.readFileSync(path.join(ruleDir(ruleId), 'meta.yaml'), 'utf8'));
      const failTpl = readTemplate(ruleId, 'fail');
      const passTpl = readTemplate(ruleId, 'pass');
      const base = {
        ruleId,
        family: fam.name,
        emulatorVersion: version,
        resourceType: String(meta.resourceTypes?.[0] ?? ''),
        expect: String(meta.repro?.expect ?? ''),
      };
      let row: Qualification;
      const mapperError = (t: unknown) => {
        try {
          fam.toApiInput(t);
          return undefined;
        } catch (e) {
          return (e as Error).message;
        }
      };
      const notApplicable = fam.notApplicable?.[ruleId];
      const mapErr = notApplicable ? undefined : mapperError(failTpl) ?? mapperError(passTpl);
      if (notApplicable) {
        row = { ...base, qualification: 'out-of-scope', reason: `not applicable: ${notApplicable}` };
      } else if (mapErr) {
        row = { ...base, qualification: 'inconclusive', reason: `mapper error: ${mapErr}` };
      } else {
        const fail = await fam.call(conn, failTpl);
        const pass = await fam.call(conn, passTpl);
        // fail プローブの往復は判定に使わない（受理された時点で not-qualified）
        const failProbe = { ...fail, roundTripMismatches: undefined };
        row = { ...base, ...judge(fam, ruleId, fail, pass, base.expect), failProbe, passProbe: pass };
      }
      rows.push(row);
      console.log(`${row.qualification.padStart(14)}  ${ruleId}: ${row.reason.slice(0, 110)}`);
    }
  }
  return rows;
}

/** コミット済みの資格判定との差分（判定・エラーコード・文面）。 */
function qualificationDiff(now: Qualification[], committedFile: string): string[] {
  if (!fs.existsSync(committedFile)) return [`no committed ${path.relative(ROOT, committedFile)} yet`];
  const key = (q: Qualification) => JSON.stringify([
    q.qualification, q.failProbe?.outcome, q.failProbe?.errorCode, q.failProbe?.errorMessage, q.passProbe?.outcome,
  ]);
  const active = new Set(ACTIVE.map((f) => f.name));
  const before = new Map<string, Qualification>(readJsonl(committedFile).filter((q) => active.has(q.family)).map((q) => [q.ruleId, q]));
  const lines: string[] = [];
  for (const q of now) {
    const b = before.get(q.ruleId);
    if (!b) {lines.push(`new      ${q.ruleId}: ${q.qualification}`);} else if (key(b) !== key(q)) {
      lines.push(`changed  ${q.ruleId}: ${b.qualification} (${b.failProbe?.errorCode ?? '-'} ${b.failProbe?.errorMessage ?? ''}) `
        + `[${b.emulatorVersion}] -> ${q.qualification} (${q.failProbe?.errorCode ?? '-'} ${q.failProbe?.errorMessage ?? ''}) [${q.emulatorVersion}]`);
    }
    before.delete(q.ruleId);
  }
  for (const id of before.keys()) lines.push(`gone     ${id}`);
  return lines;
}

// ---------------------------------------------------------------- mutate

interface MutantRow { id: string; ruleId: string; family: string; kind: string; template: any; apiInput: unknown }

function mutate(qualified: string[]): MutantRow[] {
  const rows: MutantRow[] = [];
  for (const ruleId of qualified) {
    const fam = familyOf(ruleId)!;
    const seen = new Set<string>();
    let kept: { kind: string; template: any; apiInput: unknown }[] = [];
    let mapperErrors = 0;
    for (const [kind, template] of fam.mutants(ruleId, readTemplate(ruleId, 'pass'), readTemplate(ruleId, 'fail'))) {
      let apiInput: unknown;
      try {
        apiInput = fam.canonical(fam.toApiInput(template));
      } catch (e) {
        if (!(e instanceof MapperError)) throw e;
        mapperErrors++;
        continue;
      }
      const k = JSON.stringify(apiInput);
      if (seen.has(k)) continue;
      seen.add(k);
      kept.push({ kind, template, apiInput });
    }
    if (kept.length > MUTANT_CAP) { // 対照（base-*）を残し、残りは kind ごとに順番に拾う
      const trimmed = kept.filter((m) => m.kind.startsWith('base-'));
      const pools = [...groupBy(kept.filter((m) => !m.kind.startsWith('base-')), (m) => m.kind).values()];
      while (trimmed.length < MUTANT_CAP && pools.some((p) => p.length)) {
        for (const p of pools) if (p.length && trimmed.length < MUTANT_CAP) trimmed.push(p.shift()!);
      }
      kept = trimmed;
    }
    kept.forEach((m, i) => rows.push({ id: `${ruleId}#${i}`, ruleId, family: fam.name, ...m }));
    console.log(`${ruleId}: ${kept.length} mutants (mapper errors skipped: ${mapperErrors})`);
  }
  return rows;
}

// ---------------------------------------------------------------- sweep

type Verdict = 'agree-true-positive' | 'agree-true-negative' | 'suspect-false-positive' | 'suspect-false-negative'
  | 'known-gap' | 'engine-blocks-accepted' | 'inconclusive';

/** 対象ルール単体の 2x2（試作と同じ。パック全体で見ると過大に出るので参考値）。 */
function targetVerdict(fired: boolean, emu: EmulatorOutcome): Verdict {
  if (emu.outcome === 'inconclusive') return 'inconclusive';
  if (fired) return emu.outcome === 'rejected' ? 'agree-true-positive' : 'suspect-false-positive';
  return emu.outcome === 'accepted' ? 'agree-true-negative' : 'suspect-false-negative';
}

/** パック全体 + 組み込みエンジンで見た判定。これが疑いの本体。 */
function packVerdict(fam: ApiFamily, pf: PfVerdict, emu: EmulatorOutcome, apiInput: unknown): { verdict: Verdict; knownGap?: string } {
  if (emu.outcome === 'inconclusive') return { verdict: 'inconclusive' };
  const caught = pf.fired.length > 0 || pf.blockers.length > 0;
  if (emu.outcome === 'rejected') {
    if (caught) return { verdict: 'agree-true-positive' };
    const gap = fam.knownGaps.find((g) => g.matches(apiInput, emu));
    return gap ? { verdict: 'known-gap', knownGap: gap.id } : { verdict: 'suspect-false-negative' };
  }
  if (pf.fired.length > 0) return { verdict: 'suspect-false-positive' };
  // 組み込みだけが止めて、エミュレータは受理: 自前ルールの誤検知ではない（エンジンへの報告候補）
  return { verdict: caught ? 'engine-blocks-accepted' : 'agree-true-negative' };
}

async function emulate(fam: ApiFamily, conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  const emu = await fam.call(conn, template);
  if (emu.outcome === 'accepted' && emu.roundTripMismatches?.length) return { outcome: 'inconclusive', stage: 'round-trip', roundTripMismatches: emu.roundTripMismatches };
  return { ...emu, roundTripMismatches: undefined };
}

function errorMatchesBase(qual: Map<string, Qualification>, ruleId: string, emu: EmulatorOutcome): boolean | null {
  if (emu.outcome !== 'rejected') return null;
  const q = qual.get(ruleId);
  const b = q?.failProbe;
  if (!q || !b || emu.errorCode !== b.errorCode) return false;
  const msg = emu.errorMessage ?? '';
  const bmsg = b.errorMessage ?? '';
  return msg === bmsg || (!!q.expect && msg.includes(q.expect.slice(0, 40))) || (!!msg && bmsg.includes(msg.slice(0, 40)));
}

async function sweep(conn: EmulatorConnection, pf: Preflight, mutants: MutantRow[], qual: Map<string, Qualification>): Promise<any[]> {
  const results: any[] = [];
  for (const [i, m] of mutants.entries()) {
    const fam = familyOf(m.ruleId)!;
    const v = pf.evaluate(m.template);
    const emu: EmulatorOutcome = v.error ? { outcome: 'inconclusive', stage: 'engine-error', errorMessage: v.error } : await emulate(fam, conn, m.template);
    const pack = packVerdict(fam, v, emu, m.apiInput);
    results.push({
      id: m.id,
      ruleId: m.ruleId,
      family: m.family,
      kind: m.kind,
      template: m.template,
      apiInput: m.apiInput,
      preflight: {
        targetFired: v.fired.includes(m.ruleId),
        message: v.messages[m.ruleId] ?? '',
        fired: v.fired,
        engineBlockers: v.blockers,
        ...(v.error ? { error: v.error } : {}),
      },
      emulator: emu,
      classification: targetVerdict(v.fired.includes(m.ruleId), emu),
      packClassification: pack.verdict,
      ...(pack.knownGap ? { knownGap: pack.knownGap } : {}),
      errorMatchesBaseFail: errorMatchesBase(qual, m.ruleId, emu),
    });
    if ((i + 1) % 100 === 0) console.log(`  ${i + 1}/${mutants.length}`);
  }
  return results;
}

// ---------------------------------------------------------------- finish

/**
 * 貪欲な最小化。保存条件は分類ではなく「同じ疑いのまま」: 拒否ならエラーコード + 文面が同一で、なお誰も捕捉しない。
 * 分類だけを条件にすると、別の検証の拒否に化ける drift が起きる（試作で実測: Abort を消すと「アクション無し」の拒否になった）。
 */
async function minimize(conn: EmulatorConnection, pf: Preflight, r: any): Promise<{ template: any; steps: string[] }> {
  const fam = familyOf(r.ruleId)!;
  let current = r.template;
  const steps: string[] = [];
  const same = (v: PfVerdict, emu: EmulatorOutcome, apiInput: unknown) => {
    const p = packVerdict(fam, v, emu, apiInput).verdict;
    if (p !== r.packClassification) return false;
    if (p === 'suspect-false-positive') return v.fired.some((id) => r.preflight.fired.includes(id));
    return emu.errorCode === r.emulator.errorCode && emu.errorMessage === r.emulator.errorMessage;
  };
  for (let round = 0; round < MINIMIZE_ROUNDS; round++) {
    let improved = false;
    for (const [desc, t] of fam.removalCandidates(current)) {
      let apiInput: unknown;
      try { apiInput = fam.canonical(fam.toApiInput(t)); } catch { continue; }
      const v = pf.evaluate(t);
      if (v.error) continue;
      const emu = await emulate(fam, conn, t);
      if (same(v, emu, apiInput)) { current = t; steps.push(desc); improved = true; break; }
    }
    if (!improved) break;
  }
  return { template: current, steps };
}

async function finish(conn: EmulatorConnection, pf: Preflight, results: any[]): Promise<any[]> {
  const byId = new Map(results.map((r) => [r.id, r]));
  const suspects: any[] = [];
  for (const r of results) {
    const targetSuspect = String(r.classification).startsWith('suspect-');
    const packSuspect = String(r.packClassification).startsWith('suspect-') || r.packClassification === 'known-gap';
    if (!targetSuspect && !packSuspect) continue;
    const fam = familyOf(r.ruleId)!;
    const live = String(r.packClassification).startsWith('suspect-');
    const { template, steps } = live ? await minimize(conn, pf, r) : { template: r.template, steps: [] as string[] };
    const base = byId.get(`${r.ruleId}#0`)?.template;
    const others = r.preflight.fired.filter((id: string) => id !== r.ruleId);
    const caughtBy = r.packClassification === 'agree-true-positive'
      ? (others.length ? 'other-rules' : 'engine')
      : r.packClassification;
    const gap = fam.knownGaps.find((g) => g.id === r.knownGap);
    suspects.push({
      id: r.id,
      ruleId: r.ruleId,
      kind: r.kind,
      classification: r.classification,
      packClassification: r.packClassification,
      caughtBy,
      otherPreflightRulesFired: others,
      engineBlockers: r.preflight.engineBlockers,
      ...(gap ? { knownGap: { id: gap.id, why: gap.why, evidence: gap.evidence } } : {}),
      template: r.template,
      apiInput: r.apiInput,
      preflight: r.preflight,
      emulator: r.emulator,
      errorMatchesBaseFail: r.errorMatchesBaseFail,
      minimizedTemplate: template,
      minimizationSteps: steps,
      diffFromPassBase: base ? diffPaths(fam.focus(base), fam.focus(template)) : [],
    });
    if (live) console.log(`  minimized ${r.id} (${r.packClassification}): ${steps.join(', ') || 'no step kept'}`);
  }
  return suspects;
}

// ---------------------------------------------------------------- report

function groupBy<T>(xs: T[], f: (x: T) => string): Map<string, T[]> {
  const m = new Map<string, T[]>();
  for (const x of xs) m.set(f(x), [...m.get(f(x)) ?? [], x]);
  return m;
}

function count<T>(xs: T[], f: (x: T) => string): Record<string, number> {
  const c: Record<string, number> = {};
  for (const x of xs) c[f(x)] = (c[f(x)] ?? 0) + 1;
  return c;
}

function report(results: any[], suspects: any[]): void {
  const cols = ['agree-true-positive', 'agree-true-negative', 'suspect-false-positive', 'suspect-false-negative', 'inconclusive'];
  const short = ['TP', 'TN', 'sFP', 'sFN', 'inc'];
  console.log(`\nper target rule (rule-local 2x2, as in the prototype; ${results.length} mutants):`);
  console.log(`  ${'rule'.padEnd(52)} ${'n'.padStart(4)} ${short.map((s) => s.padStart(4)).join(' ')}`);
  for (const [ruleId, rs] of groupBy(results, (r) => r.ruleId)) {
    const c = count(rs, (r) => r.classification);
    console.log(`  ${ruleId.padEnd(52)} ${String(rs.length).padStart(4)} ${cols.map((k) => String(c[k] ?? 0).padStart(4)).join(' ')}`);
  }
  const t = count(results, (r) => r.classification);
  console.log(`  ${'total'.padEnd(52)} ${String(results.length).padStart(4)} ${cols.map((k) => String(t[k] ?? 0).padStart(4)).join(' ')}`);
  console.log('\nwhole pack + engine built-ins:', JSON.stringify(count(results, (r) => r.packClassification)));
  const fn = suspects.filter((s) => s.classification === 'suspect-false-negative');
  console.log(`rule-local false-negative suspects (${fn.length}) resolved as:`, JSON.stringify(count(fn, (s) => s.caughtBy)));
  for (const s of suspects.filter((x) => x.packClassification !== 'agree-true-positive')) {
    const why = s.knownGap ? `known gap ${s.knownGap.id}` : `${s.emulator.errorCode ?? ''} ${s.emulator.errorMessage ?? ''}`.trim();
    console.log(`  ${s.packClassification.padEnd(23)} ${s.id}: ${s.diffFromPassBase.join('; ').slice(0, 160)} -- ${why}`);
  }
}

// ---------------------------------------------------------------- main

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const portAt = args.indexOf('--port');
  const port = portAt >= 0 ? Number(args[portAt + 1]) : 9297;
  const familyAt = args.indexOf('--family');
  const phase = args.find((a, i) => !a.startsWith('--') && (portAt < 0 || i !== portAt + 1) && (familyAt < 0 || i !== familyAt + 1)) ?? 'all';
  const usage = 'usage: emulator-sweep.ts [qualify|mutate|sweep|finish|all] [--port 9297] [--family <name>[,<name>]] [--write-qualification]';
  if (!['qualify', 'mutate', 'sweep', 'finish', 'all'].includes(phase)) {
    console.error(usage);
    return;
  }
  if (familyAt >= 0) {
    const names = String(args[familyAt + 1] ?? '').split(',').filter(Boolean);
    const unknown = names.filter((n) => !FAMILIES.some((f) => f.name === n));
    if (!names.length || unknown.length) {
      console.error(`emulator-sweep: unknown family ${unknown.join(', ') || '(none given)'}; known: ${FAMILIES.map((f) => f.name).join(', ')}\n${usage}`);
      return;
    }
    ACTIVE = FAMILIES.filter((f) => names.includes(f.name));
  }
  const conn = connection(port);
  if (typeof conn === 'string') {
    console.error(`emulator-sweep: ${conn}\n  start it with: EMULATOR_TELEMETRY=off nohup aws-emulator > /tmp/emu.log 2>&1 &`);
    return;
  }
  if (!(await health(conn))) {
    console.error(`emulator-sweep: ${conn.endpoint}/__admin/health did not answer 200\n  start it with: EMULATOR_TELEMETRY=off nohup aws-emulator > /tmp/emu.log 2>&1 &`);
    return;
  }
  const version = runningVersion();
  if (version === undefined) {console.warn(`emulator-sweep: WARNING could not read the emulator version (aws-emulator -v); assuming the pinned ${EMULATOR_VERSION}`);} else if (version !== EMULATOR_VERSION) {
    console.warn(`emulator-sweep: WARNING emulator ${version} is not the pinned ${EMULATOR_VERSION}: re-qualify before trusting a sweep (see the header of this script)`);
  }
  const emuVersion = version ?? EMULATOR_VERSION;
  console.log(`emulator-sweep: emulator ${emuVersion} at ${conn.endpoint}, families ${ACTIVE.map((f) => f.name).join(', ')}`);

  if (phase === 'qualify' || phase === 'all') {
    const rows = await qualify(conn, emuVersion);
    writeJsonl(out('qualification'), rows);
    console.log(`\n${JSON.stringify(count(rows, (r) => r.qualification))} -> ${path.relative(ROOT, out('qualification'))}`);
    const diff = qualificationDiff(rows, COMMITTED_QUALIFICATION);
    if (diff.length) {
      console.log(`differs from the committed ${path.relative(ROOT, COMMITTED_QUALIFICATION)}:`);
      for (const l of diff) console.log(`  ${l}`);
    } else {console.log(`same as the committed ${path.relative(ROOT, COMMITTED_QUALIFICATION)}`);}
    if (args.includes('--write-qualification')) {
      // 回さなかったファミリーの行は残す（--family で 1 ファミリーだけ資格判定し直しても他を消さない）
      const active = new Set(ACTIVE.map((f) => f.name));
      const kept = fs.existsSync(COMMITTED_QUALIFICATION) ? readJsonl(COMMITTED_QUALIFICATION).filter((q) => !active.has(q.family)) : [];
      const order = (q: Qualification) => FAMILIES.findIndex((f) => f.name === q.family);
      writeJsonl(COMMITTED_QUALIFICATION, [...kept, ...rows].sort((a, b) => order(a) - order(b)));
      console.log(`wrote ${path.relative(ROOT, COMMITTED_QUALIFICATION)}`);
    }
  }
  if (phase === 'mutate' || phase === 'all') {
    const qual = readJsonl(out('qualification')) as Qualification[];
    const active = new Set(ACTIVE.map((f) => f.name));
    const qualified = qual.filter((q) => (q.qualification === 'gold' || q.qualification === 'silver') && active.has(familyOf(q.ruleId)?.name ?? ''))
      .map((q) => q.ruleId);
    const mutants = mutate(qualified);
    writeJsonl(out('mutants'), mutants);
    console.log(`${mutants.length} mutants from ${qualified.length} qualified rules -> ${path.relative(ROOT, out('mutants'))}`);
  }
  if (phase === 'sweep' || phase === 'finish' || phase === 'all') {
    const pf = new Preflight([...new Set(ACTIVE.flatMap((f) => f.resourceTypes))]);
    console.log(`preflight: engine ${pf.version}, ${pf.ruleCount} rules for the families' resource types + built-in rules`);
    try {
      if (phase === 'sweep' || phase === 'all') {
        const qual = new Map((readJsonl(out('qualification')) as Qualification[]).map((q) => [q.ruleId, q]));
        const active = new Set(ACTIVE.map((f) => f.name));
        const results = await sweep(conn, pf, readJsonl(out('mutants')).filter((m) => active.has(m.family)), qual);
        writeJsonl(out('sweep'), results);
        console.log(`${results.length} results -> ${path.relative(ROOT, out('sweep'))}`);
      }
      const results = readJsonl(out('sweep'));
      const suspects = await finish(conn, pf, results);
      writeJsonl(out('suspects'), suspects);
      console.log(`${suspects.length} rule-local or pack-level suspects -> ${path.relative(ROOT, out('suspects'))}`);
      report(results, suspects);
    } finally {
      pf.close();
    }
  }
}

if (require.main === module) {
  // 報告のみ: 何があっても exit 0（redundancy-scan の作法）。エンジンを載せたプロセスは自分では終わらないので明示的に抜ける。
  main().catch((e) => console.error(`emulator-sweep: ${e?.stack ?? e}`)).finally(() => process.exit(0));
}
