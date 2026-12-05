/**
 * デプロイ済みスタックとの照合: scripts/fetch-deployed.sh が集めたテンプレートに全ルールを掛ける。
 *
 * どのテンプレートも、そのアカウントとリージョンで実際にデプロイが通ったもの。コーパス（scripts/corpus-sweep.ts）と
 * 違って環境が分かるので、deploy_region / deploy_account を読むルールと疑似パラメータも本番と同じ値で評価する。
 * ERROR の指摘はほぼ誤検知の候補（例外は、デプロイの後に AWS 側の制約が厳しくなったものだけ）。
 * WARN は参考として出す。ゲートにはしない: テンプレートは利用者のもので、リポジトリには入れない。
 *
 *   AWS_PROFILE=<p> bash scripts/fetch-deployed.sh ~/deployed us-east-1 ap-northeast-1
 *   npx ts-node --transpile-only --project test/tsconfig.json scripts/deployed-sweep.ts ~/deployed > findings.tsv
 *
 * 入力: <dir>/<account>/<region>/<stack>.template.json
 * 出力: <rule-id> <severity> <account> <region> <stack> <logicalId> <message>
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { specializeTemplate } from '../src/private/conditions';
import { deployEnvironmentModule, loadEngine, mergeRuleModules, validateTemplate } from '../src/private/enforce';
import { BUNDLED_LIBS, BUNDLED_RULES } from '../src/rules.generated';

export interface DeployedFinding {
  readonly rule: string;
  readonly severity: string;
  readonly account: string;
  readonly region: string;
  readonly stack: string;
  readonly logicalId: string;
  readonly message: string;
}

export function deployedFindings(dir: string, log: (s: string) => void = () => {}): DeployedFinding[] {
  const engine = loadEngine();
  const ids = new Set(BUNDLED_RULES.map((r) => r.id));
  const rules = BUNDLED_RULES.filter((r) => !r.supersededBy);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cdkpf-deployed-'));
  const checked = path.join(tmp, 't.json');
  const out: DeployedFinding[] = [];
  for (const account of fs.readdirSync(dir).filter((a) => /^\d{12}$/.test(a))) {
    for (const region of fs.readdirSync(path.join(dir, account))) {
      const files = fs.readdirSync(path.join(dir, account, region)).filter((f) => f.endsWith('.template.json')).sort();
      if (files.length === 0) continue;
      log(`${account} ${region}: ${files.length} stacks`);
      const eng = new engine.RegoEngine({
        customRules: [...BUNDLED_LIBS.map((l) => ({ name: l.name, content: l.rego })), ...mergeRuleModules(rules),
          deployEnvironmentModule(region, account)],
      });
      for (const f of files) {
        const stack = f.replace(/\.template\.json$/, '');
        let template: unknown;
        try {
          template = JSON.parse(fs.readFileSync(path.join(dir, account, region, f), 'utf8'));
        } catch {
          continue;
        }
        fs.writeFileSync(checked, JSON.stringify(specializeTemplate(template, { region, accountId: account }) ?? template));
        let ds: any[];
        try {
          ds = validateTemplate(eng, new engine.TemplateFile(checked), {
            disableBuiltinRules: true, pseudoParameterOverrides: { accountId: account, region },
          }).diagnostics ?? [];
        } catch (e) {
          out.push({ rule: '(engine-error)', severity: 'ERROR', account, region, stack, logicalId: '', message: String(e).replace(/\s+/g, ' ') });
          continue;
        }
        for (const d of ds) {
          if (d.source !== 'CUSTOM' || !ids.has(d.ruleId)) continue;
          out.push({
            rule: d.ruleId, severity: String(d.severity ?? ''), account, region, stack,
            logicalId: d.entity?.logicalId ?? '', message: String(d.message ?? '').replace(/\s+/g, ' '),
          });
        }
      }
      eng.free?.();
    }
  }
  fs.rmSync(tmp, { recursive: true, force: true });
  return out;
}

if (require.main === module) {
  const dir = process.argv[2];
  if (!dir) throw new Error('usage: deployed-sweep.ts <dir>');
  const fs2 = deployedFindings(dir, (s) => console.error(s));
  for (const f of fs2) console.log([f.rule, f.severity, f.account, f.region, f.stack, f.logicalId, f.message].join('\t'));
  const errors = fs2.filter((f) => /error/i.test(f.severity));
  console.error(`-- ${fs2.length} findings, ${errors.length} at ERROR (each is a false-positive suspect), ${new Set(errors.map((f) => f.rule)).size} rules`);
  process.exit(0);
}
