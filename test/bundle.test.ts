/**
 * 共通ルールの束（scripts/fetch-rules.sh）から作る物が、ルールを取りこぼさないこと。
 * ルールの中身の正しさは aws-preflight-rules のテストが見る。
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { readBundle, renderDocs, renderGenerated, renderSupported } from '../scripts/bundle-rules';
import { BUNDLED_LIBS, BUNDLED_RULES } from '../src/rules.generated';

const { rules, libs } = readBundle(path.join(__dirname, '..', '.rules', 'dist', 'rules.json'));

test('the package ships exactly the CloudFormation rules of the bundle', () => {
  expect(rules.length).toBeGreaterThan(3000);
  expect(BUNDLED_RULES.map((r) => r.id)).toEqual(rules.map((r) => r.id));
  expect(BUNDLED_LIBS.map((l) => l.name)).toEqual(libs.map((l) => l.name));
  expect(new Set(rules.map((r) => r.id)).size).toBe(rules.length);
});

test('the renderers drop no rule', () => {
  const generated = renderGenerated(rules, libs);
  const docs = renderDocs(rules);
  for (const r of rules) {
    expect(generated).toContain(JSON.stringify(r.id));
    expect(docs).toContain(r.id);
  }
  // 表の行は 5 列のまま。タイトルの `|`（`<header|querystring|path>` など）が素のままだとセルが割れる
  for (const row of docs.split('\n').filter((l) => l.startsWith('| `'))) {
    expect(row.replace(/\\\|/g, '').split('|')).toHaveLength(7);
  }
  // README のリソース表は型ごとの本数で書かれるので、本数の総和で見る
  const tallied = [...renderSupported(rules).matchAll(/\((\d+)\)/g)].reduce((n, m) => n + Number(m[1]), 0);
  expect(tallied).toBe(rules.reduce((n, r) => n + r.resourceTypes.length, 0));
});

/** enforce は service 単位にモジュールを結合するとき package / import 行を落とすので、それ以外のヘッダがあると黙って落ちる */
test('no module has a header other than package cdk_preflight and import rego.v1', () => {
  for (const m of [...rules, ...libs]) {
    expect(m.rego.match(/^(?:package|import)\b.*$/gm)).toEqual(['package cdk_preflight', 'import rego.v1']);
  }
});

test('rules about what CloudFormation does not have are left out, and an unknown format is refused', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cdk-preflight-bundle-'));
  const file = path.join(dir, 'rules.json');
  const foreign = { ...rules[0], id: 'tf-example', service: 'terraform', resourceTypes: ['aws_example'] };
  const missing = { ...rules[0], id: 'pf-example', cfn: false };
  try {
    fs.writeFileSync(file, JSON.stringify({ schemaVersion: 1, libs: [], rules: [rules[0], foreign, missing] }));
    expect(readBundle(file).rules.map((r) => r.id)).toEqual([rules[0].id]);
    fs.writeFileSync(file, JSON.stringify({ schemaVersion: 2, libs: [], rules }));
    expect(() => readBundle(file)).toThrow(/schemaVersion 2 is not supported/);
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
});
