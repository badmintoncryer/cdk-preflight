/**
 * CloudFormation の YAML / JSON テンプレートを corpus-sweep.ts が読む *.template.json に直す（scripts/fetch-suspects.sh 用）。
 * 短縮形の組み込み関数（!Ref, !GetAtt a.b, !Sub, ...）は長い形に戻す。Resources を持たないファイル
 * （パラメータファイル、CDK の cdk.json など）と、Rain のモジュールや !Rain::Embed を使うもの（rain pkg が後から
 * 中身を埋めるので、そのままではデプロイできない形）も捨てる。
 *
 *   npx ts-node --transpile-only --project test/tsconfig.json scripts/cfn-to-json.ts <src-dir> <out-dir>
 */
import * as fs from 'fs';
import * as path from 'path';
import { parse, type CollectionTag, type ScalarTag } from 'yaml';

const FNS = ['And', 'Base64', 'Cidr', 'Equals', 'FindInMap', 'GetAZs', 'If', 'ImportValue', 'Join', 'Length', 'Not', 'Or', 'Select', 'Split', 'Sub', 'Transform', 'ToJsonString'];

function tags(): Array<ScalarTag | CollectionTag> {
  const out: Array<ScalarTag | CollectionTag> = [];
  const add = (tag: string, wrap: (v: unknown) => unknown): void => {
    out.push({ tag, resolve: (v: string) => wrap(v) } as ScalarTag);
    out.push({ tag, collection: 'seq', resolve: (v: any) => wrap(v.toJSON()) } as CollectionTag);
    out.push({ tag, collection: 'map', resolve: (v: any) => wrap(v.toJSON()) } as CollectionTag);
  };
  for (const f of FNS) add(`!${f}`, (v) => ({ [`Fn::${f}`]: v }));
  add('!Ref', (v) => ({ Ref: v }));
  add('!Condition', (v) => ({ Condition: v }));
  add('!GetAtt', (v) => {
    if (typeof v !== 'string') return { 'Fn::GetAtt': v };
    const i = v.indexOf('.');
    return { 'Fn::GetAtt': i < 0 ? [v] : [v.slice(0, i), v.slice(i + 1)] };
  });
  return out;
}

function main(): void {
  const [src, out] = process.argv.slice(2);
  if (!src || !out) throw new Error('usage: cfn-to-json.ts <src-dir> <out-dir>');
  const customTags = tags();
  let written = 0;
  let skipped = 0;
  const walk = (d: string): void => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) {
        if (e.name !== '.git' && e.name !== 'node_modules' && e.name !== 'cdk.out') walk(p);
        continue;
      }
      if (!/\.(ya?ml|json)$/.test(e.name)) continue;
      let doc: any;
      try {
        const text = fs.readFileSync(p, 'utf8');
        if (/!Rain::|"Rain::/.test(text)) {
          skipped++;
          continue;
        }
        doc = e.name.endsWith('.json') ? JSON.parse(text) : parse(text, { customTags, uniqueKeys: false, maxAliasCount: -1, logLevel: 'error' });
      } catch {
        skipped++;
        continue;
      }
      const res = doc?.Resources;
      if (!res || typeof res !== 'object' || !Object.values(res).some((r: any) => typeof r?.Type === 'string')) {
        skipped++;
        continue;
      }
      const rel = path.relative(src, p).replace(/\.(ya?ml|json)$/, '').replace(/\.template$/, '');
      const dest = path.join(out, `${rel}.template.json`);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, JSON.stringify(doc));
      written++;
    }
  };
  walk(src);
  console.log(`${written} templates written to ${out} (${skipped} skipped: no Resources, unparsable, or Rain)`);
}

main();
