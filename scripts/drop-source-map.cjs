// jsii は全ファイルにソースマップを埋め込む。生成物の lib/rules.generated.js ではそれが 17MB のうち 10MB を占め、
// 利用者の synth のたびに読み込まれるので、このファイルのものだけ落とす。
const fs = require('fs');

const file = 'lib/rules.generated.js';
const code = fs.readFileSync(file, 'utf8');
const at = code.lastIndexOf('\n//# sourceMappingURL=data:');
if (at < 0) throw new Error(`${file} has no inline source map any more. This step can go`);
fs.writeFileSync(file, code.slice(0, at + 1));
