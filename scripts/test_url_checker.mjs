// URL危険サインチェッカー（tools/url-checker.html）の判定エンジンを自動テストします。
// 実行: node scripts/test_url_checker.mjs
import { readFileSync } from "node:fs";
import vm from "node:vm";

const root = new URL("..", import.meta.url);
const html = readFileSync(new URL("tools/url-checker.html", root), "utf8");
const m = html.match(/<script id="engine">([\s\S]*?)<\/script>/);
if (!m) { console.error("判定エンジン（<script id=\"engine\">）が見つかりません"); process.exit(1); }
const ctx = { URL, URLSearchParams, console };
ctx.globalThis = ctx;
vm.createContext(ctx);
vm.runInContext(m[1], ctx);
const C = ctx.URLCheck;
const cases = JSON.parse(readFileSync(new URL("tests/url-checker-cases.json", root), "utf8"));

let fail = 0, pass = 0;
function check(name, r, c) {
  const ids = new Set(r.findings.map(f => f.id));
  const errs = [];
  if (c.level && r.level.id !== c.level) errs.push(`判定レベル ${r.level.id}（${r.score}点）≠ 期待 ${c.level}`);
  for (const id of c.rules || []) if (!ids.has(id)) errs.push(`ルール ${id} が検出されない`);
  for (const id of c.notRules || []) if (ids.has(id)) errs.push(`ルール ${id} が誤検出`);
  if (errs.length) { fail++; console.log(`NG  ${name}\n    ${errs.join("\n    ")}\n    検出: ${[...ids].join(", ")}`); }
  else { pass++; console.log(`OK  ${name}（${r.level.label} ${r.score}点）`); }
}
for (const c of cases.single) check(c.name, C.analyze(c.url), c);
for (const c of cases.anchors) check(c.name, C.analyzeAnchor(c.text, c.href), c);
for (const c of cases.extract) {
  const got = C.extract(c.text);
  const same = JSON.stringify(got) === JSON.stringify(c.expect);
  if (same) { pass++; console.log(`OK  ${c.name}`); }
  else { fail++; console.log(`NG  ${c.name}\n    期待: ${JSON.stringify(c.expect)}\n    結果: ${JSON.stringify(got)}`); }
}
console.log(`\n${pass} 件成功 / ${fail} 件失敗`);
process.exit(fail ? 1 : 0);
