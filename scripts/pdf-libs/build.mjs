// tools/pdf-document-tool.html に埋め込んだ PDF.js と jsPDF を、package.json の版に入れ替える。
//   使い方: cd scripts/pdf-libs && npm ci --ignore-scripts && npm run build
// 書き換えるのは、目印のコメント（<!-- lib:名前 --> 〜 <!-- /lib:名前 -->）の間だけ。
import { build } from "esbuild";
import { readFile, writeFile } from "node:fs/promises";

const here = new URL("./", import.meta.url);
const target = new URL("../../tools/pdf-document-tool.html", here);
const mod = (p) => new URL(`node_modules/${p}`, here);

// PDF.js は画像の解凍部品（JBIG2・JPEG 2000）を実行時に別ファイルから読み込む。
// このツールは外部読み込みを禁止しているので、JavaScript版の部品を最初から同梱する。
const DYNAMIC_IMPORT = /await import\(\s*\/\*webpackIgnore: true\*\/\s*\/\*@vite-ignore\*\/\s*`\$\{WasmImage\.#wasmUrl\}\$\{this\._noWasmFilename\}`\)/g;
const inlineDecoders = {
  name: "inline-decoders",
  setup(b) {
    b.onLoad({ filter: /pdf\.worker\.mjs$/ }, async ({ path }) => {
      const src = await readFile(path, "utf8");
      let count = 0;
      const out = src.replace(DYNAMIC_IMPORT, () => { count++; return "__decoders[this._noWasmFilename]"; });
      if (count !== 1) throw new Error(`PDF.js の作りが変わっています（置き換え箇所 ${count} 件）。build.mjs を見直してください`);
      const head = `import * as __jbig2 from "../../wasm/jbig2_nowasm_fallback.js";
import * as __openjpeg from "../../wasm/openjpeg_nowasm_fallback.js";
const __decoders = { "jbig2_nowasm_fallback.js": __jbig2, "openjpeg_nowasm_fallback.js": __openjpeg };
`;
      return { contents: head + out, loader: "js" };
    });
  },
};

const pdfjs = await build({
  stdin: {
    contents: `import * as lib from "pdfjs-dist/legacy/build/pdf.mjs";
import { WorkerMessageHandler } from "pdfjs-dist/legacy/build/pdf.worker.mjs";
globalThis.pdfjsLib = lib;
globalThis.pdfjsWorker = { WorkerMessageHandler };`,
    resolveDir: new URL(".", here).pathname,
  },
  bundle: true,
  minify: true,
  write: false,
  format: "iife",
  target: "es2022",
  charset: "utf8",
  legalComments: "inline",
  define: { "import.meta.url": "document.baseURI" },
  plugins: [inlineDecoders],
});

const libs = {
  pdfjs: pdfjs.outputFiles[0].text,
  jspdf: await readFile(mod("jspdf/dist/jspdf.umd.min.js"), "utf8"),
};

let html = await readFile(target, "utf8");
for (const [name, code] of Object.entries(libs)) {
  const re = new RegExp(`(<!-- lib:${name} -->)[\\s\\S]*?(<!-- /lib:${name} -->)`);
  if (!re.test(html)) throw new Error(`目印 lib:${name} が見つかりません`);
  const safe = code
    .replace(/\n?\/\/# sourceMappingURL=.*$/gm, "")
    .replace(/<\/script/gi, "<\\/script")
    .replace(/<!--/g, "<\\!--");
  html = html.replace(re, (_, a, z) => `${a}\n<script>\n${safe}\n</script>\n${z}`);
}
await writeFile(target, html);
for (const [name, code] of Object.entries(libs)) console.log(`${name}: ${Math.round(code.length / 1024)} KB`);
