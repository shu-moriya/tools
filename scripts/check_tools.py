#!/usr/bin/env python3
"""公開前の安全チェック。GitHub Actions で自動実行されます。

チェック内容:
  1. 全HTMLに外部通信禁止のCSP（connect-src 'none' など）が入っているか
  2. noindex / no-referrer が入っているか
  3. 外部ファイル（http/https の src, href の css, @import, url()）を読み込んでいないか
  4. APIキーやメールアドレスなど、秘密情報らしき文字列が含まれていないか
  5. tools/ のファイルと一覧ページ(index.html)の登録が一致しているか
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# 埋め込みライブラリのライセンス表記に含まれる作者メールなど、確認済みで許可する文字列
ALLOWLIST_FILE = ROOT / "scripts" / "allowlist.txt"
ALLOWLIST = {
    line.strip() for line in (ALLOWLIST_FILE.read_text(encoding="utf-8").splitlines() if ALLOWLIST_FILE.exists() else [])
    if line.strip() and not line.startswith("#")
}
REQUIRED_CSP_PARTS = ["default-src 'none'", "connect-src 'none'", "form-action 'none'", "base-uri 'none'"]

SECRET_PATTERNS = {
    "メールアドレス": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "APIキーらしき文字列": re.compile(r"(sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|gh[pousr]_[A-Za-z0-9]{30,}|xox[abpr]-[A-Za-z0-9-]{10,})"),
}
EXTERNAL_PATTERNS = [
    re.compile(r"""\bsrc\s*=\s*["']?\s*(https?:)?//""", re.I),
    re.compile(r"""<link[^>]+href\s*=\s*["']?\s*(https?:)?//""", re.I),
    re.compile(r"""@import\s+(url\()?\s*["']?\s*(https?:)?//""", re.I),
    # CSSの url(...)。JavaScriptの new URL("https://…") は文字列の解析だけで読み込みはしないので除く
    re.compile(r"""(?<!\bnew )\burl\(\s*["']?\s*(https?:)?//""", re.I),
]


def check_file(path: pathlib.Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    rel = path.relative_to(ROOT)
    errors = []
    m = re.search(r"""<meta\s+http-equiv=["']Content-Security-Policy["']\s+content=(["'])(.*?)\1""", text, re.I)
    if not m:
        errors.append(f"{rel}: CSP（外部通信禁止の設定）がありません。templates/tool-template.html の安全設定をコピーしてください")
    else:
        for part in REQUIRED_CSP_PARTS:
            if part not in m.group(2):
                errors.append(f"{rel}: CSPに {part} がありません")
        if re.search(r"https?:|\*", m.group(2)):
            errors.append(f"{rel}: CSPで外部ドメインが許可されています")
    if not re.search(r"""<meta\s+name=["']robots["']\s+content=["'][^"']*noindex""", text, re.I):
        errors.append(f"{rel}: noindex の設定がありません")
    if not re.search(r"""<meta\s+name=["']referrer["']\s+content=["']no-referrer["']""", text, re.I):
        errors.append(f"{rel}: no-referrer の設定がありません")
    for pat in EXTERNAL_PATTERNS:
        for hit in pat.finditer(text):
            line = text.count("\n", 0, hit.start()) + 1
            errors.append(f"{rel}:{line}: 外部ファイルを読み込んでいます（HTML内に埋め込んでください）")
    for label, pat in SECRET_PATTERNS.items():
        for hit in pat.finditer(text):
            if hit.group(0) in ALLOWLIST:
                continue
            line = text.count("\n", 0, hit.start()) + 1
            errors.append(f"{rel}:{line}: {label}が含まれています: {hit.group(0)[:12]}…")
    return errors


def check_index_list() -> list[str]:
    index = (ROOT / "index.html").read_text(encoding="utf-8")
    listed = set(re.findall(r"""file:\s*["']([^"']+)["']""", index))
    actual = {p.name for p in (ROOT / "tools").glob("*.html")}
    errors = []
    for f in sorted(actual - listed):
        errors.append(f"index.html: tools/{f} が一覧に登録されていません")
    for f in sorted(listed - actual):
        errors.append(f"index.html: 一覧にある {f} が tools/ にありません")
    return errors


def main() -> int:
    files = [ROOT / "index.html", *sorted((ROOT / "tools").glob("*.html"))]
    errors = []
    for f in files:
        errors += check_file(f)
    errors += check_index_list()
    if errors:
        print("安全チェックで問題が見つかりました:\n")
        print("\n".join("  - " + e for e in errors))
        return 1
    print(f"OK: {len(files)} ファイルをチェックしました")
    return 0


if __name__ == "__main__":
    sys.exit(main())
