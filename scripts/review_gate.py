#!/usr/bin/env python3
"""人間の確認が必要な変更を見つけて、PRを止めるチェック（GitHub Actions「要確認チェック」から実行）。

AIが作ったPRは基本的に読まずにマージしてよい運用ですが、次の変更だけは人間が中身を確認します。
  A. 仕組みの変更 … 自動実行（.github/）、AIへの指示（CLAUDE.md）、安全チェック自体、許可リスト、ひな形
  B. 通信制限（CSP）の変更 … どのHTMLでも、CSPの行が増えた・消えた・変わった
  C. 要確認語 … 追加された行に、リポジトリのシークレット SENSITIVE_WORDS に登録した語が含まれる
     （製品名・地名・組織名など。語の一覧は公開されないシークレットに置き、ログにも語は出しません）

当てはまる変更があると、このチェックは赤い×になります。
中身を確認したら、PRに「確認済み」ラベルを付けてください。チェックが自動で再実行され、緑になります。
（ラベルを外す、または新しいコミットが追加されると、もう一度確認が必要になります）
"""
import json
import os
import re
import subprocess
import sys

LABEL = "確認済み"
MECHANISM_PATHS = (".github/", "CLAUDE.md", "scripts/check_tools.py", "scripts/review_gate.py", "scripts/allowlist.txt", "templates/")
LONG_LINE = 2000  # 埋め込みライブラリ（1行が数千〜数百万文字）やニュースのデータ行は語チェックの対象外


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True, encoding="utf-8").stdout


def main() -> int:
    base, head = os.environ["BASE_SHA"], os.environ["HEAD_SHA"]
    labels = json.loads(os.environ.get("PR_LABELS") or "[]")
    words = [w.strip().lower() for w in re.split(r"[,、，\n]", os.environ.get("SENSITIVE_WORDS", "")) if w.strip()]

    reasons: list[str] = []
    files = [f for f in git("diff", "--name-only", f"{base}...{head}").splitlines() if f]

    # A. 仕組みの変更
    for f in files:
        if f.startswith(MECHANISM_PATHS):
            reasons.append(f"[仕組み] {f} が変更されています（自動実行・権限・安全チェックに関わる部分）")

    # B・C. 追加／削除された行を見る
    cur_file, new_line = None, 0
    for line in git("diff", "-U0", "--no-color", f"{base}...{head}").splitlines():
        if line.startswith("+++ "):
            cur_file = line[6:] if line.startswith("+++ b/") else None
            continue
        if line.startswith("--- "):
            continue
        m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)", line)
        if m:
            new_line = int(m.group(1))
            continue
        if not cur_file or not line or line[0] not in "+-":
            continue
        body = line[1:]
        if cur_file.endswith(".html") and "content-security-policy" in body.lower():
            reasons.append(f"[通信制限] {cur_file} のCSP（外部通信を禁止する設定）の行が変わっています")
        if line[0] == "+":
            if words and len(body) <= LONG_LINE:
                low = body.lower()
                if any(w in low for w in words):
                    reasons.append(f"[要確認語] {cur_file}:{new_line} に登録語が含まれています（語はログに出しません）")
            new_line += 1

    reasons = list(dict.fromkeys(reasons))  # 重複を除く
    if not words:
        print("お知らせ: シークレット SENSITIVE_WORDS が未登録のため、要確認語のチェックは行っていません。")

    if not reasons:
        print("人間の確認が必要な変更はありません。")
        return 0

    print("人間の確認が必要な変更があります:")
    for r in reasons:
        print("  - " + r)
    if LABEL in labels:
        print(f"\n「{LABEL}」ラベルが付いているので通過とします。")
        return 0
    print(f"\n中身を確認したら、PRに「{LABEL}」ラベルを付けてください。このチェックが再実行されて緑になります。")
    return 1


if __name__ == "__main__":
    sys.exit(main())
