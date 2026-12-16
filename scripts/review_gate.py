#!/usr/bin/env python3
"""人間の確認が必要な変更を見つけて、PRに「要確認チェック」の結果（赤／緑）を付ける。
GitHub Actions「要確認チェック」から実行します。

AIが作ったPRは基本的に読まずにマージしてよい運用ですが、次の変更だけは人間が中身を確認します。
  A. 仕組みの変更 … 自動実行（.github/）、AIへの指示（CLAUDE.md）、安全チェック自体、許可リスト、ひな形
  B. 通信制限（CSP）の変更 … どのHTMLでも、CSPの行が増えた・消えた・変わった
  C. 要確認語 … 追加された行に、リポジトリのシークレット SENSITIVE_WORDS に登録した語が含まれる
     （製品名・地名・組織名など。語の一覧は公開されないシークレットに置き、ログにも語は出しません）

当てはまる変更があると「要確認チェック」が赤い×になります。
中身を確認したら、PRのコメント欄に「確認済み」と書いて送信してください。自動で再判定され、緑になります。
（リポジトリの持ち主が、最後のコミットより後に書いたコメントだけが有効です。コミットが追加されたら、もう一度書きます）
"""
import json
import os
import re
import subprocess
import sys
import urllib.request

CONTEXT = "要確認チェック"
APPROVE_WORD = "確認済み"
MECHANISM_PATHS = (".github/", "CLAUDE.md", "scripts/check_tools.py", "scripts/review_gate.py", "scripts/allowlist.txt", "templates/")
LONG_LINE = 2000  # 埋め込みライブラリ（1行が数千〜数百万文字）やニュースのデータ行は語チェックの対象外

REPO = os.environ["GITHUB_REPOSITORY"]
TOKEN = os.environ["GH_TOKEN"]


def api(path: str, data: dict | None = None):
    req = urllib.request.Request(
        f"https://api.github.com/repos/{REPO}/{path}",
        data=json.dumps(data).encode() if data is not None else None,
        method="POST" if data is not None else "GET",
        headers={"Authorization": f"Bearer {TOKEN}", "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(req) as r:
        return json.load(r)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True, encoding="utf-8").stdout


def find_reasons(base: str, head: str, words: list[str]) -> list[str]:
    reasons: list[str] = []
    for f in git("diff", "--name-only", f"{base}...{head}").splitlines():
        if f.startswith(MECHANISM_PATHS):
            reasons.append(f"[仕組み] {f} が変更されています（自動実行・権限・安全チェック・AIへの指示に関わる部分）")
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
            if words and len(body) <= LONG_LINE and any(w in body.lower() for w in words):
                reasons.append(f"[要確認語] {cur_file}:{new_line} に登録語が含まれています（語はログに出しません）")
            new_line += 1
    return list(dict.fromkeys(reasons))


def approved(pr: int, head: str) -> bool:
    """持ち主が、最後のコミットより後に「確認済み」で始まるコメントを書いていれば True。"""
    head_date = api(f"commits/{head}")["commit"]["committer"]["date"]
    page = 1
    while True:
        comments = api(f"issues/{pr}/comments?per_page=100&page={page}")
        for c in comments:
            if (c.get("author_association") == "OWNER"
                    and c["body"].strip().startswith(APPROVE_WORD)
                    and c["created_at"] >= head_date):
                return True
        if len(comments) < 100:
            return False
        page += 1


def main() -> int:
    pr = int(os.environ["PR_NUMBER"])
    info = api(f"pulls/{pr}")
    base, head = info["base"]["sha"], info["head"]["sha"]
    git("fetch", "-q", "origin", f"pull/{pr}/head", base)
    words = [w.strip().lower() for w in re.split(r"[,、，\n]", os.environ.get("SENSITIVE_WORDS", "")) if w.strip()]
    if not words:
        print("お知らせ: シークレット SENSITIVE_WORDS が未登録のため、要確認語のチェックは行っていません。")

    reasons = find_reasons(base, head, words)
    run_url = f"{os.environ['GITHUB_SERVER_URL']}/{REPO}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    if not reasons:
        print("人間の確認が必要な変更はありません。")
        state, desc = "success", "確認が必要な変更はありません"
    else:
        print("人間の確認が必要な変更があります:")
        for r in reasons:
            print("  - " + r)
        kinds = "・".join(dict.fromkeys(r[1:r.index("]")] for r in reasons))
        if approved(pr, head):
            print(f"\n持ち主の「{APPROVE_WORD}」コメントがあるので通過とします。")
            state, desc = "success", f"{APPROVE_WORD}（{kinds}）"
        else:
            print(f"\n中身を確認したら、PRのコメント欄に「{APPROVE_WORD}」と書いて送信してください。自動で再判定されます。")
            state, desc = "failure", f"要確認：{kinds}。読んだらコメントに「{APPROVE_WORD}」"
    api(f"statuses/{head}", {"state": state, "context": CONTEXT, "description": desc[:140], "target_url": run_url})
    return 0


if __name__ == "__main__":
    sys.exit(main())
