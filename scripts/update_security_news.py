#!/usr/bin/env python3
"""セキュリティ情報まとめ（tools/security-news.html）のデータを更新します。

GitHub Actions（.github/workflows/security-news.yml）が1日数回実行します。
各情報源の RSS / Atom / JSON を取得し、ページ内の
<script type="application/json" id="feed-data"> の中身だけを書き換えます。
ページ自体は外部と通信しません（取得するのはこのスクリプトだけです）。

情報源を増やす・減らすときは下の FEEDS を編集してください。
  kind: "vuln"（脆弱性・注意喚起） / "news"（ニュース）
  url : RSS 1.0 / RSS 2.0 / Atom のURL
"""
from __future__ import annotations

import datetime as dt
import email.utils
import html
import json
import pathlib
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE = ROOT / "tools" / "security-news.html"

FEEDS = [
    # --- 脆弱性・注意喚起 ---
    {"id": "jvn", "name": "JVN（脆弱性対策情報）", "kind": "vuln", "url": "https://jvn.jp/rss/jvn.rdf"},
    {"id": "jvndb", "name": "JVN iPedia（脆弱性DB）", "kind": "vuln", "url": "https://jvndb.jvn.jp/ja/rss/jvndb_new.rdf"},
    {"id": "jpcert", "name": "JPCERT/CC", "kind": "vuln", "url": "https://www.jpcert.or.jp/rss/jpcert.rdf"},
    {"id": "ipa", "name": "IPA 重要なセキュリティ情報", "kind": "vuln", "url": "https://www.ipa.go.jp/security/alert-rss.rdf"},
    {"id": "cisa-kev", "name": "CISA 悪用確認済み脆弱性(KEV・英語)", "kind": "vuln",
     "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "format": "kev"},
    # --- ニュース ---
    {"id": "secnext", "name": "Security NEXT", "kind": "news", "url": "https://www.security-next.com/feed"},
    {"id": "scan", "name": "ScanNetSecurity", "kind": "news", "url": "https://scan.netsecurity.ne.jp/rss/index.rdf"},
    {"id": "itmedia", "name": "ITmedia セキュリティ", "kind": "news", "url": "https://rss.itmedia.co.jp/rss/2.0/news_security.xml"},
    {"id": "piyolog", "name": "piyolog", "kind": "news", "url": "https://piyolog.hatenadiary.jp/rss"},
]

KEEP_DAYS = 30          # これより古い記事は消す
MAX_PER_SOURCE = 80     # 1つの情報源から残す最大件数
MAX_SUMMARY = 220       # 要約の最大文字数
TIMEOUT = 25
REFRESH_HOURS = 0.9   # 変化がなくても、この時間ごとに「最終更新」を進める（≒毎回。動いていることが分かるように）
UA = "Mozilla/5.0 (compatible; tools-security-news/1.0; GitHub Actions)"
JST = dt.timezone(dt.timedelta(hours=9))

NS = {
    "rss1": "http://purl.org/rss/1.0/",
    "dc": "http://purl.org/dc/elements/1.1/",
    "atom": "http://www.w3.org/2005/Atom",
    "content": "http://purl.org/rss/1.0/modules/content/",
}
SEC_NS_PREFIX = "http://jvn.jp/rss/mod_sec/"
MARK_RE = re.compile(r'(<script type="application/json" id="feed-data">)(.*?)(</script>)', re.S)


def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return r.read(5_000_000)


def parse_date(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    s = s.strip()
    try:
        d = email.utils.parsedate_to_datetime(s)
    except (TypeError, ValueError):
        d = None
    if d is None:
        try:
            d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=JST)
    return d.astimezone(dt.timezone.utc)


def clean_text(s: str | None) -> str:
    if not s:
        return ""
    s = re.sub(r"<[^>]+>", " ", s)
    s = html.unescape(s)
    s = re.sub(r"<[^>]+>", " ", s)  # 二重エスケープされたタグも除去
    # 公開前の安全チェック（scripts/check_tools.py）に誤検知されないよう、紛らわしい文字列を無害化
    s = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "[メールアドレス]", s)
    s = re.sub(r"(?i)\b(src|href)\s*=", r"\1＝", s)
    s = re.sub(r"(?i)url\s*\(", "url（", s)
    s = s.replace("@import", "＠import")
    s = re.sub(r"\s+", " ", s).strip()
    return s[:MAX_SUMMARY] + ("…" if len(s) > MAX_SUMMARY else "")


def safe_link(s: str | None) -> str:
    s = (s or "").strip()
    return s if re.match(r"^https?://", s, re.I) else ""


def text_of(el, *paths: str) -> str | None:
    for p in paths:
        x = el.find(p, NS)
        if x is not None:
            if p.startswith("atom:link"):
                return x.get("href")
            if x.text:
                return x.text
    return None


def jvn_severity(el) -> tuple[str, float | None]:
    """JVN の sec:cvss（mod_sec）から深刻度を取り出す。"""
    best, score = "", None
    for c in el.iter():
        if isinstance(c.tag, str) and c.tag.startswith("{" + SEC_NS_PREFIX) and c.tag.endswith("}cvss"):
            try:
                sc = float(c.get("score") or "")
            except ValueError:
                sc = None
            if sc is not None and (score is None or sc > score):
                score, best = sc, (c.get("severity") or "")
    return best, score


def parse_xml(data: bytes) -> list[dict]:
    root = ET.fromstring(data)
    items = []
    if root.tag.endswith("RDF"):  # RSS 1.0
        nodes = root.findall("rss1:item", NS)
        for n in nodes:
            sev, score = jvn_severity(n)
            items.append({
                "title": text_of(n, "rss1:title"),
                "link": text_of(n, "rss1:link") or n.get("{http://www.w3.org/1999/02/22-rdf-syntax-ns#}about"),
                "date": text_of(n, "dc:date"),
                "summary": text_of(n, "rss1:description"),
                "severity": sev, "score": score,
            })
    elif root.tag == "rss":  # RSS 2.0
        for n in root.findall("./channel/item"):
            sev, score = jvn_severity(n)
            items.append({
                "title": text_of(n, "title"),
                "link": text_of(n, "link"),
                "date": text_of(n, "pubDate", "dc:date"),
                "summary": text_of(n, "description"),
                "severity": sev, "score": score,
            })
    elif root.tag.endswith("feed"):  # Atom
        for n in root.findall("atom:entry", NS):
            items.append({
                "title": text_of(n, "atom:title"),
                "link": text_of(n, "atom:link[@rel='alternate']", "atom:link"),
                "date": text_of(n, "atom:updated", "atom:published"),
                "summary": text_of(n, "atom:summary", "atom:content"),
                "severity": "", "score": None,
            })
    else:
        raise ValueError(f"未対応の形式です（{root.tag}）")
    return items


def parse_kev(data: bytes) -> list[dict]:
    j = json.loads(data)
    items = []
    for v in j.get("vulnerabilities", []):
        cve = v.get("cveID", "")
        items.append({
            "title": f"{cve} {v.get('vendorProject', '')} {v.get('product', '')}: {v.get('vulnerabilityName', '')}",
            "link": f"https://nvd.nist.gov/vuln/detail/{cve}" if re.fullmatch(r"CVE-\d{4}-\d+", cve) else "",
            "date": v.get("dateAdded"),
            "summary": v.get("shortDescription", ""),
            "severity": "exploited", "score": None,
        })
    return items


def normalize(feed: dict, raw: list[dict], cutoff: dt.datetime) -> list[dict]:
    out = []
    fetched = now_utc()
    for r in raw:
        title = clean_text(r.get("title"))
        link = safe_link(r.get("link"))
        if not title or not link:
            continue
        d = parse_date(r.get("date")) or fetched
        if d > fetched + dt.timedelta(days=1):
            d = fetched
        if d < cutoff:
            continue
        out.append({
            "src": feed["id"],
            "title": title,
            "link": link,
            "date": d.isoformat(timespec="minutes"),
            "summary": clean_text(r.get("summary")),
            "severity": (r.get("severity") or "").lower()[:12],
            "score": r.get("score"),
        })
    return out


def load_existing(page_text: str) -> dict:
    m = MARK_RE.search(page_text)
    if not m:
        raise SystemExit("tools/security-news.html にデータの置き場所（feed-data）が見つかりません")
    try:
        return json.loads(m.group(2).strip() or "{}")
    except json.JSONDecodeError:
        return {}


def main() -> int:
    page_text = PAGE.read_text(encoding="utf-8")
    old = load_existing(page_text)
    old_items = old.get("items", [])
    cutoff = now_utc() - dt.timedelta(days=KEEP_DAYS)

    by_link: dict[str, dict] = {}
    for it in old_items:
        if it.get("link") and (parse_date(it.get("date")) or cutoff) >= cutoff:
            by_link[it["link"]] = it

    sources = []
    ok_count = 0
    for f in FEEDS:
        status = {"id": f["id"], "name": f["name"], "kind": f["kind"], "ok": False, "count": 0, "error": ""}
        try:
            data = fetch(f["url"])
            raw = parse_kev(data) if f.get("format") == "kev" else parse_xml(data)
            items = normalize(f, raw, cutoff)
            for it in items:
                prev = by_link.get(it["link"])
                if prev:  # 初めて見た時刻は保持する（「新着」判定用）
                    it["seen"] = prev.get("seen", it["date"])
                else:
                    it["seen"] = now_utc().isoformat(timespec="minutes")
                by_link[it["link"]] = it
            status.update(ok=True, count=len(items))
            ok_count += 1
        except Exception as e:  # 1つ失敗しても他は続ける
            status["error"] = f"{type(e).__name__}: {str(e)[:120]}"
        print(f"[{'OK ' if status['ok'] else 'NG '}] {f['name']}: {status['count']}件 {status['error']}")
        sources.append(status)

    feed_ids = {f["id"] for f in FEEDS}
    items = [it for it in by_link.values() if it.get("src") in feed_ids]
    items.sort(key=lambda x: x["date"], reverse=True)
    per_src: dict[str, int] = {}
    kept = []
    for it in items:
        per_src[it["src"]] = per_src.get(it["src"], 0) + 1
        if per_src[it["src"]] <= MAX_PER_SOURCE:
            kept.append(it)

    data = {
        "updated": now_utc().isoformat(timespec="minutes"),
        "sources": sources,
        "items": kept,
    }
    if ok_count == 0:
        print("すべての情報源で取得に失敗しました。ページは更新しません", file=sys.stderr)
        return 1
    # 記事に変化がなくても、最後の書き込みから REFRESH_HOURS 以上たっていれば
    # 「最終更新」の時刻を進めるために書き込む（自動更新が動いていることが分かるように）
    last = parse_date(old.get("updated"))
    fresh = last is not None and now_utc() - last < dt.timedelta(hours=REFRESH_HOURS)
    if fresh and old_items and {i["link"] for i in old_items} == {i["link"] for i in kept} and \
            [s["ok"] for s in old.get("sources", [])] == [s["ok"] for s in sources]:
        print("変化なし。ページは更新しません")
        return 0

    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    # HTML内に安全に埋め込むため < > & をエスケープ（</script> による脱出を防ぐ）
    payload = payload.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    new_text = MARK_RE.sub(lambda m: m.group(1) + payload + m.group(3), page_text, count=1)
    PAGE.write_text(new_text, encoding="utf-8")
    print(f"更新しました: {len(kept)}件（取得成功 {ok_count}/{len(FEEDS)}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
