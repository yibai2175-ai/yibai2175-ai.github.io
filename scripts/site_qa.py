#!/usr/bin/env python3
"""Automated static site QA for yibai2175-ai.github.io.

Verifies HTML count, JSON-LD validity, sitemap.xml integrity, reciprocal
EN/JP hreflang pairs, zero raw CJK outside jp/, zero secrets, zero stale
promo strings on normalized Hub v12 surfaces, valid local /assets/ image
references, zero raw minmax(>=240px) grid overflow rules, and `node --check`
on every inline <script> in /tools/*/index.html and interactive report pages.
"""

from __future__ import annotations

import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

BASE_URL = "https://yibai2175-ai.github.io"
ROOT = Path(__file__).resolve().parent.parent

EXPECTED_HTML_COUNT = 133
STANDALONE_DEMO_PREFIX = "demos/newyear-2027/"
EXPECTED_DEMO_HTMLS = (
    "demos/newyear-2027/index.html",
    "demos/newyear-2027/standard.html",
    "demos/newyear-2027/keepsake.html",
    "demos/newyear-2027/cn-standard.html",
    "demos/newyear-2027/cn-keepsake.html",
)
EXPECTED_OG_SIZE = (1200, 630)
EXPECTED_SITEMAP_COUNT = 135
EXPECTED_RECIPROCAL_HREFLANG = 60
EXPECTED_TOOL_PAGES = 30
MIN_DEVTO_PNG_COUNT = 47
EXPECTED_REPORT_PNGS = (
    "bench_18_rfc9728_matrix.png",
    "bench_18_token_budget.png",
    "bench_18_failure_modes.png",
    "bench_40_rfc9728_matrix.png",
    "bench_40_failure_modes.png",
    "bench_40_oauth_vs_public.png",
    "bench_52_rfc9728_matrix.png",
    "bench_52_failure_modes.png",
    "bench_52_oauth_vs_public.png",
)

REDIRECT_STUBS = {
    "claim/index.html",
    "lab/index.html",
    "mcp/index.html",
    "store/index.html",
}

BINARY_SUFFIXES = {
    ".png",
    ".ico",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".woff",
    ".woff2",
    ".pdf",
    ".zip",
}

SKIP_DIRS = {".git", "node_modules", "__pycache__"}

# Use unicode escapes so this script itself contains zero raw CJK characters.
CJK_RE = re.compile(
    r"[\u3000-\u303f\u3040-\u309f\u30a0-\u30ff"
    r"\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uff00-\uffef]"
)

# Build prefixes via concatenation to avoid false-positive self-matches.
SECRET_PATTERNS = [
    ("github_token", re.compile(r"gh" r"[pousr]_[A-Za-z0-9]{20,}")),
    ("github_pat", re.compile(r"github" r"_pat_[A-Za-z0-9_]{20,}")),
    ("aws_key", re.compile(r"AK" r"IA[0-9A-Z]{16}")),
    ("api_sk_dash", re.compile(r"sk-" r"(?:proj|ant|live)-[A-Za-z0-9_-]{16,}")),
    ("stripe_sk_live", re.compile(r"sk_" r"live_[A-Za-z0-9]{16,}")),
    ("stripe_rk_live", re.compile(r"rk_" r"live_[A-Za-z0-9]{16,}")),
    ("slack_token", re.compile(r"xo" r"x[baprs]-[A-Za-z0-9-]{16,}")),
    ("google_api_key", re.compile(r"AI" r"za[0-9A-Za-z_-]{30,}")),
    ("private_key", re.compile(r"-----BEGIN " r"(?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("devto_key_literal", re.compile(r"DEVTO_RAW_API_KEY" r"\s*=\s*['\"]?[A-Za-z0-9]{12,}")),
]

STALE_PROMO_RE = re.compile(
    "|".join(
        [
            r"Pack 06 v[1-5](?:\.\d+)?\b",
            r"Pack 02 v[12](?:\.\d+)?\b",
            r"Bundle v[1-4](?:\.\d+)?\b",
            r"Mega-Bundle v(?:[1-5](?:\.\d+)?|6\.[0-3])\b",
            r"\b(?:6|8|10|12|14|16|18|20|22)-Model Lab\b",
            r"/lab v(?:[1-5]\.\d+|6\.0)\b",
            r"ActionBridge MCP v(?:1\.\d+|2\.[01])\b",
            r"(?:8|12|14|16|18|20)\s+templates?\s*/\s*(?:24|36|42|48|54|60)\s+tools?",
            r"(?:10|12|14|16)\s+MIT\s+repos?",
            r"\b(?:16|18|20)\s+(?:Production|audited|verified|production|concise)\b",
            r"\b(?:16|18|20)/(?:16|18|20)\s+automated\s+self-tests\b",
            r"\b(?:36|48|54|60)\s+policy-guarded\s+tools\b",
            r"\b(?:6|10)\s+(?:public|live)\s+tools\b",
            r"Cross-Audit\s+(?:SymPy\s+)?Kit\s+v[12]\.\d+\b",
            r"\b5\s+deterministic\s+Python\s*\+\s*SymPy\s+CLI\s+tools\b",
            r'with element "\s*\+\s*d\s*\+\s*"A defines',
        ]
    ),
    re.IGNORECASE,
)

JSONLD_RE = re.compile(
    r'<script\b[^>]*type=["\']application/ld\+json["\'][^>]*>(.*?)</script>',
    re.IGNORECASE | re.DOTALL,
)
SCRIPT_RE = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)
HREFLANG_TAG_RE = re.compile(r'<link\b[^>]*rel=["\']alternate["\'][^>]*>', re.IGNORECASE)
HREFLANG_ATTR_RE = re.compile(r'hreflang=["\']([^"\']+)["\']', re.IGNORECASE)
HREF_ATTR_RE = re.compile(r'href=["\']([^"\']+)["\']', re.IGNORECASE)
RAW_MINMAX_RE = re.compile(r"minmax\(\s*(\d{3,})px\b", re.IGNORECASE)
REPORT_SCRIPT_PAGES = (
    "reports/mcp-2026-compliance-benchmark/index.html",
    "jp/reports/mcp-2026-compliance-benchmark/index.html",
    "jp/tools/mcp-cors-308-middleware-generator/index.html",
    "jp/tools/mcp-token-cost-roi-calculator/index.html",
    "jp/tools/mcp-tool-poisoning-scanner/index.html",
    "jp/tools/rfc9728-prm-json-generator/index.html",
    "jp/tools/mcp-jwt-aud-pkce-inspector/index.html",
    "jp/tools/mcp-stdio-to-streamable-http-migrator/index.html",
    "jp/tools/mcp-error-cors-redirect-simulator/index.html",
    "jp/tools/mcp-sse-to-streamable-http-migrator/index.html",
    "jp/tools/mcp-oauth-scope-matrix-designer/index.html",
    "jp/tools/mcp-dcr-cimd-registration-advisor/index.html",
    "jp/tools/mcp-compliance-readiness-scorecard/index.html",
    "jp/tools/mcp-token-budget-calculator/index.html",
    "jp/tools/rfc9728-generator/index.html",
    "jp/tools/claude-cursor-mcp-config-builder/index.html",
    "jp/tools/si-units-latex-checker/index.html",
    "jp/tools/mcp-security-scanner/index.html",
    "jp/tools/mcp-schema-diff/index.html",
    "jp/tools/bibtex-citation-auditor/index.html",
    "jp/tools/migration-roi-calculator/index.html",
    "jp/tools/mcp-config-doctor/index.html",
    "jp/tools/openapi-to-mcp-preview/index.html",
    "jp/tools/skill-md-converter/index.html",
    "jp/tools/oauth21-pkce-s256-generator/index.html",
    "jp/tools/arxiv-preflight-checker/index.html",
    "jp/tools/fresnel-and-qho-calculator/index.html",
    "jp/tools/latex-physics-template-generator/index.html",
    "jp/tools/mcp-jsonrpc-tester/index.html",
    "jp/tools/mcp-latency-and-sla-estimator/index.html",
    "jp/tools/physics-latex-checker/index.html",
    "jp/tools/sympy-physics-verifier-cheatsheet/index.html",
)
LOCAL_IMG_RE = re.compile(
    r'<img\b[^>]*\bsrc=["\']((?:https://yibai2175-ai\.github\.io)?/assets/[^"\']+)["\']',
    re.IGNORECASE,
)
META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
META_KEY_RE = re.compile(r'\b(?:property|name)=["\']([^"\']+)["\']', re.IGNORECASE)
META_CONTENT_RE = re.compile(r'\bcontent=["\']([^"\']*)["\']', re.IGNORECASE)


def iter_repo_files() -> list[Path]:
    files: list[Path] = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(ROOT).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        files.append(path)
    return files


def page_url_for_html(path: Path) -> str:
    rel = "/" + path.relative_to(ROOT).as_posix()
    if rel.endswith("index.html"):
        return BASE_URL + rel[: -len("index.html")]
    return BASE_URL + rel


def main() -> int:
    errors: list[str] = []
    files = iter_repo_files()
    all_html_files = [p for p in files if p.suffix.lower() == ".html"]
    demo_html_files = [
        p for p in all_html_files if p.relative_to(ROOT).as_posix().startswith(STANDALONE_DEMO_PREFIX)
    ]
    html_files = [
        p for p in all_html_files if not p.relative_to(ROOT).as_posix().startswith(STANDALONE_DEMO_PREFIX)
    ]

    demo_rels = tuple(sorted(p.relative_to(ROOT).as_posix() for p in demo_html_files))
    if demo_rels != tuple(sorted(EXPECTED_DEMO_HTMLS)):
        errors.append(f"DEMO_HTMLS={demo_rels} (expected {sorted(EXPECTED_DEMO_HTMLS)})")
    demo_index = ROOT / "demos/newyear-2027/index.html"
    if demo_index.is_file():
        demo_idx_txt = demo_index.read_text(encoding="utf-8")
        if not re.search(r'<meta[^>]+name=["\']robots["\'][^>]+content=["\'][^"\']*noindex[^"\']*nofollow', demo_idx_txt, re.I):
            errors.append("DEMO_INDEX_MISSING_NOINDEX_NOFOLLOW")

    # 1. Exact main-site HTML count & JSON-LD validity
    if len(html_files) != EXPECTED_HTML_COUNT:
        errors.append(f"HTML_COUNT={len(html_files)} (expected {EXPECTED_HTML_COUNT})")

    bad_jsonld: list[str] = []
    missing_jsonld: list[str] = []
    valid_jsonld_blocks = 0

    for p in html_files:
        rel = p.relative_to(ROOT).as_posix()
        txt = p.read_text(encoding="utf-8")
        blocks = JSONLD_RE.findall(txt)
        if not blocks:
            if rel in REDIRECT_STUBS and 'http-equiv="refresh"' in txt.lower():
                continue
            missing_jsonld.append(rel)
            continue
        for idx, block in enumerate(blocks):
            try:
                json.loads(block.strip())
                valid_jsonld_blocks += 1
            except json.JSONDecodeError as exc:
                bad_jsonld.append(f"{rel}#{idx}: {exc}")

    if bad_jsonld:
        errors.append(f"BAD_JSONLD={bad_jsonld}")
    if missing_jsonld:
        errors.append(f"MISSING_JSONLD={missing_jsonld}")

    # 2. sitemap.xml count & local target existence
    sitemap_path = ROOT / "sitemap.xml"
    sitemap_ok = 0
    sitemap_total = 0
    sitemap_missing: list[str] = []
    sitemap_non_local: list[str] = []
    if not sitemap_path.exists():
        errors.append("MISSING sitemap.xml")
    else:
        tree = ET.parse(sitemap_path)
        ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
        locs = [el.text.strip() for el in tree.findall(".//sm:loc", ns) if el.text]
        sitemap_total = len(locs)
        if sitemap_total != EXPECTED_SITEMAP_COUNT:
            errors.append(f"SITEMAP_COUNT={sitemap_total} (expected {EXPECTED_SITEMAP_COUNT})")
        if len(locs) != len(set(locs)):
            errors.append("SITEMAP_DUPLICATE_LOCS")
        for loc in locs:
            if not loc.startswith(BASE_URL):
                sitemap_non_local.append(loc)
                continue
            sub = loc[len(BASE_URL) :]
            if sub in ("", "/"):
                target = ROOT / "index.html"
            elif sub.endswith("/"):
                target = ROOT / sub.lstrip("/") / "index.html"
            else:
                target = ROOT / sub.lstrip("/")
            if target.exists():
                sitemap_ok += 1
            else:
                sitemap_missing.append(loc)
        if sitemap_non_local:
            errors.append(f"SITEMAP_NON_LOCAL={sitemap_non_local}")
        if sitemap_missing:
            errors.append(f"SITEMAP_MISSING={sitemap_missing}")

    # 3. Reciprocal hreflang EN/JP pairs
    hreflang_map: dict[str, dict[str, str]] = {}
    for p in html_files:
        txt = p.read_text(encoding="utf-8")
        links: dict[str, str] = {}
        for m in HREFLANG_TAG_RE.finditer(txt):
            tag = m.group(0)
            hl = HREFLANG_ATTR_RE.search(tag)
            hf = HREF_ATTR_RE.search(tag)
            if hl and hf:
                links[hl.group(1).lower()] = hf.group(1)
        if links:
            hreflang_map[page_url_for_html(p)] = links

    reciprocal_pairs: set[tuple[str, str]] = set()
    for url, links in hreflang_map.items():
        en = links.get("en")
        ja = links.get("ja")
        if en and ja and en in hreflang_map and ja in hreflang_map:
            if hreflang_map[en].get("ja") == ja and hreflang_map[ja].get("en") == en:
                reciprocal_pairs.add((en, ja))

    if len(reciprocal_pairs) != EXPECTED_RECIPROCAL_HREFLANG:
        errors.append(
            f"RECIPROCAL_HREFLANG={len(reciprocal_pairs)} (expected {EXPECTED_RECIPROCAL_HREFLANG})"
        )

    # 4. Zero raw CJK outside jp/
    non_jp_cjk: list[str] = []
    # 5. Zero secrets anywhere in repo text files
    secrets_found: list[str] = []

    for p in files:
        if p.suffix.lower() in BINARY_SUFFIXES:
            continue
        rel = p.relative_to(ROOT).as_posix()
        try:
            txt = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        if not rel.startswith("jp/") and not rel.startswith(STANDALONE_DEMO_PREFIX):
            match = CJK_RE.search(txt)
            if match:
                non_jp_cjk.append(f"{rel} (char U+{ord(match.group(0)):04X})")

        for label, rx in SECRET_PATTERNS:
            if rx.search(txt):
                secrets_found.append(f"{rel} ({label})")

    if non_jp_cjk:
        errors.append(f"NON_JP_CJK={non_jp_cjk}")
    if secrets_found:
        errors.append(f"SECRETS={secrets_found}")

    # 6. Zero stale promo strings on normalized Hub v12 surfaces
    promo_targets: list[Path] = []
    for rel in ("index.html", "jp/index.html", "tools/index.html"):
        candidate = ROOT / rel
        if candidate.exists():
            promo_targets.append(candidate)
    promo_targets.extend(sorted((ROOT / "tools").glob("*/index.html")))
    promo_targets.extend(sorted((ROOT / "case-studies").glob("*/index.html")))
    promo_targets.extend(sorted((ROOT / "jp/case-studies").glob("*/index.html")))

    stale_hits: list[str] = []
    for p in promo_targets:
        rel = p.relative_to(ROOT).as_posix()
        txt = p.read_text(encoding="utf-8")
        for m in STALE_PROMO_RE.finditer(txt):
            stale_hits.append(f"{rel}: {m.group(0)}")

    if stale_hits:
        errors.append(f"LEFTOVER_STALE={len(stale_hits)} -> {stale_hits[:10]}")

    # 7. Zero broken local <img src="/assets/..."> references
    asset_imgs_checked = 0
    broken_imgs: list[str] = []
    for p in html_files:
        rel = p.relative_to(ROOT).as_posix()
        txt = p.read_text(encoding="utf-8")
        for src in LOCAL_IMG_RE.findall(txt):
            asset_imgs_checked += 1
            local_rel = src.removeprefix(BASE_URL).split("?", 1)[0].split("#", 1)[0].lstrip("/")
            if not (ROOT / local_rel).is_file():
                broken_imgs.append(f"{rel} -> {src}")

    if broken_imgs:
        errors.append(f"BROKEN_ASSET_IMGS={broken_imgs}")

    devto_png_count = len(list((ROOT / "assets" / "devto").glob("*.png")))
    if devto_png_count < MIN_DEVTO_PNG_COUNT:
        errors.append(
            f"DEVTO_PNG_COUNT={devto_png_count} (expected >={MIN_DEVTO_PNG_COUNT})"
        )

    reports_dir = ROOT / "assets" / "reports"
    missing_report_pngs = [
        name
        for name in EXPECTED_REPORT_PNGS
        if not (reports_dir / name).is_file() or (reports_dir / name).stat().st_size == 0
    ]
    report_png_count = len(list(reports_dir.glob("*.png"))) if reports_dir.is_dir() else 0
    if missing_report_pngs:
        errors.append(f"MISSING_REPORT_PNGS={missing_report_pngs}")

    # 8. `node --check` on every inline <script> inside all 30 /tools/*/index.html + interactive report pages
    tool_pages = sorted((ROOT / "tools").glob("*/index.html"))
    if len(tool_pages) != EXPECTED_TOOL_PAGES:
        errors.append(f"TOOL_PAGES={len(tool_pages)} (expected {EXPECTED_TOOL_PAGES})")

    script_check_pages = list(tool_pages)
    for rel in REPORT_SCRIPT_PAGES:
        rp = ROOT / rel
        if rp.is_file():
            script_check_pages.append(rp)
        else:
            errors.append(f"MISSING_REPORT_SCRIPT_PAGE={rel}")

    inline_scripts_checked = 0
    script_failures: list[str] = []
    for p in script_check_pages:
        rel = p.relative_to(ROOT).as_posix()
        txt = p.read_text(encoding="utf-8")
        page_scripts = 0
        for idx, (attrs, body) in enumerate(SCRIPT_RE.findall(txt)):
            if re.search(r"\bsrc\s*=", attrs, re.IGNORECASE):
                continue
            if re.search(r'type=["\']application/ld\+json["\']', attrs, re.IGNORECASE):
                continue
            if not body.strip():
                continue
            page_scripts += 1
            inline_scripts_checked += 1
            suffix = ".mjs" if re.search(r'type=["\']module["\']', attrs, re.IGNORECASE) else ".js"
            with tempfile.NamedTemporaryFile(
                "w", suffix=suffix, delete=False, encoding="utf-8"
            ) as tf:
                tf.write(body)
                tmp_path = tf.name
            try:
                proc = subprocess.run(
                    ["node", "--check", tmp_path],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc.returncode != 0:
                    script_failures.append(f"{rel}#{idx}: {proc.stderr.strip()}")
            finally:
                os.unlink(tmp_path)
        if page_scripts == 0:
            script_failures.append(f"{rel}: no inline executable script found")

    if script_failures:
        errors.append(f"NODE_CHECK_FAILURES={script_failures}")

    # 9. Zero raw minmax(>=240px) not wrapped in min(..., 100%) in HTML/CSS files
    raw_minmax_hits: list[str] = []
    for p in files:
        if p.suffix.lower() not in (".html", ".css"):
            continue
        rel = p.relative_to(ROOT).as_posix()
        txt = p.read_text(encoding="utf-8")
        for m in RAW_MINMAX_RE.finditer(txt):
            px = int(m.group(1))
            if px >= 240:
                line_no = txt.count("\n", 0, m.start()) + 1
                raw_minmax_hits.append(f"{rel}:{line_no} ({m.group(0)})")

    if raw_minmax_hits:
        errors.append(f"RAW_MINMAX_OVERFLOW={len(raw_minmax_hits)} -> {raw_minmax_hits[:10]}")

    # 10. OpenGraph & Twitter large-image metadata + 1200x630 PNG validation
    missing_og_image: list[str] = []
    bad_og_assets: list[str] = []
    checked_og_assets: dict[str, tuple[int, int] | None] = {}
    og_prefix = f"{BASE_URL}/assets/og/"

    for p in html_files:
        rel = p.relative_to(ROOT).as_posix()
        txt = p.read_text(encoding="utf-8")
        meta_vals: dict[str, list[str]] = {
            "og:image": [],
            "twitter:image": [],
            "twitter:card": [],
        }
        for tag in META_TAG_RE.findall(txt):
            km = META_KEY_RE.search(tag)
            if not km:
                continue
            key = km.group(1).lower()
            if key not in meta_vals:
                continue
            cm = META_CONTENT_RE.search(tag)
            meta_vals[key].append(cm.group(1) if cm else "")

        page_issues: list[str] = []
        if len(meta_vals["og:image"]) != 1:
            page_issues.append(f"og:image={len(meta_vals['og:image'])}")
        if len(meta_vals["twitter:image"]) != 1:
            page_issues.append(f"twitter:image={len(meta_vals['twitter:image'])}")
        if meta_vals["twitter:card"] != ["summary_large_image"]:
            page_issues.append(f"twitter:card={meta_vals['twitter:card']}")
        if page_issues:
            missing_og_image.append(f"{rel} ({', '.join(page_issues)})")

        for key in ("og:image", "twitter:image"):
            for url in meta_vals[key]:
                if not url.startswith(og_prefix) or not url.endswith(".png"):
                    bad_og_assets.append(f"{rel} ({key}={url})")
                    continue
                fname = url.removeprefix(og_prefix)
                if fname not in checked_og_assets:
                    asset_path = ROOT / "assets" / "og" / fname
                    dims: tuple[int, int] | None = None
                    if not asset_path.is_file():
                        bad_og_assets.append(f"{fname}: missing on disk")
                    else:
                        data = asset_path.read_bytes()
                        if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
                            bad_og_assets.append(f"{fname}: invalid PNG header")
                        else:
                            dims = struct.unpack(">II", data[16:24])
                            if dims != EXPECTED_OG_SIZE:
                                bad_og_assets.append(f"{fname}: size={dims} (expected {EXPECTED_OG_SIZE})")
                    checked_og_assets[fname] = dims

    if missing_og_image:
        errors.append(f"MISSING_OG_IMAGE={missing_og_image}")
    if bad_og_assets:
        errors.append(f"BAD_OG_ASSETS={bad_og_assets}")

    print(f"HTML_COUNT={len(html_files)}")
    print(f"JSONLD_VALID_BLOCKS={valid_jsonld_blocks}")
    print(f"BAD_JSONLD={bad_jsonld}")
    print(f"MISSING_JSONLD={missing_jsonld}")
    print(f"SITEMAP={sitemap_ok}/{sitemap_total}")
    print(f"RECIPROCAL_HREFLANG={len(reciprocal_pairs)}/{EXPECTED_RECIPROCAL_HREFLANG}")
    print(f"NON_JP_CJK={non_jp_cjk}")
    print(f"SECRETS={secrets_found}")
    print(f"LEFTOVER_STALE={len(stale_hits)}")
    print(f"ASSET_IMGS_CHECKED={asset_imgs_checked}")
    print(f"BROKEN_ASSET_IMGS={broken_imgs}")
    print(f"DEVTO_PNG_COUNT={devto_png_count}")
    print(f"REPORT_PNG_COUNT={report_png_count}")
    print(f"MISSING_REPORT_PNGS={missing_report_pngs}")
    print(f"OG_ASSETS_VALID={sum(1 for d in checked_og_assets.values() if d == EXPECTED_OG_SIZE)}/{len(checked_og_assets)}")
    print(f"MISSING_OG_IMAGE={missing_og_image}")
    print(f"BAD_OG_ASSETS={bad_og_assets}")
    print(f"TOOL_PAGES={len(tool_pages)}")
    print(f"INLINE_SCRIPTS_CHECKED={inline_scripts_checked}")
    print(f"NODE_CHECK_FAILURES={len(script_failures)}")
    print(f"RAW_MINMAX_OVERFLOW={len(raw_minmax_hits)}")

    if errors:
        print("QA_STATUS=FAIL", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("QA_STATUS=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
