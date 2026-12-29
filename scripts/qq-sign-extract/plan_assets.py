#!/usr/bin/env python3
"""生成签名列表扫描计划：Rodert/qq-versions 全量 release（五端）+ im.qq.com 最新安装包。

五端定义：windows-x64、macos（dmg 同时跑 x64/arm64）、linux-x64、linux-arm64。
只挑能被提取脚本处理的资产：
  - Windows x64: *_x64_01.exe
  - macOS: *.dmg（universal，后续拆 x64/arm64 分别提取）
  - Linux x64: *.deb 且文件名含 _amd64_
  - Linux arm64: *.deb 且文件名含 _arm64_
按 (文件名, 大小, digest) 去重，避免多个 release 重复下载同一文件。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.request
from collections import Counter
from pathlib import Path

REPO = "Rodert/qq-versions"
API = f"https://api.github.com/repos/{REPO}/releases?per_page=100"
PC_CONFIGS = [
    "https://im.qq.com/proxy/domain/qq-web.cdn-go.cn/im.qq.com_new/latest/rainbow/pcConfig.json",
    "https://qq-web.cdn-go.cn/im.qq.com_new/latest/rainbow/pcConfig.json",
]
UA = "WeQ-sign-scan/1.0 (+https://github.com/H3CoF6/TITD)"


def fetch_json(url: str, headers: dict | None = None, timeout: int = 45):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as res:
        return json.loads(res.read().decode("utf-8"))


def classify(name: str) -> tuple[str, str] | None:
    low = name.lower()
    if low.endswith(".exe") and re.search(r"_x64_01\.exe$", low):
        return "win_x64", "exe"
    if low.endswith(".dmg"):
        return "macos", "dmg"
    if low.endswith(".deb") and "_amd64_" in low:
        return "linux_x64", "deb"
    if low.endswith(".deb") and "_arm64_" in low:
        return "linux_arm64", "deb"
    return None


def make_entry(platform: str, fmt: str, name: str, url: str, size: int, source: str,
               version: str, needs_sign: bool, digest: str = "") -> dict:
    return {
        "platform": platform,
        "format": fmt,
        "asset": name,
        "url": url,
        "size": size,
        "source": source,
        "version": version,
        "needs_sign": needs_sign,
        "digest": digest,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=Path("plan.json"))
    ap.add_argument("--skip-latest", action="store_true")
    args = ap.parse_args()

    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    releases = fetch_json(API, headers)
    releases.sort(key=lambda r: r.get("published_at") or r.get("created_at") or "", reverse=True)

    selected: list[dict] = []
    seen: dict[tuple, dict] = {}
    skipped = Counter()
    skipped_examples: list[str] = []
    duplicate_count = 0

    for rel in releases:
        tag = rel.get("tag_name", "")
        for asset in rel.get("assets", []):
            name = asset.get("name", "")
            if name == "SHA256SUMS.txt" or name.endswith(".txt"):
                continue
            cls = classify(name)
            if not cls:
                skipped[name.rsplit(".", 1)[-1].lower()] += 1
                if len(skipped_examples) < 30:
                    skipped_examples.append(name)
                continue
            key = (name, asset.get("size", 0), asset.get("digest") or "")
            if key in seen:
                seen[key]["sources"].append(tag)
                duplicate_count += 1
                continue
            platform, fmt = cls
            entry = make_entry(
                platform, fmt, name,
                asset.get("browser_download_url") or "",
                int(asset.get("size") or 0),
                f"release:{tag}",
                tag,
                False,
                asset.get("digest") or "",
            )
            entry["sources"] = [tag]
            seen[key] = entry
            selected.append(entry)

    # pcConfig 的最新版安装包（qqdl 直链需要临时签名）
    latest_summary = {}
    if not args.skip_latest:
        pc = None
        for url in PC_CONFIGS:
            try:
                pc = fetch_json(url)
                latest_summary["pc_config_url"] = url
                break
            except Exception as exc:  # noqa: BLE001
                print(f"warn: {url}: {exc}", file=sys.stderr)
        if pc:
            latest_summary["versions"] = {
                "Windows": (pc.get("Windows") or {}).get("version"),
                "Linux": (pc.get("Linux") or {}).get("version"),
                "macOS": (pc.get("macOS") or {}).get("version"),
            }
            candidates = []
            win = pc.get("Windows") or {}
            if win.get("ntDownloadX64Url"):
                candidates.append(("win_x64", "exe", win["ntDownloadX64Url"], win.get("version", "")))
            mac = pc.get("macOS") or {}
            if mac.get("downloadUrl"):
                candidates.append(("macos", "dmg", mac["downloadUrl"], mac.get("version", "")))
            linux = pc.get("Linux") or {}
            ver = linux.get("version", "")
            for plat, key in (("linux_x64", "x64DownloadUrl"), ("linux_arm64", "armDownloadUrl")):
                deb = (linux.get(key) or {}).get("deb")
                if deb:
                    candidates.append((plat, "deb", deb, ver))
            for platform, fmt, url, version in candidates:
                name = url.rsplit("/", 1)[-1].split("?", 1)[0]
                key = (name, 0, "")
                existing_names = {(e["asset"], e.get("size", 0)) for e in selected}
                if any(e["asset"] == name for e in selected):
                    print(f"latest asset already in releases, skip: {name}", file=sys.stderr)
                    continue
                entry = make_entry(platform, fmt, name, url, 0,
                                   "im.qq.com/latest", str(version), True)
                entry["sources"] = ["im.qq.com/latest"]
                selected.append(entry)

    for idx, entry in enumerate(selected, 1):
        digest = hashlib.sha1(entry["asset"].encode("utf-8")).hexdigest()[:6]
        entry["id"] = f"{entry['platform']}-{idx:03d}-{digest}"

    counts = Counter(e["platform"] for e in selected)
    plan = {
        "repo": REPO,
        "release_count": len(releases),
        "entries": selected,
        "counts": dict(counts),
        "duplicate_assets_skipped": duplicate_count,
        "unsupported_skipped": dict(skipped),
        "unsupported_examples": skipped_examples,
        "latest": latest_summary,
    }
    args.out.write_text(json.dumps(plan, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # 给 GitHub Actions 输出 matrix
    matrix = json.dumps(selected, ensure_ascii=False, separators=(",", ":"))
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as f:
            f.write(f"matrix={matrix}\n")
            f.write(f"count={len(selected)}\n")

    md = [
        "## 签名扫描计划",
        f"- releases: {len(releases)}；入选资产：{len(selected)}；按文件去重跳过：{duplicate_count}",
        f"- 五端数量：{dict(counts)}",
        f"- 未处理类型（非五端/非 deb）：{dict(skipped)}",
        f"- 最新版：{latest_summary.get('versions')}",
        "",
        "| # | 平台 | 格式 | 资产 | 大小(MB) | 来源 |",
        "| ---: | --- | --- | --- | ---: | --- |",
    ]
    for idx, e in enumerate(selected, 1):
        md.append(f"| {idx} | {e['platform']} | {e['format']} | {e['asset']} | "
                  f"{(e['size'] / 1e6):.1f} | {e['source']} |")
    print("\n".join(md[:30]))
    if len(md) > 30:
        print(f"... 共 {len(selected)} 条，详见 {args.out}")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write("\n".join(md) + "\n")


if __name__ == "__main__":
    main()
