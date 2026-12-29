#!/usr/bin/env python3
"""汇总所有 result-*.json，输出 CSV / Markdown / JSON 与跨版本差异。"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import defaultdict
from pathlib import Path


def end_rows(result: dict) -> list[dict]:
    base = {
        "asset": result.get("asset", ""),
        "source": result.get("source", ""),
        "version": result.get("version", ""),
        "sha256": (result.get("sha256") or "")[:12],
        "status": result.get("status", "error"),
        "error": result.get("error") or "",
    }
    plat = result.get("platform")
    rows = []
    if plat == "macos":
        for arch, adata in (result.get("arches") or {}).items():
            end = "macos_" + arch
            if adata.get("status") != "ok":
                rows.append({**base, "end": end, "status": "error",
                             "error": adata.get("error") or base["error"],
                             "sign_count": 0, "mode2": 0, "mode3": 0,
                             "lists": "", "table": None})
                continue
            table = adata.get("table")
            if table:
                m2, m3 = len(table["mode2"]), len(table["mode3"])
                sign = m2 + m3
            else:
                m2 = m3 = 0
                sign = 0
            rows.append({**base, "end": end, "status": "ok",
                         "sign_count": sign, "mode2": m2, "mode3": m3,
                         "lists": json.dumps(adata.get("list_counts", {}), ensure_ascii=False),
                         "table": table})
    else:
        end = plat
        table = result.get("table")
        if result.get("status") != "ok" or not table:
            rows.append({**base, "end": end, "sign_count": 0, "mode2": 0, "mode3": 0,
                         "lists": "", "table": None})
        else:
            m2, m3 = len(table.get("mode2", [])), len(table.get("mode3", []))
            rows.append({**base, "end": end, "status": "ok",
                         "sign_count": m2 + m3, "mode2": m2, "mode3": m3,
                         "lists": json.dumps(result.get("lists") or result.get("list_counts") or {},
                                            ensure_ascii=False),
                         "table": table})
    return rows


def canonical(table: dict | None) -> tuple[str, list[str], list[str]] | None:
    if not table:
        return None
    m2 = sorted(table.get("mode2", []))
    m3 = sorted(table.get("mode3", []))
    raw = json.dumps([m2, m3], ensure_ascii=False)
    return hashlib.sha1(raw.encode()).hexdigest()[:12], m2, m3


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, required=True)
    args = ap.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    results = []
    for p in sorted(args.results_dir.glob("*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        if isinstance(data, dict) and "platform" in data:
            results.append(data)

    rows = []
    for r in results:
        rows.extend(end_rows(r))
    rows.sort(key=lambda r: (r["end"], r["version"], r["asset"]))

    # CSV
    cols = ["end", "asset", "version", "source", "status", "sign_count", "mode2", "mode3",
            "sha256", "lists", "error"]
    with (args.out_dir / "results.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in cols})

    # 变体分组
    variants: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        if r["status"] != "ok":
            continue
        can = canonical(r["table"])
        if not can:
            continue
        h, m2, m3 = can
        variants[r["end"]].append({
            "hash": h, "mode2": m2, "mode3": m3,
            "asset": r["asset"], "version": r["version"], "source": r["source"],
        })
    variant_summary = {}
    for end, items in sorted(variants.items()):
        groups: dict[str, dict] = {}
        for it in items:
            g = groups.setdefault(it["hash"], {
                "hash": it["hash"], "count": len(it["mode2"]) + len(it["mode3"]),
                "mode2_count": len(it["mode2"]), "mode3_count": len(it["mode3"]),
                "assets": [], "mode2": it["mode2"], "mode3": it["mode3"],
            })
            g["assets"].append({"asset": it["asset"], "source": it["source"]})
        group_list = list(groups.values())
        # 以最新（最后一条 asset? 用组内第一个来源）或最多见组为基准太复杂，只列集合
        base = max(group_list, key=lambda g: len(g["assets"]))
        base_set = set(base["mode2"]) | set(base["mode3"])
        for g in group_list:
            gs = set(g["mode2"]) | set(g["mode3"])
            g["diff_vs_most_common"] = {
                "only_here": sorted(gs - base_set)[:80],
                "missing_here": sorted(base_set - gs)[:80],
            }
        variant_summary[end] = group_list

    failures = [r for r in rows if r["status"] != "ok"]
    summary = {
        "asset_count": len(results),
        "row_count": len(rows),
        "by_end": {end: sum(1 for r in rows if r["end"] == end) for end in sorted({r["end"] for r in rows})},
        "failures": [
            {"end": r["end"], "asset": r["asset"], "source": r["source"],
             "status": r["status"], "error": r["error"][:2000]}
            for r in failures
        ],
        "variants": variant_summary,
    }
    (args.out_dir / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    md = ["## 签名扫描结果", ""]
    md.append(f"- 包数量：{len(results)}；结果行：{len(rows)}（macOS 拆 x64/arm64）；失败行：{len(failures)}")
    md.append("")
    md.append("| 端 | 资产 | 版本/来源 | 状态 | 签名数 | mode2 | mode3 | 列表计数 | 错误 |")
    md.append("| --- | --- | --- | --- | ---: | ---: | ---: | --- | --- |")
    for r in rows:
        src = r["version"] or r["source"]
        err = (r["error"] or "").replace("\n", " ")[:120]
        md.append(f"| {r['end']} | {r['asset']} | {src} | {r['status']} | "
                  f"{r['sign_count']} | {r['mode2']} | {r['mode3']} | {r.get('lists','')[:100]} | {err} |")
    md.append("")
    md.append("## 跨版本签名表变体")
    for end, groups in variant_summary.items():
        md.append(f"### {end}（{len(groups)} 个变体）")
        for g in groups:
            assets = ", ".join(a["asset"] for a in g["assets"])
            md.append(f"- `{g['hash']}`: mode2={g['mode2_count']} mode3={g['mode3_count']} "
                      f"共 {g['count']}；资产: {assets}")
            diff = g["diff_vs_most_common"]
            if diff["only_here"]:
                md.append(f"  - 仅此变体有: {diff['only_here']}")
            if diff["missing_here"]:
                md.append(f"  - 较常见变体缺: {diff['missing_here']}")
        md.append("")
    (args.out_dir / "summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md[:120]))
    import os
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a", encoding="utf-8") as f:
            f.write("\n".join(md) + "\n")


if __name__ == "__main__":
    main()
