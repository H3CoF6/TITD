#!/usr/bin/env python3
"""对单个 QQ 安装包运行离线签名列表提取，输出统一 result JSON。

平台：win_x64 / macos / linux_x64 / linux_arm64。
每个包只下载一次；macOS 在同一个 job 内分别提取 x86_64 与 arm64。
错误不会让进程非零退出：会写 status=error 的 result，供汇总表展示。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_lines(path: Path) -> list[str]:
    return [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def run_extractor(args: list[str], timeout: int = 300) -> tuple[int, str, str]:
    proc = subprocess.run(
        [sys.executable, *args],
        cwd=str(HERE),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout, proc.stderr


def tail(text: str, limit: int = 4000) -> str:
    return text if len(text) <= limit else text[-limit:]


def parse_list_files(out_dir: Path) -> list[dict]:
    rows = []
    for p in sorted(out_dir.glob("list_*.txt")):
        m = re.match(r"list_(\d+)_([0-9a-f]+)\.txt$", p.name)
        if not m:
            continue
        cmds = read_lines(p)
        rows.append({
            "name": p.name,
            "func": m.group(2),
            "count": len(cmds),
            "commands": cmds,
        })
    return rows


def make_macos_table(lists: list[dict]) -> dict | None:
    """按函数/条数自动识别 macOS 三组列表（不同版本条数会变）。

    同一函数同时构造的两组是 FGESDK 的 mode3 覆盖表 + mode2 基础表（较大者为
    mode3）；独立的较大列表是 SecuritySignManager（7.0.6=152，6.9.x=99），
    其余小列表是 freetype/业务列表或回调，仅在能贡献新命令时并入。
    """
    groups: dict[str, list[dict]] = {}
    for lst in lists:
        groups.setdefault(lst["func"], []).append(lst)
    pairs = [g for g in groups.values()
             if len(g) == 2 and min(x["count"] for x in g) >= 20]
    if not pairs:
        return None
    pair = max(pairs, key=lambda g: max(x["count"] for x in g))
    mode3_list = max(pair, key=lambda x: x["count"])
    base_list = min(pair, key=lambda x: x["count"])
    mode3 = set(mode3_list["commands"])
    sign = mode3 | set(base_list["commands"])
    pair_funcs = {x["func"] for x in pair}
    separate = [x for x in lists
                if x["func"] not in pair_funcs and x["count"] >= 20]
    security_count = callback_count = 0
    if separate:
        security = max(separate, key=lambda x: x["count"])
        sign |= set(security["commands"])
        security_count = security["count"]
        callbacks = [x for x in separate
                     if x is not security and x["count"] < security["count"]
                     and set(x["commands"]) <= set(security["commands"])]
        callback_count = max((x["count"] for x in callbacks), default=0)
    return {
        "mode3": sorted(mode3),
        "mode2": sorted(sign - mode3),
        "roles": {
            "fg_mode3": mode3_list["count"],
            "fg_mode2_base": base_list["count"],
            "security": security_count,
            "callback": callback_count,
        },
    }

def extract_windows(asset: Path, out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    code, stdout, stderr = run_extractor([
        str(HERE / "extract_windows_sign_list.py"), str(asset),
        "--out-dir", str(out_dir),
    ])
    summary_path = out_dir / "summary.json"
    if code != 0 or not summary_path.exists():
        raise RuntimeError(f"extract_windows_sign_list exit={code}\n{tail(stdout)}\n{tail(stderr)}")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    roles = {}
    for role in ("mode3", "mode2", "security", "callback"):
        info = summary.get("lists", {}).get(role)
        if not info:
            continue
        p = Path(info["path"])
        if not p.is_absolute():
            p = (Path.cwd() / p).resolve()
        cmds = read_lines(p)
        roles[role] = {"count": len(cmds), "commands": cmds}
    m3 = set(roles.get("mode3", {}).get("commands", []))
    m2 = set(roles.get("mode2", {}).get("commands", []))
    sec = set(roles.get("security", {}).get("commands", []))
    cb = set(roles.get("callback", {}).get("commands", []))
    sign = m3 | m2 | sec | cb
    table = {
        "mode3": sorted(m3),
        "mode2": sorted(sign - m3),
        "roles": {k: v["count"] for k, v in roles.items()},
    }
    return {
        "status": "ok",
        "lists": {k: v["count"] for k, v in roles.items()},
        "table": table,
        "stdout_tail": tail(stdout, 1500),
    }


def extract_macos(asset: Path, out_dir: Path) -> dict:
    arches = {}
    errors = []
    for arch in ("x86_64", "arm64"):
        adir = out_dir / arch
        adir.mkdir(parents=True, exist_ok=True)
        code, stdout, stderr = run_extractor([
            str(HERE / "extract_macos_sign_list.py"), str(asset),
            "--arch", arch, "--out-dir", str(adir),
        ])
        if code != 0:
            errors.append(f"{arch}: exit={code}: {tail(stderr, 1000)}")
            arches[arch] = {"status": "error", "error": tail(stderr, 1500)}
            continue
        lists = parse_list_files(adir)
        table = make_macos_table(lists)
        # 保留全部候选列表的命令，便于版本间对比；体积很小
        arches[arch] = {
            "status": "ok",
            "list_counts": {lst["name"]: lst["count"] for lst in lists},
            "lists": {lst["name"]: lst["commands"] for lst in lists},
            "table": table,
            "stdout_tail": tail(stdout, 1000),
        }
    status = "ok" if all(a["status"] == "ok" for a in arches.values()) else (
        "partial" if any(a["status"] == "ok" for a in arches.values()) else "error")
    return {
        "status": status,
        "arches": arches,
        "error": "; ".join(errors) if errors else None,
    }


def extract_linux(asset: Path, out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    code, stdout, stderr = run_extractor([
        str(HERE / "extract_linux_sign_list.py"), str(asset),
        "--out-dir", str(out_dir),
    ])
    summary_path = out_dir / "summary.json"
    union_path = out_dir / "sign_union.txt"
    if code != 0 or not summary_path.exists() or not union_path.exists():
        raise RuntimeError(f"extract_linux_sign_list exit={code}\n{tail(stdout)}\n{tail(stderr)}")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    sign = read_lines(union_path)
    list_counts = {}
    for p in sorted(out_dir.glob("list_*.txt")):
        if p.name == "list_union.txt":
            continue
        list_counts[p.name] = len(read_lines(p))
    return {
        "status": "ok",
        "arch": summary.get("arch"),
        "list_counts": list_counts,
        "sign_union_count": len(sign),
        "table": {"mode3": sorted(sign), "mode2": []},
        "summary_functions": summary.get("functions", []),
        "stdout_tail": tail(stdout, 1500),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--asset", type=Path, required=True)
    ap.add_argument("--platform", required=True,
                    choices=["win_x64", "macos", "linux_x64", "linux_arm64"])
    ap.add_argument("--asset-name", required=True)
    ap.add_argument("--source", default="")
    ap.add_argument("--version", default="")
    ap.add_argument("--needs-sign", action="store_true")
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--result-name", default="result.json")
    args = ap.parse_args()

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    result_path = out_dir / args.result_name
    started = time.time()
    result = {
        "platform": args.platform,
        "asset": args.asset_name,
        "source": args.source,
        "version": args.version,
        "needs_sign": args.needs_sign,
        "asset_size": args.asset.stat().st_size,
        "sha256": sha256_file(args.asset),
        "status": "error",
        "error": None,
    }
    try:
        if args.platform == "win_x64":
            data = extract_windows(args.asset, out_dir / "work")
        elif args.platform == "macos":
            data = extract_macos(args.asset, out_dir / "work")
        else:
            data = extract_linux(args.asset, out_dir / "work")
        result.update(data)
    except Exception as exc:  # noqa: BLE001
        result["status"] = "error"
        result["error"] = str(exc)
        print(f"ERROR: {exc}", file=sys.stderr)
    result["duration_sec"] = round(time.time() - started, 1)
    result_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    print(f"result: {result_path} status={result['status']} duration={result['duration_sec']}s")
    if result["status"] == "error":
        print(result["error"])


if __name__ == "__main__":
    main()
