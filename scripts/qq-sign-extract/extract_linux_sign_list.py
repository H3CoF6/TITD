#!/usr/bin/env python3
"""离线提取 Linux QQ wrapper.node 的硬编码签名命令列表（x86_64 / AArch64）。不依赖 IDA。

用法:
  python3 tmp/extract_linux_sign_list.py <wrapper.node 或 .deb> \
      --out-dir tmp/linux_lists [--baseline old_list.txt]

自动按 ELF e_machine 选择架构：
- AArch64：复用 extract_linux_arm_sign_list.py 的 adrp/add 引用扫描 + 调用分布分类。
- x86_64：从 .eh_frame_hdr 恢复函数边界；同时扫描 .rodata 命令引用和
  operator new(_Znwm) 高频调用函数，对候选函数做轻量 libc++ std::string
  写入模拟，以恢复短命令内联构造（如 OidbSvcTrpcTcp.* 分片）的完整列表。
"""
from __future__ import annotations

import argparse
import bisect
import collections
import importlib.util
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

ROOT = Path(__file__).resolve().parent
CMD_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_-]+)+|oidb_[A-Za-z0-9_]+)$")
FILE_EXT_RE = re.compile(
    r"\.(?:db|db-wal|db-shm|sqlite|sqlite3|txt|json|log|cfg|conf|ini|plist|xml|html?|css|js|"
    r"png|jpe?g|gif|webp|bmp|ico|svg|mp[34]|wav|ogg|flac|avi|mkv|mov|pdf|docx?|xlsx?|pptx?|"
    r"zip|rar|7z|gz|tar|tgz|xz|bz2|exe|dll|so|dylib|node|bin|dat|db3|key|pem|crt)$",
    re.I,
)


def is_command_like(s: str) -> bool:
    return bool(CMD_RE.match(s)) and not FILE_EXT_RE.search(s)


def _sext(value: int, bits: int) -> int:
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def _load_module(name: str, file: Path):
    spec = importlib.util.spec_from_file_location(name, file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def extract_deb_wrapper(deb: Path, workdir: Path) -> Path:
    subprocess.run(["ar", "x", str(deb.resolve())], cwd=workdir, check=True,
                   stdout=subprocess.DEVNULL)
    archives = sorted(workdir.glob("data.tar.*"))
    if not archives:
        raise SystemExit("deb 中找不到 data.tar.*")
    archive = archives[0]
    listing = subprocess.run(["tar", "-tf", str(archive)], check=True,
                             capture_output=True, text=True).stdout.splitlines()
    members = [m for m in listing if m.endswith("/wrapper.node") or m == "wrapper.node"]
    if not members:
        raise SystemExit("deb 中找不到 wrapper.node")
    members.sort(key=lambda m: (0 if "resources/app" in m else 1, len(m)))
    out = workdir / "extracted"
    out.mkdir(exist_ok=True)
    subprocess.run(["tar", "-xf", str(archive), "-C", str(out), members[0]], check=True)
    found = list(out.rglob("wrapper.node"))
    if not found:
        raise SystemExit("解包后找不到 wrapper.node")
    return found[0]


def read_sections(data: bytes):
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    raw = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
           for i in range(e_shnum)]
    stroff = raw[e_shstrndx][4]
    out = {}
    for v in raw:
        name_off = stroff + v[0]
        name = data[name_off:data.index(b"\0", name_off)].decode("latin1")
        out[name] = (v[3], v[5], v[4])  # addr, size, file offset
    return out


def function_starts_from_eh(data: bytes, sections) -> list[int]:
    addr, size, offset = sections[".eh_frame_hdr"]
    version, eh_enc, cnt_enc, table_enc = data[offset:offset + 4]
    if version != 1 or eh_enc != 0x1B or cnt_enc != 0x03 or table_enc != 0x3B:
        raise SystemExit(f"不支持的 .eh_frame_hdr 编码: "
                         f"{version}/{eh_enc:#x}/{cnt_enc:#x}/{table_enc:#x}")
    count = struct.unpack_from("<I", data, offset + 8)[0]
    table_off = offset + 12
    starts = [addr + struct.unpack_from("<i", data, table_off + i * 8)[0]
              for i in range(count)]
    starts.sort()
    return starts


class X64TextExtractor:
    """x86_64 ELF 的列表构造函数发现与恢复。"""

    def __init__(self, data: bytes):
        self.data = data
        self.sections = read_sections(data)
        self.func_starts = function_starts_from_eh(data, self.sections)
        self.cmd_at = self._enumerate_rodata_commands()
        self._old_mod = _load_module("old_x64_sign", ROOT / "extract_sign_list_offline.py")
        self._elf = self._old_mod.ELF(str_input) if False else None

    def _enumerate_rodata_commands(self) -> dict[int, str]:
        addr, size, offset = self.sections[".rodata"]
        p = offset
        end = min(len(self.data), offset + size)
        out = {}
        while p < end:
            e = self.data.find(b"\0", p, end)
            if e < 0:
                break
            raw = self.data[p:e]
            if raw and len(raw) <= 200:
                try:
                    s = raw.decode("ascii")
                except UnicodeDecodeError:
                    s = ""
                if s and is_command_like(s):
                    out[addr + (p - offset)] = s
            p = e + 1
        return out

    def function_of(self, va: int):
        i = bisect.bisect_right(self.func_starts, va) - 1
        if i < 0:
            return None
        start = self.func_starts[i]
        end = self.func_starts[i + 1] if i + 1 < len(self.func_starts) else start
        return start, end

    def set_elf(self, path: str):
        self._elf = self._old_mod.ELF(path)

    def scan_rodata_ref_candidates(self, min_sites: int = 20):
        addr, size, offset = self.sections[".text"]
        text = self.data[offset:offset + size]
        counts: dict[int, int] = {}
        # 48/4c 8d modrm(rm=101) disp32: lea reg, [rip+disp32]
        for m in re.finditer(rb"[\x48\x4c]\x8d[\x00-\xff]", text):
            modrm = m.group(0)[-1]
            if (modrm & 0xC7) != 0x05:
                continue
            i = m.start()
            if i + 7 > len(text):
                continue
            disp = struct.unpack_from("<i", text, i + 3)[0]
            pc = addr + i
            target = pc + 7 + disp
            if target not in self.cmd_at:
                continue
            fn = self.function_of(pc)
            if fn:
                counts[fn[0]] = counts.get(fn[0], 0) + 1
        return [(s, self.function_of(s)[1], c) for s, c in counts.items()
                if c >= min_sites]

    def scan_allocator_candidates(self, min_calls: int = 20):
        if self._elf is None:
            return []
        target = None
        for a, name in self._elf.plt.items():
            if name == "_Znwm":
                target = a
                break
        if target is None:
            return []
        addr, size, offset = self.sections[".text"]
        text = self.data[offset:offset + size]
        counts: dict[int, int] = {}
        for m in re.finditer(b"\xe8", text):
            i = m.start()
            if i + 5 > len(text):
                continue
            rel = struct.unpack_from("<i", text, i + 1)[0]
            pc = addr + i
            if pc + 5 + rel != target:
                continue
            fn = self.function_of(pc)
            if fn:
                counts[fn[0]] = counts.get(fn[0], 0) + 1
        return [(s, self.function_of(s)[1], c) for s, c in counts.items()
                if c >= min_calls]

    def direct_ordered_refs(self, start: int, end: int) -> list[str]:
        addr, size, offset = self.sections[".text"]
        length = min(end - start, 0x20000)
        if length <= 0:
            return []
        off = offset + (start - addr)
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        out: list[str] = []
        seen: set[str] = set()
        for ins in md.disasm(self.data[off:off + length], start):
            if ins.mnemonic != "lea" or len(ins.operands) < 2:
                continue
            op = ins.operands[1]
            if op.type == X86_OP_MEM and op.mem.base:
                if ins.reg_name(op.mem.base) in ("rip", "eip"):
                    t = ins.address + ins.size + op.mem.disp
                    s = self.cmd_at.get(t)
                    if s is not None and s not in seen:
                        seen.add(s)
                        out.append(s)
        return out

    def emulate_function(self, start: int, end: int) -> list[str]:
        if self._elf is None:
            return []
        try:
            strs, collected = self._old_mod.emulate(self._elf, start, end)
        except Exception:
            return []
        out: list[str] = []
        seen: set[str] = set()
        for s in collected:
            if is_command_like(s) and s not in seen:
                seen.add(s)
                out.append(s)
        return out

    def extract(self, min_sites: int = 20, keep_lookup: bool = False):
        results = []
        seen_funcs: set[int] = set()
        cands = self.scan_allocator_candidates(min_sites) + self.scan_rodata_ref_candidates(min_sites)
        # 先去重；优先考虑元素多的函数
        cands.sort(key=lambda x: (-x[2], x[0]))
        for start, end, sites in cands:
            if start in seen_funcs:
                continue
            seen_funcs.add(start)
            # 超大函数通常是业务初始化/分发逻辑，不是几十~几百条命令的列表构造；
            # 线性模拟会耗尽内存，直接跳过（旧版列表函数约 0x1a00，新版也远小于此）。
            if end - start > 0x20000:
                continue
            emu = self.emulate_function(start, end)
            direct = self.direct_ordered_refs(start, end)
            # 模拟结果通常包含同一列表重复，已按首次出现去重；优先用模拟结果
            strings = emu if len(emu) >= len(direct) and len(emu) >= min_sites else direct
            if len(strings) < min_sites:
                continue
            results.append((start, end, strings, sites, len(emu), len(direct)))
        return results


def main() -> None:
    ap = argparse.ArgumentParser(description="离线提取 Linux QQ 签名命令列表（x64 / arm64）")
    ap.add_argument("input", type=Path, help="wrapper.node 或 .deb 安装包")
    ap.add_argument("--out-dir", type=Path, default=Path("tmp/linux_sign_lists"))
    ap.add_argument("--baseline", type=Path, default=None, help="用于对比的旧列表文件")
    ap.add_argument("--min-sites", type=int, default=20)
    ap.add_argument("--keep-lookup", action="store_true",
                    help="ARM64: 同时输出被识别为 lookup/other 的候选函数")
    args = ap.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    tmp_root = Path(tempfile.mkdtemp(prefix="weq-linux-sign-"))
    try:
        inp = args.input
        target = extract_deb_wrapper(inp, tmp_root) if inp.suffix.lower() == ".deb" else inp
        data = target.read_bytes()
        if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            raise SystemExit("不是 64 位小端 ELF")
        machine = struct.unpack_from("<H", data, 18)[0]
        summary = {"input": str(args.input), "wrapper_node": str(target)}
        extracted_lists: list[list[str]] = []

        if machine == 0xB7:
            arm = _load_module("linux_arm_sign", ROOT / "extract_linux_arm_sign_list.py")
            summary["arch"] = "aarch64"
            ex = arm.TextExtractor(data)
            cands = ex.candidate_functions(args.min_sites)
            union: set[str] = set()
            summary["functions"] = []
            for start, end, sites in cands:
                strings, meta = ex.extract_function(start, end)
                if len(strings) < args.min_sites:
                    continue
                kind = meta["kind"]
                print(f"func 0x{start:x}-0x{end:x}: {meta['unique']} 条 "
                      f"(refs={meta['all_command_refs']}, top_call={meta['top_call']}, "
                      f"ratio={meta['top_call_ratio']}) -> {kind}")
                summary["functions"].append({"start": hex(start), "end": hex(end), **meta})
                if kind != "list_constructor" and not args.keep_lookup:
                    continue
                p = args.out_dir / f"list_{len(strings)}_{start:x}.txt"
                p.write_text("\n".join(strings) + "\n", encoding="utf-8")
                union.update(strings)
                extracted_lists.append(strings)
        elif machine == 0x3E:
            summary["arch"] = "x86_64"
            ex = X64TextExtractor(data)
            ex.set_elf(str(target))
            results = ex.extract(args.min_sites)
            union = set()
            summary["functions"] = []
            for start, end, strings, sites, n_emu, n_direct in results:
                p = args.out_dir / f"list_{len(strings)}_{start:x}.txt"
                p.write_text("\n".join(strings) + "\n", encoding="utf-8")
                union.update(strings)
                extracted_lists.append(strings)
                summary["functions"].append({
                    "start": hex(start), "end": hex(end), "count": len(strings),
                    "ref_sites": sites, "emulated": n_emu, "direct": n_direct,
                })
                print(f"func 0x{start:x}-0x{end:x}: {len(strings)} 条 "
                      f"(refs={sites}, emu={n_emu}, direct={n_direct}) -> {p}")
        else:
            raise SystemExit(f"暂不支持的 ELF machine={machine:#x}")

        union_p = args.out_dir / "list_union.txt"
        union_p.write_text("\n".join(sorted(union)) + "\n", encoding="utf-8")
        print(f"全部候选并集: {len(union)} 条 -> {union_p}")
        summary["union_count"] = len(union)

        # 签名列表识别：SecuritySignManager 主集合是最大的列表构造函数集合，
        # 回调/子表是其子集；其它业务命令列表通常与主集合无包含关系。
        sign_union: set[str] = set()
        if extracted_lists:
            primary = max(extracted_lists, key=len)
            pset = set(primary)
            for lst in extracted_lists:
                lset = set(lst)
                if lset and (lset <= pset or lset == pset):
                    sign_union |= lset
            sign_p = args.out_dir / "sign_union.txt"
            sign_p.write_text("\n".join(sorted(sign_union)) + "\n", encoding="utf-8")
            primary_p = args.out_dir / f"primary_{len(primary)}.txt"
            primary_p.write_text("\n".join(primary) + "\n", encoding="utf-8")
            print(f"签名集合(sign_union): {len(sign_union)} 条 -> {sign_p}; 主列表 {len(primary)} 条 -> {primary_p}")
            summary["sign_union_count"] = len(sign_union)
            summary["primary_count"] = len(primary)

        if args.baseline:
            base = {ln.strip() for ln in args.baseline.read_text(encoding="utf-8").splitlines() if ln.strip()}
            print("\n=== 与基线对比 ===")
            print(f"基线 {len(base)} 条; 当前并集 {len(union)} 条")
            print("仅当前有:", len(union - base), sorted(union - base))
            print("仅基线有:", len(base - union), sorted(base - union))
            summary["baseline"] = {
                "path": str(args.baseline), "count": len(base),
                "only_new": sorted(union - base),
                "only_baseline": sorted(base - union),
            }
        (args.out_dir / "summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    main()
