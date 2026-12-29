#!/usr/bin/env python3
"""从 macOS QQ 安装包 / wrapper.node 离线提取硬编码签名命令列表。

不依赖 IDA。流程：
1. 输入可以是 .dmg、universal wrapper.node 或单架构 Mach-O；
   .dmg 用 7z 解包，universal 文件按架构切出单 slice。
2. 解析 Mach-O 的 __TEXT/__text、__cstring、LC_FUNCTION_STARTS。
3. 在 __text 中找“函数内大量 lea rsi, [rip+...] 指向 __cstring”的候选函数；
   这些就是构造 std::string 数组的列表构造函数。
4. 用 capstone 反序列出每个构造函数里按顺序传给字符串构造函数的命令；
   若函数内用 `mov edx, N; call 插入函数` 分两批插入，则按 N 切分。
5. 输出每组列表，并可选与旧版列表目录（mac_list_*.txt）对比。

依赖：python3、capstone；解包 .dmg 需要 7z。
"""

from __future__ import annotations

import argparse
import bisect
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_64, CS_MODE_ARM, Cs
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_FUNCTION_STARTS = 0x26

CPU_X86_64 = 0x01000007
CPU_ARM64 = 0x0100000C

CMD_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_-]+)+|oidb_[A-Za-z0-9_]+)$")
FILE_EXT_RE = re.compile(
    r"\.(?:db|db-wal|db-shm|sqlite|sqlite3|txt|json|log|cfg|conf|ini|plist|xml|html?|css|js|"
    r"png|jpe?g|gif|webp|bmp|ico|svg|mp[34]|wav|ogg|flac|avi|mkv|mov|pdf|docx?|xlsx?|pptx?|"
    r"zip|rar|7z|gz|tar|tgz|xz|bz2|exe|dll|so|dylib|node|bin|dat|db3|key|pem|crt)$",
    re.I,
)


def is_command_like(s: str) -> bool:
    return bool(CMD_RE.match(s)) and not FILE_EXT_RE.search(s)


def uleb128(data: bytes, pos: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if not (b & 0x80):
            return value, pos
        shift += 7


def extract_dmg(dmg: Path, workdir: Path) -> Path:
    out = workdir / "dmg"
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run(["7z", "x", "-y", f"-o{out}", str(dmg)], check=True,
                   stdout=subprocess.DEVNULL)
    cands = sorted(out.rglob("wrapper.node"),
                   key=lambda p: (0 if "Contents/Resources/app" in str(p) else 1, len(str(p))))
    if not cands:
        raise SystemExit(f"在解包目录中找不到 wrapper.node: {out}")
    return cands[0]


def thin_macho(path: Path, arch: str, workdir: Path) -> bytes:
    data = path.read_bytes()
    if len(data) < 8:
        raise SystemExit(f"文件太小: {path}")
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic in (FAT_MAGIC, FAT_MAGIC_64):
        nfat = struct.unpack_from(">I", data, 4)[0]
        want = CPU_X86_64 if arch == "x86_64" else CPU_ARM64
        chosen = None
        off = 8
        for _ in range(nfat):
            if magic == FAT_MAGIC:
                cputype, cpusub, slice_off, slice_size, align = struct.unpack_from(">IIIII", data, off)
                off += 20
            else:
                cputype, cpusub, slice_off, slice_size, align, _res = struct.unpack_from(">IIQQII", data, off)
                off += 32
            if cputype == want:
                chosen = (slice_off, slice_size)
                break
        if chosen is None:
            raise SystemExit(f"universal 文件中没有架构 {arch}")
        return data[chosen[0]:chosen[0] + chosen[1]]
    return data


class MachO:
    def __init__(self, data: bytes):
        self.data = data
        magic = struct.unpack_from("<I", data, 0)[0]
        if magic != MH_MAGIC_64:
            raise SystemExit("不是 64 位 little-endian Mach-O")
        ncmds = struct.unpack_from("<I", data, 16)[0]
        self.sections: dict[str, tuple[int, int, int]] = {}  # name -> (addr, size, fileoff)
        self.func_starts: list[int] = []
        off = 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", data, off)
            if cmd == LC_SEGMENT_64:
                nsects = struct.unpack_from("<I", data, off + 64)[0]
                so = off + 72
                for _ in range(nsects):
                    sectname = data[so:so + 16].split(b"\0", 1)[0].decode("latin1")
                    addr, size = struct.unpack_from("<QQ", data, so + 32)
                    fileoff = struct.unpack_from("<I", data, so + 48)[0]
                    self.sections.setdefault(sectname, (addr, size, fileoff))
                    so += 80
            elif cmd == LC_FUNCTION_STARTS:
                foff, fsize = struct.unpack_from("<II", data, off + 8)
                fdata = data[foff:foff + fsize]
                i = 0
                addr = 0
                while i < fsize:
                    delta, i = uleb128(fdata, i)
                    if delta == 0:
                        break
                    addr += delta
                    self.func_starts.append(addr)
            off += cmdsize

    def section(self, name: str) -> tuple[int, int, int]:
        if name not in self.sections:
            raise SystemExit(f"Mach-O 中没有 section {name}")
        return self.sections[name]

    def cstring_at(self, va: int) -> str | None:
        addr, size, fileoff = self.section("__cstring")
        if not (addr <= va < addr + size):
            return None
        off = fileoff + (va - addr)
        end = self.data.find(b"\0", off, min(len(self.data), off + 512))
        if end < 0:
            return None
        raw = self.data[off:end]
        if not raw or len(raw) > 300:
            return None
        if any(c < 32 or c >= 127 for c in raw):
            return None
        return raw.decode("ascii")

    def function_of(self, va: int) -> tuple[int, int] | None:
        i = bisect.bisect_right(self.func_starts, va) - 1
        if i < 0:
            return None
        start = self.func_starts[i]
        end = self.func_starts[i + 1] if i + 1 < len(self.func_starts) else start
        return start, end


def _sext(value: int, bits: int) -> int:
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def candidate_functions(mo: MachO, arch: str, min_sites: int = 20) -> list[tuple[int, int, int]]:
    text_addr, text_size, text_off = mo.section("__text")
    text = mo.data[text_off:text_off + text_size]
    counts: dict[int, int] = {}

    def add_site(va: int, target: int) -> None:
        if mo.cstring_at(target) is None:
            return
        fn = mo.function_of(va)
        if fn:
            counts[fn[0]] = counts.get(fn[0], 0) + 1

    if arch == "x86_64":
        # lea rsi, [rip + disp32]
        for m in re.finditer(b"\x48\x8d\x35(.{4})", text, re.S):
            disp = struct.unpack("<i", m.group(1))[0]
            va = text_addr + m.start()
            add_site(va, va + 7 + disp)
    else:
        # arm64: adrp xN, page; add xN, xN, #lo12
        for off in range(0, len(text) - 8, 4):
            w = struct.unpack_from("<I", text, off)[0]
            if (w & 0x9F000000) != 0x90000000:
                continue
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            rd = w & 31
            imm = _sext((immhi << 2) | immlo, 21) << 12
            pc = text_addr + off
            page = (pc & ~0xFFF) + imm
            w2 = struct.unpack_from("<I", text, off + 4)[0]
            if (w2 & 0xFF800000) != 0x91000000:
                continue
            rn = (w2 >> 5) & 31
            rd2 = w2 & 31
            imm12 = (w2 >> 10) & 0xFFF
            if rn == rd and rd2 == rd:
                add_site(pc, page + imm12)

    out = []
    for start, count in counts.items():
        if count < min_sites:
            continue
        fn = mo.function_of(start)
        if fn:
            out.append((start, fn[1], count))
    out.sort(key=lambda x: (-x[2], x[0]))
    return out


def extract_groups(mo: MachO, arch: str, start: int, end: int) -> list[list[str]]:
    if arch == "x86_64":
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
    else:
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    insns = list(md.disasm(mo.data[start:end], start))
    site_re = re.compile(r"^rsi, \[rip")
    current: list[str] = []
    recent_count: tuple[int, int] | None = None  # (insn_index, imm)
    groups: list[list[str]] = []
    arm_pending: dict[str, tuple[int, int]] = {}  # reg -> (page, insn_index)

    def flush_count(n: int) -> None:
        nonlocal current
        if n >= 20 and len(current) >= n:
            groups.append(current[-n:])
            current = []
        elif n >= 20 and len(current) + 5 >= n:
            current = []

    for idx, insn in enumerate(insns):
        if arch == "x86_64":
            if insn.mnemonic == "lea" and site_re.match(insn.op_str):
                op = insn.operands[1]
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    target = insn.address + insn.size + op.mem.disp
                    s = mo.cstring_at(target)
                    if s is not None:
                        current.append(s)
            if insn.mnemonic == "mov" and insn.op_str.startswith("edx, "):
                try:
                    recent_count = (idx, int(insn.op_str.split(", ", 1)[1], 0))
                except ValueError:
                    recent_count = None
            call_mnemonic = "call"
        else:
            # 记录 adrp 页面，遇到同寄存器的 add 时合成完整地址
            if insn.mnemonic == "adrp":
                m = re.match(r"(x\d+), #(0x[0-9a-f]+|[0-9]+)", insn.op_str)
                if m:
                    arm_pending[m.group(1)] = (int(m.group(2), 0), idx)
            elif insn.mnemonic == "add":
                m = re.match(r"(x\d+), (x\d+), #(0x[0-9a-f]+|[0-9]+)$", insn.op_str)
                if m and m.group(1) == m.group(2) and m.group(2) in arm_pending:
                    page, pidx = arm_pending[m.group(2)]
                    if idx - pidx <= 6:
                        target = page + int(m.group(3), 0)
                        s = mo.cstring_at(target)
                        if s is not None:
                            current.append(s)
                        arm_pending.pop(m.group(2), None)
            if insn.mnemonic == "mov":
                m = re.match(r"(?:w2|x2), #(0x[0-9a-f]+|[0-9]+)", insn.op_str)
                if m:
                    recent_count = (idx, int(m.group(1), 0))
            call_mnemonic = "bl"

        if insn.mnemonic == call_mnemonic:
            if recent_count is not None and idx - recent_count[0] <= 6:
                n = recent_count[1]
                if 20 <= n <= len(current) and len(current) - n <= 8:
                    flush_count(n)
                    recent_count = None

    if len(current) >= 20:
        groups.append(current)
    return groups


def read_list_file(path: Path) -> set[str]:
    return {line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()}


def main() -> None:
    ap = argparse.ArgumentParser(description="离线提取 macOS QQ 硬编码签名列表")
    ap.add_argument("input", type=Path, help=".dmg / universal wrapper.node / 单架构 wrapper.node")
    ap.add_argument("--arch", choices=["x86_64", "arm64"], default="x86_64")
    ap.add_argument("--out-dir", type=Path, default=Path("tmp/macos_sign_lists"))
    ap.add_argument("--baseline-dir", type=Path, default=None,
                    help="旧版列表目录，含 mac_list_101.txt / mac_list_155.txt / mac_list_277.txt 等")
    ap.add_argument("--min-sites", type=int, default=20)
    args = ap.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    tmp_root = Path(tempfile.mkdtemp(prefix="weq-macos-sign-"))
    try:
        inp = args.input
        if inp.suffix.lower() == ".dmg":
            inp = extract_dmg(inp, tmp_root)
        data = thin_macho(inp, args.arch, tmp_root)
        mo = MachO(data)

        cands = candidate_functions(mo, args.arch, args.min_sites)
        if not cands:
            raise SystemExit("没有找到列表构造函数")

        summary = {"input": str(args.input), "arch": args.arch, "functions": []}
        all_extracted: set[str] = set()
        for start, end, sites in cands:
            groups = extract_groups(mo, args.arch, start, end)
            # 只保留“几乎全部条目都是命令名”的列表，过滤普通字符串数组
            groups = [g for g in groups
                      if len(g) >= args.min_sites
                      and sum(1 for s in g if is_command_like(s)) >= len(g) * 0.95]
            if not groups:
                continue
            for g in groups:
                label = f"list_{len(g)}_{start:x}"
                p = args.out_dir / f"{label}.txt"
                p.write_text("\n".join(g) + "\n", encoding="utf-8")
                all_extracted.update(g)
                print(f"func 0x{start:x}-0x{end:x}: {len(g)} 条 -> {p}")
        # 合并去重（按字母序）
        union_p = args.out_dir / "list_union.txt"
        union_p.write_text("\n".join(sorted(all_extracted)) + "\n", encoding="utf-8")
        print(f"并集: {len(all_extracted)} 条 -> {union_p}")

        if args.baseline_dir:
            base_dir = args.baseline_dir
            base_union_p = base_dir / "mac_list_union.txt"
            base_union = read_list_file(base_union_p) if base_union_p.exists() else set()
            print("\n=== 与基线对比 ===")
            print(f"基线并集 {len(base_union)} 条; 新版并集 {len(all_extracted)} 条")
            print("仅新版有:", sorted(all_extracted - base_union))
            print("仅基线有:", sorted(base_union - all_extracted))
            summary["union_diff"] = {
                "only_new": sorted(all_extracted - base_union),
                "only_baseline": sorted(base_union - all_extracted),
            }
            for p in sorted(args.out_dir.glob("list_*.txt")):
                if p.name == "list_union.txt":
                    continue
                m = re.match(r"list_(\d+)_", p.name)
                if not m:
                    continue
                cnt = m.group(1)
                bp = base_dir / f"mac_list_{cnt}.txt"
                if not bp.exists():
                    continue
                new_set = read_list_file(p)
                old_set = read_list_file(bp)
                print(f"\n[{p.name}] vs [{bp.name}] ({len(new_set)} vs {len(old_set)})")
                print("  仅新版有:", len(new_set - old_set), sorted(new_set - old_set))
                print("  仅基线有:", len(old_set - new_set), sorted(old_set - new_set))
                summary.setdefault("list_diffs", {})[p.name] = {
                    "baseline": str(bp),
                    "only_new": sorted(new_set - old_set),
                    "only_baseline": sorted(old_set - new_set),
                }
        (args.out_dir / "summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    main()
