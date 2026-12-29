#!/usr/bin/env python3
"""离线提取 Linux ARM64 QQ wrapper.node 的硬编码签名命令列表（不依赖 IDA）。

用法:
  python3 tmp/extract_linux_arm_sign_list.py <wrapper.node 或 .deb> \
      --out-dir tmp/linux_arm_lists [--baseline old_list.txt]

流程：
1. 输入 .deb 时用 ar + tar 解出 opt/QQ/resources/app/wrapper.node。
2. 解析 ELF64 AArch64 的 .text / .rodata / .eh_frame_hdr，从
   .eh_frame_hdr 的搜索表恢复函数起止地址。
3. 扫描 .text 中 adrp + add 指向 .rodata 命令字符串的引用，按函数统计；
   命令名字符串占比高的函数作为候选。
4. 反汇编候选函数，按顺序收集 adrp + add 指向的命令字符串。
5. 真正的列表构造函数会反复调用同一个分配器（operator new）；而
   “hash -> 命令名”的 switch 查找函数会把调用分散到两个固定辅助函数。
   据此过滤掉查找函数，只输出列表构造函数的结果。
"""

from __future__ import annotations

import argparse
import bisect
import collections
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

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
    # 优先 QQ 的 resources/app 下的主 wrapper.node
    members.sort(key=lambda m: (0 if "resources/app" in m else 1, len(m)))
    out = workdir / "extracted"
    out.mkdir(exist_ok=True)
    subprocess.run(["tar", "-xf", str(archive), "-C", str(out), members[0]], check=True)
    found = list(out.rglob("wrapper.node"))
    if not found:
        raise SystemExit("解包后找不到 wrapper.node")
    return found[0]


class ELF:
    def __init__(self, data: bytes):
        self.data = data
        if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            raise SystemExit("不是 64 位小端 ELF")
        if struct.unpack_from("<H", data, 18)[0] != 0xB7:
            raise SystemExit("不是 AArch64 ELF")
        e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
        e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
        e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
        e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
        raw_sh = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            raw_sh.append(struct.unpack_from("<IIQQQQIIQQ", data, off))
        shstr_off = raw_sh[e_shstrndx][4]
        self.sections: dict[str, tuple[int, int, int]] = {}
        for vals in raw_sh:
            name_off = shstr_off + vals[0]
            name = data[name_off:data.index(b"\0", name_off)].decode("latin1")
            self.sections[name] = (vals[3], vals[5], vals[4])  # addr, size, offset

    def section(self, name: str) -> tuple[int, int, int]:
        if name not in self.sections:
            raise SystemExit(f"ELF 中没有 section {name}")
        return self.sections[name]

    def cstring_at(self, va: int) -> str | None:
        addr, size, offset = self.section(".rodata")
        if not (addr <= va < addr + size):
            return None
        off = offset + (va - addr)
        end = self.data.find(b"\0", off, min(len(self.data), off + 300))
        if end < 0:
            return None
        raw = self.data[off:end]
        if not raw or len(raw) > 200 or any(c < 32 or c >= 127 for c in raw):
            return None
        return raw.decode("ascii")

    def function_starts_from_eh_frame_hdr(self) -> list[int]:
        addr, size, offset = self.section(".eh_frame_hdr")
        # 当前目标平台为 0x1b(pcrel sdata4) / 0x03(udata4) / 0x3b(datarel sdata4)
        version, eh_enc, cnt_enc, table_enc = self.data[offset:offset + 4]
        if version != 1 or eh_enc != 0x1B or cnt_enc != 0x03 or table_enc != 0x3B:
            raise SystemExit(f"暂不支持的 .eh_frame_hdr 编码: "
                             f"{version}/{eh_enc:#x}/{cnt_enc:#x}/{table_enc:#x}")
        count = struct.unpack_from("<I", self.data, offset + 8)[0]
        table_off = offset + 12
        starts = []
        for i in range(count):
            rel, _fde_rel = struct.unpack_from("<ii", self.data, table_off + i * 8)
            starts.append(addr + rel)
        starts.sort()
        return starts


class TextExtractor:
    def __init__(self, data: bytes):
        self.elf = ELF(data)
        self.data = data
        self.func_starts = self.elf.function_starts_from_eh_frame_hdr()
        self._string_cache: dict[int, str | None] = {}

    def function_of(self, va: int) -> tuple[int, int] | None:
        i = bisect.bisect_right(self.func_starts, va) - 1
        if i < 0:
            return None
        start = self.func_starts[i]
        end = self.func_starts[i + 1] if i + 1 < len(self.func_starts) else start
        return start, end

    def cstring_at(self, va: int) -> str | None:
        if va not in self._string_cache:
            self._string_cache[va] = self.elf.cstring_at(va)
        return self._string_cache[va]

    def adrp_add_targets(self, text_addr: int, text: bytes):
        """逐条扫描 adrp + add 同寄存器，产出 (pc, target_va)。"""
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
                yield pc, page + imm12

    def candidate_functions(self, min_sites: int = 20):
        text_addr, text_size, text_off = self.elf.section(".text")
        text = self.data[text_off:text_off + text_size]
        counts: dict[int, int] = {}
        for pc, target in self.adrp_add_targets(text_addr, text):
            s = self.cstring_at(target)
            if s is None or not is_command_like(s):
                continue
            fn = self.function_of(pc)
            if fn:
                counts[fn[0]] = counts.get(fn[0], 0) + 1
        out = []
        for start, count in counts.items():
            if count < min_sites:
                continue
            fn = self.function_of(start)
            if fn:
                out.append((start, fn[1], count))
        out.sort(key=lambda x: (-x[2], x[0]))
        return out

    def extract_function(self, start: int, end: int):
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        insns = list(md.disasm(self.data[start:end], start))
        pending: dict[str, tuple[int, int]] = {}
        strings: list[str] = []
        all_calls = 0
        call_targets: collections.Counter[str] = collections.Counter()
        for idx, insn in enumerate(insns):
            if insn.mnemonic == "adrp":
                m = re.match(r"(x\d+), #(0x[0-9a-f]+|[0-9]+)", insn.op_str)
                if m:
                    pending[m.group(1)] = (int(m.group(2), 0), idx)
            elif insn.mnemonic == "add":
                m = re.match(r"(x\d+), (x\d+), #(0x[0-9a-f]+|[0-9]+)$", insn.op_str)
                if m and m.group(1) == m.group(2) and m.group(2) in pending:
                    page, pidx = pending[m.group(2)]
                    if idx - pidx <= 6:
                        target = page + int(m.group(3), 0)
                        s = self.cstring_at(target)
                        if s is not None and is_command_like(s):
                            strings.append(s)
                        pending.pop(m.group(2), None)
            elif insn.mnemonic == "bl":
                all_calls += 1
                call_targets[insn.op_str] += 1
        ordered_unique = list(dict.fromkeys(strings))
        top_calls = call_targets.most_common(1)[0][1] if call_targets else 0
        top_ratio = top_calls / all_calls if all_calls else 0.0
        # 列表构造函数反复调用同一个分配器；hash 查找函数的调用分散在两个辅助函数上
        kind = "list_constructor" if top_ratio >= 0.6 else "lookup_other"
        return ordered_unique, {
            "all_command_refs": len(strings),
            "unique": len(ordered_unique),
            "calls": all_calls,
            "top_call": call_targets.most_common(1)[0] if call_targets else None,
            "top_call_ratio": round(top_ratio, 3),
            "kind": kind,
        }


def read_set(path: Path) -> set[str]:
    return {line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()}


def main() -> None:
    ap = argparse.ArgumentParser(description="离线提取 Linux ARM64 QQ 签名命令列表")
    ap.add_argument("input", type=Path, help="wrapper.node 或 .deb 安装包")
    ap.add_argument("--out-dir", type=Path, default=Path("tmp/linux_arm_sign_lists"))
    ap.add_argument("--baseline", type=Path, default=None, help="用于对比的旧列表并集文件")
    ap.add_argument("--min-sites", type=int, default=20)
    ap.add_argument("--keep-lookup", action="store_true",
                    help="同时输出被识别为 lookup/other 的候选函数")
    args = ap.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    tmp_root = Path(tempfile.mkdtemp(prefix="weq-linux-arm-sign-"))
    try:
        inp = args.input
        target = extract_deb_wrapper(inp, tmp_root) if inp.suffix.lower() == ".deb" else inp
        data = target.read_bytes()
        ex = TextExtractor(data)
        cands = ex.candidate_functions(args.min_sites)

        summary = {"input": str(args.input), "arch": "aarch64", "functions": []}
        union: set[str] = set()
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

        union_p = args.out_dir / "list_union.txt"
        union_p.write_text("\n".join(sorted(union)) + "\n", encoding="utf-8")
        print(f"并集: {len(union)} 条 -> {union_p}")
        summary["union_count"] = len(union)

        if args.baseline:
            base = read_set(args.baseline)
            print("\n=== 与基线对比 ===")
            print(f"基线 {len(base)} 条; 新版并集 {len(union)} 条")
            print("仅新版有:", len(union - base), sorted(union - base))
            print("仅基线有:", len(base - union), sorted(base - union))
            summary["baseline"] = {
                "path": str(args.baseline),
                "count": len(base),
                "only_new": sorted(union - base),
                "only_baseline": sorted(base - union),
            }
        (args.out_dir / "summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    main()
