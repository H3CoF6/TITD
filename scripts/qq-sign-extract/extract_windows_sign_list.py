#!/usr/bin/env python3
"""离线提取 Windows x64 QQ wrapper.node 的签名命令列表（不依赖 IDA）。

用法:
  python3 tmp/extract_windows_sign_list.py <wrapper.node 或 .exe> \
      --out-dir tmp/win_sign_lists [--baseline-dir tmp]

Windows 9.9.38 的签名相关列表分两类，必须分别提取：

1. FGESDK 的两张静态表（一个函数里同时构造 277 + 172 条）：
   - 第一组：**mode3（精简签名）覆盖表**，命中后强制 mode=3；
   - 第二组：**mode2（完整签名）基础允许表**，命中后保持传入的 mode=2。
   这组列表用 libc++ 的 short string 布局直接内联构造，很多短命令
   （长度 <= 15）不会在 .rdata 生成完整字面量，而是由 `movabs` 立即数
   拼出来；所以不能只扫字符串引用，需要按指令语义模拟写入并解码
   栈上的 std::string 数组。函数构造完数组后会调用一个插入函数，
   参数 rdx 指向 {array_ptr, count}。

2. SecuritySignManager 的 152 条表与 MSFSecuritySignCallback 的 101 条表：
   构造函数按顺序 `lea rdx, [rip+命令]` 再调用 std::string 构造函数，
   全部命令字面量都在 .rdata 中。按 .pdata 恢复函数边界后扫描即可，
   用命令集合的包含关系区分签名表与普通业务命令表。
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

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

CMD_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_-]+)+|oidb_[A-Za-z0-9_]+)$")
FILE_EXT_RE = re.compile(
    r"\.(?:db|db-wal|db-shm|sqlite|sqlite3|txt|json|log|cfg|conf|ini|plist|xml|html?|css|js|"
    r"png|jpe?g|gif|webp|bmp|ico|svg|mp[34]|wav|ogg|flac|avi|mkv|mov|pdf|docx?|xlsx?|pptx?|"
    r"zip|rar|7z|gz|tar|tgz|xz|bz2|exe|dll|so|dylib|node|bin|dat|db3|key|pem|crt)$",
    re.I,
)


def is_command_like(s: str) -> bool:
    return bool(CMD_RE.match(s)) and not FILE_EXT_RE.search(s)


def extract_wrapper_from_exe(exe: Path, workdir: Path) -> Path:
    """从 QQ 安装 exe（7z 可识别的 NSIS/MSI 容器）解出 wrapper.node。"""
    cmd = [
        "7z", "x", "-y", str(exe.resolve()),
        "Files/versions/*/resources/app/wrapper.node",
        f"-o{workdir}",
    ]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    found = list(workdir.rglob("wrapper.node"))
    if not found:
        raise SystemExit("exe 中找不到 Files/versions/*/resources/app/wrapper.node")
    found.sort(key=lambda p: len(p.parts))
    return found[0]


class PE:
    def __init__(self, data: bytes):
        self.data = data
        if data[:2] != b"MZ":
            raise SystemExit("不是 PE 文件")
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_off:pe_off + 4] != b"PE\0\0":
            raise SystemExit("不是 PE 文件")
        coff = pe_off + 4
        machine, nsec = struct.unpack_from("<HH", data, coff)
        if machine != 0x8664:
            raise SystemExit(f"不是 x64 PE（machine={machine:#x}）")
        opt_size = struct.unpack_from("<H", data, coff + 16)[0]
        opt = coff + 20
        if struct.unpack_from("<H", data, opt)[0] != 0x20B:
            raise SystemExit("不是 PE32+")
        self.image_base = struct.unpack_from("<Q", data, opt + 0x18)[0]
        sec_off = opt + opt_size
        self.sections = []
        for i in range(nsec):
            o = sec_off + i * 40
            name = data[o:o + 8].rstrip(b"\0").decode("latin1")
            vsize, vaddr, rsize, raw = struct.unpack_from("<IIII", data, o + 8)
            self.sections.append((name, self.image_base + vaddr, vsize, raw, rsize))
        self.by_name = {s[0]: s for s in self.sections}
        self.funcs = self._parse_pdata()
        self.func_starts = [f[0] for f in self.funcs]

    def section(self, name: str):
        if name not in self.by_name:
            raise SystemExit(f"PE 中没有节 {name}")
        return self.by_name[name]

    def va_to_off(self, va: int) -> int | None:
        for _name, sva, vsize, raw, rsize in self.sections:
            if sva <= va < sva + max(vsize, rsize):
                off = raw + (va - sva)
                if 0 <= off < len(self.data):
                    return off
        return None

    def read(self, va: int, size: int) -> bytes:
        off = self.va_to_off(va)
        if off is None:
            return b"\0" * size
        return self.data[off:off + size].ljust(size, b"\0")

    def cstring_at(self, va: int) -> str | None:
        sec = self.by_name.get(".rdata")
        if not sec or not (sec[1] <= va < sec[1] + sec[2]):
            return None
        off = self.va_to_off(va)
        if off is None:
            return None
        end = self.data.find(b"\0", off, min(len(self.data), off + 220))
        if end < 0:
            return None
        raw = self.data[off:end]
        if not raw or any(c < 32 or c >= 127 for c in raw):
            return None
        return raw.decode("ascii")

    def _parse_pdata(self):
        sec = self.by_name.get(".pdata")
        if not sec:
            return []
        _name, sva, vsize, raw, _rsize = sec
        funcs = []
        for i in range(0, vsize, 12):
            b, e, _u = struct.unpack_from("<III", self.data, raw + i)
            if b:
                funcs.append((self.image_base + b, self.image_base + e))
        funcs.sort()
        return funcs

    def function_of(self, va: int):
        i = bisect.bisect_right(self.func_starts, va) - 1
        return self.funcs[i] if i >= 0 else None


def enumerate_command_strings(pe: PE) -> dict[int, str]:
    rd = pe.section(".rdata")
    _name, sva, vsize, raw, rsize = rd
    end = raw + min(vsize, rsize, len(pe.data) - raw)
    p = raw
    out: dict[int, str] = {}
    while p < end:
        e = pe.data.find(b"\0", p, end)
        if e < 0:
            break
        raw_s = pe.data[p:e]
        if raw_s and len(raw_s) <= 200:
            try:
                s = raw_s.decode("ascii")
            except UnicodeDecodeError:
                s = ""
            if s and is_command_like(s):
                out[sva + (p - raw)] = s
        p = e + 1
    return out


def scan_command_refs(pe: PE, cmd_at: dict[int, str]) -> dict[int, set[str]]:
    """扫描 .text 中所有 RIP 相对引用，按函数统计命中命令字面量起始地址的引用。"""
    td = pe.section(".text")
    _name, tva, _vsize, toff, tsize = td
    rd = pe.section(".rdata")
    rstart, rend = rd[1], rd[1] + rd[2]
    hits: dict[int, set[str]] = collections.defaultdict(set)

    def handle(pc: int, target: int):
        s = cmd_at.get(target)
        if s is not None:
            fn = pe.function_of(pc)
            if fn:
                hits[fn[0]].add(s)

    stats = {"mode": "numpy", "candidates": 0}
    try:
        import numpy as np
    except Exception:
        np = None

    if np is not None:
        valid = np.zeros(rend - rstart, dtype=bool)
        valid[np.array(sorted(cmd_at.keys()), dtype=np.int64) - rstart] = True
        chunk = 1 << 24
        for cstart in range(0, tsize, chunk):
            clen = min(chunk, tsize - cstart)
            if clen < 4:
                break
            buf = np.frombuffer(pe.data, dtype=np.uint8, count=clen + 3, offset=toff + cstart)
            win = np.lib.stride_tricks.sliding_window_view(buf, 4)[:clen]
            vals = np.ascontiguousarray(win).view(np.int32).reshape(-1).astype(np.int64)
            idx = np.arange(clen, dtype=np.int64) + cstart
            targets = tva + 4 + idx + vals
            mask = (targets >= rstart) & (targets < rend)
            cand_pos = np.nonzero(mask)[0]
            stats["candidates"] += int(cand_pos.size)
            hit_pos = cand_pos[valid[targets[cand_pos] - rstart]]
            for j in hit_pos:
                handle(tva + int(idx[j]), int(targets[j]))
    else:
        stats["mode"] = "python"
        for i in range(0, tsize - 4):
            v = struct.unpack_from("<i", pe.data, toff + i)[0]
            t = tva + i + 4 + v
            if rstart <= t < rend and t in cmd_at:
                handle(tva + i, t)
    return hits, stats


def disassemble_function(pe: PE, start: int, end: int):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    off = pe.va_to_off(start)
    if off is None:
        return []
    raw = pe.data[off:off + max(0, end - start)]
    return list(md.disasm(raw, start))


def ordered_command_refs(pe: PE, start: int, end: int, cmd_at: dict[int, str]) -> list[str]:
    """按指令顺序提取直接引用 .rdata 命令字面量起始地址的命令。"""
    out: list[str] = []
    seen: set[str] = set()
    for ins in disassemble_function(pe, start, end):
        if "[rip" not in ins.op_str:
            continue
        # 用 capstone detail 精确解析 RIP 相对内存操作数
        try:
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base:
                    bname = ins.reg_name(op.mem.base)
                    if bname in ("rip", "eip"):
                        t = ins.address + ins.size + op.mem.disp
                        s = cmd_at.get(t)
                        if s is not None and s not in seen:
                            seen.add(s)
                            out.append(s)
        except Exception:
            continue
    return out


class StringArrayEmulator:
    """只模拟列表构造函数里的字符串写入，并在调用插入函数时解码 std::string 数组。"""

    STACK_BASE = 0x100000000
    STACK_SIZE = 0x1000000
    HEAP_BASE = 0x200000000

    def __init__(self, pe: PE):
        self.pe = pe
        self.regs: dict[str, int] = {}
        self.xmm: dict[str, bytes] = {}
        self.mem: dict[int, int] = {}
        self.heap_next = self.HEAP_BASE
        self.groups: list[list[str]] = []

    def read(self, addr: int, size: int) -> bytes:
        out = bytearray()
        for i in range(size):
            a = addr + i
            if a in self.mem:
                out.append(self.mem[a])
            elif self.STACK_BASE <= a < self.STACK_BASE + self.STACK_SIZE:
                out.append(0)
            elif self.HEAP_BASE <= a < self.heap_next:
                out.append(0)
            else:
                off = self.pe.va_to_off(a)
                out.append(self.pe.data[off] if off is not None else 0)
        return bytes(out)

    def write(self, addr: int, data: bytes):
        if not (self.STACK_BASE <= addr < self.STACK_BASE + self.STACK_SIZE or
                self.HEAP_BASE <= addr < self.heap_next + 0x100000):
            # 全局静态对象的写入不参与字符串构造
            return
        for i, b in enumerate(data):
            self.mem[addr + i] = b

    def read_qword(self, addr: int) -> int:
        return int.from_bytes(self.read(addr, 8), "little")

    _ALIAS = {
        "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
        "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
        "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
        "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
        "esi": "rsi", "si": "rsi", "sil": "rsi",
        "edi": "rdi", "di": "rdi", "dil": "rdi",
        "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
        "esp": "rsp", "sp": "rsp", "spl": "rsp",
    }

    def get_reg(self, name: str):
        if name.startswith("xmm"):
            return self.xmm.get(name, b"\0" * 16)
        if name in self.regs:
            return self.regs[name]
        if name in self._ALIAS:
            return self.regs.get(self._ALIAS[name], 0)
        return 0

    def set_reg(self, name: str, val):
        if name in ("rbp", "rsp"):
            return
        if name in self._ALIAS:
            root = self._ALIAS[name]
            old = self.regs.get(root, 0)
            if name in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"):
                val &= 0xFFFFFFFF
            elif name in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
                val = (old & ~0xFFFF) | (val & 0xFFFF)
            else:
                val = (old & ~0xFF) | (val & 0xFF)
            self.regs[root] = val & 0xFFFFFFFFFFFFFFFF
        elif name.startswith("xmm"):
            if isinstance(val, int):
                self.xmm[name] = val.to_bytes(16, "little")
            else:
                self.xmm[name] = bytes(val[:16]).ljust(16, b"\0")
        else:
            self.regs[name] = val & 0xFFFFFFFFFFFFFFFF

    def addr_of(self, ins, op, pc: int) -> int:
        m = op.mem
        addr = m.disp
        if m.base:
            bn = ins.reg_name(m.base)
            if bn in ("rip", "eip"):
                addr = pc + ins.size + addr
            else:
                addr += self.get_reg(bn)
        if m.index:
            addr += self.get_reg(ins.reg_name(m.index)) * m.scale
        return addr

    def decode_string_object(self, addr: int) -> str | None:
        b0 = self.read(addr, 1)[0]
        if b0 & 1:
            size = self.read_qword(addr + 8)
            ptr = self.read_qword(addr + 16)
            if not (1 <= size <= 200):
                return None
            raw = self.read(ptr, size)
        else:
            size = b0 >> 1
            if not (1 <= size <= 200):
                return None
            raw = self.read(addr + 1, size)
        if any(c < 32 or c >= 127 for c in raw):
            return None
        try:
            return raw.decode("ascii")
        except UnicodeDecodeError:
            return None

    def try_capture_group(self) -> bool:
        rdx = self.get_reg("rdx")
        if not (self.STACK_BASE <= rdx < self.STACK_BASE + self.STACK_SIZE):
            return False
        arr = self.read_qword(rdx)
        cnt = self.read_qword(rdx + 8)
        if not (10 <= cnt <= 5000):
            return False
        if not (self.STACK_BASE <= arr < self.STACK_BASE + self.STACK_SIZE):
            return False
        strings = []
        valid = 0
        for i in range(int(cnt)):
            s = self.decode_string_object(arr + i * 24)
            if s is None:
                return False
            strings.append(s)
            if is_command_like(s):
                valid += 1
        if valid < max(10, int(cnt * 0.95)):
            return False
        if len(set(strings)) < int(cnt * 0.9):
            return False
        # 插入调用之后的清理函数仍保留着 rdx，会重复解码同一个数组；连续相同结果忽略
        if self.groups and strings == self.groups[-1]:
            return False
        self.groups.append(strings)
        return True

    def run(self, start: int, end: int) -> list[list[str]]:
        insns = disassemble_function(self.pe, start, end)
        if not insns:
            return []
        # 构造函数里调用最频繁的目标是 operator new（分配字符串缓冲区）
        call_count = collections.Counter(
            ins.operands[0].imm for ins in insns
            if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == X86_OP_IMM
        )
        allocator = None
        if call_count:
            target, n = call_count.most_common(1)[0]
            if n >= 20:
                allocator = target

        self.regs = {"rbp": self.STACK_BASE + 0x200000, "rsp": self.STACK_BASE + 0x100000}
        self.xmm = {}
        self.mem = {}
        self.heap_next = self.HEAP_BASE
        self.groups = []

        for ins in insns:
            mn = ins.mnemonic
            ops = ins.operands
            pc = ins.address
            if mn == "movabs" and len(ops) == 2 and ops[0].type == X86_OP_REG:
                self.set_reg(ins.reg_name(ops[0].reg), ops[1].imm & 0xFFFFFFFFFFFFFFFF)
            elif mn == "lea" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM:
                self.set_reg(ins.reg_name(ops[0].reg), self.addr_of(ins, ops[1], pc))
            elif mn in ("movups", "movaps", "movdqu", "movdqa"):
                if len(ops) != 2:
                    continue
                dst, src = ops
                if dst.type == X86_OP_REG and src.type == X86_OP_MEM:
                    self.set_reg(ins.reg_name(dst.reg), self.read(self.addr_of(ins, src, pc), 16))
                elif dst.type == X86_OP_MEM and src.type == X86_OP_REG:
                    self.write(self.addr_of(ins, dst, pc), self.get_reg(ins.reg_name(src.reg)))
            elif mn == "mov" and len(ops) == 2:
                dst, src = ops

                def read_op(op):
                    if op.type == X86_OP_REG:
                        return self.get_reg(ins.reg_name(op.reg))
                    if op.type == X86_OP_IMM:
                        return op.imm
                    if op.type == X86_OP_MEM:
                        sz = op.size or 8
                        return int.from_bytes(self.read(self.addr_of(ins, op, pc), sz), "little")
                    return 0

                if dst.type == X86_OP_REG:
                    self.set_reg(ins.reg_name(dst.reg), read_op(src))
                elif dst.type == X86_OP_MEM:
                    size = dst.size or 8
                    val = read_op(src)
                    if isinstance(val, bytes):
                        self.write(self.addr_of(ins, dst, pc), val)
                    else:
                        self.write(
                            self.addr_of(ins, dst, pc),
                            (val & ((1 << (size * 8)) - 1)).to_bytes(size, "little"),
                        )
            elif mn == "call":
                if not ops:
                    continue
                target = ops[0].imm if ops[0].type == X86_OP_IMM else None
                if allocator is not None and target == allocator:
                    ptr = self.heap_next
                    self.heap_next += 0x1000
                    self.set_reg("rax", ptr)
                else:
                    self.try_capture_group()
            # 其余控制流/清理代码不影响字符串构造，忽略
            if mn in ("ret",) and self.groups:
                # 顺序线性反汇编已经过插入点，函数末尾可直接结束
                break
        return self.groups


def read_lines(path: Path) -> list[str]:
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def compare_sets(label: str, current: set[str], path: Path, summary: dict):
    if not path.exists():
        return
    base = set(read_lines(path))
    only_new = sorted(current - base)
    only_base = sorted(base - current)
    print(f"\n=== {label}: 对照 {path} ===")
    print(f"当前 {len(current)} 条; 基线 {len(base)} 条; 交集 {len(current & base)}")
    print(f"仅当前有 {len(only_new)}: {only_new[:40]}{' ...' if len(only_new) > 40 else ''}")
    print(f"仅基线有 {len(only_base)}: {only_base[:40]}{' ...' if len(only_base) > 40 else ''}")
    summary.setdefault("comparisons", {})[label] = {
        "baseline": str(path),
        "baseline_count": len(base),
        "current_count": len(current),
        "only_current": only_new,
        "only_baseline": only_base,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="离线提取 Windows x64 QQ 签名命令列表")
    ap.add_argument("input", type=Path, help="wrapper.node 或 QQ 安装包 .exe")
    ap.add_argument("--out-dir", type=Path, default=Path("tmp/win_sign_lists"))
    ap.add_argument("--baseline-dir", type=Path, default=None,
                    help="可选：包含 mac706_lists / linux_arm_lists / mac_list_*.txt 的 tmp 目录")
    args = ap.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    tmp_root = None
    try:
        inp = args.input
        if inp.suffix.lower() == ".exe":
            tmp_root = Path(tempfile.mkdtemp(prefix="weq-win-sign-"))
            target = extract_wrapper_from_exe(inp, tmp_root)
        else:
            target = inp
        data = target.read_bytes()
        pe = PE(data)
        cmd_at = enumerate_command_strings(pe)
        hits, scan_stats = scan_command_refs(pe, cmd_at)
        print(f"PE image_base={pe.image_base:#x}; .rdata 命令字符串 {len(cmd_at)} 条; "
              f"RIP 引用扫描 {scan_stats}")

        # 1) FGESDK 初始化函数：引用命令最多且用内联方式构造 277 + 172 条两组表
        ordered_funcs = sorted(hits.items(), key=lambda kv: -len(kv[1]))
        fgesdk_groups: list[list[str]] = []
        fgesdk_func = None
        for fstart, refs in ordered_funcs[:5]:
            if len(refs) < 100:
                break
            fn = pe.function_of(fstart)
            if not fn:
                continue
            emu = StringArrayEmulator(pe)
            groups = emu.run(fn[0], fn[1])
            if groups and sum(len(g) for g in groups) >= 120:
                fgesdk_groups = groups
                fgesdk_func = fn
                print(f"FGESDK 初始化函数 {fn[0]:#x}-{fn[1]:#x}: "
                      f"{len(groups)} 组 {[len(g) for g in groups]}")
                break

        if len(fgesdk_groups) < 2:
            raise SystemExit("未能分离出 FGESDK 的两组列表（mode3/mode2）")
        # 源码里先构造 277 条的精简签名覆盖表（mode3），再构造基础允许表（mode2）
        mode3_list = fgesdk_groups[0]
        mode2_list = fgesdk_groups[1]
        fgesdk_union = set(mode3_list) | set(mode2_list)

        # 2) 通过 RIP 字符串引用构造的候选列表：152 SecuritySignManager / 101 回调 / 其它
        candidate_lists = []
        for fstart, refs in ordered_funcs:
            n = len(hits[fstart])
            if n < 30:
                break
            fn = pe.function_of(fstart)
            if not fn:
                continue
            cmd_list = ordered_command_refs(pe, fn[0], fn[1], cmd_at)
            if len(cmd_list) < 30:
                continue
            sset = set(cmd_list)
            # 152 列表构造函数的机器码特征：刚进入就写 [rcx] = 2
            insns = disassemble_function(pe, fn[0], min(fn[1], fn[0] + 0x80))
            sets_mode2_field = any(
                ins.mnemonic == "mov" and "dword ptr [rcx], 2" in ins.op_str
                for ins in insns[:20]
            )
            candidate_lists.append({
                "func": fn,
                "list": cmd_list,
                "set": sset,
                "subset_fgesdk": sset <= fgesdk_union,
                "sets_mode2_field": sets_mode2_field,
            })

        security = next(
            (c for c in candidate_lists
             if c["subset_fgesdk"] and c["sets_mode2_field"]),
            None,
        )
        callback = None
        if security is not None:
            callback = next(
                (c for c in candidate_lists
                 if c is not security
                 and c["set"] <= security["set"]
                 and len(c["set"]) >= 30),
                None,
            )

        # 输出各列表
        def write_list(name: str, items: list[str], func=None):
            fname = f"{name}_{len(items)}" + (f"_{func[0]:x}" if func else "") + ".txt"
            path = args.out_dir / fname
            path.write_text("\n".join(items) + "\n", encoding="utf-8")
            return path

        summary = {
            "input": str(inp),
            "wrapper_node": str(target),
            "arch": "x86_64",
            "fgesdk_init_func": [hex(fgesdk_func[0]), hex(fgesdk_func[1])],
            "groups": {
                "mode3": len(mode3_list),
                "mode2": len(mode2_list),
            },
            "lists": {},
        }
        p_m3 = write_list("list_mode3", mode3_list, fgesdk_func)
        p_m2 = write_list("list_mode2", mode2_list, fgesdk_func)
        summary["lists"]["mode3"] = {"count": len(mode3_list), "path": str(p_m3)}
        summary["lists"]["mode2"] = {"count": len(mode2_list), "path": str(p_m2)}
        print(f"mode3（精简签名覆盖表）: {len(mode3_list)} 条 -> {p_m3}")
        print(f"mode2（完整签名基础表）: {len(mode2_list)} 条 -> {p_m2}")

        if security:
            p_sec = write_list("list_security", security["list"], security["func"])
            summary["lists"]["security"] = {
                "count": len(security["list"]), "path": str(p_sec),
                "func": [hex(security["func"][0]), hex(security["func"][1])],
            }
            print(f"SecuritySignManager: {len(security['list'])} 条 "
                  f"func {security['func'][0]:#x} -> {p_sec}")
        else:
            print("警告: 未识别到 SecuritySignManager 列表")
        if callback:
            p_cb = write_list("list_callback", callback["list"], callback["func"])
            summary["lists"]["callback"] = {
                "count": len(callback["list"]), "path": str(p_cb),
                "func": [hex(callback["func"][0]), hex(callback["func"][1])],
            }
            print(f"MSFSecuritySignCallback: {len(callback['list'])} 条 "
                  f"func {callback['func'][0]:#x} -> {p_cb}")
        else:
            print("警告: 未识别到 MSFSecuritySignCallback 列表")

        union = set(mode3_list) | set(mode2_list)
        if security:
            union |= security["set"]
        if callback:
            union |= callback["set"]
        p_union = args.out_dir / "union.txt"
        p_union.write_text("\n".join(sorted(union)) + "\n", encoding="utf-8")
        summary["union_count"] = len(union)
        summary["union_path"] = str(p_union)
        print(f"静态签名并集: {len(union)} 条 -> {p_union}")

        others = [c for c in candidate_lists if c is not security and c is not callback]
        if others:
            print("\n其它候选命令列表（非签名列表）:")
            for c in others[:10]:
                print(f"  func {c['func'][0]:#x}-{c['func'][1]:#x}: {len(c['list'])} 条, "
                      f"subset_fgesdk={c['subset_fgesdk']}")
        summary["other_candidates"] = [
            {"func": hex(c["func"][0]), "count": len(c["list"]),
             "subset_fgesdk": c["subset_fgesdk"]}
            for c in others[:20]
        ]

        if args.baseline_dir:
            bd = args.baseline_dir
            m3set = set(mode3_list)
            m2set = set(mode2_list)
            compare_sets("mode3 vs mac 277", m3set, bd / "mac_list_277.txt", summary)
            compare_sets("mode2 vs mac 155", m2set, bd / "mac_list_155.txt", summary)
            if security:
                compare_sets("security vs mac706 152", security["set"],
                             bd / "mac706_lists" / "list_152_2b23902.txt", summary)
                compare_sets("security vs linux arm64 152", security["set"],
                             bd / "linux_arm_lists" / "sign_union.txt", summary)
            if callback:
                compare_sets("callback vs mac706 101", callback["set"],
                             bd / "mac706_lists" / "list_101_7068d0.txt", summary)
            compare_sets("union vs mac706 union", union,
                         bd / "mac706_lists" / "list_union.txt", summary)
            compare_sets("union vs linux 332 old 99", union,
                         bd / "old_332_list.txt", summary)

        (args.out_dir / "summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    finally:
        if tmp_root is not None:
            shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    main()
