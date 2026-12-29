#!/usr/bin/env python3
"""离线提取 wrapper.node 签名列表（不依赖 IDA）。

用法: python3 extract_sign_list_offline.py <wrapper.node> [function_va_start] [function_va_end]
先反汇编构造函数中的 movups/movabs 字符串拼接，再用简单模拟恢复命令字符串。
"""
import sys, struct, re
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

class ELF:
    def __init__(self, path):
        self.data = open(path,'rb').read()
        d=self.data
        e_phoff=struct.unpack_from('<Q', d, 0x20)[0]
        e_phentsize=struct.unpack_from('<H', d, 0x36)[0]
        e_phnum=struct.unpack_from('<H', d, 0x38)[0]
        self.segments=[]
        for i in range(e_phnum):
            off=e_phoff+i*e_phentsize
            p_type,p_flags,p_offset,p_vaddr,p_paddr,p_filesz,p_memsz,p_align=struct.unpack_from('<IIQQQQQQ', d, off)
            if p_type==1:
                self.segments.append((p_vaddr,p_vaddr+p_filesz,p_offset))
        # dynamic symbol table
        self.syms={}
        e_shoff=struct.unpack_from('<Q', d, 0x28)[0]
        e_shentsize=struct.unpack_from('<H', d, 0x3a)[0]
        e_shnum=struct.unpack_from('<H', d, 0x3c)[0]
        e_shstrndx=struct.unpack_from('<H', d, 0x3e)[0]
        sh=[]
        for i in range(e_shnum):
            off=e_shoff+i*e_shentsize
            vals=struct.unpack_from('<IIQQQQIIQQ', d, off)
            sh.append(vals)
        def cstr(off):
            end=d.index(b'\0', off)
            return d[off:end].decode('latin1')
        self.plt={}
        if e_shstrndx < len(sh):
            dynsyms=[]
            for s in sh:
                if s[1]==11: # SHT_DYNSYM
                    off,size,entsize = s[4],s[5],s[9] or 24
                    str_off = sh[s[6]][4] if s[6] < len(sh) else 0
                    n=size//entsize
                    for j in range(n):
                        st_name,st_info,st_other,st_shndx,st_value,st_size = struct.unpack_from('<IBBHQQ', d, off+j*entsize)
                        name=cstr(str_off+st_name) if st_name else ''
                        dynsyms.append(name)
                        if name: self.syms.setdefault(name, st_value)
            # PLT relocations .rela.plt (4)
            got2name={}
            for s in sh:
                if s[1]==4:
                    off,size,entsize=s[4],s[5],s[9] or 24
                    for j in range(size//entsize):
                        r_offset,r_info,r_addend=struct.unpack_from('<QQq', d, off+j*entsize)
                        si=r_info>>32
                        if si < len(dynsyms): got2name[r_offset]=dynsyms[si]
            # .plt section (type SHT_PROGBITS named .plt)
            shstr_off=sh[e_shstrndx][4]
            for s in sh:
                nm=d[shstr_off+s[0]:d.index(b'\0', shstr_off+s[0])].decode()
                if nm=='.plt':
                    poff,pva,psize=s[4],s[3],s[5]
                    a=0
                    while a+6 <= psize:
                        ins=d[poff+a:poff+a+6]
                        if ins[0]==0xff and ins[1]==0x25:
                            disp=struct.unpack_from('<i', ins, 2)[0]
                            got=pva+a+6+disp
                            if got in got2name:
                                self.plt[pva+a]=got2name[got]
                        a+=16
    def read(self, va, n):
        for s,e,off in self.segments:
            if s <= va and va+n <= e:
                return self.data[off+(va-s):off+(va-s)+n]
        return b'\0'*n
    def find_str_va(self, s):
        if isinstance(s,str): s=s.encode()
        i=self.data.find(s+b'\0')
        return None

def emulate(elf, start, end, verbose=False):
    md=Cs(CS_ARCH_X86, CS_MODE_64); md.detail=True
    code=elf.read(start, end-start)
    STACK_BASE=0x7fff00000000
    regs={'rsp':STACK_BASE,'rbp':STACK_BASE+0x1000}
    xmms={}
    mem={}
    def new_mem_base():
        return 0x600000000000 + len(mem)*0x1000
    mem_next=[0x600000000000]
    def alloc(size):
        base=mem_next[0]
        mem_next[0]+=max(size,0x10)+0x100
        return base
    def wbytes(addr, b):
        for i,x in enumerate(b): mem[addr+i]=x
    def rbytes(addr, n):
        out=bytearray()
        for i in range(n):
            a=addr+i
            if a in mem: out.append(mem[a])
            else:
                seg=elf.read(a,1)
                out.append(seg[0] if seg else 0)
        return bytes(out)
    def getreg(insn, name):
        full = REGMAP.get(name,name)
        return regs.get(full,0)
    REGMAP={}
    # capstone register name aliases: map 32/16/8-bit to 64-bit where possible
    def canon(n):
        for base in ['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11','r12','r13','r14','r15']:
            if n==base or (n.startswith('e') and n[1:]==base[1:]) or (base.startswith('r') and n==base+'d'):
                return base
        aliases={'eax':'rax','ebx':'rbx','ecx':'rcx','edx':'rdx','esi':'rsi','edi':'rdi','ebp':'rbp','esp':'rsp',
                 'ax':'rax','bx':'rbx','cx':'rcx','dx':'rdx','si':'rsi','di':'rdi','bp':'rbp','sp':'rsp',
                 'al':'rax','bl':'rbx','cl':'rcx','dl':'rdx','sil':'rsi','dil':'rdi','bpl':'rbp','spl':'rsp',
                 'r8d':'r8','r9d':'r9','r10d':'r10','r11d':'r11','r12d':'r12','r13d':'r13','r14d':'r14','r15d':'r15',
                 'r8w':'r8','r9w':'r9','r10w':'r10','r11w':'r11','r12w':'r12','r13w':'r13','r14w':'r14','r15w':'r15',
                 'r8b':'r8','r9b':'r9','r10b':'r10','r11b':'r11','r12b':'r12','r13b':'r13','r14b':'r14','r15b':'r15'}
        return aliases.get(n,n)
    def setreg(n,v):
        regs[canon(n)]=v & 0xffffffffffffffff
    def mem_addr(insn, op):
        m=op.mem
        addr=0
        if m.base:
            if m.base==44: # X86_REG_RIP? use name instead
                pass
            bn=insn.reg_name(m.base)
            if bn=='rip': addr=insn.address+insn.size
            else: addr=getreg(insn,bn)
        if m.index:
            addr += getreg(insn, insn.reg_name(m.index))*m.scale
        addr += m.disp
        return addr & 0xffffffffffffffff
    # find PLT addresses for _Znwm and maybe memcpy etc via syms? dynsym gives 0 for plt; use PLT disasm symbol names not available. Get from objdump? Let's detect calls by target->name using elf.syms if present.
    # In ELF, dynsym _Znwm value is PLT VA in old binary likely 0x8b7d7f0? Actually readelf -Ws shows.
    # Instead: identify calls to address whose target we know from dynsym names
    callnames=dict(elf.plt)
    insns=list(md.disasm(code, start))
    collected=[]
    for insn in insns:
        m=insn.mnemonic; ops=insn.operands
        try:
            if m=='lea':
                a=mem_addr(insn, ops[1]); setreg(insn.reg_name(ops[0].reg), a)
            elif m in ('mov','movabs','movzx','movsx','movsxd'):
                dst,src=ops[0],ops[1]
                if dst.type==X86_OP_REG:
                    rn=insn.reg_name(dst.reg)
                    if rn.startswith('xmm') or rn.startswith('ymm'):
                        if src.type==X86_OP_REG:
                            sn=insn.reg_name(src.reg); xmms[rn]=xmms.get(sn,b'\0'*16)
                        elif src.type==X86_OP_MEM:
                            n=dst.size or 16; xmms[rn]=rbytes(mem_addr(insn,src), n).ljust(16,b'\0')
                        elif src.type==X86_OP_IMM:
                            xmms[rn]=int(src.imm).to_bytes(16,'little')
                    else:
                        if src.type==X86_OP_IMM: v=int(src.imm)
                        elif src.type==X86_OP_REG: v=getreg(insn, insn.reg_name(src.reg))
                        elif src.type==X86_OP_MEM:
                            sz=src.size or dst.size or 8
                            v=int.from_bytes(rbytes(mem_addr(insn,src), sz),'little')
                        else: v=0
                        # partial register write? ignore high bits for now; enough for offsets/sizes
                        if rn in ('eax','ebx','ecx','edx','esi','edi','r8d','r9d','r10d','r11d','r12d','r13d','r14d','r15d'):
                            v &= 0xffffffff
                        setreg(rn, v)
                elif dst.type==X86_OP_MEM:
                    a=mem_addr(insn,dst)
                    if src.type==X86_OP_IMM:
                        sz=dst.size or 8
                        wbytes(a, int(src.imm).to_bytes(sz,'little',signed=False) if src.imm>=0 else (int(src.imm)&((1<<(sz*8))-1)).to_bytes(sz,'little'))
                    elif src.type==X86_OP_REG:
                        rn=insn.reg_name(src.reg)
                        if rn.startswith('xmm') or rn.startswith('ymm'):
                            wbytes(a, xmms.get(rn,b'\0'*16)[:16])
                        else:
                            v=getreg(insn,rn); sz=dst.size or 8
                            wbytes(a, (v & ((1<<(sz*8))-1)).to_bytes(sz,'little'))
                    elif src.type==X86_OP_MEM:
                        sz=src.size or dst.size or 8
                        wbytes(a, rbytes(mem_addr(insn,src), sz))
            elif m in ('movups','movaps','movdqa','movdqu','movq','movsd','movss'):
                dst,src=ops[0],ops[1]
                if dst.type==X86_OP_REG and insn.reg_name(dst.reg).startswith('xmm'):
                    rn=insn.reg_name(dst.reg)
                    if src.type==X86_OP_MEM:
                        n=16 if m in ('movups','movaps','movdqa','movdqu') else (8 if m in ('movq','movsd') else 4)
                        xmms[rn]=rbytes(mem_addr(insn,src),n).ljust(16,b'\0')
                    elif src.type==X86_OP_REG:
                        xmms[rn]=xmms.get(insn.reg_name(src.reg),b'\0'*16)
                elif dst.type==X86_OP_MEM:
                    a=mem_addr(insn,dst)
                    if src.type==X86_OP_REG and insn.reg_name(src.reg).startswith('xmm'):
                        n=16 if m in ('movups','movaps','movdqa','movdqu') else (8 if m in ('movq','movsd') else 4)
                        wbytes(a, xmms.get(insn.reg_name(src.reg),b'\0'*16)[:n])
                    elif src.type==X86_OP_IMM:
                        n=dst.size or 8; wbytes(a, int(src.imm).to_bytes(n,'little'))
            elif m in ('xorps','xorpd','pxor'):
                if ops[0].type==X86_OP_REG and ops[1].type==X86_OP_REG and ops[0].reg==ops[1].reg:
                    xmms[insn.reg_name(ops[0].reg)]=b'\0'*16
            elif m in ('xor','sub') and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_REG and ops[0].reg==ops[1].reg:
                setreg(insn.reg_name(ops[0].reg),0)
            elif m in ('add','sub'):
                if ops[0].type==X86_OP_REG:
                    rn=insn.reg_name(ops[0].reg)
                    v=getreg(insn,rn)
                    if ops[1].type==X86_OP_IMM: dv=int(ops[1].imm)
                    elif ops[1].type==X86_OP_REG: dv=getreg(insn,insn.reg_name(ops[1].reg))
                    else: dv=0
                    setreg(rn, v+dv if m=='add' else v-dv)
            elif m in ('push','pop'):
                if m=='push':
                    regs['rsp']-=8
                    if ops[0].type==X86_OP_REG: wbytes(regs['rsp'], (getreg(insn,insn.reg_name(ops[0].reg))&((1<<64)-1)).to_bytes(8,'little'))
                else:
                    regs['rsp']+=8
            elif m=='call':
                target=ops[0].imm if ops[0].type==X86_OP_IMM else 0
                # decode array of libc++ std::string at [rsi, rsi+rdx) when rsi==rsp
                if getreg(insn,'rsi')==getreg(insn,'rsp'):
                    base=getreg(insn,'rsi')
                    endp=getreg(insn,'rdx')
                    n=endp-base
                    if 0 < n <= 0x4000 and n % 24 == 0:
                        for k in range(n//24):
                            slot=base+k*24
                            b0=mem.get(slot,0)
                            if (b0 & 1)==0:
                                ln=b0>>1
                                if 0 < ln <= 23:
                                    raw=bytes(mem.get(slot+1+j,0) for j in range(ln))
                                    collected.append(raw.decode('latin1'))
                            else:
                                ln=int.from_bytes(bytes(mem.get(slot+8+j,0) for j in range(8)),'little')
                                ptr=int.from_bytes(bytes(mem.get(slot+16+j,0) for j in range(8)),'little')
                                if 0 < ln < 1000 and ptr:
                                    raw=bytes(mem.get(ptr+j,0) for j in range(ln))
                                    collected.append(raw.decode('latin1'))
                name=callnames.get(target,'')
                if name in ('_Znwm','_Znam'):
                    size=getreg(insn,'rdi')
                    rax=alloc(size if 0<size<0x10000 else 0x100)
                    setreg('rax',rax)
                elif name in ('_ZdlPv','_ZdaPv'):
                    pass
                else:
                    # unknown slope: assume rax unknown (keep but could be pointer); print if verbose
                    if verbose: print('CALL',hex(insn.address),hex(target),name,file=sys.stderr)
            elif m=='ret':
                pass
            elif m in ('nop','endbr64','int3','leave','cdqe','cltq','cqo'):
                if m=='leave': regs['rsp']=getreg(insn,'rbp'); regs['rbp']=0
            elif m in ('cmp','test','jmp','je','jne','jz','jnz','ja','jb','jae','jbe','jg','jl','jge','jle','jmp','set','cmov','sal','shl','shr','sar','imul','and','or','not','neg','inc','dec','pop','push'):
                # ignore control flow/arith for now
                pass
            else:
                if verbose: print('SKIP',hex(insn.address),m,insn.op_str,file=sys.stderr)
        except Exception as e:
            if verbose: print('ERR',hex(insn.address),m,insn.op_str,e,file=sys.stderr)
    # extract candidate strings from memory regions: scan heap buffers for ascii runs, and stack for SSO strings
    out=set()
    # heap: standard object buffers contain full command string followed by 0
    # scan all mem bytes for printable runs >= 5
    addrs=sorted(mem.keys())
    # build contiguous printable runs from mem dict; also include file-backed bytes if peeked
    # simpler: gather runs from all addresses in mem where byte printable
    cur=[]; cur_addr=None; prev=None
    for a in addrs:
        b=mem[a]
        if 32<=b<127:
            if prev is None or a==prev+1:
                cur.append(b)
            else:
                if cur: out.add(bytes(cur).decode())
                cur=[b]
            prev=a
        else:
            if cur: out.add(bytes(cur).decode())
            cur=[]; prev=None
    if cur: out.add(bytes(cur).decode())
    return out, collected

if __name__=='__main__':
    path=sys.argv[1]
    elf=ELF(path)
    start=int(sys.argv[2],0)
    end=int(sys.argv[3],0)
    strs, collected = emulate(elf,start,end,verbose='-v' in sys.argv)
    if '-raw' in sys.argv:
        for s in collected: print(s)
        print('COLLECTED', len(collected), file=sys.stderr)
        sys.exit(0)
    cmdre=re.compile(r'^[A-Za-z][A-Za-z0-9_.]*(?:0x[0-9a-fA-F]+)?[A-Za-z0-9_.]*$')
    # print all strings containing typical command prefix or dot
    cands=sorted(s for s in strs if re.match(r'^(OidbSvc|trpc\.|MessageSvc|msg_svc|wtlogin|ConnAuthSvr|QQConnectLogin|MsgProxy|HttpConn|LightAppSvc|QunAlbum|Groupeffect|StatSvc|Qzone|yundong|MQUpdate|OidbSvcTrpcTcp|oidb_|OidbSvcTcp|trpc)', s) or ('0x' in s and '.' in s))
    for s in cands: print(s)
    print('TOTAL_CANDS',len(cands),file=sys.stderr)
