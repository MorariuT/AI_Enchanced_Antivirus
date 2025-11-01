from elftools.elf.constants import P_FLAGS
from elftools.elf.elffile import ELFFile
from capstone import *
import re

FORTIFY_SYMS = (
    "__memcpy_chk", "__memmove_chk", "__memset_chk", "__sprintf_chk",
    "__vsprintf_chk", "__snprintf_chk", "__vsnprintf_chk", "__fprintf_chk",
    "__printf_chk", "__fgets_chk", "__fread_chk",
)


class ELF():
    def __init__(self, filename: str):
        self.filename = filename
        self.is_pie = False
        self.has_nx = None
        self.relro = "Unknown"
        self.has_canary = False
        self.has_fortify = False
        self.has_rpath = False
        self.has_runpath = False
        self.is_stripped = False
        self.interpreter = None
        self.arch = None
        self.libs = []

        self._analyze()

    # ---------------- INTERNAL METHODS ---------------- #

    def _analyze(self):
        with open(self.filename, "rb") as f:
            elffile = ELFFile(f)
            self.arch = f"{elffile.header['e_machine']} ({elffile.elfclass}-bit)"
            self.interpreter = self._get_interpreter(elffile)
            self.is_pie = self._is_pie(elffile)
            self.has_nx = self._has_nx(elffile)
            self.relro = self._relro(elffile)
            self.has_canary = self._has_canary(elffile)
            self.has_fortify = self._has_fortify(elffile)
            rpath, runpath = self._rpath_runpath(elffile)
            self.has_rpath = bool(rpath)
            self.has_runpath = bool(runpath)
            self.is_stripped = elffile.get_section_by_name(".symtab") is None
            self.libs = self._get_needed_libs(elffile)

    # ---------------- CHECK METHODS ---------------- #

    def _get_interpreter(self, elffile):
        for seg in elffile.iter_segments():
            if seg.header.p_type == "PT_INTERP":
                data = seg.data()
                return data.decode("utf-8", errors="ignore").strip("\x00")
        return None

    def _is_pie(self, elffile):
        return elffile.header["e_type"] == "ET_DYN"

    def _has_nx(self, elffile):
        for ph in elffile.iter_segments():
            if ph.header.p_type == "PT_GNU_STACK" or getattr(ph.header, "p_type", None) == 0x6474E551:
                pf = ph.header.p_flags
                PF_X = P_FLAGS.PF_X
                return not (pf & PF_X)
        return None 
    def _relro(self, elffile):
        has_gnu_relro = any(seg.header.p_type == "PT_GNU_RELRO" for seg in elffile.iter_segments())
        bind_now = False
        dyn = elffile.get_section_by_name(".dynamic")
        if dyn:
            for tag in dyn.iter_tags():
                if tag.entry.d_tag == "DT_BIND_NOW":
                    bind_now = True
                if getattr(tag.entry, "d_tag", None) == "DT_FLAGS_1":
                    if getattr(tag.entry, "d_val", 0) & 0x1:
                        bind_now = True
        if has_gnu_relro and bind_now:
            return "Full"
        if has_gnu_relro:
            return "Partial"
        return "None"

    def _has_canary(self, elffile):
        names = set()
        for secname in (".dynsym", ".symtab"):
            sec = elffile.get_section_by_name(secname)
            if not sec:
                continue
            for sym in sec.iter_symbols():
                if sym.name:
                    names.add(sym.name)
        return "__stack_chk_fail" in names or "__stack_chk_guard" in names

    def _has_fortify(self, elffile):
        for secname in (".dynsym", ".symtab"):
            sec = elffile.get_section_by_name(secname)
            if not sec:
                continue
            for sym in sec.iter_symbols():
                for chk in FORTIFY_SYMS:
                    if chk in sym.name:
                        return True
        return False

    def _rpath_runpath(self, elffile):
        dyn = elffile.get_section_by_name(".dynamic")
        if not dyn:
            return None, None
        rpath = None
        runpath = None
        for tag in dyn.iter_tags():
            if tag.entry.d_tag == "DT_RPATH":
                rpath = tag.rpath
            if tag.entry.d_tag == "DT_RUNPATH":
                runpath = tag.runpath
        return rpath, runpath

    def _get_needed_libs(self, elffile):
        dyn = elffile.get_section_by_name(".dynamic")
        if not dyn:
            return []
        libs = []
        for tag in dyn.iter_tags():
            if tag.entry.d_tag == "DT_NEEDED":
                libs.append(tag.needed)
        return libs

    def summary(self):
        print(f"File:            {self.filename}")
        print(f"Arch:            {self.arch}")
        print(f"Interpreter:     {self.interpreter or 'None'}")
        print(f"PIE:             {self.is_pie}")
        print(f"NX:              {self.has_nx}")
        print(f"RELRO:           {self.relro}")
        print(f"Canary:          {self.has_canary}")
        print(f"FORTIFY:         {self.has_fortify}")
        print(f"RPATH:           {self.has_rpath}")
        print(f"RUNPATH:         {self.has_runpath}")
        print(f"Stripped:        {self.is_stripped}")
        print(f"Shared libs:     {', '.join(self.libs) if self.libs else 'None'}")



    def dump_elf_strings(self, n=5) -> list[str]:
        ret = []
        with open(self.filename, "rb") as f:
            data = f.read()
        pattern = rb"[ -~]{%d,}" % n
        for match in re.finditer(pattern, data):
            s = (match.group().decode('ascii', errors='ignore'))
            ret.append(s)
        return ret

    def dump_elf_header(self) -> list[str]:
        ret = []
        with open(self.filename, 'rb') as f:
            elffile = ELFFile(f)
            for k, v in elffile.header.items():
                s = f"{k}: {v}"
                ret.append(s)
        return ret;

    def dump_elf_sections(self) -> list[str]:
        ret = []
        with open(self.filename, 'rb') as f:
            elffile = ELFFile(f)
            for section in elffile.iter_sections():
                s = f"[{section.name}] Type={section['sh_type']} Size={section['sh_size']}"
                ret.append(s)
        return ret;

    def dump_elf_symbols(self) -> list[str]:
        ret = []
        with open(self.filename, 'rb') as f:
            elffile = ELFFile(f)
            symtab = elffile.get_section_by_name('.symtab')
            if symtab:
                for sym in symtab.iter_symbols():
                    s = (f"{sym.name:40} 0x{sym['st_value']:08x}  size={sym['st_size']}")
                    ret.append(s)
        return ret

    def dump_elf_relocations(self) -> list[str]:
        ret = []
        with open(self.filename, 'rb') as f:
            elffile = ELFFile(f)
            for section in elffile.iter_sections():
                if section['sh_type'] == 'SHT_RELA' or section['sh_type'] == 'SHT_REL':
                    s = (f"=== RELOCATIONS in {section.name} ===  ")
                    for rel in section.iter_relocations():
                        s += str(rel) + '\n'
                        ret.append(s);
        return ret

    def dump_elf_assembly(self) -> list[str]:
        ret = []
        with open(self.filename, 'rb') as f:
            elffile = ELFFile(f)
            text_section = elffile.get_section_by_name('.text')
            if text_section:
                code = text_section.data()
                addr = text_section['sh_addr']
                arch = elffile['e_machine']
                if arch == 'EM_X86_64':
                    md = Cs(CS_ARCH_X86, CS_MODE_64)
                elif arch == 'EM_386':
                    md = Cs(CS_ARCH_X86, CS_MODE_32)
                elif arch == 'EM_ARM':
                    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
                elif arch == 'EM_AARCH64':
                    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
                else:
                    s = (f"Unsupported architecture: {arch}")
                    return [s]
                for i in md.disasm(code, addr):
                    s = (f"0x{i.address:08x}:\t{i.mnemonic}\t{i.op_str}")
                    ret.append(s)
            else:
                return ["No .text section found!"]

        return ret;






