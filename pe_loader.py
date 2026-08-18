"""Minimal PE32 parser for DLL/EXE viewing and patching."""

from __future__ import annotations

import struct
from dataclasses import dataclass


@dataclass
class PESection:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int

    @property
    def virtual_end(self) -> int:
        return self.virtual_address + max(self.virtual_size, self.raw_size)


@dataclass
class PEFile:
    path: str
    data: bytearray
    image_base: int
    entry_point_rva: int
    is_dll: bool
    sections: list[PESection]
    machine: int

    @property
    def entry_point_va(self) -> int:
        return self.image_base + self.entry_point_rva

    def section_by_name(self, name: str) -> PESection | None:
        target = name.lower().strip("\x00")
        for sec in self.sections:
            if sec.name.lower().strip("\x00") == target:
                return sec
        return None

    def rva_to_offset(self, rva: int) -> int | None:
        for sec in self.sections:
            if sec.virtual_address <= rva < sec.virtual_end:
                delta = rva - sec.virtual_address
                if delta >= sec.raw_size:
                    return None
                return sec.raw_offset + delta
        return None

    def va_to_offset(self, va: int) -> int | None:
        if va < self.image_base:
            return None
        return self.rva_to_offset(va - self.image_base)

    def offset_to_va(self, offset: int) -> int | None:
        for sec in self.sections:
            if sec.raw_offset <= offset < sec.raw_offset + sec.raw_size:
                delta = offset - sec.raw_offset
                return self.image_base + sec.virtual_address + delta
        return None

    def read_at_va(self, va: int, size: int) -> bytes | None:
        offset = self.va_to_offset(va)
        if offset is None:
            return None
        return bytes(self.data[offset : offset + size])

    def write_at_va(self, va: int, payload: bytes) -> bool:
        offset = self.va_to_offset(va)
        if offset is None:
            return False
        if offset + len(payload) > len(self.data):
            return False
        self.data[offset : offset + len(payload)] = payload
        return True

    def section_bytes(self, section: PESection) -> bytes:
        size = min(section.raw_size, section.virtual_size) if section.virtual_size else section.raw_size
        if size <= 0:
            size = section.raw_size
        start = section.raw_offset
        return bytes(self.data[start : start + size])

    def section_va(self, section: PESection) -> int:
        return self.image_base + section.virtual_address

    def info_text(self) -> str:
        kind = "DLL" if self.is_dll else "EXE"
        lines = [
            f"Файл: {self.path}",
            f"Тип: {kind}",
            f"ImageBase: 0x{self.image_base:08X}",
            f"EntryPoint: 0x{self.entry_point_va:08X}",
            f"Размер: {len(self.data)} байт",
            "",
            "Секции:",
        ]
        for sec in self.sections:
            lines.append(
                f"  {sec.name.strip(chr(0))}: VA=0x{sec.virtual_address:08X} "
                f"size=0x{sec.virtual_size:X} raw=0x{sec.raw_offset:X}"
            )
        return "\n".join(lines)


def load_pe(path: str) -> PEFile:
    with open(path, "rb") as fh:
        data = bytearray(fh.read())

    if len(data) < 0x40 or data[0:2] != b"MZ":
        raise ValueError("Это не PE-файл (нет MZ).")

    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 4 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Неверный PE-заголовок.")

    coff = pe_off + 4
    machine, num_sections, _, _, _, opt_size, characteristics = struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + 20
    if opt + opt_size > len(data):
        raise ValueError("Optional header повреждён.")

    magic = struct.unpack_from("<H", data, opt)[0]
    if magic != 0x10B:
        raise ValueError("Поддерживается только PE32 (32-bit).")

    image_base = struct.unpack_from("<I", data, opt + 28)[0]
    entry_rva = struct.unpack_from("<I", data, opt + 16)[0]
    is_dll = bool(characteristics & 0x2000)

    sec_table = opt + opt_size
    sections: list[PESection] = []
    for i in range(num_sections):
        off = sec_table + i * 40
        if off + 40 > len(data):
            break
        name = data[off : off + 8].decode("ascii", errors="replace")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append(
            PESection(
                name=name,
                virtual_address=vaddr,
                virtual_size=vsize,
                raw_offset=raw_ptr,
                raw_size=raw_size,
            )
        )

    return PEFile(
        path=path,
        data=data,
        image_base=image_base,
        entry_point_rva=entry_rva,
        is_dll=is_dll,
        sections=sections,
        machine=machine,
    )


def save_pe(pe: PEFile, path: str | None = None) -> str:
    out = path or pe.path
    with open(out, "wb") as fh:
        fh.write(pe.data)
    return out
