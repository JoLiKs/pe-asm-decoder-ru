"""User-friendly patch helpers for PE editing."""

from __future__ import annotations

import struct


def parse_hex_bytes(text: str) -> bytes:
    cleaned = text.replace(",", " ").replace("\n", " ").strip()
    parts = [p for p in cleaned.split() if p]
    if not parts:
        return b""
    out = bytearray()
    for part in parts:
        if len(part) == 1:
            part = "0" + part
        out.append(int(part, 16))
    return bytes(out)


def bytes_to_hex(data: bytes) -> str:
    return " ".join(f"{b:02X}" for b in data)


def make_nop(count: int) -> bytes:
    return b"\x90" * max(1, count)


def make_short_jmp(from_va: int, to_va: int) -> bytes:
    rel = (to_va - (from_va + 2)) & 0xFF
    if rel > 0x7F:
        raise ValueError("Короткий JMP не досягает. Используйте длинный JMP.")
    return bytes([0xEB, rel])


def make_near_jmp(from_va: int, to_va: int) -> bytes:
    rel = (to_va - (from_va + 5)) & 0xFFFFFFFF
    return b"\xE9" + struct.pack("<I", rel)


def make_call(from_va: int, to_va: int) -> bytes:
    rel = (to_va - (from_va + 5)) & 0xFFFFFFFF
    return b"\xE8" + struct.pack("<I", rel)


def patch_immediate_u32(old_bytes: bytes, old_value: int, new_value: int) -> bytes | None:
    old_le = struct.pack("<I", old_value & 0xFFFFFFFF)
    new_le = struct.pack("<I", new_value & 0xFFFFFFFF)
    idx = old_bytes.find(old_le)
    if idx < 0:
        return None
    patched = bytearray(old_bytes)
    patched[idx : idx + 4] = new_le
    return bytes(patched)


FRIENDLY_PRESETS = {
    "nop": "Отключить команду (NOP — ничего не делать)",
    "jmp": "Поставить прыжок на адрес",
    "call": "Вызвать функцию по адресу",
    "number": "Изменить число в команде",
    "bytes": "Изменить байты вручную (hex)",
}


def describe_preset(key: str) -> str:
    return FRIENDLY_PRESETS.get(key, key)
