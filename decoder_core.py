"""Core disassembly engine and byte parsing."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

from capstone import Cs, CS_ARCH_ARM, CS_ARCH_ARM64, CS_ARCH_X86
from capstone import CS_MODE_32, CS_MODE_64, CS_MODE_ARM, CS_MODE_THUMB
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG


ARCH_CHOICES = {
    "x86 (32-bit)": (CS_ARCH_X86, CS_MODE_32),
    "x86 (64-bit)": (CS_ARCH_X86, CS_MODE_64),
    "ARM": (CS_ARCH_ARM, CS_MODE_ARM),
    "ARM Thumb": (CS_ARCH_ARM, CS_MODE_THUMB),
    "ARM64": (CS_ARCH_ARM64, 0),
}


@dataclass
class Insn:
    address: int
    size: int
    bytes_hex: str
    mnemonic: str
    op_str: str
    arch_key: str
    index: int = 0

    @property
    def text(self) -> str:
        if self.op_str:
            return f"{self.mnemonic} {self.op_str}"
        return self.mnemonic


@dataclass
class DisasmResult:
    arch_key: str
    base_address: int
    insns: list[Insn] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def parse_hex_input(text: str) -> tuple[int, bytes, list[str], bool]:
    errors: list[str] = []
    raw = text.strip()
    if not raw:
        return 0, b"", ["Введите hex-байты или загрузите файл."], False

    base_address = 0
    body = raw
    had_inline_address = False

    addr_match = re.match(
        r"^(?:0x)?([0-9a-fA-F]+)\s*[:=]\s*(.+)$",
        raw,
        flags=re.DOTALL,
    )
    if addr_match:
        base_address = int(addr_match.group(1), 16)
        body = addr_match.group(2)
        had_inline_address = True

    body = body.replace("\r", " ").replace("\n", " ")
    body = re.sub(r"/\*.*?\*/", " ", body, flags=re.DOTALL)
    body = re.sub(r"(?://|#|;).*$", " ", body, flags=re.MULTILINE)
    body = body.replace(",", " ")

    tokens = re.findall(r"[0-9a-fA-F]{1,2}", body)
    if not tokens:
        compact = re.sub(r"[^0-9a-fA-F]", "", body)
        if len(compact) >= 2 and len(compact) % 2 == 0:
            tokens = [compact[i : i + 2] for i in range(0, len(compact), 2)]
        else:
            return base_address, b"", ["Не удалось распознать hex-байты."], had_inline_address

    data = bytearray()
    for token in tokens:
        if len(token) == 1:
            errors.append(f"Пропущен неполный байт: {token}")
            continue
        data.append(int(token, 16))

    if not data:
        return base_address, b"", ["После разбора не осталось байтов."], had_inline_address

    return base_address, bytes(data), errors, had_inline_address


def load_binary_file(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def disassemble_bytes(
    data: bytes,
    base_address: int,
    arch_key: str,
    max_insns: int = 5000,
) -> DisasmResult:
    result = DisasmResult(arch_key=arch_key, base_address=base_address)
    if arch_key not in ARCH_CHOICES:
        result.errors.append(f"Неизвестная архитектура: {arch_key}")
        return result
    if not data:
        result.errors.append("Нет данных для дизассемблирования.")
        return result

    arch, mode = ARCH_CHOICES[arch_key]
    md = Cs(arch, mode)
    md.detail = True

    count = 0
    for ins in md.disasm(data, base_address):
        result.insns.append(
            Insn(
                address=ins.address,
                size=ins.size,
                bytes_hex=" ".join(f"{b:02X}" for b in ins.bytes),
                mnemonic=ins.mnemonic,
                op_str=ins.op_str,
                arch_key=arch_key,
            )
        )
        count += 1
        if count >= max_insns:
            result.errors.append(f"Остановлено после {max_insns} инструкций.")
            break

    for idx, ins in enumerate(result.insns):
        ins.index = idx

    if not result.insns:
        result.errors.append("Capstone не смог разобрать ни одной инструкции.")

    return result


def format_address(value: int) -> str:
    return f"0x{value:08X}"


def iter_branch_targets(insns: Iterable[Insn]) -> set[int]:
    targets: set[int] = set()
    for ins in insns:
        m = ins.mnemonic.lower()
        if m.startswith("j") and m not in {"jmp"}:
            pass
        if m in {"jmp", "call", "loop", "loope", "loopne"} or m.startswith("j"):
            match = re.search(r"0x[0-9a-fA-F]+", ins.op_str)
            if match:
                targets.add(int(match.group(0), 16))
    return targets


def extract_immediate(ins: Insn) -> int | None:
    if not ins.op_str:
        return None
    match = re.search(r"(?:0x)?([0-9a-fA-F]+)h?", ins.op_str)
    if match and ins.mnemonic.lower() in {"mov", "push", "add", "sub", "cmp", "test", "and", "or", "xor"}:
        token = match.group(1)
        try:
            return int(token, 16 if "0x" in ins.op_str.lower() or token.endswith("h") else 10)
        except ValueError:
            return None
    return None


def is_memory_op(ins: Insn) -> bool:
    return "[" in ins.op_str


def is_call(ins: Insn) -> bool:
    return ins.mnemonic.lower() == "call"


def is_ret(ins: Insn) -> bool:
    return ins.mnemonic.lower() in {"ret", "retn", "retf"}


def is_conditional_branch(ins: Insn) -> bool:
    m = ins.mnemonic.lower()
    return m.startswith("j") and m != "jmp"


def is_unconditional_jump(ins: Insn) -> bool:
    return ins.mnemonic.lower() == "jmp"
