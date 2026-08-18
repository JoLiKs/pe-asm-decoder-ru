"""Map assembly instructions to game-specific meaning (HotA / H3)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from decoder_core import Insn
from ru_explainer import explain_ru
from h3_database import (
    BLOCK_PURPOSE_HINTS,
    GLOBAL_POINTERS,
    HERO_FIELDS,
    HERO_RANGES,
    KNOWN_FUNCTIONS,
    PLAYER_FIELDS,
    PRIMARY_SKILLS,
    SECONDARY_SKILLS,
)


@dataclass
class SemanticHit:
    category: str
    short: str
    detail: str
    confidence: int = 5
    tags: list[str] = field(default_factory=list)


@dataclass
class InstructionSemantics:
    summary: str
    hits: list[SemanticHit] = field(default_factory=list)

    @property
    def tags(self) -> set[str]:
        out: set[str] = set()
        for hit in self.hits:
            out.update(hit.tags)
        return out


_MEM_RE = re.compile(
    r"\[(?:([a-zA-Z]+)\s*\+\s*)?(0x[0-9a-fA-F]+|[0-9a-fA-F]+h?)\]|"
    r"(?:dword|byte|word|qword)\s+ptr\s+\[(0x[0-9a-fA-F]+)\]",
    re.IGNORECASE,
)
_CALL_RE = re.compile(r"(0x[0-9a-fA-F]+)", re.IGNORECASE)


def _parse_int(token: str) -> int:
    token = token.strip().lower().rstrip("h")
    return int(token, 16)


def _extract_call_target(ins: Insn) -> int | None:
    if ins.mnemonic.lower() != "call":
        return None
    match = _CALL_RE.search(ins.op_str)
    if not match:
        return None
    try:
        return _parse_int(match.group(1))
    except ValueError:
        return None


def _extract_absolute_address(op_str: str) -> int | None:
    match = re.search(r"(?:0x)?([0-9a-fA-F]{6,8})", op_str, re.IGNORECASE)
    if not match:
        return None
    try:
        return _parse_int(match.group(1))
    except ValueError:
        return None


def _is_likely_hero_base(reg: str | None) -> bool:
    return reg in {"esi", "ecx", "eax", "edi", None}


def _is_likely_player_base(reg: str | None) -> bool:
    return reg in {"ebx", "edx", "ebp"}


def _extract_memory_refs(op_str: str) -> list[tuple[str | None, int]]:
    refs: list[tuple[str | None, int]] = []
    for match in _MEM_RE.finditer(op_str):
        reg = match.group(1)
        off_token = match.group(2) or match.group(3)
        if not off_token:
            continue
        try:
            refs.append((reg.lower() if reg else None, _parse_int(off_token)))
        except ValueError:
            continue
    return refs


def _hero_field_meaning(offset: int) -> SemanticHit | None:
    if offset in PRIMARY_SKILLS:
        return SemanticHit(
            "primary_skill",
            PRIMARY_SKILLS[offset],
            f"Поле героя+0x{offset:02X}: основная характеристика — {PRIMARY_SKILLS[offset]}.",
            8,
            ["primary_skill"],
        )

    if offset in HERO_FIELDS:
        key, label = HERO_FIELDS[offset]
        tags = [key]
        if key == "experience":
            tags.append("experience")
        if key == "sec_skill_count":
            tags.append("sec_skill")
        if key == "owner":
            tags.append("owner_check")
        return SemanticHit(
            key,
            label,
            f"Поле героя+0x{offset:03X}: {label}.",
            9 if key in {"experience", "owner"} else 8,
            tags,
        )

    for start, end, key, label in HERO_RANGES:
        if start <= offset <= end:
            index = offset - start
            if key == "sec_skill_level":
                skill = SECONDARY_SKILLS.get(index, f"навык #{index}")
                return SemanticHit(
                    "sec_skill",
                    f"Навык «{skill.split(' / ')[-1]}»",
                    f"hero+0x{offset:02X} — уровень навыка «{skill}». "
                    f"0=нет, 1=Basic, 2=Advanced, 3=Expert.",
                    9,
                    ["sec_skill"],
                )
            if key == "sec_skill_pos":
                skill = SECONDARY_SKILLS.get(index, f"навык #{index}")
                return SemanticHit(
                    "sec_skill",
                    f"Слот навыка «{skill.split(' / ')[-1]}»",
                    f"hero+0x{offset:02X} — позиция «{skill}» в окне героя.",
                    8,
                    ["sec_skill"],
                )
            return SemanticHit(key, label, f"hero+0x{offset:02X}: {label}.", 6, [key])

    return None


def _player_field_meaning(offset: int) -> SemanticHit | None:
    if offset not in PLAYER_FIELDS:
        return None
    key, label = PLAYER_FIELDS[offset]
    tags = ["player_res"]
    if key == "gold":
        tags.append("gold")
    extra = (
        " Типично: начисление, списание или проверка «хватает ли золота»."
        if key == "gold"
        else ""
    )
    return SemanticHit(
        key,
        label,
        f"player+0x{offset:02X}: {label}.{extra}",
        9 if key == "gold" else 7,
        tags,
    )


def _absolute_ptr_meaning(address: int) -> SemanticHit | None:
    if address not in GLOBAL_POINTERS:
        return None
    key, label = GLOBAL_POINTERS[address]
    tags = [key]
    if key == "current_hero":
        tags.extend(["hero_ui", "sec_skill"])
    if key == "active_player":
        tags.append("gold")
    return SemanticHit(
        key,
        f"Глобально: {label}",
        f"Адрес 0x{address:08X} — {label}.",
        9,
        tags,
    )


def _function_meaning(address: int) -> SemanticHit | None:
    if address not in KNOWN_FUNCTIONS:
        return None
    desc = KNOWN_FUNCTIONS[address]
    tags: list[str] = []
    if "hook" in desc.lower():
        tags.append("hook")
    if "TakeSS" in desc or "удал" in desc.lower():
        tags.extend(["skill_remove", "sec_skill"])
    if "GetNthSS" in desc or "слот" in desc.lower():
        tags.extend(["skill_query", "sec_skill"])
    if "окна героя" in desc.lower() or "Hero" in desc:
        tags.append("hero_ui")
    if "MsgBox" in desc:
        tags.append("msgbox")
    if "setup" in desc.lower() or "настрой" in desc.lower():
        tags.append("setup_ui")
    return SemanticHit(
        "function",
        desc.split("—")[0].strip(),
        f"Вызов {format_address(address)}: {desc}",
        9,
        tags,
    )


def _register_role(reg: str | None) -> str | None:
    if not reg:
        return None
    roles = {
        "esi": "часто указатель на героя (hero*)",
        "edi": "часто указатель на диалог/UI",
        "ecx": "часто this для thiscall (объект игры/UI)",
        "ebp": "кадр стека / локальные переменные",
        "esp": "вершина стека",
        "eax": "результат / slot index / временное значение",
        "ebx": "база / объект / игрок",
    }
    return roles.get(reg)


def _immediate_gold_hint(value: int) -> SemanticHit | None:
    if value in {1000, 2000, 2500, 5000, 10000, 50000, 100000, 200000}:
        return SemanticHit(
            "gold",
            f"Сумма золота: {value}",
            f"Константа {value} — типичная цена навыка/действия в ForgetSkill и HotA.",
            7,
            ["gold"],
        )
    if 100 <= value <= 5_000_000 and value % 100 == 0:
        return SemanticHit(
            "gold",
            f"Возможная сумма золота: {value}",
            "Круглое число — часто золото или цена.",
            4,
            ["gold"],
        )
    return None


def analyze_instruction(ins: Insn, profile: str = "Универсальный") -> InstructionSemantics:
    ru_short, ru_long = explain_ru(ins)
    hits: list[SemanticHit] = [SemanticHit("ru", ru_short, ru_long, 10, [])]
    m = ins.mnemonic.lower()

    extra_range = profile == "HotA 1.8 HD" or (0x00400000 <= ins.address < 0x02000000)
    if extra_range:
        call_target = _extract_call_target(ins)
        if call_target is not None:
            fn = _function_meaning(call_target)
            if fn:
                hits.append(fn)

        for reg, offset in _extract_memory_refs(ins.op_str):
            reg_hint = _register_role(reg)
            hero_hit = _hero_field_meaning(offset)
            if hero_hit:
                if reg_hint:
                    hero_hit.detail += f" База [{reg}] — {reg_hint}."
                hits.append(hero_hit)
                continue
            player_hit = _player_field_meaning(offset)
            if player_hit and (_is_likely_player_base(reg) or not _is_likely_hero_base(reg)):
                if reg_hint:
                    player_hit.detail += f" База [{reg}] — {reg_hint}."
                hits.append(player_hit)

        if m in {"mov", "lea", "call", "jmp"} or "ptr" in ins.op_str:
            addr = _extract_absolute_address(ins.op_str)
            if addr is not None:
                for candidate in (addr, addr & 0x00FFFFFF, addr | 0x00400000):
                    ptr = _absolute_ptr_meaning(candidate)
                    if ptr:
                        hits.append(ptr)
                        break
                    if candidate in KNOWN_FUNCTIONS and m in {"call", "jmp"}:
                        fn = _function_meaning(candidate)
                        if fn:
                            hits.append(fn)
                        break

        if ins.address in KNOWN_FUNCTIONS:
            hits.append(
                SemanticHit(
                    "hook",
                    KNOWN_FUNCTIONS[ins.address].split("—")[0].strip(),
                    KNOWN_FUNCTIONS[ins.address],
                    9,
                    ["hook"],
                )
            )

    summary = ru_short
    if len(hits) > 1:
        summary = f"{ru_short} · {hits[1].short}"
    return InstructionSemantics(summary, hits)


def _generic_summary(ins: Insn) -> str:
    m = ins.mnemonic.lower()
    if m == "call":
        return "Вызов функции"
    if m == "ret":
        return "Возврат"
    if m.startswith("j"):
        return "Переход"
    if m in {"cmp", "test"}:
        return "Сравнение"
    if "[" in ins.op_str:
        return "Доступ к памяти"
    return ins.mnemonic.upper()


def summarize_block(hits_per_insn: list[InstructionSemantics]) -> tuple[str, str, list[str]]:
    tag_counts: dict[str, int] = {}
    all_hits: list[SemanticHit] = []
    for sem in hits_per_insn:
        for hit in sem.hits:
            all_hits.append(hit)
            for tag in hit.tags:
                tag_counts[tag] = tag_counts.get(tag, 0) + 1

    if not all_hits:
        return "Общий код", "Логика без распознанных игровых операций.", []

    primary_tag = max(tag_counts, key=tag_counts.get)
    purpose = BLOCK_PURPOSE_HINTS.get(primary_tag, "Игровая логика")

    unique_short: list[str] = []
    seen: set[str] = set()
    for hit in sorted(all_hits, key=lambda h: -h.confidence):
        if hit.short in seen:
            continue
        seen.add(hit.short)
        unique_short.append(hit.short)
        if len(unique_short) >= 4:
            break

    title = purpose
    if unique_short:
        title = f"{purpose} — {unique_short[0]}"

    summary = purpose + "."
    if len(unique_short) > 1:
        summary += " Также: " + ", ".join(unique_short[1:3]) + "."

    details = [f"[{hit.confidence}/10] {hit.detail}" for hit in sorted(all_hits, key=lambda h: -h.confidence)[:8]]
    return title, summary, details
