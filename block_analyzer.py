"""Semantic block grouping and Russian explanations."""

from __future__ import annotations

from dataclasses import dataclass, field

from decoder_core import (
    Insn,
    disassemble_bytes,
    format_address,
    is_call,
    is_conditional_branch,
    is_memory_op,
    is_ret,
    is_unconditional_jump,
    iter_branch_targets,
)
from ru_explainer import summarize_block_ru
from semantic_engine import InstructionSemantics, analyze_instruction


BLOCK_TYPES = {
    "entry": "Вход / метка",
    "prologue": "Пролог функции",
    "epilogue": "Эпилог / выход",
    "setup": "Подготовка данных",
    "logic": "Вычисления / логика",
    "compare": "Сравнение / проверка",
    "branch": "Условный переход",
    "jump": "Безусловный переход",
    "call": "Вызов функции",
    "memory": "Работа с памятью",
    "stack": "Стек / локальные переменные",
    "return": "Возврат из функции",
    "hook": "Типичный hook / patch site",
    "data": "Данные / не код",
    "unknown": "Смешанный блок",
}


BLOCK_COLORS = {
    "entry": "#1f4d2e",
    "prologue": "#1e4620",
    "epilogue": "#4d1f1f",
    "setup": "#1f3a4d",
    "logic": "#2a2a2a",
    "compare": "#4d3b1f",
    "branch": "#4d4a1f",
    "jump": "#4d2f1f",
    "call": "#1f2f4d",
    "memory": "#3a1f4d",
    "stack": "#1f4d4a",
    "return": "#4d1f2f",
    "hook": "#4d1f4d",
    "data": "#3a3a3a",
    "unknown": "#2f2f2f",
}


@dataclass
class CodeBlock:
    id: int
    start_index: int
    end_index: int
    block_type: str
    title: str
    summary: str
    details: list[str] = field(default_factory=list)
    start_address: int = 0
    end_address: int = 0
    game_title: str = ""
    game_summary: str = ""
    game_details: list[str] = field(default_factory=list)

    @property
    def type_label(self) -> str:
        return BLOCK_TYPES.get(self.block_type, self.block_type)

    @property
    def length(self) -> int:
        return self.end_index - self.start_index + 1


def _classify_instruction(ins: Insn) -> str:
    m = ins.mnemonic.lower()
    ops = ins.op_str.lower()

    if m in {"push", "pop"} and any(x in ops for x in ("ebp", "esp", "rbp", "rsp")):
        return "stack"
    if m in {"push", "pop", "enter", "leave"}:
        return "stack"
    if m == "mov" and "esp" in ops or m == "sub" and "esp" in ops:
        return "prologue"
    if m in {"leave"} or (m == "pop" and "ebp" in ops):
        return "epilogue"
    if is_ret(ins):
        return "return"
    if is_call(ins):
        return "call"
    if is_conditional_branch(ins):
        return "branch"
    if is_unconditional_jump(ins):
        if m == "jmp" and ops.startswith("0x"):
            return "hook"
        return "jump"
    if m in {"cmp", "test"}:
        return "compare"
    if is_memory_op(ins):
        return "memory"
    if m in {"mov", "lea", "xor", "and", "or", "add", "sub", "imul", "idiv", "shl", "shr", "sar", "not", "neg", "inc", "dec"}:
        return "logic"
    if m in {"nop", "int3", "ud2"}:
        return "data"
    return "unknown"


def _block_title(block_type: str, insns: list[Insn]) -> str:
    first = insns[0]
    last = insns[-1]
    addr = f"{format_address(first.address)}..{format_address(last.address)}"

    titles = {
        "entry": f"Точка входа {addr}",
        "prologue": f"Пролог функции {addr}",
        "epilogue": f"Эпилог {addr}",
        "setup": f"Подготовка регистров/аргументов {addr}",
        "logic": f"Основная логика {addr}",
        "compare": f"Проверка условия {addr}",
        "branch": f"Условное ветвление {addr}",
        "jump": f"Переход {addr}",
        "call": f"Вызов API/функции {addr}",
        "memory": f"Чтение/запись памяти {addr}",
        "stack": f"Операции со стеком {addr}",
        "return": f"Возврат {addr}",
        "hook": f"Hook / patch site {addr}",
        "data": f"Служебные/пустые инструкции {addr}",
        "unknown": f"Смешанный участок {addr}",
    }
    return titles.get(block_type, addr)


def _explain_block(block_type: str, insns: list[Insn]) -> tuple[str, list[str]]:
    first = insns[0]
    last = insns[-1]
    details: list[str] = []

    if block_type == "prologue":
        summary = "Создаёт stack frame: сохраняет базовый указатель и резервирует место под локальные переменные."
        if any(i.mnemonic.lower() == "push" and "ebp" in i.op_str.lower() for i in insns):
            details.append("push ebp — сохранение старого frame pointer.")
        if any(i.mnemonic.lower() == "mov" and "ebp, esp" in i.op_str.lower() for i in insns):
            details.append("mov ebp, esp — новый базовый указатель кадра.")
        if any(i.mnemonic.lower() == "sub" and "esp" in i.op_str.lower() for i in insns):
            details.append("sub esp, N — выделение места под локальные переменные.")
        return summary, details

    if block_type == "epilogue" or block_type == "return":
        summary = "Завершает функцию: восстанавливает стек и возвращает управление вызывающему коду."
        if any(is_ret(i) for i in insns):
            details.append("ret — возврат на адрес, сохранённый в стеке.")
        if any(i.mnemonic.lower() == "leave" for i in insns):
            details.append("leave — восстановление ebp/esp.")
        return summary, details

    if block_type == "call":
        target = first.op_str or "?"
        summary = f"Передаёт управление другой функции: {first.mnemonic} {target}."
        details.append("После call в стек кладётся адрес возврата.")
        if "thiscall" in _detect_calling_hint(insns):
            details.append("Похоже на thiscall: объект обычно в ECX.")
        return summary, details

    if block_type == "compare":
        summary = "Сравнивает значения перед условным переходом."
        details.append(f"Ключевая инструкция: {first.text}")
        if len(insns) > 1 and is_conditional_branch(insns[-1]):
            details.append(f"Дальше идёт переход: {insns[-1].text}")
        return summary, details

    if block_type == "branch":
        summary = "Меняет поток выполнения в зависимости от результата предыдущей проверки."
        details.append(f"Условие: {first.text}")
        return summary, details

    if block_type == "jump":
        summary = "Безусловно переносит выполнение на другой адрес."
        details.append(f"Переход: {first.text}")
        return summary, details

    if block_type == "hook":
        summary = "Похоже на место перехвата: jmp/call на фиксированный адрес или в trampolin."
        details.append("Часто используется в LoHook / patcher_x86 для HotA и HD Mod.")
        details.append(f"Инструкция: {first.text}")
        return summary, details

    if block_type == "memory":
        summary = "Читает или записывает память — часто поля структуры, массива или объекта."
        for ins in insns[:4]:
            if is_memory_op(ins):
                details.append(f"{format_address(ins.address)}: {ins.text}")
        if first.op_str:
            if "+0x" in first.op_str.lower():
                details.append("Смещение вида [reg+0xNN] часто означает поле структуры.")
        return summary, details

    if block_type == "stack":
        summary = "Работает со стеком: аргументы, локальные переменные, сохранение регистров."
        for ins in insns[:5]:
            details.append(f"{format_address(ins.address)}: {ins.text}")
        return summary, details

    if block_type == "setup":
        summary = "Подготавливает регистры и аргументы перед основной работой."
        return summary, details

    if block_type == "entry":
        summary = "Сюда может прийти управление по jump/call — начало логического участка."
        return summary, details

    if block_type == "data":
        summary = "Служебные инструкции, выравнивание или заглушки; обычно не несут бизнес-логики."
        return summary, details

    summary = f"Смешанный участок из {len(insns)} инструкций."
    details.append(f"Начало: {first.text}")
    details.append(f"Конец: {last.text}")
    return summary, details


def _detect_calling_hint(insns: list[Insn]) -> set[str]:
    hints: set[str] = set()
    window = insns[:6]
    for ins in window:
        if ins.mnemonic.lower() == "mov" and ins.op_str.lower().startswith("ecx"):
            hints.add("thiscall")
        if ins.mnemonic.lower() == "push":
            hints.add("cdecl/stdcall")
    return hints


def _should_split_after(ins: Insn, next_ins: Insn | None) -> bool:
    m = ins.mnemonic.lower()
    if is_ret(ins) or is_unconditional_jump(ins):
        return True
    if is_call(ins):
        return True
    if is_conditional_branch(ins):
        return True
    if next_ins is None:
        return False
    if next_ins.address in iter_branch_targets([ins]):
        return True
    return False


def build_blocks(insns: list[Insn], profile: str = "HotA 1.8 HD") -> list[CodeBlock]:
    if not insns:
        return []

    branch_targets = iter_branch_targets(insns)
    addr_to_index = {ins.address: idx for idx, ins in enumerate(insns)}

    split_points = {0}
    for idx, ins in enumerate(insns):
        if ins.address in branch_targets:
            split_points.add(idx)
        next_ins = insns[idx + 1] if idx + 1 < len(insns) else None
        if _should_split_after(ins, next_ins):
            if next_ins is not None:
                split_points.add(idx + 1)

    starts = sorted(split_points)
    blocks: list[CodeBlock] = []
    block_id = 1

    for si, start in enumerate(starts):
        end = (starts[si + 1] - 1) if si + 1 < len(starts) else len(insns) - 1
        chunk = insns[start : end + 1]
        if not chunk:
            continue

        kinds = [_classify_instruction(i) for i in chunk]
        if start in split_points and start != 0 and chunk[0].address in branch_targets:
            block_type = "entry"
        else:
            block_type = max(set(kinds), key=kinds.count)

        if block_type == "unknown":
            for preferred in ("call", "branch", "compare", "memory", "logic", "stack", "hook"):
                if preferred in kinds:
                    block_type = preferred
                    break

        summary, details = _explain_block(block_type, chunk)
        sem_chunk = [analyze_instruction(ins, profile) for ins in chunk]
        game_title, game_summary, game_details = summarize_block_ru(chunk)
        blocks.append(
            CodeBlock(
                id=block_id,
                start_index=start,
                end_index=end,
                block_type=block_type,
                title=_block_title(block_type, chunk),
                summary=summary,
                details=details,
                start_address=chunk[0].address,
                end_address=chunk[-1].address,
                game_title=game_title,
                game_summary=game_summary,
                game_details=game_details,
            )
        )
        block_id += 1

    return blocks


def explain_instruction(
    ins: Insn,
    block: CodeBlock | None = None,
    profile: str = "Универсальный",
    semantics: InstructionSemantics | None = None,
) -> tuple[str, list[str]]:
    from ru_explainer import explain_ru

    if semantics is None:
        semantics = analyze_instruction(ins, profile)

    ru_short, ru_long = explain_ru(ins)
    lines = ["ПО-РУССКИ:", ru_long, ""]

    if len(semantics.hits) > 1:
        lines.append("ДОПОЛНИТЕЛЬНО:")
        for hit in semantics.hits[1:]:
            lines.append(f"• {hit.short}: {hit.detail}")
        lines.append("")

    if block is not None:
        lines.append(f"Блок #{block.id}: {block.game_title or block.title}")
        lines.append(block.game_summary or block.summary)
        lines.append("")

    lines.append(f"Адрес: {format_address(ins.address)}")
    lines.append(f"Байты: {ins.bytes_hex}")
    lines.append(f"Команда: {ins.text}")
    return ru_short, lines


def analyze(
    data: bytes,
    base_address: int,
    arch_key: str,
    profile: str = "Универсальный",
) -> tuple[list[Insn], list[CodeBlock], list[str], dict[int, InstructionSemantics]]:
    result = disassemble_bytes(data, base_address, arch_key)
    semantics_map = {
        ins.index: analyze_instruction(ins, profile) for ins in result.insns
    }
    blocks = build_blocks(result.insns, profile)
    return result.insns, blocks, result.errors, semantics_map
