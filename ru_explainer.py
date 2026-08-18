"""Universal Russian explanations for x86 instructions — always readable."""

from __future__ import annotations

import re

from decoder_core import Insn


def explain_ru(ins: Insn) -> tuple[str, str]:
    m = ins.mnemonic.lower()
    ops = ins.op_str

    if m == "nop":
        return "Ничего не делает", "Пустая заглушка. Используют для выравнивания или отключения старого кода."

    if m in {"ret", "retn"}:
        return "Выход из функции", "Возвращает управление туда, откуда вызвали эту функцию."

    if m == "call":
        target = _extract_addr(ops)
        extra = f" Адрес: {target}." if target else ""
        return "Вызов функции", f"Передаёт управление другой подпрограмме.{extra} Потом вернётся сюда."

    if m == "jmp":
        target = _extract_addr(ops)
        extra = f" На адрес {target}." if target else ""
        return "Прыжок без условия", f"Сразу переходит на другой участок кода.{extra}"

    if m.startswith("j"):
        cond = _branch_name_ru(m)
        target = _extract_addr(ops)
        extra = f" Переход на {target}." if target else ""
        return f"Если {cond}", f"Условный переход: выполняется только если {cond.lower()}.{extra}"

    if m in {"cmp", "test"}:
        return "Сравнение", f"Сравнивает значения ({ops}). Следующая команда решит, что делать дальше."

    if m == "mov":
        if "[" in ops:
            return "Чтение/запись памяти", _memory_ru(ops)
        return "Копирование", f"Перемещает значение: {ops}."

    if m == "lea":
        return "Адрес в памяти", f"Вычисляет адрес объекта в памяти: {ops}."

    if m == "push":
        return "На стек", f"Сохраняет значение на стек: {ops}."

    if m == "pop":
        return "Со стека", f"Берёт значение со стека: {ops}."

    if m == "add":
        imm = _last_number(ops)
        if imm is not None:
            return f"Плюс {imm}", f"Прибавляет {imm} к числу. Может увеличивать ресурс, счётчик, опыт."
        return "Сложение", f"Складывает: {ops}."

    if m == "sub":
        imm = _last_number(ops)
        if imm is not None:
            return f"Минус {imm}", f"Вычитает {imm}. Часто списание денег, урона, ресурса."
        return "Вычитание", f"Вычитает: {ops}."

    if m == "xor":
        return "Обнуление / XOR", f"Побитовая операция: {ops}. Часто обнуляет регистр."

    if m in {"and", "or"}:
        return f"Битовая {m.upper()}", f"Побитовая операция над числом: {ops}."

    if m in {"shl", "sal", "shr", "sar"}:
        return "Сдвиг битов", f"Сдвигает биты числа: {ops}."

    if m in {"inc", "dec"}:
        return "+1 / −1", f"Увеличивает или уменьшает счётчик на 1: {ops}."

    if m == "leave":
        return "Конец кадра функции", "Восстанавливает стек перед выходом из функции."

    if m == "enter":
        return "Начало кадра функции", "Создаёт место для локальных переменных."

    if "[" in ops:
        return "Память", _memory_ru(ops)

    return m.upper(), f"Команда процессора: {ins.text}"


def _extract_addr(ops: str) -> str | None:
    m = re.search(r"0x[0-9a-fA-F]+", ops)
    return m.group(0) if m else None


def _last_number(ops: str) -> int | None:
    nums = re.findall(r"0x[0-9a-fA-F]+|\b\d+\b", ops)
    if not nums:
        return None
    try:
        return int(nums[-1], 0)
    except ValueError:
        return None


def _branch_name_ru(m: str) -> str:
    names = {
        "je": "значения равны",
        "jz": "результат ноль",
        "jne": "значения не равны",
        "jnz": "результат не ноль",
        "ja": "больше (без знака)",
        "jb": "меньше (без знака)",
        "jg": "больше",
        "jl": "меньше",
        "jge": "больше или равно",
        "jle": "меньше или равно",
    }
    return names.get(m, "условие выполнено")


def _memory_ru(ops: str) -> str:
    reg = re.search(r"\[([a-z]+)", ops, re.I)
    off = re.search(r"\+?\s*(0x[0-9a-fA-F]+|\d+)", ops)
    reg_name = reg.group(1).upper() if reg else "?"
    offset = off.group(1) if off else "0"
    return (
        f"Обращение к памяти [{reg_name}+{offset}]. "
        f"Это поле структуры или переменная внутри объекта программы."
    )


def summarize_block_ru(insns: list[Insn]) -> tuple[str, str, list[str]]:
    if not insns:
        return "Пусто", "Нет команд.", []

    details: list[str] = []
    seen: set[str] = set()
    labels: list[str] = []
    for ins in insns:
        short, long = explain_ru(ins)
        labels.append(short)
        if short not in seen:
            seen.add(short)
            details.append(f"• {ins.text} — {long}")

    if any("Выход" in x for x in labels):
        title = "Конец функции"
        summary = "Завершает подпрограмму и возвращает управление вызывающему коду."
    elif any("Вызов" in x for x in labels):
        title = "Вызов другого кода"
        summary = "Вызывает внешнюю функцию — Windows API, игровой движок или свою подпрограмму."
    elif any("Если" in x for x in labels):
        title = "Проверка и решение"
        summary = "Сравнивает данные и выбирает, какой путь выполнения продолжить."
    elif any("памят" in x.lower() or "Чтение" in x for x in labels):
        title = "Работа с данными"
        summary = "Читает или записывает значения в памяти — переменные, поля объектов, ресурсы."
    else:
        title = f"Участок кода ({labels[0]})"
        summary = f"Последовательность команд, основное действие: {labels[0].lower()}."

    return title, summary, details[:10]
