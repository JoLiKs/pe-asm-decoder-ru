"""Describe PE files in plain Russian."""

from __future__ import annotations

import os
import re

from pe_loader import PEFile


SECTION_RU = {
    ".text": "Код программы — функции, проверки, циклы, вызовы.",
    ".data": "Изменяемые данные — переменные, которые меняются при работе.",
    ".rdata": "Константы и строки — тексты, таблицы, фиксированные значения.",
    ".bss": "Пустые переменные — память под нули до старта.",
    ".edata": "Экспорт — что DLL отдаёт другим программам.",
    ".idata": "Импорт — какие функции Windows использует файл.",
    ".reloc": "Таблица перемещений для загрузки DLL.",
    ".rsrc": "Ресурсы — иконки, диалоги.",
}


def _extract_strings(data: bytes) -> list[str]:
    found: list[str] = []
    for m in re.finditer(rb"[\x20-\x7E]{5,}", data):
        s = m.group().decode("ascii", errors="ignore")
        if s not in found:
            found.append(s)
    for m in re.finditer(rb"(?:[\x20-\x7E]\x00){5,}", data):
        try:
            s = m.group().decode("utf-16-le")
            if s not in found:
                found.append(s)
        except UnicodeDecodeError:
            pass
    return found


def _guess_role(name: str, strings: list[str]) -> str:
    low = name.lower()
    blob = " ".join(strings[:40]).lower()
    if low.endswith(".dll"):
        if "dllmain" in blob or "plugin" in blob:
            return (
                "Библиотека DLL — подключаемый модуль. Windows загружает её вместе с игрой или программой. "
                "Содержит функции, которые вызываются из основной программы (часто через DllMain при старте)."
            )
        return (
            "Файл DLL — набор готовых функций. Сама по себе не запускается: её подключает EXE или другая DLL. "
            "В таблице ниже — машинный код из секции .text (основная логика)."
        )
    if low.endswith(".exe"):
        return (
            "Исполняемая программа EXE — главный файл, который запускает Windows. "
            "Содержит точку входа, код игры/программы и данные."
        )
    return "Двоичный файл Windows (32-bit PE). Откройте секцию .text для просмотра кода."


def describe_pe_file(pe: PEFile) -> str:
    name = os.path.basename(pe.path)
    strings = _extract_strings(bytes(pe.data))
    role = _guess_role(name, strings)

    lines = [
        "═══════════════════════════════════════",
        f"  {name}",
        "═══════════════════════════════════════",
        "",
        "НАЗНАЧЕНИЕ ФАЙЛА:",
        f"  {role}",
        "",
        f"Тип: {'DLL — библиотека' if pe.is_dll else 'EXE — программа'}",
        f"Размер на диске: {len(pe.data):,} байт".replace(",", " "),
        f"Адрес загрузки в памяти: 0x{pe.image_base:08X}",
        f"Старт кода (EntryPoint): 0x{pe.entry_point_va:08X} — сюда передаёт управление Windows при загрузке",
        "",
        "ИЗ ЧЕГО СОСТОИТ ФАЙЛ:",
    ]
    for sec in pe.sections:
        clean = sec.name.strip("\x00")
        desc = SECTION_RU.get(clean, "Служебная секция.")
        lines.append(f"  [{clean}]")
        lines.append(f"    {desc}")
        lines.append(f"    В памяти: 0x{pe.image_base + sec.virtual_address:08X}")

    lines.extend([
        "",
        "КАК ПОЛЬЗОВАТЬСЯ:",
        "  1. В таблице — каждая строка с расшифровкой на русском.",
        "  2. Клик по строке → справа «Изменить».",
        "  3. «Сохранить» записывает файл (.bak — резервная копия).",
        "",
    ])

    texts = [s for s in strings if 4 <= len(s) <= 80][:25]
    if texts:
        lines.append("ТЕКСТЫ ВНУТРИ ФАЙЛА (подсказки):")
        for t in texts:
            lines.append(f"  • {t}")

    return "\n".join(lines)
