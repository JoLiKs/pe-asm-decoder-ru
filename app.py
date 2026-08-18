#!/usr/bin/env python3
"""PE/DLL viewer and editor with Russian explanations for every instruction."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from decoder_core import ARCH_CHOICES
from dll_tab import DLLTab


class AsmDecoderApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Расшифровщик DLL / EXE — понятный редактор")
        self.geometry("1500x860")
        self.minsize(1200, 700)

        self.arch_var = tk.StringVar(value="x86 (32-bit)")

        self.dll_tab = DLLTab(self, self.arch_var)
        self._build_header()
        self.dll_tab.pack(fill=tk.BOTH, expand=True)

    def _build_header(self) -> None:
        top = ttk.Frame(self, padding=8)
        top.pack(fill=tk.X)

        ttk.Label(top, text="Архитектура:").pack(side=tk.LEFT)
        ttk.Combobox(
            top,
            textvariable=self.arch_var,
            values=list(ARCH_CHOICES.keys()),
            state="readonly",
            width=14,
        ).pack(side=tk.LEFT, padx=4)

        ttk.Button(top, text="Открыть файл...", command=self.dll_tab.open_pe).pack(side=tk.LEFT, padx=(20, 4))

        legend = ttk.Frame(self, padding=(8, 0, 8, 4))
        legend.pack(fill=tk.X)
        ttk.Label(
            legend,
            text="Откройте .dll или .exe → слева описание файла → в таблице каждая команда по-русски → "
            "справа можно изменить число, байты или отключить команду → Сохранить",
            wraplength=1400,
        ).pack(side=tk.LEFT)


def main() -> None:
    AsmDecoderApp().mainloop()


if __name__ == "__main__":
    main()
