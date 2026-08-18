"""PE/DLL editor — Russian explanations and friendly patching."""

from __future__ import annotations

import os
import shutil
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from block_analyzer import analyze, explain_instruction
from decoder_core import format_address
from file_analyzer import describe_pe_file
from patch_tools import (
    bytes_to_hex,
    describe_preset,
    make_call,
    make_near_jmp,
    make_nop,
    parse_hex_bytes,
    patch_immediate_u32,
)
from pe_loader import PEFile, load_pe, save_pe


class DLLTab(ttk.Frame):
    def __init__(self, master, arch_var: tk.StringVar) -> None:
        super().__init__(master)
        self.arch_var = arch_var

        self.pe: PEFile | None = None
        self.insns = []
        self.blocks = []
        self.block_by_index: dict[int, object] = {}
        self.semantics_map: dict = {}
        self.modified_vas: set[int] = set()
        self.undo_stack: list[tuple[int, bytes]] = []

        self._build_ui()

    def _build_ui(self) -> None:
        toolbar = ttk.Frame(self, padding=6)
        toolbar.pack(fill=tk.X)

        ttk.Button(toolbar, text="Открыть файл...", command=self.open_pe).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="Сохранить", command=self.save_pe_file).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="Сохранить как...", command=self.save_pe_as).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="Отменить правку", command=self.undo_patch).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="Обновить таблицу", command=self.disassemble_section).pack(side=tk.LEFT, padx=8)

        self.file_label = ttk.Label(toolbar, text="Файл не открыт", foreground="#555")
        self.file_label.pack(side=tk.LEFT, padx=8)

        opts = ttk.Frame(self, padding=6)
        opts.pack(fill=tk.X)

        ttk.Label(opts, text="Секция:").pack(side=tk.LEFT)
        self.section_var = tk.StringVar(value=".text")
        self.section_combo = ttk.Combobox(opts, textvariable=self.section_var, width=12, state="readonly")
        self.section_combo.pack(side=tk.LEFT, padx=4)
        self.section_combo.bind("<<ComboboxSelected>>", lambda _e: self.disassemble_section())

        ttk.Label(opts, text="От адреса:").pack(side=tk.LEFT, padx=(12, 0))
        self.start_va_var = tk.StringVar()
        ttk.Entry(opts, textvariable=self.start_va_var, width=12).pack(side=tk.LEFT, padx=4)

        ttk.Label(opts, text="Байт:").pack(side=tk.LEFT)
        self.length_var = tk.StringVar(value="65536")
        ttk.Entry(opts, textvariable=self.length_var, width=8).pack(side=tk.LEFT, padx=4)

        ttk.Label(opts, text="Перейти к адресу:").pack(side=tk.LEFT, padx=(12, 0))
        self.goto_var = tk.StringVar()
        ttk.Entry(opts, textvariable=self.goto_var, width=12).pack(side=tk.LEFT, padx=4)
        ttk.Button(opts, text="Перейти", command=self.goto_address).pack(side=tk.LEFT, padx=2)

        paned = ttk.Panedwindow(self, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

        left = ttk.Frame(paned, padding=4)
        center = ttk.Frame(paned, padding=4)
        right = ttk.Frame(paned, padding=4)
        paned.add(left, weight=1)
        paned.add(center, weight=3)
        paned.add(right, weight=2)

        ttk.Label(left, text="Описание файла", font=("Segoe UI", 10, "bold")).pack(anchor=tk.W)
        self.pe_info = tk.Text(left, wrap=tk.WORD, font=("Segoe UI", 10))
        self.pe_info.pack(fill=tk.BOTH, expand=True, pady=4)

        ttk.Label(left, text="Блоки кода", font=("Segoe UI", 10, "bold")).pack(anchor=tk.W)
        self.block_list = tk.Listbox(left, height=10, font=("Segoe UI", 9))
        self.block_list.pack(fill=tk.BOTH, expand=True, pady=4)
        self.block_list.bind("<<ListboxSelect>>", self.on_block_select)

        ttk.Label(center, text="Код файла — каждая строка с расшифровкой на русском").pack(anchor=tk.W)
        tree_wrap = ttk.Frame(center)
        tree_wrap.pack(fill=tk.BOTH, expand=True, pady=4)

        cols = ("addr", "meaning", "bytes", "asm", "edit")
        self.tree = ttk.Treeview(tree_wrap, columns=cols, show="headings", selectmode="browse")
        self.tree.heading("addr", text="Адрес")
        self.tree.heading("meaning", text="По-русски")
        self.tree.heading("bytes", text="Байты")
        self.tree.heading("asm", text="Команда (ASM)")
        self.tree.heading("edit", text="Изменено")
        self.tree.column("addr", width=90, stretch=False)
        self.tree.column("meaning", width=320, stretch=True)
        self.tree.column("bytes", width=130, stretch=False)
        self.tree.column("asm", width=240, stretch=True)
        self.tree.column("edit", width=70, stretch=False)
        yscroll = ttk.Scrollbar(tree_wrap, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=yscroll.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        yscroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self.tree.tag_configure("modified", background="#FFF3B0")

        self.status_var = tk.StringVar(value="Откройте DLL или EXE — появится описание и расшифровка каждой команды")
        ttk.Label(center, textvariable=self.status_var, wraplength=700).pack(anchor=tk.W)

        ttk.Label(right, text="Изменить выбранную команду", font=("Segoe UI", 10, "bold")).pack(anchor=tk.W)
        edit_box = ttk.LabelFrame(right, text=" Редактор ", padding=8)
        edit_box.pack(fill=tk.X, pady=4)

        self.sel_label = ttk.Label(edit_box, text="Кликните строку в таблице слева", wraplength=340)
        self.sel_label.pack(anchor=tk.W, pady=(0, 6))

        ttk.Label(edit_box, text="Что сделать:").pack(anchor=tk.W)
        self.patch_type = tk.StringVar(value="number")
        for key in ("number", "nop", "jmp", "call", "bytes"):
            ttk.Radiobutton(
                edit_box,
                text=describe_preset(key),
                variable=self.patch_type,
                value=key,
                command=self._update_patch_hint,
            ).pack(anchor=tk.W)

        self.patch_hint = ttk.Label(edit_box, text="", wraplength=340, foreground="#444")
        self.patch_hint.pack(anchor=tk.W, pady=4)

        param_row = ttk.Frame(edit_box)
        param_row.pack(fill=tk.X, pady=4)
        ttk.Label(param_row, text="Новое значение:").pack(side=tk.LEFT)
        self.patch_param = tk.StringVar()
        ttk.Entry(param_row, textvariable=self.patch_param, width=30).pack(side=tk.LEFT, padx=4, fill=tk.X, expand=True)

        btn_row = ttk.Frame(edit_box)
        btn_row.pack(fill=tk.X, pady=6)
        ttk.Button(btn_row, text="Применить", command=self.apply_patch).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_row, text="Обновить строку", command=self.refresh_selected).pack(side=tk.LEFT, padx=2)

        ttk.Label(right, text="Подробная расшифровка", font=("Segoe UI", 10, "bold")).pack(anchor=tk.W)
        self.detail = tk.Text(right, wrap=tk.WORD, font=("Segoe UI", 10))
        self.detail.pack(fill=tk.BOTH, expand=True, pady=4)
        self.detail.configure(state=tk.DISABLED)

        self._update_patch_hint()

    def _update_patch_hint(self) -> None:
        hints = {
            "nop": "Команда будет заменена на «ничего не делать» (NOP). Старый код перестанет выполняться.",
            "number": "Введите новое число (например 5000). Заменит 4-байтное число в выбранной команде.",
            "jmp": "Введите адрес, куда перейти (например 0x10001000). Команда станет безусловным прыжком.",
            "call": "Введите адрес функции (например 0x10002000). Команда будет вызывать эту функцию.",
            "bytes": "Введите байты в hex через пробел, например: 90 90 или E9 9B F4 0D 00",
        }
        self.patch_hint.configure(text=hints.get(self.patch_type.get(), ""))

    def open_pe(self) -> None:
        path = filedialog.askopenfilename(
            title="Открыть файл",
            filetypes=[
                ("DLL / EXE", "*.dll;*.exe"),
                ("Все файлы", "*.*"),
            ],
        )
        if not path:
            return
        self._load_path(path)

    def _load_path(self, path: str) -> None:
        try:
            self.pe = load_pe(path)
        except ValueError as exc:
            messagebox.showerror("Ошибка", str(exc))
            return

        self.modified_vas.clear()
        self.undo_stack.clear()
        self.file_label.configure(text=os.path.basename(path))
        self.pe_info.delete("1.0", tk.END)
        self.pe_info.insert("1.0", describe_pe_file(self.pe))

        names = [s.name.strip("\x00") for s in self.pe.sections]
        self.section_combo["values"] = names
        text_sec = self.pe.section_by_name(".text")
        if text_sec:
            self.section_var.set(".text")
            self.start_va_var.set(format_address(self.pe.section_va(text_sec)))
        elif names:
            self.section_var.set(names[0])
            self.start_va_var.set(format_address(self.pe.section_va(self.pe.sections[0])))
        else:
            self.section_var.set("")

        self.disassemble_section()

    def _current_section(self):
        if not self.pe:
            return None
        return self.pe.section_by_name(self.section_var.get())

    def disassemble_section(self) -> None:
        if not self.pe:
            messagebox.showinfo("Подсказка", "Сначала откройте файл.")
            return

        sec = self._current_section()
        if not sec:
            messagebox.showerror("Ошибка", "Секция не найдена.")
            return

        try:
            start_va = int(self.start_va_var.get(), 0)
        except ValueError:
            start_va = self.pe.section_va(sec)

        try:
            max_len = int(self.length_var.get(), 0)
        except ValueError:
            max_len = 65536

        sec_data = self.pe.section_bytes(sec)
        sec_va = self.pe.section_va(sec)
        offset_in_sec = max(0, start_va - sec_va)
        chunk = sec_data[offset_in_sec : offset_in_sec + max_len]

        if not chunk:
            messagebox.showerror("Ошибка", "Пустой диапазон. Проверьте адрес и размер.")
            return

        self.insns, self.blocks, errors, self.semantics_map = analyze(
            chunk,
            start_va,
            self.arch_var.get(),
        )
        self.block_by_index = {}
        for block in self.blocks:
            for idx in range(block.start_index, block.end_index + 1):
                self.block_by_index[idx] = block

        self._fill_tree()
        self._fill_blocks()
        msg = f"Команд: {len(self.insns)} | Блоков: {len(self.blocks)} | Просмотрено байт: {len(chunk)}"
        if errors:
            msg += " | " + "; ".join(errors)
        self.status_var.set(msg)

    def _fill_blocks(self) -> None:
        self.block_list.delete(0, tk.END)
        for block in self.blocks:
            title = block.game_title or block.title
            self.block_list.insert(tk.END, f"#{block.id}  {title}")

    def _fill_tree(self) -> None:
        self.tree.delete(*self.tree.get_children())
        for ins in self.insns:
            sem = self.semantics_map.get(ins.index)
            meaning = sem.summary if sem else ""
            edited = "да" if ins.address in self.modified_vas else ""
            tags = ("modified",) if ins.address in self.modified_vas else ()
            self.tree.insert(
                "",
                tk.END,
                iid=str(ins.index),
                values=(format_address(ins.address), meaning, ins.bytes_hex, ins.text, edited),
                tags=tags,
            )

    def on_block_select(self, _event=None) -> None:
        sel = self.block_list.curselection()
        if not sel:
            return
        block = self.blocks[sel[0]]
        lines = [
            block.game_title or block.title,
            "",
            block.game_summary or block.summary,
            "",
        ]
        for d in block.game_details or block.details:
            lines.append(d)
        self._set_detail("\n".join(lines))
        iid = str(block.start_index)
        if self.tree.exists(iid):
            self.tree.selection_set(iid)
            self.tree.see(iid)
            self.on_select()

    def goto_address(self) -> None:
        if not self.insns:
            return
        try:
            target = int(self.goto_var.get(), 0)
        except ValueError:
            messagebox.showerror("Ошибка", "Неверный адрес. Пример: 0x10001000")
            return
        self._select_va(target)

    def _select_va(self, va: int) -> None:
        for ins in self.insns:
            if ins.address == va:
                iid = str(ins.index)
                if self.tree.exists(iid):
                    self.tree.selection_set(iid)
                    self.tree.see(iid)
                    self.on_select()
                return
        messagebox.showinfo(
            "Не найдено",
            f"Адрес {format_address(va)} не в текущем диапазоне.\n"
            "Укажите «От адреса» ближе к нужному месту и нажмите «Обновить таблицу».",
        )

    def on_select(self, _event=None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if idx < 0 or idx >= len(self.insns):
            return
        ins = self.insns[idx]
        block = self.block_by_index.get(idx)
        sem = self.semantics_map.get(idx)
        self.sel_label.configure(
            text=f"{format_address(ins.address)}\n{ins.text}\n\n{sem.summary if sem else ''}"
        )
        if not self.patch_param.get().strip() or self.patch_type.get() == "bytes":
            self.patch_param.set(ins.bytes_hex)

        summary, lines = explain_instruction(ins, block, semantics=sem)
        text = summary + "\n\n" + "\n".join(lines)
        self._set_detail(text)

    def refresh_selected(self) -> None:
        sel = self.tree.selection()
        if not sel or not self.pe:
            return
        idx = int(sel[0])
        ins = self.insns[idx]
        self._redisplay_from_va(ins.address)

    def apply_patch(self) -> None:
        if not self.pe:
            return
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Подсказка", "Выберите строку в таблице.")
            return
        idx = int(sel[0])
        ins = self.insns[idx]
        old_bytes = self.pe.read_at_va(ins.address, ins.size)
        if old_bytes is None:
            messagebox.showerror("Ошибка", "Не удалось прочитать байты по адресу.")
            return

        ptype = self.patch_type.get()
        param = self.patch_param.get().strip()
        new_bytes: bytes | None = None

        try:
            if ptype == "nop":
                new_bytes = make_nop(len(old_bytes))
            elif ptype == "jmp":
                target = int(param, 0)
                new_bytes = make_near_jmp(ins.address, target)
                if len(new_bytes) < len(old_bytes):
                    new_bytes += make_nop(len(old_bytes) - len(new_bytes))
                elif len(new_bytes) > len(old_bytes):
                    raise ValueError(f"JMP не помещается: нужно {len(new_bytes)} байт, есть {len(old_bytes)}.")
            elif ptype == "call":
                target = int(param, 0)
                new_bytes = make_call(ins.address, target)
                if len(new_bytes) < len(old_bytes):
                    new_bytes += make_nop(len(old_bytes) - len(new_bytes))
                elif len(new_bytes) > len(old_bytes):
                    raise ValueError(f"CALL не помещается в {len(old_bytes)} байт.")
            elif ptype == "number":
                new_val = int(param, 0)
                import re

                nums = re.findall(r"0x[0-9a-fA-F]+|\b\d+\b", ins.text)
                old_val = int(nums[-1], 0) if nums else None
                if old_val is None:
                    raise ValueError("В этой команде не найдено число для замены. Выберите «Изменить байты вручную».")
                new_bytes = patch_immediate_u32(old_bytes, old_val, new_val)
                if new_bytes is None:
                    raise ValueError(f"Число {old_val} не найдено в байтах команды.")
            elif ptype == "bytes":
                new_bytes = parse_hex_bytes(param)
                if len(new_bytes) != len(old_bytes):
                    if not messagebox.askyesno(
                        "Размер изменился",
                        f"Было {len(old_bytes)} байт, стало {len(new_bytes)}.\n"
                        "Это может повредить соседние команды. Продолжить?",
                    ):
                        return
        except ValueError as exc:
            messagebox.showerror("Ошибка", str(exc))
            return

        if not new_bytes:
            messagebox.showerror("Ошибка", "Не удалось построить новые байты.")
            return

        self.undo_stack.append((ins.address, old_bytes))
        if not self.pe.write_at_va(ins.address, new_bytes):
            messagebox.showerror("Ошибка", "Запись не удалась (адрес вне секции?).")
            return

        self.modified_vas.add(ins.address)
        self._redisplay_from_va(ins.address)
        self.status_var.set(
            f"Изменено {format_address(ins.address)}: {bytes_to_hex(old_bytes)} → {bytes_to_hex(new_bytes)}"
        )

    def _redisplay_from_va(self, va: int) -> None:
        if not self.pe:
            return
        from decoder_core import disassemble_bytes
        from semantic_engine import analyze_instruction

        for ins in self.insns:
            if ins.address < va:
                continue
            chunk = self.pe.read_at_va(ins.address, min(16, 32))
            if not chunk:
                continue
            res = disassemble_bytes(chunk, ins.address, self.arch_var.get(), max_insns=1)
            if not res.insns:
                continue
            new_ins = res.insns[0]
            ins.size = new_ins.size
            ins.bytes_hex = new_ins.bytes_hex
            ins.mnemonic = new_ins.mnemonic
            ins.op_str = new_ins.op_str

            self.semantics_map[ins.index] = analyze_instruction(ins)
            edited = "да" if ins.address in self.modified_vas else ""
            tags = ("modified",) if ins.address in self.modified_vas else ()
            sem = self.semantics_map.get(ins.index)
            self.tree.item(
                str(ins.index),
                values=(
                    format_address(ins.address),
                    sem.summary if sem else "",
                    ins.bytes_hex,
                    ins.text,
                    edited,
                ),
                tags=tags,
            )
            if ins.address == va:
                self.tree.selection_set(str(ins.index))
                self.on_select()
            break

    def undo_patch(self) -> None:
        if not self.pe or not self.undo_stack:
            return
        va, old_bytes = self.undo_stack.pop()
        self.pe.write_at_va(va, old_bytes)
        self.modified_vas.discard(va)
        self._redisplay_from_va(va)
        self.status_var.set(f"Отменено: {format_address(va)}")

    def save_pe_file(self) -> None:
        if not self.pe:
            return
        if not messagebox.askyesno(
            "Сохранить",
            f"Записать изменения в\n{self.pe.path}\n\n"
            "Перед сохранением создаётся резервная копия .bak",
        ):
            return
        backup = self.pe.path + ".bak"
        if not os.path.exists(backup):
            shutil.copy2(self.pe.path, backup)
        save_pe(self.pe)
        messagebox.showinfo("Готово", f"Файл сохранён.\nРезервная копия: {backup}")

    def save_pe_as(self) -> None:
        if not self.pe:
            return
        path = filedialog.asksaveasfilename(
            title="Сохранить как",
            defaultextension=".dll",
            filetypes=[("DLL", "*.dll"), ("EXE", "*.exe"), ("Все", "*.*")],
        )
        if not path:
            return
        save_pe(self.pe, path)
        self.pe.path = path
        self.file_label.configure(text=os.path.basename(path))
        self.pe_info.delete("1.0", tk.END)
        self.pe_info.insert("1.0", describe_pe_file(self.pe))
        messagebox.showinfo("Готово", f"Записано: {path}")

    def _set_detail(self, text: str) -> None:
        self.detail.configure(state=tk.NORMAL)
        self.detail.delete("1.0", tk.END)
        self.detail.insert("1.0", text)
        self.detail.configure(state=tk.DISABLED)
