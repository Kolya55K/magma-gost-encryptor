#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MAGMA File Encryptor - Graphical User Interface
GOST R 34.12-2018 (Magma) encryption tool
"""

import os
import sys
import subprocess
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path


class MagmaGUI:
    """Main GUI Application for Magma Encryptor"""
    
    def __init__(self, root):
        self.root = root
        self.root.title("MAGMA File Encryptor (ГОСТ Р 34.12-2018)")
        self.root.geometry("650x500")
        self.root.resizable(True, True)
        
        # Определяем путь к исполняемому файлу
        self.executable = self._find_executable()
        
        # Переменные
        self.input_path = tk.StringVar()
        self.output_path = tk.StringVar()
        self.password = tk.StringVar()
        self.confirm_password = tk.StringVar()
        self.mode = tk.StringVar(value="ctr")
        self.operation = tk.StringVar(value="encrypt")
        
        self._create_widgets()
        self._update_ui_state()
    
    def _find_executable(self):
        """Поиск исполняемого файла magma"""
        possible_names = ["magma", "magma.exe", "./magma", "./magma.exe"]
        
        for name in possible_names:
            if os.path.isfile(name):
                return os.path.abspath(name)
        
        # Поиск в текущей директории
        current_dir = Path(__file__).parent
        for name in ["magma", "magma.exe"]:
            path = current_dir / name
            if path.exists():
                return str(path)
        
        return None
    
    def _create_widgets(self):
        """Создание элементов интерфейса"""
        
        # ===== Главный контейнер =====
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky="nsew")
        
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=1)
        
        row = 0
        
        # ===== Статус исполняемого файла =====
        status_frame = ttk.LabelFrame(main_frame, text="Статус", padding="5")
        status_frame.grid(row=row, column=0, columnspan=3, sticky="ew", pady=(0, 10))
        status_frame.columnconfigure(1, weight=1)
        
        if self.executable:
            status_text = f"✓ Найден: {self.executable}"
            status_color = "green"
        else:
            status_text = "✗ Не найден исполняемый файл magma"
            status_color = "red"
        
        self.status_label = ttk.Label(status_frame, text=status_text, foreground=status_color)
        self.status_label.grid(row=0, column=0, sticky="w")
        
        ttk.Button(status_frame, text="Указать путь...", 
                   command=self._browse_executable).grid(row=0, column=1, sticky="e")
        
        row += 1
        
        # ===== Выбор операции =====
        op_frame = ttk.LabelFrame(main_frame, text="Операция", padding="10")
        op_frame.grid(row=row, column=0, columnspan=3, sticky="ew", pady=5)
        
        ttk.Radiobutton(op_frame, text="🔒 Шифрование", variable=self.operation, 
                        value="encrypt", command=self._update_ui_state).pack(side="left", padx=20)
        ttk.Radiobutton(op_frame, text="🔓 Расшифрование", variable=self.operation, 
                        value="decrypt", command=self._update_ui_state).pack(side="left", padx=20)
        
        row += 1
        
        # ===== Режим шифрования =====
        self.mode_frame = ttk.LabelFrame(main_frame, text="Режим шифрования", padding="10")
        self.mode_frame.grid(row=row, column=0, columnspan=3, sticky="ew", pady=5)
        
        ttk.Radiobutton(self.mode_frame, text="CTR (Counter Mode) — рекомендуется", 
                        variable=self.mode, value="ctr").pack(side="left", padx=20)
        ttk.Radiobutton(self.mode_frame, text="CBC (Cipher Block Chaining)", 
                        variable=self.mode, value="cbc").pack(side="left", padx=20)
        
        row += 1
        
        # ===== Входной путь =====
        self.input_frame = ttk.LabelFrame(main_frame, text="Входные данные", padding="10")
        self.input_frame.grid(row=row, column=0, columnspan=3, sticky="ew", pady=5)
        self.input_frame.columnconfigure(1, weight=1)
        
        self.input_label = ttk.Label(self.input_frame, text="Файл/Папка:")
        self.input_label.grid(row=0, column=0, sticky="w", padx=(0, 10))
        
        ttk.Entry(self.input_frame, textvariable=self.input_path).grid(
            row=0, column=1, sticky="ew", padx=(0, 10))
        
        self.browse_input_btn = ttk.Button(self.input_frame, text="Обзор...", 
                                           command=self._browse_input)
        self.browse_input_btn.grid(row=0, column=2)
        
        # Кнопки выбора типа
        btn_frame = ttk.Frame(self.input_frame)
        btn_frame.grid(row=1, column=1, sticky="w", pady=(5, 0))
        
        self.file_btn = ttk.Button(btn_frame, text="📄 Выбрать файл", 
                                   command=lambda: self._browse_input("file"))
        self.file_btn.pack(side="left", padx=(0, 10))
        
        self.folder_btn = ttk.Button(btn_frame, text="📁 Выбрать папку", 
                                     command=lambda: self._browse_input("folder"))
        self.folder_btn.pack(side="left")
        
        row += 1
        
        # ===== Выходной путь =====
        output_frame = ttk.LabelFrame(main_frame, text="Результат", padding="10")
        output_frame.grid(row=row, column=0, columnspan=3, sticky="ew", pady=5)
        output_frame.columnconfigure(1, weight=1)
        
        self.output_label = ttk.Label(output_frame, text="Сохранить как:")
        self.output_label.grid(row=0, column=0, sticky="w", padx=(0, 10))
        
        ttk.Entry(output_frame, textvariable=self.output_path).grid(
            row=0, column=1, sticky="ew", padx=(0, 10))
        
        ttk.Button(output_frame, text="Обзор...", 
                   command=self._browse_output).grid(row=0, column=2)
        
        row += 1
        
        # ===== Пароль =====
        pass_frame = ttk.LabelFrame(main_frame, text="Пароль", padding="10")
        pass_frame.grid(row=row, column=0, columnspan=3, sticky="ew", pady=5)
        pass_frame.columnconfigure(1, weight=1)
        
        ttk.Label(pass_frame, text="Пароль:").grid(row=0, column=0, sticky="w", padx=(0, 10))
        self.pass_entry = ttk.Entry(pass_frame, textvariable=self.password, show="●")
        self.pass_entry.grid(row=0, column=1, sticky="ew", pady=2)
        
        self.confirm_label = ttk.Label(pass_frame, text="Подтверждение:")
        self.confirm_label.grid(row=1, column=0, sticky="w", padx=(0, 10))
        
        self.confirm_entry = ttk.Entry(pass_frame, textvariable=self.confirm_password, show="●")
        self.confirm_entry.grid(row=1, column=1, sticky="ew", pady=2)
        
        # Чекбокс показать пароль
        self.show_pass = tk.BooleanVar()
        ttk.Checkbutton(pass_frame, text="Показать пароль", variable=self.show_pass,
                        command=self._toggle_password_visibility).grid(
            row=2, column=1, sticky="w", pady=(5, 0))
        
        row += 1
        
        # ===== Кнопка выполнения =====
        self.execute_btn = ttk.Button(main_frame, text="🔒 Выполнить шифрование", 
                                      command=self._execute, style="Accent.TButton")
        self.execute_btn.grid(row=row, column=0, columnspan=3, pady=20, ipady=10, sticky="ew")
        
        row += 1
        
        # ===== Прогресс и лог =====
        log_frame = ttk.LabelFrame(main_frame, text="Журнал", padding="5")
        log_frame.grid(row=row, column=0, columnspan=3, sticky="nsew", pady=5)
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)
        main_frame.rowconfigure(row, weight=1)
        
        self.log_text = tk.Text(log_frame, height=8, state="disabled", wrap="word")
        self.log_text.grid(row=0, column=0, sticky="nsew")
        
        scrollbar = ttk.Scrollbar(log_frame, orient="vertical", command=self.log_text.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.log_text.configure(yscrollcommand=scrollbar.set)
        
        # ===== Прогресс бар =====
        self.progress = ttk.Progressbar(main_frame, mode="indeterminate")
        self.progress.grid(row=row+1, column=0, columnspan=3, sticky="ew", pady=(5, 0))
    
    def _update_ui_state(self):
        """Обновление UI в зависимости от выбранной операции"""
        is_encrypt = self.operation.get() == "encrypt"
        
        # Режим шифрования только при шифровании
        for child in self.mode_frame.winfo_children():
            child.configure(state="normal" if is_encrypt else "disabled")
        
        # Подтверждение пароля только при шифровании
        self.confirm_entry.configure(state="normal" if is_encrypt else "disabled")
        self.confirm_label.configure(state="normal" if is_encrypt else "disabled")
        
        # Кнопки выбора файла/папки
        if is_encrypt:
            self.input_label.configure(text="Файл/Папка:")
            self.output_label.configure(text="Сохранить архив как:")
            self.execute_btn.configure(text="🔒 Выполнить шифрование")
            self.file_btn.configure(state="normal")
            self.folder_btn.configure(state="normal")
        else:
            self.input_label.configure(text="Архив (.mgm):")
            self.output_label.configure(text="Распаковать в папку:")
            self.execute_btn.configure(text="🔓 Выполнить дешифрование")
            self.file_btn.configure(state="normal")
            self.folder_btn.configure(state="disabled")
    
    def _toggle_password_visibility(self):
        """Переключение видимости пароля"""
        show = "" if self.show_pass.get() else "●"
        self.pass_entry.configure(show=show)
        self.confirm_entry.configure(show=show)
    
    def _browse_executable(self):
        """Выбор исполняемого файла"""
        filetypes = [("Executable", "*.exe" if sys.platform == "win32" else "*"), 
                     ("All files", "*.*")]
        path = filedialog.askopenfilename(title="Выберите исполняемый файл magma",
                                          filetypes=filetypes)
        if path:
            self.executable = path
            self.status_label.configure(text=f"✓ Найден: {path}", foreground="green")
    
    def _browse_input(self, mode=None):
        """Выбор входного файла/папки"""
        if mode == "folder" or (mode is None and self.operation.get() == "encrypt"):
            path = filedialog.askdirectory(title="Выберите папку для шифрования")
        else:
            if self.operation.get() == "decrypt":
                filetypes = [("MAGMA Archive", "*.mgm"), ("All files", "*.*")]
            else:
                filetypes = [("All files", "*.*")]
            path = filedialog.askopenfilename(title="Выберите файл", filetypes=filetypes)
        
        if path:
            self.input_path.set(path)
            
            # Автозаполнение выходного пути
            if self.operation.get() == "encrypt" and not self.output_path.get():
                base = os.path.basename(path) or "archive"
                self.output_path.set(f"{base}.mgm")
            elif self.operation.get() == "decrypt" and not self.output_path.get():
                base = os.path.splitext(os.path.basename(path))[0]
                self.output_path.set(f"{base}_decrypted")
    
    def _browse_output(self):
        """Выбор выходного файла/папки"""
        if self.operation.get() == "encrypt":
            path = filedialog.asksaveasfilename(
                title="Сохранить архив как",
                defaultextension=".mgm",
                filetypes=[("MAGMA Archive", "*.mgm"), ("All files", "*.*")]
            )
        else:
            path = filedialog.askdirectory(title="Выберите папку для распаковки")
        
        if path:
            self.output_path.set(path)
    
    def _log(self, message):
        """Добавление сообщения в лог"""
        self.log_text.configure(state="normal")
        self.log_text.insert("end", message + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")
        self.root.update_idletasks()
    
    def _clear_log(self):
        """Очистка лога"""
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")
    
    def _validate_inputs(self):
        """Проверка введённых данных"""
        if not self.executable:
            messagebox.showerror("Ошибка", "Не найден исполняемый файл magma.\n"
                                          "Укажите путь к нему вручную.")
            return False
        
        if not self.input_path.get():
            messagebox.showerror("Ошибка", "Укажите входной файл или папку.")
            return False
        
        if not os.path.exists(self.input_path.get()):
            messagebox.showerror("Ошибка", f"Путь не существует:\n{self.input_path.get()}")
            return False
        
        if not self.output_path.get():
            messagebox.showerror("Ошибка", "Укажите путь для сохранения результата.")
            return False
        
        if not self.password.get():
            messagebox.showerror("Ошибка", "Введите пароль.")
            return False
        
        if len(self.password.get()) < 4:
            messagebox.showwarning("Предупреждение", 
                                   "Рекомендуется использовать пароль длиной не менее 8 символов.")
        
        if self.operation.get() == "encrypt":
            if self.password.get() != self.confirm_password.get():
                messagebox.showerror("Ошибка", "Пароли не совпадают.")
                return False
        
        return True
    
    def _execute(self):
        """Выполнение шифрования/дешифрования"""
        if not self._validate_inputs():
            return
        
        self._clear_log()
        self.execute_btn.configure(state="disabled")
        self.progress.start(10)
        
        # Запуск в отдельном потоке
        thread = threading.Thread(target=self._run_process, daemon=True)
        thread.start()
    
    def _run_process(self):
        """Запуск процесса шифрования/дешифрования"""
        try:
            if self.operation.get() == "encrypt":
                cmd = [
                    self.executable,
                    "encrypt",
                    self.mode.get(),
                    self.input_path.get(),
                    self.output_path.get(),
                    self.password.get()
                ]
                self._log(f"Шифрование: {self.input_path.get()}")
                self._log(f"Режим: {self.mode.get().upper()}")
            else:
                cmd = [
                    self.executable,
                    "decrypt",
                    self.input_path.get(),
                    self.output_path.get(),
                    self.password.get()
                ]
                self._log(f"Дешифрование: {self.input_path.get()}")
            
            self._log("-" * 40)
            
            # Запуск процесса
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1
            )
            
            # Чтение вывода
            for line in process.stdout:
                self._log(line.rstrip())
            
            process.wait()
            
            self._log("-" * 40)
            
            if process.returncode == 0:
                self._log("✓ Операция завершена успешно!")
                self.root.after(0, lambda: messagebox.showinfo(
                    "Успех", 
                    f"Операция завершена успешно!\n\nРезультат: {self.output_path.get()}"
                ))
            else:
                self._log(f"✗ Ошибка (код: {process.returncode})")
                self.root.after(0, lambda: messagebox.showerror(
                    "Ошибка", 
                    f"Операция завершилась с ошибкой.\nКод: {process.returncode}"
                ))
        
        except FileNotFoundError:
            self._log("✗ Исполняемый файл не найден!")
            self.root.after(0, lambda: messagebox.showerror(
                "Ошибка", 
                "Исполняемый файл magma не найден.\nУбедитесь, что он скомпилирован."
            ))
        
        except Exception as e:
            self._log(f"✗ Ошибка: {str(e)}")
            self.root.after(0, lambda: messagebox.showerror("Ошибка", str(e)))
        
        finally:
            self.root.after(0, self._on_process_complete)
    
    def _on_process_complete(self):
        """Обработка завершения процесса"""
        self.progress.stop()
        self.execute_btn.configure(state="normal")


class TestWindow:
    """Окно тестирования"""
    
    def __init__(self, parent, executable):
        self.window = tk.Toplevel(parent)
        self.window.title("Тестирование MAGMA")
        self.window.geometry("500x400")
        
        self.executable = executable
        
        frame = ttk.Frame(self.window, padding="10")
        frame.pack(fill="both", expand=True)
        
        ttk.Button(frame, text="Запустить Unit-тесты", 
                   command=self._run_tests).pack(pady=10)
        
        self.log = tk.Text(frame, state="disabled", wrap="word")
        self.log.pack(fill="both", expand=True)
    
    def _run_tests(self):
        """Запуск тестов"""
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        
        try:
            result = subprocess.run(
                [self.executable, "test"],
                capture_output=True,
                text=True
            )
            self.log.insert("end", result.stdout)
            if result.stderr:
                self.log.insert("end", "\n" + result.stderr)
        except Exception as e:
            self.log.insert("end", f"Ошибка: {str(e)}")
        
        self.log.configure(state="disabled")


def main():
    """Точка входа"""
    root = tk.Tk()
    
    # Стиль
    style = ttk.Style()
    if sys.platform == "win32":
        style.theme_use("vista")
    elif sys.platform == "darwin":
        style.theme_use("aqua")
    else:
        style.theme_use("clam")
    
    # Меню
    menubar = tk.Menu(root)
    root.config(menu=menubar)
    
    file_menu = tk.Menu(menubar, tearoff=0)
    menubar.add_cascade(label="Файл", menu=file_menu)
    file_menu.add_command(label="Выход", command=root.quit)
    
    app = MagmaGUI(root)
    
    tools_menu = tk.Menu(menubar, tearoff=0)
    menubar.add_cascade(label="Инструменты", menu=tools_menu)
    tools_menu.add_command(label="Запустить тесты", 
                           command=lambda: TestWindow(root, app.executable))
    
    help_menu = tk.Menu(menubar, tearoff=0)
    menubar.add_cascade(label="Справка", menu=help_menu)
    help_menu.add_command(label="О программе", 
                          command=lambda: messagebox.showinfo(
                              "О программе",
                              "MAGMA File Encryptor\n\n"
                              "Шифрование файлов по ГОСТ Р 34.12-2015\n"
                              "Алгоритм: Магма (64-бит блок, 256-бит ключ)\n"
                              "Режимы: CTR, CBC\n\n"
                              "© 2024"
                          ))
    
    root.mainloop()


if __name__ == "__main__":
    main()
