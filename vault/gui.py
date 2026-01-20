import os
import base64
import json
import secrets
import tempfile
import tkinter as tk
from dataclasses import dataclass
from tkinter import ttk, messagebox, filedialog
from typing import Any, Dict, List, Tuple

from .storage import (
    VaultError,
    load_vault_file,
    save_vault_file,
    decrypt_entries,
    create_new_vault,
    write_data_back,
    encrypt_entries,
)
from .utils import now_iso, generate_password
from .config import KDF_PARAMS


def _normalize(s: str) -> str:
    return (s or "").strip().lower()


def _find_index(entries, platform: str) -> int:
    p = _normalize(platform)
    for i, e in enumerate(entries):
        if _normalize(e.get("platform", "")) == p:
            return i
    return -1


class VaultGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Password Vault (Local, Encrypted)")
        self.geometry("900x540")
        self.minsize(820, 500)

        self.vault_path: str | None = None
        self.vault_obj = None
        self.master_password: str | None = None
        self.data = None
        self.filtered_indices: list[int] = []

        self._build_ui()
        self._set_locked_state(True)

    def _build_ui(self):
        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")

        self.btn_new = ttk.Button(top, text="New Vault", command=self.new_vault)
        self.btn_open = ttk.Button(top, text="Open Vault", command=self.open_vault)
        self.btn_lock = ttk.Button(top, text="Lock", command=self.lock_vault)
        self.btn_change_master = ttk.Button(top, text="Change Master", command=self.change_master)

        self.btn_new.pack(side="left", padx=(0, 6))
        self.btn_open.pack(side="left", padx=(0, 6))
        self.btn_lock.pack(side="left", padx=(0, 6))
        self.btn_change_master.pack(side="left", padx=(0, 6))

        self.lbl_status = ttk.Label(top, text="Locked", anchor="w")
        self.lbl_status.pack(side="left", padx=12)

        main = ttk.PanedWindow(self, orient="horizontal")
        main.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        left = ttk.Frame(main, padding=8)
        main.add(left, weight=2)

        search_row = ttk.Frame(left)
        search_row.pack(fill="x", pady=(0, 8))

        ttk.Label(search_row, text="Search:").pack(side="left")
        self.var_search = tk.StringVar()
        self.ent_search = ttk.Entry(search_row, textvariable=self.var_search)
        self.ent_search.pack(side="left", fill="x", expand=True, padx=8)
        self.ent_search.bind("<KeyRelease>", lambda e: self.refresh_list())

        self.btn_clear_search = ttk.Button(search_row, text="Clear", command=self._clear_search)
        self.btn_clear_search.pack(side="left")

        self.listbox = tk.Listbox(left, height=20)
        self.listbox.pack(fill="both", expand=True)
        self.listbox.bind("<<ListboxSelect>>", lambda e: self.on_select())

        right = ttk.Frame(main, padding=8)
        main.add(right, weight=3)

        form = ttk.Frame(right)
        form.pack(fill="x")

        self.var_platform = tk.StringVar()
        self.var_username = tk.StringVar()
        self.var_email = tk.StringVar()
        self.var_password = tk.StringVar()

        def row(label, widget, r):
            ttk.Label(form, text=label).grid(row=r, column=0, sticky="w", pady=4)
            widget.grid(row=r, column=1, sticky="ew", pady=4)
            form.grid_columnconfigure(1, weight=1)

        self.ent_platform = ttk.Entry(form, textvariable=self.var_platform)
        self.ent_username = ttk.Entry(form, textvariable=self.var_username)
        self.ent_email = ttk.Entry(form, textvariable=self.var_email)

        row("Platform", self.ent_platform, 0)
        row("Username", self.ent_username, 1)
        row("Email", self.ent_email, 2)

        pw_row = ttk.Frame(form)
        self.ent_password = ttk.Entry(pw_row, textvariable=self.var_password, show="•")
        self.ent_password.pack(side="left", fill="x", expand=True)

        self.var_show_pw = tk.BooleanVar(value=False)
        self.chk_show = ttk.Checkbutton(
            pw_row, text="Show", variable=self.var_show_pw, command=self._toggle_pw_visibility
        )
        self.chk_show.pack(side="left", padx=8)

        self.btn_copy = ttk.Button(pw_row, text="Copy", command=self.copy_password)
        self.btn_copy.pack(side="left")

        row("Password", pw_row, 3)

        notes_frame = ttk.Frame(form)
        self.txt_notes = tk.Text(notes_frame, height=8, wrap="word")
        self.txt_notes.pack(fill="both", expand=True)
        row("Notes", notes_frame, 4)

        gen_row = ttk.Frame(right)
        gen_row.pack(fill="x", pady=(8, 0))

        ttk.Label(gen_row, text="Generator:").pack(side="left")
        self.var_gen_len = tk.IntVar(value=20)
        ttk.Spinbox(gen_row, from_=8, to=64, textvariable=self.var_gen_len, width=5).pack(side="left", padx=6)
        self.var_gen_symbols = tk.BooleanVar(value=True)
        ttk.Checkbutton(gen_row, text="Symbols", variable=self.var_gen_symbols).pack(side="left")
        ttk.Button(gen_row, text="Generate -> Password Field", command=self.generate_into_password).pack(
            side="left", padx=8
        )

        btns = ttk.Frame(right)
        btns.pack(fill="x", pady=10)

        self.btn_add = ttk.Button(btns, text="Add New", command=self.add_entry)
        self.btn_update = ttk.Button(btns, text="Update", command=self.update_entry)
        self.btn_delete = ttk.Button(btns, text="Delete", command=self.delete_entry)
        self.btn_clear = ttk.Button(btns, text="Clear Form", command=self.clear_form)

        self.btn_add.pack(side="left", padx=(0, 6))
        self.btn_update.pack(side="left", padx=(0, 6))
        self.btn_delete.pack(side="left", padx=(0, 6))
        self.btn_clear.pack(side="left", padx=(0, 6))

        self.lbl_path = ttk.Label(self, text="No vault opened", anchor="w")
        self.lbl_path.pack(fill="x", padx=10, pady=(0, 8))

    def _set_locked_state(self, locked: bool):
        state = "disabled" if locked else "normal"
        for w in [
            self.ent_search,
            self.btn_clear_search,
            self.listbox,
            self.ent_platform,
            self.ent_username,
            self.ent_email,
            self.ent_password,
            self.chk_show,
            self.btn_copy,
            self.btn_add,
            self.btn_update,
            self.btn_delete,
            self.btn_clear,
            self.txt_notes,
        ]:
            try:
                w.configure(state=state)
            except tk.TclError:
                pass

        self.txt_notes.configure(state="disabled" if locked else "normal")

        self.btn_lock.configure(state="disabled" if locked else "normal")
        self.btn_change_master.configure(state="disabled" if locked else "normal")

        self.lbl_status.configure(text="Locked" if locked else "Unlocked")

        if locked:
            self.clear_form()
            self.listbox.delete(0, tk.END)
            self.lbl_path.configure(text="No vault opened" if not self.vault_path else self.vault_path)

    def _toggle_pw_visibility(self):
        self.ent_password.configure(show="" if self.var_show_pw.get() else "•")

    def _clear_search(self):
        self.var_search.set("")
        self.refresh_list()

    def _ask_master_password(self, title="Master Password", confirm=False) -> str | None:
        dlg = tk.Toplevel(self)
        dlg.title(title)
        dlg.resizable(False, False)
        dlg.transient(self)
        dlg.grab_set()

        var1 = tk.StringVar()
        var2 = tk.StringVar()

        ttk.Label(dlg, text="Enter master password:").grid(row=0, column=0, sticky="w", padx=10, pady=(10, 4))
        e1 = ttk.Entry(dlg, textvariable=var1, show="•", width=34)
        e1.grid(row=1, column=0, padx=10)
        e1.focus_set()

        if confirm:
            ttk.Label(dlg, text="Confirm master password:").grid(row=2, column=0, sticky="w", padx=10, pady=(10, 4))
            e2 = ttk.Entry(dlg, textvariable=var2, show="•", width=34)
            e2.grid(row=3, column=0, padx=10)

        out = {"value": None}

        def ok():
            pw = var1.get()
            if not pw:
                messagebox.showerror("Error", "Master password cannot be empty.", parent=dlg)
                return
            if confirm and pw != var2.get():
                messagebox.showerror("Error", "Passwords do not match.", parent=dlg)
                return
            out["value"] = pw
            dlg.destroy()

        def cancel():
            dlg.destroy()

        btns = ttk.Frame(dlg)
        btns.grid(row=4, column=0, pady=12, padx=10, sticky="e")
        ttk.Button(btns, text="Cancel", command=cancel).pack(side="right")
        ttk.Button(btns, text="OK", command=ok).pack(side="right", padx=6)

        dlg.wait_window()
        return out["value"]

    def new_vault(self):
        path = filedialog.asksaveasfilename(
            title="Create vault file",
            defaultextension=".json",
            filetypes=[("Vault JSON", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return

        pw = self._ask_master_password(confirm=True, title="Create Vault")
        if pw is None:
            return

        try:
            vault_obj = create_new_vault(pw)
            save_vault_file(path, vault_obj)
        except Exception as e:
            messagebox.showerror("Error", str(e))
            return

        messagebox.showinfo("Success", "Vault created. Now unlock it by opening the vault.")
        self.vault_path = path
        self.lbl_path.configure(text=path)

    def open_vault(self):
        path = filedialog.askopenfilename(
            title="Open vault file",
            filetypes=[("Vault JSON", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return

        pw = self._ask_master_password(confirm=False, title="Unlock Vault")
        if pw is None:
            return

        try:
            vault_obj = load_vault_file(path)
            data = decrypt_entries(vault_obj, pw)
        except VaultError as e:
            messagebox.showerror("Unlock failed", str(e))
            return
        except Exception as e:
            messagebox.showerror("Error", str(e))
            return

        self.vault_path = path
        self.vault_obj = vault_obj
        self.master_password = pw
        self.data = data

        self.lbl_path.configure(text=path)
        self._set_locked_state(False)
        self.refresh_list()

    def lock_vault(self):
        self.vault_obj = None
        self.master_password = None
        self.data = None
        self.filtered_indices = []
        self._set_locked_state(True)

    def change_master(self):
        if not self.vault_path or not self.vault_obj or not self.data or not self.master_password:
            return

        new_pw = self._ask_master_password(confirm=True, title="Change Master Password")
        if new_pw is None:
            return

        try:
            salt = secrets.token_bytes(KDF_PARAMS["salt_len"])
            params = self.vault_obj.get("kdfParams", KDF_PARAMS.copy())

            vault_obj2 = encrypt_entries(new_pw, self.data, salt=salt, kdf_params=params)
            vault_obj2["createdAt"] = self.vault_obj.get("createdAt", now_iso())
            save_vault_file(self.vault_path, vault_obj2)

            self.vault_obj = vault_obj2
            self.master_password = new_pw

            messagebox.showinfo("Success", "Master password changed and vault re-encrypted.")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _save_current_data(self):
        write_data_back(self.vault_path, self.master_password, self.vault_obj, self.data)
        self.vault_obj = load_vault_file(self.vault_path)

    def refresh_list(self):
        if not self.data:
            return

        q = _normalize(self.var_search.get())

        self.listbox.delete(0, tk.END)
        self.filtered_indices.clear()

        for i, e in enumerate(self.data.entries):
            platform = str(e.get("platform", ""))
            username = str(e.get("username", ""))
            email = str(e.get("email", ""))
            notes = str(e.get("notes", ""))

            hay = " ".join([platform, username, email, notes]).lower()
            if not q or q in hay:
                self.filtered_indices.append(i)
                ident = username or email
                suffix = f"  [{ident}]" if ident else ""
                self.listbox.insert(tk.END, f"{platform}{suffix}")

    def on_select(self):
        if not self.data:
            return
        sel = self.listbox.curselection()
        if not sel:
            return

        list_pos = sel[0]
        idx = self.filtered_indices[list_pos]
        e = self.data.entries[idx]

        self.var_platform.set(e.get("platform", ""))
        self.var_username.set(e.get("username", ""))
        self.var_email.set(e.get("email", ""))
        self.var_password.set(e.get("password", ""))

        self.txt_notes.configure(state="normal")
        self.txt_notes.delete("1.0", tk.END)
        self.txt_notes.insert("1.0", e.get("notes", ""))

    def clear_form(self):
        self.var_platform.set("")
        self.var_username.set("")
        self.var_email.set("")
        self.var_password.set("")

        self.txt_notes.configure(state="normal")
        self.txt_notes.delete("1.0", tk.END)

        if self.data is None:
            self.txt_notes.configure(state="disabled")

    def _validate_entry_fields(self, platform: str, username: str, email: str, password: str) -> bool:
        if not platform:
            messagebox.showerror("Error", "Platform is required.")
            return False
        if not password:
            messagebox.showerror("Error", "Password is required (or generate one).")
            return False
        if not username and not email:
            messagebox.showerror("Error", "Provide at least Username or Email.")
            return False
        return True

    def add_entry(self):
        if not self.data:
            return

        platform = self.var_platform.get().strip()
        username = self.var_username.get().strip()
        email = self.var_email.get().strip()
        password = self.var_password.get()
        notes = self.txt_notes.get("1.0", tk.END).rstrip("\n")

        if not self._validate_entry_fields(platform, username, email, password):
            return

        idx = _find_index(self.data.entries, platform)
        if idx != -1:
            if not messagebox.askyesno("Overwrite?", "Entry exists. Overwrite?"):
                return

        entry = {
            "platform": platform,
            "username": username,
            "email": email,
            "password": password,
            "notes": notes,
            "updatedAt": now_iso(),
        }

        if idx == -1:
            self.data.entries.append(entry)
        else:
            self.data.entries[idx] = entry

        try:
            self._save_current_data()
            self.refresh_list()
            messagebox.showinfo("Saved", f"Saved entry: {platform}")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def update_entry(self):
        if not self.data:
            return

        platform = self.var_platform.get().strip()
        if not platform:
            messagebox.showerror("Error", "Platform is required.")
            return

        idx = _find_index(self.data.entries, platform)
        if idx == -1:
            messagebox.showerror("Error", "Entry not found. Use Add New to create it.")
            return

        username = self.var_username.get().strip()
        email = self.var_email.get().strip()
        password = self.var_password.get()
        notes = self.txt_notes.get("1.0", tk.END).rstrip("\n")

        if not self._validate_entry_fields(platform, username, email, password):
            return

        self.data.entries[idx] = {
            "platform": platform,
            "username": username,
            "email": email,
            "password": password,
            "notes": notes,
            "updatedAt": now_iso(),
        }

        try:
            self._save_current_data()
            self.refresh_list()
            messagebox.showinfo("Updated", "Entry updated.")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def delete_entry(self):
        if not self.data:
            return

        platform = self.var_platform.get().strip()
        if not platform:
            messagebox.showerror("Error", "Select an entry first.")
            return

        idx = _find_index(self.data.entries, platform)
        if idx == -1:
            messagebox.showerror("Error", "Entry not found.")
            return

        if not messagebox.askyesno("Confirm delete", f"Delete '{platform}'?"):
            return

        del self.data.entries[idx]
        try:
            self._save_current_data()
            self.refresh_list()
            self.clear_form()
            messagebox.showinfo("Deleted", "Entry deleted.")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def generate_into_password(self):
        try:
            pw = generate_password(length=int(self.var_gen_len.get()), symbols=bool(self.var_gen_symbols.get()))
            self.var_password.set(pw)
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def copy_password(self):
        pw = self.var_password.get()
        if not pw:
            return
        try:
            import pyperclip

            pyperclip.copy(pw)
            messagebox.showinfo("Copied", "Password copied to clipboard.")
        except ImportError:
            messagebox.showwarning("Missing dependency", "Install pyperclip:\n\npip install pyperclip")
