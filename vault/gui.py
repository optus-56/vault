# vault/gui.py
import os
import uuid
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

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


def _norm(s: str) -> str:
    return (s or "").strip().lower()


def _find_index_by_id(entries, entry_id: str) -> int:
    for i, e in enumerate(entries):
        if e.get("id") == entry_id:
            return i
    return -1


class VaultGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Password Vault (Local, Encrypted)")
        self.geometry("920x560")
        self.minsize(860, 520)

        self.vault_path: str | None = None
        self.vault_obj = None
        self.master_password: str | None = None
        self.data = None 
        self.filtered_ids: list[str] = []
        self.selected_entry_id: str | None = None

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

        self.var_name = tk.StringVar()
        self.var_username = tk.StringVar()
        self.var_password = tk.StringVar()

        def row(label, widget, r):
            ttk.Label(form, text=label).grid(row=r, column=0, sticky="w", pady=4)
            widget.grid(row=r, column=1, sticky="ew", pady=4)
            form.grid_columnconfigure(1, weight=1)

        row("Platform / Name", ttk.Entry(form, textvariable=self.var_name), 0)
        row("Username / Email", ttk.Entry(form, textvariable=self.var_username), 1)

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

        row("Password", pw_row, 2)

        notes_frame = ttk.Frame(form)
        self.txt_notes = tk.Text(notes_frame, height=9, wrap="word")
        self.txt_notes.pack(fill="both", expand=True)
        row("Notes", notes_frame, 3)

        gen_row = ttk.Frame(right)
        gen_row.pack(fill="x", pady=(8, 0))

        ttk.Label(gen_row, text="Generator:").pack(side="left")
        self.var_gen_len = tk.IntVar(value=20)
        ttk.Spinbox(gen_row, from_=8, to=64, textvariable=self.var_gen_len, width=5).pack(side="left", padx=6)
        self.var_gen_symbols = tk.BooleanVar(value=True)
        ttk.Checkbutton(gen_row, text="Symbols", variable=self.var_gen_symbols).pack(side="left")
        ttk.Button(gen_row, text="Generate -> Password", command=self.generate_into_password).pack(side="left", padx=8)

        btns = ttk.Frame(right)
        btns.pack(fill="x", pady=10)

        self.btn_add = ttk.Button(btns, text="Add New", command=self.add_entry)
        self.btn_update = ttk.Button(btns, text="Update Selected", command=self.update_entry)
        self.btn_delete = ttk.Button(btns, text="Delete Selected", command=self.delete_entry)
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
            self.ent_password,
            self.chk_show,
            self.btn_copy,
            self.btn_add,
            self.btn_update,
            self.btn_delete,
            self.btn_clear,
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
            self.selected_entry_id = None
            self.filtered_ids = []
            self.var_search.set("")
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
        e1 = ttk.Entry(dlg, textvariable=var1, show="•", width=36)
        e1.grid(row=1, column=0, padx=10)
        e1.focus_set()

        if confirm:
            ttk.Label(dlg, text="Confirm master password:").grid(row=2, column=0, sticky="w", padx=10, pady=(10, 4))
            e2 = ttk.Entry(dlg, textvariable=var2, show="•", width=36)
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

        if os.path.exists(path):
            if not messagebox.askyesno("Overwrite vault?", f"File exists:\n\n{path}\n\nOverwrite it?"):
                return

        pw = self._ask_master_password(confirm=True, title="Create Vault")
        if pw is None:
            return

        try:
            vault_obj = create_new_vault(pw)
            save_vault_file(path, vault_obj)
        except PermissionError:
            messagebox.showerror(
                "Permission denied",
                "You do not have permission to write to this location.\n\nChoose another folder.",
            )
            return
        except Exception as e:
            messagebox.showerror("Error", str(e))
            return

        messagebox.showinfo("Success", "Vault created. Now open it to unlock.")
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

        self._migrate_add_entry_ids_if_missing()

        self.lbl_path.configure(text=path)
        self._set_locked_state(False)
        self.refresh_list()

    def lock_vault(self):
        self.vault_obj = None
        self.master_password = None
        self.data = None
        self.filtered_ids = []
        self.selected_entry_id = None
        self._set_locked_state(True)

    def change_master(self):
        if not self.vault_path or not self.vault_obj or not self.data or not self.master_password:
            return

        new_pw = self._ask_master_password(confirm=True, title="Change Master Password")
        if new_pw is None:
            return

        try:
            salt = os.urandom(KDF_PARAMS["salt_len"])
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

    def _migrate_add_entry_ids_if_missing(self):
        """If older entries have no 'id', add UUIDs and save once."""
        if not self.data or not self.vault_path:
            return

        changed = False
        for e in self.data.entries:
            if not e.get("id"):
                e["id"] = str(uuid.uuid4())
                e["updatedAt"] = e.get("updatedAt") or now_iso()
                changed = True

        if changed:
            try:
                self._save_current_data()
            except Exception as e:
                messagebox.showwarning(
                    "Migration warning",
                    "Vault opened, but failed to save ID migration.\n\n"
                    f"Error: {e}\n\n"
                    "You can continue, but saving entries may fail until this is fixed.",
                )

    def refresh_list(self):
        if not self.data:
            return

        q = _norm(self.var_search.get())
        self.listbox.delete(0, tk.END)
        self.filtered_ids.clear()

        entries_with_idx = list(enumerate(self.data.entries))
        entries_with_idx.sort(key=lambda t: (_norm(t[1].get("name", "")), _norm(t[1].get("username", ""))))

        for _, e in entries_with_idx:
            hay = " ".join([str(e.get("name", "")), str(e.get("username", "")), str(e.get("notes", ""))]).lower()
            if not q or q in hay:
                eid = e.get("id") or ""
                if not eid:
                    continue
                self.filtered_ids.append(eid)
                self.listbox.insert(tk.END, f"{e.get('name','')}  [{e.get('username','')}]")

        if self.selected_entry_id not in self.filtered_ids:
            self.selected_entry_id = None
            self.listbox.selection_clear(0, tk.END)

    def on_select(self):
        if not self.data:
            return
        sel = self.listbox.curselection()
        if not sel:
            return

        entry_id = self.filtered_ids[sel[0]]
        idx = _find_index_by_id(self.data.entries, entry_id)
        if idx == -1:
            return

        e = self.data.entries[idx]
        self.selected_entry_id = entry_id

        self.var_name.set(e.get("name", ""))
        self.var_username.set(e.get("username", ""))
        self.var_password.set(e.get("password", ""))

        self.txt_notes.delete("1.0", tk.END)
        self.txt_notes.insert("1.0", e.get("notes", ""))

    def clear_form(self):
        self.selected_entry_id = None
        self.var_name.set("")
        self.var_username.set("")
        self.var_password.set("")
        try:
            self.txt_notes.configure(state="normal")
        except tk.TclError:
            pass
        self.txt_notes.delete("1.0", tk.END)
        if self.data is None:
            self.txt_notes.configure(state="disabled")

    def add_entry(self):
        if not self.data:
            return

        name = self.var_name.get().strip()
        username = self.var_username.get().strip()
        password = self.var_password.get()
        notes = self.txt_notes.get("1.0", tk.END).rstrip("\n")

        if not name:
            messagebox.showerror("Error", "Platform / Name is required.")
            return
        if not username:
            messagebox.showerror("Error", "Username / Email is required.")
            return
        if not password:
            messagebox.showerror("Error", "Password is required (or generate one).")
            return

        for e in self.data.entries:
            if _norm(e.get("name")) == _norm(name) and _norm(e.get("username")) == _norm(username):
                if not messagebox.askyesno(
                    "Duplicate entry?",
                    "An entry with the same Platform and Username already exists.\n\n"
                    "Add another anyway?",
                ):
                    return
                break

        entry = {
            "id": str(uuid.uuid4()),
            "name": name,
            "username": username,
            "password": password,
            "notes": notes,
            "updatedAt": now_iso(),
        }

        self.data.entries.append(entry)

        try:
            self._save_current_data()
            self.refresh_list()
            messagebox.showinfo("Saved", f"Saved: {name} [{username}]")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def update_entry(self):
        if not self.data:
            return
        if not self.selected_entry_id:
            messagebox.showerror("Error", "Select an entry from the list first.")
            return

        idx = _find_index_by_id(self.data.entries, self.selected_entry_id)
        if idx == -1:
            messagebox.showerror("Error", "Selected entry not found.")
            return

        name = self.var_name.get().strip()
        username = self.var_username.get().strip()
        password = self.var_password.get()
        notes = self.txt_notes.get("1.0", tk.END).rstrip("\n")

        if not name:
            messagebox.showerror("Error", "Platform / Name is required.")
            return
        if not username:
            messagebox.showerror("Error", "Username / Email is required.")
            return
        if not password:
            messagebox.showerror("Error", "Password cannot be empty.")
            return

        for e in self.data.entries:
            if e.get("id") != self.selected_entry_id and _norm(e.get("name")) == _norm(name) and _norm(e.get("username")) == _norm(username):
                if not messagebox.askyesno(
                    "Duplicate entry?",
                    "Another entry already uses the same Platform and Username.\n\n"
                    "Save anyway?",
                ):
                    return
                break

        e = self.data.entries[idx]
        e["name"] = name
        e["username"] = username
        e["password"] = password
        e["notes"] = notes
        e["updatedAt"] = now_iso()
        self.data.entries[idx] = e

        try:
            self._save_current_data()
            self.refresh_list()
            messagebox.showinfo("Updated", "Entry updated.")
        except Exception as ex:
            messagebox.showerror("Error", str(ex))

    def delete_entry(self):
        if not self.data:
            return
        if not self.selected_entry_id:
            messagebox.showerror("Error", "Select an entry from the list first.")
            return

        idx = _find_index_by_id(self.data.entries, self.selected_entry_id)
        if idx == -1:
            messagebox.showerror("Error", "Selected entry not found.")
            return

        e = self.data.entries[idx]
        label = f"{e.get('name','')} [{e.get('username','')}]"
        if not messagebox.askyesno("Confirm delete", f"Delete:\n\n{label}\n\n?"):
            return

        del self.data.entries[idx]
        self.selected_entry_id = None

        try:
            self._save_current_data()
            self.refresh_list()
            self.clear_form()
            messagebox.showinfo("Deleted", "Entry deleted.")
        except Exception as ex:
            messagebox.showerror("Error", str(ex))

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
