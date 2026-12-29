#!/usr/bin/env python3
"""
ipa decryptor — modern Tkinter/ttkbootstrap GUI over decrypt-ipa.sh

List installed apps, pick one, choose an output path, and watch the decrypt run
live. All the real work (USB/Wi-Fi auto-detect, SSH tunnel, anti-debug spawn,
verification) is done by decrypt-ipa.sh — this is just a front-end.
"""
import os
import re
import queue
import shutil
import threading
import subprocess

try:
    import ttkbootstrap as ttkb
    from ttkbootstrap.constants import *
except ImportError:
    raise SystemExit(
        "This GUI needs ttkbootstrap + pillow.\n"
        "Install them into the tool's venv:\n"
        "  ./frida-ios-dump/.venv/bin/python -m pip install ttkbootstrap pillow"
    )
import tkinter as tk
from tkinter import filedialog, messagebox
from PIL import Image, ImageTk

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "decrypt-ipa.sh")
OUTPUT_DIR = os.path.join(HERE, "output")
ICON_PNG = os.path.join(HERE, "assets", "icon-256.png")

ANSI = re.compile(r"\x1b\[[0-9;]*m")
# a frida -l row:  <pid|-> <name...> <bundle.id>
ROW = re.compile(r"^\s*(\d+|-)\s+(.+?)\s+(\S+\.\S+)\s*$")

# status dot colors (bootstyle names)
DOT = {"idle": "secondary", "busy": "warning", "ok": "success", "err": "danger"}


def strip_ansi(s):
    return ANSI.sub("", s)


class App(ttkb.Window):
    def __init__(self):
        super().__init__(title="ipa decryptor", themename="darkly",
                         size=(900, 640), minsize=(820, 580))
        self.place_window_center()

        self.proc = None
        self.q = queue.Queue()
        self.apps = []          # list of (pid, name, bundle)
        self.ssh_user = "root"
        self.device_host = ""
        self.ssh_pass = None
        self._imgs = {}         # keep PhotoImage refs alive
        self._load_icons()
        self._read_config()
        self._build()
        self.after(80, self._drain)
        self.refresh_apps()

    # ---------- icons ----------
    def _load_icons(self):
        try:
            base = Image.open(ICON_PNG).convert("RGBA")
            self._imgs["win"] = ImageTk.PhotoImage(base)
            self.iconphoto(True, self._imgs["win"])
            self._imgs["logo"] = ImageTk.PhotoImage(base.resize((52, 52), Image.LANCZOS))
        except Exception:
            self._imgs["logo"] = None

    # ---------- device password ----------
    def _read_config(self):
        cfg_pass = ""
        try:
            with open(os.path.join(HERE, "config.env")) as f:
                for ln in f:
                    ln = ln.strip()
                    if ln.startswith("#") or "=" not in ln:
                        continue
                    k, v = ln.split("=", 1)
                    k, v = k.strip(), v.strip().strip('"').strip("'")
                    if k == "SSH_USER" and v:
                        self.ssh_user = v
                    elif k == "DEVICE_HOST":
                        self.device_host = v
                    elif k == "SSH_PASS":
                        cfg_pass = v
        except Exception:
            pass
        self.ssh_pass = cfg_pass or None

    def ensure_password(self, force=False):
        if self.ssh_pass and not force:
            return self.ssh_pass
        pw = self._ask_masked()
        if pw:
            self.ssh_pass = pw
        return self.ssh_pass

    def _ask_masked(self):
        dlg = ttkb.Toplevel(title="Device SSH password", resizable=(False, False))
        dlg.transient(self)
        ttkb.Label(dlg, text=f"SSH password for {self.ssh_user}@{self.device_host or 'device'}:",
                   padding=(16, 14, 16, 6)).pack(anchor="w")
        var = tk.StringVar()
        ent = ttkb.Entry(dlg, show="•", textvariable=var, width=34)
        ent.pack(fill="x", padx=16)
        ent.focus_set()
        out = {"v": None}

        def ok(*_):
            out["v"] = var.get()
            dlg.destroy()

        row = ttkb.Frame(dlg, padding=16)
        row.pack(fill="x")
        ttkb.Button(row, text="Cancel", bootstyle=SECONDARY, command=dlg.destroy).pack(side="right")
        ttkb.Button(row, text="OK", bootstyle=SUCCESS, command=ok).pack(side="right", padx=6)
        ent.bind("<Return>", ok)
        dlg.place_window_center()
        dlg.grab_set()
        self.wait_window(dlg)
        return out["v"]

    def _env(self):
        e = os.environ.copy()
        if self.ssh_pass:
            e["IPA_SSH_PASS"] = self.ssh_pass
        return e

    def _usb_present(self):
        exe = shutil.which("idevice_id")
        if not exe:
            return False
        try:
            r = subprocess.run([exe, "-l"], capture_output=True, text=True, timeout=5)
            return bool(r.stdout.strip())
        except Exception:
            return False

    # ---------- layout ----------
    def _build(self):
        # ---- header ----
        header = ttkb.Frame(self, padding=(18, 16, 18, 10))
        header.pack(fill="x")
        if self._imgs.get("logo"):
            ttkb.Label(header, image=self._imgs["logo"]).pack(side="left", padx=(0, 14))
        titlecol = ttkb.Frame(header)
        titlecol.pack(side="left", fill="y")
        ttkb.Label(titlecol, text="ipa decryptor", font=("", 18, "bold")).pack(anchor="w")
        ttkb.Label(titlecol, text="Dump decrypted IPAs from a jailbroken iOS device",
                   bootstyle=SECONDARY).pack(anchor="w")

        btns = ttkb.Frame(header)
        btns.pack(side="right")
        self.pw_btn = ttkb.Button(btns, text="🔑  Password", bootstyle="warning-outline",
                                  command=lambda: self.ensure_password(force=True))
        self.pw_btn.pack(side="left", padx=(0, 8))
        self.refresh_btn = ttkb.Button(btns, text="⟳  Refresh", bootstyle="info-outline",
                                       command=self.refresh_apps)
        self.refresh_btn.pack(side="left")

        ttkb.Separator(self).pack(fill="x", padx=18)

        # ---- body card ----
        body = ttkb.Frame(self, padding=(18, 12, 18, 6))
        body.pack(fill="both", expand=True)

        # filter
        frow = ttkb.Frame(body)
        frow.pack(fill="x", pady=(0, 8))
        ttkb.Label(frow, text="🔎").pack(side="left", padx=(0, 6))
        self.filter_var = tk.StringVar()
        self.filter_var.trace_add("write", lambda *_: self._apply_filter())
        fe = ttkb.Entry(frow, textvariable=self.filter_var, bootstyle=INFO)
        fe.pack(side="left", fill="x", expand=True)
        fe.insert(0, "")

        # app list
        cols = ("name", "bundle", "pid")
        self.tree = ttkb.Treeview(body, columns=cols, show="headings", height=9,
                                  bootstyle=INFO)
        self.tree.heading("name", text="App")
        self.tree.heading("bundle", text="Bundle ID")
        self.tree.heading("pid", text="PID")
        self.tree.column("name", width=250)
        self.tree.column("bundle", width=380)
        self.tree.column("pid", width=70, anchor="center")
        self.tree.pack(side="left", fill="both", expand=True)
        vsb = ttkb.Scrollbar(body, orient="vertical", command=self.tree.yview, bootstyle="info-round")
        vsb.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.bind("<<TreeviewSelect>>", lambda *_: self._on_select())
        self.tree.bind("<Double-1>", lambda *_: self.decrypt())

        # output + actions
        lower = ttkb.Frame(self, padding=(18, 2, 18, 8))
        lower.pack(fill="x")

        orow = ttkb.Frame(lower)
        orow.pack(fill="x", pady=(0, 8))
        ttkb.Label(orow, text="Output").pack(side="left", padx=(0, 10))
        self.out_var = tk.StringVar()
        ttkb.Entry(orow, textvariable=self.out_var).pack(side="left", fill="x", expand=True)
        ttkb.Button(orow, text="Browse…", bootstyle="secondary-outline",
                    command=self._browse).pack(side="left", padx=(8, 0))

        arow = ttkb.Frame(lower)
        arow.pack(fill="x")
        self.decrypt_btn = ttkb.Button(arow, text="⬇  Decrypt selected app",
                                       bootstyle=SUCCESS, command=self.decrypt)
        self.decrypt_btn.pack(side="left", ipadx=6, ipady=2)
        self.cancel_btn = ttkb.Button(arow, text="Cancel", bootstyle="danger-outline",
                                      command=self.cancel, state="disabled")
        self.cancel_btn.pack(side="left", padx=8)
        self.open_btn = ttkb.Button(arow, text="📂  Output folder", bootstyle="secondary-outline",
                                    command=self._open_folder)
        self.open_btn.pack(side="right")
        self.pb = ttkb.Progressbar(arow, mode="indeterminate", length=170,
                                   bootstyle="success-striped")

        # ---- log ----
        logwrap = ttkb.Labelframe(self, text="  Log  ", padding=2)
        logwrap.pack(fill="both", expand=True, padx=18, pady=(2, 8))
        self.log = tk.Text(logwrap, height=9, wrap="word", relief="flat",
                           bg="#0b0f17", fg="#cdd6e4", insertbackground="#cdd6e4",
                           font=("monospace", 9), padx=10, pady=8, borderwidth=0)
        self.log.pack(side="left", fill="both", expand=True)
        lsb = ttkb.Scrollbar(logwrap, orient="vertical", command=self.log.yview, bootstyle="round")
        lsb.pack(side="right", fill="y")
        self.log.configure(yscrollcommand=lsb.set, state="disabled")

        # ---- status bar ----
        bar = ttkb.Frame(self, padding=(18, 6, 18, 10))
        bar.pack(fill="x")
        self.dot = ttkb.Label(bar, text="●", bootstyle=DOT["idle"])
        self.dot.pack(side="left", padx=(0, 8))
        self.status = ttkb.Label(bar, text="Ready.", bootstyle=SECONDARY, anchor="w")
        self.status.pack(side="left", fill="x", expand=True)

    # ---------- logging / status ----------
    def _log(self, text):
        self.log.configure(state="normal")
        self.log.insert("end", text)
        self.log.see("end")
        self.log.configure(state="disabled")

    def _set_status(self, s, state="idle"):
        self.status.configure(text=s)
        self.dot.configure(bootstyle=DOT.get(state, "secondary"))

    # ---------- app listing ----------
    def refresh_apps(self):
        if self.proc:
            return
        if not self._usb_present() and self.ensure_password() is None:
            self._set_status("Password needed to list over Wi-Fi — click 🔑 Password.", "err")
            return
        self._set_status("Detecting device and listing apps…", "busy")
        self.refresh_btn.configure(state="disabled")
        self.decrypt_btn.configure(state="disabled")
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.apps = []
        env = self._env()
        threading.Thread(target=self._run_list, args=(env,), daemon=True).start()

    def _run_list(self, env):
        try:
            p = subprocess.run([SCRIPT, "-l"], cwd=HERE, capture_output=True, text=True, timeout=120, env=env)
            out = strip_ansi(p.stdout + "\n" + p.stderr)
        except Exception as e:
            self.q.put(("list_err", str(e)))
            return
        apps = []
        for line in out.splitlines():
            line = line.rstrip()
            if "Bundle ID" in line or "Identifier" in line or line.startswith("==>"):
                continue
            m = ROW.match(line)
            if m:
                pid, name, bundle = m.group(1), m.group(2).strip(), m.group(3)
                if bundle.lower() in ("identifier",):
                    continue
                apps.append((pid, name, bundle))
        self.q.put(("list_ok", apps, out))

    def _apply_filter(self):
        f = self.filter_var.get().lower()
        for i in self.tree.get_children():
            self.tree.delete(i)
        for pid, name, bundle in self.apps:
            if f in name.lower() or f in bundle.lower():
                self.tree.insert("", "end", values=(name, bundle, pid))

    def _on_select(self):
        sel = self.tree.selection()
        if not sel:
            return
        name, bundle, pid = self.tree.item(sel[0], "values")
        self.out_var.set(os.path.join(OUTPUT_DIR, f"{bundle}.ipa"))

    # ---------- decrypt ----------
    def decrypt(self):
        if self.proc:
            return
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("ipa decryptor", "Select an app from the list first.")
            return
        name, bundle, pid = self.tree.item(sel[0], "values")
        if self.ensure_password() is None:
            self._set_status("Password required to decrypt — click 🔑 Password.", "err")
            return
        out = self.out_var.get().strip() or os.path.join(OUTPUT_DIR, f"{bundle}.ipa")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        self._log(f"\n=== Decrypting {name} ({bundle}) -> {out} ===\n")
        self._set_status(f"Decrypting {name}…", "busy")
        self._busy(True)
        env = self._env()
        threading.Thread(target=self._run_dump, args=(bundle, out, env), daemon=True).start()

    def _run_dump(self, bundle, out, env):
        try:
            self.proc = subprocess.Popen([SCRIPT, bundle, out], cwd=HERE,
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                         text=True, bufsize=1, env=env)
        except Exception as e:
            self.q.put(("dump_done", 1, str(e)))
            return
        for line in self.proc.stdout:
            line = strip_ansi(line)
            if "\r" in line or re.search(r"\d+%\|", line) or "scanning:" in line or ".fid:" in line:
                self.q.put(("progress", line.strip()[:90]))
                continue
            self.q.put(("line", line))
        rc = self.proc.wait()
        self.q.put(("dump_done", rc, out))

    def cancel(self):
        if self.proc:
            self._log("\n[cancel] terminating…\n")
            try:
                self.proc.terminate()
            except Exception:
                pass

    def _busy(self, on):
        self.decrypt_btn.configure(state="disabled" if on else "normal")
        self.refresh_btn.configure(state="disabled" if on else "normal")
        self.cancel_btn.configure(state="normal" if on else "disabled")
        if on:
            self.pb.pack(side="right", padx=10)
            self.pb.start(12)
        else:
            self.pb.stop()
            self.pb.pack_forget()

    # ---------- queue pump ----------
    def _drain(self):
        try:
            while True:
                msg = self.q.get_nowait()
                kind = msg[0]
                if kind == "list_ok":
                    self.apps = msg[1]
                    self._apply_filter()
                    self.refresh_btn.configure(state="normal")
                    self.decrypt_btn.configure(state="normal")
                    n = len(self.apps)
                    self._set_status(f"{n} app{'s' if n != 1 else ''} found. Select one and Decrypt.",
                                     "ok" if n else "err")
                    if not self.apps:
                        self._log(msg[2] + "\n")
                elif kind == "list_err":
                    self.refresh_btn.configure(state="normal")
                    self._set_status("Could not list apps — see log.", "err")
                    self._log("List error: " + msg[1] + "\n")
                elif kind == "line":
                    self._log(msg[1])
                elif kind == "progress":
                    self._set_status(msg[1], "busy")
                elif kind == "dump_done":
                    rc, out = msg[1], msg[2]
                    self.proc = None
                    self._busy(False)
                    if rc == 0 and os.path.isfile(out):
                        sz = os.path.getsize(out) / (1024 * 1024)
                        self._set_status(f"Done — {os.path.basename(out)} ({sz:.0f} MB)", "ok")
                        self._log(f"\n✓ Done: {out} ({sz:.1f} MB)\n")
                        messagebox.showinfo("ipa decryptor", f"Decrypted IPA saved:\n{out}\n({sz:.1f} MB)")
                    else:
                        self._set_status("Dump failed — see log.", "err")
                        self._log(f"\n✗ Dump failed (exit {rc}).\n")
        except queue.Empty:
            pass
        self.after(80, self._drain)

    def _browse(self):
        init = self.out_var.get() or os.path.join(OUTPUT_DIR, "app.ipa")
        path = filedialog.asksaveasfilename(initialdir=os.path.dirname(init),
                                            initialfile=os.path.basename(init),
                                            defaultextension=".ipa",
                                            filetypes=[("IPA", "*.ipa"), ("All", "*.*")])
        if path:
            self.out_var.set(path)

    def _open_folder(self):
        d = os.path.dirname(self.out_var.get()) or OUTPUT_DIR
        os.makedirs(d, exist_ok=True)
        subprocess.Popen(["xdg-open", d])


if __name__ == "__main__":
    App().mainloop()
