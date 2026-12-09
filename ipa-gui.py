#!/usr/bin/env python3
"""
ipa decryptor — small Tkinter GUI over decrypt-ipa.sh

List installed apps, pick one, choose an output path, and watch the decrypt run
live. All the real work (USB/Wi-Fi auto-detect, SSH tunnel, anti-debug spawn,
verification) is done by decrypt-ipa.sh — this is just a front-end.
"""
import os
import re
import sys
import queue
import threading
import subprocess
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "decrypt-ipa.sh")
OUTPUT_DIR = os.path.join(HERE, "output")

ANSI = re.compile(r"\x1b\[[0-9;]*m")
# a frida -l row:  <pid|-> <name...> <bundle.id>
ROW = re.compile(r"^\s*(\d+|-)\s+(.+?)\s+(\S+\.\S+)\s*$")


def strip_ansi(s):
    return ANSI.sub("", s)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ipa decryptor")
        self.geometry("820x560")
        self.minsize(720, 480)
        self.proc = None
        self.q = queue.Queue()
        self.apps = []          # list of (pid, name, bundle)
        self._build()
        self.after(80, self._drain)
        self.refresh_apps()

    # ---------- layout ----------
    def _build(self):
        pad = dict(padx=8, pady=6)

        top = ttk.Frame(self)
        top.pack(fill="x", **pad)
        self.status = ttk.Label(top, text="Ready.", anchor="w")
        self.status.pack(side="left", fill="x", expand=True)
        self.refresh_btn = ttk.Button(top, text="⟳ Refresh apps", command=self.refresh_apps)
        self.refresh_btn.pack(side="right")

        # search + list
        mid = ttk.Frame(self)
        mid.pack(fill="both", expand=True, **pad)
        srow = ttk.Frame(mid)
        srow.pack(fill="x")
        ttk.Label(srow, text="Filter:").pack(side="left")
        self.filter_var = tk.StringVar()
        self.filter_var.trace_add("write", lambda *_: self._apply_filter())
        ttk.Entry(srow, textvariable=self.filter_var).pack(side="left", fill="x", expand=True, padx=6)

        cols = ("name", "bundle", "pid")
        self.tree = ttk.Treeview(mid, columns=cols, show="headings", height=8)
        self.tree.heading("name", text="App")
        self.tree.heading("bundle", text="Bundle ID")
        self.tree.heading("pid", text="PID")
        self.tree.column("name", width=260)
        self.tree.column("bundle", width=360)
        self.tree.column("pid", width=70, anchor="center")
        self.tree.pack(side="left", fill="both", expand=True, pady=6)
        sb = ttk.Scrollbar(mid, orient="vertical", command=self.tree.yview)
        sb.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.bind("<<TreeviewSelect>>", lambda *_: self._on_select())
        self.tree.bind("<Double-1>", lambda *_: self.decrypt())

        # output row
        orow = ttk.Frame(self)
        orow.pack(fill="x", **pad)
        ttk.Label(orow, text="Output:").pack(side="left")
        self.out_var = tk.StringVar()
        ttk.Entry(orow, textvariable=self.out_var).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(orow, text="Browse…", command=self._browse).pack(side="left")

        # action row
        arow = ttk.Frame(self)
        arow.pack(fill="x", **pad)
        self.decrypt_btn = ttk.Button(arow, text="⬇ Decrypt selected app", command=self.decrypt)
        self.decrypt_btn.pack(side="left")
        self.cancel_btn = ttk.Button(arow, text="Cancel", command=self.cancel, state="disabled")
        self.cancel_btn.pack(side="left", padx=6)
        self.open_btn = ttk.Button(arow, text="Open output folder", command=self._open_folder)
        self.open_btn.pack(side="right")
        self.pb = ttk.Progressbar(arow, mode="indeterminate", length=160)

        # log
        lf = ttk.LabelFrame(self, text="Log")
        lf.pack(fill="both", expand=True, **pad)
        self.log = tk.Text(lf, height=10, wrap="word", bg="#101418", fg="#d8dee9",
                           insertbackground="#d8dee9", font=("monospace", 9))
        self.log.pack(side="left", fill="both", expand=True)
        lsb = ttk.Scrollbar(lf, orient="vertical", command=self.log.yview)
        lsb.pack(side="right", fill="y")
        self.log.configure(yscrollcommand=lsb.set, state="disabled")

    # ---------- logging ----------
    def _log(self, text):
        self.log.configure(state="normal")
        self.log.insert("end", text)
        self.log.see("end")
        self.log.configure(state="disabled")

    def _set_status(self, s):
        self.status.configure(text=s)

    # ---------- app listing ----------
    def refresh_apps(self):
        if self.proc:
            return
        self._set_status("Detecting device and listing apps…")
        self.refresh_btn.configure(state="disabled")
        self.decrypt_btn.configure(state="disabled")
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.apps = []
        threading.Thread(target=self._run_list, daemon=True).start()

    def _run_list(self):
        try:
            p = subprocess.run([SCRIPT, "-l"], cwd=HERE, capture_output=True, text=True, timeout=120)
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
        out = self.out_var.get().strip() or os.path.join(OUTPUT_DIR, f"{bundle}.ipa")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        self._log(f"\n=== Decrypting {name} ({bundle}) -> {out} ===\n")
        self._set_status(f"Decrypting {name}…")
        self._busy(True)
        threading.Thread(target=self._run_dump, args=(bundle, out), daemon=True).start()

    def _run_dump(self, bundle, out):
        try:
            self.proc = subprocess.Popen([SCRIPT, bundle, out], cwd=HERE,
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                         text=True, bufsize=1)
        except Exception as e:
            self.q.put(("dump_done", 1, str(e)))
            return
        last = ""
        for line in self.proc.stdout:
            line = strip_ansi(line)
            # collapse tqdm progress spam into a single updating status line
            if "\r" in line or re.search(r"\d+%\|", line) or "scanning:" in line or ".fid:" in line:
                last = line.strip()[:90]
                self.q.put(("progress", last))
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
            self.pb.pack(side="right", padx=8)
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
                    self._set_status(f"{len(self.apps)} apps found. Select one and Decrypt.")
                    if not self.apps:
                        self._log(msg[2] + "\n")
                elif kind == "list_err":
                    self.refresh_btn.configure(state="normal")
                    self._set_status("Could not list apps — see log.")
                    self._log("List error: " + msg[1] + "\n")
                elif kind == "line":
                    self._log(msg[1])
                elif kind == "progress":
                    self._set_status(msg[1])
                elif kind == "dump_done":
                    rc, out = msg[1], msg[2]
                    self.proc = None
                    self._busy(False)
                    if rc == 0 and os.path.isfile(out):
                        sz = os.path.getsize(out) / (1024 * 1024)
                        self._set_status(f"Done — {os.path.basename(out)} ({sz:.0f} MB)")
                        self._log(f"\n✓ Done: {out} ({sz:.1f} MB)\n")
                        messagebox.showinfo("ipa decryptor", f"Decrypted IPA saved:\n{out}\n({sz:.1f} MB)")
                    else:
                        self._set_status("Dump failed — see log.")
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
