# ipa decryptor

A small one-click front-end for dumping **decrypted IPAs** from a jailbroken iOS device,
wrapping [AloneMonkey/frida-ios-dump](https://github.com/AloneMonkey/frida-ios-dump) (v3, Frida 17).

It adds, on top of the upstream tool:

- **Modern GUI** — a dark ttkbootstrap desktop app with its own icon, plus a CLI launcher.
- **USB *or* Wi-Fi auto-detect** — uses USB when the device is plugged in, otherwise opens an
  SSH tunnel to the device's frida-server over Wi-Fi and tears it down afterwards.
- **Anti-debug / RASP handling** — always spawns a fresh instance and attaches at launch, so
  hardened apps that crash on *attach* to a running process can still be dumped.
- **Automatic verification** — every dump is checked as a valid zip with `cryptid = 0`.

> **Authorized testing only.** Use this strictly on devices and apps you own or are explicitly
> authorized to assess. You are responsible for complying with all applicable laws and agreements.

<p align="center"><img src="assets/screenshot.png" alt="ipa decryptor GUI" width="680"></p>

```
ipa-decryptor/
├── decrypt-ipa.sh          ← CLI entry point
├── ipa-decryptor-gui.sh    ← GUI entry point
├── ipa-gui.py              ← ttkbootstrap GUI
├── prekill.py              ← closes a running app for a clean spawn
├── config.env.example      ← copy to config.env and edit
├── requirements-gui.txt    ← GUI deps (ttkbootstrap, pillow)
├── assets/                 ← app icon + screenshot
├── output/                 ← decrypted IPAs land here (git-ignored)
└── frida-ios-dump/         ← upstream tool (its .venv and node_modules are git-ignored)
```

## Requirements

- A **jailbroken iOS device** running **frida-server** and **OpenSSH**, reachable by USB or Wi-Fi.
- Host: `python3` (with `tkinter` for the GUI), `node` + `npm`, and `libimobiledevice`
  (`idevice_id`) for USB.

## Setup

```bash
git clone <your-repo-url> "ipa decryptor" && cd "ipa decryptor"

# python env + objc bridge for the frida agent
cd frida-ios-dump
python3 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt
npm install
cd ..

# GUI deps (ttkbootstrap, pillow)
./frida-ios-dump/.venv/bin/python -m pip install -r requirements-gui.txt

# your device settings
cp config.env.example config.env    # then edit it
```

## Usage

### GUI

```bash
./ipa-decryptor-gui.sh
```

Auto-lists installed apps (with a filter box), pick one, confirm the output path, hit
**Decrypt selected app**, and watch the live log. To add it to your app menu:
`cp ipa-decryptor.desktop ~/.local/share/applications/` (edit the path inside first).

### CLI

```bash
./decrypt-ipa.sh                     # list installed apps
./decrypt-ipa.sh com.example.app     # dump by bundle id  -> output/com.example.app.ipa
./decrypt-ipa.sh "Example App"       # dump by display name
./decrypt-ipa.sh com.example.app ~/somewhere/MyApp.ipa   # custom output path
```

It prints a `Done.` line with the path and size after verifying `cryptid = 0`.

## How it connects (automatic)

1. **USB** — if a device is plugged in and trusted (`idevice_id -l`), it uses USB.
2. **Wi-Fi** — otherwise it falls back to `DEVICE_HOST` in `config.env`, opening an SSH tunnel to
   the device's frida-server, dumping, and closing the tunnel automatically.

## How it beats anti-debug / RASP

Hardened apps (anti-debug / RASP / anti-tamper SDKs) often crash on *attach* to a running
process (`ProcessNotRespondingError`). The bundled patch makes `dump.py` **always spawn a fresh
instance and attach at launch**, which gets past that. Search `ipa-decryptor patch`
in `frida-ios-dump/dump.py` to see the change.

## Config (`config.env`)

| Key | Meaning | Default |
|-----|---------|---------|
| `SSH_USER` | device SSH user | `root` |
| `SSH_PASS` | device SSH password — **leave blank to be prompted** | *(prompt)* |
| `DEVICE_HOST` | device IP for Wi-Fi fallback (blank = USB only) | *(blank)* |
| `SSH_PORT` | device SSH port | `22` |
| `FRIDA_PORT` | frida-server port on device | `27042` |
| `OUTPUT_DIR` | where IPAs are written | `./output` |

### Password

By default the password is **never stored** — the CLI prompts for it (hidden input) and the GUI
asks in a masked dialog, only when it's actually needed. For unattended runs you can still set
`SSH_PASS` in `config.env` (git-ignored, plaintext) or pass it per-run:

```bash
IPA_SSH_PASS='…' ./decrypt-ipa.sh com.example.app
```

> If your device runs frida-server on a non-default port, set `FRIDA_PORT` to the one that matches
> your host's frida version (a mismatched build fails with `connection closed`).

## Credits & license

- Upstream engine: [AloneMonkey/frida-ios-dump](https://github.com/AloneMonkey/frida-ios-dump) — MIT © Alone_Monkey. Its `dump.py` is included with a small modification (see `patches/`).
- The wrapper scripts and GUI in this repo are provided under the MIT License (see `LICENSE`).
