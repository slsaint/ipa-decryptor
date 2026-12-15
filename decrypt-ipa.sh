#!/usr/bin/env bash
#
# ipa decryptor — one-click decrypted-IPA dumper (frida-ios-dump wrapper)
#
#   ./decrypt-ipa.sh                 list installed apps on the device
#   ./decrypt-ipa.sh -l              same as above
#   ./decrypt-ipa.sh <app>           dump <app> (bundle id or display name)
#   ./decrypt-ipa.sh <app> out.ipa   dump to a specific path
#   ./decrypt-ipa.sh -h              help
#
# Auto-detects USB vs Wi-Fi (see config.env). Config: device creds, Wi-Fi host,
# frida port, output dir — all in ./config.env
#
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$HERE/frida-ios-dump"
PY="$REPO/.venv/bin/python"

# ---- load config ----
# shellcheck disable=SC1091
[ -f "$HERE/config.env" ] && source "$HERE/config.env"
SSH_USER="${SSH_USER:-root}"
SSH_PASS="${SSH_PASS:-}"      # no hardcoded default; prompted on demand (see ensure_password)
DEVICE_HOST="${DEVICE_HOST:-}"
SSH_PORT="${SSH_PORT:-22}"
FRIDA_PORT="${FRIDA_PORT:-27042}"
OUTPUT_DIR="${OUTPUT_DIR:-$HERE/output}"

c_grn=$'\e[32m'; c_red=$'\e[31m'; c_yel=$'\e[33m'; c_rst=$'\e[0m'
info() { echo "${c_grn}==>${c_rst} $*"; }
warn() { echo "${c_yel}warn:${c_rst} $*" >&2; }
die()  { echo "${c_red}error:${c_rst} $*" >&2; exit 1; }

[ -x "$PY" ] || die "venv python missing at $PY — see README (rebuild the environment)."

# ---- resolve the device SSH password on demand ----
# Precedence: SSH_PASS from config.env (if set) > IPA_SSH_PASS env (GUI passes this)
# > interactive prompt. Never hardcoded. Called only when a password is actually
# needed (the Wi-Fi tunnel, and every dump); listing over USB does not prompt.
ensure_password() {
  [ -n "${SSH_PASS:-}" ] && return 0
  if [ -n "${IPA_SSH_PASS:-}" ]; then SSH_PASS="$IPA_SSH_PASS"; return 0; fi
  if [ -t 0 ]; then
    printf 'Device SSH password for %s@%s: ' "$SSH_USER" "${DEVICE_HOST:-usb}" >&2
    read -rs SSH_PASS; printf '\n' >&2
    [ -n "$SSH_PASS" ] || die "No password entered."
  else
    die "SSH password required — set SSH_PASS in config.env, export IPA_SSH_PASS, or run in a terminal."
  fi
}

TUNNEL_PID=""
cleanup() { [ -n "$TUNNEL_PID" ] && kill "$TUNNEL_PID" 2>/dev/null || true; }
trap cleanup EXIT

# ---- detect connection: USB first, else Wi-Fi tunnel ----
CONN=()                 # args passed to dump.py
REMOTE_FOR_PREKILL=""   # frida endpoint for prekill.py ("" = USB)
MODE_DESC=""

usb_present() { command -v idevice_id >/dev/null 2>&1 && [ -n "$(idevice_id -l 2>/dev/null)" ]; }

if usb_present; then
  CONN+=(--ssh-transport usb)
  MODE_DESC="USB"
elif [ -n "$DEVICE_HOST" ]; then
  # Wi-Fi: forward a local port to the device's frida-server over SSH, then use -R
  ensure_password   # the tunnel authenticates over SSH
  LPORT="$FRIDA_PORT"
  info "No USB device; using Wi-Fi ($DEVICE_HOST). Starting SSH tunnel to frida-server:$FRIDA_PORT ..."
  DEV_HOST="$DEVICE_HOST" DEV_SSH_PORT="$SSH_PORT" DEV_USER="$SSH_USER" DEV_PASS="$SSH_PASS" \
    LPORT="$LPORT" RHOST=127.0.0.1 RPORT="$FRIDA_PORT" \
    "$PY" "$REPO/tunnel.py" > "$HERE/.tunnel.log" 2>&1 &
  TUNNEL_PID=$!
  # wait for auth + forward
  for i in $(seq 1 10); do
    grep -q "SSH_OK" "$HERE/.tunnel.log" 2>/dev/null && break
    grep -q "AUTH_FAILED" "$HERE/.tunnel.log" 2>/dev/null && die "SSH auth failed — wrong password or user?"
    kill -0 "$TUNNEL_PID" 2>/dev/null || die "tunnel exited early: $(cat "$HERE/.tunnel.log")"
    sleep 1
  done
  grep -q "SSH_OK" "$HERE/.tunnel.log" 2>/dev/null || die "tunnel did not come up: $(cat "$HERE/.tunnel.log")"
  CONN+=(-R "127.0.0.1:$LPORT" --ssh-transport tcp -H "$DEVICE_HOST" -p "$SSH_PORT")
  REMOTE_FOR_PREKILL="127.0.0.1:$LPORT"
  MODE_DESC="Wi-Fi ($DEVICE_HOST, tunnel :$LPORT)"
else
  die "No USB device detected and DEVICE_HOST not set in config.env. Plug in the device or set DEVICE_HOST."
fi

usage() { sed -n '3,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

cmd="${1:-}"
case "$cmd" in
  -h|--help) usage; exit 0 ;;
  ""|-l|--list)
    info "Listing installed apps [$MODE_DESC]..."
    "$PY" "$REPO/dump.py" "${CONN[@]}" -l
    exit $?
    ;;
esac

TARGET="$cmd"
OUT="${2:-}"
if [ -z "$OUT" ]; then
  mkdir -p "$OUTPUT_DIR"
  safe="$(printf '%s' "$TARGET" | tr -c 'A-Za-z0-9._-' '_')"
  OUT="$OUTPUT_DIR/${safe}.ipa"
fi
mkdir -p "$(dirname "$OUT")"

info "Target : $TARGET"
info "Output : $OUT"
info "Conn   : $MODE_DESC"

# ---- anti-debug bypass: close any running instance so dump.py spawns fresh ----
ensure_password   # needed for the SSH/SCP transfer of the dumped files
info "Preparing a clean spawn (anti-debug bypass)..."
"$PY" "$HERE/prekill.py" "$TARGET" "$REMOTE_FOR_PREKILL" || true
sleep 2

# ---- dump ----
info "Dumping decrypted IPA (this can take a few minutes)..."
set +e
"$PY" "$REPO/dump.py" "${CONN[@]}" -u "$SSH_USER" -P "$SSH_PASS" -v -o "$OUT" "$TARGET"
rc=$?
set -e

if [ $rc -eq 0 ] && [ -f "$OUT" ]; then
  if "$PY" - "$OUT" <<'PYV'
import sys, zipfile, struct, plistlib
ipa = sys.argv[1]
try:
    z = zipfile.ZipFile(ipa)
    bad = z.testzip()
    if bad:
        print("zip corrupt:", bad); sys.exit(1)
    appdir = None
    for n in z.namelist():
        p = n.split('/')
        if len(p) >= 2 and p[0] == 'Payload' and p[1].endswith('.app'):
            appdir = 'Payload/' + p[1]; break
    cryptid = None
    if appdir:
        try:
            info = plistlib.loads(z.read(appdir + '/Info.plist'))
            exe = appdir + '/' + info.get('CFBundleExecutable', '')
            data = z.read(exe)[:65536]
            ncmds = struct.unpack('<I', data[16:20])[0]
            off = 32
            for _ in range(ncmds):
                cmd, size = struct.unpack('<II', data[off:off+8])
                if cmd in (0x21, 0x2c):
                    cryptid = struct.unpack('<I', data[off+16:off+20])[0]; break
                off += size
        except Exception as e:
            print("cryptid check skipped:", e)
    print(f"OK zip-valid; main binary cryptid={cryptid}")
    sys.exit(0 if cryptid in (0, None) else 2)
except Exception as e:
    print("verify error:", e); sys.exit(1)
PYV
  then
    sz=$(du -h "$OUT" | cut -f1)
    info "${c_grn}Done.${c_rst} Decrypted IPA: $OUT ($sz)"
  else
    warn "Dump produced a file but verification flagged it — inspect $OUT"
    exit 2
  fi
else
  die "Dump failed (exit $rc). Re-run; if it keeps failing the app may have stronger anti-instrumentation. Try: $0 -l"
fi
