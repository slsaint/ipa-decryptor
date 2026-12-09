#!/usr/bin/env bash
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$HERE/frida-ios-dump/.venv/bin/python" "$HERE/ipa-gui.py" "$@"
