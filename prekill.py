#!/usr/bin/env python3
"""Kill a running instance of the target app so frida-ios-dump spawns it fresh.

Attaching to an already-running hardened app (anti-debug / RASP / anti-tamper
SDK) often fails with ProcessNotRespondingError. Spawning a clean instance and
attaching at launch gets past that. This helper force-closes the
app first; the launcher then lets dump.py spawn it.

Usage: prekill.py <bundleid-or-name> [remote_endpoint]
Exits 0 always (best effort); prints what it did.
"""
import sys
import frida


def get_device(remote):
    if remote:
        return frida.get_device_manager().add_remote_device(remote)
    return frida.get_usb_device(timeout=10)


def main():
    if len(sys.argv) < 2:
        return
    target = sys.argv[1]
    remote = sys.argv[2] if len(sys.argv) > 2 else None
    try:
        dev = get_device(remote)
    except Exception as e:
        print(f"[prekill] could not reach device: {e}")
        return
    try:
        apps = dev.enumerate_applications()
    except Exception as e:
        print(f"[prekill] could not enumerate apps: {e}")
        return
    for a in apps:
        if target in (a.identifier, a.name) and a.pid:
            try:
                dev.kill(a.pid)
                print(f"[prekill] closed running {a.identifier} (pid {a.pid}) for a clean spawn")
            except Exception as e:
                print(f"[prekill] kill failed ({e}); continuing")
            return
    print("[prekill] target not currently running; will spawn fresh")


if __name__ == "__main__":
    main()
