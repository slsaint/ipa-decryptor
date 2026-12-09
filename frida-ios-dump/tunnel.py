#!/usr/bin/env python3
# Local port-forward over SSH using paramiko: localhost:LPORT -> (device) 127.0.0.1:RPORT
import os, sys, select, socket, threading, paramiko
try:
    import socketserver
except ImportError:
    import SocketServer as socketserver

SSH_HOST = os.environ.get("DEV_HOST", "127.0.0.1")
SSH_PORT = int(os.environ.get("DEV_SSH_PORT", "22"))
SSH_USER = os.environ.get("DEV_USER", "root")
SSH_PASS = os.environ.get("DEV_PASS", "alpine")
LPORT    = int(os.environ.get("LPORT", "8899"))
RHOST    = os.environ.get("RHOST", "127.0.0.1")
RPORT    = int(os.environ.get("RPORT", "8899"))

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            chan = self.ssh_transport.open_channel("direct-tcpip", (RHOST, RPORT),
                                                   self.request.getpeername())
        except Exception as e:
            print("forward open failed:", e, file=sys.stderr); return
        if chan is None:
            return
        while True:
            r, _, _ = select.select([self.request, chan], [], [])
            if self.request in r:
                data = self.request.recv(4096)
                if len(data) == 0: break
                chan.send(data)
            if chan in r:
                data = chan.recv(4096)
                if len(data) == 0: break
                self.request.send(data)
        chan.close(); self.request.close()

class ForwardServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

client = paramiko.SSHClient()
client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
try:
    client.connect(SSH_HOST, SSH_PORT, username=SSH_USER, password=SSH_PASS,
                   allow_agent=False, look_for_keys=False, timeout=10)
except paramiko.AuthenticationException:
    print("AUTH_FAILED", file=sys.stderr); sys.exit(2)
except Exception as e:
    print("CONNECT_FAILED:", e, file=sys.stderr); sys.exit(3)

print("SSH_OK auth succeeded; forwarding 127.0.0.1:%d -> %s:%d via %s" % (LPORT, RHOST, RPORT, SSH_HOST), flush=True)
Handler.ssh_transport = client.get_transport()
server = ForwardServer(("127.0.0.1", LPORT), Handler)
server.serve_forever()
