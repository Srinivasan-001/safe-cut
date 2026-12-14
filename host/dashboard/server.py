"""SAFE-CUT live dashboard - host side (Python 3 standard library only).

Polls the QNX target over one persistent ssh session (about 4 times a second)
for guard telemetry (`sc_tel dump`) and the response manager's audited log,
and serves a single page at http://127.0.0.1:8765/.

    python host/dashboard/server.py --target stage1     # original VM, ~/safecut
    python host/dashboard/server.py --target secpol      # secpol image, /data/safecut
    python host/dashboard/server.py --host <target-ip> --dir /data/safecut \
        --known-hosts <file>

Read-only except the scenario buttons, which run a FIXED list of commands
(start_all.sh / stop_all.sh with preset arguments). The server listens on
127.0.0.1 only, accepts POST only with the X-SafeCut header from a local Host,
and never passes request text to a shell.
"""
import argparse
import json
import os
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PORT = 8765
# Defaults for the two VMs used during development. The known-hosts files are
# the ones mkqnximage creates in each target project; override with --host,
# --dir, --known-hosts or the SAFECUT_TARGETS_DIR environment variable.
_TD = os.environ.get("SAFECUT_TARGETS_DIR", os.path.expanduser("~/qnxprojects/targets"))
TARGETS = {
    "stage1": ("192.168.142.128", "~/safecut",
               os.path.join(_TD, "vmware-qnx800-x86_64", "local", "ssh-ident")),
    "secpol": ("192.168.142.136", "/data/safecut",
               os.path.join(_TD, "vmware-qnx800-x86_64-secpol", "local", "ssh-ident")),
}
# Fixed scenario commands: the only things the page can make the target run.
SCENARIOS = {
    "normal": "./start_all.sh",
    "telematics": "TCU_ARGS=-a CRASH_AFTER=15 ./start_all.sh",
    "helper": "TCU_ARGS=-e ./start_all.sh",
    "aeb": "AEB_ARGS=-a CRASH_AFTER=22 ./start_all.sh",
    "stop": None,
}
REMOTE_LOOP = (
    "cd {dir} || exit 1; while :; do "
    "echo @@TEL; ./sc_tel dump 2>/dev/null; echo @@PIDS; ls /proc 2>/dev/null; "
    "echo @@RESP; tail -n 80 logs/sc_resp_mgr.log 2>/dev/null; "
    "echo @@FLAGS; "
    "echo ecall=$(grep -c 'eCall DELIVERED' logs/sc_ecall.log 2>/dev/null); "
    "echo mrm=$(grep -c 'MRM ENGAGED' logs/sc_brake_rm.log 2>/dev/null); "
    "echo standstill=$(grep -c 'standstill' logs/sc_sensor_sim.log 2>/dev/null); "
    "echo helper=$(grep -c 'helper pid' logs/sc_tcu_app.log 2>/dev/null); "
    "echo @@END; sleep 0.25; done"
)


class Poller:
    def __init__(self, host, rdir, known_hosts, key):
        self.host, self.dir, self.kh, self.key = host, rdir, known_hosts, key
        self.lock = threading.Lock()
        self.cmd_lock = threading.Lock()
        self.state = {"connected": False, "error": "connecting"}
        self.updated = 0.0

    def ssh_base(self):
        # -n and stdin=DEVNULL: ssh never reads the console. When the server runs in
        # a terminal, Windows OpenSSH children that share the console's stdin can hang
        # (seen as "failed: timed out" on the scenario buttons).
        return ["ssh", "-n", "-i", self.key, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                "-o", "MACs=hmac-sha2-256", "-o", "UserKnownHostsFile=" + self.kh,
                "-o", "ServerAliveInterval=5", "qnxuser@" + self.host]

    def run_forever(self):
        while True:
            try:
                self._session()
            except Exception as e:                        # keep the page alive
                self._set({"connected": False, "error": str(e)})
            time.sleep(2)

    def _session(self):
        p = subprocess.Popen(self.ssh_base() + [REMOTE_LOOP.format(dir=self.dir)],
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL,
                             text=True, encoding="utf-8", errors="replace")
        block, section = {"TEL": [], "PIDS": [], "RESP": [], "FLAGS": []}, None
        for line in p.stdout:
            line = line.rstrip("\r\n")
            if line == "@@END":
                self._set(self._parse(block))
                block, section = {"TEL": [], "PIDS": [], "RESP": [], "FLAGS": []}, None
            elif line.startswith("@@"):
                section = line[2:]
            elif section in block:
                block[section].append(line)
        p.wait()
        self._set({"connected": False, "error": "ssh session ended (code %s)" % p.returncode})

    @staticmethod
    def _parse(block):
        tel, cur = {}, None
        pids = set(x.strip() for x in block["PIDS"])   # telemetry shm outlives its server
        for ln in block["TEL"]:
            if not ln.startswith(" ") and "(pid" in ln:
                name = ln.split()[0]
                pid = ln.split("(pid", 1)[1].split(")")[0].strip()
                kv = dict(x.split("=", 1) for x in ln.split() if "=" in x)
                cur = tel[name] = {"pid": pid, "alive": pid in pids,
                                   "version": int(kv.get("table_version", 0)),
                                   "calls": int(kv.get("guard_calls", 0)), "flows": []}
            elif cur is not None and ln.strip():
                parts = ln.split()
                kv = dict(x.split("=", 1) for x in parts if "=" in x)
                cur["flows"].append({"client": parts[0], "msg": parts[1],
                                     "acc": int(kv.get("accepted", 0)),
                                     "den": int(kv.get("denied", 0)),
                                     "und": int(kv.get("undeclared", 0))})
        flags = {}
        for ln in block["FLAGS"]:
            if "=" in ln:
                k, v = ln.split("=", 1)
                flags[k] = int(v) if v.strip().isdigit() else 0
        resp = [ln for ln in block["RESP"] if ln.strip()]
        tel = {k: v for k, v in tel.items() if v["alive"]}
        return {"connected": True, "tel": tel, "resp": resp, "flags": flags}

    def _set(self, st):
        with self.lock:
            self.state = st
            self.updated = time.time()

    def snapshot(self):
        with self.lock:
            st = dict(self.state)
            st["age_ms"] = int((time.time() - self.updated) * 1000)
            st["target"] = "%s:%s" % (self.host, self.dir)
            return st

    def run_scenario(self, name):
        cmd = SCENARIOS[name]
        script = "cd %s && ./stop_all.sh >/dev/null 2>&1; sleep 1" % self.dir
        if cmd:
            script += "; " + cmd
        with self.cmd_lock:
            r = subprocess.run(self.ssh_base() + [script], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=60)
        out = "\n".join(l for l in (r.stdout + r.stderr).splitlines()
                        if "post-quantum" not in l and "pq.html" not in l
                        and "upgraded" not in l and "store now" not in l)
        return r.returncode, out.strip()


def make_handler(poller, topo_json):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _local(self):
            host = (self.headers.get("Host") or "").split(":")[0]
            return host in ("127.0.0.1", "localhost")

        def do_GET(self):
            if not self._local():
                return self._send(403, b"forbidden", "text/plain")
            if self.path == "/":
                return self._send(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
            if self.path == "/api/state":
                return self._send(200, json.dumps(poller.snapshot()).encode(), "application/json")
            if self.path == "/api/topology":
                return self._send(200, topo_json, "application/json")
            self._send(404, b"not found", "text/plain")

        def do_POST(self):
            # Custom header + local Host: a cross-site page cannot trigger it.
            if not self._local() or self.headers.get("X-SafeCut") != "1":
                return self._send(403, b"forbidden", "text/plain")
            name = self.path.rsplit("/", 1)[-1]
            if not self.path.startswith("/api/run/") or name not in SCENARIOS:
                return self._send(404, b"unknown scenario", "text/plain")
            try:
                code, out = poller.run_scenario(name)
            except subprocess.TimeoutExpired:
                code, out = -1, "timed out after 60 s (ssh to %s)" % poller.host
            self._send(200, json.dumps({"code": code, "out": out[-2000:]}).encode(),
                       "application/json")

    return H


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--target", choices=sorted(TARGETS), default="stage1")
    ap.add_argument("--host")
    ap.add_argument("--dir")
    ap.add_argument("--known-hosts")
    ap.add_argument("--key", default=os.path.expanduser("~/.ssh/safecut_qnx"))
    ap.add_argument("--port", type=int, default=PORT)
    a = ap.parse_args()
    host, rdir, kh = TARGETS[a.target]
    poller = Poller(a.host or host, a.dir or rdir, a.known_hosts or kh, a.key)
    threading.Thread(target=poller.run_forever, daemon=True).start()
    topo = (ROOT / "config" / "topology.json").read_bytes()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(poller, topo))
    print("SAFE-CUT dashboard: http://127.0.0.1:%d/  (target %s:%s)" % (a.port, poller.host, poller.dir))
    srv.serve_forever()


if __name__ == "__main__":
    main()
