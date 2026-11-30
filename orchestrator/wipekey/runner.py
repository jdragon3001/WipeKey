"""Every external command goes through here. Destructive ones only via Runner.destructive()."""
import os
import shlex
import subprocess
import threading

from .util import iso


class SafetyError(Exception):
    pass


class Result:
    def __init__(self, cmd, rc, out, err, start, end, dry=False):
        self.cmd, self.rc, self.out, self.err = cmd, rc, out, err
        self.start, self.end, self.dry = start, end, dry

    @property
    def ok(self):
        return self.rc == 0

    @property
    def text(self):
        o = self.out if isinstance(self.out, str) else self.out.decode("utf-8", "replace")
        e = self.err if isinstance(self.err, str) else self.err.decode("utf-8", "replace")
        return o + ("\n" + e if e else "")

    def record(self, limit=4000):
        t = self.text if not isinstance(self.out, bytes) else self.err.decode("utf-8", "replace")
        return {"command": shlex.join(self.cmd), "start": self.start, "end": self.end,
                "exit_code": self.rc, "output": t[-limit:], "dry_run": self.dry}


class Log:
    def __init__(self):
        self.lock = threading.Lock()
        self.lines = []
        self.fh = None
        try:
            self.tmp = open("/tmp/wipekey-session.log", "a", buffering=1)
        except OSError:
            self.tmp = None

    def attach(self, path):
        with self.lock:
            self.fh = open(path, "a", buffering=1)
            self.fh.write("\n".join(self.lines) + "\n")
            self.fh.flush()
            os.fsync(self.fh.fileno())

    def detach(self):
        with self.lock:
            if self.fh:
                self.fh.flush()
                os.fsync(self.fh.fileno())
                self.fh.close()
                self.fh = None

    def __call__(self, msg):
        line = f"{iso()} {msg}"
        with self.lock:
            self.lines.append(line)
            for f in (self.fh, self.tmp):
                if f:
                    try:
                        f.write(line + "\n")
                    except OSError:
                        pass


class Runner:
    def __init__(self, log, dry_run=False):
        self.log = log
        self.dry_run = dry_run
        self.armed = False
        self.targets = {}

    def run(self, cmd, timeout=120, binary=False, env=None, input=None, secrets=()):
        start = iso()
        full_env = None
        if env:
            full_env = dict(os.environ)
            full_env.update(env)
        try:
            p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=full_env,
                               input=input, text=not binary)
            rc, out, err = p.returncode, p.stdout, p.stderr
        except FileNotFoundError:
            rc, out, err = 127, b"" if binary else "", f"{cmd[0]}: not found"
        except subprocess.TimeoutExpired:
            rc, out, err = 124, b"" if binary else "", f"timed out after {timeout}s"
        if binary and isinstance(err, str):
            err = err.encode()
        shown = [("*" * 8 if a in secrets else a) for a in cmd]
        r = Result(shown, rc, out, err, start, iso())
        self.log(f"run rc={rc} {shlex.join(shown)}")
        return r

    # ---- destructive path -------------------------------------------------
    def arm(self, drives):
        self.targets = {d.key: d for d in drives}
        self.armed = True
        self.log("ARMED: " + ", ".join(f"{d.model} {d.serial}" for d in drives))

    def disarm(self):
        self.armed = False
        self.targets = {}

    def check_target(self, drive, nodes):
        if not self.armed:
            raise SafetyError("not armed")
        if self.targets.get(drive.key) is not drive:
            raise SafetyError(f"{drive.name} is not in the armed target set")
        if drive.never_target:
            raise SafetyError(f"{drive.name} is protected: {drive.never_target}")
        if len(nodes) != 1:
            raise SafetyError(f"destructive call must name exactly one device, got {nodes}")
        problem = drive.recheck()
        if problem:
            raise SafetyError(f"{drive.name} identity check failed: {problem}")
        allowed = drive.allowed_nodes()
        for n in nodes:
            if n not in allowed and os.path.realpath(n) not in allowed:
                raise SafetyError(f"{n} does not belong to {drive.name}")

    def destructive(self, drive, cmd, timeout=None, env=None, secrets=()):
        nodes = [a for a in cmd if a.startswith("/dev/")]
        self.check_target(drive, nodes)
        shown = [("*" * 8 if a in secrets else a) for a in cmd]
        if self.dry_run:
            self.log(f"DRY-RUN would run: {shlex.join(shown)}")
            now = iso()
            return Result(shown, 0, "", "", now, now, dry=True)
        self.log(f"DESTRUCTIVE {drive.name}: {shlex.join(shown)}")
        return self.run(cmd, timeout=timeout, env=env, secrets=secrets)

    def open_for_write(self, drive, node):
        self.check_target(drive, [node])
        if self.dry_run:
            return None
        return os.open(node, os.O_RDWR)
