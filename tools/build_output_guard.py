"""GitHub Actions shell for build steps. Inspect output before releasing it."""

import base64
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
from urllib.parse import quote


MAX_OUTPUT = 32 * 1024 * 1024
COMMAND_FILES = ("GITHUB_OUTPUT", "GITHUB_ENV", "GITHUB_STEP_SUMMARY", "GITHUB_PATH", "GITHUB_STATE")
CANARY = "KEYMELIER_BUILD_CANARY"
SECRET_NAME = re.compile(
    r"(?:^|_)(?:PASSWORD|PASSWD|PASSPHRASE|PRIVATE_KEY|SIGNING_KEY|API_KEY|SECRET_ACCESS_KEY|TOKEN|SECRET|P12)$",
    re.I)
LABEL = rb"(?:passwords?|passwd|passphrase|(?:client[_-]?)?secret|api[_-]?key|(?:(?:access|refresh)[_-]?)?token)"
# Bounded expressions let us inspect incrementally even with no line terminator.
CREDENTIAL = re.compile(
    rb"-----BEGIN (?:[A-Z0-9 ]{1,24} )?PRIVATE KEY-----"
    rb"|(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20}"
    rb"|[cbdefghijklnrtuv]{44}"  # Yubico OTP (ModHex)
    rb"""|authorization["']?[ \t]{0,32}:[ \t]{0,32}["']?(?:basic|bearer)[ \t]{1,32}\S"""
    rb"|(?<![a-z0-9])" + LABEL + rb"""["']?[ \t]{0,32}[:=][ \t]{0,32}["']?[^"'\s]"""
    rb"|--" + LABEL + rb"[ \t]{1,32}\S", re.I)
MASK = b"::add-mask::"


class Blocked(Exception):
    pass


class Inspector:
    def __init__(self, env):
        self.patterns = set()
        self.overlap = 256
        self.tail = b""
        self.sensitive = False
        for name, value in env.items():
            if value and (SECRET_NAME.search(name) or name in {"APPLE_ID", "CERTUM_USERNAME"}):
                self.sensitive = True
                self.protect(value)
        self.protect(env[CANARY])

    def protect(self, value):
        pieces = {value, *(line.strip() for line in value.splitlines() if line.strip())}
        for piece in pieces:
            raw = piece.encode("utf-8")
            variants = (raw, piece.encode("utf-16-le"), quote(piece, safe="").encode(),
                        json.dumps(piece)[1:-1].encode(), base64.b64encode(raw).rstrip(b"="),
                        base64.urlsafe_b64encode(raw).rstrip(b"="))
            self.patterns.update(variants)
            self.overlap = max(self.overlap, *(len(v) for v in variants))

    def feed(self, data):
        window = self.tail + data
        if CREDENTIAL.search(window.replace(b"\x00", b"")) or any(p in window for p in self.patterns):
            raise Blocked
        self.tail = window[-self.overlap:]


class CertumOutput:
    """Consume the pinned login helper's mask registrations privately, including fresh OTPs."""

    def __init__(self, inspector, env):
        self.inspector = inspector
        self.expected = {env["CERTUM_USERNAME"].encode(), env["CERTUM_TOTP_SECRET"].encode()}
        self.pending = b""
        self.at_start = True

    def feed(self, data):
        for part in data.splitlines(keepends=True):
            line = self.pending + part
            self.pending = b""
            done = line.endswith((b"\n", b"\r"))
            if self.at_start and (line.startswith(MASK) or MASK.startswith(line)):
                if len(line) > 4096:
                    raise Blocked
                if not done:
                    self.pending = line
                    continue
                value = line[len(MASK):].rstrip(b"\r\n")
                if value not in self.expected:
                    if not re.fullmatch(rb"[0-9]{6}", value):
                        raise Blocked
                    self.inspector.protect(value.decode("ascii"))
            else:
                self.inspector.feed(line)
            self.at_start = done


def shell_command(shell, script, directory):
    if shell == "default":
        shell = "pwsh" if os.name == "nt" else "bash-default"
    if shell in ("bash", "bash-default"):
        bash = "bash"
        if os.name == "nt":
            bash = str(Path(os.environ["ProgramFiles"]) / "Git" / "bin" / "bash.exe")
        options = ["--noprofile", "--norc", "-o", "pipefail"] if shell == "bash" else []
        return [bash, *options, "-e", script.as_posix()]
    if shell in ("pwsh", "powershell"):
        # The Actions runner creates a .py file for this custom shell. Restore
        # the .ps1 extension and the runner's PowerShell error/exit semantics.
        ps = directory / "step.ps1"
        ps.write_text("$ErrorActionPreference = 'Stop'\n" + script.read_text(encoding="utf-8-sig")
                      + "\nif (Test-Path -LiteralPath variable:\\LASTEXITCODE) { exit $LASTEXITCODE }\n",
                      encoding="utf-8-sig")
        return [shell, "-NoProfile", "-NonInteractive", "-File", str(ps)]
    raise Blocked


def stop_tree(process):
    if os.name == "nt":
        command = Path(os.environ["SystemRoot"]) / "System32" / "taskkill.exe"
        try:
            subprocess.run([str(command), "/pid", str(process.pid), "/t", "/f"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        finally:
            if process.poll() is None:
                process.kill()
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            # macOS can return EPERM when only the already-exited
            # process group leader awaits reaping.
            if process.poll() is None:
                raise
    process.wait(timeout=5)


def collect(command, env, inspector):
    certum = env.get("KEYMELIER_CERTUM_LOGIN") == "true"
    scanner = CertumOutput(inspector, env) if certum else inspector
    output = bytearray()
    total = 0
    process = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, bufsize=0, start_new_session=os.name != "nt")
    try:
        with process.stdout:
            while data := process.stdout.read(16384):
                total += len(data)
                if total > MAX_OUTPUT:
                    raise Blocked
                scanner.feed(data)
                if not inspector.sensitive and not certum:
                    output.extend(data)
        if certum and scanner.pending:
            raise Blocked
        return process.wait(), output
    except BaseException:
        stop_tree(process)
        raise


def validate_commands(staged, inspector):
    pending = {}
    for destination, source in staged.items():
        info = source.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_OUTPUT:
            raise Blocked
        with source.open("rb") as f:
            content = f.read(MAX_OUTPUT + 1)
        if len(content) > MAX_OUTPUT or (inspector.sensitive and content):
            raise Blocked
        inspector.tail = b""
        inspector.feed(content)
        if content:
            pending[destination] = content
    return pending


def inspect_diagnostics(pattern, inspector):
    """Inspect the attachments while the producing step's values are still available."""
    # Windows runner temp directories can use an 8.3 alias for the workspace.
    root = Path.cwd().resolve(strict=True)
    target = root / pattern
    if not target.is_relative_to(root) or target.parent.resolve() != target.parent:
        raise Blocked
    try:
        items = [p for p in target.parent.iterdir() if p.match(target.name)]
    except FileNotFoundError:
        return  # The test may not have created its diagnostic directory yet.
    budget = MAX_OUTPUT
    while items:
        path = items.pop()
        inspector.tail = b""
        inspector.feed(path.relative_to(root).as_posix().encode())
        mode = path.lstat().st_mode
        if path.resolve(strict=True) != path:
            raise Blocked
        if stat.S_ISDIR(mode):
            items.extend(path.iterdir())
        elif stat.S_ISREG(mode):
            inspector.tail = b""
            with path.open("rb") as f:
                while data := f.read(65536):
                    budget -= len(data)
                    if budget < 0:
                        raise Blocked
                    inspector.feed(data)
        else:
            raise Blocked


def run(shell, script):
    env = os.environ.copy()
    env[CANARY] = secrets.token_hex(24)
    if "MACOS_CERTIFICATE_PASSWORD" in env:
        env["KEYMELIER_KEYCHAIN_PASSWORD"] = secrets.token_hex(32)
    inspector = Inspector(env)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        staged = {}
        for key in COMMAND_FILES:
            if env.get(key):
                private = directory / key
                private.touch(mode=0o600)
                staged[Path(env[key])] = private
                env[key] = str(private)
        code, output = collect(shell_command(shell, script, directory), env, inspector)
        if pattern := env.get("KEYMELIER_DIAGNOSTICS"):
            inspect_diagnostics(pattern, inspector)
        pending = validate_commands(staged, inspector)
        for destination, content in pending.items():
            with destination.open("ab") as f:
                f.write(content)
    if inspector.sensitive:
        print("Protected step completed." if code == 0 else "Protected step failed. Output withheld.")
    else:
        sys.stdout.buffer.write(output)
    return code if 0 <= code <= 255 else 1


def main():
    try:
        if len(sys.argv) not in (2, 3):
            raise Blocked
        shell = sys.argv[1] if len(sys.argv) == 3 else "default"
        return run(shell, Path(sys.argv[-1]))
    except (Exception, KeyboardInterrupt) as exc:
        # Any exception can contain data from a protected tool. Never
        # interpolate its message or traceback.
        try:
            if os.environ.get("GITHUB_ENV"):
                with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as f:
                    f.write("KEYMELIER_OUTPUT_BLOCKED=true\n")
        except OSError:
            pass
        if isinstance(exc, Blocked):
            print("::error::Build output blocked. Stopped the step and discarded its output.")
        else:
            print("::error::Build output inspection failed. Output withheld.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
