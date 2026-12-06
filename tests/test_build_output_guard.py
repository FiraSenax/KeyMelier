"""Exercise the real CI shell with disposable child processes and synthetic data."""

import base64
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import quote

import yaml

from tools import build_output_guard as guard


ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / "tools/build_output_guard.py"
PREFIX = b"quarantined-prefix"


class GuardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="guard test ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.value = secrets.token_hex(20) + "/+"
        self.env = {key: value for key, value in os.environ.items()
                    if key.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "PROGRAMFILES",
                                       "COMSPEC", "PATHEXT", "TMP", "TEMP", "LOCALAPPDATA",
                                       "USERPROFILE", "APPDATA"}}
        self.env.update(PROBE_PYTHON=sys.executable, PROBE=str(self.root / "probe.py"))
        for key in guard.COMMAND_FILES:
            self.env[key] = str(self.root / key)
            Path(self.env[key]).touch()

    def step(self, code, *, shell="default", **env):
        Path(self.env["PROBE"]).write_text("import os, sys, time\n" + code, encoding="utf-8")
        ps = shell in ("powershell", "pwsh") or (os.name == "nt" and shell == "default")
        script = self.root / "shell.py"
        script.write_text('& $env:PROBE_PYTHON -I -S $env:PROBE\n' if ps
                          else '"$PROBE_PYTHON" -I -S "$PROBE"\n', encoding="utf-8")
        return subprocess.run([sys.executable, "-I", "-S", str(WRAPPER), shell, str(script)],
                              cwd=self.root, env={**self.env, **env}, capture_output=True, timeout=12)

    def assert_blocked(self, result):
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.strip(), b"::error::Build output blocked. Stopped the step and discarded its output.")
        self.assertFalse(result.stderr)
        self.assertIn("KEYMELIER_OUTPUT_BLOCKED=true", Path(self.env["GITHUB_ENV"]).read_text())

    def test_two_writes_without_newline_abort_a_running_process(self):
        # The child would block until the test times out if detection waited for EOF.
        for fd in (1, 2):
            with self.subTest(fd=fd):
                result = self.step(f"""
v = os.environ['FIXTURE_PASSWORD'].encode()
os.write({fd}, {PREFIX!r} + v[:9])
time.sleep(0.1)
os.write({fd}, v[9:])
time.sleep(30)
""", FIXTURE_PASSWORD=self.value)
                self.assert_blocked(result)

    def test_stops_descendant(self):
        child = self.root / "descendant.py"
        child.write_text("from pathlib import Path\nimport time\n"
                         "Path('ready').touch()\ntime.sleep(2)\nPath('continued').touch()\n")
        self.assert_blocked(self.step("""
import subprocess
child = subprocess.Popen([sys.executable, '-I', 'descendant.py'])
while not os.path.exists('ready'):
    time.sleep(0.01)
print(os.environ['KEYMELIER_BUILD_CANARY'], flush=True)
child.wait()
"""))
        time.sleep(2.1)
        self.assertFalse((self.root / "continued").exists())

    def test_environment_marker_and_generated_keychain_password(self):
        self.assert_blocked(self.step("print(dict(os.environ))"))
        self.assert_blocked(self.step("print(os.environ['KEYMELIER_KEYCHAIN_PASSWORD'])",
                                      MACOS_CERTIFICATE_PASSWORD=self.value))

    def test_credential_shapes_and_multiline_material_across_chunks(self):
        env = {guard.CANARY: self.value, 'FIXTURE_PRIVATE_KEY': 'first-line\nsecond-line'}
        raw = self.value.encode()
        for data in (raw, self.value.encode('utf-16-le'), quote(self.value, safe='').encode(),
                     base64.b64encode(raw), b'second-line', b'password=' + b'example',
                     b'"passphrase": "example"', b'--password example', b'token: example',
                     b'Authorization: Bearer example', b'-----BEGIN ' + b'PRIVATE KEY-----',
                     b'"Authorization": "Basic example"', b'ghs_' + b'x' * 20, b'github_pat_' + b'x' * 20,
                     (b'cbdefghijklnrtuv' * 3)[:44]):
            inspector = guard.Inspector(env)
            with self.assertRaises(guard.Blocked):
                for b in data:
                    inspector.feed(bytes([b]))

    def test_clean_logs_and_failures_keep_their_exit_status(self):
        for shell in {"default", "bash"}:
            result = self.step("print('normal output'); sys.exit(7)", shell=shell)
            self.assertEqual(result.returncode, 7)
            self.assertIn(b"normal output", result.stdout)
        for exit_code in (0, 8):
            result = self.step(f"print('private diagnostics'); sys.exit({exit_code})", FIXTURE_PASSWORD=self.value)
            self.assertEqual(result.returncode, exit_code)
            self.assertNotIn(b"private diagnostics", result.stdout + result.stderr)

    def test_runner_files_are_validated_together(self):
        for key in guard.COMMAND_FILES:
            with self.subTest(key=key):
                result = self.step(f"""
from pathlib import Path
Path(os.environ['GITHUB_OUTPUT']).write_text('signed=true')
Path(os.environ['{key}']).write_text(os.environ['KEYMELIER_BUILD_CANARY'])
print({PREFIX!r})
""")
                self.assert_blocked(result)
                self.assertFalse(Path(self.env['GITHUB_OUTPUT']).read_bytes())
        code = "with open(os.environ['GITHUB_OUTPUT'], 'w') as f: f.write('signed=true')"
        self.assert_blocked(self.step(code, FIXTURE_PASSWORD=self.value))
        self.assertEqual(self.step(code).returncode, 0)
        self.assertEqual(Path(self.env['GITHUB_OUTPUT']).read_text(), 'signed=true')

    def test_diagnostic_files_are_checked_before_releasing_logs_or_outputs(self):
        env = dict(KEYMELIER_DIAGNOSTICS="build/msix-smoke-*")
        log = """
from pathlib import Path
folder = Path('build/msix-smoke-1/sub')
folder.mkdir(parents=True, exist_ok=True)
path = folder / 'app-output.log'
"""
        clean = log + "path.write_text('application started')"
        self.assertEqual(self.step(clean, **env).returncode, 0)
        for code in (0, 8):
            result = self.step(log + f"""
path.write_bytes(b'-' * 65530 + os.environ['KEYMELIER_BUILD_CANARY'].encode())
Path(os.environ['GITHUB_OUTPUT']).write_text('signed=true')
print({PREFIX!r})
sys.exit({code})
""", **env)
            self.assert_blocked(result)
            self.assertFalse(Path(self.env['GITHUB_OUTPUT']).read_bytes())
        result = self.step(clean + "\n(folder / os.environ['KEYMELIER_BUILD_CANARY']).touch()", **env)
        self.assert_blocked(result)

    @unittest.skipIf(os.name == "nt", "symlink creation may require an administrator")
    def test_diagnostics_reject_symlinks(self):
        (self.root / "logs").symlink_to(self.root, target_is_directory=True)
        self.assert_blocked(self.step("pass", KEYMELIER_DIAGNOSTICS="logs"))
        self.assert_blocked(self.step("pass", KEYMELIER_DIAGNOSTICS="logs/*"))

    def test_certum_mask_protocol_never_releases_registered_values(self):
        env = dict(CERTUM_USERNAME="fixture-user", CERTUM_TOTP_SECRET=self.value, KEYMELIER_CERTUM_LOGIN="true")
        registration = """
for name in ('CERTUM_USERNAME', 'CERTUM_TOTP_SECRET'):
    print('::add-mask::' + os.environ[name])
print('::add-mask::' + '003298')
"""
        result = self.step(registration, **env)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), b"Protected step completed.")
        self.assert_blocked(self.step(registration + "\nprint('003298')", **env))
        self.assert_blocked(self.step("print('::add-mask::unrecognized')", **env))
        self.assert_blocked(self.step("print('::add-mask::' + os.environ['FIXTURE_PASSWORD'])",
                                      FIXTURE_PASSWORD=self.value))

    def test_output_limit_fails_closed(self):
        env = {**self.env, guard.CANARY: self.value}
        with patch.object(guard, 'MAX_OUTPUT', 32), self.assertRaises(guard.Blocked):
            guard.collect([sys.executable, "-I", "-c", "print(' ' * 33)"], env, guard.Inspector(env))


class BuildWorkflowTests(unittest.TestCase):
    def test_build_shell_and_artifact_failure_paths(self):
        base = ROOT / ".github"
        paths = [base / "workflows" / name for name in (
            "build.yml", "msix-test.yml", "signing-check.yml", "windows-signing-test.yml")]
        paths += [base / "actions" / name / "action.yml" for name in ("sign-update", "certum-connect", "prepare-release")]
        for path in paths:
            config = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job in config.get("jobs", {"composite": config.get("runs")}).values():
                defaults = job.get("defaults", config.get("defaults", {})).get("run", {})
                for step in job["steps"]:
                    with self.subTest(file=path.name, step=step.get("name", step.get("uses", ""))):
                        condition = step.get("if", "")
                        if "run" in step:
                            self.assertNotIn("secrets.", step["run"])
                            self.assertNotIn("github.token", step["run"])
                            cleanup = "disconnect-simplysign.ps1" in step["run"] or "security delete-keychain" in step["run"]
                            if cleanup:
                                self.assertIn("always()", condition)
                                self.assertNotIn("secrets.", str(step))
                            else:
                                self.assertIn("tools/build_output_guard.py", step.get("shell", defaults.get("shell", "")))
                                self.assertNotIn("continue-on-error", step)
                        if "upload-artifact" in step.get("uses", "") and ("always()" in condition or "failure()" in condition):
                            self.assertIn("env.KEYMELIER_OUTPUT_BLOCKED != 'true'", condition)
                            diagnostic = job["env"]["KEYMELIER_DIAGNOSTICS"]
                            for path_entry in step["with"]["path"].splitlines():
                                if path_entry == "artifacts" or path_entry.startswith("dist/"):
                                    continue
                                self.assertTrue(Path(path_entry).match(diagnostic), path_entry)

    def test_blocked_build_stops_rehearsal_and_publication(self):
        jobs = yaml.safe_load((ROOT / ".github/workflows/build.yml").read_text())["jobs"]
        rehearsal = jobs["release-rehearsal"]
        self.assertIn("!contains(needs.*.outputs.blocked, 'true')", rehearsal["if"])
        for name in rehearsal["needs"]:
            self.assertIn("env.KEYMELIER_OUTPUT_BLOCKED", jobs[name]["outputs"]["blocked"])
        self.assertIn("release-rehearsal", jobs["release-candidate"]["needs"])
        for name in ("release", "release-candidate"):
            self.assertNotIn("always()", jobs[name]["if"])
