"""Verify only files in the synthetic runner profile after installed app exits."""
import json
import os
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root))
from keymelier_core.storage import _native_keyring, history_cipher

assert os.environ["RUNNER_ENVIRONMENT"] == "github-hosted"
profile = Path.home().resolve() / "keymelier"
assert profile.is_relative_to(Path(os.environ["RUNNER_TEMP"]).resolve())
fixture = root / "tests/fixtures/compat/v1.8.8"
assert type(_native_keyring()).__module__ == 'keyring.backends.Windows'
data = history_cipher(create=False).decrypt((profile / "history.encrypted").read_bytes())
expected = (fixture / "history.json").read_bytes()
assert (profile / "history.json").read_bytes() == expected
assert json.loads(data)["keys"] == json.loads(expected)["keys"]
settings = json.loads((profile / 'settings.json').read_bytes())
for k,v in json.loads((fixture / 'settings.json').read_bytes()).items():
    assert settings[k] == v, k
print("Four encrypted entries, native Windows credential store, original fixture, settings and sync identity verified.")
