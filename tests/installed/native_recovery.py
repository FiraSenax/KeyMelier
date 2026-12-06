"""Use a new fixture in a clean hosted Windows account with no history item."""
from cryptography.fernet import Fernet
from pathlib import Path
import os
import subprocess
import sys

assert os.environ['RUNNER_ENVIRONMENT']=='github-hosted' and os.environ['GITHUB_ACTIONS']=='true'
assert sys.platform=='win32'
assert 'PYTHON_KEYRING_BACKEND' not in os.environ
temp=Path(os.environ['RUNNER_TEMP']).resolve()
app=Path(sys.argv[1]).resolve()
profile=Path.home().resolve()/'keymelier'
assert app.is_relative_to(temp) and app.name=='KeyMelier.exe'
assert profile.is_relative_to(temp)
root=Path(__file__).resolve().parents[2]
fixture=root/'tests/fixtures/compat/v1.8.8'
sys.path.insert(0,str(root))
from keymelier_core.storage import _native_keyring, secret_set
assert type(_native_keyring()).__module__ == 'keyring.backends.Windows'


def absent():
    assert _native_keyring().get_password('KeyMelier','history-encryption-v1') is None, 'Unexpected native fixture item'


def observe(stage):
    assert stage in ('missing','restored','restart')
    args=['powershell','-NoProfile','-Command',f'. ./tests/installed/window.ps1; $exe = $env:APP_TEST; Check-App {stage}']
    subprocess.run(args,env=dict(os.environ,APP_TEST=str(app)),check=True,timeout=110)


absent()
# The fixture key starts in memory alone. Its first persistent copy is in
# the disposable account's Windows Credential Manager during restoration.
key=Fernet.generate_key()
raw = (fixture/'history.json').read_bytes()
assert (profile/'history.json').read_bytes()==raw
encrypted=profile/'history.encrypted'
with encrypted.open('xb') as f:
    f.write(Fernet(key).encrypt(raw))
saved={profile/name:(profile/name).read_bytes() for name in ('history.encrypted','history.json','settings.json')}
observe('missing')
absent()
assert all(p.read_bytes()==b for p,b in saved.items())
print('Original three files unchanged, no replacement key created while native history item missing')
secret_set('history-encryption-v1',key.decode('ascii'))
observe('restored')
observe('restart')
assert all(p.read_bytes()==b for p,b in saved.items())
print('Recovered fixture from the same encrypted file with Windows Credential Manager')
