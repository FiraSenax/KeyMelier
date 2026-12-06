"""Exercise only synthetic data in an isolated hosted desktop."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time

from secretstorage import dbus_init, get_default_collection

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root))
from keymelier_core.storage import _native_keyring, history_cipher

assert os.environ['RUNNER_ENVIRONMENT'] == 'github-hosted'
home = Path.home().resolve()
assert home.is_relative_to(Path(os.environ['RUNNER_TEMP']).resolve())
for name in ('XDG_CONFIG_HOME','XDG_DATA_HOME','XDG_CACHE_HOME','XDG_RUNTIME_DIR'):
    assert Path(os.environ[name]).is_relative_to(home)
profile = home / 'keymelier'
profile.mkdir()
fixture = root / 'tests/fixtures/compat/v1.8.8'
for name in ('settings.json','history.json'):
    shutil.copyfile(fixture/name,profile/name)
program = home/'KeyMelier.AppImage'
arch = os.environ['ARCH']
inputs = json.loads((Path(__file__).parent/'inputs.json').read_text())
test_password = secrets.token_urlsafe(32).encode()
env = dict(os.environ, APPIMAGE_EXTRACT_AND_RUN='1')
null = subprocess.DEVNULL


def unlock():
    subprocess.run(['gnome-keyring-daemon','--unlock','--components=secrets'],
                   input=test_password,check=True,stdout=null,timeout=15)


def install(stage):
    shutil.copyfile(root/stage/f'KeyMelier-Linux-{arch}.AppImage',program)
    with program.open('rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest() == inputs[stage]['images'][arch]
    program.chmod(0o700)
    print('Installed', inputs[stage]['tag'], inputs[stage]['commit'], arch)


def check_files():
    assert type(_native_keyring()).__module__ == 'keyring.backends.SecretService'
    legacy = (fixture/'history.json').read_bytes()
    expected = json.loads(legacy)['keys']
    assert len(expected)==4
    encrypted = history_cipher(create=False).decrypt((profile/'history.encrypted').read_bytes())
    assert json.loads(encrypted)['keys']==expected
    assert (profile/'history.json').read_bytes()==legacy
    stored = json.loads((profile/'settings.json').read_bytes())
    for k,v in json.loads((fixture/'settings.json').read_bytes()).items():
        assert stored[k]==v,k
    print('Four encrypted entries, original fixture, settings and sync identity verified')


def window_text(window):
    raw = subprocess.check_output(['import','-window',window,'-resize','175%','png:-'],timeout=6)
    p = subprocess.run(['tesseract','stdin','stdout','-l','deu+eng','--psm','11'],
                       input=raw,stdout=subprocess.PIPE,stderr=null,timeout=10,check=True,
                       env=dict(os.environ,OMP_THREAD_LIMIT='1'))
    return ' '.join(p.stdout.decode().casefold().split())


def observe(stage,locked=False):
    assert collection.is_locked()==locked
    print('Launching', stage, 'locked', locked)
    p = subprocess.Popen([program],env=env,cwd=home,stdout=null)
    cancelled = 0
    while_until = time.monotonic()+75
    text = ''
    try:
        while time.monotonic()<while_until:
            assert p.poll() is None, p.returncode
            time.sleep(.9)
            windows = subprocess.run(['wmctrl','-lx'],capture_output=True,text=True,check=True).stdout
            prompt = next((line for line in windows.splitlines() if re.search('gcr|unlock',line,re.I)), '')
            if locked and prompt:
                subprocess.run(['xdotool','windowactivate','--sync',prompt.split()[0],'key','Escape'],check=True,timeout=4)
                cancelled+=1
                continue
            app = next((line for line in windows.splitlines() if 'keymelier' in line.casefold()), '')
            if not app:
                continue
            wid=app.split()[0]
            text=window_text(wid)
            if locked:
                assert 'everyday key' not in text
                if 'verlauf konnte nicht' not in text:
                    continue
            elif 'everyday key' not in text:
                continue
            print('Observed', 'history warning' if locked else 'fixture label', 'dismissals', cancelled)
            subprocess.run(['wmctrl','-ic',wid],check=True,timeout=5)
            assert p.wait(timeout=20)==0
            assert collection.is_locked()==locked
            if locked:
                assert cancelled>0
            else:
                check_files()
            return
        raise AssertionError(f'Window timeout during {stage} after {cancelled} dismissals. Visible words {text[:350]} Windows {windows[:150]}')
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()


wm=subprocess.Popen(['openbox'],stdout=null)
unlock()
bus=dbus_init()
collection=get_default_collection(bus)
install('stable')
observe('baseline')
install('candidate')
observe('upgrade')
observe('restart')
saved={n:(profile/n).read_bytes() for n in ('settings.json','history.json','history.encrypted')}
collection.lock()
assert collection.is_locked()
observe('locked', locked=True)
for name,value in saved.items():
    assert (profile/name).read_bytes()==value, name
print('GNOME Keyring remained locked and the three files remained byte-identical')
# Ask the same running Secret Service to unlock its collection.
call='import secretstorage as s; c=s.get_default_collection(s.dbus_init()); c.unlock(); assert not c.is_locked()'
u=subprocess.Popen([sys.executable,'-c',call])
try:
    until=time.monotonic()+20
    while u.poll() is None and time.monotonic()<until:
        time.sleep(.3)
        wins=subprocess.check_output(['wmctrl','-lx'],text=True)
        prompt=next((s for s in wins.splitlines() if 'gcr' in s.lower()),None)
        if prompt:
            subprocess.run(['xdotool','windowactivate','--sync',prompt.split()[0]],timeout=4,check=True)
            subprocess.run(['xdotool','type','--file','-'],input=test_password,timeout=4,check=True)
            subprocess.run(['xdotool','key','Return'],check=True)
            break
    assert u.wait(timeout=10)==0
finally:
    if u.poll() is None:
        u.kill()
        u.wait()
assert not collection.is_locked()
observe('recovery')
wm.terminate()
