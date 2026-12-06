"""Use only fixture data, a new keychain and a disposable GitHub runner."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import time

assert os.environ["RUNNER_ENVIRONMENT"] == "github-hosted"
assert os.environ["GITHUB_ACTIONS"] == "true"
src = Path(__file__).resolve().parent
spec = json.loads((src/"inputs.json").read_text())
fixture = src.parent/"fixtures/compat/v1.8.8"
desktop = src/"desktop"
temp = Path(tempfile.mkdtemp(prefix="km-upgrade.",dir=os.environ["RUNNER_TEMP"]))
home = temp/"home"
profile = home/"keymelier"
profile.mkdir(parents=True)
installed = temp/"Applications/KeyMelier.app"
installed.parent.mkdir()
store = temp/"fixture.keychain-db"
env = {**os.environ, "HOME": str(home), "CFFIXED_USER_HOME": str(home)}
for name in ("settings.json","history.json"):
    shutil.copyfile(fixture/name,profile/name)
encrypted = profile/"history.encrypted"
legacy = profile/"history.json"
expected = json.loads((fixture/"settings.json").read_bytes())
null = subprocess.DEVNULL
req = '=anchor apple generic and certificate leaf[subject.OU] = "ZBLGQ3A56F"'


def run(*cmd, **options):
    subprocess.run(cmd, check=True, timeout=30, stdout=null, **options)


def security(*args, **options):
    run("/usr/bin/security", *args, **options)


def stores(action, **options):
    out = subprocess.check_output(["/usr/bin/security",action,"-d","user"], **options)
    return shlex.split(out.decode())


def install(stage):
    dmg = Path(stage)/"KeyMelier-macOS.dmg"
    assert hashlib.sha256(dmg.read_bytes()).hexdigest() == spec[stage]["image"]
    run("codesign","--verify","--strict","-R",req,dmg)
    run("xcrun","stapler","validate",dmg)
    run("spctl","--assess","--type","open","--context","context:primary-signature",dmg)
    mount = temp/"volume"
    mount.mkdir(exist_ok=True)
    run("hdiutil","attach","-readonly","-nobrowse","-mountpoint",mount,dmg)
    try:
        if installed.exists():
            assert stage == "candidate"
            installed.rename(temp/"previous.app")
        run("ditto",mount/"KeyMelier.app",installed)
    finally:
        run("hdiutil","detach",mount)
    run("codesign","--verify","--deep","--strict","-R",req,installed)
    run("xcrun","stapler","validate",installed)
    run("spctl","--assess","--type","execute",installed)
    data = json.loads((installed/"Contents/Resources/data/build.json").read_text())
    assert data["commit"] == spec[stage]["commit"] and data["signed"] and data["notarized"]
    print("Installed", spec[stage]["tag"], data["commit"])


def observe(stage,legacy_present):
    print("Launching",stage)
    p=subprocess.Popen([installed/"Contents/MacOS/KeyMelier"],env=env,cwd=home,stdout=null)
    ui=None
    observed=0
    try:
        until = time.monotonic()+45
        while time.monotonic()<until:
            time.sleep(1)
            assert p.poll() is None,p.returncode
            r=subprocess.run([desktop,"observe",str(p.pid)],capture_output=True,text=True,timeout=12)
            if r.returncode==3:
                continue
            assert r.returncode==0
            ui = list(map(int,r.stdout.split()))
            observed |= ui[2]|ui[3]
            assert observed&16==0,"credential store warning"
            if observed&1:
                break
            if not ui[0] and not ui[1]:
                break
        print("Desktop permissions and observed labels",ui)
        assert observed&1,"No fixture label observed"
        run(desktop,"close",str(p.pid))
        assert p.wait(timeout=15)==0
        assert encrypted.stat().st_size>1000
        if legacy_present:
            assert legacy.read_bytes()==(fixture/"history.json").read_bytes()
        else:
            assert not legacy.exists()
        settings=json.loads((profile/"settings.json").read_bytes())
        for k,v in expected.items():
            assert settings[k]==v,k
        security("find-generic-password","-s","KeyMelier","-a","history-encryption-v1",store)
        print("Verified settings, sync identity and presence of synthetic history item in the test keychain")
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()


(home/"Library/Preferences").mkdir(parents=True)
(home/"Library/Keychains").mkdir()
previous = stores("list-keychains")
default, = stores("default-keychain")
run(desktop,"init",str(store),env=env)
try:
    security("list-keychains","-d","user","-s",store,env=env)
    security("default-keychain","-d","user","-s",store,env=env)
    for choice in ("list-keychains","default-keychain"):
        path, = stores(choice,env=env)
        assert Path(path).samefile(store)
    install("stable")
    observe("baseline",True)
    saved = encrypted.read_bytes()
    backup = temp/"fixture-legacy.json"
    legacy.rename(backup)
    install("candidate")
    observe("encrypted profile only",False)
    assert encrypted.read_bytes()==saved
    backup.rename(legacy)
    observe("restart",True)
    assert encrypted.read_bytes()==saved
    print("Encrypted history unchanged after upgrade and restart")
finally:
    security("default-keychain","-d","user","-s",default)
    security("list-keychains","-d","user","-s",*previous)
    security("delete-keychain",store,env=env)
