"""Manual getInfo probe for a single YubiKey PQC Beta. See HARDWARE_TESTS.md."""
import argparse
import os
import plistlib
import subprocess
import sys
import time
from pathlib import Path

USB_ID = (0x1050, 0x0407)
AAGUID = bytes.fromhex("2165deefe5a84efa9fe7fea9ddb2d227")
ALGORITHMS = {-7, -8, -35, -48, -49, -50}


class ProbeError(Exception):
    pass


def client_count():
    result = subprocess.run(
        ["/usr/sbin/ioreg", "-a", "-r", "-c", "IOHIDLibUserClient", "-l"],
        capture_output=True, check=True, timeout=10,
    )
    prefix = f"pid {os.getpid()},"
    return sum(item.get("IOUserClientCreator", "").startswith(prefix)
               for item in plistlib.loads(result.stdout))


def run(cycles):
    from fido2.ctap2 import Ctap2
    from fido2.hid import list_descriptors
    from keymelier_core.scanner import _hid_device

    if cycles < 1:
        raise ProbeError("The cycle count must be positive.")
    path = None
    baseline = client_count()
    print(f"Clients before opening the device = {baseline}", flush=True)
    for i in range(1, cycles + 1):
        matches = [d for d in list_descriptors() if (d.vid, d.pid) == USB_ID]
        if len(matches) != 1:
            raise ProbeError("Connect exactly one FIDO device with USB ID 1050:0407.")
        descriptor, = matches
        if path is not None and descriptor.path != path:
            raise ProbeError("The device connection changed during the run.")
        path = descriptor.path
        with _hid_device(descriptor) as dev:
            info = Ctap2(dev).info
            if bytes(info.aaguid) != AAGUID:
                raise ProbeError("This device does not match the PQC Beta model.")
            ids = [item["alg"] for item in info.algorithms]
            if len(ids) != len(ALGORITHMS) or set(ids) != ALGORITHMS:
                raise ProbeError("Unexpected signature algorithms.")
            if i == 1 and client_count() <= baseline:
                raise ProbeError("ioreg did not report the open connection.")
        if i in (128, 512, 1024, 1536, 2048, cycles):
            time.sleep(0.2)
            remaining = client_count()
            print(f"Clients after {i} reads = {remaining}", flush=True)
            if remaining != baseline:
                raise ProbeError("Client count did not return to baseline.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cycles", type=int, default=32)
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("The probe requires macOS.")
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    try:
        from keymelier_core import scanner
        if Path(scanner.__file__).resolve() != root / "keymelier_core" / "scanner.py":
            raise ProbeError("The loaded scanner does not match the probe's source tree.")
        run(args.cycles)
    except ProbeError as e:
        print(e, file=sys.stderr)
        return 1
    except Exception as e:
        # Native errors may contain identifiers. Keep those out of test reports.
        print(f"Unable to finish the probe ({type(e).__name__}).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
