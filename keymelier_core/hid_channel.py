"""Bound repeated CHANNEL_BUSY replies during background HID discovery."""
from fido2.ctap import CtapError
from fido2.hid import CtapHidDevice

from keymelier_core.scanner import DeviceBusy


class InitialChannelDevice(CtapHidDevice):
    """Limit busy replies during initial channel allocation on macOS."""
    _discovering = False

    def __init__(self, descriptor, connection):
        self._allocating = True
        super().__init__(descriptor, connection)
        self._allocating = False

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        self._busy_replies = 0
        return super().call(cmd, data, event, on_keepalive)

    def _do_call(self, cmd, data, event, on_keepalive):
        try:
            return super()._do_call(cmd, data, event, on_keepalive)
        except CtapError as exc:
            # python-fido2 2.2.1 waits 100 ms between replies and retries
            # CHANNEL_BUSY indefinitely without a cancellation event.
            if (self._allocating or self._discovering) and exc.code == CtapError.ERR.CHANNEL_BUSY:
                self._busy_replies += 1
                if self._busy_replies >= 3:
                    raise DeviceBusy(self.descriptor.path) from exc
            raise


class DiscoveryDevice(InitialChannelDevice):
    """Only used for the scanner's read-only discovery connection."""
    _discovering = True
