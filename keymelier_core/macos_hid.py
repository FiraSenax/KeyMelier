"""Scoped IOKit resources for python-fido2 2.2.1 on macOS.

The pinned transport leaves its registry service and device reference owned
after close. Use its packet I/O (including the joined read thread) with an
explicit lifetime for those references. Revisit when upgrading python-fido2.
"""
import ctypes
import logging
from contextlib import ExitStack
from queue import Queue

from fido2.ctap import CtapError
from fido2.hid import CTAPHID, CtapHidDevice, macos

from keymelier_core.scanner import DeviceBusy

logger = logging.getLogger(__name__)


class MacDevice(CtapHidDevice):
    """Let the scanner move on if the initial channel allocation stays busy."""

    def __init__(self, descriptor, connection):
        self._init_busy = 0
        super().__init__(descriptor, connection)
        self._init_busy = None

    def _do_call(self, cmd, data, event, on_keepalive):
        try:
            return super()._do_call(cmd, data, event, on_keepalive)
        except CtapError as exc:
            # In 2.2.1 call() waits 100 ms and retries CHANNEL_BUSY without
            # a deadline. __init__ passes no cancellation event. Allow two
            # retries for a transient response, then release the connection.
            if (self._init_busy is not None and cmd == CTAPHID.INIT
                    and exc.code == CtapError.ERR.CHANNEL_BUSY):
                self._init_busy += 1
                if self._init_busy >= 3:
                    raise DeviceBusy(self.descriptor.path) from exc
            raise


def _create_device(path):
    io = macos.iokit
    match = io.IORegistryEntryIDMatching(int(path))
    if not match:
        raise OSError("Cannot create a HID device match")
    # IOServiceGetMatchingService consumes match. We own its returned service.
    service = io.IOServiceGetMatchingService(macos.K_IO_MASTER_PORT_DEFAULT, match)
    if not service:
        raise OSError("HID device no longer present")
    try:
        handle = io.IOHIDDeviceCreate(macos.K_CF_ALLOCATOR_DEFAULT, service)
        if not handle:
            raise OSError("Cannot create HID device")
        return handle
    finally:
        io.IOObjectRelease(service)


class MacConnection(macos.MacCtapHidConnection):
    """One device per scan or session, held until packet I/O has finished."""

    def __init__(self, descriptor):
        self.descriptor = descriptor
        self.read_queue = Queue()
        self.run_loop_ref = None
        size = descriptor.report_size_in
        self.in_report_buffer = (ctypes.c_uint8 * size)()
        self._cleanup = ExitStack()
        io = macos.iokit
        self.handle = handle = _create_device(descriptor.path)
        try:
            self._cleanup.callback(macos.cf.CFRelease, handle)
            status = io.IOHIDDeviceOpen(handle, 0)
            if status != macos.K_IO_RETURN_SUCCESS:
                raise OSError(f"HID device open failed ({status})")
            self._cleanup.callback(io.IOHIDDeviceClose, handle, 0)
            # IOKit identifies callback registrations by their context. The
            # inherited read loop uses self as the removal callback context.
            self._cleanup.callback(io.IOHIDDeviceRegisterRemovalCallback, handle,
                                   None, ctypes.py_object(self))
            report = (handle, self.in_report_buffer, size)
            context = ctypes.py_object(self.read_queue)
            self._cleanup.callback(io.IOHIDDeviceRegisterInputReportCallback,
                                   *report, None, context)
            io.IOHIDDeviceRegisterInputReportCallback(
                *report, macos.REGISTERED_READ_CALLBACK, context)
        except BaseException:
            self.close()
            raise

    def read_packet(self):
        if self.handle is None:
            raise OSError("HID device closed")
        return super().read_packet()

    def write_packet(self, data):
        if self.handle is None:
            raise OSError("HID device closed")
        return super().write_packet(data)

    def close(self):
        self.handle = None
        try:
            self._cleanup.close()
        except Exception:
            logger.debug("macOS HID cleanup failed")
