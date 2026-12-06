"""Test scanner transport ownership at the native API boundary without USB."""
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, call, patch, sentinel

from keymelier_core import scanner


class OtherTransportTests(unittest.TestCase):
    def test_non_mac_platform_keeps_default_transport(self):
        # Import the native backend before patching the platform.
        with patch('fido2.hid.open_connection', return_value=sentinel.connection) as original:
            for platform in ('win32', 'linux'):
                with patch.object(scanner, 'sys', SimpleNamespace(platform=platform)):
                    self.assertIs(scanner._open_connection(sentinel.descriptor), sentinel.connection)
            self.assertEqual(original.call_args_list, [call(sentinel.descriptor)] * 2)


@unittest.skipUnless(sys.platform == 'darwin', 'Requires the macOS FIDO2 bindings')
class MacTransportTests(unittest.TestCase):
    def setUp(self):
        from keymelier_core.macos_hid import macos
        self.api = Mock()
        for name in ('iokit', 'cf'):
            p = patch.object(macos, name, self.api)
            p.start()
            self.addCleanup(p.stop)
        self.descriptor = SimpleNamespace(path='12345678901', report_size_in=64)
        self.api.IORegistryEntryIDMatching.return_value = sentinel.match
        self.api.IOServiceGetMatchingService.return_value = 1984
        self.api.IOHIDDeviceCreate.return_value = sentinel.handle
        self.api.IOHIDDeviceOpen.return_value = 0
        self.api.IOHIDDeviceClose.return_value = 0

    def open(self):
        return scanner._open_connection(self.descriptor)

    def assert_released(self):
        self.api.IOObjectRelease.assert_called_once_with(1984)
        self.api.IOHIDDeviceClose.assert_called_once_with(sentinel.handle, 0)
        self.api.CFRelease.assert_called_once_with(sentinel.handle)
        self.assertEqual(self.api.mock_calls[-2:], [
            call.IOHIDDeviceClose(sentinel.handle, 0), call.CFRelease(sentinel.handle)])

    def test_scanner_owns_handle_and_callbacks_until_session_exit(self):
        with patch('fido2.hid.CtapHidDevice', side_effect=lambda d, c: c):
            with scanner._hid_device(self.descriptor) as connection:
                self.assertEqual(self.api.mock_calls[:5], [
                    call.IORegistryEntryIDMatching(12345678901),
                    call.IOServiceGetMatchingService(0, sentinel.match),
                    call.IOHIDDeviceCreate(None, 1984),
                    call.IOObjectRelease(1984),
                    call.IOHIDDeviceOpen(sentinel.handle, 0)])
                self.api.IOHIDDeviceClose.assert_not_called()
                self.api.CFRelease.assert_not_called()
                connection.read_queue.put(b'test')
                self.assertEqual(connection.read_packet(), b'test')
                self.api.IOHIDDeviceSetReport.return_value = 0
                connection.write_packet(b'test')
                self.api.IOHIDDeviceSetReport.assert_called_once_with(sentinel.handle, 1, 0, b'test', 4)

        register, unregister = self.api.IOHIDDeviceRegisterInputReportCallback.call_args_list
        self.assertEqual(register.args[:3], (sentinel.handle, connection.in_report_buffer, 64))
        self.assertIsNotNone(register.args[3])
        self.assertIs(register.args[4].value, connection.read_queue)
        self.assertEqual(unregister.args, (*register.args[:3], None, register.args[4]))
        removal = self.api.IOHIDDeviceRegisterRemovalCallback
        removal.assert_called_once()
        self.assertEqual(removal.call_args.args[:2], (sentinel.handle, None))
        self.assertIs(removal.call_args.args[2].value, connection)
        connection.close()
        self.assert_released()
        before = len(self.api.mock_calls)
        with self.assertRaises(OSError):
            connection.read_packet()
        with self.assertRaises(OSError):
            connection.write_packet(b'closed')
        self.assertEqual(len(self.api.mock_calls), before)

    def test_missing_match_stops_before_service_lookup(self):
        self.api.IORegistryEntryIDMatching.return_value = None
        with self.assertRaises(OSError):
            self.open()
        self.api.IOServiceGetMatchingService.assert_not_called()
        self.api.IOObjectRelease.assert_not_called()

    def test_service_disappears_before_open(self):
        self.api.IOServiceGetMatchingService.return_value = 0
        with self.assertRaises(OSError):
            self.open()
        self.api.IOObjectRelease.assert_not_called()
        self.api.IOHIDDeviceCreate.assert_not_called()
        self.api.CFRelease.assert_not_called()

    def test_create_failure_releases_service_only(self):
        self.api.IOHIDDeviceCreate.return_value = None
        with self.assertRaises(OSError):
            self.open()
        self.api.IOObjectRelease.assert_called_once_with(1984)
        self.api.IOHIDDeviceOpen.assert_not_called()
        self.api.CFRelease.assert_not_called()

    def test_open_failure_releases_unopened_handle(self):
        self.api.IOHIDDeviceOpen.return_value = -1
        with self.assertRaises(OSError):
            self.open()
        self.api.IOObjectRelease.assert_called_once_with(1984)
        self.api.CFRelease.assert_called_once_with(sentinel.handle)
        self.api.IOHIDDeviceClose.assert_not_called()
        self.api.IOHIDDeviceRegisterInputReportCallback.assert_not_called()

    def test_partial_registration_failure_preserves_error_and_frees_handle(self):
        error = OSError('registration failed')
        self.api.IOHIDDeviceRegisterInputReportCallback.side_effect = [error, RuntimeError('cleanup')]
        with self.assertRaises(OSError) as caught:
            self.open()
        self.assertIs(caught.exception, error)
        self.assert_released()

    def test_init_failure_releases_native_resources(self):
        self.api.IOHIDDeviceClose.side_effect = OSError('disconnected')
        with patch('fido2.hid.CtapHidDevice', side_effect=ValueError('handshake')):
            with self.assertRaisesRegex(ValueError, 'handshake'):
                with scanner._hid_device(self.descriptor):
                    self.fail('must not yield')
        self.assert_released()
