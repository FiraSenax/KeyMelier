"""Test scanner transport ownership at the native API boundary without USB."""
import sys
import threading
import unittest
from collections import deque
from types import SimpleNamespace
from unittest.mock import Mock, call, patch, sentinel

from keymelier_core import scanner


class OtherTransportTests(unittest.TestCase):
    def test_non_mac_platform_keeps_default_transport(self):
        # Import the native backend before patching the platform.
        from fido2.hid import open_connection, CtapHidDevice
        for platform in ('win32', 'linux'):
            with patch.object(scanner, 'sys', SimpleNamespace(platform=platform)):
                self.assertEqual(scanner._hid_backend(), (open_connection, CtapHidDevice))


class PacketPeer:
    """Single-packet INIT, getInfo and ping responses for the actual FIDO HID parser."""

    def __init__(self, *answers):
        self.answers = deque(answers)
        self.sent = []

    def write_packet(self, data):
        self.sent.append(data)

    def read_packet(self):
        from fido2.ctap import CtapError
        from fido2.hid import CTAPHID
        packet = self.sent[-1]
        answer = self.answers.popleft()  # An extra retry must fail the test.
        if isinstance(answer, CtapError.ERR):
            return packet[:4] + bytes([0x80 | CTAPHID.ERROR, 0, 1, answer])
        if answer == 'info':
            from fido2 import cbor
            assert packet[4] == 0x80 | CTAPHID.CBOR and packet[7] == 4
            reply = bytes([0]) + cbor.encode({1: ['FIDO_2_0'], 3: bytes(16)})
            return packet[:5] + len(reply).to_bytes(2, 'big') + reply
        if answer == 'echo':
            return packet
        nonce = packet[7:15]
        if answer == 'wrong nonce':
            nonce = bytes(b ^ 0xff for b in nonce)
        reply = nonce + bytes.fromhex('0000002a 02 06 00 00 04')
        return packet[:5] + len(reply).to_bytes(2, 'big') + reply


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        from fido2.ctap import CtapError
        self.busy = CtapError.ERR.CHANNEL_BUSY
        self.first, self.other = [SimpleNamespace(path=path, report_size_out=64, product_name="demo")
                                  for path in ("first", "other")]

    def test_busy_get_info_releases_first_key_and_reads_second_then_recovers(self):
        from keymelier_core.hid_channel import DiscoveryDevice
        self.assertIs(scanner._hid_backend(discovery=True)[1], DiscoveryDevice)
        peers = []

        def connect(desc):
            replies = [self.busy] * 3 if desc == self.first and len(peers) < 4 else ['info']
            peer = PacketPeer('ok', *replies)
            peer.close = Mock()
            peers.append(peer)
            return peer

        self.enterContext(patch('fido2.hid.list_descriptors', return_value=[self.first, self.other]))
        backend = self.enterContext(patch.object(scanner, '_hid_backend', return_value=(connect, DiscoveryDevice)))
        self.enterContext(patch.object(scanner.vendor_info, 'read', return_value=None))
        # Mock the scanner clock without changing the native transport clock.
        clock = self.enterContext(patch.object(scanner, 'time'))
        scan = scanner.TokenScanner()
        for now in (100, 101, 102):
            clock.monotonic.return_value = now
            records, busy = scan._enumerate_devices()
            self.assertEqual((set(records), busy), ({'other'}, {'first'}))
        # The second consecutive busy result postpones the next attempt by two seconds.
        self.assertEqual([len(p.sent) for p in peers], [4, 2, 4, 2, 2])
        clock.monotonic.return_value = 103
        records, busy = scan._enumerate_devices()
        self.assertEqual((set(records), busy), ({'first', 'other'}, set()))
        for peer in peers:
            peer.close.assert_called_once_with()
        self.assertTrue(all(c.kwargs == {'discovery': True} for c in backend.call_args_list))

    def test_transient_replies_get_a_fresh_budget_for_each_command(self):
        from fido2.ctap2 import Ctap2
        peer = PacketPeer(self.busy, self.busy, 'ok', self.busy, self.busy, 'info')
        _, device = scanner._hid_backend(discovery=True)
        self.assertEqual(Ctap2(device(self.first, peer)).info.versions, ['FIDO_2_0'])

    def test_explicit_session_retains_get_info_retry_behavior(self):
        from fido2.ctap2 import Ctap2
        peer = PacketPeer('ok', self.busy, self.busy, self.busy, 'info')
        _, device = scanner._hid_backend()
        self.assertEqual(Ctap2(device(self.first, peer)).info.versions, ['FIDO_2_0'])


@unittest.skipUnless(sys.platform == 'darwin', 'Requires the macOS FIDO2 bindings')
class MacChannelTests(unittest.TestCase):
    def setUp(self):
        from fido2.ctap import CtapError
        self.busy = CtapError.ERR.CHANNEL_BUSY
        self.descriptor = SimpleNamespace(path='123', report_size_out=64)

    def open(self, peer):
        _, device = scanner._hid_backend()
        return device(self.descriptor, peer)

    def test_transient_busy_keeps_protocol_retries(self):
        peer = PacketPeer(self.busy, self.busy, 'ok')
        self.assertEqual(self.open(peer).device_version, (6, 0, 0))
        self.assertEqual(peer.sent, [peer.sent[0]] * 3)

    def test_persistent_busy_releases_connection_before_another_init(self):
        from fido2.hid import CTAPHID
        peer = PacketPeer(*([self.busy] * 3))
        peer.close = Mock()
        with patch('keymelier_core.macos_hid.MacConnection', return_value=peer):
            with self.assertRaises(scanner.DeviceBusy):
                with scanner._hid_device(self.descriptor):
                    self.fail('channel is still busy')
        peer.close.assert_called_once_with()
        self.assertEqual([p[4] for p in peer.sent], [0x80 | CTAPHID.INIT] * 3)

    def test_nonce_and_other_errors_keep_original_checks(self):
        from fido2.ctap import CtapError
        from fido2.hid import ConnectionFailure
        with self.assertRaises(ConnectionFailure):
            self.open(PacketPeer('wrong nonce'))
        with self.assertRaises(CtapError) as caught:
            self.open(PacketPeer(CtapError.ERR.INVALID_COMMAND))
        self.assertEqual(caught.exception.code, CtapError.ERR.INVALID_COMMAND)

    def test_established_channel_retains_default_busy_handling(self):
        peer = PacketPeer('ok', self.busy, self.busy, self.busy, 'echo')
        self.assertEqual(self.open(peer).ping(b'test'), b'test')
        self.assertEqual(len(peer.sent), 5)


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
        connect, _ = scanner._hid_backend()
        return connect(self.descriptor)

    def assert_released(self):
        self.api.IOObjectRelease.assert_called_once_with(1984)
        self.api.IOHIDDeviceClose.assert_called_once_with(sentinel.handle, 0)
        self.api.CFRelease.assert_called_once_with(sentinel.handle)
        self.assertEqual(self.api.mock_calls[-2:], [
            call.IOHIDDeviceClose(sentinel.handle, 0), call.CFRelease(sentinel.handle)])

    def test_scanner_owns_handle_and_callbacks_until_session_exit(self):
        with patch('keymelier_core.macos_hid.MacDevice', side_effect=lambda d, c: c):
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
        with patch('keymelier_core.macos_hid.MacDevice', side_effect=ValueError('handshake')):
            with self.assertRaisesRegex(ValueError, 'handshake'):
                with scanner._hid_device(self.descriptor):
                    self.fail('must not yield')
        self.assert_released()

    def exercise_read_thread(self, *, remove):
        from keymelier_core.macos_hid import macos
        api = self.api
        workers, worker_alive_at_close = [], []
        api.CFRunLoopGetCurrent.return_value = sentinel.loop

        def dispatch(*_):
            workers.append(threading.current_thread())
            # Invoke the actual registered ctypes callbacks in python-fido2's
            # worker. Only CoreFoundation and IOKit are replaced here.
            if remove:
                _, callback, context = api.IOHIDDeviceRegisterRemovalCallback.call_args.args
                callback(context.value, 0, None)
                return macos.K_CF_RUN_LOOP_RUN_STOPPED
            _, buffer, _, callback, context = api.IOHIDDeviceRegisterInputReportCallback.call_args.args
            buffer[:2] = b'hi'
            callback(context.value, 0, None, 0, 0, buffer, 2)
            return macos.K_CF_RUN_LOOP_RUN_HANDLED_SOURCE

        api.CFRunLoopRunInMode.side_effect = dispatch
        api.IOHIDDeviceClose.side_effect = lambda *_: worker_alive_at_close.append(workers[0].is_alive())
        with patch('keymelier_core.macos_hid.MacDevice', side_effect=lambda d, c: c):
            with scanner._hid_device(self.descriptor) as connection:
                self.assertTrue(connection.read_queue.empty())
                if remove:
                    with self.assertLogs('fido2.hid.macos', level='ERROR'), self.assertRaises(OSError):
                        connection.read_packet()
                    api.CFRunLoopStop.assert_called_once_with(sentinel.loop)
                else:
                    self.assertEqual(connection.read_packet(), b'hi')
                    api.CFRunLoopStop.assert_not_called()
                worker, = workers
                self.assertIsNot(worker, threading.current_thread())
                self.assertFalse(worker.is_alive())
                loop_args = (sentinel.handle, sentinel.loop, macos.K_CF_RUNLOOP_DEFAULT_MODE)
                api.IOHIDDeviceScheduleWithRunLoop.assert_called_once_with(*loop_args)
                api.IOHIDDeviceUnscheduleFromRunLoop.assert_called_once_with(*loop_args)
                self.assertEqual(api.IOHIDDeviceRegisterRemovalCallback.call_count, 1)
                self.assertEqual(api.IOHIDDeviceRegisterInputReportCallback.call_count, 1)
                api.IOHIDDeviceClose.assert_not_called()
                api.CFRelease.assert_not_called()
        register, unregister = api.IOHIDDeviceRegisterRemovalCallback.call_args_list
        self.assertEqual(register.args[:2], (sentinel.handle, macos.REMOVAL_CALLBACK))
        self.assertIs(register.args[2].value, connection)
        self.assertEqual(unregister.args[:2], (sentinel.handle, None))
        self.assertIs(unregister.args[2].value, register.args[2].value)
        self.assertEqual(worker_alive_at_close, [False])
        self.assert_released()

    def test_report_received_in_active_read_loop(self):
        self.exercise_read_thread(remove=False)

    def test_device_removed_in_active_read_loop(self):
        self.exercise_read_thread(remove=True)
