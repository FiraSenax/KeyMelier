"""Device lifecycle regressions using fake HID connections, never real keys."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from keymelier_core.scanner import DeviceBusy, DeviceNotFound, TokenRecord, TokenScanner


class ScannerConnectionTests(unittest.TestCase):
    def setUp(self):
        self.scanner = TokenScanner()
        self.descriptor = SimpleNamespace(path='fake-hid', vid=0x1234, pid=1,
                                          product_name='Test Key', serial_number='100')
        self.record = TokenRecord('fake-key', 'fake-hid', 'Test Key', '100', 'vendor',
                                  '00000000-0000-0000-0000-000000000001', [], [], {}, [],
                                  None, None, '', 'now', vendor_id=0x1234, product_id=1)
        self.scanner._known[self.record.path] = self.record
        self.connection = Mock()
        self.device = Mock()
        self.device.close.side_effect = lambda: self.connection.close()
        self.ctap = Mock()
        self.ctap.info = SimpleNamespace(aaguid=self.record.aaguid, versions=[], extensions=[],
                                         options={}, pin_uv_protocols=[])
        self.addCleanup(patch.stopall)
        patch('fido2.hid.list_descriptors', return_value=[self.descriptor]).start()
        self.open_connection = Mock(return_value=self.connection)
        self.construct = Mock(return_value=self.device)
        patch('keymelier_core.scanner._hid_backend', return_value=(self.open_connection, self.construct)).start()
        self.ctap_factory = patch('fido2.ctap2.Ctap2', return_value=self.ctap).start()

    def assert_lock_released(self):
        lock = self.scanner._device_lock(self.record.path)
        self.assertTrue(lock.acquire(blocking=False))
        lock.release()

    def test_failed_hid_initialization_closes_connection_in_scan_and_session(self):
        error = OSError('device removed during INIT')
        self.construct.side_effect = error
        records, busy = self.scanner._enumerate_devices()
        self.assertEqual((records, busy), ({}, set()))
        self.connection.close.assert_called_once_with()
        self.assert_lock_released()

        self.connection.reset_mock()
        with self.assertRaises(OSError) as caught:
            with self.scanner._open(self.record, 0):
                self.fail('must not yield a failed device')
        self.assertIs(caught.exception, error)
        self.connection.close.assert_called_once_with()
        self.assert_lock_released()

    def test_get_info_failure_closes_connection_in_scan_and_session(self):
        self.ctap_factory.side_effect = OSError('getInfo failed')
        self.scanner._enumerate_devices()
        self.connection.close.assert_called_once_with()
        self.assert_lock_released()
        self.connection.reset_mock()
        with self.assertRaises(OSError):
            with self.scanner._open(self.record, 0):
                self.fail('must not yield a failed CTAP session')
        self.connection.close.assert_called_once_with()
        self.assert_lock_released()

    def test_success_keeps_connection_open_until_operation_finishes(self):
        with self.scanner._open(self.record, 0) as ctap:
            self.assertIs(ctap, self.ctap)
            self.connection.close.assert_not_called()
        self.connection.close.assert_called_once_with()
        self.assert_lock_released()

    def test_operation_failure_closes_connection_without_masking_error(self):
        error = ValueError('operation failed')
        self.connection.close.side_effect = OSError('already disconnected')
        with self.assertRaises(ValueError) as caught:
            with self.scanner._open(self.record, 0):
                raise error
        self.assertIs(caught.exception, error)
        self.connection.close.assert_called_once_with()
        self.assert_lock_released()

    def test_open_failure_releases_lock_without_closing_unowned_connection(self):
        self.open_connection.side_effect = OSError('cannot open')
        with self.assertRaises(OSError):
            with self.scanner._open(self.record, 0):
                self.fail('must not yield')
        self.connection.close.assert_not_called()
        self.assert_lock_released()

    def test_close_error_does_not_mask_initialization_error(self):
        error = OSError('INIT failed')
        self.construct.side_effect = error
        self.connection.close.side_effect = OSError('close failed')
        with self.assertRaises(OSError) as caught:
            with self.scanner._open(self.record, 0):
                self.fail('must not yield')
        self.assertIs(caught.exception, error)
        self.connection.close.assert_called_once_with()
        self.assert_lock_released()

    def test_busy_init_allows_other_key_and_requires_fresh_session(self):
        clock = self.enterContext(patch('keymelier_core.scanner.time.monotonic', return_value=100))
        other = SimpleNamespace(**{**vars(self.descriptor), 'path': 'other-hid'})
        self.construct.side_effect = [DeviceBusy(), self.device, DeviceBusy()]
        with patch('fido2.hid.list_descriptors', return_value=[self.descriptor, other]):
            current, busy = self.scanner._enumerate_devices()
        self.assertEqual(set(current), {other.path})
        self.assertEqual(busy, {self.record.path})
        with patch.object(self.scanner, 'start_attestation'):
            self.scanner._reconcile(current, busy)
        self.assertIs(self.scanner.get(self.record.id), self.record)
        with self.assertRaises(DeviceBusy):
            with self.scanner._open(self.record, 0):
                self.fail('must not use a busy channel')
        self.assertEqual(self.connection.close.call_count, 3)
        self.assert_lock_released()

        # The next poll can re-identify the key. Actual removal still retires it.
        clock.return_value += 1
        self.construct.side_effect = None
        current, busy = self.scanner._enumerate_devices()
        self.assertIn(self.record.path, current)
        self.assertFalse(busy)
        self.scanner._reconcile({}, set())
        with self.assertRaises(DeviceNotFound):
            self.scanner.get(self.record.id)

    def test_busy_backoff_is_per_path_and_bounded_and_clears_on_recovery(self):
        clock = self.enterContext(patch('keymelier_core.scanner.time.monotonic', return_value=100))
        other = SimpleNamespace(**{**vars(self.descriptor), 'path': 'other-hid'})
        self.enterContext(patch('fido2.hid.list_descriptors', return_value=[self.descriptor, other]))

        def construct(desc, _):
            if desc.path == self.descriptor.path:
                raise DeviceBusy()
            return self.device

        self.construct.side_effect = construct
        at = 100
        for delay in (1, 2, 4, 8, 16, 16):
            clock.return_value = at
            self.open_connection.reset_mock()
            self.scanner._enumerate_devices()
            self.assertEqual([c.args[0] for c in self.open_connection.call_args_list], [self.descriptor, other])
            self.assert_lock_released()
            self.open_connection.reset_mock()
            at += delay
            clock.return_value = at - 0.1
            current, busy = self.scanner._enumerate_devices()
            self.assertEqual((set(current), busy), ({other.path}, {self.descriptor.path}))
            self.open_connection.assert_called_once_with(other)

        self.construct.side_effect = None
        clock.return_value = at
        current, busy = self.scanner._enumerate_devices()
        self.assertEqual(set(current), {self.descriptor.path, other.path})
        self.assertFalse(busy)
        self.assertEqual(self.scanner._discovery_retry, {})

    def test_unplug_during_backoff_retires_record_and_allows_new_connection(self):
        self.enterContext(patch('keymelier_core.scanner.time.monotonic', return_value=100))
        self.construct.side_effect = DeviceBusy()
        self.scanner._reconcile(*self.scanner._enumerate_devices())
        with patch('fido2.hid.list_descriptors', return_value=[]):
            self.scanner._reconcile(*self.scanner._enumerate_devices())
        with self.assertRaises(DeviceNotFound):
            self.scanner.get(self.record.id)
        self.construct.side_effect = None
        current, busy = self.scanner._enumerate_devices()
        self.assertFalse(busy)
        self.assertNotEqual(current[self.record.path].id, self.record.id)
