"""The manual macOS probe must identify its target and observe an actual open."""
import io
import plistlib
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

from tools import check_macos_hid_lifetime as probe


class ClientCountTests(unittest.TestCase):
    def test_counts_only_this_process(self):
        values = [{"IOUserClientCreator": v} for v in ('pid 7, app', 'pid 70, other', 'pid 7, app')]
        with patch.object(probe.os, 'getpid', return_value=7), \
                patch.object(probe.subprocess, 'run') as ioreg:
            ioreg.return_value.stdout = plistlib.dumps(values + [{}])
            self.assertEqual(probe.client_count(), 2)

    def test_command_returns_failure_without_printing_native_error_details(self):
        errors = io.StringIO()
        args = SimpleNamespace(platform='darwin', path=sys.path.copy(), stderr=errors)
        with patch.object(probe, 'sys', args), patch.object(sys, 'argv', ['probe', '--cycles', '10']), \
                patch.object(probe, 'run', side_effect=OSError('PRIVATE')) as attempt:
            self.assertEqual(probe.main(), 1)
            attempt.assert_called_once_with(10)
        self.assertIn('OSError', errors.getvalue())
        self.assertNotIn('PRIVATE', errors.getvalue())

    def test_command_rejects_other_platforms_before_reading(self):
        with patch.object(probe, 'sys', SimpleNamespace(platform='win32')), \
                patch.object(sys, 'argv', ['probe']), patch.object(probe, 'run') as attempt, \
                redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            probe.main()
        self.assertEqual(caught.exception.code, 2)
        attempt.assert_not_called()


class ReadProbeTests(unittest.TestCase):
    def setUp(self):
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch.object(probe.time, 'sleep'))
        self.count = self.enterContext(patch.object(probe, 'client_count', side_effect=[0, 1, 0]))
        self.beta = SimpleNamespace(vid=0x1050, pid=0x0407, path='beta')
        other = SimpleNamespace(vid=0x1050, pid=0x0406, path='other')
        self.enumerate = self.enterContext(patch('fido2.hid.list_descriptors', return_value=[other, self.beta]))
        self.open = self.enterContext(patch('keymelier_core.scanner._hid_device'))
        self.ctap = self.enterContext(patch('fido2.ctap2.Ctap2'))
        self.info = SimpleNamespace(aaguid=probe.AAGUID, algorithms=[{'alg': x} for x in probe.ALGORITHMS])
        self.ctap.return_value.info = self.info

    def test_only_selected_device_read_and_closed_every_cycle(self):
        probe.run(2)
        self.assertEqual([c.args for c in self.open.call_args_list], [(self.beta,), (self.beta,)])
        self.assertEqual(self.ctap.call_count, 2)
        self.assertEqual(self.open.return_value.__exit__.call_count, 2)
        self.assertEqual(self.out.getvalue().splitlines()[-1], 'Clients after 2 reads = 0')

    def test_rejects_missing_ambiguous_and_changed_devices(self):
        self.count.side_effect = [0, 0, 0, 1]
        for matches in ([], [self.beta, self.beta]):
            self.enumerate.return_value = matches
            with self.assertRaisesRegex(probe.ProbeError, 'exactly one'):
                probe.run(2)
        self.open.assert_not_called()
        other = SimpleNamespace(vid=0x1050, pid=0x0407, path='replacement')
        self.enumerate.side_effect = [[self.beta], [other]]
        with self.assertRaisesRegex(probe.ProbeError, 'connection changed'):
            probe.run(2)
        self.open.assert_called_once_with(self.beta)

    def test_model_and_algorithms_checked_before_second_cycle(self):
        for field, unexpected in (('aaguid', bytes(16)), ('algorithms', [{'alg': -7}])):
            with patch.object(self.info, field, unexpected), self.assertRaises(probe.ProbeError):
                probe.run(2)
            self.open.assert_called_once_with(self.beta)
            self.open.return_value.__exit__.assert_called_once()
            self.open.reset_mock()

    def test_rejects_invisible_and_leaked_clients(self):
        for values, message in (([0, 0], 'open connection'), ([0, 1, 1], 'baseline')):
            self.count.side_effect = values
            with self.assertRaisesRegex(probe.ProbeError, message):
                probe.run(1)

    def test_no_empty_success(self):
        with self.assertRaisesRegex(probe.ProbeError, 'positive'):
            probe.run(0)
        self.open.assert_not_called()
