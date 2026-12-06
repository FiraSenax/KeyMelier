import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock, patch

from yubikit.core import TRANSPORT
from yubikit.management import CAPABILITY

from keymelier_core import yubikey_apps as otp
from keymelier_core.cards import CardError
from keymelier_core.service import KeyService


class CardStatusTests(unittest.TestCase):
    def test_usb_capability_and_serial_required_on_same_connection(self):
        with patch("yubikit.management.ManagementSession") as mgmt, patch.object(otp, "applet_session") as app:
            info = mgmt.return_value.read_device_info.return_value
            conn = SimpleNamespace(transport=TRANSPORT.USB)
            for transport, expected, actual, enabled in (
                    (TRANSPORT.NFC, "42", 42, CAPABILITY.OTP),
                    (TRANSPORT.USB, "", None, CAPABILITY.OTP),
                    (TRANSPORT.USB, "42", 43, CAPABILITY.OTP),
                    (TRANSPORT.USB, "42", None, CAPABILITY.OTP),
                    (TRANSPORT.USB, "42", 42, CAPABILITY.PIV)):
                conn.transport, info.serial = transport, actual
                info.config.enabled_capabilities = {TRANSPORT.USB: enabled}
                with self.assertRaises(CardError):
                    otp.otp_card_status(conn, expected)
            app.assert_not_called()
            info.config.enabled_capabilities[TRANSPORT.USB] = CAPABILITY.OTP
            state = app.return_value.get_config_state.return_value
            state.is_configured.side_effect = lambda n: n == 1
            state.is_touch_triggered.return_value = True
            state.is_led_inverted.return_value = False
            self.assertEqual(otp.otp_card_status(conn, "42"), {
                "slots": [{"slot": 1, "configured": True, "touch": True},
                          {"slot": 2, "configured": False, "touch": None}], "led_inverted": False})
            self.assertIs(mgmt.call_args.args[0], app.call_args.args[0])


class ServiceStatusTests(unittest.TestCase):
    def setUp(self):
        self.svc = KeyService.__new__(KeyService)
        self.record = SimpleNamespace(serial_number="42")
        self.svc._yubikey = Mock(return_value=self.record)
        self.svc._otp_lock = nullcontext()
        self.svc._otp_hold = Mock(return_value=nullcontext())
        self.svc._card = Mock(return_value=(self.record, "reader"))
        self.svc._cards = Mock()
        self.svc._cards.connect.return_value = nullcontext("conn")
        self.svc._remember_inventory = Mock()
        self.denied = CardError("Denied", "otp_permission")
        self.hid = self.enterContext(patch.object(otp, "otp_status", side_effect=self.denied))
        self.mac = self.enterContext(patch.object(otp, "platform_needs_input_monitoring", return_value=True))
        self.ccid = self.enterContext(patch.object(otp, "otp_card_status", return_value={"slots": []}))

    def test_only_mac_permission_denial_with_serial_uses_ccid(self):
        for mac, code, serial in ((False, "otp_permission", "42"), (True, "otp_secure_input", "42"),
                                  (True, "otp_permission", None), (True, "no_otp", "42")):
            self.mac.return_value, self.record.serial_number = mac, serial
            self.hid.side_effect = CardError("Denied", code)
            with self.assertRaises(CardError):
                self.svc.otp("t")
        self.ccid.assert_not_called()
        self.hid.side_effect = self.denied
        self.assertEqual(self.svc.otp("t"), {"slots": [], "input_monitoring": True})
        self.ccid.assert_called_once_with("conn", "42")

    def test_preserves_permission_guidance_or_identity_error(self):
        for code, expected in (("no_card", "otp_permission"), ("not_found", "not_found"),
                               ("ambiguous_key", "ambiguous_key")):
            self.ccid.side_effect = CardError("Unavailable", code)
            with self.assertRaises(CardError) as caught:
                self.svc.otp("t")
            self.assertEqual(caught.exception.code, expected)
        self.svc._remember_inventory.assert_not_called()

    def test_write_occupancy_guard_keeps_hid_path(self):
        with patch.object(otp, "otp_static_password") as write, self.assertRaises(CardError):
            self.svc.otp_static("t", 1, "test")
        self.ccid.assert_not_called()
        write.assert_not_called()
