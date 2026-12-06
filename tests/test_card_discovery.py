"""Transient reader discovery during automatic FIDO verification."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from keymelier_core import cards
from keymelier_core.service import KeyService


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.record = SimpleNamespace(vendor_id=0x1050, product_id=0x0407,
                                      product_name="YubiKey", serial_number="42")
        self.readers = [SimpleNamespace(reader=SimpleNamespace(name="Yubico " + name))
                        for name in ("one", "two")]
        self.enterContext(patch.object(cards, "_reader_devices", return_value=self.readers))
        self.svc = KeyService.__new__(KeyService)
        self.svc._cards = cards.Cards()
        self.svc._scanner = Mock()
        self.svc._scanner.get.return_value = self.record
        self.svc._reader_tokens = {}

    def test_transient_reader_reports_retryable_status_to_ui(self):
        for code in ("busy", "card_in_use", "card_error"):
            with patch.object(self.svc._cards, "connect", side_effect=cards.CardError("Busy", code)):
                self.assertEqual(self.svc.card_apps("t"), {"reader": True, "apps": {}, "code": code})
        self.assertFalse(self.svc._reader_tokens)

    def test_matching_reader_remains_usable_with_another_reader_busy(self):
        with patch.object(self.svc._cards, "_serial_of", side_effect=[cards.CardError("Busy", "busy"), "42"]):
            self.assertEqual(self.svc._cards.find_reader(self.record), "Yubico two")

    def test_unmatched_advertised_reader_is_reported_and_manual_retry_matches_fresh(self):
        self.record.product_name = "YubiKey OTP+FIDO+CCID"
        with patch.object(self.svc._cards, "_serial_of", side_effect=["43", None, "43", "42"]), \
                patch.object(self.svc._cards, "applets", return_value={"piv": True}) as applets:
            self.assertEqual(self.svc.card_apps("t"), {
                "reader": False, "apps": {}, "code": "no_card", "expected_reader": True,
            })
            applets.assert_not_called()
            self.assertFalse(self.svc._reader_tokens)
            self.assertEqual(self.svc.card_apps("t"), {
                "reader": True, "apps": {"piv": True, "interfaces": True, "otp": True},
            })
            applets.assert_called_once_with("Yubico two")

    def test_expected_reader_requires_explicit_usb_capability(self):
        with patch.object(self.svc, "_card", side_effect=cards.CardError("Unavailable", "no_card")):
            for name in ("YubiKey", "YubiKey FIDO", "YubiKey FIDO+UNKNOWN+CCID", "Other FIDO+CCID"):
                with self.subTest(name=name):
                    self.record.product_name = name
                    self.assertNotIn("expected_reader", self.svc.card_apps("t"))
            self.record.product_name = "YubiKey FIDO+CCID"
            self.assertTrue(self.svc.card_apps("t")["expected_reader"])

    def test_no_match_and_duplicate_serial_never_select_a_reader(self):
        for serial, code in (("43", "no_card"), ("42", "ambiguous_key")):
            with patch.object(self.svc._cards, "_serial_of", return_value=serial):
                self.assertEqual(self.svc.card_apps("t")["code"], code)
        self.assertFalse(self.svc._reader_tokens)
