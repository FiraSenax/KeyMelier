"""A read error must never make an occupied PIV slot look empty."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from yubikit.core.smartcard import ApduError, SW
from yubikit.piv import TOUCH_POLICY
from keymelier_core import piv_app
from keymelier_core.cards import CardError


class CertificateAlgorithmTests(unittest.TestCase):
    def test_preview_oids_are_labeled_without_decoding_public_keys(self):
        from cryptography.x509 import ObjectIdentifier

        cases = {
            "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
            "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
            "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
            "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
            "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
            "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
        }
        for oid, expected in cases.items():
            with self.subTest(oid=oid):
                cert = Mock(public_key_algorithm_oid=ObjectIdentifier(oid))
                cert.public_key.side_effect = AssertionError("Label should be available from the OID")
                self.assertEqual(piv_app._certificate_algorithm(cert), expected)
                cert.public_key.assert_not_called()

    def test_classical_certificate_labels_preserve_key_sizes_and_curves(self):
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
        from cryptography.x509 import ObjectIdentifier

        cases = [
            ("1.2.840.113549.1.1.1", rsa.generate_private_key(65537, 2048), "RSA 2048"),
            ("1.2.840.10045.2.1", ec.generate_private_key(ec.SECP256R1()), "ECC P-256"),
            ("1.2.840.10045.2.1", ec.generate_private_key(ec.SECP384R1()), "ECC P-384"),
            ("1.3.101.112", ed25519.Ed25519PrivateKey.generate(), "Ed25519"),
        ]
        for oid, key, expected in cases:
            with self.subTest(label=expected):
                cert = SimpleNamespace(public_key_algorithm_oid=ObjectIdentifier(oid), public_key=key.public_key)
                self.assertEqual(piv_app._certificate_algorithm(cert), expected)


class PivReadSafetyTests(unittest.TestCase):
    def session(self):
        session = Mock(version=(5,7,0))
        session.get_pin_metadata.return_value = SimpleNamespace(attempts_remaining=3, default_value=False)
        session.get_puk_metadata.return_value = SimpleNamespace(attempts_remaining=3, default_value=False)
        session.get_management_key_metadata.return_value = SimpleNamespace(default_value=False, touch_policy=TOUCH_POLICY.NEVER)
        session.get_certificate.side_effect = ApduError(b'', SW.FILE_NOT_FOUND)
        session.get_slot_metadata.side_effect = ApduError(b'', SW.REFERENCE_DATA_NOT_FOUND)
        return session

    def info(self, session):
        with patch.object(piv_app, '_session', return_value=session), patch('ykman.piv.get_pivman_data', return_value=SimpleNamespace(has_protected_key=True)):
            return piv_app.info(None)

    def test_confirmed_empty_slots_are_still_supported(self):
        result = self.info(self.session())
        self.assertEqual(len(result['slots']),4)
        self.assertTrue(all(s['cert'] is None and s['key'] is None for s in result['slots']))

    def test_preview_version_is_scoped_to_its_connection(self):
        from yubikit.management import RELEASE_TYPE

        class Session:
            def __init__(self, conn):
                self.raw = conn
                self.configured = self.version

            @property
            def version(self):
                return self.raw

        with patch('yubikit.piv.PivSession', Session), patch('yubikit.management.ManagementSession') as mgmt:
            info = mgmt.return_value.read_device_info.return_value
            info.version_qualifier = SimpleNamespace(type=RELEASE_TYPE.BETA, version=(6, 0, 0))
            preview = piv_app._session((0, 0, 1))
            stable = piv_app._session((5, 2, 7))
            self.assertEqual(preview.configured, (6, 0, 0))
            self.assertEqual(stable.configured, (5, 2, 7))
            mgmt.assert_called_once_with((0, 0, 1))

    def test_piv_reports_and_exports_pqc_certificates_in_their_slots(self):
        from datetime import datetime, timedelta, timezone

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem
        from cryptography.hazmat.primitives.serialization import Encoding
        from cryptography.x509.oid import NameOID

        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic test issuer")])
        signer = ed25519.Ed25519PrivateKey.generate()
        now = datetime.now(timezone.utc)
        # Use a different issuer algorithm to test the subject public key label.
        cases = {
            0x9a: (mldsa.MLDSA44PrivateKey, "ML-DSA-44"),
            0x95: (mlkem.MLKEM768PrivateKey, "ML-KEM-768"),
        }
        encoded = {}
        for number, (kind, label) in cases.items():
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Synthetic {label}")])
            cert = (x509.CertificateBuilder()
                    .subject_name(subject)
                    .issuer_name(issuer)
                    .public_key(kind.generate().public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(days=1))
                    .not_valid_after(now + timedelta(days=60))
                    .sign(signer, None))
            encoded[number] = cert.public_bytes(Encoding.DER)

        def read(slot):
            if int(slot) not in encoded:
                raise ApduError(b"", SW.FILE_NOT_FOUND)
            return x509.load_der_x509_certificate(encoded[int(slot)])

        session = self.session()
        session.version = (6, 0, 0)
        session.get_certificate.side_effect = read
        slots = {item["slot"]: item["cert"] for item in self.info(session)["slots"]}
        self.assertIsNone(slots["9c"])
        self.assertNotIn("94", slots)
        for number, (_, label) in cases.items():
            slot = f"{number:02x}"
            with self.subTest(slot=slot):
                self.assertEqual(slots[slot]["algorithm"], label)
                expected = read(number).fingerprint(hashes.SHA256()).hex().upper()
                self.assertEqual(slots[slot]["sha256"], expected)
                with patch.object(piv_app, "_session", return_value=session):
                    pem = piv_app.export_certificate(None, slot)
                parsed = x509.load_pem_x509_certificate(pem.encode())
                self.assertEqual(parsed.public_bytes(Encoding.DER), encoded[number])

    def test_pqc_key_without_certificate_is_occupied(self):
        session = self.session()
        session.version = (6, 0, 0)
        def metadata(slot):
            if slot == 0x95:
                raise ValueError('unknown key type')
            raise ApduError(b'', SW.REFERENCE_DATA_NOT_FOUND)
        session.get_slot_metadata.side_effect = metadata
        names = ('ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024')
        policies = bytes.fromhex('020202010301010401ab')
        for code, name in enumerate(names, 0xe2):
            session.protocol.send_apdu.return_value = bytes([1, 1, code]) + policies
            slot = next(s for s in self.info(session)['slots'] if s['slot'] == '95')
            self.assertIsNone(slot['cert'])
            self.assertEqual(slot['key'], dict(type=name, generated=True, pin_policy='once', touch_policy='never'))
        for raw in (bytes([1, 1, 0xf0]) + policies, bytes([1, 1, 0xe2])):
            session.protocol.send_apdu.return_value = raw
            with self.assertRaises(CardError):
                self.info(session)

    def test_read_and_parse_failures_abort_instead_of_returning_empty_slots(self):
        for method, failure in [('get_certificate',OSError('card removed')),
                                ('get_slot_metadata',ApduError(b'', SW.SECURITY_CONDITION_NOT_SATISFIED))]:
            with self.subTest(method=method):
                session = self.session()
                getattr(session,method).side_effect = failure
                with self.assertRaises(CardError):
                    self.info(session)

    def test_a_malformed_certificate_marks_its_slot_occupied_not_the_page_failed(self):
        session = self.session()

        def certificate(slot):
            if int(slot) == 0x9a:
                raise ValueError('malformed certificate')
            raise ApduError(b'', SW.FILE_NOT_FOUND)
        session.get_certificate.side_effect = certificate
        slots = {s['slot']: s for s in self.info(session)['slots']}
        self.assertEqual(slots['9a']['cert'], {'unreadable': True}, 'occupied, so the overwrite guard sees it')
        self.assertIsNone(slots['9c']['cert'])
