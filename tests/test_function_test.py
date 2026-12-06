"""Real signatures with synthetic CTAP responses: binding matters too."""
import hashlib
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from fido2.cose import CoseKey
from fido2.webauthn import AttestedCredentialData, AuthenticatorData
from keymelier_core import function_test


class FunctionTestTests(unittest.TestCase):
    def device(self, *, stage=None, wrong_rp=False, missing_up=False, wrong_id=False,
               bad_sig=False, always_uv=False, flags_extra=0, algorithm=-7):
        key_types = {-48: mldsa.MLDSA44PrivateKey, -49: mldsa.MLDSA65PrivateKey, -50: mldsa.MLDSA87PrivateKey}
        key = ec.generate_private_key(ec.SECP256R1()) if algorithm == -7 else key_types[algorithm].generate()
        public_key = CoseKey.for_alg(algorithm).from_cryptography_key(key.public_key())
        cred = AttestedCredentialData.create(bytes(16), b'test-credential', public_key)
        rp = hashlib.sha256(function_test.RP['id'].encode()).digest()
        F = AuthenticatorData.FLAG
        def data(which):
            flags = F.UP | flags_extra
            if stage == which and missing_up:
                flags &= ~F.UP
            return AuthenticatorData.create(bytes(32) if stage == which and wrong_rp else rp,
                flags | (F.AT if which == 'register' else 0), 0,
                cred if which == 'register' else b'')
        def assertion(rp_id, cdh, **kwargs):
            auth_data = data('sign_in')
            message = bytes(auth_data) + cdh + (b'other' if bad_sig else b'')
            sig = key.sign(message, ec.ECDSA(hashes.SHA256())) if algorithm == -7 else key.sign(message)
            return SimpleNamespace(auth_data=auth_data, signature=sig,
                credential={'type':'public-key', 'id':b'other' if wrong_id else cred.credential_id})
        return SimpleNamespace(info=SimpleNamespace(options={'alwaysUv':always_uv}),
            make_credential=Mock(return_value=SimpleNamespace(auth_data=data('register'))),
            get_assertion=Mock(side_effect=assertion))

    def test_valid_roundtrip_and_zero_counter(self):
        device = self.device()
        result = function_test.run(device)
        self.assertIs(device.make_credential.call_args.kwargs["options"]["rk"], False)
        self.assertTrue(result['ok'])
        self.assertFalse(result['user_verified'])
        self.assertEqual(len(result['steps']), 3)
        self.assertEqual(result['algorithm'], -7)

    def test_ml_dsa_requires_signature_over_current_assertion(self):
        for alg in (-48, -49, -50):
            for valid in (True, False):
                with self.subTest(alg=alg, valid=valid):
                    device = self.device(algorithm=alg, bad_sig=not valid)
                    offered = [{'type': 'public-key', 'alg': alg}]
                    device.info.algorithms = offered
                    result = function_test.run(device, algorithm=alg)
                    self.assertEqual(device.make_credential.call_args.args[3], offered)
                    self.assertEqual(device.make_credential.call_args.kwargs['options'], {'rk': False})
                    self.assertEqual(result['algorithm'], alg)
                    self.assertEqual(result['ok'], valid)
                    self.assertEqual(result['steps'][-1], {'step': 'signature', 'ok': valid})

    def test_different_returned_algorithm_fails_at_registration(self):
        device = self.device()
        device.info.algorithms = [{'type': 'public-key', 'alg': -48}]
        result = function_test.run(device, algorithm=-48)
        self.assertEqual(result['steps'], [{'step': 'register', 'ok': False}])
        device.get_assertion.assert_not_called()

    def test_only_offered_verifiable_algorithms_can_start(self):
        device = self.device()
        self.assertEqual(function_test.testable_algorithms(device), [-7])
        device.info.algorithms = [{'type': 'public-key', 'alg': a} for a in (-49, -7, -49, -999, '-50')]
        self.assertEqual(function_test.testable_algorithms(device), [-49, -7])
        for alg in (-48, -999, '-49', -49.0, None):
            self.assertEqual(function_test.run(device, pin='test', algorithm=alg)['code'], 'unsupported')
        device.make_credential.assert_not_called()

    def test_request_binding_and_presence_on_both_responses(self):
        for stage in ('register', 'sign_in'):
            for fault in ('wrong_rp', 'missing_up'):
                with self.subTest(stage=stage, fault=fault):
                    key = self.device(stage=stage, **{fault:True})
                    result = function_test.run(key)
                    self.assertFalse(result['ok'])
                    self.assertFalse(result['steps'][-1]['ok'])
                    if stage == 'register':
                        key.get_assertion.assert_not_called()

    def test_wrong_credential_or_signature_never_passes(self):
        for kwargs in ({'wrong_id':True}, {'bad_sig':True}):
            self.assertFalse(function_test.run(self.device(**kwargs))['ok'])

    def test_required_uv_cannot_be_missing(self):
        self.assertFalse(function_test.run(self.device(always_uv=True))['ok'])
        self.assertTrue(function_test.run(self.device(always_uv=True, flags_extra=AuthenticatorData.FLAG.UV))['ok'])

    def test_backup_state_requires_backup_eligibility(self):
        self.assertFalse(function_test.run(self.device(flags_extra=AuthenticatorData.FLAG.BS))['ok'])
