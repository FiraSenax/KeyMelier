import unittest
from types import SimpleNamespace
from unittest.mock import patch

from yubikit.core import ApplicationNotAvailableError, Version
from yubikit.management import RELEASE_TYPE

from keymelier_core import cards, oath_app, openpgp_app


PLACEHOLDER = Version(0, 0, 1)
PREVIEW = Version(6, 0, 0)


class Session:
    def __init__(self, conn):
        conn.append(self)
        self._version = PLACEHOLDER
        self.configured = self.version
        self.locked = self.has_key = False
        self.device_id = "test"

    @property
    def version(self):
        return self._version


class AppletVersionTests(unittest.TestCase):
    def setUp(self):
        mgmt = patch("yubikit.management.ManagementSession")
        self.addCleanup(mgmt.stop)
        self.management = mgmt.start()
        self.qualifier = SimpleNamespace(type=RELEASE_TYPE.BETA, version=PREVIEW)
        self.management.return_value.read_device_info.return_value.version_qualifier = self.qualifier

    def test_preview_applies_during_oath_and_openpgp_configuration(self):
        sessions = []
        with patch("yubikit.oath.OathSession", Session):
            self.assertEqual(oath_app.status(sessions)["version"], "6.0.0")
        with patch("yubikit.openpgp.OpenPgpSession", Session):
            self.assertEqual(openpgp_app._session(sessions)._version, PREVIEW)
        self.assertEqual([s.configured for s in sessions], [PLACEHOLDER, PREVIEW] * 2)
        self.assertEqual(Session([]).version, PLACEHOLDER)

    def test_final_or_generic_card_reselects_applet_with_its_own_version(self):
        self.qualifier.type = RELEASE_TYPE.FINAL
        for error in (None, ApplicationNotAvailableError()):
            sessions = []
            self.management.side_effect = error
            self.assertEqual(cards.applet_session(sessions, Session).version, PLACEHOLDER)
            self.assertEqual(len(sessions), 2)

    def test_transport_error_stops_initialization(self):
        self.management.side_effect = OSError()
        sessions = []
        with self.assertRaises(OSError):
            cards.applet_session(sessions, Session)
        self.assertEqual(len(sessions), 1)
