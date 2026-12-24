from dataclasses import asdict, replace
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock, patch

import libtorrent as lt
from PySide6.QtWidgets import QApplication

from engine import Engine, Preferences, write_json
from flux import SettingsDialog
from security import Adapter, bound_addresses, suspicious


class SecurityTests(unittest.TestCase):
    def test_filenames(self):
        for name in ("foto.jpg.EXE ", "a/b/script.ps1", "link.Lnk", "a\u202epdf.txt", "nota.ＶＢＳ"):
            self.assertTrue(suspicious(name), name)
        for name in ("imagens/foto.jpg", "documento.exe.txt", "a.bat/sub/pasta.pdf"):
            self.assertFalse(suspicious(name), name)

    def test_ambiguous_addresses_are_blocked(self):
        one = Adapter("vpn", "Test", ("10.10.10.1",))
        with patch("security.adapters", return_value=[one, replace(one, key="other")]):
            self.assertFalse(bound_addresses("vpn"))
        with patch("security.adapters", return_value=[one]):
            self.assertEqual(bound_addresses("vpn"), one.addresses)
            self.assertFalse(bound_addresses("missing"))
        with patch("security.adapters", side_effect=OSError):
            self.assertFalse(bound_addresses("vpn"))

    def test_dialog_requires_selection_and_preserves_missing_vpn(self):
        app = QApplication.instance() or QApplication([])
        prefs = Preferences(str(Path.cwd()), vpn="missing|Test")
        with patch("flux.adapters", return_value=[]):
            dialog = SettingsDialog(prefs, None)
            self.assertEqual(dialog.preferences(), prefs)
            self.assertFalse(dialog.mapping.isEnabled())
            dialog.interface.setCurrentIndex(0)
            with self.assertRaises(ValueError):
                dialog.preferences()
            dialog.vpn.setChecked(False)
            dialog.privacy.setChecked(True)
            dialog.encrypted_only.setChecked(True)
            self.assertEqual(dialog.preferences(), replace(prefs, vpn="", privacy=True, encrypted_only=True))
            dialog.close()
            app.processEvents()


class SessionTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.prefs = Preferences(temp.name, vpn="test", privacy=True, encrypted_only=True,
                                 router_mapping=True)
        write_json(self.base / "settings.json", asdict(self.prefs))
        self.addresses = self.enterContext(patch("engine.bound_addresses", return_value=("127.0.0.1",)))
        self.scan = self.enterContext(patch("engine.start_scan"))
        self.scan.return_value.poll.return_value = None
        self.engine = Engine(self.base, self.base)
        self.addCleanup(self.engine.close)

    def add_sample(self):
        torrent = self.base / "sample.torrent"
        torrent.write_bytes(lt.bencode({b"info": {
            b"name": b"sample.exe", b"length": 5, b"piece length": 16384,
            b"pieces": hashlib.sha1(b"hello").digest(),
        }}))
        info_hash = str(lt.load_torrent_file(str(torrent)).info_hashes.v1)
        folder = self.base / f"sample.exe [{info_hash[:12]}]"
        folder.mkdir()
        (folder / "sample.exe").write_bytes(b"hello")
        return self.engine.add_file(torrent)

    def until(self, condition):
        end = time.monotonic() + 5
        while time.monotonic() < end:
            item = self.engine.poll()[0]
            if condition(item):
                return item
            time.sleep(.02)
        self.fail(f"Unexpected final snapshot: {item}")

    def test_encryption_privacy_loss_and_reconnect(self):
        engine = self.engine
        identifier = engine.add_magnet("magnet:?xt=urn:btih:" + "a" * 40)
        settings = engine.session.get_settings()
        for key in ("enable_dht", "enable_lsd", "enable_natpmp", "enable_upnp"):
            self.assertFalse(settings[key])
        self.assertTrue(settings["anonymous_mode"])
        self.assertEqual(settings["allowed_enc_level"], int(lt.enc_level.rc4))
        for key in ("in_enc_policy", "out_enc_policy"):
            self.assertEqual(settings[key], int(lt.enc_policy.forced))
        self.assertTrue(engine.transfers[identifier].handle.flags() & lt.torrent_flags.disable_pex)
        self.assertEqual(settings["outgoing_interfaces"], "127.0.0.1")
        self.assertEqual(settings["listen_interfaces"], "127.0.0.1:49161")
        self.assertEqual(engine.session.get_ip_filter().access("2001:db8::1"), 1)
        self.addresses.return_value = ()
        self.assertEqual(engine.poll()[0].phase, "blocked")
        self.assertTrue(engine.session.is_paused())
        self.assertFalse(engine.session.get_settings()["enable_outgoing_tcp"])
        self.assertEqual(engine.session.get_settings()["listen_interfaces"], "")
        engine.pause(identifier, True)
        self.addresses.return_value = ("127.0.0.1",)
        self.assertTrue(engine.poll()[0].paused)
        self.assertFalse(engine.session.is_paused())
        engine.pause(identifier, False)
        self.assertEqual(engine.poll()[0].phase, "metadata")

    def test_finished_pauses_warns_and_scans_once(self):
        identifier = self.add_sample()
        item = self.until(lambda item: item.scan == "running")
        self.assertTrue(item.paused)
        self.assertIn("sample.exe", item.warning)
        self.scan.assert_called_once_with(item.folder)
        self.scan.return_value.poll.return_value = 0
        self.assertEqual(self.engine.poll()[0].scan, "finished")
        self.engine.pause(identifier, False)
        self.engine.configure(replace(self.prefs, encrypted_only=False))
        item = self.until(lambda item: item.phase == "seeding")
        self.assertEqual(item.scan, "finished")
        self.scan.assert_called_once()

    def test_failure_and_retry(self):
        self.scan.side_effect = FileNotFoundError()
        identifier = self.add_sample()
        self.until(lambda item: item.scan == "failed")
        self.scan.side_effect = None
        self.scan.return_value = Mock()
        self.scan.return_value.poll.return_value = 2
        self.engine.retry_scan(identifier)
        self.until(lambda item: item.scan == "failed")
        self.assertEqual(self.scan.call_count, 2)
        self.assertIn("Histórico", self.engine.notice)

    def test_optional_checks_and_auto_pause(self):
        self.engine.configure(replace(self.prefs, stop_finished=False, warn_files=False, defender=False))
        self.add_sample()
        item = self.until(lambda item: item.scan == "off")
        self.assertEqual(item.phase, "seeding")
        self.assertFalse(item.warning)
        self.scan.assert_not_called()
        self.engine.configure(self.prefs)
        self.assertTrue(self.until(lambda item: item.scan == "running").paused)


if __name__ == "__main__":
    unittest.main()
