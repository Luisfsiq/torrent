from dataclasses import asdict, replace
import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock, patch

import libtorrent as lt
from PySide6.QtWidgets import QApplication

from engine import Engine, Preferences, write_json
from flux import SettingsDialog
from security import Adapter, bound_addresses, check_metadata, suspicious, usable_address


class SecurityTests(unittest.TestCase):
    def test_address_families(self):
        for text in ("::", "::1", "fe80::1%12", "fe80::2", "::ffff:10.0.0.1", "ff02::1",
                     "0.0.0.0", "169.254.0.1", "127.0.0.1"):
            self.assertIsNone(usable_address(text), text)
        for text in ("fd12::1", "2001:db8::3", "10.0.0.1"):
            self.assertEqual(usable_address(text), text)

    def test_migration_and_policy(self):
        for legacy, mode in ((True, "require"), (False, "prefer")):
            prefs = Preferences.from_settings("folder", {"encrypted_only": legacy, "port": 15555})
            self.assertEqual(prefs.encryption, mode)
            self.assertEqual(prefs.port, 15555)
            self.assertNotIn("encrypted_only", asdict(prefs))
        for mode, policy in (("off", lt.enc_policy.disabled), ("prefer", lt.enc_policy.enabled),
                             ("require", lt.enc_policy.forced)):
            settings = Preferences("folder", encryption=mode).network()
            self.assertEqual(settings["in_enc_policy"], int(policy))
            self.assertEqual(settings["out_enc_policy"], int(policy))
            self.assertEqual(settings["prefer_rc4"], mode != "off")

    def test_reject_v2_and_alternative_paths(self):
        metadata = Mock()
        for content in ({b"file tree": {b"folder": {b"..": {b"x": {b"": {b"length": 1}}}}}},
                        {b"files": [{b"path": [b"ok"], b"path.utf-8": [b"C:\\x"]}]},
                        {b"files": [{b"path": [b"ok"], b"attr": b"l"}]},
                        {b"name.utf-8": b"../x"}):
            metadata.info_section.return_value = lt.bencode({b"name": b"test", **content})
            with self.assertRaises(ValueError):
                check_metadata(metadata, Path.cwd())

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
            dialog.encryption.setCurrentIndex(2)
            self.assertEqual(dialog.preferences(), replace(prefs, vpn="", privacy=True, encryption="require"))
            dialog.close()
            app.processEvents()


class SessionTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.prefs = Preferences(temp.name, vpn="test", privacy=True, encryption="require",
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

    def test_dual_stack_changes_and_strict_port(self):
        engine = self.engine
        self.addresses.return_value = ("127.0.0.1", "::1")
        engine.configure(replace(self.prefs, strict_port=True))
        settings = engine.session.get_settings()
        self.assertEqual(settings["listen_interfaces"], "127.0.0.1:49161,[::1]:49161")
        self.assertEqual(settings["outgoing_interfaces"], "127.0.0.1,::1")
        self.assertEqual(settings["max_retry_port_bind"], 0)
        self.assertFalse(settings["listen_system_port_fallback"])
        for addresses in (("::1",), ("127.0.0.1",), (), ("127.0.0.1", "::1")):
            self.addresses.return_value = addresses
            engine.poll()
            rules = engine.session.get_ip_filter()
            self.assertEqual(rules.access("2001:db8::42"), int("::1" not in addresses))
            self.assertEqual(rules.access("192.0.2.7"), int("127.0.0.1" not in addresses))
            self.assertEqual(engine.session.is_paused(), not addresses)
            if addresses:
                self.assertEqual(engine.session.get_settings()["outgoing_interfaces"], ",".join(addresses))

    @staticmethod
    def info(parts):
        return lt.bencode({b"name": b"sample", b"files": [{b"length": 5, b"path": parts}],
                           b"piece length": 16384, b"pieces": hashlib.sha1(b"hello").digest()})

    def test_reject_torrent_before_adding(self):
        torrent = self.base / "input.torrent"
        for parts in ([b"..", b"out"], [b"folder/../../out"], [b"\\absolute"], [b"C:out"],
                      [b"folder", b"target:stream"], [b"folder", b"NUL.txt"]):
            torrent.write_bytes(b"d4:info" + self.info(parts) + b"e")
            with self.assertRaises(ValueError):
                self.engine.add_file(torrent)
        self.assertFalse(self.engine.session.get_torrents())
        self.assertEqual(list(self.base.glob("*.torrent")), [torrent])

    def test_block_existing_hard_link(self):
        info = self.info([b"file"])
        torrent = self.base / "input.torrent"
        torrent.write_bytes(b"d4:info" + info + b"e")
        folder = self.base / f"sample [{hashlib.sha1(info).hexdigest()[:12]}]" / "sample"
        folder.mkdir(parents=True)
        os.link(torrent, folder / "file")
        with self.assertRaises(ValueError):
            self.engine.add_file(torrent)

    def test_magnet_metadata_gate(self):
        for display in ("..%2Fout", "C%3A%5Cout", "..%5Cout"):
            with self.assertRaises(ValueError):
                self.engine.add_magnet("magnet:?xt=urn:btih:" + "b" * 40 + "&dn=" + display)
        for parts, valid in (([b"..", b"out"], False), ([b"folder", b"test.txt"], True)):
            info = self.info(parts)
            identifier = self.engine.add_magnet("magnet:?xt=urn:btih:" + hashlib.sha1(info).hexdigest())
            transfer = self.engine.transfers[identifier]
            handle = transfer.handle
            self.assertTrue(handle.flags() & lt.torrent_flags.upload_mode)
            self.assertNotEqual(handle.status().save_path, transfer.record.folder)
            handle.set_metadata(info)
            self.assertEqual(handle.get_file_priorities(), [0])
            item = self.until(lambda item: item.phase != "metadata")
            current = self.engine.transfers[identifier]
            if valid:
                self.assertFalse(item.error)
                self.assertEqual(Path(current.handle.status().save_path), Path(item.folder))
                self.assertFalse(current.handle.flags() & lt.torrent_flags.upload_mode)
                self.assertEqual(current.handle.get_file_priorities(), [4])
            else:
                self.assertFalse(item.available)
                self.assertIsNone(current.handle)
                self.assertFalse(Path(item.folder).exists())
            self.engine.remove(identifier)

    def test_seed_ratio_and_manual_resume(self):
        self.engine.configure(replace(self.prefs, seed_ratio=1.0, defender=False))
        identifier = self.add_sample()
        self.until(lambda item: item.phase == "seeding")
        transfer = self.engine.transfers[identifier]
        status = Mock(is_finished=True, has_metadata=True, state=lt.torrent_status.states.seeding,
                      all_time_download=100, all_time_upload=99)
        status.errc.value.return_value = 0
        self.engine._security(transfer, status, 10)
        self.assertFalse(transfer.record.paused)
        status.all_time_upload = 100
        self.engine._security(transfer, status, 11)
        self.assertTrue(transfer.record.paused)
        self.engine.pause(identifier, False)
        self.engine._security(transfer, status, 12)
        self.assertFalse(transfer.record.paused)

    def test_finished_pauses_warns_and_scans_once(self):
        identifier = self.add_sample()
        item = self.until(lambda item: item.scan == "running")
        self.assertTrue(item.paused)
        self.assertIn("sample.exe", item.warning)
        self.scan.assert_called_once_with(item.folder)
        self.scan.return_value.poll.return_value = 0
        self.assertEqual(self.engine.poll()[0].scan, "finished")
        self.engine.pause(identifier, False)
        self.engine.configure(replace(self.prefs, encryption="prefer"))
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
