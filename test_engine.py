from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import libtorrent as lt

from engine import Engine, Preferences, Record, Transfer


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.engine = Engine.__new__(Engine)
        self.engine.preferences = Preferences("folder", warn_files=False)
        handle = Mock()
        handle.torrent_file.return_value.priv.return_value = False
        self.transfer = Transfer(Record("id", "test", "folder"), handle, metadata_named=True)
        self.status = handle.status.return_value
        self.status.errc.value.return_value = 0
        self.status.state = lt.torrent_status.states.downloading
        self.status.flags = 0
        self.status.is_finished = False
        self.status.has_metadata = self.status.announcing_to_dht = True
        self.status.connect_candidates = 0
        self.status.total_wanted = 100_000
        self.status.total_wanted_done = 0
        self.search = handle.force_dht_announce

    def sample(self, now, rate):
        self.status.download_payload_rate = rate
        return self.engine._snapshot(self.transfer, now)

    def test_short_dip_keeps_current_speed_and_smooths_eta(self):
        self.sample(0, 1000)
        item = self.sample(1, 100)
        self.assertEqual(item.down, 100)
        self.assertTrue(100 < item.eta < 110)
        self.sample(15, 1000)
        self.sample(25, 100)
        self.search.assert_not_called()

    def test_sustained_drop_waits_for_candidates_and_limits_searches(self):
        self.sample(0, 1000)
        self.sample(1, 100)
        self.sample(20, 100)
        self.status.connect_candidates = 1
        self.sample(21, 100)
        self.search.assert_not_called()
        self.status.connect_candidates = 0
        self.sample(22, 100)
        for now in range(23, 322):
            self.sample(now, 0)
        self.search.assert_called_once()
        self.sample(322, 0)
        self.assertEqual(self.search.call_count, 2)
        self.assertEqual(self.sample(323, 500).eta, 200)

    def test_private_or_disabled_dht_never_searches(self):
        self.transfer.handle.torrent_file.return_value.priv.return_value = True
        self.sample(0, 0)
        self.sample(20, 0)
        self.transfer.handle.torrent_file.return_value.priv.return_value = False
        self.status.flags = lt.torrent_flags.disable_dht
        for now in range(21, 330):
            self.sample(now, 0)
        self.status.flags = 0
        self.status.announcing_to_dht = False
        self.sample(330, 0)
        self.search.assert_not_called()

    def test_pause_clears_slow_period(self):
        self.sample(0, 0)
        self.transfer.record.paused = True
        self.sample(25, 0)
        self.transfer.record.paused = False
        self.sample(26, 0)
        self.search.assert_not_called()
        self.sample(46, 0)
        self.search.assert_called_once()


class NetworkTests(unittest.TestCase):
    def test_native_session_and_resume_with_old_limit(self):
        network = Preferences.network

        def local(preferences, addresses=()):
            return network(preferences, addresses) | {
                "listen_interfaces": "127.0.0.1:0", "enable_dht": False, "enable_lsd": False,
            }

        with TemporaryDirectory() as folder, patch.object(Preferences, "network", local):
            engine = Engine(Path(folder), Path(folder))
            try:
                params = lt.parse_magnet_uri("magnet:?xt=urn:btih:" + "a" * 40)
                params.max_connections = 160
                handle = engine._start(Record("id", "test", folder, paused=True), params)
                self.assertGreater(handle.max_connections(), 160)
                settings = engine.session.get_settings()
                self.assertEqual(settings["download_rate_limit"], 0)
                self.assertEqual(settings["connections_limit"], 320)
                self.assertEqual(settings["max_queued_disk_bytes"], 32 * 1024 * 1024)
                self.assertEqual(settings["max_out_request_queue"], 1024)
                engine.configure(Preferences(folder, connections=40, upload_kib=512))
                settings = engine.session.get_settings()
                self.assertEqual(settings["connections_limit"], 40)
                self.assertEqual(settings["torrent_connect_boost"], 40)
                self.assertEqual(settings["upload_rate_limit"], 512 * 1024)
            finally:
                engine.close()
