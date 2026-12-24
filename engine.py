from dataclasses import asdict, dataclass, field
import json
import math
import os
from pathlib import Path
import re
import time
from uuid import uuid4

import libtorrent as lt
from security import (INVALID_PATH, bound_addresses, check_component, check_destination,
                      check_magnet, check_metadata, start_scan, warning_for)


FLAGS = lt.torrent_flags
STATES = lt.torrent_status.states
RESUME_FLAGS = lt.save_resume_flags_t


def atomic_write(path: Path, data: bytes):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(data)
    temporary.replace(path)


def write_json(path: Path, value):
    atomic_write(path, json.dumps(value, ensure_ascii=False, indent=2).encode("utf-8"))


def share_ratio(status):
    return status.all_time_upload / max(1, status.all_time_download or status.total_wanted)


@dataclass(frozen=True)
class Preferences:
    folder: str
    port: int = 49161
    upload_kib: int = 0
    connections: int = 320
    router_mapping: bool = False
    privacy: bool = False
    encryption: str = "prefer"
    vpn: str = ""
    warn_files: bool = True
    defender: bool = True
    stop_finished: bool = True
    seed_ratio: float = 0
    strict_port: bool = False

    @classmethod
    def from_settings(cls, default_folder, stored):
        stored = dict(stored)
        stored.setdefault("folder", str(default_folder))
        if "encrypted_only" in stored:
            stored.setdefault("encryption", "require" if stored.pop("encrypted_only") else "prefer")
        return cls(**stored)

    def __post_init__(self):
        if self.encryption not in ("off", "prefer", "require"):
            raise ValueError("Modo de criptografia inválido.")
        if not 1024 <= self.port <= 65535 or not 0 <= self.seed_ratio <= 100:
            raise ValueError("Porta ou proporção de compartilhamento inválida.")

    def network(self, addresses=()):
        mapping = self.router_mapping and not self.privacy and not self.vpn
        policy = int({"off": lt.enc_policy.disabled, "prefer": lt.enc_policy.enabled,
                      "require": lt.enc_policy.forced}[self.encryption])
        settings = {
            "listen_interfaces": f"0.0.0.0:{self.port},[::]:{self.port}",
            "max_retry_port_bind": 0 if self.strict_port else 10,
            "listen_system_port_fallback": not self.strict_port,
            "apply_ip_filter_to_trackers": True,
            "upload_rate_limit": self.upload_kib * 1024,
            "connections_limit": self.connections,
            "torrent_connect_boost": min(48, self.connections),
            "enable_upnp": mapping,
            "enable_natpmp": mapping,
            "enable_dht": not self.privacy,
            "enable_lsd": not self.privacy and not self.vpn,
            "anonymous_mode": self.privacy,
            "ssrf_mitigation": True,
            "validate_https_trackers": True,
            "out_enc_policy": policy,
            "in_enc_policy": policy,
            "allowed_enc_level": int(lt.enc_level.rc4 if self.encryption == "require" else lt.enc_level.both),
            "prefer_rc4": self.encryption != "off",
        }
        if self.vpn:
            settings.update(
                listen_interfaces=",".join(f"[{ip}]:{self.port}" if ":" in ip else f"{ip}:{self.port}"
                                           for ip in addresses),
                outgoing_interfaces=",".join(addresses) or "127.0.0.1",
                enable_outgoing_tcp=bool(addresses), enable_incoming_tcp=bool(addresses),
                enable_outgoing_utp=bool(addresses), enable_incoming_utp=bool(addresses),
                enable_dht=bool(addresses) and not self.privacy,
                enable_ip_notifier=False, stop_tracker_timeout=0,
            )
        return settings


@dataclass
class Record:
    identifier: str
    name: str
    folder: str
    magnet: str = ""
    paused: bool = False
    completed: bool = False
    scan: str = ""
    target_reached: bool = False


@dataclass
class DownloadTrend:
    average: float = 0
    last_sample: float | None = None
    slow_since: float | None = None
    next_search: float = 0

    def reset(self):
        self.average = 0
        self.last_sample = self.slow_since = None

    def update(self, now: float, rate: int):
        # Polling also runs on UI actions. Weight samples by elapsed time.
        if self.last_sample is None or now - self.last_sample > 60:
            self.average = rate
            self.slow_since = None
        elif self.average == 0:
            self.average = rate
        else:
            weight = 1 - math.exp(-(now - self.last_sample) / 30)
            self.average += (rate - self.average) * weight
        self.last_sample = now

        if rate and rate >= self.average / 2:
            self.slow_since = None
        elif self.slow_since is None:
            self.slow_since = now
        elif not rate and now - self.slow_since >= 20:
            # Start a fresh ETA when data resumes after a stall.
            self.average = 0

    def needs_search(self, now: float):
        return (self.slow_since is not None and now - self.slow_since >= 20
                and now >= self.next_search)


@dataclass
class Transfer:
    record: Record
    handle: lt.torrent_handle | None = None
    restore_error: str = ""
    metadata_named: bool = False
    trend: DownloadTrend = field(default_factory=DownloadTrend)
    warning: str | None = None
    flushing: float | None = None
    scan_ready: bool = False


@dataclass(frozen=True)
class Snapshot:
    identifier: str
    name: str
    folder: str
    phase: str = "waiting"
    progress: float = 0
    size: int = 0
    down: int = 0
    up: int = 0
    peers: int = 0
    eta: int | None = None
    paused: bool = False
    error: str = ""
    available: bool = True
    done: bool = False
    seeds: int = 0
    warning: str = ""
    scan: str = ""
    ratio: float = 0


class Engine:
    def __init__(self, state_dir: Path, default_folder: Path):
        self.state_dir = state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.index = self.state_dir / "transfers.json"
        self.settings_file = self.state_dir / "settings.json"
        self.network_file = self.state_dir / "network.dat"
        self.preferences = Preferences(str(default_folder))
        if self.settings_file.exists():
            stored = json.loads(self.settings_file.read_text(encoding="utf-8"))
            self.preferences = Preferences.from_settings(default_folder, stored)

        self.transfers: dict[str, Transfer] = {}
        self.by_handle: dict[lt.torrent_handle, str] = {}
        self.pending: set[str] = set()
        self.last_save = time.monotonic()
        self.notice = ""
        self.scanner = None
        self.scanning = None
        self.addresses = bound_addresses(self.preferences.vpn)
        self.session = self._session()
        if self.index.exists():
            for item in json.loads(self.index.read_text(encoding="utf-8")):
                if self.preferences.stop_finished and item.get("completed") and not item.get("paused"):
                    item.setdefault("target_reached", True)
                self._restore(Record(**item))

    @property
    def blocked(self):
        return bool(self.preferences.vpn and not self.addresses)

    def _session(self):
        params = lt.session_params()
        if self.network_file.exists():
            try:
                params = lt.read_session_params(self.network_file.read_bytes())
            except (RuntimeError, OSError):
                pass
        if self.preferences.vpn:
            rules = lt.ip_filter()
            if not any(":" in ip for ip in self.addresses):
                rules.add_rule("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 1)
            if not any(":" not in ip for ip in self.addresses):
                rules.add_rule("0.0.0.0", "255.255.255.255", 1)
            params.ip_filter = rules
        category = lt.alert.category_t
        params.settings = {
            **self.preferences.network(self.addresses),
            "user_agent": f"Fluxo/1.0 libtorrent/{lt.version}",
            "download_rate_limit": 0,
            "connection_speed": 48,
            # Allow short disk stalls and keep fast, distant peers supplied with requests.
            "max_queued_disk_bytes": 32 * 1024 * 1024,
            "max_out_request_queue": 1024,
            # Let libtorrent replace a small fraction of peers near capacity.
            "peer_turnover_interval": 90,
            "peer_turnover_cutoff": 90,
            "peer_turnover": 4,
            "alert_mask": int(category.error_notification | category.status_notification |
                              category.storage_notification),
        }
        session = lt.session(params)
        if self.blocked:
            session.pause()
        return session

    def _file(self, identifier: str, extension: str):
        return self.state_dir / f"{identifier}.{extension}"

    def _save_index(self):
        write_json(self.index, [asdict(transfer.record) for transfer in self.transfers.values()])

    def _start(self, record: Record, params: lt.add_torrent_params):
        check_destination(record.folder)
        if params.renamed_files:
            raise ValueError(INVALID_PATH)
        if params.ti is None:
            # Magnet bootstrap must never request payload or access the user's target tree.
            if record.magnet:
                check_magnet(record.magnet)
            params.save_path = str(self.state_dir / ("metadata-" + uuid4().hex))
            params.flags |= FLAGS.upload_mode | FLAGS.default_dont_download
            params.file_priorities = []
            params.piece_priorities = []
        else:
            check_metadata(params.ti, record.folder)
            params.save_path = record.folder
        params.flags |= FLAGS.duplicate_is_error
        params.flags |= FLAGS.apply_ip_filter
        params.flags &= ~FLAGS.auto_managed
        if self.preferences.privacy:
            params.flags |= FLAGS.disable_pex
        else:
            params.flags &= ~FLAGS.disable_pex
        if record.paused or self.blocked:
            params.flags |= FLAGS.paused
        else:
            params.flags &= ~FLAGS.paused
        # Also clear the old per-torrent cap stored in resume files.
        params.max_connections = -1
        handle = self.session.add_torrent(params)
        if params.ti is not None:
            record.name = params.ti.name()
        self.transfers[record.identifier] = Transfer(record, handle, metadata_named=params.ti is not None)
        self.by_handle[handle] = record.identifier
        return handle

    def _restore(self, record: Record):
        resume = self._file(record.identifier, "resume")
        if resume.exists():
            try:
                self._start(record, lt.read_resume_data(resume.read_bytes()))
                return
            except (RuntimeError, OSError, ValueError):
                pass
        try:
            params = (
                lt.parse_magnet_uri(record.magnet) if record.magnet
                else lt.load_torrent_file(str(self._file(record.identifier, "torrent")))
            )
            self._start(record, params)
        except (RuntimeError, OSError, ValueError) as error:
            self.transfers[record.identifier] = Transfer(record, restore_error=str(error))

    def add_magnet(self, magnet: str):
        magnet = magnet.strip()
        if not magnet.lower().startswith("magnet:?"):
            raise ValueError("Cole um link que comece com magnet:? para adicionar o download.")
        magnet = "magnet:?" + magnet[8:]
        check_magnet(magnet)
        try:
            params = lt.parse_magnet_uri(magnet)
        except RuntimeError as error:
            raise ValueError("O link magnet não contém um identificador BitTorrent válido.") from error
        if params.name:
            check_component(params.name)
        return self._add(params, magnet=magnet)

    def add_file(self, path: Path):
        with path.open("rb") as source:
            data = source.read(32 * 1024 * 1024 + 1)
        if len(data) > 32 * 1024 * 1024:
            raise ValueError("O arquivo .torrent ultrapassa 32 MiB de metadados.")
        try:
            params = lt.load_torrent_buffer(data)
        except RuntimeError as error:
            raise ValueError(f"O arquivo {path.name} não contém um torrent válido.") from error
        return self._add(params, data=data)

    def _add(self, params: lt.add_torrent_params, magnet="", data: bytes | None = None):
        hashes = params.info_hashes
        info_hash = str(hashes.v1 if hashes.has_v1() else hashes.v2)
        name = params.ti.name() if params.ti else (params.name or f"Torrent {info_hash[:12]}")
        safe_name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name)[:72].strip(" .") or "Torrent"
        if os.path.isreserved(safe_name):
            safe_name = f"_{safe_name}"
        folder = Path(self.preferences.folder) / f"{safe_name} [{info_hash[:12]}]"
        record = Record(uuid4().hex, name, str(folder), magnet)
        folder.parent.mkdir(parents=True, exist_ok=True)
        original = self._file(record.identifier, "torrent")
        try:
            handle = self._start(record, params)
        except RuntimeError as error:
            description = str(error).lower()
            if "already exists" in description or "duplicate" in description:
                raise ValueError("Este torrent já está na sua lista de transferências.") from error
            raise
        try:
            if data is not None:
                atomic_write(original, data)
            self._save_index()
        except OSError:
            self.session.remove_torrent(handle)
            del self.by_handle[handle]
            del self.transfers[record.identifier]
            original.unlink(missing_ok=True)
            raise
        return record.identifier

    def configure(self, preferences: Preferences):
        Path(preferences.folder).mkdir(parents=True, exist_ok=True)
        old = self.preferences
        restart = (old.privacy != preferences.privacy or old.encryption != preferences.encryption
                   or old.vpn != preferences.vpn or old.strict_port != preferences.strict_port)
        write_json(self.settings_file, asdict(preferences))
        if restart:
            self._restart(preferences, bound_addresses(preferences.vpn))
        else:
            self.session.apply_settings(preferences.network(self.addresses))
            self.preferences = preferences
        if (preferences.stop_finished, preferences.seed_ratio) != (old.stop_finished, old.seed_ratio):
            for transfer in self.transfers.values():
                transfer.record.target_reached = False
            self._save_security()

    def _restart(self, preferences, addresses):
        # A settings update alone leaves existing peer sockets connected.
        self.close()
        records = [item.record for item in self.transfers.values()]
        self.transfers.clear()
        self.by_handle.clear()
        self.pending.clear()
        self.preferences = preferences
        self.addresses = addresses
        self.session = self._session()
        for record in records:
            self._restore(record)

    def pause(self, identifier: str, paused: bool):
        transfer = self.transfers[identifier]
        old_pause = transfer.record.paused
        old_target = transfer.record.target_reached
        if not paused and transfer.record.completed and not self.preferences.seed_ratio:
            transfer.record.target_reached = True
        transfer.record.paused = paused
        try:
            self._save_index()
        except OSError:
            transfer.record.paused = old_pause
            transfer.record.target_reached = old_target
            raise
        if transfer.handle is not None:
            transfer.trend.reset()
            if paused:
                transfer.handle.pause()
            elif not self.blocked:
                transfer.handle.clear_error()
                transfer.handle.resume()

    def remove(self, identifier: str):
        remaining = self.transfers.copy()
        transfer = remaining.pop(identifier)
        write_json(self.index, [asdict(item.record) for item in remaining.values()])
        self.transfers = remaining
        self.pending.discard(identifier)
        if transfer.handle is not None:
            del self.by_handle[transfer.handle]
            self.session.remove_torrent(transfer.handle)
        for extension in ("torrent", "resume"):
            self._file(identifier, extension).unlink(missing_ok=True)

    def _request_resume(self, flags):
        for identifier, transfer in self.transfers.items():
            if transfer.metadata_named and transfer.handle is not None and identifier not in self.pending:
                transfer.handle.save_resume_data(flags | RESUME_FLAGS.save_info_dict)
                self.pending.add(identifier)

    def _alerts(self):
        for alert in self.session.pop_alerts():
            if isinstance(alert, lt.cache_flushed_alert):
                transfer = self.transfers.get(self.by_handle.get(alert.handle))
                if transfer and transfer.flushing is not None:
                    transfer.flushing = None
                    transfer.scan_ready = True
            elif isinstance(alert, (lt.save_resume_data_alert, lt.save_resume_data_failed_alert)):
                identifier = self.by_handle.get(alert.handle)
                if identifier is None:
                    continue
                self.pending.discard(identifier)
                if isinstance(alert, lt.save_resume_data_alert):
                    try:
                        atomic_write(self._file(identifier, "resume"), lt.write_resume_data_buf(alert.params))
                    except OSError as error:
                        self.notice = f"Falha ao salvar o progresso: {error}"
            elif isinstance(alert, lt.torrent_finished_alert):
                identifier = self.by_handle.get(alert.handle)
                if identifier is not None and self.transfers[identifier].metadata_named and identifier not in self.pending:
                    alert.handle.save_resume_data(RESUME_FLAGS.save_info_dict)
                    self.pending.add(identifier)
            elif isinstance(alert, lt.listen_failed_alert) and self.preferences.strict_port:
                self.notice = f"Falha ao escutar na porta {self.preferences.port}. Confira a aba Geral."

    def poll(self):
        if self.preferences.vpn:
            addresses = bound_addresses(self.preferences.vpn)
            if addresses != self.addresses:
                self._restart(self.preferences, addresses)
        self._alerts()
        self._poll_scan()
        now = time.monotonic()
        if now - self.last_save >= 20:
            self._request_resume(RESUME_FLAGS.only_if_modified)
            self.last_save = now
        return [self._snapshot(item, now) for item in self.transfers.values()]

    def _save_security(self):
        try:
            self._save_index()
        except OSError as error:
            self.notice = f"Não foi possível salvar o estado de segurança. {error}"

    def _poll_scan(self):
        if self.scanner is None:
            return
        code = self.scanner.poll()
        if code is None:
            return
        transfer = self.transfers.get(self.scanning)
        self.scanner = self.scanning = None
        if transfer is not None and transfer.record.completed:
            transfer.record.scan = "finished" if code == 0 else "failed"
            if code != 0:
                self.notice = "Confira o Histórico de proteção do Windows. O Defender requer atenção."
            self._save_security()

    def retry_scan(self, identifier):
        transfer = self.transfers[identifier]
        if self.preferences.defender and transfer.record.completed and transfer.record.scan:
            transfer.record.scan = ""
            self._save_security()

    def _security(self, transfer, status, now):
        record = transfer.record
        if self.preferences.warn_files and status.has_metadata and transfer.warning is None:
            metadata = transfer.handle.torrent_file()
            if metadata is not None:
                transfer.warning = warning_for(metadata)
                if transfer.warning:
                    self.notice = "Atenção aos tipos de arquivo. Passe o mouse sobre o nome destacado."

        if not status.is_finished:
            if record.completed and status.state == STATES.downloading:
                record.completed = False
                record.target_reached = False
                record.scan = ""
                transfer.flushing = None
                transfer.scan_ready = False
                if self.scanning == record.identifier:
                    self.scanning = None
                self._save_security()
            return ""
        if status.state not in (STATES.seeding, STATES.finished) or status.errc.value():
            return ""
        reached = (self.preferences.stop_finished and not record.target_reached
                   and share_ratio(status) >= self.preferences.seed_ratio)
        if not record.completed or reached:
            record.completed = True
            if reached:
                record.target_reached = True
            if reached and not record.paused:
                transfer.handle.pause()
                record.paused = True
            self._save_security()
        if self.scanning == record.identifier:
            return "running"
        if record.scan:
            return record.scan
        if not self.preferences.defender:
            return "off"
        # Wait for the disk cache before handing the folder to Defender.
        try:
            if transfer.scan_ready and self.scanner is None:
                transfer.scan_ready = False
                self.scanner = start_scan(record.folder)
                self.scanning = record.identifier
                return "running"
            if not transfer.scan_ready:
                if transfer.flushing is None:
                    transfer.handle.flush_cache()
                    transfer.flushing = now
                elif now - transfer.flushing > 120:
                    raise OSError("Tempo esgotado ao gravar os arquivos.")
        except (OSError, RuntimeError, ValueError, KeyError) as error:
            self.notice = f"Verificação indisponível. {error}"
            transfer.flushing = None
            record.scan = "failed"
            self._save_security()
            return "failed"
        return "pending"

    def _check_speed(self, transfer: Transfer, status, now: float):
        trend = transfer.trend
        trend.update(now, status.download_payload_rate)
        if not trend.needs_search(now) or status.connect_candidates:
            return
        if not status.announcing_to_dht or status.flags & FLAGS.disable_dht:
            return
        # Only search when we know the torrent is public. Leave tracker schedules alone.
        trend.next_search = now + 300
        metadata = transfer.handle.torrent_file()
        if metadata is not None and not metadata.priv():
            transfer.handle.force_dht_announce()

    def _snapshot(self, transfer: Transfer, now: float):
        record = transfer.record
        if transfer.handle is None:
            return Snapshot(record.identifier, record.name, record.folder, "error",
                            error=transfer.restore_error, available=False)
        status = transfer.handle.status(0)
        if status.has_metadata and not transfer.metadata_named:
            metadata = transfer.handle.torrent_file()
            if metadata is not None:
                # Re-add only after checking the original metadata and final paths.
                old = transfer.handle
                old.pause()
                self.session.remove_torrent(old)
                del self.by_handle[old]
                transfer.handle = None
                try:
                    params = lt.parse_magnet_uri(record.magnet)
                    params.ti = metadata
                    handle = self._start(record, params)
                except (OSError, ValueError, RuntimeError) as error:
                    transfer.restore_error = str(error)
                else:
                    handle.save_resume_data(RESUME_FLAGS.save_info_dict)
                    self.pending.add(record.identifier)
                    self._save_security()
                return self._snapshot(self.transfers[record.identifier], now)
        scan = self._security(transfer, status, now)
        done = status.is_finished
        error = status.errc.message() if status.errc.value() else ""
        phase = "waiting"
        if error:
            phase = "error"
        elif record.paused:
            phase = "paused"
        elif self.blocked:
            phase = "blocked"
        elif status.state in (STATES.checking_files, STATES.checking_resume_data, STATES.queued_for_checking):
            phase = "checking"
        elif done:
            phase = "seeding"
        elif not status.has_metadata:
            phase = "metadata"
        elif status.download_payload_rate:
            phase = "downloading"

        eta = None
        if phase in ("waiting", "downloading") and not status.flags & FLAGS.paused:
            self._check_speed(transfer, status, now)
            if phase == "downloading":
                remaining = max(0, status.total_wanted - status.total_wanted_done)
                eta = int(remaining / max(1, transfer.trend.average))
        else:
            transfer.trend.reset()
        return Snapshot(
            record.identifier, record.name, record.folder, phase, status.progress,
            status.total_wanted, status.download_payload_rate, status.upload_payload_rate,
            status.num_peers, eta, record.paused, error, True, done, status.num_seeds,
            (transfer.warning or "") if self.preferences.warn_files else "", scan,
            share_ratio(status) if done else 0,
        )

    def close(self):
        self.session.pause()
        # Drain periodic saves before requesting a final snapshot with a disk flush.
        self._drain_saves(time.monotonic() + 1)
        self._request_resume(RESUME_FLAGS.flush_disk_cache)
        self._drain_saves(time.monotonic() + 4)
        try:
            state = self.session.save_state(lt.save_state_flags_t.save_dht_state)
            atomic_write(self.network_file, lt.bencode(state))
        except (OSError, RuntimeError) as error:
            self.notice = f"Falha ao salvar o estado da rede: {error}"
        self.session = None

    def _drain_saves(self, deadline: float):
        while self.pending and time.monotonic() < deadline:
            self.session.wait_for_alert(80)
            self._alerts()
