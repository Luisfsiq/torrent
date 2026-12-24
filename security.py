"""Local checks for the Windows client. No file names are passed to a shell."""
from dataclasses import dataclass
from ipaddress import ip_address
import os
from pathlib import Path, PureWindowsPath
import stat
import subprocess
import unicodedata
from urllib.parse import parse_qsl

import libtorrent as lt
from PySide6.QtNetwork import QNetworkInterface


INVALID_PATH = "Transferência bloqueada. Caminho de arquivo inválido ou inseguro."


def check_component(name):
    if isinstance(name, bytes):
        name = name.decode("utf-8", errors="replace")
    if (not isinstance(name, str) or not name or name in (".", "..")
            or "/" in name or "\\" in name or ":" in name or os.path.isreserved(name)):
        raise ValueError(INVALID_PATH)


def check_magnet(uri):
    for key, value in parse_qsl(uri[8:], max_num_fields=4096):
        if key.casefold() == "dn":
            check_component(value)


def check_destination(folder, parts=()):
    path = Path(folder)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError(INVALID_PATH)
    for part in parts:
        check_component(part)
    for part in (None, *parts):
        if part is not None:
            path /= part
        try:
            entry = path.lstat()
        except FileNotFoundError:
            break
        if (stat.S_ISLNK(entry.st_mode) or entry.st_reparse_tag == stat.IO_REPARSE_TAG_MOUNT_POINT
                or (stat.S_ISREG(entry.st_mode) and entry.st_nlink > 1)):
            raise ValueError(INVALID_PATH)


def check_metadata(metadata, folder):
    # libtorrent may normalize the file names. Inspect the original info dictionary too.
    info = lt.bdecode(metadata.info_section())
    if not isinstance(info, dict):
        raise ValueError(INVALID_PATH)

    def check_attrs(entry):
        if not isinstance(entry, dict) or b"symlink path" in entry:
            raise ValueError(INVALID_PATH)
        attrs = entry.get(b"attr", b"")
        if not isinstance(attrs, bytes) or b"l" in attrs:
            raise ValueError(INVALID_PATH)

    check_attrs(info)
    for key in (b"name", b"name.utf-8"):
        if key in info:
            check_component(info[key])
    entries = info.get(b"files", [])
    if not isinstance(entries, list):
        raise ValueError(INVALID_PATH)
    for entry in entries:
        check_attrs(entry)
        for key in (b"path", b"path.utf-8"):
            if key in entry:
                parts = entry[key]
                if not isinstance(parts, list) or not parts:
                    raise ValueError(INVALID_PATH)
                for part in parts:
                    check_component(part)
    trees = [info[b"file tree"]] if b"file tree" in info else []
    while trees:
        node = trees.pop()
        if not isinstance(node, dict):
            raise ValueError(INVALID_PATH)
        for key, child in node.items():
            if key == b"":
                check_attrs(child)
            else:
                check_component(key)
                trees.append(child)
    files = metadata.files()
    for index in range(files.num_files()):
        if files.file_flags(index) & lt.file_storage.flag_symlink:
            raise ValueError(INVALID_PATH)
        path = PureWindowsPath(files.file_path(index))
        if path.anchor or not path.parts:
            raise ValueError(INVALID_PATH)
        check_destination(folder, path.parts)


RISKY = frozenset("""
    .exe .bat .cmd .com .scr .msi .msp .msix .appx .pif .cpl .dll .sys .drv
    .ps1 .psm1 .vbs .vbe .js .jse .wsf .wsh .hta .reg .inf .jar .chm .sct
    .lnk .url .scf .iso .img .vhd .vhdx .docm .xlsm .pptm .xlam .one .py .pyw
""".split())


def suspicious(path):
    name = unicodedata.normalize("NFKC", PureWindowsPath(path).name).rstrip(" .")
    return (any(c in name for c in "\u202a\u202b\u202d\u202e\u2066\u2067\u2068")
            or ":" in name or PureWindowsPath(name).suffix.casefold() in RISKY)


def warning_for(metadata):
    files = metadata.files()
    examples = []
    count = 0
    for index in range(files.num_files()):
        path = files.file_path(index)
        if suspicious(path):
            count += 1
            if count <= 3:
                examples.append("".join(c if c.isprintable() else "?" for c in path)[-120:])
    if not count:
        return ""
    return (f"Arquivos que exigem atenção ({count})\n" + "\n".join(examples)
            + "\nConfirme a origem antes de abrir ou executar esses arquivos.")


@dataclass(frozen=True)
class Adapter:
    key: str
    name: str
    addresses: tuple[str, ...]

    @property
    def families(self):
        return " + ".join(sorted({f"IPv{ip_address(ip).version}" for ip in self.addresses}))


def usable_address(text):
    if "%" in text:
        return None
    try:
        ip = ip_address(text)
    except ValueError:
        return None
    if (ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or (ip.version == 6 and ip.ipv4_mapped is not None)):
        return None
    return str(ip)


def adapters():
    flag = QNetworkInterface.InterfaceFlag
    result = []
    for interface in QNetworkInterface.allInterfaces():
        flags = interface.flags()
        if flags & flag.IsLoopBack:
            continue
        addresses = []
        if flags & flag.IsUp and flags & flag.IsRunning:
            for entry in interface.addressEntries():
                ip = usable_address(entry.ip().toString())
                if ip:
                    addresses.append(ip)
        name = interface.humanReadableName()
        result.append(Adapter(f"{interface.name()}|{name}", name, tuple(sorted(set(addresses)))))
    return result


def bound_addresses(key):
    if not key:
        return ()
    try:
        interfaces = adapters()
    except (RuntimeError, OSError, ValueError):
        return ()
    others = {ip for item in interfaces if item.key != key for ip in item.addresses}
    return next((item.addresses for item in interfaces
                 if item.key == key and not others.intersection(item.addresses)), ())


def start_scan(folder):
    folder = Path(folder)
    if not folder.is_absolute() or not folder.is_dir() or folder.is_symlink() or folder.is_junction():
        raise OSError("Pasta indisponível ou redirecionada.")
    platform = Path(os.environ["ProgramData"]) / "Microsoft/Windows Defender/Platform/CurrentVersion"
    command = platform / "MpCmdRun.exe"
    if not command.is_file():
        command = Path(os.environ["ProgramFiles"]) / "Windows Defender/MpCmdRun.exe"
    return subprocess.Popen(
        [str(command), "-Scan", "-ScanType", "3", "-File", str(folder)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW, cwd=command.parent,
    )
