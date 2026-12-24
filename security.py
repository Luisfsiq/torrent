"""Local checks for the Windows client. No file names are passed to a shell."""
from dataclasses import dataclass
from ipaddress import IPv4Address
import os
from pathlib import Path, PureWindowsPath
import subprocess
import unicodedata

from PySide6.QtNetwork import QNetworkInterface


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
                ip = IPv4Address(entry.ip().toIPv4Address())
                if not (ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_multicast):
                    addresses.append(str(ip))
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
