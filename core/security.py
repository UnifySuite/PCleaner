"""Motor de análisis de seguridad, malware, spyware y persistencia en Windows."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
from enum import Enum
import glob
import os
import re
import shlex
import subprocess
import sys
from typing import Dict, List, Optional, Tuple

import psutil
from PyQt6.QtCore import QThread, pyqtSignal

from core.safety import SafetyLevel, assess_path_safety
from core.trash import TrashResult, move_to_recycle_bin

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover
    winreg = None  # type: ignore[assignment]


_CREATE_NO_WINDOW = 0x08000000

_CRITICAL_WINDOWS_PROCESSES = {
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "winlogon.exe",
    "dwm.exe",
    "explorer.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "conhost.exe",
    "dllhost.exe",
    "runtimebroker.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
}

_IMPERSONATED_SYSTEM_EXES = {
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "services.exe",
    "winlogon.exe",
    "smss.exe",
    "explorer.exe",
}

_LOLBIN_EXES = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "rundll32.exe",
    "regsvr32.exe",
}

_DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|jpg|jpeg|png|txt|zip|rar)\.(exe|scr|com|bat|cmd|vbs|js|pif)$",
    re.IGNORECASE,
)

_LOLBIN_ENCODED_RE = re.compile(
    r"(?:^|\s)(?:-enc|-encodedcommand)\b|frombase64string",
    re.IGNORECASE,
)

_LOLBIN_URL_RE = re.compile(r"https?://", re.IGNORECASE)

_SCRIPT_EXTENSIONS = {".vbs", ".bat", ".cmd", ".ps1", ".js", ".jse", ".vbe", ".wsf", ".hta"}

_SECURITY_HOSTS_KEYWORDS = (
    "microsoft.com",
    "windowsupdate",
    "virustotal",
    "malwarebytes",
    "defender",
    "kaspersky",
    "avast",
    "bitdefender",
    "eset",
)

_LOCAL_HOSTS_EXACT = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
}

# Caché en memoria: (ruta_normalizada, mtime_ns, size) -> bool
_SIGNATURE_CACHE: Dict[Tuple[str, int, int], bool] = {}


class ThreatSeverity(str, Enum):
    CLEAN = "clean"
    ADVISORY = "advisory"
    HIGH = "high"


@dataclass(frozen=True)
class DefenderStatus:
    available: bool
    mpcmdrun_path: Optional[str]
    realtime_enabled: bool
    signatures_age_days: Optional[int]
    summary_badge: str
    detail: str


@dataclass(frozen=True)
class SecurityFinding:
    id: str
    title: str
    category: str
    severity: ThreatSeverity
    path: Optional[str]
    pid: Optional[int]
    reason: str
    recommendation: str
    can_quarantine_to_bin: bool
    can_terminate_process: bool


# Estructuras Win32 para WinVerifyTrust (compatibles con 64 bits)
class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszFilePath", wintypes.LPCWSTR),
        ("hFile", wintypes.HANDLE),
        ("pgKnownSubject", ctypes.POINTER(_GUID)),
    ]


class _WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", wintypes.LPCWSTR),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


_WINTRUST_ACTION_GENERIC_VERIFY_V2 = _GUID(
    0x00AAC56B,
    0xCD44,
    0x11D0,
    (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
)


def is_trusted_os_binary_path(path: str) -> bool:
    """Indica si `path` pertenece a rutas estructurales confiables del sistema Windows."""
    if not path:
        return False
    norm = os.path.normcase(os.path.abspath(path))
    win_root = os.path.normcase(os.path.abspath(os.environ.get("SystemRoot", r"C:\Windows")))
    temp_dir = os.path.join(win_root, "temp")
    if norm == temp_dir or norm.startswith(temp_dir + os.sep):
        return False

    if norm == os.path.join(win_root, "explorer.exe"):
        return True

    trusted_roots = [
        os.path.join(win_root, "system32"),
        os.path.join(win_root, "syswow64"),
        os.path.join(win_root, "winsxs"),
        os.path.join(win_root, "systemapps"),
        os.path.join(win_root, "immersivecontrolpanel"),
        os.path.normcase(os.path.abspath(r"C:\Program Files\WindowsApps")),
        os.path.normcase(os.path.abspath(r"C:\Program Files\Windows Defender")),
        os.path.normcase(os.path.abspath(r"C:\ProgramData\Microsoft\Windows Defender")),
    ]
    prog_files = os.environ.get("ProgramFiles")
    if prog_files:
        trusted_roots.append(os.path.normcase(os.path.abspath(os.path.join(prog_files, "WindowsApps"))))
        trusted_roots.append(os.path.normcase(os.path.abspath(os.path.join(prog_files, "Windows Defender"))))

    return any(norm == root or norm.startswith(root + os.sep) for root in trusted_roots)


def verify_embedded_signature(file_path: str) -> bool:
    """Verifica firma Authenticode incrustada mediante WinVerifyTrust (con caché)."""
    if sys.platform != "win32" or not file_path or not os.path.isfile(file_path):
        return False

    abs_path = os.path.abspath(file_path)
    try:
        st = os.stat(abs_path)
        cache_key = (os.path.normcase(abs_path), st.st_mtime_ns, st.st_size)
    except OSError:
        return False

    if cache_key in _SIGNATURE_CACHE:
        return _SIGNATURE_CACHE[cache_key]

    result = False
    try:
        wintrust = ctypes.windll.wintrust
        wintrust.WinVerifyTrust.argtypes = [
            wintypes.HWND,
            ctypes.POINTER(_GUID),
            ctypes.POINTER(_WINTRUST_DATA),
        ]
        wintrust.WinVerifyTrust.restype = ctypes.c_long

        file_info = _WINTRUST_FILE_INFO(
            ctypes.sizeof(_WINTRUST_FILE_INFO),
            abs_path,
            None,
            None,
        )
        trust_data = _WINTRUST_DATA()
        trust_data.cbStruct = ctypes.sizeof(_WINTRUST_DATA)
        trust_data.dwUIChoice = 2  # WTD_UI_NONE
        trust_data.fdwRevocationChecks = 0  # WTD_REVOKE_NONE
        trust_data.dwUnionChoice = 1  # WTD_CHOICE_FILE
        trust_data.pFile = ctypes.pointer(file_info)
        trust_data.dwProvFlags = 0x00000410  # WTD_USE_DEFAULT_OSVER_CHECK | WTD_CACHE_ONLY_URL_RETRIEVAL
        trust_data.dwStateAction = 1  # WTD_STATEACTION_VERIFY

        try:
            status = wintrust.WinVerifyTrust(
                None,
                ctypes.byref(_WINTRUST_ACTION_GENERIC_VERIFY_V2),
                ctypes.byref(trust_data),
            )
            result = status == 0
        finally:
            trust_data.dwStateAction = 2  # WTD_STATEACTION_CLOSE
            wintrust.WinVerifyTrust(
                None,
                ctypes.byref(_WINTRUST_ACTION_GENERIC_VERIFY_V2),
                ctypes.byref(trust_data),
            )
    except OSError:
        result = False

    _SIGNATURE_CACHE[cache_key] = result
    return result


def _is_signed_or_trusted(path: str) -> bool:
    if not path:
        return False
    if is_trusted_os_binary_path(path):
        return True
    return verify_embedded_signature(path)


def get_defender_status() -> DefenderStatus:
    """Detecta la disponibilidad de MpCmdRun.exe y el estado de protección en tiempo real."""
    if sys.platform != "win32":
        return DefenderStatus(
            available=False,
            mpcmdrun_path=None,
            realtime_enabled=False,
            signatures_age_days=None,
            summary_badge="No disponible",
            detail="Windows Defender solo está disponible en Windows.",
        )

    platform_matches = sorted(
        p for p in glob.glob(r"C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe") if os.path.isfile(p)
    )
    fallback_path = os.path.join(
        os.environ.get("ProgramFiles", r"C:\Program Files"),
        "Windows Defender",
        "MpCmdRun.exe",
    )
    mpcmd = platform_matches[-1] if platform_matches else (fallback_path if os.path.isfile(fallback_path) else None)

    realtime_enabled = True
    if winreg is not None:
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "DisableRealtimeMonitoring")
                realtime_enabled = int(val) == 0
        except FileNotFoundError:
            realtime_enabled = True
        except OSError:
            realtime_enabled = True

    if not mpcmd:
        return DefenderStatus(
            available=False,
            mpcmdrun_path=None,
            realtime_enabled=realtime_enabled,
            signatures_age_days=None,
            summary_badge="No detectado",
            detail="No se encontró MpCmdRun.exe en este equipo.",
        )

    if realtime_enabled:
        return DefenderStatus(
            available=True,
            mpcmdrun_path=mpcmd,
            realtime_enabled=True,
            signatures_age_days=None,
            summary_badge="Protegido",
            detail="Protección en tiempo real activa y motor de análisis listo.",
        )

    return DefenderStatus(
        available=True,
        mpcmdrun_path=mpcmd,
        realtime_enabled=False,
        signatures_age_days=None,
        summary_badge="Desactivado",
        detail="La protección en tiempo real de Windows Defender aparece desactivada.",
    )


def _extract_executable_from_command(command: str) -> str:
    """Extrae la ruta del ejecutable o script principal desde un comando de inicio."""
    cmd = (command or "").strip()
    if not cmd:
        return ""
    if cmd.startswith('"'):
        end_q = cmd.find('"', 1)
        if end_q > 1:
            return os.path.expandvars(cmd[1:end_q])

    # Intentar localizar una extensión conocida por si la ruta tiene espacios sin comillas
    ext_match = re.match(r"^(.+?\.(?:exe|com|bat|cmd|vbs|ps1|js|scr|msi|lnk))\b", cmd, re.IGNORECASE)
    if ext_match:
        return os.path.expandvars(ext_match.group(1).strip())

    try:
        tokens = shlex.split(cmd, posix=False)
        if tokens:
            return os.path.expandvars(tokens[0].strip('"'))
    except ValueError:
        pass

    return os.path.expandvars(cmd.split()[0].strip('"'))


def _resolve_shortcut_target(lnk_path: str) -> str:
    """Intenta resolver el destino real de un acceso directo .lnk en Windows."""
    if sys.platform != "win32" or not os.path.isfile(lnk_path):
        return lnk_path
    try:
        escaped = lnk_path.replace("'", "''")
        res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"(New-Object -ComObject WScript.Shell).CreateShortcut('{escaped}').TargetPath",
            ],
            capture_output=True,
            text=True,
            timeout=3,
            creationflags=_CREATE_NO_WINDOW,
        )
        target = (res.stdout or "").strip()
        if target:
            return target
    except Exception:
        pass
    return lnk_path


def _is_temp_or_recycle_path(norm_path: str) -> bool:
    return (
        "\\appdata\\local\\temp\\" in norm_path
        or "\\windows\\temp\\" in norm_path
        or "$recycle.bin" in norm_path
    )


def _is_downloads_or_public_path(norm_path: str) -> bool:
    return "\\downloads\\" in norm_path or "\\users\\public\\" in norm_path


def audit_running_processes() -> List[SecurityFinding]:
    """Audita procesos activos buscando suplantación, LOLBins sospechosos o ejecución en Temp."""
    findings: List[SecurityFinding] = []
    own_pid = os.getpid()
    win_root = os.path.normcase(os.path.abspath(os.environ.get("SystemRoot", r"C:\Windows")))

    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        try:
            pid = int(proc.info.get("pid") or 0)
            if pid == own_pid or pid <= 4:
                continue
            name = (proc.info.get("name") or "").strip()
            exe = (proc.info.get("exe") or "").strip()
            cmdline_list = proc.info.get("cmdline") or []
            cmdline = " ".join(str(x) for x in cmdline_list) if cmdline_list else ""
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

        if not name:
            continue

        name_lower = name.lower()
        norm_exe = os.path.normcase(os.path.abspath(exe)) if exe else ""
        can_terminate = name_lower not in _CRITICAL_WINDOWS_PROCESSES and pid != own_pid
        can_quarantine = bool(
            exe
            and os.path.isfile(exe)
            and not is_trusted_os_binary_path(exe)
            and assess_path_safety(exe, is_dir=False).can_delete
        )

        # 1. Suplantación de proceso crítico de Windows fuera de C:\Windows\
        if name_lower in _IMPERSONATED_SYSTEM_EXES and norm_exe and not norm_exe.startswith(win_root + os.sep):
            findings.append(
                SecurityFinding(
                    id=f"proc_imp_{pid}",
                    title=f"Posible suplantación: {name}",
                    category="Procesos Activos",
                    severity=ThreatSeverity.HIGH,
                    path=exe,
                    pid=pid,
                    reason=(
                        f"El proceso usa el nombre crítico de Windows '{name}', pero se ejecuta "
                        "fuera de la carpeta oficial de Windows."
                    ),
                    recommendation="Verifica su firma y ubicación; si no lo reconoces, finaliza y envíalo a la Papelera.",
                    can_quarantine_to_bin=can_quarantine,
                    can_terminate_process=True,
                )
            )
            continue

        # 2. LOLBin con parámetros ofuscados o descarga remota
        if name_lower in _LOLBIN_EXES and cmdline:
            has_enc = bool(_LOLBIN_ENCODED_RE.search(cmdline))
            has_remote_lolbin = name_lower in {"mshta.exe", "wscript.exe", "cscript.exe", "regsvr32.exe"} and bool(
                _LOLBIN_URL_RE.search(cmdline)
            )
            if has_enc or has_remote_lolbin:
                findings.append(
                    SecurityFinding(
                        id=f"proc_lol_{pid}",
                        title=f"Comando sospechoso en {name}",
                        category="Procesos Activos",
                        severity=ThreatSeverity.HIGH,
                        path=exe or None,
                        pid=pid,
                        reason="Se detectó ejecución de intérprete con parámetros codificados (Base64) o URL remota.",
                        recommendation="Si no ejecutaste un script técnico manualmente, finaliza el proceso y escanea el PC.",
                        can_quarantine_to_bin=False,
                        can_terminate_process=can_terminate,
                    )
                )
                continue

        if not exe or not norm_exe:
            continue

        # 3. Doble extensión engañosa (.pdf.exe, .jpg.scr, etc.)
        if _DOUBLE_EXT_RE.search(exe):
            findings.append(
                SecurityFinding(
                    id=f"proc_dext_{pid}",
                    title=f"Doble extensión: {name}",
                    category="Procesos Activos",
                    severity=ThreatSeverity.HIGH,
                    path=exe,
                    pid=pid,
                    reason="El ejecutable intenta disfrazarse de documento o imagen usando doble extensión.",
                    recommendation="Finaliza el proceso y muévelo a la Papelera de inmediato.",
                    can_quarantine_to_bin=can_quarantine,
                    can_terminate_process=can_terminate,
                )
            )
            continue

        # 4. Ejecución desde carpetas Temp o Papelera
        if _is_temp_or_recycle_path(norm_exe):
            is_signed = _is_signed_or_trusted(exe)
            if is_signed and "\\_mei" in norm_exe:
                # Instaladores legítimos firmados descomprimiéndose temporalmente
                continue
            sev = ThreatSeverity.ADVISORY if is_signed else ThreatSeverity.HIGH
            findings.append(
                SecurityFinding(
                    id=f"proc_temp_{pid}",
                    title=f"Ejecución desde Temp: {name}",
                    category="Procesos Activos",
                    severity=sev,
                    path=exe,
                    pid=pid,
                    reason=(
                        "Ejecutable activo desde carpeta temporal o Papelera"
                        + (" (firmado digitalmente)." if is_signed else " sin firma digital verificable.")
                    ),
                    recommendation=(
                        "Los instaladores legítimos usan Temp brevemente; si permanece activo y no instalas nada, revísalo."
                        if is_signed
                        else "Un programa sin firma corriendo desde Temp es un patrón frecuente de malware o adware."
                    ),
                    can_quarantine_to_bin=can_quarantine,
                    can_terminate_process=can_terminate,
                )
            )
            continue

        # 5. Ejecutable sin firma corriendo directo desde Descargas o Public
        if _is_downloads_or_public_path(norm_exe) and os.path.splitext(norm_exe)[1] in {".exe", ".scr", ".com"}:
            if not _is_signed_or_trusted(exe):
                findings.append(
                    SecurityFinding(
                        id=f"proc_dl_{pid}",
                        title=f"App sin firma en Descargas/Public: {name}",
                        category="Procesos Activos",
                        severity=ThreatSeverity.ADVISORY,
                        path=exe,
                        pid=pid,
                        reason="Archivo ejecutable sin firma digital corriendo directamente desde Descargas o carpeta Pública.",
                        recommendation="Asegúrate de haber descargado esta herramienta desde una fuente confiable.",
                        can_quarantine_to_bin=can_quarantine,
                        can_terminate_process=can_terminate,
                    )
                )

    return findings


def _collect_windows_startup_entries() -> List[Tuple[str, str, str]]:
    """Recopila entradas de registro Run/RunOnce y carpetas Startup de usuario y sistema."""
    entries: List[Tuple[str, str, str]] = []
    if sys.platform != "win32" or winreg is None:
        return entries

    reg_targets = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\RunOnce"),
        (
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "HKLM\\WOW6432\\Run",
        ),
    ]

    for hive, subkey, label in reg_targets:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                idx = 0
                while True:
                    try:
                        val_name, val_data, _ = winreg.EnumValue(key, idx)
                        entries.append((label, str(val_name), str(val_data)))
                        idx += 1
                    except OSError:
                        break
        except OSError:
            continue

    startup_dirs = [
        (
            "Startup Usuario",
            os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        ),
        (
            "Startup Sistema",
            os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        ),
    ]
    for label, folder in startup_dirs:
        if not os.path.isdir(folder):
            continue
        try:
            with os.scandir(folder) as it:
                for entry in it:
                    if entry.name.lower() == "desktop.ini" or not entry.is_file():
                        continue
                    target = (
                        _resolve_shortcut_target(entry.path)
                        if entry.name.lower().endswith(".lnk")
                        else entry.path
                    )
                    entries.append((label, entry.name, target))
        except OSError:
            continue

    return entries


def audit_startup_persistence(
    extra_entries: Optional[List[Tuple[str, str, str]]] = None,
) -> List[SecurityFinding]:
    """Analiza entradas de inicio de Windows en busca de persistencia maliciosa o sospechosa."""
    findings: List[SecurityFinding] = []
    entries = _collect_windows_startup_entries()
    if extra_entries:
        entries.extend(extra_entries)

    for idx, (source_label, entry_name, command_str) in enumerate(entries):
        cmd_lower = (command_str or "").lower()
        target_path = _extract_executable_from_command(command_str)
        norm_target = os.path.normcase(os.path.abspath(target_path)) if target_path else ""
        exe_base = os.path.basename(norm_target) if norm_target else ""
        ext = os.path.splitext(norm_target)[1] if norm_target else ""

        is_lolbin_cmd = exe_base in {"mshta.exe", "wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe"}
        suspicious_cmd = bool(_LOLBIN_ENCODED_RE.search(cmd_lower) or _LOLBIN_URL_RE.search(cmd_lower))

        target_exists = bool(target_path and os.path.isfile(target_path))
        can_quarantine = bool(
            target_exists
            and not is_trusted_os_binary_path(target_path)
            and assess_path_safety(target_path, is_dir=False).can_delete
        )

        # 1. Inicio desde Temp/Descargas/Public/$Recycle.Bin o LOLBin ofuscado/remoto
        if (norm_target and (_is_temp_or_recycle_path(norm_target) or _is_downloads_or_public_path(norm_target))) or (
            is_lolbin_cmd and suspicious_cmd
        ):
            findings.append(
                SecurityFinding(
                    id=f"startup_high_{idx}_{entry_name}",
                    title=f"Inicio sospechoso: {entry_name}",
                    category="Inicio de Windows",
                    severity=ThreatSeverity.HIGH,
                    path=target_path if target_exists else (target_path or None),
                    pid=None,
                    reason=(
                        f"Entrada en '{source_label}' apunta a una ubicación temporal/pública o usa un "
                        "intérprete de scripts con parámetros ocultos/remotos."
                    ),
                    recommendation="Revisa si instalaste este programa. Si no lo reconoces, envíalo a la Papelera y escanea con Defender.",
                    can_quarantine_to_bin=can_quarantine,
                    can_terminate_process=False,
                )
            )
            continue

        # 2. Script en inicio (.vbs/.bat/.ps1/.js) o ejecutable en AppData sin firma
        if target_exists and ext in _SCRIPT_EXTENSIONS:
            findings.append(
                SecurityFinding(
                    id=f"startup_script_{idx}_{entry_name}",
                    title=f"Script al iniciar: {entry_name}",
                    category="Inicio de Windows",
                    severity=ThreatSeverity.ADVISORY,
                    path=target_path,
                    pid=None,
                    reason=f"El elemento de inicio '{source_label}' ejecuta directamente un script ({ext}).",
                    recommendation="Verifica el contenido del script antes de conservarlo en el arranque.",
                    can_quarantine_to_bin=can_quarantine,
                    can_terminate_process=False,
                )
            )
        elif target_exists and "\\appdata\\" in norm_target and ext == ".exe":
            if not _is_signed_or_trusted(target_path):
                findings.append(
                    SecurityFinding(
                        id=f"startup_appdata_{idx}_{entry_name}",
                        title=f"App sin firma en AppData al iniciar: {entry_name}",
                        category="Inicio de Windows",
                        severity=ThreatSeverity.ADVISORY,
                        path=target_path,
                        pid=None,
                        reason=f"Entrada de '{source_label}' ejecuta una aplicación sin firma digital desde AppData.",
                        recommendation="Confirma si corresponde a una aplicación que usas habitualmente.",
                        can_quarantine_to_bin=can_quarantine,
                        can_terminate_process=False,
                    )
                )

    return findings


def audit_hosts_file(hosts_path: Optional[str] = None) -> List[SecurityFinding]:
    """Revisa el archivo hosts en busca de redirecciones maliciosas o bloqueo de antivirus."""
    target = hosts_path or os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"),
        "System32",
        "drivers",
        "etc",
        "hosts",
    )
    if not os.path.isfile(target):
        return []

    security_redirects: List[str] = []
    other_redirects: List[str] = []

    try:
        with open(target, "r", encoding="utf-8", errors="ignore") as f:
            for raw_line in f:
                line = raw_line.split("#", 1)[0].strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) < 2:
                    continue
                ip = parts[0]
                domains = parts[1:]
                for dom in domains:
                    dom_low = dom.lower().strip()
                    if (
                        dom_low in _LOCAL_HOSTS_EXACT
                        or dom_low.endswith(".local")
                        or dom_low.endswith(".test")
                        or dom_low.endswith(".internal")
                    ):
                        continue
                    if any(kw in dom_low for kw in _SECURITY_HOSTS_KEYWORDS):
                        security_redirects.append(f"{dom} -> {ip}")
                    else:
                        other_redirects.append(f"{dom} -> {ip}")
    except OSError:
        return []

    findings: List[SecurityFinding] = []
    if security_redirects:
        sample = ", ".join(security_redirects[:3])
        findings.append(
            SecurityFinding(
                id="hosts_security_hijack",
                title="Bloqueo de dominios de seguridad en hosts",
                category="Archivo Hosts",
                severity=ThreatSeverity.HIGH,
                path=target,
                pid=None,
                reason=(
                    f"Se detectaron {len(security_redirects)} redirecciones hacia dominios de Microsoft o "
                    f"antivirus ({sample})."
                ),
                recommendation=(
                    "Algunos virus modifican el archivo hosts para impedir actualizaciones de seguridad. "
                    "Revisa el archivo y elimina las líneas no deseadas."
                ),
                can_quarantine_to_bin=False,
                can_terminate_process=False,
            )
        )

    if other_redirects:
        sample = ", ".join(other_redirects[:3])
        findings.append(
            SecurityFinding(
                id="hosts_custom_entries",
                title=f"Entradas personalizadas en hosts ({len(other_redirects)})",
                category="Archivo Hosts",
                severity=ThreatSeverity.ADVISORY,
                path=target,
                pid=None,
                reason=f"Hay {len(other_redirects)} dominios redirigidos en el archivo hosts (ej. {sample}).",
                recommendation="Si no usas un bloqueador de anuncios basado en hosts, revisa estas entradas.",
                can_quarantine_to_bin=False,
                can_terminate_process=False,
            )
        )

    return findings


def run_security_audit_sync() -> Tuple[DefenderStatus, List[SecurityFinding]]:
    """Ejecuta la auditoría completa (Defender + procesos + inicio + hosts) y ordena hallazgos."""
    defender = get_defender_status()
    findings: List[SecurityFinding] = []

    if not defender.realtime_enabled and defender.available:
        findings.append(
            SecurityFinding(
                id="defender_rtp_off",
                title="Protección en tiempo real desactivada",
                category="Windows Defender",
                severity=ThreatSeverity.ADVISORY,
                path=defender.mpcmdrun_path,
                pid=None,
                reason="La protección en tiempo real de Windows Defender figura desactivada.",
                recommendation="Activa Seguridad de Windows a menos que utilices otro antivirus principal.",
                can_quarantine_to_bin=False,
                can_terminate_process=False,
            )
        )

    findings.extend(audit_running_processes())
    findings.extend(audit_startup_persistence())
    findings.extend(audit_hosts_file())

    order = {ThreatSeverity.HIGH: 0, ThreatSeverity.ADVISORY: 1, ThreatSeverity.CLEAN: 2}
    findings.sort(key=lambda item: (order[item.severity], item.title.lower()))
    return defender, findings


def terminate_suspicious_process(pid: int) -> Tuple[bool, str]:
    """Finaliza un proceso no crítico por PID de forma segura."""
    if not pid or pid <= 4 or pid == os.getpid():
        return False, "No está permitido finalizar este proceso del sistema."
    try:
        proc = psutil.Process(pid)
        proc_name = (proc.name() or "").lower()
        if proc_name in _CRITICAL_WINDOWS_PROCESSES:
            return False, f"'{proc.name()}' es un proceso crítico de Windows y está protegido."
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except psutil.TimeoutExpired:
            proc.kill()
        return True, f"Proceso '{proc.name()}' (PID {pid}) finalizado correctamente."
    except psutil.NoSuchProcess:
        return True, "El proceso ya había finalizado."
    except psutil.AccessDenied:
        return False, "Permisos insuficientes para finalizar este proceso (puede requerir Administrador)."
    except psutil.Error as exc:
        return False, f"No se pudo finalizar el proceso ({exc})."


def quarantine_finding_file(path: str, pid: Optional[int] = None) -> TrashResult:
    """Si existe un proceso activo desde `path`, intenta cerrarlo y envía el archivo a la Papelera."""
    if not path or is_trusted_os_binary_path(path):
        return TrashResult(False, "Ruta protegida del sistema; no se puede mover a la Papelera.")

    if pid is not None:
        terminate_suspicious_process(pid)
    else:
        norm_target = os.path.normcase(os.path.abspath(path))
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                p_exe = proc.info.get("exe") or ""
                if p_exe and os.path.normcase(os.path.abspath(p_exe)) == norm_target:
                    p_name = (proc.info.get("name") or "").lower()
                    if p_name not in _CRITICAL_WINDOWS_PROCESSES:
                        terminate_suspicious_process(int(proc.info["pid"]))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

    return move_to_recycle_bin(path)


class SecurityAuditWorker(QThread):
    """Ejecuta `run_security_audit_sync` en segundo plano."""

    progress = pyqtSignal(str)
    finished_audit = pyqtSignal(object, list, bool)

    def __init__(self) -> None:
        super().__init__()
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        self.progress.emit("Verificando Windows Defender...")
        defender = get_defender_status()
        if self._cancelled:
            self.finished_audit.emit(defender, [], True)
            return

        findings: List[SecurityFinding] = []
        if not defender.realtime_enabled and defender.available:
            findings.append(
                SecurityFinding(
                    id="defender_rtp_off",
                    title="Protección en tiempo real desactivada",
                    category="Windows Defender",
                    severity=ThreatSeverity.ADVISORY,
                    path=defender.mpcmdrun_path,
                    pid=None,
                    reason="La protección en tiempo real de Windows Defender figura desactivada.",
                    recommendation="Activa Seguridad de Windows a menos que utilices otro antivirus principal.",
                    can_quarantine_to_bin=False,
                    can_terminate_process=False,
                )
            )

        self.progress.emit("Auditando procesos activos y firmas digitales...")
        findings.extend(audit_running_processes())
        if self._cancelled:
            self.finished_audit.emit(defender, findings, True)
            return

        self.progress.emit("Revisando programas al inicio de Windows...")
        findings.extend(audit_startup_persistence())
        if self._cancelled:
            self.finished_audit.emit(defender, findings, True)
            return

        self.progress.emit("Analizando archivo hosts y redirecciones...")
        findings.extend(audit_hosts_file())

        order = {ThreatSeverity.HIGH: 0, ThreatSeverity.ADVISORY: 1, ThreatSeverity.CLEAN: 2}
        findings.sort(key=lambda item: (order[item.severity], item.title.lower()))
        self.finished_audit.emit(defender, findings, self._cancelled)


class DefenderScanWorker(QThread):
    """Lanza un análisis oficial de Windows Defender mediante MpCmdRun.exe."""

    progress = pyqtSignal(str)
    finished_defender_scan = pyqtSignal(bool, str)

    def __init__(self, mpcmdrun_path: str, target_path: Optional[str] = None) -> None:
        super().__init__()
        self.mpcmdrun_path = mpcmdrun_path
        self.target_path = target_path
        self._cancelled = False
        self._proc: Optional[subprocess.Popen] = None

    def cancel(self) -> None:
        self._cancelled = True
        proc = self._proc
        if proc and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass

    def run(self) -> None:
        if not self.mpcmdrun_path or not os.path.isfile(self.mpcmdrun_path):
            self.finished_defender_scan.emit(False, "No se encontró el motor de Windows Defender (MpCmdRun.exe).")
            return

        if self.target_path:
            cmd = [self.mpcmdrun_path, "-Scan", "-ScanType", "3", "-File", os.path.abspath(self.target_path)]
            self.progress.emit(f"Windows Defender analizando: {self.target_path}...")
        else:
            cmd = [self.mpcmdrun_path, "-Scan", "-ScanType", "1"]
            self.progress.emit("Ejecutando escaneo rápido oficial de Windows Defender...")

        try:
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                creationflags=_CREATE_NO_WINDOW,
            )
            lines: List[str] = []
            if self._proc.stdout is not None:
                for raw in self._proc.stdout:
                    if self._cancelled:
                        break
                    clean_line = raw.strip()
                    if clean_line:
                        lines.append(clean_line)
                        self.progress.emit(clean_line[:110])

            ret = self._proc.wait()
            if self._cancelled:
                self.finished_defender_scan.emit(False, "Análisis de Windows Defender cancelado por el usuario.")
                return

            output_text = "\n".join(lines[-4:])
            if ret == 0:
                self.finished_defender_scan.emit(True, "Windows Defender finalizó sin detectar amenazas.")
            elif ret == 2:
                self.finished_defender_scan.emit(
                    False,
                    f"Windows Defender detectó amenazas y aplicó acciones.\n\n{output_text}",
                )
            else:
                self.finished_defender_scan.emit(
                    False,
                    f"El análisis finalizó con código {ret}.\n\n{output_text}".strip(),
                )
        except OSError as exc:
            self.finished_defender_scan.emit(False, f"No se pudo ejecutar Windows Defender ({exc}).")
