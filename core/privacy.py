"""Motor de protección de privacidad, rastros de actividad y permisos en Windows."""

from __future__ import annotations

from dataclasses import dataclass
import os
import subprocess
import sys
from typing import List, Optional, Tuple

from PyQt6.QtCore import QThread, pyqtSignal

from core.trash import clean_directory_contents_to_recycle_bin, clean_specific_files_to_recycle_bin

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover
    winreg = None  # type: ignore[assignment]


_CREATE_NO_WINDOW = 0x08000000


@dataclass(frozen=True)
class PrivacyTraceTarget:
    id: str
    title: str
    category: str
    path: str
    size_bytes: int
    item_count: int
    is_safe_default: bool
    what_is_it: str
    impact: str
    specific_files: Optional[List[str]] = None
    virtual_action: Optional[str] = None


@dataclass(frozen=True)
class PrivacySettingItem:
    key: str
    title: str
    is_private: bool
    status_label: str
    settings_uri: str
    can_toggle_directly: bool
    help_body: str


def _measure_files(file_paths: List[str]) -> Tuple[int, int]:
    total_size = 0
    count = 0
    for p in file_paths:
        try:
            if os.path.isfile(p) and not os.path.islink(p):
                total_size += os.path.getsize(p)
                count += 1
        except OSError:
            continue
    return total_size, count


def _measure_dir_recursive(dir_path: str) -> Tuple[int, int]:
    if not os.path.isdir(dir_path):
        return 0, 0
    total_size = 0
    count = 0
    stack = [dir_path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total_size += entry.stat(follow_symlinks=False).st_size
                            count += 1
                    except OSError:
                        continue
        except OSError:
            continue
    return total_size, count


def scan_privacy_traces(
    user_home: Optional[str] = None,
    include_system: bool = True,
) -> List[PrivacyTraceTarget]:
    """Detecta rastros locales de actividad de Windows para limpiarlos de forma segura."""
    home = os.path.abspath(user_home or os.path.expanduser("~"))
    targets: List[PrivacyTraceTarget] = []

    # 1. Accesos directos recientes (.lnk/.url únicamente en el nivel superior, sin AutomaticDestinations)
    recent_dir = os.path.join(home, "AppData", "Roaming", "Microsoft", "Windows", "Recent")
    if os.path.isdir(recent_dir):
        recent_files: List[str] = []
        try:
            with os.scandir(recent_dir) as it:
                for entry in it:
                    if entry.is_file(follow_symlinks=False) and entry.name.lower().endswith((".lnk", ".url")):
                        recent_files.append(entry.path)
        except OSError:
            pass
        sz, cnt = _measure_files(recent_files)
        if cnt > 0:
            targets.append(
                PrivacyTraceTarget(
                    id="trace_recent_links",
                    title="Archivos y carpetas recientes",
                    category="Actividad de Windows",
                    path=recent_dir,
                    size_bytes=sz,
                    item_count=cnt,
                    is_safe_default=True,
                    what_is_it="Accesos directos (.lnk) que Windows crea cada vez que abres documentos o carpetas.",
                    impact="Limpia solo el historial de recientes; tus archivos reales no se tocan.",
                    specific_files=recent_files,
                )
            )

        # 2. Jump Lists (opcional)
        auto_dest = os.path.join(recent_dir, "AutomaticDestinations")
        if os.path.isdir(auto_dest):
            jl_files = [
                entry.path
                for entry in os.scandir(auto_dest)
                if entry.is_file(follow_symlinks=False)
            ]
            sz_jl, cnt_jl = _measure_files(jl_files)
            if cnt_jl > 0:
                targets.append(
                    PrivacyTraceTarget(
                        id="trace_jump_lists",
                        title="Listas rápidas de programas (Jump Lists)",
                        category="Actividad de Windows",
                        path=auto_dest,
                        size_bytes=sz_jl,
                        item_count=cnt_jl,
                        is_safe_default=False,
                        what_is_it="Historial de archivos recientes dentro de los iconos de la barra de tareas.",
                        impact="También borrará las sugerencias recientes al hacer clic derecho en iconos de la barra.",
                        specific_files=jl_files,
                    )
                )

    # 3. Reportes de errores WER de usuario y sistema
    wer_dirs = [os.path.join(home, "AppData", "Local", "Microsoft", "Windows", "WER")]
    if include_system:
        prog_data = os.environ.get("ProgramData", r"C:\ProgramData")
        wer_dirs.append(os.path.join(prog_data, "Microsoft", "Windows", "WER"))

    for idx, wer_dir in enumerate(wer_dirs):
        if os.path.isdir(wer_dir):
            sz_w, cnt_w = _measure_dir_recursive(wer_dir)
            if cnt_w > 0:
                scope = "usuario" if idx == 0 else "sistema"
                targets.append(
                    PrivacyTraceTarget(
                        id=f"trace_wer_{idx}",
                        title=f"Reportes de errores de Windows ({scope})",
                        category="Diagnóstico",
                        path=wer_dir,
                        size_bytes=sz_w,
                        item_count=cnt_w,
                        is_safe_default=True,
                        what_is_it="Registros de diagnóstico y fallos generados por Windows Error Reporting.",
                        impact="100% seguro de limpiar; libera espacio y elimina registros viejos de errores.",
                    )
                )

    # 4. Volcados de cierre de apps (CrashDumps)
    crash_dir = os.path.join(home, "AppData", "Local", "CrashDumps")
    if os.path.isdir(crash_dir):
        sz_c, cnt_c = _measure_dir_recursive(crash_dir)
        if cnt_c > 0:
            targets.append(
                PrivacyTraceTarget(
                    id="trace_crashdumps",
                    title="Volcados de cierre de aplicaciones",
                    category="Diagnóstico",
                    path=crash_dir,
                    size_bytes=sz_c,
                    item_count=cnt_c,
                    is_safe_default=True,
                    what_is_it="Archivos .dmp guardados cuando un programa se cerró inesperadamente.",
                    impact="100% seguro; solo sirven para depuración técnica.",
                )
            )

    # 5. Caché de miniaturas del Explorador
    explorer_dir = os.path.join(home, "AppData", "Local", "Microsoft", "Windows", "Explorer")
    if os.path.isdir(explorer_dir):
        thumb_files: List[str] = []
        try:
            with os.scandir(explorer_dir) as it:
                for entry in it:
                    low = entry.name.lower()
                    if entry.is_file(follow_symlinks=False) and low.startswith("thumbcache_") and low.endswith(".db"):
                        thumb_files.append(entry.path)
        except OSError:
            pass
        sz_t, cnt_t = _measure_files(thumb_files)
        if cnt_t > 0:
            targets.append(
                PrivacyTraceTarget(
                    id="trace_thumbcache",
                    title="Caché de miniaturas del Explorador",
                    category="Explorador",
                    path=explorer_dir,
                    size_bytes=sz_t,
                    item_count=cnt_t,
                    is_safe_default=True,
                    what_is_it="Vistas previas almacenadas de imágenes y videos que viste en tus carpetas.",
                    impact="Seguro de limpiar; Windows regenerará las miniaturas al abrir tus carpetas.",
                    specific_files=thumb_files,
                )
            )

    # 6. Historial de comandos de PowerShell (opcional)
    ps_hist = os.path.join(
        home,
        "AppData",
        "Roaming",
        "Microsoft",
        "Windows",
        "PowerShell",
        "PSReadLine",
        "ConsoleHost_history.txt",
    )
    if os.path.isfile(ps_hist):
        sz_p, cnt_p = _measure_files([ps_hist])
        if sz_p > 0:
            targets.append(
                PrivacyTraceTarget(
                    id="trace_ps_history",
                    title="Historial de comandos PowerShell",
                    category="Consola",
                    path=ps_hist,
                    size_bytes=sz_p,
                    item_count=cnt_p,
                    is_safe_default=False,
                    what_is_it="Registro de texto plano con los comandos escritos anteriormente en PowerShell.",
                    impact="Opcional: perderás el autocompletado con flecha arriba en la consola.",
                    specific_files=[ps_hist],
                )
            )

    # 7. Caché DNS del sistema (acción ligera sin archivos físicos)
    if sys.platform == "win32" and include_system:
        targets.append(
            PrivacyTraceTarget(
                id="trace_dns_cache",
                title="Caché de dominios DNS",
                category="Red Local",
                path="Sistema (ipconfig /flushdns)",
                size_bytes=0,
                item_count=1,
                is_safe_default=True,
                what_is_it="Lista temporal en memoria de sitios web visitados recientemente por el equipo.",
                impact="100% seguro; limpia la caché local de nombres y refresca la resolución de red.",
                virtual_action="flush_dns",
            )
        )

    return targets


def clean_privacy_traces(targets: List[PrivacyTraceTarget]) -> Tuple[int, int, int]:
    """Limpia los rastros seleccionados enviando archivos a la Papelera y devuelve (limpiados, bytes, omitidos)."""
    cleaned_targets = 0
    bytes_freed = 0
    skipped_locked = 0

    for target in targets:
        if target.virtual_action == "flush_dns":
            if sys.platform == "win32":
                try:
                    res = subprocess.run(
                        ["ipconfig", "/flushdns"],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        creationflags=_CREATE_NO_WINDOW,
                    )
                    if res.returncode == 0:
                        cleaned_targets += 1
                except OSError:
                    skipped_locked += 1
            continue

        if target.specific_files is not None:
            res = clean_specific_files_to_recycle_bin(target.specific_files)
        else:
            res = clean_directory_contents_to_recycle_bin(target.path)

        bytes_freed += res.bytes_freed
        skipped_locked += res.skipped_locked_count
        if res.success:
            cleaned_targets += 1

    return cleaned_targets, bytes_freed, skipped_locked


def _read_hkcu_dword(subkey: str, value_name: str, default: Optional[int] = None) -> Optional[int]:
    if sys.platform != "win32" or winreg is None:
        return default
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            return int(val)
    except OSError:
        return default


def _read_hkcu_str(subkey: str, value_name: str, default: str = "") -> str:
    if sys.platform != "win32" or winreg is None:
        return default
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            return str(val)
    except OSError:
        return default


def get_privacy_settings() -> List[PrivacySettingItem]:
    """Consulta el estado real de ajustes clave de privacidad y permisos de Windows."""
    ad_enabled = _read_hkcu_dword(
        r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
        "Enabled",
        default=1,
    )
    ad_private = ad_enabled == 0

    tailored = _read_hkcu_dword(
        r"Software\Microsoft\Windows\CurrentVersion\Privacy",
        "TailoredExperiencesWithDiagnosticDataEnabled",
        default=1,
    )
    tailored_private = tailored == 0

    webcam_val = _read_hkcu_str(
        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam",
        "Value",
        default="Allow",
    )
    webcam_private = webcam_val.lower() == "deny"

    mic_val = _read_hkcu_str(
        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone",
        "Value",
        default="Allow",
    )
    mic_private = mic_val.lower() == "deny"

    loc_val = _read_hkcu_str(
        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location",
        "Value",
        default="Allow",
    )
    loc_private = loc_val.lower() == "deny"

    return [
        PrivacySettingItem(
            key="advertising_id",
            title="ID de publicidad de Windows",
            is_private=ad_private,
            status_label="Privado" if ad_private else "Activo",
            settings_uri="ms-settings:privacy-general",
            can_toggle_directly=True,
            help_body=(
                "Permite que las aplicaciones de Windows utilicen un identificador único para mostrarte "
                "anuncios personalizados.\n\nDesactivarlo reduce el seguimiento entre apps."
            ),
        ),
        PrivacySettingItem(
            key="tailored_experiences",
            title="Experiencias personalizadas con diagnóstico",
            is_private=tailored_private,
            status_label="Privado" if tailored_private else "Activo",
            settings_uri="ms-settings:privacy-feedback",
            can_toggle_directly=True,
            help_body=(
                "Cuando está activo, Microsoft utiliza datos de diagnóstico para ofrecerte sugerencias y "
                "recomendaciones personalizadas en Windows."
            ),
        ),
        PrivacySettingItem(
            key="webcam",
            title="Acceso de aplicaciones a la cámara",
            is_private=webcam_private,
            status_label="Bloqueado" if webcam_private else "Permitido",
            settings_uri="ms-settings:privacy-webcam",
            can_toggle_directly=False,
            help_body=(
                "Controla qué aplicaciones tienen permiso para usar tu cámara web.\n\n"
                "Pulsa 'Configurar en Windows' para revisar la lista exacta de apps."
            ),
        ),
        PrivacySettingItem(
            key="microphone",
            title="Acceso de aplicaciones al micrófono",
            is_private=mic_private,
            status_label="Bloqueado" if mic_private else "Permitido",
            settings_uri="ms-settings:privacy-microphone",
            can_toggle_directly=False,
            help_body=(
                "Controla qué aplicaciones pueden escuchar tu micrófono.\n\n"
                "Pulsa 'Configurar en Windows' para revisar qué programas tienen acceso."
            ),
        ),
        PrivacySettingItem(
            key="location",
            title="Servicios de ubicación del dispositivo",
            is_private=loc_private,
            status_label="Bloqueado" if loc_private else "Permitido",
            settings_uri="ms-settings:privacy-location",
            can_toggle_directly=False,
            help_body=(
                "Indica si las aplicaciones pueden consultar tu ubicación aproximada.\n\n"
                "Pulsa 'Configurar en Windows' para ajustarlo según tus necesidades."
            ),
        ),
    ]


def set_hkcu_privacy_private(key: str, make_private: bool = True) -> Tuple[bool, str]:
    """Activa o desactiva en HKCU los ajustes directos de telemetría/publicidad sin UAC."""
    if sys.platform != "win32" or winreg is None:
        return False, "Solo disponible en Windows."

    mapping = {
        "advertising_id": (r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled"),
        "tailored_experiences": (
            r"Software\Microsoft\Windows\CurrentVersion\Privacy",
            "TailoredExperiencesWithDiagnosticDataEnabled",
        ),
    }
    if key not in mapping:
        return False, "Este permiso debe ajustarse desde Configuración de Windows."

    subkey, val_name = mapping[key]
    dword_val = 0 if make_private else 1
    try:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_SET_VALUE) as reg_key:
            winreg.SetValueEx(reg_key, val_name, 0, winreg.REG_DWORD, dword_val)
        return True, "Ajuste de privacidad actualizado correctamente."
    except OSError as exc:
        return False, f"No se pudo modificar el registro de usuario ({exc})."


def open_windows_privacy_uri(uri: str) -> Tuple[bool, str]:
    """Abre una sección específica de Configuración de Privacidad de Windows."""
    if sys.platform != "win32":
        return False, "Disponible solo en Windows."
    try:
        os.startfile(uri)  # type: ignore[attr-defined]
        return True, "Configuración abierta."
    except OSError as exc:
        return False, f"No se pudo abrir la configuración de Windows ({exc})."


class PrivacyScanWorker(QThread):
    """Escanea rastros de privacidad y permisos de Windows en segundo plano."""

    finished_privacy_scan = pyqtSignal(list, list)

    def run(self) -> None:
        traces = scan_privacy_traces()
        settings = get_privacy_settings()
        self.finished_privacy_scan.emit(traces, settings)


class PrivacyCleanWorker(QThread):
    """Ejecuta la limpieza de los rastros seleccionados en segundo plano."""

    finished_privacy_clean = pyqtSignal(int, int, int)

    def __init__(self, targets: List[PrivacyTraceTarget]) -> None:
        super().__init__()
        self.targets = targets

    def run(self) -> None:
        cleaned, freed, skipped = clean_privacy_traces(self.targets)
        self.finished_privacy_clean.emit(cleaned, freed, skipped)
