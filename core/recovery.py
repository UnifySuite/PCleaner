"""Motor de recuperación de archivos para PCleaner (Windows).

Soporta:
1. Exploración y restauración directa de elementos en la Papelera de Reciclaje ($Recycle.Bin),
   parseando metadatos $I (v1 y v2) para recuperar nombre, ruta original, tamaño y fecha.
2. Búsqueda de respaldos y autoguardados locales (Office AutoRecover, .bak, .old, .orig, .autosave).
3. Verificación del estado de Historial de Archivos y Copias de Sombra (VSS) de Windows.

Todas las operaciones evitan sobrescribir archivos existentes generando nombres únicos.
"""

from __future__ import annotations

from dataclasses import dataclass
import datetime
from enum import Enum
import os
import shutil
import struct
import subprocess
import sys
from typing import List, Optional, Tuple

from PyQt6.QtCore import QThread, pyqtSignal

from core.scanner import list_available_disks


_CREATE_NO_WINDOW = 0x08000000
_FILETIME_EPOCH_DIFF_US = 11644473600 * 1_000_000  # microsegundos entre 1601-01-01 y 1970-01-01

_CATEGORY_EXTENSIONS = {
    "Documentos": {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".txt", ".md", ".csv", ".rtf", ".odt", ".ods", ".odp",
    },
    "Imágenes": {
        ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".svg",
        ".heic", ".ico", ".tiff", ".tif", ".psd", ".raw",
    },
    "Videos": {".mp4", ".mkv", ".mov", ".avi", ".webm", ".wmv", ".flv", ".m4v"},
    "Audio": {".mp3", ".wav", ".flac", ".ogg", ".m4a", ".aac", ".wma"},
    "Comprimidos": {".zip", ".rar", ".7z", ".tar", ".gz", ".xz", ".iso"},
    "Respaldos": {".bak", ".old", ".orig", ".asd", ".wbk", ".xar", ".autosave", ".bkp"},
}

_BACKUP_EXTENSIONS = {".bak", ".old", ".orig", ".asd", ".wbk", ".xar", ".autosave", ".bkp"}


class RecoverySource(str, Enum):
    RECYCLE_BIN = "recycle_bin"
    BACKUP = "backup"


@dataclass(frozen=True)
class RecoverableItem:
    id: str
    name: str
    original_path: str
    data_path: str
    metadata_path: Optional[str]
    source: RecoverySource
    category: str
    size_bytes: int
    timestamp: float
    date_label: str
    is_dir: bool
    drive: str
    can_restore_original: bool


@dataclass(frozen=True)
class ShadowCopyStatus:
    file_history_enabled: bool
    winfr_available: bool
    summary: str


@dataclass(frozen=True)
class RecoveryResult:
    success: bool
    restored_path: Optional[str]
    message: str


def classify_file_category(name: str, is_dir: bool = False) -> str:
    """Clasifica un archivo o carpeta recuperable en una categoría amigable."""
    if is_dir:
        return "Carpetas"
    ext = os.path.splitext(name or "")[1].lower()
    for cat, exts in _CATEGORY_EXTENSIONS.items():
        if ext in exts:
            return cat
    return "Otros"


def _filetime_to_unix(filetime: int) -> float:
    """Convierte un Windows FILETIME (ticks de 100ns desde 1601) a timestamp Unix."""
    if filetime <= 0:
        return 0.0
    us = filetime // 10
    unix_us = us - _FILETIME_EPOCH_DIFF_US
    if unix_us <= 0:
        return 0.0
    return unix_us / 1_000_000.0


def _format_ts(ts: float) -> str:
    if ts <= 0:
        return "Desconocida"
    try:
        dt = datetime.datetime.fromtimestamp(ts)
        return dt.strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, ValueError):
        return "Desconocida"


def parse_recycle_metadata(i_file_path: str) -> Optional[Tuple[int, float, str]]:
    """Parsea un archivo de metadatos `$I*` de la Papelera de Windows (v1 Vista/7/8 y v2 Win10/11).

    Devuelve `(size_bytes, deleted_unix_ts, original_path)` o `None` si no es válido.
    """
    try:
        with open(i_file_path, "rb") as f:
            data = f.read(4096)
    except OSError:
        return None

    if len(data) < 28:
        return None

    try:
        version, orig_size, filetime = struct.unpack("<QqQ", data[:24])
    except struct.error:
        return None

    if version == 2:
        if len(data) < 28:
            return None
        char_len = struct.unpack("<I", data[24:28])[0]
        byte_len = min(char_len * 2, len(data) - 28)
        raw_path = data[28 : 28 + byte_len]
        orig_path = raw_path.decode("utf-16le", errors="replace").split("\x00", 1)[0].strip()
    elif version == 1:
        raw_path = data[24:544]
        orig_path = raw_path.decode("utf-16le", errors="replace").split("\x00", 1)[0].strip()
    else:
        return None

    if not orig_path:
        return None

    return max(0, int(orig_size)), _filetime_to_unix(filetime), orig_path


def _measure_path_size(path: str) -> int:
    if os.path.isfile(path):
        try:
            return os.path.getsize(path)
        except OSError:
            return 0
    if not os.path.isdir(path):
        return 0
    total = 0
    stack = [path]
    visited = 0
    while stack and visited < 5000:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    visited += 1
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def scan_recycle_bin_items(drives: Optional[List[str]] = None) -> List[RecoverableItem]:
    """Escanea `$Recycle.Bin` en las unidades disponibles y devuelve los archivos/carpetas recuperables."""
    if drives is None:
        drives = [d.mountpoint for d in list_available_disks()]

    items: List[RecoverableItem] = []
    for drive in drives:
        if not drive:
            continue
        rb_root = os.path.join(drive, "$Recycle.Bin")
        if not os.path.isdir(rb_root):
            continue

        try:
            sid_entries = list(os.scandir(rb_root))
        except OSError:
            continue

        for sid_entry in sid_entries:
            if not sid_entry.is_dir(follow_symlinks=False):
                continue
            try:
                inner_entries = list(os.scandir(sid_entry.path))
            except OSError:
                continue

            for entry in inner_entries:
                if not entry.name.startswith("$I") or not entry.is_file(follow_symlinks=False):
                    continue
                suffix = entry.name[2:]
                data_path = os.path.join(sid_entry.path, "$R" + suffix)
                if not os.path.exists(data_path):
                    continue

                parsed = parse_recycle_metadata(entry.path)
                if not parsed:
                    continue
                meta_size, deleted_ts, orig_path = parsed
                is_dir = os.path.isdir(data_path)
                size_bytes = meta_size if meta_size > 0 else _measure_path_size(data_path)
                name = os.path.basename(orig_path) or entry.name

                items.append(
                    RecoverableItem(
                        id=f"rb_{drive}_{sid_entry.name}_{suffix}",
                        name=name,
                        original_path=orig_path,
                        data_path=data_path,
                        metadata_path=entry.path,
                        source=RecoverySource.RECYCLE_BIN,
                        category=classify_file_category(name, is_dir=is_dir),
                        size_bytes=size_bytes,
                        timestamp=deleted_ts,
                        date_label=_format_ts(deleted_ts),
                        is_dir=is_dir,
                        drive=drive,
                        can_restore_original=True,
                    )
                )

    items.sort(key=lambda x: x.timestamp, reverse=True)
    return items


def scan_backup_and_autorecover(
    user_home: Optional[str] = None,
    custom_folder: Optional[str] = None,
    max_results: int = 300,
) -> List[RecoverableItem]:
    """Busca copias de seguridad, archivos `.bak`/`.old`/`.orig` y autoguardados de Office."""
    home = os.path.abspath(user_home or os.path.expanduser("~"))
    roots: List[Tuple[str, int, bool]] = []  # (path, max_depth, include_all_files)

    if custom_folder:
        if os.path.isdir(custom_folder):
            roots.append((os.path.abspath(custom_folder), 5, False))
    else:
        # Autoguardados oficiales de Microsoft Office
        for office_app in ("Word", "Excel", "PowerPoint"):
            office_dir = os.path.join(home, "AppData", "Roaming", "Microsoft", office_app)
            if os.path.isdir(office_dir):
                roots.append((office_dir, 2, True))

        # Carpetas personales comunes con profundidad controlada para respuesta rápida
        for personal in ("Documents", "Desktop", "Downloads", "Pictures"):
            p_dir = os.path.join(home, personal)
            if os.path.isdir(p_dir):
                roots.append((p_dir, 3, False))

    items: List[RecoverableItem] = []
    seen_paths = set()

    for root_path, max_depth, is_office_dir in roots:
        stack: List[Tuple[str, int]] = [(root_path, 0)]
        while stack and len(items) < max_results:
            cur_dir, depth = stack.pop()
            try:
                with os.scandir(cur_dir) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if depth < max_depth and entry.name.lower() not in {
                                    "node_modules", ".git", "__pycache__", ".venv", "venv"
                                }:
                                    stack.append((entry.path, depth + 1))
                                continue

                            if not entry.is_file(follow_symlinks=False):
                                continue

                            low_name = entry.name.lower()
                            ext = os.path.splitext(low_name)[1]

                            # Ignorar archivos de bloqueo diminutos de Office (~$doc.docx)
                            if low_name.startswith("~$"):
                                continue

                            is_backup_match = ext in _BACKUP_EXTENSIONS or (
                                is_office_dir and ext in {".asd", ".wbk", ".xar", ".tmp", ".docx", ".xlsx", ".pptx"}
                            )
                            if not is_backup_match:
                                continue

                            norm_p = os.path.normcase(os.path.abspath(entry.path))
                            if norm_p in seen_paths:
                                continue
                            seen_paths.add(norm_p)

                            st = entry.stat(follow_symlinks=False)
                            if st.st_size <= 0:
                                continue

                            drive = os.path.splitdrive(entry.path)[0] + os.sep
                            items.append(
                                RecoverableItem(
                                    id=f"bak_{len(items)}_{norm_p}",
                                    name=entry.name,
                                    original_path=entry.path,
                                    data_path=entry.path,
                                    metadata_path=None,
                                    source=RecoverySource.BACKUP,
                                    category=classify_file_category(entry.name, is_dir=False),
                                    size_bytes=st.st_size,
                                    timestamp=st.st_mtime,
                                    date_label=_format_ts(st.st_mtime),
                                    is_dir=False,
                                    drive=drive,
                                    can_restore_original=False,
                                )
                            )
                        except OSError:
                            continue
            except OSError:
                continue

    items.sort(key=lambda x: x.timestamp, reverse=True)
    return items


def get_shadow_and_history_status(user_home: Optional[str] = None) -> ShadowCopyStatus:
    """Comprueba si Historial de Archivos o Windows File Recovery (`winfr`) están disponibles."""
    home = os.path.abspath(user_home or os.path.expanduser("~"))
    fh_cfg = os.path.join(home, "AppData", "Local", "Microsoft", "Windows", "FileHistory", "Configuration", "Config1.xml")
    file_history = os.path.isfile(fh_cfg)
    winfr_found = bool(shutil.which("winfr"))

    if file_history:
        summary = "Historial de Archivos activo"
    elif winfr_found:
        summary = "Windows File Recovery disponible"
    else:
        summary = "Papelera y respaldos locales listos"

    return ShadowCopyStatus(
        file_history_enabled=file_history,
        winfr_available=winfr_found,
        summary=summary,
    )


def _unique_destination_path(dest_path: str) -> str:
    """Si `dest_path` ya existe, añade un sufijo `(recuperado N)` para nunca sobrescribir archivos."""
    if not os.path.exists(dest_path):
        return dest_path
    parent = os.path.dirname(dest_path)
    base_name = os.path.basename(dest_path)
    stem, ext = os.path.splitext(base_name)
    for n in range(1, 1000):
        candidate = os.path.join(parent, f"{stem} (recuperado {n}){ext}")
        if not os.path.exists(candidate):
            return candidate
    return dest_path


def restore_item_to_original(item: RecoverableItem) -> RecoveryResult:
    """Restaura un elemento de la Papelera de Reciclaje a su ruta original sin sobrescribir nada."""
    if not item.can_restore_original or item.source != RecoverySource.RECYCLE_BIN:
        return RecoveryResult(False, None, "Este elemento solo admite recuperación en una carpeta elegida.")
    if not os.path.exists(item.data_path):
        return RecoveryResult(False, None, "El archivo ya no se encuentra en la Papelera de Reciclaje.")

    dest_parent = os.path.dirname(item.original_path)
    if not dest_parent:
        return RecoveryResult(False, None, "La ruta original no es válida.")

    try:
        os.makedirs(dest_parent, exist_ok=True)
        final_dest = _unique_destination_path(item.original_path)
        shutil.move(item.data_path, final_dest)
    except OSError as exc:
        return RecoveryResult(False, None, f"No se pudo restaurar el elemento ({exc}).")

    # Limpiar el archivo de metadatos $I tras restaurar el contenido real
    if item.metadata_path and os.path.isfile(item.metadata_path):
        try:
            os.unlink(item.metadata_path)
        except OSError:
            pass

    return RecoveryResult(True, final_dest, f"Restaurado correctamente en:\n{final_dest}")


def recover_item_to_folder(item: RecoverableItem, destination_folder: str) -> RecoveryResult:
    """Copia un elemento recuperable hacia `destination_folder` sin alterar el original."""
    if not os.path.exists(item.data_path):
        return RecoveryResult(False, None, "El elemento origen ya no está disponible.")
    if not destination_folder or not os.path.isdir(destination_folder):
        return RecoveryResult(False, None, "La carpeta de destino seleccionada no existe.")

    target_name = item.name or os.path.basename(item.data_path)
    final_dest = _unique_destination_path(os.path.join(os.path.abspath(destination_folder), target_name))

    try:
        if item.is_dir:
            shutil.copytree(item.data_path, final_dest)
        else:
            shutil.copy2(item.data_path, final_dest)
        return RecoveryResult(True, final_dest, f"Copia recuperada en:\n{final_dest}")
    except OSError as exc:
        return RecoveryResult(False, None, f"No se pudo guardar la copia recuperada ({exc}).")


def open_windows_backup_settings() -> Tuple[bool, str]:
    """Abre la sección de Copias de Seguridad / Historial de Archivos en Windows."""
    if sys.platform != "win32":
        return False, "Disponible solo en Windows."
    try:
        os.startfile("ms-settings:backup")  # type: ignore[attr-defined]
        return True, "Configuración de copias de seguridad abierta."
    except OSError as exc:
        return False, f"No se pudo abrir la configuración ({exc})."


class RecoveryScanWorker(QThread):
    """Escanea Papelera de Reciclaje y copias de respaldo en segundo plano."""

    finished_recovery_scan = pyqtSignal(list, list, object)

    def __init__(self, custom_folder: Optional[str] = None) -> None:
        super().__init__()
        self.custom_folder = custom_folder

    def run(self) -> None:
        rb_items = scan_recycle_bin_items()
        bak_items = scan_backup_and_autorecover(custom_folder=self.custom_folder)
        status = get_shadow_and_history_status()
        self.finished_recovery_scan.emit(rb_items, bak_items, status)
