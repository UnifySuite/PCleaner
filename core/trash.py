"""Operaciones seguras de archivos: mover a la Papelera de Reciclaje y abrir ubicación.

Nunca realiza borrados permanentes (os.remove / shutil.rmtree).
Siempre valida la seguridad con `assess_file_safety` antes de actuar.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import subprocess
import sys
from dataclasses import dataclass

from core.safety import SafetyLevel, assess_path_safety


@dataclass(frozen=True)
class TrashResult:
    success: bool
    message: str


@dataclass(frozen=True)
class BatchTrashResult:
    success: bool
    deleted_count: int
    skipped_locked_count: int
    bytes_freed: int
    message: str


@dataclass(frozen=True)
class RevealResult:
    success: bool
    message: str
    restricted: bool = False


# Constantes de Windows SHFileOperationW / SHEmptyRecycleBinW
_FO_DELETE = 3
_FOF_SILENT = 0x0004
_FOF_NOCONFIRMATION = 0x0010
_FOF_ALLOWUNDO = 0x0040
_FOF_NOERRORUI = 0x0400

_SHERB_NOCONFIRMATION = 0x00000001
_SHERB_NOPROGRESSUI = 0x00000002
_SHERB_NOSOUND = 0x00000004


class _SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("i64Size", ctypes.c_int64),
        ("i64NumItems", ctypes.c_int64),
    ]


class _SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("wFunc", wintypes.UINT),
        ("pFrom", wintypes.LPCWSTR),
        ("pTo", wintypes.LPCWSTR),
        ("fFlags", wintypes.WORD),
        ("fAnyOperationsAborted", wintypes.BOOL),
        ("hNameMappings", wintypes.LPVOID),
        ("lpszProgressTitle", wintypes.LPCWSTR),
    ]


def _shfile_delete_paths(paths: list[str]) -> int:
    """Envía una lista de rutas a la Papelera de Reciclaje usando SHFileOperationW."""
    if not paths:
        return 0
    from_buf = "\0".join(os.path.abspath(p) for p in paths) + "\0\0"
    op = _SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = _FO_DELETE
    op.pFrom = from_buf
    op.pTo = None
    op.fFlags = _FOF_ALLOWUNDO | _FOF_NOCONFIRMATION | _FOF_SILENT | _FOF_NOERRORUI
    op.fAnyOperationsAborted = False
    op.hNameMappings = None
    op.lpszProgressTitle = None

    result_code = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    if op.fAnyOperationsAborted and result_code == 0:
        return -1
    return result_code


def _measure_entry_size(entry_path: str) -> tuple[int, int]:
    """Devuelve (bytes, cantidad_archivos) aproximados de un archivo o subcarpeta."""
    if os.path.islink(entry_path):
        return 0, 0
    if os.path.isfile(entry_path):
        try:
            return os.path.getsize(entry_path), 1
        except OSError:
            return 0, 1

    total_bytes = 0
    total_files = 0
    stack = [entry_path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total_files += 1
                            total_bytes += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total_bytes, max(total_files, 1)


def _is_file_locked(file_path: str) -> bool:
    """Comprueba rápidamente si un archivo está bloqueado por otro proceso."""
    if not os.path.isfile(file_path):
        return False
    try:
        # En Windows, abrir con r+b detecta archivos bloqueados por escritura exclusiva
        with open(file_path, "r+b"):
            return False
    except PermissionError:
        return True
    except OSError:
        return True


def move_to_recycle_bin(file_path: str) -> TrashResult:
    """Envía un archivo o carpeta segura a la Papelera de Reciclaje tras verificar su seguridad."""
    if not file_path or not os.path.exists(file_path):
        return TrashResult(False, "La ruta ya no existe.")

    is_dir = os.path.isdir(file_path)
    assessment = assess_path_safety(file_path, is_dir=is_dir)
    if not assessment.can_delete or assessment.level == SafetyLevel.PROTECTED:
        return TrashResult(
            False,
            f"Eliminación bloqueada por seguridad: {assessment.reason}",
        )

    abs_path = os.path.abspath(file_path)

    if sys.platform != "win32":
        return TrashResult(
            False,
            "El envío nativo a la papelera solo está implementado para Windows en este prototipo.",
        )

    result_code = _shfile_delete_paths([abs_path])
    if result_code != 0:
        return TrashResult(
            False,
            f"No se pudo mover a la papelera (código {result_code}). Puede estar en uso o sin permisos.",
        )

    return TrashResult(
        True,
        "Elemento enviado a la Papelera de Reciclaje correctamente.",
    )


def clean_directory_contents_to_recycle_bin(dir_path: str) -> BatchTrashResult:
    """Limpia el contenido interno de una carpeta segura enviándolo a la Papelera.

    Omite archivos en uso o bloqueados sin detener la limpieza ni borrar la carpeta raíz.
    """
    if not dir_path or not os.path.isdir(dir_path):
        return BatchTrashResult(False, 0, 0, 0, "La carpeta especificada ya no existe.")

    abs_dir = os.path.abspath(dir_path)
    assessment = assess_path_safety(abs_dir, is_dir=True)
    if not assessment.can_delete or assessment.level == SafetyLevel.PROTECTED:
        return BatchTrashResult(
            False,
            0,
            0,
            0,
            f"Limpieza bloqueada por seguridad: {assessment.reason}",
        )

    if sys.platform != "win32":
        return BatchTrashResult(
            False,
            0,
            0,
            0,
            "El envío nativo a la papelera solo está implementado para Windows.",
        )

    candidates: list[tuple[str, int]] = []
    skipped_locked = 0

    try:
        with os.scandir(abs_dir) as it:
            for entry in it:
                try:
                    if entry.is_symlink():
                        continue
                    entry_abs = entry.path
                    entry_is_dir = entry.is_dir(follow_symlinks=False)
                    entry_safety = assess_path_safety(entry_abs, is_dir=entry_is_dir)
                    if not entry_safety.can_delete or entry_safety.level == SafetyLevel.PROTECTED:
                        skipped_locked += 1
                        continue
                    if not entry_is_dir and _is_file_locked(entry_abs):
                        skipped_locked += 1
                        continue
                    size_bytes, _ = _measure_entry_size(entry_abs)
                    candidates.append((entry_abs, size_bytes))
                except OSError:
                    skipped_locked += 1
                    continue
    except OSError as exc:
        return BatchTrashResult(
            False,
            0,
            skipped_locked,
            0,
            f"No se pudo acceder a la carpeta para limpiarla ({exc}).",
        )

    if not candidates:
        msg = (
            "No hubo elementos disponibles para limpiar (todos están en uso o protegidos)."
            if skipped_locked > 0
            else "La carpeta ya está vacía."
        )
        return BatchTrashResult(True, 0, skipped_locked, 0, msg)

    deleted_count, bytes_freed, skipped_locked = _delete_candidates_in_batches(
        candidates, skipped_locked
    )

    if deleted_count == 0 and skipped_locked > 0:
        return BatchTrashResult(
            False,
            0,
            skipped_locked,
            0,
            "Los archivos de esta carpeta están actualmente en uso por aplicaciones activas.",
        )

    extra = f" ({skipped_locked} en uso omitidos)" if skipped_locked > 0 else ""
    return BatchTrashResult(
        True,
        deleted_count,
        skipped_locked,
        bytes_freed,
        f"Se enviaron {deleted_count} elementos a la Papelera{extra}.",
    )


def _delete_candidates_in_batches(
    candidates: list[tuple[str, int]],
    initial_skipped: int = 0,
) -> tuple[int, int, int]:
    """Envía una lista de (ruta, bytes) a la Papelera por lotes, con fallback individual."""
    deleted_count = 0
    bytes_freed = 0
    skipped_locked = initial_skipped

    batch_size = 40
    for i in range(0, len(candidates), batch_size):
        chunk = candidates[i : i + batch_size]
        chunk_paths = [p for p, _ in chunk]
        if _shfile_delete_paths(chunk_paths) == 0:
            deleted_count += len(chunk)
            bytes_freed += sum(sz for _, sz in chunk)
        else:
            for entry_path, entry_size in chunk:
                if not os.path.exists(entry_path):
                    continue
                if _shfile_delete_paths([entry_path]) == 0:
                    deleted_count += 1
                    bytes_freed += entry_size
                else:
                    skipped_locked += 1

    return deleted_count, bytes_freed, skipped_locked


def clean_specific_files_to_recycle_bin(file_paths: list[str]) -> BatchTrashResult:
    """Envía una lista puntual de archivos seguros a la Papelera sin borrar sus carpetas padre."""
    if sys.platform != "win32":
        return BatchTrashResult(
            False,
            0,
            0,
            0,
            "El envío nativo a la papelera solo está implementado para Windows.",
        )

    candidates: list[tuple[str, int]] = []
    skipped = 0

    for file_path in file_paths:
        if not file_path or not os.path.isfile(file_path) or os.path.islink(file_path):
            continue
        assessment = assess_path_safety(file_path, is_dir=False)
        if not assessment.can_delete or assessment.level == SafetyLevel.PROTECTED:
            skipped += 1
            continue
        if _is_file_locked(file_path):
            skipped += 1
            continue
        try:
            size_b = os.path.getsize(file_path)
        except OSError:
            skipped += 1
            continue
        candidates.append((os.path.abspath(file_path), size_b))

    if not candidates:
        return BatchTrashResult(
            False if skipped > 0 else True,
            0,
            skipped,
            0,
            "No hubo archivos disponibles para limpiar (protegidos o en uso)."
            if skipped > 0
            else "No se encontraron archivos para limpiar.",
        )

    deleted_count, bytes_freed, skipped_locked = _delete_candidates_in_batches(candidates, skipped)
    if deleted_count == 0 and skipped_locked > 0:
        return BatchTrashResult(
            False,
            0,
            skipped_locked,
            0,
            "Los archivos seleccionados están protegidos o en uso por aplicaciones activas.",
        )

    extra = f" ({skipped_locked} omitidos)" if skipped_locked > 0 else ""
    return BatchTrashResult(
        True,
        deleted_count,
        skipped_locked,
        bytes_freed,
        f"Se enviaron {deleted_count} archivos a la Papelera{extra}.",
    )


def get_recycle_bin_info() -> tuple[int, int]:
    """Devuelve (bytes_ocupados, cantidad_elementos) actualmente en la Papelera de Reciclaje."""
    if sys.platform != "win32":
        return 0, 0
    info = _SHQUERYRBINFO()
    info.cbSize = ctypes.sizeof(_SHQUERYRBINFO)
    hr = ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
    if hr != 0:
        return 0, 0
    return max(0, int(info.i64Size)), max(0, int(info.i64NumItems))


def empty_windows_recycle_bin() -> TrashResult:
    """Vacía la Papelera de Reciclaje de Windows para liberar espacio definitivo en disco."""
    if sys.platform != "win32":
        return TrashResult(False, "Vaciado de papelera disponible solo en Windows.")
    flags = _SHERB_NOCONFIRMATION | _SHERB_NOPROGRESSUI | _SHERB_NOSOUND
    hr = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, flags)
    # 0 = éxito; -2147418113 (E_UNEXPECTED) suele ocurrir si la papelera ya estaba vacía
    if hr == 0:
        return TrashResult(True, "Papelera de Reciclaje vaciada correctamente.")
    size_b, count = get_recycle_bin_info()
    if count == 0 and size_b == 0:
        return TrashResult(True, "La Papelera de Reciclaje ya estaba vacía.")
    return TrashResult(False, f"No se pudo vaciar la Papelera de Reciclaje (código {hr}).")


def reveal_in_explorer(file_path: str) -> RevealResult:
    """Abre el Explorador de Windows mostrando y seleccionando el archivo en su origen.

    Detecta si el archivo o su carpeta contenedora requieren permisos elevados (bajo nivel)
    y devuelve un mensaje claro al usuario en lugar de fallar silenciosamente.
    """
    if not file_path:
        return RevealResult(False, "No se especificó ninguna ruta de archivo.")

    abs_path = os.path.abspath(file_path)
    parent = os.path.dirname(abs_path)

    # Verificar acceso a la carpeta de origen (detecta carpetas de bajo nivel / sin permisos)
    try:
        if os.path.isdir(parent):
            os.listdir(parent)
    except PermissionError:
        return RevealResult(
            False,
            (
                "No se puede acceder a la carpeta de origen porque contiene archivos de bajo nivel "
                "o protegidos por el sistema y no cuentas con permisos suficientes.\n\n"
                f"Ruta: {parent}"
            ),
            restricted=True,
        )
    except OSError:
        return RevealResult(
            False,
            (
                "No fue posible abrir la carpeta de origen. Es posible que pertenezca a un área "
                "restringida del sistema o ya no esté disponible.\n\n"
                f"Ruta: {parent}"
            ),
            restricted=True,
        )

    if not os.path.exists(abs_path):
        if os.path.isdir(parent):
            try:
                os.startfile(parent)
                return RevealResult(
                    True,
                    "El archivo ya no existe, pero se abrió su carpeta de origen.",
                )
            except PermissionError:
                return RevealResult(
                    False,
                    "Acceso denegado: la carpeta de origen requiere permisos de administrador.",
                    restricted=True,
                )
            except OSError:
                pass
        return RevealResult(
            False,
            (
                "No se detectó el archivo ni su carpeta de origen. "
                "Puede haber sido movido, eliminado o estar en una ruta de bajo nivel sin permisos.\n\n"
                f"Ruta: {abs_path}"
            ),
            restricted=True,
        )

    try:
        if sys.platform == "win32":
            subprocess.Popen(["explorer", f"/select,{abs_path}"])
            return RevealResult(True, "Ubicación abierta en el Explorador de Windows.")
    except PermissionError:
        return RevealResult(
            False,
            "No tienes permisos suficientes para abrir esta ubicación de bajo nivel.",
            restricted=True,
        )
    except OSError as exc:
        return RevealResult(
            False,
            f"No se pudo abrir el Explorador en esta ruta ({exc}).",
        )

    return RevealResult(False, "Apertura en el explorador solo disponible en Windows.")
