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

from core.safety import SafetyLevel, assess_file_safety


@dataclass(frozen=True)
class TrashResult:
    success: bool
    message: str


@dataclass(frozen=True)
class RevealResult:
    success: bool
    message: str
    restricted: bool = False


# Constantes de Windows SHFileOperationW
_FO_DELETE = 3
_FOF_SILENT = 0x0004
_FOF_NOCONFIRMATION = 0x0010
_FOF_ALLOWUNDO = 0x0040
_FOF_NOERRORUI = 0x0400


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


def move_to_recycle_bin(file_path: str) -> TrashResult:
    """Envía un archivo a la Papelera de Reciclaje de Windows tras verificar su seguridad."""
    if not file_path or not os.path.exists(file_path):
        return TrashResult(False, "El archivo ya no existe en la ruta indicada.")

    assessment = assess_file_safety(file_path)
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

    # pFrom debe terminar con doble carácter nulo
    from_buf = abs_path + "\0\0"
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
    if result_code != 0 or op.fAnyOperationsAborted:
        return TrashResult(
            False,
            f"No se pudo mover a la papelera (código {result_code}). Puede estar en uso o sin permisos.",
        )

    return TrashResult(True, "Archivo enviado a la Papelera de Reciclaje correctamente.")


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
