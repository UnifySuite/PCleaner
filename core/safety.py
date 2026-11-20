"""Motor de seguridad y clasificación de archivos para PCleaner.

Evalúa cada archivo/carpeta antes de permitir cualquier acción:
- PROTECTED: Archivo de sistema o dependencia crítica. Eliminación denegada.
- CAUTION: Archivo de usuario o con posibles dependencias. Requiere confirmación explícita.
- SAFE: Archivo temporal, caché, log o multimedia/descarga no crítica.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class SafetyLevel(str, Enum):
    SAFE = "safe"
    CAUTION = "caution"
    PROTECTED = "protected"


@dataclass(frozen=True)
class SafetyAssessment:
    level: SafetyLevel
    reason: str
    category: str
    can_delete: bool


# Carpetas de sistema que el escáner omite automáticamente (no invasivo)
# y cuya eliminación está estrictamente denegada.
SYSTEM_DIR_NAMES = {
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "$recycle.bin",
    "system volume information",
    "recovery",
    "boot",
    "efi",
    "perflogs",
    "msocache",
    "config.msi",
    "documents and settings",
    "windows.old",
    "winsxs",
    "system32",
    "syswow64",
}

# Archivos críticos de sistema por nombre exacto (en minúsculas)
PROTECTED_FILENAMES = {
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "bootmgr",
    "bootnxt",
    "ntuser.dat",
    "ntuser.dat.log1",
    "ntuser.dat.log2",
    "usrclass.dat",
    "desktop.ini",
    "thumbs.db",
    "ntldr",
    "boot.ini",
}

# Extensiones críticas del sistema / bibliotecas de dependencias
PROTECTED_EXTENSIONS = {
    ".sys",
    ".dll",
    ".drv",
    ".ocx",
    ".cpl",
    ".efi",
    ".mui",
    ".cat",
    ".inf",
    ".vxd",
    ".scr",
    ".msc",
}

# Extensiones que suelen ser dependencias, bases de datos, máquinas virtuales o ejecutables
CAUTION_EXTENSIONS = {
    ".exe",
    ".msi",
    ".msix",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".mdb",
    ".accdb",
    ".vhd",
    ".vhdx",
    ".vmdk",
    ".vdi",
    ".ova",
    ".iso",
    ".img",
    ".pst",
    ".ost",
    ".config",
    ".json",
    ".xml",
    ".yaml",
    ".yml",
    ".env",
    ".key",
    ".pem",
    ".pfx",
}

# Extensiones típicamente seguras de limpiar (temporales, cachés, logs, dumps)
TEMP_EXTENSIONS = {
    ".tmp",
    ".temp",
    ".log",
    ".bak",
    ".old",
    ".dmp",
    ".chk",
    ".cache",
    ".crdownload",
    ".part",
}

# Extensiones multimedia / comprimidos / documentos para categorización clara
CATEGORY_MAP = {
    "Video": {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".m4v", ".ts"},
    "Audio": {".mp3", ".wav", ".flac", ".aac", ".ogg", ".m4a", ".wma"},
    "Imagen": {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tiff", ".psd", ".raw", ".heic"},
    "Comprimido": {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz"},
    "Documento": {".pdf", ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".ppt", ".txt", ".csv"},
    "Instalador": {".exe", ".msi", ".msix", ".iso", ".img"},
    "Temporal / Caché": TEMP_EXTENSIONS,
    "Base de datos / VM": {".db", ".sqlite", ".sqlite3", ".vhd", ".vhdx", ".vmdk", ".vdi", ".pst"},
}

# Carpetas que contienen dependencias de proyectos o configuración de apps
DEPENDENCY_DIR_NAMES = {
    "appdata",
    "node_modules",
    ".git",
    "venv",
    ".venv",
    "__pycache__",
    ".conda",
    "site-packages",
    ".gradle",
    ".m2",
    ".nuget",
    "steamapps",
}


def format_size(size_bytes: int) -> str:
    """Formatea bytes en una cadena legible (KB, MB, GB, TB)."""
    if size_bytes < 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(size_bytes)
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} TB"


def _get_category(ext: str) -> str:
    for category, extensions in CATEGORY_MAP.items():
        if ext in extensions:
            return category
    return "Otro"


def is_system_directory(dir_path: str) -> bool:
    """Determina si una carpeta pertenece al sistema operativo y debe omitirse."""
    try:
        resolved = os.path.normcase(os.path.abspath(dir_path))
    except OSError:
        return True

    parts = [p.lower() for p in Path(resolved).parts]
    # Comprobar si alguna parte de la ruta (después de la raíz C:\) es una carpeta de sistema
    for part in parts[1:]:
        if part in SYSTEM_DIR_NAMES:
            return True

    # Verificar el atributo oculto/sistema en raíz de unidad (ej. C:\$WinREAgent)
    if len(parts) == 2 and parts[1].startswith("$"):
        return True

    return False


def assess_file_safety(file_path: str) -> SafetyAssessment:
    """Evalúa el nivel de seguridad de un archivo antes de mostrarlo o eliminarlo."""
    try:
        abs_path = os.path.abspath(file_path)
        p = Path(abs_path)
    except OSError:
        return SafetyAssessment(
            level=SafetyLevel.PROTECTED,
            reason="Ruta inválida o inaccesible; protegida por seguridad.",
            category="Sistema",
            can_delete=False,
        )

    name_lower = p.name.lower()
    ext_lower = p.suffix.lower()
    parts_lower = [part.lower() for part in p.parts]
    category = _get_category(ext_lower)

    # 1. Enlaces simbólicos / junctions: nunca eliminar por seguridad
    try:
        if os.path.islink(abs_path):
            return SafetyAssessment(
                level=SafetyLevel.PROTECTED,
                reason="Es un enlace simbólico; eliminación denegada para evitar afectar su destino.",
                category="Enlace",
                can_delete=False,
            )
    except OSError:
        pass

    # 2. Archivos dentro de carpetas de sistema
    for part in parts_lower[1:-1]:
        if part in SYSTEM_DIR_NAMES or part.startswith("$"):
            return SafetyAssessment(
                level=SafetyLevel.PROTECTED,
                reason="Ubicado en una carpeta del sistema operativo o programas instalados.",
                category="Sistema",
                can_delete=False,
            )

    # 3. Archivos críticos por nombre exacto
    if name_lower in PROTECTED_FILENAMES:
        return SafetyAssessment(
            level=SafetyLevel.PROTECTED,
            reason="Archivo crítico del sistema operativo; no debe eliminarse.",
            category="Sistema",
            can_delete=False,
        )

    # 4. Extensiones críticas de sistema / dependencias
    if ext_lower in PROTECTED_EXTENSIONS:
        return SafetyAssessment(
            level=SafetyLevel.PROTECTED,
            reason=f"Archivo de biblioteca o controlador ({ext_lower}) del que dependen programas o el sistema.",
            category="Dependencia",
            can_delete=False,
        )

    # 5. Archivos temporales o caché (incluso dentro de AppData\Local\Temp)
    is_in_temp = any(part in {"temp", "tmp", "cache", "caches"} for part in parts_lower[1:-1])
    if ext_lower in TEMP_EXTENSIONS or is_in_temp:
        return SafetyAssessment(
            level=SafetyLevel.SAFE,
            reason="Archivo temporal o de caché; normalmente seguro de enviar a la papelera.",
            category="Temporal / Caché",
            can_delete=True,
        )

    # 6. Archivos dentro de carpetas con dependencias de apps o desarrollo
    for part in parts_lower[1:-1]:
        if part in DEPENDENCY_DIR_NAMES:
            return SafetyAssessment(
                level=SafetyLevel.CAUTION,
                reason=f"Pertenece a '{part}'; podría ser requerido por una aplicación o proyecto.",
                category=category,
                can_delete=True,
            )

    # 7. Extensiones de precaución (ejecutables, bases de datos, máquinas virtuales, configs)
    if ext_lower in CAUTION_EXTENSIONS:
        return SafetyAssessment(
            level=SafetyLevel.CAUTION,
            reason=f"Archivo ({ext_lower}) que puede ser un instalador, base de datos o dependencia.",
            category=category,
            can_delete=True,
        )

    # 8. Archivos de usuario grandes (multimedia, comprimidos, descargas, etc.)
    if any(part in {"downloads", "descargas"} for part in parts_lower[1:-1]):
        return SafetyAssessment(
            level=SafetyLevel.SAFE,
            reason="Ubicado en Descargas; revisa si aún lo necesitas antes de enviarlo a la papelera.",
            category=category,
            can_delete=True,
        )

    if category in {"Video", "Audio", "Imagen", "Comprimido"}:
        return SafetyAssessment(
            level=SafetyLevel.SAFE,
            reason=f"Archivo de {category.lower()} del usuario sin dependencias de sistema conocidas.",
            category=category,
            can_delete=True,
        )

    return SafetyAssessment(
        level=SafetyLevel.CAUTION,
        reason="Archivo personal o de aplicación; verifica su contenido antes de enviarlo a la papelera.",
        category=category,
        can_delete=True,
    )
