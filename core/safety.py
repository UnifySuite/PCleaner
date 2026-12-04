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

# Reglas de rutas conocidas para identificar cachés seguras, datos de AppData y rutas protegidas.
# Cada entrada: (subcadenas_de_ruta_en_minusculas, nivel, categoria, explicacion)
KNOWN_PATH_RULES: list[tuple[tuple[str, ...], SafetyLevel, str, str]] = [
    # Rutas protegidas críticas dentro de AppData / Windows
    (
        (
            "appdata\\local\\microsoft\\windowsapps",
            "appdata\\local\\microsoft\\credentials",
            "appdata\\roaming\\microsoft\\credentials",
            "appdata\\roaming\\microsoft\\crypto",
            "appdata\\roaming\\microsoft\\protect",
            "appdata\\roaming\\microsoft\\systemcertificates",
        ),
        SafetyLevel.PROTECTED,
        "Sistema / Credenciales",
        "Carpeta crítica de Windows o credenciales cifradas del usuario; eliminación bloqueada.",
    ),
    # GPU y Shaders (NVIDIA, DirectX, AMD, Unreal)
    (
        (
            "nvidia\\dxcache",
            "nvidia corporation\\nv_cache",
            "perdriverversion\\dxcache",
        ),
        SafetyLevel.SAFE,
        "Caché GPU / Shaders",
        "Caché de shaders DirectX de NVIDIA. Es seguro enviarla a la papelera: los juegos y el controlador la regeneran automáticamente cuando la necesitan.",
    ),
    (
        (
            "nvidia\\glcache",
            "nvidia\\optixcache",
            "nvidia\\computecache",
        ),
        SafetyLevel.SAFE,
        "Caché GPU / Shaders",
        "Caché de shaders OpenGL/Compute de NVIDIA. Seguro de limpiar; se regenera automáticamente al abrir aplicaciones 3D.",
    ),
    (
        ("d3dscache",),
        SafetyLevel.SAFE,
        "Caché GPU / Shaders",
        "Caché de shaders Direct3D de Windows. Seguro de limpiar; se reconstruye automáticamente.",
    ),
    (
        ("amd\\dxcache", "amd\\glcache", "amd\\vkcache", "amd\\dxcache2", "amd\\dxccache"),
        SafetyLevel.SAFE,
        "Caché GPU / Shaders",
        "Caché de shaders de gráficos AMD. Seguro de limpiar; se regenera automáticamente.",
    ),
    (
        ("deriveddatacache",),
        SafetyLevel.SAFE,
        "Caché GPU / Shaders",
        "Caché de recursos compilados de Unreal Engine. Seguro de limpiar si necesitas espacio; se recalcula al abrir el proyecto o juego.",
    ),
    # Temporales, volcados de memoria, actualizaciones y reportes de Windows
    (
        ("appdata\\local\\temp", "windows\\temp"),
        SafetyLevel.SAFE,
        "Temporal / Sistema",
        "Archivos temporales de aplicaciones o instaladores. Seguro de enviar a la papelera (los archivos actualmente en uso se omiten).",
    ),
    (
        ("windows\\softwaredistribution\\download",),
        SafetyLevel.SAFE,
        "Actualizaciones de Windows",
        "Instaladores ya descargados de Windows Update. Seguro limpiarlos; Windows vuelve a descargar lo que necesite en futuras actualizaciones.",
    ),
    (
        ("windows\\minidump", "windows\\livekernelreports", "crashdumps", "microsoft\\windows\\wer", "usoshared\\logs", "windows\\logs"),
        SafetyLevel.SAFE,
        "Logs y Volcados del Sistema",
        "Registros de diagnóstico, reportes de errores y volcados de memoria (crash dumps). Seguro de limpiar.",
    ),
    (
        ("windows\\prefetch",),
        SafetyLevel.SAFE,
        "Temporal / Sistema",
        "Archivos de precarga de Windows (Prefetch). Seguro limpiarlos; Windows reconstruye los necesarios con el uso.",
    ),
    (
        ("perflogs",),
        SafetyLevel.SAFE,
        "Logs y Volcados del Sistema",
        "Registros de rendimiento de Windows (PerfLogs). Seguro de limpiar.",
    ),
    (
        ("windows.old", "$windows.~bt", "$windows.~ws"),
        SafetyLevel.CAUTION,
        "Instalación Previa de Windows",
        "Archivos de actualización o versión anterior de Windows. Liberan muchos GB, pero bórralos solo si no planeas revertir la actualización.",
    ),
    (
        ("microsoft\\windows\\inetcache", "microsoft\\windows\\explorer", "microsoft\\windows\\webcache"),
        SafetyLevel.SAFE,
        "Temporal / Sistema",
        "Caché temporal de Internet o miniaturas de Windows Explorer. Seguro de limpiar; Windows regenera las miniaturas cuando las muestras.",
    ),
    (
        ("microsoft\\windows\\recent",),
        SafetyLevel.SAFE,
        "Privacidad / Recientes",
        "Accesos directos de actividad reciente de Windows. Seguro de limpiar; tus archivos originales no se eliminan.",
    ),
    # ProgramData (cachés e instaladores globales de drivers/juegos)
    (
        (
            "programdata\\nvidia corporation\\downloader",
            "programdata\\epic\\epicgameslauncher\\vaultcache",
            "programdata\\battle.net\\agent\\data\\cache",
            "programdata\\battle.net\\agent\\logs",
            "programdata\\origin\\downloadcache",
            "programdata\\origin\\logs",
        ),
        SafetyLevel.SAFE,
        "Caché / Instaladores Globales",
        "Caché global o instaladores antiguos descargados en ProgramData. Seguro de limpiar hacia la papelera.",
    ),
    (
        ("programdata\\package cache",),
        SafetyLevel.CAUTION,
        "Instaladores Globales",
        "Caché de instaladores MSI/EXE de Visual Studio y redistributables. Precaución: borrarla libera espacio, pero podría pedirse el instalador al reparar/desinstalar programas.",
    ),
    # Juegos y Launchers
    (
        (
            "steamapps\\shadercache",
            "steamapps\\temp",
            "steamapps\\downloading",
            "steam\\appcache\\httpcache",
            "steam\\depotcache",
            "steam\\dumps",
            "steam\\logs",
            "riot games\\riot client\\logs",
            "league of legends\\logs",
            "valorant\\live\\shootergame\\saved\\logs",
            ".minecraft\\logs",
            ".minecraft\\crash-reports",
            ".minecraft\\webcache2",
            "roblox\\logs",
        ),
        SafetyLevel.SAFE,
        "Caché de Juegos / Launchers",
        "Caché de shaders, descargas temporales o logs de juegos/launchers. Seguro de limpiar (no borra tus juegos ni partidas).",
    ),
    # Cachés de navegadores y aplicaciones Electron/Chromium
    (
        (
            "service worker\\cachestorage",
            "service worker\\scriptcache",
            "code cache",
            "gpucache",
            "dawncache",
            "grshadercache",
            "shadercache",
            "htmlcache",
            "media cache files",
            "startupcache",
            "cache2\\entries",
        ),
        SafetyLevel.SAFE,
        "Caché de Aplicación / Navegador",
        "Caché interna de navegador o aplicación. Seguro de limpiar: no borra contraseñas, marcadores ni sesiones.",
    ),
    # Cachés de gestores de paquetes y herramientas de desarrollo/IA
    (
        (
            "pip\\cache",
            "npm-cache",
            ".npm\\_cacache",
            ".npm\\_logs",
            "pnpm\\store",
            "yarn\\cache",
            "uv\\cache",
            "ms-playwright",
            ".cache\\",
            ".cargo\\registry\\cache",
            ".rustup\\downloads",
            ".bun\\install\\cache",
            ".conda\\pkgs",
            "anaconda3\\pkgs",
            "miniconda3\\pkgs",
            ".android\\cache",
            ".android\\build-cache",
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            ".parcel-cache",
            ".next\\cache",
            ".turbo",
        ),
        SafetyLevel.SAFE,
        "Caché de Desarrollo",
        "Caché de descargas o compilación de herramientas de desarrollo/IA. Seguro de limpiar; se regenera si vuelves a instalar o compilar.",
    ),
]

# Nombres exactos de subcarpetas de caché seguras en cualquier parte del equipo
SAFE_CACHE_DIR_NAMES = {
    "cache",
    "caches",
    "cache_data",
    "cache2",
    ".cache",
    "_cacache",
    "_logs",
    "code cache",
    "gpucache",
    "dawncache",
    "grshadercache",
    "shadercache",
    "shader_cache",
    "dxcache",
    "glcache",
    "nv_cache",
    "d3dscache",
    "vkcache",
    "htmlcache",
    "crashpad",
    "crashdumps",
    "crash-reports",
    "temp",
    "tmp",
    "logs",
    "webcache",
    "webcache2",
    "media cache",
    "deriveddatacache",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".parcel-cache",
    ".turbo",
}

# Carpetas en raíz de disco que suelen contener extractores temporales de controladores o temporales
ROOT_TEMP_DIR_NAMES = {"temp", "tmp", "amd", "nvidia", "intel", "perflogs"}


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


def _match_known_path_rule(abs_path: str) -> SafetyAssessment | None:
    """Comprueba si la ruta coincide con reglas conocidas de GPU, AppData o temporales."""
    normalized = abs_path.replace("/", "\\").lower()
    for patterns, level, category, reason in KNOWN_PATH_RULES:
        for pattern in patterns:
            if pattern in normalized:
                return SafetyAssessment(
                    level=level,
                    reason=reason,
                    category=category,
                    can_delete=(level != SafetyLevel.PROTECTED),
                )
    return None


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

    # 2. Archivos críticos por nombre exacto
    if name_lower in PROTECTED_FILENAMES:
        return SafetyAssessment(
            level=SafetyLevel.PROTECTED,
            reason="Archivo crítico del sistema operativo; no debe eliminarse.",
            category="Sistema",
            can_delete=False,
        )

    # 3. Extensiones críticas de sistema / dependencias
    if ext_lower in PROTECTED_EXTENSIONS:
        return SafetyAssessment(
            level=SafetyLevel.PROTECTED,
            reason=f"Archivo de biblioteca o controlador ({ext_lower}) del que dependen programas o el sistema.",
            category="Dependencia",
            can_delete=False,
        )

    # 4. Reglas conocidas específicas (incluye rutas de caché permitidas dentro de Windows/ProgramData/Steam)
    known = _match_known_path_rule(abs_path)
    if known is not None:
        return known

    # 5. Archivos dentro de carpetas de sistema no cubiertas por cachés seguras
    for part in parts_lower[1:-1]:
        if part in SYSTEM_DIR_NAMES or part.startswith("$"):
            return SafetyAssessment(
                level=SafetyLevel.PROTECTED,
                reason="Ubicado en una carpeta del sistema operativo o programas instalados.",
                category="Sistema",
                can_delete=False,
            )

    # 6. Archivos temporales o caché (incluso dentro de AppData\Local\Temp o subcarpetas de caché)
    is_in_temp = any(part in SAFE_CACHE_DIR_NAMES for part in parts_lower[1:-1])
    if ext_lower in TEMP_EXTENSIONS or is_in_temp:
        return SafetyAssessment(
            level=SafetyLevel.SAFE,
            reason="Archivo temporal o de caché; normalmente seguro de enviar a la papelera.",
            category="Temporal / Caché",
            can_delete=True,
        )

    # 7. Archivos dentro de carpetas con dependencias de apps o desarrollo
    for part in parts_lower[1:-1]:
        if part in DEPENDENCY_DIR_NAMES:
            return SafetyAssessment(
                level=SafetyLevel.CAUTION,
                reason=f"Pertenece a '{part}'; podría ser requerido por una aplicación o proyecto.",
                category=category,
                can_delete=True,
            )

    # 8. Extensiones de precaución (ejecutables, bases de datos, máquinas virtuales, configs)
    if ext_lower in CAUTION_EXTENSIONS:
        return SafetyAssessment(
            level=SafetyLevel.CAUTION,
            reason=f"Archivo ({ext_lower}) que puede ser un instalador, base de datos o dependencia.",
            category=category,
            can_delete=True,
        )

    # 9. Archivos de usuario grandes (multimedia, comprimidos, descargas, etc.)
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


def assess_path_safety(path: str, is_dir: bool = False) -> SafetyAssessment:
    """Evalúa el nivel de seguridad de un archivo o carpeta completa."""
    if not is_dir:
        return assess_file_safety(path)

    try:
        abs_path = os.path.abspath(path)
        p = Path(abs_path)
    except OSError:
        return SafetyAssessment(
            level=SafetyLevel.PROTECTED,
            reason="Ruta inválida o inaccesible; protegida por seguridad.",
            category="Sistema",
            can_delete=False,
        )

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

    parts_lower = [part.lower() for part in p.parts]
    name_lower = p.name.lower()

    # Raíz de unidad o carpeta de perfiles principal (ej. C:\ o C:\Users)
    if len(parts_lower) <= 1 or name_lower in {"users", "usuarios"}:
        return SafetyAssessment(
            level=SafetyLevel.PROTECTED,
            reason="Carpeta estructural principal del equipo; explora su interior en lugar de eliminarla.",
            category="Sistema",
            can_delete=False,
        )

    # Carpetas temporales / extractores de drivers en raíz de disco (ej. C:\AMD, C:\NVIDIA, C:\Temp)
    if len(parts_lower) == 2 and name_lower in ROOT_TEMP_DIR_NAMES:
        return SafetyAssessment(
            level=SafetyLevel.SAFE,
            reason=f"Carpeta en raíz de unidad ('{p.name}'). Suele almacenar temporales o instaladores descomprimidos de drivers; seguro limpiar su contenido.",
            category="Temporales / Drivers en Raíz",
            can_delete=True,
        )

    # Reglas conocidas (NVIDIA DXCache, SoftwareDistribution\Download, ProgramData\...\Downloader, etc.)
    known = _match_known_path_rule(abs_path)
    if known is not None:
        return known

    if is_system_directory(abs_path):
        return SafetyAssessment(
            level=SafetyLevel.PROTECTED,
            reason="Carpeta del sistema operativo o programas instalados; eliminación denegada.",
            category="Sistema",
            can_delete=False,
        )

    # Subcarpetas de caché/temporales reconocidas por nombre dentro de AppData o apps
    if name_lower in SAFE_CACHE_DIR_NAMES or any(
        part in SAFE_CACHE_DIR_NAMES for part in parts_lower[1:-1]
    ):
        return SafetyAssessment(
            level=SafetyLevel.SAFE,
            reason=f"Carpeta de caché o temporales ('{p.name}'). Las aplicaciones la regeneran automáticamente si la necesitan.",
            category="Caché / Temporal",
            can_delete=True,
        )

    # Protección para raíces de AppData (para evitar borrar todo AppData de golpe)
    if name_lower in {"appdata", "locallow"} or (
        len(parts_lower) >= 2
        and parts_lower[-2] == "appdata"
        and name_lower in {"local", "roaming", "locallow"}
    ):
        return SafetyAssessment(
            level=SafetyLevel.PROTECTED,
            reason="Carpeta raíz de AppData del usuario. Entra en ella para limpiar cachés específicas o apps desinstaladas.",
            category="Datos de Usuario",
            can_delete=False,
        )

    # Carpeta de aplicación dentro de AppData
    if "appdata" in parts_lower[1:-1]:
        return SafetyAssessment(
            level=SafetyLevel.CAUTION,
            reason=(
                f"Datos o configuración de '{p.name}' en AppData. "
                "Puede incluir sesiones, ajustes o partidas guardadas; bórrala solo si ya desinstalaste el programa o limpia únicamente sus subcarpetas de caché."
            ),
            category="Datos de Aplicación (AppData)",
            can_delete=True,
        )

    if name_lower in DEPENDENCY_DIR_NAMES or any(
        part in DEPENDENCY_DIR_NAMES for part in parts_lower[1:-1]
    ):
        return SafetyAssessment(
            level=SafetyLevel.CAUTION,
            reason=f"Carpeta de dependencias o entorno ('{p.name}'); puede ser necesaria para un proyecto o juego.",
            category="Dependencia / Proyecto",
            can_delete=True,
        )

    return SafetyAssessment(
        level=SafetyLevel.CAUTION,
        reason="Carpeta de usuario; revisa su contenido antes de enviarla a la papelera.",
        category="Carpeta de Usuario",
        can_delete=True,
    )
