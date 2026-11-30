"""Asistente de limpieza inteligente integral para PCleaner.

Analiza todo el equipo en busca de archivos temporales, cachés, logs, volcados,
instaladores antiguos y basura acumulativa:
- Sistema Windows y actualizaciones (Temp, SoftwareDistribution, Logs, Minidump, Prefetch, Windows.old)
- ProgramData y extractores de drivers en raíz (C:\\AMD, C:\\NVIDIA, C:\\Intel, Downloader)
- GPU y Shaders (NVIDIA DXCache/GLCache, DirectX D3DSCache, AMD, Unreal)
- Librerías de juegos (Steam shadercache/temp/downloading, Epic, Riot, Battle.net, Minecraft)
- Navegadores y aplicaciones (Chrome, Edge, Brave, Firefox, Opera, Discord, Spotify, Teams, OBS, etc.)
- Herramientas de desarrollo e IA (.cache, .npm, .cargo, .conda, .gradle, .nuget, __pycache__, node_modules)
- Carpeta Descargas (descargas incompletas e instaladores antiguos)
- Motor heurístico que localiza archivos .tmp/.log/.dmp/.bak sueltos y cachés ocultas en cualquier carpeta.
"""

from __future__ import annotations

import glob
import os
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from PyQt6.QtCore import QThread, pyqtSignal

from core.safety import (
    SAFE_CACHE_DIR_NAMES,
    SafetyAssessment,
    SafetyLevel,
    TEMP_EXTENSIONS,
    assess_path_safety,
    format_size,
)
from core.scanner import list_available_disks
from core.trash import (
    BatchTrashResult,
    clean_directory_contents_to_recycle_bin,
    clean_specific_files_to_recycle_bin,
    move_to_recycle_bin,
)


@dataclass
class CleanTarget:
    """Elemento candidato a limpieza o revisión dentro del equipo."""

    id: str
    title: str
    category: str
    user_profile: str
    path: str
    size_bytes: int
    file_count: int
    safety: SafetyAssessment
    what_is_it: str
    recommendation: str
    clean_contents_only: bool = True
    specific_files: Optional[List[str]] = field(default=None)


@dataclass
class CleanExecutionItemResult:
    target_id: str
    title: str
    path: str
    success: bool
    bytes_freed: int
    deleted_count: int
    skipped_locked_count: int
    message: str


@dataclass(frozen=True)
class _KnownRule:
    id_prefix: str
    title: str
    category: str
    rel_glob: str
    level: SafetyLevel
    what_is_it: str
    recommendation: str
    clean_contents_only: bool = True


_KNOWN_SYSTEM_RULES: Tuple[_KnownRule, ...] = (
    _KnownRule(
        id_prefix="win_temp",
        title="Temporales globales de Windows (Windows\\Temp)",
        category="Windows y Actualizaciones",
        rel_glob=r"Windows\Temp",
        level=SafetyLevel.SAFE,
        what_is_it="Archivos temporales generados por servicios e instaladores de Windows.",
        recommendation="Seguro limpiar su contenido hacia la papelera (los archivos en uso se omiten).",
    ),
    _KnownRule(
        id_prefix="win_update_dl",
        title="Caché de Windows Update (SoftwareDistribution\\Download)",
        category="Windows y Actualizaciones",
        rel_glob=r"Windows\SoftwareDistribution\Download",
        level=SafetyLevel.SAFE,
        what_is_it="Paquetes de actualización de Windows ya descargados e instalados anteriormente.",
        recommendation="Seguro de limpiar; suele liberar varios GB. Windows volverá a descargar lo que necesite.",
    ),
    _KnownRule(
        id_prefix="win_logs",
        title="Registros de Windows (Windows\\Logs)",
        category="Logs y Volcados del Sistema",
        rel_glob=r"Windows\Logs",
        level=SafetyLevel.SAFE,
        what_is_it="Archivos .log de CBS, DISM y Windows Update.",
        recommendation="Seguro de limpiar; los registros activos se omiten automáticamente.",
    ),
    _KnownRule(
        id_prefix="win_livekernel",
        title="Volcados de Kernel (LiveKernelReports)",
        category="Logs y Volcados del Sistema",
        rel_glob=r"Windows\LiveKernelReports",
        level=SafetyLevel.SAFE,
        what_is_it="Volcados de memoria generados ante fallos de controladores o video.",
        recommendation="Seguro de limpiar si no estás diagnosticando un pantallazo azul reciente.",
    ),
    _KnownRule(
        id_prefix="win_minidump",
        title="Minivolcados de Fallos (Windows\\Minidump)",
        category="Logs y Volcados del Sistema",
        rel_glob=r"Windows\Minidump",
        level=SafetyLevel.SAFE,
        what_is_it="Archivos .dmp guardados tras reinicios inesperados (BSOD).",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="win_prefetch",
        title="Precarga de Windows (Windows\\Prefetch)",
        category="Windows y Actualizaciones",
        rel_glob=r"Windows\Prefetch",
        level=SafetyLevel.SAFE,
        what_is_it="Historial antiguo de arranque rápido de aplicaciones.",
        recommendation="Seguro de limpiar; Windows regenera solo los accesos de programas que sigas usando.",
    ),
    _KnownRule(
        id_prefix="win_old",
        title="Instalación anterior de Windows (Windows.old)",
        category="Windows y Actualizaciones",
        rel_glob=r"Windows.old",
        level=SafetyLevel.CAUTION,
        what_is_it="Respaldo completo de una versión anterior de Windows tras una actualización grande.",
        recommendation="Precaución: libera muchos GB, pero bórralo solo si tu Windows actual funciona bien y no volverás atrás.",
        clean_contents_only=False,
    ),
    _KnownRule(
        id_prefix="win_bt",
        title="Temporales de instalación de Windows ($Windows.~BT / ~WS)",
        category="Windows y Actualizaciones",
        rel_glob=r"$Windows.~*",
        level=SafetyLevel.CAUTION,
        what_is_it="Archivos temporales de descarga/preparación de actualizaciones mayores de Windows.",
        recommendation="Precaución: revisa que no haya una actualización pendiente de reiniciar antes de limpiarlo.",
    ),
    _KnownRule(
        id_prefix="root_temp",
        title="Carpeta Temporal en Raíz (\\Temp / \\tmp)",
        category="Temporales y Drivers en Raíz",
        rel_glob=r"Temp",
        level=SafetyLevel.SAFE,
        what_is_it="Carpeta temporal en la raíz del disco usada por instaladores heredados.",
        recommendation="Seguro limpiar su contenido.",
    ),
    _KnownRule(
        id_prefix="root_tmp",
        title="Carpeta Temporal en Raíz (\\tmp)",
        category="Temporales y Drivers en Raíz",
        rel_glob=r"tmp",
        level=SafetyLevel.SAFE,
        what_is_it="Carpeta temporal en la raíz del disco.",
        recommendation="Seguro limpiar su contenido.",
    ),
    _KnownRule(
        id_prefix="root_amd",
        title="Instaladores descomprimidos de AMD (C:\\AMD)",
        category="Temporales y Drivers en Raíz",
        rel_glob=r"AMD",
        level=SafetyLevel.SAFE,
        what_is_it="Carpeta donde el instalador de drivers AMD Radeon descomprime paquetes antes de instalar.",
        recommendation="Seguro limpiar tras haber completado la instalación del controlador.",
    ),
    _KnownRule(
        id_prefix="root_nvidia",
        title="Instaladores descomprimidos de NVIDIA (C:\\NVIDIA)",
        category="Temporales y Drivers en Raíz",
        rel_glob=r"NVIDIA",
        level=SafetyLevel.SAFE,
        what_is_it="Carpeta donde los instaladores antiguos de NVIDIA extraen sus archivos temporales.",
        recommendation="Seguro limpiar una vez instalado el driver.",
    ),
    _KnownRule(
        id_prefix="root_intel",
        title="Instaladores descomprimidos de Intel (C:\\Intel)",
        category="Temporales y Drivers en Raíz",
        rel_glob=r"Intel",
        level=SafetyLevel.SAFE,
        what_is_it="Archivos temporales extraídos por actualizadores de drivers Intel.",
        recommendation="Seguro limpiar si no hay una instalación de driver en curso.",
    ),
    _KnownRule(
        id_prefix="root_perflogs",
        title="Registros de Rendimiento (PerfLogs)",
        category="Logs y Volcados del Sistema",
        rel_glob=r"PerfLogs",
        level=SafetyLevel.SAFE,
        what_is_it="Logs de diagnóstico de rendimiento de Windows.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="pd_nv_dl",
        title="NVIDIA ProgramData — Instaladores descargados (Downloader)",
        category="ProgramData y Drivers",
        rel_glob=r"ProgramData\NVIDIA Corporation\Downloader",
        level=SafetyLevel.SAFE,
        what_is_it="Instaladores completos de drivers GeForce descargados anteriormente en segundo plano.",
        recommendation="Seguro de limpiar; suele acumular varios GB de versiones viejas de drivers.",
    ),
    _KnownRule(
        id_prefix="pd_nv_cache",
        title="NVIDIA ProgramData — NV_Cache",
        category="GPU y Shaders",
        rel_glob=r"ProgramData\NVIDIA Corporation\NV_Cache",
        level=SafetyLevel.SAFE,
        what_is_it="Caché global de shaders de NVIDIA en ProgramData.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="pd_wer",
        title="ProgramData — Reportes de Errores (WER)",
        category="Logs y Volcados del Sistema",
        rel_glob=r"ProgramData\Microsoft\Windows\WER",
        level=SafetyLevel.SAFE,
        what_is_it="Reportes y volcados globales de errores de Windows.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="pd_uso_logs",
        title="ProgramData — Logs de Windows Update (USOShared\\Logs)",
        category="Logs y Volcados del Sistema",
        rel_glob=r"ProgramData\USOShared\Logs",
        level=SafetyLevel.SAFE,
        what_is_it="Registros del servicio Update Session Orchestrator.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="pd_epic_vault",
        title="Epic Games — VaultCache (ProgramData)",
        category="Juegos y Launchers",
        rel_glob=r"ProgramData\Epic\EpicGamesLauncher\VaultCache",
        level=SafetyLevel.SAFE,
        what_is_it="Caché de recursos/instaladores descargados del Vault de Epic Games / Unreal.",
        recommendation="Seguro de limpiar si no necesitas conservar copias locales de assets del Vault.",
    ),
    _KnownRule(
        id_prefix="pd_bnet_cache",
        title="Battle.net — Caché y Logs (ProgramData)",
        category="Juegos y Launchers",
        rel_glob=r"ProgramData\Battle.net\Agent\data\cache",
        level=SafetyLevel.SAFE,
        what_is_it="Caché de descargas y parches del agente de Battle.net.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="pd_pkg_cache",
        title="ProgramData — Package Cache (Instaladores MSI)",
        category="ProgramData y Drivers",
        rel_glob=r"ProgramData\Package Cache",
        level=SafetyLevel.CAUTION,
        what_is_it="Copias de instaladores de Visual Studio, C++ Redistributables y SDKs.",
        recommendation="Precaución: libera bastante espacio, pero al reparar o desinstalar algún programa podría pedirte el instalador.",
    ),
)


_KNOWN_USER_RULES: Tuple[_KnownRule, ...] = (
    # --- GPU y Shaders ---
    _KnownRule(
        id_prefix="nvidia_dxcache",
        title="NVIDIA DirectX Shader Cache (DXCache)",
        category="GPU y Shaders",
        rel_glob=r"AppData\Local\NVIDIA\DXCache",
        level=SafetyLevel.SAFE,
        what_is_it="Shaders DirectX compilados por tu tarjeta gráfica NVIDIA para acelerar la carga de juegos.",
        recommendation="Seguro de limpiar. Se regenera automáticamente al abrir tus juegos.",
    ),
    _KnownRule(
        id_prefix="nvidia_low_dxcache",
        title="NVIDIA PerDriverVersion DXCache",
        category="GPU y Shaders",
        rel_glob=r"AppData\LocalLow\NVIDIA\PerDriverVersion\DXCache",
        level=SafetyLevel.SAFE,
        what_is_it="Caché de shaders DirectX por versión de driver NVIDIA en LocalLow.",
        recommendation="Seguro de limpiar; suele acumular restos de versiones anteriores del controlador.",
    ),
    _KnownRule(
        id_prefix="nvidia_glcache",
        title="NVIDIA OpenGL Cache (GLCache)",
        category="GPU y Shaders",
        rel_glob=r"AppData\Local\NVIDIA\GLCache",
        level=SafetyLevel.SAFE,
        what_is_it="Shaders OpenGL/Vulkan compilados por NVIDIA.",
        recommendation="Seguro de limpiar; se reconstruye automáticamente.",
    ),
    _KnownRule(
        id_prefix="nvidia_optix",
        title="NVIDIA OptiX / Compute Cache",
        category="GPU y Shaders",
        rel_glob=r"AppData\Local\NVIDIA\OptixCache",
        level=SafetyLevel.SAFE,
        what_is_it="Caché de kernels de raytracing/cómputo NVIDIA OptiX.",
        recommendation="Seguro de limpiar si no estás renderizando en este momento.",
    ),
    _KnownRule(
        id_prefix="nvidia_nvcache",
        title="NVIDIA NV_Cache",
        category="GPU y Shaders",
        rel_glob=r"AppData\Local\NVIDIA Corporation\NV_Cache",
        level=SafetyLevel.SAFE,
        what_is_it="Caché heredada de controladores NVIDIA.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="directx_d3d",
        title="Windows Direct3D Shader Cache (D3DSCache)",
        category="GPU y Shaders",
        rel_glob=r"AppData\Local\D3DSCache",
        level=SafetyLevel.SAFE,
        what_is_it="Caché de shaders Direct3D administrada por Windows.",
        recommendation="Seguro de limpiar; Windows y los juegos la regeneran automáticamente.",
    ),
    _KnownRule(
        id_prefix="amd_dxcache",
        title="AMD DirectX / OpenGL / Vulkan Cache",
        category="GPU y Shaders",
        rel_glob=r"AppData\Local\AMD\*Cache*",
        level=SafetyLevel.SAFE,
        what_is_it="Caché de shaders de controladores AMD Radeon.",
        recommendation="Seguro de limpiar; se vuelve a generar cuando ejecutas juegos.",
    ),
    _KnownRule(
        id_prefix="ue_ddc",
        title="Unreal Engine DerivedDataCache",
        category="GPU y Shaders",
        rel_glob=r"AppData\Local\UnrealEngine\Common\DerivedDataCache",
        level=SafetyLevel.SAFE,
        what_is_it="Recursos y shaders compilados compartidos por proyectos o juegos en Unreal Engine.",
        recommendation="Seguro de limpiar si necesitas espacio; se recompila si abres el editor.",
    ),
    # --- Temporales y Sistema del Usuario ---
    _KnownRule(
        id_prefix="user_temp",
        title="Carpeta Temporal del Usuario (AppData\\Local\\Temp)",
        category="Temporales del Usuario",
        rel_glob=r"AppData\Local\Temp",
        level=SafetyLevel.SAFE,
        what_is_it="Archivos temporales creados por instaladores, compresores y aplicaciones.",
        recommendation="Muy seguro de limpiar. Los archivos en uso por programas abiertos se omiten.",
    ),
    _KnownRule(
        id_prefix="crash_dumps",
        title="Volcados de Fallos (CrashDumps)",
        category="Logs y Volcados del Sistema",
        rel_glob=r"AppData\Local\CrashDumps",
        level=SafetyLevel.SAFE,
        what_is_it="Archivos .dmp pesados generados cuando un programa se cierra inesperadamente.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="windows_wer",
        title="Reportes de Errores de Windows (WER)",
        category="Logs y Volcados del Sistema",
        rel_glob=r"AppData\Local\Microsoft\Windows\WER",
        level=SafetyLevel.SAFE,
        what_is_it="Informes antiguos de errores de Windows Error Reporting.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="inet_cache",
        title="Caché Temporal de Internet (INetCache)",
        category="Temporales del Usuario",
        rel_glob=r"AppData\Local\Microsoft\Windows\INetCache",
        level=SafetyLevel.SAFE,
        what_is_it="Archivos temporales descargados por componentes web de Windows y Office.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="uwp_temp",
        title="Temporales de Apps Microsoft Store (Packages\\*\\AC\\Temp)",
        category="Temporales del Usuario",
        rel_glob=r"AppData\Local\Packages\*\AC\Temp",
        level=SafetyLevel.SAFE,
        what_is_it="Archivos temporales internos de aplicaciones UWP / Microsoft Store.",
        recommendation="Seguro de limpiar.",
    ),
    # --- Navegadores (sin borrar contraseñas ni sesiones) ---
    _KnownRule(
        id_prefix="chrome_cache",
        title="Google Chrome — Caché Web y GPU",
        category="Cachés de Navegadores",
        rel_glob=r"AppData\Local\Google\Chrome\User Data\*\*Cache*",
        level=SafetyLevel.SAFE,
        what_is_it="Caché web, JavaScript y GPU de Google Chrome.",
        recommendation="Seguro de limpiar. No borra contraseñas, historial ni sesiones.",
    ),
    _KnownRule(
        id_prefix="edge_cache",
        title="Microsoft Edge — Caché Web y GPU",
        category="Cachés de Navegadores",
        rel_glob=r"AppData\Local\Microsoft\Edge\User Data\*\*Cache*",
        level=SafetyLevel.SAFE,
        what_is_it="Caché web, código y GPU de Microsoft Edge.",
        recommendation="Seguro de limpiar. Conserva contraseñas y sesiones.",
    ),
    _KnownRule(
        id_prefix="brave_cache",
        title="Brave — Caché Web y GPU",
        category="Cachés de Navegadores",
        rel_glob=r"AppData\Local\BraveSoftware\Brave-Browser\User Data\*\*Cache*",
        level=SafetyLevel.SAFE,
        what_is_it="Caché web y GPU de Brave Browser.",
        recommendation="Seguro de limpiar. No afecta marcadores ni contraseñas.",
    ),
    _KnownRule(
        id_prefix="vivaldi_cache",
        title="Vivaldi — Caché Web y GPU",
        category="Cachés de Navegadores",
        rel_glob=r"AppData\Local\Vivaldi\User Data\*\*Cache*",
        level=SafetyLevel.SAFE,
        what_is_it="Caché web de Vivaldi.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="firefox_cache",
        title="Mozilla Firefox — Caché (cache2)",
        category="Cachés de Navegadores",
        rel_glob=r"AppData\Local\Mozilla\Firefox\Profiles\*\cache2",
        level=SafetyLevel.SAFE,
        what_is_it="Caché de páginas web e imágenes de Firefox.",
        recommendation="Seguro de limpiar. Conserva marcadores y contraseñas.",
    ),
    _KnownRule(
        id_prefix="opera_cache",
        title="Opera / Opera GX — Caché",
        category="Cachés de Navegadores",
        rel_glob=r"AppData\Local\Opera Software\*\*Cache*",
        level=SafetyLevel.SAFE,
        what_is_it="Caché web de Opera / Opera GX.",
        recommendation="Seguro de limpiar. No borra contraseñas ni sesiones.",
    ),
    # --- Aplicaciones y Juegos ---
    _KnownRule(
        id_prefix="discord_cache",
        title="Discord — Caché y Media",
        category="Cachés de Aplicaciones",
        rel_glob=r"AppData\Roaming\discord\*Cache*",
        level=SafetyLevel.SAFE,
        what_is_it="Imágenes, GIFs y archivos multimedia cacheados por Discord.",
        recommendation="Seguro de limpiar. No cierra tu sesión de Discord.",
    ),
    _KnownRule(
        id_prefix="spotify_cache",
        title="Spotify — Caché de Audio (Storage)",
        category="Cachés de Aplicaciones",
        rel_glob=r"AppData\Local\Spotify\Storage",
        level=SafetyLevel.SAFE,
        what_is_it="Canciones y portadas almacenadas en caché por Spotify (suele ocupar varios GB).",
        recommendation="Seguro de limpiar; Spotify volverá a reproducir por streaming.",
    ),
    _KnownRule(
        id_prefix="teams_cache",
        title="Microsoft Teams — Caché",
        category="Cachés de Aplicaciones",
        rel_glob=r"AppData\Roaming\Microsoft\Teams\*Cache*",
        level=SafetyLevel.SAFE,
        what_is_it="Archivos y multimedia cacheados por Microsoft Teams.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="slack_cache",
        title="Slack — Caché",
        category="Cachés de Aplicaciones",
        rel_glob=r"AppData\Roaming\Slack\*Cache*",
        level=SafetyLevel.SAFE,
        what_is_it="Caché interna de imágenes y código de Slack.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="obs_logs",
        title="OBS Studio — Logs y Volcados",
        category="Cachés de Aplicaciones",
        rel_glob=r"AppData\Roaming\obs-studio\logs",
        level=SafetyLevel.SAFE,
        what_is_it="Registros de sesiones antiguas de grabación/streaming de OBS Studio.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="vscode_cache",
        title="VS Code — Caché y Extensiones VSIX",
        category="Cachés de Aplicaciones",
        rel_glob=r"AppData\Roaming\Code\Cached*",
        level=SafetyLevel.SAFE,
        what_is_it="Cachés compiladas e instaladores temporales de extensiones en VS Code.",
        recommendation="Seguro de limpiar; no elimina tus ajustes ni extensiones.",
    ),
    _KnownRule(
        id_prefix="steam_htmlcache",
        title="Steam — Caché Web (htmlcache)",
        category="Juegos y Launchers",
        rel_glob=r"AppData\Local\Steam\htmlcache",
        level=SafetyLevel.SAFE,
        what_is_it="Caché del navegador integrado de Steam.",
        recommendation="Seguro de limpiar; no borra tus juegos.",
    ),
    _KnownRule(
        id_prefix="epic_cache",
        title="Epic Games Launcher — WebCache / Logs",
        category="Juegos y Launchers",
        rel_glob=r"AppData\Local\EpicGamesLauncher\Saved\webcache*",
        level=SafetyLevel.SAFE,
        what_is_it="Caché web de la tienda de Epic Games Launcher.",
        recommendation="Seguro de limpiar; no afecta juegos instalados.",
    ),
    _KnownRule(
        id_prefix="minecraft_logs",
        title="Minecraft — Logs y Reportes de Fallo",
        category="Juegos y Launchers",
        rel_glob=r"AppData\Roaming\.minecraft\logs",
        level=SafetyLevel.SAFE,
        what_is_it="Archivos de registro antiguos de sesiones de Minecraft.",
        recommendation="Seguro de limpiar; no afecta mundos ni mods.",
    ),
    _KnownRule(
        id_prefix="roblox_logs",
        title="Roblox — Logs y Caché HTTP",
        category="Juegos y Launchers",
        rel_glob=r"AppData\Local\Roblox\logs",
        level=SafetyLevel.SAFE,
        what_is_it="Registros acumulados por Roblox Player/Studio.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="adobe_cache",
        title="Adobe — Media Cache Files",
        category="Cachés de Aplicaciones",
        rel_glob=r"AppData\Roaming\Adobe\Common\Media Cache*",
        level=SafetyLevel.SAFE,
        what_is_it="Archivos de pico de audio y previsualización de Premiere/After Effects.",
        recommendation="Seguro de limpiar; Adobe los regenera si vuelves a abrir un proyecto.",
    ),
    # --- Cachés de Desarrollo e IA (AppData y raíz de usuario) ---
    _KnownRule(
        id_prefix="user_dot_cache",
        title="Caché Global de Herramientas e IA (.cache)",
        category="Cachés de Desarrollo",
        rel_glob=r".cache\*",
        level=SafetyLevel.SAFE,
        what_is_it="Caché de modelos/paquetes en C:\\Users\\<usuario>\\.cache (HuggingFace, PyTorch, Playwright, pip, etc.).",
        recommendation="Seguro de limpiar; si vuelves a usar ese modelo o herramienta se descargará de nuevo.",
    ),
    _KnownRule(
        id_prefix="pip_cache",
        title="Python pip — Caché de paquetes",
        category="Cachés de Desarrollo",
        rel_glob=r"AppData\Local\pip\cache",
        level=SafetyLevel.SAFE,
        what_is_it="Paquetes (.whl) descargados por pip en instalaciones anteriores.",
        recommendation="Seguro de limpiar; no afecta tus entornos virtuales ya creados.",
    ),
    _KnownRule(
        id_prefix="uv_cache",
        title="Python uv — Caché de paquetes",
        category="Cachés de Desarrollo",
        rel_glob=r"AppData\Local\uv\cache",
        level=SafetyLevel.SAFE,
        what_is_it="Caché global de paquetes de uv.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="npm_cache",
        title="Node.js npm — Caché (npm-cache / .npm\\_cacache)",
        category="Cachés de Desarrollo",
        rel_glob=r"AppData\Local\npm-cache",
        level=SafetyLevel.SAFE,
        what_is_it="Paquetes tarballs guardados en caché por npm.",
        recommendation="Seguro de limpiar; no afecta los node_modules de tus proyectos.",
    ),
    _KnownRule(
        id_prefix="dot_npm_cache",
        title="Node.js .npm\\_cacache",
        category="Cachés de Desarrollo",
        rel_glob=r".npm\_cacache",
        level=SafetyLevel.SAFE,
        what_is_it="Caché de descargas de npm en la carpeta del usuario.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="pnpm_store",
        title="Node.js pnpm — Store global",
        category="Cachés de Desarrollo",
        rel_glob=r"AppData\Local\pnpm\store",
        level=SafetyLevel.SAFE,
        what_is_it="Almacén de paquetes cacheados por pnpm.",
        recommendation="Seguro de limpiar (pnpm volverá a descargar lo que necesiten tus proyectos).",
    ),
    _KnownRule(
        id_prefix="cargo_cache",
        title="Rust Cargo — Caché de crates (.cargo\\registry\\cache)",
        category="Cachés de Desarrollo",
        rel_glob=r".cargo\registry\cache",
        level=SafetyLevel.SAFE,
        what_is_it="Paquetes .crate comprimidos descargados por Cargo.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="conda_pkgs",
        title="Conda / Anaconda — Caché de paquetes (pkgs)",
        category="Cachés de Desarrollo",
        rel_glob=r".conda\pkgs",
        level=SafetyLevel.SAFE,
        what_is_it="Archivos comprimidos descargados por Conda.",
        recommendation="Seguro de limpiar; no borra tus entornos creados.",
    ),
    _KnownRule(
        id_prefix="android_cache",
        title="Android Studio / SDK — Cachés (.android\\cache)",
        category="Cachés de Desarrollo",
        rel_glob=r".android\*cache*",
        level=SafetyLevel.SAFE,
        what_is_it="Cachés de compilación y emulador de Android.",
        recommendation="Seguro de limpiar.",
    ),
    _KnownRule(
        id_prefix="nuget_cache",
        title=".NET NuGet — Paquetes globales (.nuget\\packages)",
        category="Cachés de Desarrollo",
        rel_glob=r".nuget\packages",
        level=SafetyLevel.CAUTION,
        what_is_it="Paquetes NuGet compartidos por proyectos .NET.",
        recommendation="Precaución: se descargan de nuevo al compilar, pero requerirán conexión.",
    ),
    _KnownRule(
        id_prefix="gradle_cache",
        title="Android / Java Gradle — Caché (.gradle\\caches)",
        category="Cachés de Desarrollo",
        rel_glob=r".gradle\caches",
        level=SafetyLevel.CAUTION,
        what_is_it="Dependencias compiladas por Gradle / Android Studio.",
        recommendation="Precaución: libera muchos GB, aunque el próximo build descargará dependencias.",
    ),
    _KnownRule(
        id_prefix="m2_repo",
        title="Java Maven — Repositorio local (.m2\\repository)",
        category="Cachés de Desarrollo",
        rel_glob=r".m2\repository",
        level=SafetyLevel.CAUTION,
        what_is_it="Dependencias Java descargadas por Maven.",
        recommendation="Precaución: el próximo build descargará lo que necesite.",
    ),
)

_SKIP_PROFILES = {"all users", "default", "default user", "public"}
_HEURISTIC_SKIP_DIRS = {
    "windows",
    "program files",
    "program files (x86)",
    "$recycle.bin",
    "system volume information",
    ".git",
    "steamapps",
    "onedrive",
}
_INSTALLER_EXTS = {".exe", ".msi", ".msix", ".iso"}
_PARTIAL_DOWNLOAD_EXTS = {".crdownload", ".part", ".tmp"}


def discover_user_profiles(extra_profiles: Optional[Sequence[Tuple[str, str]]] = None) -> List[Tuple[str, str]]:
    """Devuelve lista de (nombre_perfil, ruta_carpeta_usuario) accesibles en el equipo."""
    if extra_profiles is not None:
        return [(name, os.path.abspath(path)) for name, path in extra_profiles if os.path.isdir(path)]

    profiles: List[Tuple[str, str]] = []
    seen_paths: set[str] = set()

    current_home = os.path.abspath(os.path.expanduser("~"))
    if os.path.isdir(current_home):
        norm = os.path.normcase(current_home)
        seen_paths.add(norm)
        profiles.append((os.path.basename(current_home) or "Usuario", current_home))

    users_root = os.path.join(os.path.splitdrive(current_home)[0] or "C:", os.sep, "Users")
    if os.path.isdir(users_root):
        try:
            with os.scandir(users_root) as it:
                for entry in it:
                    try:
                        if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                            continue
                        if entry.name.lower() in _SKIP_PROFILES:
                            continue
                        norm = os.path.normcase(os.path.abspath(entry.path))
                        if norm in seen_paths:
                            continue
                        seen_paths.add(norm)
                        profiles.append((entry.name, os.path.abspath(entry.path)))
                    except OSError:
                        continue
        except OSError:
            pass

    return profiles


def _measure_folder(path: str, should_stop: Optional[Callable[[], bool]] = None) -> Tuple[int, int]:
    """Calcula (total_bytes, total_files) de una carpeta sin seguir enlaces simbólicos."""
    total_bytes = 0
    total_files = 0
    stack = [path]
    while stack:
        if should_stop and should_stop():
            break
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    if should_stop and should_stop():
                        break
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
    return total_bytes, total_files


def _find_nested_cache_dirs(
    app_dir: str,
    max_depth: int = 3,
    should_stop: Optional[Callable[[], bool]] = None,
) -> List[str]:
    """Busca subcarpetas de caché conocidas dentro de una carpeta de aplicación."""
    found: List[str] = []
    queue: List[Tuple[str, int]] = [(app_dir, 0)]
    while queue:
        if should_stop and should_stop():
            break
        current, depth = queue.pop(0)
        if depth >= max_depth:
            continue
        try:
            with os.scandir(current) as it:
                for entry in it:
                    if should_stop and should_stop():
                        break
                    try:
                        if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                            continue
                        name_lower = entry.name.lower()
                        if name_lower in SAFE_CACHE_DIR_NAMES:
                            found.append(entry.path)
                        else:
                            queue.append((entry.path, depth + 1))
                    except OSError:
                        continue
        except OSError:
            continue
    return found


def _scan_game_libraries(
    add_target: Callable[[CleanTarget], None],
    min_cache_bytes: int,
    should_stop: Optional[Callable[[], bool]],
    on_progress: Optional[Callable[[str], None]],
) -> None:
    """Busca cachés de shaders, descargas rotas y logs en librerías de Steam/Epic/Riot de todos los discos."""
    game_rel_rules = (
        ("steam_shadercache", "Steam — Shader Cache (steamapps\\shadercache)", r"steamapps\shadercache",
         "Caché de shaders precompilados de tus juegos de Steam (suele pesar varios GB).",
         "Seguro de limpiar; Steam los vuelve a compilar o descargar solo si ejecutas ese juego."),
        ("steam_temp", "Steam — Descargas Temporales (steamapps\\temp)", r"steamapps\temp",
         "Archivos temporales sobrantes de actualizaciones de Steam.",
         "Seguro de limpiar siempre que no estés actualizando un juego ahora."),
        ("steam_downloading", "Steam — Descargas Pendientes (steamapps\\downloading)", r"steamapps\downloading",
         "Restos de descargas interrumpidas o en cola de Steam.",
         "Precaución: limpia esto solo si no tienes juegos pausados a medio descargar."),
        ("steam_http", "Steam — Caché HTTP (appcache\\httpcache)", r"appcache\httpcache",
         "Caché web de carátulas y tienda dentro de la carpeta de Steam.",
         "Seguro de limpiar."),
        ("steam_dumps", "Steam — Volcados y Logs", r"dumps",
         "Volcados de fallos de Steam.",
         "Seguro de limpiar."),
    )

    for disk in list_available_disks():
        if should_stop and should_stop():
            break
        root = disk.mountpoint
        steam_candidates = [
            os.path.join(root, "Program Files (x86)", "Steam"),
            os.path.join(root, "Program Files", "Steam"),
            os.path.join(root, "Steam"),
            os.path.join(root, "SteamLibrary"),
            os.path.join(root, "Games", "SteamLibrary"),
        ]
        for steam_dir in steam_candidates:
            if not os.path.isdir(steam_dir):
                continue
            for prefix, title, rel, what, rec in game_rel_rules:
                if should_stop and should_stop():
                    break
                full_path = os.path.join(steam_dir, rel)
                if not os.path.isdir(full_path) or os.path.islink(full_path):
                    continue
                if on_progress:
                    on_progress(f"Revisando librería Steam: {full_path}...")
                size_b, count_f = _measure_folder(full_path, should_stop)
                if size_b < min_cache_bytes or count_f == 0:
                    continue
                level = SafetyLevel.CAUTION if "downloading" in prefix else SafetyLevel.SAFE
                add_target(
                    CleanTarget(
                        id=f"game_{prefix}_{abs(hash(os.path.normcase(full_path)))}",
                        title=f"{title} [{disk.mountpoint}]",
                        category="Juegos y Launchers",
                        user_profile="Sistema / Juegos",
                        path=os.path.abspath(full_path),
                        size_bytes=size_b,
                        file_count=count_f,
                        safety=SafetyAssessment(
                            level=level,
                            reason=f"{what} {rec}",
                            category="Juegos y Launchers",
                            can_delete=True,
                        ),
                        what_is_it=what,
                        recommendation=rec,
                        clean_contents_only=True,
                    )
                )


def _scan_user_downloads(
    user_name: str,
    home_dir: str,
    add_target: Callable[[CleanTarget], None],
    min_cache_bytes: int,
    should_stop: Optional[Callable[[], bool]],
) -> None:
    """Detecta descargas incompletas (.crdownload/.part) e instaladores antiguos en Downloads."""
    dl_dir = os.path.join(home_dir, "Downloads")
    if not os.path.isdir(dl_dir) or os.path.islink(dl_dir):
        return

    partials: List[str] = []
    partials_bytes = 0
    installers: List[str] = []
    installers_bytes = 0

    try:
        with os.scandir(dl_dir) as it:
            for entry in it:
                if should_stop and should_stop():
                    break
                try:
                    if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                        continue
                    ext = os.path.splitext(entry.name)[1].lower()
                    sz = entry.stat(follow_symlinks=False).st_size
                    if ext in _PARTIAL_DOWNLOAD_EXTS:
                        partials.append(entry.path)
                        partials_bytes += sz
                    elif ext in _INSTALLER_EXTS:
                        installers.append(entry.path)
                        installers_bytes += sz
                except OSError:
                    continue
    except OSError:
        return

    if partials and partials_bytes >= min_cache_bytes:
        add_target(
            CleanTarget(
                id=f"dl_partials_{user_name}",
                title=f"Descargas incompletas o temporales ({len(partials)} archivos)",
                category="Descargas e Instaladores",
                user_profile=user_name,
                path=dl_dir,
                size_bytes=partials_bytes,
                file_count=len(partials),
                safety=SafetyAssessment(
                    level=SafetyLevel.SAFE,
                    reason="Archivos .crdownload, .part o .tmp de descargas interrumpidas en Descargas.",
                    category="Descargas e Instaladores",
                    can_delete=True,
                ),
                what_is_it="Descargas incompletas o temporales acumuladas en tu carpeta Descargas.",
                recommendation="Seguro de limpiar si no tienes una descarga activa en el navegador ahora mismo.",
                clean_contents_only=True,
                specific_files=partials,
            )
        )

    if installers and installers_bytes >= max(min_cache_bytes, 10 * 1024 * 1024):
        add_target(
            CleanTarget(
                id=f"dl_installers_{user_name}",
                title=f"Instaladores antiguos en Descargas ({len(installers)} .exe/.msi/.iso)",
                category="Descargas e Instaladores",
                user_profile=user_name,
                path=dl_dir,
                size_bytes=installers_bytes,
                file_count=len(installers),
                safety=SafetyAssessment(
                    level=SafetyLevel.CAUTION,
                    reason="Instaladores (.exe, .msi, .iso) guardados en Descargas.",
                    category="Descargas e Instaladores",
                    can_delete=True,
                ),
                what_is_it="Instaladores e imágenes ISO acumulados en tu carpeta Descargas.",
                recommendation="Precaución: si ya instalaste esos programas, puedes enviarlos a la papelera para liberar mucho espacio.",
                clean_contents_only=True,
                specific_files=installers,
            )
        )


def _scan_heuristic_directory(
    root_dir: str,
    user_label: str,
    add_target: Callable[[CleanTarget], None],
    seen_norm_paths: set[str],
    min_cache_bytes: int,
    max_depth: int = 4,
    files_only: bool = False,
    should_stop: Optional[Callable[[], bool]] = None,
    on_progress: Optional[Callable[[str], None]] = None,
) -> None:
    """Busca recursivamente cachés ocultas, carpetas de temporales y archivos .tmp/.log/.dmp sueltos."""
    if not os.path.isdir(root_dir) or os.path.islink(root_dir):
        return

    queue: List[Tuple[str, int]] = [(os.path.abspath(root_dir), 0)]
    while queue:
        if should_stop and should_stop():
            break
        current_dir, depth = queue.pop(0)
        norm_cur = os.path.normcase(current_dir)
        if norm_cur in seen_norm_paths:
            continue

        junk_files: List[str] = []
        junk_bytes = 0

        try:
            with os.scandir(current_dir) as it:
                entries = list(it)
        except OSError:
            continue

        for entry in entries:
            if should_stop and should_stop():
                break
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if files_only:
                        continue
                    d_name = entry.name.lower()
                    d_abs = os.path.abspath(entry.path)
                    d_norm = os.path.normcase(d_abs)
                    if d_norm in seen_norm_paths or d_name in _HEURISTIC_SKIP_DIRS:
                        continue

                    # Detectar cachés seguras por nombre (__pycache__, Logs, Temp, GPUCache, .pytest_cache, etc.)
                    if d_name in SAFE_CACHE_DIR_NAMES:
                        sz, cnt = _measure_folder(d_abs, should_stop)
                        if sz >= min_cache_bytes and cnt > 0:
                            add_target(
                                CleanTarget(
                                    id=f"heur_cache_{abs(hash(d_norm))}",
                                    title=f"{os.path.basename(current_dir)}\\{entry.name}",
                                    category="Basura y Cachés Detectadas",
                                    user_profile=user_label,
                                    path=d_abs,
                                    size_bytes=sz,
                                    file_count=cnt,
                                    safety=SafetyAssessment(
                                        level=SafetyLevel.SAFE,
                                        reason=f"Carpeta de caché/logs/temporales ('{entry.name}') detectada automáticamente.",
                                        category="Basura y Cachés Detectadas",
                                        can_delete=True,
                                    ),
                                    what_is_it=f"Carpeta de caché, registros o temporales detectada en {current_dir}.",
                                    recommendation="Seguro de limpiar hacia la papelera.",
                                    clean_contents_only=True,
                                )
                            )
                        continue

                    # Detectar artefactos pesados de desarrollo (node_modules, .venv, venv)
                    if d_name in {"node_modules", ".venv", "venv"}:
                        sz, cnt = _measure_folder(d_abs, should_stop)
                        if sz >= max(min_cache_bytes, 20 * 1024 * 1024) and cnt > 0:
                            add_target(
                                CleanTarget(
                                    id=f"heur_dev_{abs(hash(d_norm))}",
                                    title=f"{os.path.basename(current_dir)}\\{entry.name} (Entorno/Dependencias)",
                                    category="Artefactos de Proyectos y Desarrollo",
                                    user_profile=user_label,
                                    path=d_abs,
                                    size_bytes=sz,
                                    file_count=cnt,
                                    safety=SafetyAssessment(
                                        level=SafetyLevel.CAUTION,
                                        reason=f"Dependencias '{entry.name}' de un proyecto local.",
                                        category="Artefactos de Proyectos y Desarrollo",
                                        can_delete=True,
                                    ),
                                    what_is_it=f"Carpeta de dependencias '{entry.name}' del proyecto '{os.path.basename(current_dir)}'.",
                                    recommendation="Precaución: borra solo si es un proyecto archivado o que ya no usas (puedes reinstalar con npm/pip).",
                                    clean_contents_only=False,
                                )
                            )
                        continue

                    if depth + 1 < max_depth:
                        queue.append((d_abs, depth + 1))

                elif entry.is_file(follow_symlinks=False):
                    ext = os.path.splitext(entry.name)[1].lower()
                    if ext in TEMP_EXTENSIONS:
                        sz = entry.stat(follow_symlinks=False).st_size
                        if sz > 0:
                            junk_files.append(entry.path)
                            junk_bytes += sz
            except OSError:
                continue

        if junk_files and junk_bytes >= min_cache_bytes:
            if on_progress:
                on_progress(f"Archivos basura encontrados en {current_dir}...")
            add_target(
                CleanTarget(
                    id=f"heur_files_{abs(hash(norm_cur))}",
                    title=f"Temporales y logs sueltos en '{os.path.basename(current_dir) or current_dir}' ({len(junk_files)})",
                    category="Basura y Cachés Detectadas",
                    user_profile=user_label,
                    path=current_dir,
                    size_bytes=junk_bytes,
                    file_count=len(junk_files),
                    safety=SafetyAssessment(
                        level=SafetyLevel.SAFE,
                        reason="Archivos temporales (.tmp, .log, .dmp, .bak, .old) agrupados en esta carpeta.",
                        category="Basura y Cachés Detectadas",
                        can_delete=True,
                    ),
                    what_is_it=f"Conjunto de {len(junk_files)} archivos temporales/logs sueltos dentro de {current_dir}.",
                    recommendation="Seguro enviar solo estos archivos temporales a la papelera sin tocar el resto de la carpeta.",
                    clean_contents_only=True,
                    specific_files=junk_files,
                )
            )


def scan_smart_clean_targets(
    should_stop: Optional[Callable[[], bool]] = None,
    on_progress: Optional[Callable[[str], None]] = None,
    user_profiles: Optional[Sequence[Tuple[str, str]]] = None,
    min_appdata_folder_bytes: int = 30 * 1024 * 1024,
    min_cache_bytes: int = 1 * 1024 * 1024,
    include_system_temp: bool = True,
) -> List[CleanTarget]:
    """Escanea de forma integral todo el equipo en busca de basura, temporales y cachés."""
    profiles = discover_user_profiles(user_profiles)
    targets: List[CleanTarget] = []
    seen_norm_paths: set[str] = set()

    def _add_target(target: CleanTarget) -> None:
        # Si tiene archivos específicos (ej. temporales sueltos o instaladores en Descargas),
        # usar clave compuesta para no bloquear la carpeta padre frente a otros análisis.
        key_raw = (
            f"{target.id}::{os.path.abspath(target.path)}"
            if target.specific_files
            else os.path.abspath(target.path)
        )
        norm = os.path.normcase(key_raw)
        if norm in seen_norm_paths:
            return
        seen_norm_paths.add(norm)
        targets.append(target)

    # 1. Reglas globales del sistema (Windows Update, Windows\Temp, ProgramData, C:\AMD, C:\NVIDIA)
    if include_system_temp:
        sys_drive = os.environ.get("SystemDrive", "C:") + os.sep
        for rule in _KNOWN_SYSTEM_RULES:
            if should_stop and should_stop():
                break
            pattern = os.path.join(sys_drive, rule.rel_glob)
            for matched in glob.glob(pattern):
                if should_stop and should_stop():
                    break
                if not os.path.isdir(matched) or os.path.islink(matched):
                    continue
                if on_progress:
                    on_progress(f"[Sistema] Analizando {rule.title}...")
                size_b, count_f = _measure_folder(matched, should_stop)
                if size_b < min_cache_bytes or count_f == 0:
                    continue
                _add_target(
                    CleanTarget(
                        id=f"{rule.id_prefix}_{abs(hash(os.path.normcase(matched)))}",
                        title=rule.title,
                        category=rule.category,
                        user_profile="Sistema",
                        path=os.path.abspath(matched),
                        size_bytes=size_b,
                        file_count=count_f,
                        safety=SafetyAssessment(
                            level=rule.level,
                            reason=f"{rule.what_is_it} {rule.recommendation}",
                            category=rule.category,
                            can_delete=(rule.level != SafetyLevel.PROTECTED),
                        ),
                        what_is_it=rule.what_is_it,
                        recommendation=rule.recommendation,
                        clean_contents_only=rule.clean_contents_only,
                    )
                )

        # Librerías de juegos en todas las unidades
        _scan_game_libraries(_add_target, min_cache_bytes, should_stop, on_progress)

        # Motor heurístico sobre C:\ProgramData para encontrar otras cachés/logs/temporales
        prog_data = os.environ.get("ProgramData", os.path.join(sys_drive, "ProgramData"))
        if os.path.isdir(prog_data):
            _scan_heuristic_directory(
                prog_data,
                "Sistema",
                _add_target,
                seen_norm_paths,
                min_cache_bytes,
                max_depth=3,
                should_stop=should_stop,
                on_progress=on_progress,
            )

    # 2. Reglas conocidas por cada perfil de usuario
    for user_name, home_dir in profiles:
        if should_stop and should_stop():
            break

        for rule in _KNOWN_USER_RULES:
            if should_stop and should_stop():
                break
            pattern = os.path.join(home_dir, rule.rel_glob)
            for matched in glob.glob(pattern):
                if should_stop and should_stop():
                    break
                if not os.path.isdir(matched) or os.path.islink(matched):
                    continue
                if on_progress:
                    on_progress(f"[{user_name}] Analizando {rule.title}...")
                size_b, count_f = _measure_folder(matched, should_stop)
                if size_b < min_cache_bytes or count_f == 0:
                    continue

                safety = SafetyAssessment(
                    level=rule.level,
                    reason=f"{rule.what_is_it} {rule.recommendation}",
                    category=rule.category,
                    can_delete=(rule.level != SafetyLevel.PROTECTED),
                )
                norm = os.path.normcase(os.path.abspath(matched))
                _add_target(
                    CleanTarget(
                        id=f"{rule.id_prefix}_{user_name}_{abs(hash(norm))}",
                        title=rule.title,
                        category=rule.category,
                        user_profile=user_name,
                        path=os.path.abspath(matched),
                        size_bytes=size_b,
                        file_count=count_f,
                        safety=safety,
                        what_is_it=rule.what_is_it,
                        recommendation=rule.recommendation,
                        clean_contents_only=rule.clean_contents_only,
                    )
                )

        # Descargas incompletas e instaladores acumulados
        _scan_user_downloads(user_name, home_dir, _add_target, min_cache_bytes, should_stop)

    # 3. Análisis completo de AppData y búsqueda heurística en carpetas del usuario
    for user_name, home_dir in profiles:
        if should_stop and should_stop():
            break

        for scope in ("Local", "LocalLow", "Roaming"):
            scope_dir = os.path.join(home_dir, "AppData", scope)
            if not os.path.isdir(scope_dir):
                continue

            try:
                entries = list(os.scandir(scope_dir))
            except OSError:
                continue

            for entry in entries:
                if should_stop and should_stop():
                    break
                try:
                    if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    continue

                app_path = os.path.abspath(entry.path)
                app_norm = os.path.normcase(app_path)
                if app_norm in seen_norm_paths:
                    continue

                if on_progress:
                    on_progress(f"[{user_name}] Revisando AppData\\{scope}\\{entry.name}...")

                nested_caches = _find_nested_cache_dirs(app_path, max_depth=3, should_stop=should_stop)
                for cache_dir in nested_caches:
                    cache_norm = os.path.normcase(os.path.abspath(cache_dir))
                    if cache_norm in seen_norm_paths:
                        continue
                    c_size, c_files = _measure_folder(cache_dir, should_stop)
                    if c_size >= min_cache_bytes and c_files > 0:
                        rel_cache = os.path.relpath(cache_dir, scope_dir)
                        c_safety = assess_path_safety(cache_dir, is_dir=True)
                        _add_target(
                            CleanTarget(
                                id=f"appdata_cache_{user_name}_{abs(hash(cache_norm))}",
                                title=f"{entry.name} — Caché ({rel_cache})",
                                category="Cachés Detectadas en AppData",
                                user_profile=user_name,
                                path=os.path.abspath(cache_dir),
                                size_bytes=c_size,
                                file_count=c_files,
                                safety=c_safety,
                                what_is_it=f"Subcarpeta interna de caché/temporales de '{entry.name}' en AppData\\{scope}.",
                                recommendation="Seguro de limpiar hacia la papelera; la aplicación la regenerará si la necesita.",
                                clean_contents_only=True,
                            )
                        )

                app_size, app_files = _measure_folder(app_path, should_stop)
                if app_size >= min_appdata_folder_bytes:
                    app_safety = assess_path_safety(app_path, is_dir=True)
                    if app_safety.level == SafetyLevel.PROTECTED:
                        what = f"Carpeta protegida de Windows/Microsoft ({entry.name}) en AppData\\{scope}."
                        rec = "No eliminar: contiene componentes críticos del sistema o credenciales."
                    elif app_safety.level == SafetyLevel.SAFE:
                        what = f"Carpeta de caché o temporales '{entry.name}' en AppData\\{scope}."
                        rec = "Seguro de limpiar hacia la papelera."
                    else:
                        what = f"Carpeta de datos y configuración de '{entry.name}' en AppData\\{scope}."
                        rec = (
                            "Precaución: puede guardar sesiones, ajustes o partidas. "
                            "Limpia primero sus subcarpetas de caché o envíala a la papelera solo si ya desinstalaste el programa."
                        )

                    _add_target(
                        CleanTarget(
                            id=f"appdata_root_{scope.lower()}_{user_name}_{abs(hash(app_norm))}",
                            title=f"{entry.name} (AppData\\{scope})",
                            category="Análisis de AppData por Usuario",
                            user_profile=user_name,
                            path=app_path,
                            size_bytes=app_size,
                            file_count=app_files,
                            safety=app_safety,
                            what_is_it=what,
                            recommendation=rec,
                            clean_contents_only=False,
                        )
                    )

        # Búsqueda heurística de archivos temporales sueltos y cachés (__pycache__, Logs, node_modules, etc.)
        # dentro de las carpetas de trabajo del perfil de usuario (sin re-escanear AppData ya procesado)
        if should_stop and should_stop():
            break
        try:
            with os.scandir(home_dir) as it:
                home_entries = list(it)
        except OSError:
            home_entries = []

        for entry in home_entries:
            if should_stop and should_stop():
                break
            try:
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
                if entry.name.lower() in {"appdata", ".git"}:
                    continue
                _scan_heuristic_directory(
                    entry.path,
                    user_name,
                    _add_target,
                    seen_norm_paths,
                    min_cache_bytes,
                    max_depth=4,
                    should_stop=should_stop,
                    on_progress=on_progress,
                )
            except OSError:
                continue

        # También analizar temporales sueltos directamente en la raíz del perfil del usuario
        _scan_heuristic_directory(
            home_dir,
            user_name,
            _add_target,
            seen_norm_paths,
            min_cache_bytes,
            max_depth=1,
            files_only=True,
            should_stop=should_stop,
            on_progress=on_progress,
        )

    targets.sort(key=lambda t: (t.safety.level != SafetyLevel.SAFE, -t.size_bytes))
    return targets


def execute_smart_clean(
    selected_targets: Sequence[CleanTarget],
    on_progress: Optional[Callable[[str], None]] = None,
) -> List[CleanExecutionItemResult]:
    """Ejecuta la limpieza de los objetivos seleccionados enviando todo a la Papelera."""
    results: List[CleanExecutionItemResult] = []
    for target in selected_targets:
        if on_progress:
            on_progress(f"Limpiando {target.title} ({format_size(target.size_bytes)})...")

        if not target.safety.can_delete or target.safety.level == SafetyLevel.PROTECTED:
            results.append(
                CleanExecutionItemResult(
                    target_id=target.id,
                    title=target.title,
                    path=target.path,
                    success=False,
                    bytes_freed=0,
                    deleted_count=0,
                    skipped_locked_count=0,
                    message=f"Bloqueado por seguridad: {target.safety.reason}",
                )
            )
            continue

        if target.specific_files:
            res: BatchTrashResult = clean_specific_files_to_recycle_bin(target.specific_files)
            results.append(
                CleanExecutionItemResult(
                    target_id=target.id,
                    title=target.title,
                    path=target.path,
                    success=res.success,
                    bytes_freed=res.bytes_freed,
                    deleted_count=res.deleted_count,
                    skipped_locked_count=res.skipped_locked_count,
                    message=res.message,
                )
            )
        elif target.clean_contents_only:
            res = clean_directory_contents_to_recycle_bin(target.path)
            results.append(
                CleanExecutionItemResult(
                    target_id=target.id,
                    title=target.title,
                    path=target.path,
                    success=res.success,
                    bytes_freed=res.bytes_freed,
                    deleted_count=res.deleted_count,
                    skipped_locked_count=res.skipped_locked_count,
                    message=res.message,
                )
            )
        else:
            trash_res = move_to_recycle_bin(target.path)
            results.append(
                CleanExecutionItemResult(
                    target_id=target.id,
                    title=target.title,
                    path=target.path,
                    success=trash_res.success,
                    bytes_freed=target.size_bytes if trash_res.success else 0,
                    deleted_count=target.file_count if trash_res.success else 0,
                    skipped_locked_count=0 if trash_res.success else 1,
                    message=trash_res.message,
                )
            )

    return results


class SmartCleanScanWorker(QThread):
    """Hilo en segundo plano para escanear temporales, cachés y AppData en todo el PC."""

    progress = pyqtSignal(str)
    finished_smart_scan = pyqtSignal(list, bool)

    def __init__(self, min_appdata_folder_bytes: int = 30 * 1024 * 1024) -> None:
        super().__init__()
        self.min_appdata_folder_bytes = min_appdata_folder_bytes
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        targets = scan_smart_clean_targets(
            should_stop=lambda: self._cancelled,
            on_progress=lambda msg: self.progress.emit(msg),
            min_appdata_folder_bytes=self.min_appdata_folder_bytes,
        )
        self.finished_smart_scan.emit(targets, self._cancelled)


class SmartCleanExecuteWorker(QThread):
    """Hilo en segundo plano para enviar a la Papelera los elementos seleccionados."""

    progress = pyqtSignal(str)
    finished_execution = pyqtSignal(list)

    def __init__(self, selected_targets: Sequence[CleanTarget]) -> None:
        super().__init__()
        self.selected_targets = list(selected_targets)

    def run(self) -> None:
        results = execute_smart_clean(
            self.selected_targets,
            on_progress=lambda msg: self.progress.emit(msg),
        )
        self.finished_execution.emit(results)
