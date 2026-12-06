# -*- coding: utf-8 -*-
"""
Auto-actualizador standalone para PCleaner (UnifySuite Ecosystem).
Verifica releases en GitHub sin dependencias externas (solo stdlib + PyQt6)
y sin consumir cuota de la API REST salvo que exista una versión más nueva.
"""

from __future__ import annotations

import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import webbrowser
from typing import Any, Dict, Optional, Tuple

from PyQt6.QtCore import Qt, QThread, QTimer, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QApplication,
    QDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
)

APP_NAME = 'PCleaner'
APP_ID = 'pcleaner'
GITHUB_REPO = 'UnifySuite/PCleaner'
DEFAULT_VERSION = '1.0.1'
FALLBACK_SETUP_ASSET = 'UnifySuite-PCleaner-Setup.exe'
FALLBACK_ZIP_ASSET = 'UnifySuite-PCleaner.zip'
EXCLUDED_ASSETS = ()

API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
RELEASES_LATEST_URL = f"https://github.com/{GITHUB_REPO}/releases/latest"

_ACTIVE_THREADS: list[QThread] = []


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_ssl_context() -> ssl.SSLContext:
    try:
        return ssl.create_default_context()
    except Exception:
        return ssl._create_unverified_context()


def _request_headers() -> Dict[str, str]:
    headers = {
        "User-Agent": f"UnifySuite-{APP_ID}-Updater",
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _get_candidate_dirs() -> list[str]:
    dirs: list[str] = []
    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        dirs.append(exe_dir)
        meipass = getattr(sys, "_MEIPASS", "")
        if meipass and meipass not in dirs:
            dirs.append(meipass)
    here = os.path.dirname(os.path.abspath(__file__))
    for depth in (1, 2, 0):
        cand = here
        for _ in range(depth):
            cand = os.path.dirname(cand)
        if cand not in dirs:
            dirs.append(cand)
    return dirs


def _get_hub_apps_dir() -> str:
    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    return os.path.normcase(os.path.abspath(os.path.join(home, ".unifysuite", "apps")))


def is_portable_launcher_install() -> bool:
    """Devuelve True si el ejecutable corre dentro de ~/.unifysuite/apps/ (gestionado por Launcher)."""
    if not getattr(sys, "frozen", False):
        return False
    try:
        exe_path = os.path.normcase(os.path.abspath(sys.executable))
        hub_apps = _get_hub_apps_dir()
        return exe_path.startswith(hub_apps + os.sep)
    except Exception:
        return False


def get_current_version() -> str:
    """Obtiene la versión instalada actual sin prefijo 'v'."""
    for base in _get_candidate_dirs():
        vf = os.path.join(base, "version.json")
        if os.path.isfile(vf):
            try:
                with open(vf, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                v = str(data.get("version", "")).strip().lstrip("vV")
                if v:
                    return v
            except Exception:
                pass

    if is_portable_launcher_install():
        try:
            home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
            iv_file = os.path.join(home, ".unifysuite", "installed_versions.json")
            if os.path.isfile(iv_file):
                with open(iv_file, "r", encoding="utf-8") as fh:
                    versions = json.load(fh)
                v = str(versions.get(APP_ID, "")).strip().lstrip("vV")
                if v:
                    return v
        except Exception:
            pass

    return DEFAULT_VERSION.strip().lstrip("vV")


def parse_version_tuple(version_str: str) -> Tuple[int, ...]:
    """Convierte 'v2.4.1-beta' o '1.2' en una tupla numérica comparable."""
    cleaned = str(version_str or "").strip().lstrip("vV")
    numeric_head = cleaned.split("-", 1)[0]
    nums = re.findall(r"\d+", numeric_head)
    if not nums:
        return ()
    return tuple(int(n) for n in nums)


def is_newer_version(current: str, latest: str) -> bool:
    cur_t = parse_version_tuple(current)
    lat_t = parse_version_tuple(latest)
    if not cur_t or not lat_t:
        return bool(latest and current != latest)
    max_len = max(len(cur_t), len(lat_t))
    cur_pad = cur_t + (0,) * (max_len - len(cur_t))
    lat_pad = lat_t + (0,) * (max_len - len(lat_t))
    return lat_pad > cur_pad


def extract_version_from_tag(tag: str) -> str:
    m = re.search(r"v?(\d+(?:\.\d+)+)", str(tag or ""), re.IGNORECASE)
    if m:
        return m.group(1)
    return str(tag or "").strip().lstrip("vV")


def _check_latest_tag_via_redirect(timeout: float = 5.0) -> str:
    """Consulta la redirección 302 de /releases/latest (0 consumo de cuota REST API)."""
    req = urllib.request.Request(
        RELEASES_LATEST_URL,
        headers=_request_headers(),
        method="HEAD",
    )
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=_build_ssl_context()),
        _NoRedirectHandler(),
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            loc = resp.headers.get("Location", "")
    except urllib.error.HTTPError as exc:
        loc = exc.headers.get("Location", "") if exc.headers else ""
    except Exception:
        return ""

    if "/releases/tag/" in loc:
        return loc.split("/releases/tag/")[-1].split("?")[0].strip()
    return ""


def _fetch_release_json(timeout: float = 6.0) -> Optional[Dict[str, Any]]:
    req = urllib.request.Request(API_URL, headers=_request_headers(), method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_build_ssl_context()) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw)
    except Exception:
        return None


def _select_release_asset(
    assets: list[Dict[str, Any]], portable_mode: bool
) -> Tuple[Optional[str], str, float]:
    excluded = {name.lower() for name in EXCLUDED_ASSETS}
    candidates = [
        a for a in assets
        if str(a.get("name", "")).lower() not in excluded
    ]

    def _pick(exts: Tuple[str, ...], prefer_setup: bool = False) -> Optional[Dict[str, Any]]:
        if prefer_setup:
            for a in candidates:
                n = str(a.get("name", "")).lower()
                if any(n.endswith(ext) for ext in exts) and "setup" in n:
                    return a
        for a in candidates:
            n = str(a.get("name", "")).lower()
            if any(n.endswith(ext) for ext in exts):
                return a
        return None

    chosen = None
    if portable_mode:
        chosen = _pick((".zip",)) or _pick((".exe",), prefer_setup=True)
    else:
        chosen = _pick((".exe",), prefer_setup=True) or _pick((".zip",))

    if chosen:
        url = chosen.get("browser_download_url")
        name = str(chosen.get("name", ""))
        size_mb = float(chosen.get("size", 0) or 0) / (1024 * 1024)
        return url, name, size_mb

    return None, "", 0.0


def fetch_latest_release(
    current_version: Optional[str] = None,
    timeout: float = 5.0,
) -> Optional[Dict[str, Any]]:
    """
    Devuelve un dict con información de la actualización si existe una versión mayor,
    o None si ya está al día o no hay conexión.
    """
    curr_v = (current_version or get_current_version()).strip().lstrip("vV")
    raw_tag = _check_latest_tag_via_redirect(timeout=timeout)
    data: Optional[Dict[str, Any]] = None

    if raw_tag:
        lat_v = extract_version_from_tag(raw_tag)
    else:
        data = _fetch_release_json(timeout=timeout)
        if not data:
            return None
        raw_tag = str(data.get("tag_name", "")).strip()
        lat_v = extract_version_from_tag(raw_tag)

    if not lat_v or not is_newer_version(curr_v, lat_v):
        return None

    if data is None:
        data = _fetch_release_json(timeout=timeout)

    portable_mode = is_portable_launcher_install()
    notes = ""
    download_url: Optional[str] = None
    asset_name = ""
    size_mb = 0.0
    release_url = f"https://github.com/{GITHUB_REPO}/releases/tag/{raw_tag}"

    if data:
        notes = str(data.get("body") or "").strip()
        release_url = str(data.get("html_url") or release_url)
        download_url, asset_name, size_mb = _select_release_asset(
            data.get("assets", []) or [], portable_mode=portable_mode
        )

    if not download_url:
        fallback_asset = FALLBACK_ZIP_ASSET if portable_mode else FALLBACK_SETUP_ASSET
        if fallback_asset:
            asset_name = fallback_asset
            download_url = (
                f"https://github.com/{GITHUB_REPO}/releases/latest/download/{fallback_asset}"
            )

    if not notes:
        notes = f"Hay una nueva versión de {APP_NAME} ({raw_tag}) lista para instalar."

    return {
        "version": lat_v,
        "tag": raw_tag or f"v{lat_v}",
        "current_version": curr_v,
        "notes": notes,
        "download_url": download_url or "",
        "asset_name": asset_name,
        "size_mb": size_mb,
        "release_url": release_url,
        "is_portable": portable_mode,
    }


class DownloadThread(QThread):
    progress = pyqtSignal(int)
    finished = pyqtSignal(str)
    error = pyqtSignal(str)

    def __init__(self, download_url: str, save_path: str, parent=None):
        super().__init__(parent)
        self.download_url = download_url
        self.save_path = save_path
        self._is_cancelled = False

    def run(self):
        try:
            req = urllib.request.Request(
                self.download_url,
                headers={"User-Agent": f"UnifySuite-{APP_ID}-Updater"},
            )
            with urllib.request.urlopen(req, timeout=30, context=_build_ssl_context()) as resp:
                total_size = int(resp.headers.get("Content-Length") or 0)
                downloaded = 0
                block_size = 65536
                with open(self.save_path, "wb") as out:
                    while True:
                        if self._is_cancelled:
                            break
                        chunk = resp.read(block_size)
                        if not chunk:
                            break
                        out.write(chunk)
                        downloaded += len(chunk)
                        if total_size > 0:
                            pct = min(100, int((downloaded / total_size) * 100))
                            self.progress.emit(pct)

            if self._is_cancelled:
                try:
                    if os.path.exists(self.save_path):
                        os.remove(self.save_path)
                except OSError:
                    pass
                return

            self.finished.emit(self.save_path)
        except Exception as exc:
            try:
                if os.path.exists(self.save_path):
                    os.remove(self.save_path)
            except OSError:
                pass
            self.error.emit(str(exc))

    def cancel(self):
        self._is_cancelled = True


class CheckUpdateThread(QThread):
    """Hilo en segundo plano compatible con la interfaz de UnifySuite Launcher."""
    update_available = pyqtSignal(str, str, str, float)
    update_info_ready = pyqtSignal(dict)

    def __init__(self, parent=None, current_version: Optional[str] = None):
        super().__init__(parent)
        self._current_version = current_version

    def run(self):
        try:
            info = fetch_latest_release(current_version=self._current_version)
            if not info:
                return
            self.update_info_ready.emit(info)
            if info.get("download_url"):
                self.update_available.emit(
                    info["version"],
                    info["notes"],
                    info["download_url"],
                    float(info.get("size_mb") or 0.0),
                )
        except Exception:
            pass


def _launch_portable_zip_updater(zip_path: str, target_version: str) -> None:
    """Aplica actualización .zip en caliente para instalaciones portables dentro de ~/.unifysuite/apps."""
    app_dir = os.path.dirname(os.path.abspath(sys.executable))
    exe_path = os.path.abspath(sys.executable)
    pid = os.getpid()
    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    installed_json = os.path.join(home, ".unifysuite", "installed_versions.json")

    script_path = os.path.join(
        tempfile.gettempdir(), f"mh_update_{APP_ID}_{pid}.ps1"
    )
    ps_script = f"""$ErrorActionPreference = 'SilentlyContinue'
$pidToWait = {pid}
for ($i = 0; $i -lt 60; $i++) {{
    if (-not (Get-Process -Id $pidToWait -ErrorAction SilentlyContinue)) {{ break }}
    Start-Sleep -Milliseconds 300
}}
$zipPath = '{zip_path.replace("'", "''")}'
$appDir = '{app_dir.replace("'", "''")}'
$exePath = '{exe_path.replace("'", "''")}'
$verFile = Join-Path $appDir 'version.json'
$hubFile = '{installed_json.replace("'", "''")}'
Expand-Archive -Path $zipPath -DestinationPath $appDir -Force
@{{ version = '{target_version}' }} | ConvertTo-Json | Set-Content -Path $verFile -Encoding utf8
if (Test-Path $hubFile) {{
    try {{
        $obj = Get-Content $hubFile -Raw | ConvertFrom-Json
        $obj | Add-Member -NotePropertyName '{APP_ID}' -NotePropertyValue '{target_version}' -Force
        $obj | ConvertTo-Json | Set-Content -Path $hubFile -Encoding utf8
    }} catch {{}}
}}
Remove-Item -Path $zipPath -Force -ErrorAction SilentlyContinue
if (Test-Path $exePath) {{
    Start-Process -FilePath $exePath -WorkingDirectory $appDir
}}
Remove-Item -Path $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue
"""
    with open(script_path, "w", encoding="utf-8") as fh:
        fh.write(ps_script)

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    subprocess.Popen(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
            script_path,
        ],
        creationflags=creation_flags,
        close_fds=True,
    )


class UpdateDialog(QDialog):
    def __init__(
        self,
        version: str,
        description: str,
        download_url: str,
        size_mb: float = 0.0,
        parent=None,
        *,
        current_version: Optional[str] = None,
        release_url: Optional[str] = None,
        asset_name: Optional[str] = None,
        is_portable: Optional[bool] = None,
    ):
        super().__init__(parent)
        self.version = str(version).lstrip("vV")
        self.current_version = (current_version or get_current_version()).lstrip("vV")
        self.download_url = download_url or ""
        self.size_mb = float(size_mb or 0.0)
        self.release_url = (
            release_url or f"https://github.com/{GITHUB_REPO}/releases/tag/v{self.version}"
        )
        self.asset_name = asset_name or ""
        self.is_portable = (
            is_portable_launcher_install() if is_portable is None else bool(is_portable)
        )
        self.download_thread: Optional[DownloadThread] = None

        self.setWindowTitle(f"Actualización disponible — {APP_NAME}")
        self.setMinimumSize(500, 410)
        self.resize(520, 430)
        self._apply_style()
        self._init_ui(description)

    def _apply_style(self):
        self.setStyleSheet(
            """
            QDialog {
                background-color: #0f172a;
                color: #f8fafc;
            }
            QLabel {
                color: #f8fafc;
            }
            QTextBrowser {
                background-color: #1e293b;
                color: #e2e8f0;
                border: 1px solid #334155;
                border-radius: 8px;
                padding: 10px;
                font-size: 13px;
            }
            QProgressBar {
                background-color: #1e293b;
                border: 1px solid #334155;
                border-radius: 6px;
                text-align: center;
                color: #f8fafc;
                min-height: 20px;
            }
            QProgressBar::chunk {
                background-color: #0ea5e9;
                border-radius: 5px;
            }
            QPushButton {
                background-color: #334155;
                color: #f8fafc;
                border: 1px solid #475569;
                border-radius: 7px;
                padding: 8px 14px;
                font-weight: 600;
            }
            QPushButton:hover {
                background-color: #475569;
            }
            QPushButton:disabled {
                color: #94a3b8;
            }
            QPushButton#primaryUpdateBtn {
                background-color: #0284c7;
                border: 1px solid #38bdf8;
                color: #ffffff;
            }
            QPushButton#primaryUpdateBtn:hover {
                background-color: #0369a1;
            }
            """
        )

    def _init_ui(self, description: str):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(12)

        title = QLabel(f"¡Nueva versión de {APP_NAME} disponible!")
        title_font = QFont()
        title_font.setPointSize(13)
        title_font.setBold(True)
        title.setFont(title_font)
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(title)

        ver_badge = QLabel(f"v{self.current_version}  →  v{self.version}")
        ver_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ver_badge.setStyleSheet(
            "color: #38bdf8; font-weight: 700; font-size: 13px;"
        )
        layout.addWidget(ver_badge)

        self.desc_browser = QTextBrowser()
        self.desc_browser.setMarkdown(
            description or f"Nueva actualización v{self.version} disponible para {APP_NAME}."
        )
        self.desc_browser.setOpenExternalLinks(True)
        layout.addWidget(self.desc_browser)

        if self.size_mb > 0:
            size_text = f"Tamaño de descarga: {self.size_mb:.1f} MB"
        else:
            size_text = "Descarga directa desde GitHub Releases"
        self.info_label = QLabel(size_text)
        self.info_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.info_label.setStyleSheet("color: #94a3b8; font-size: 12px;")
        layout.addWidget(self.info_label)

        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(False)
        layout.addWidget(self.progress_bar)

        btn_layout = QHBoxLayout()
        btn_layout.setSpacing(10)

        self.btn_update = QPushButton("Actualizar ahora")
        self.btn_update.setObjectName("primaryUpdateBtn")
        self.btn_update.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_update.clicked.connect(self.start_update)

        self.btn_github = QPushButton("Ver en GitHub")
        self.btn_github.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_github.clicked.connect(lambda: webbrowser.open(self.release_url))

        self.btn_skip = QPushButton("Más tarde")
        self.btn_skip.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_skip.clicked.connect(self.reject)

        btn_layout.addWidget(self.btn_update)
        btn_layout.addWidget(self.btn_github)
        btn_layout.addWidget(self.btn_skip)
        layout.addLayout(btn_layout)

    def start_update(self):
        if not self.download_url:
            webbrowser.open(self.release_url)
            self.accept()
            return

        self.btn_update.setEnabled(False)
        self.btn_skip.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.progress_bar.setRange(0, 100 if self.size_mb > 0 else 0)
        self.info_label.setText("Descargando actualización...")

        ext = ".zip" if self.download_url.lower().endswith(".zip") else ".exe"
        safe_name = self.asset_name or f"{APP_ID}_Update_{self.version}{ext}"
        save_path = os.path.join(tempfile.gettempdir(), safe_name)

        self.download_thread = DownloadThread(self.download_url, save_path, self)
        self.download_thread.progress.connect(self._on_progress)
        self.download_thread.finished.connect(self.on_download_finished)
        self.download_thread.error.connect(self.on_download_error)
        self.download_thread.start()

    def _on_progress(self, pct: int):
        if self.progress_bar.maximum() == 0:
            self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(pct)
        self.info_label.setText(f"Descargando actualización... {pct}%")

    def on_download_finished(self, save_path: str):
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(100)

        if save_path.lower().endswith(".zip") and self.is_portable and sys.platform == "win32":
            QMessageBox.information(
                self,
                "Descarga completa",
                f"La actualización v{self.version} se descargó correctamente.\n"
                f"{APP_NAME} se cerrará unos segundos para aplicar los archivos y volverá a abrirse.",
            )
            try:
                _launch_portable_zip_updater(save_path, self.version)
                QApplication.quit()
                sys.exit(0)
            except Exception as exc:
                QMessageBox.critical(
                    self,
                    "Error al actualizar",
                    f"No se pudo aplicar la actualización automáticamente:\n{exc}\n\nArchivo: {save_path}",
                )
                self.accept()
            return

        if save_path.lower().endswith(".exe"):
            QMessageBox.information(
                self,
                "Descarga completa",
                f"La actualización v{self.version} se ha descargado.\n"
                f"{APP_NAME} se cerrará para iniciar el instalador.",
            )
            try:
                if sys.platform == "win32":
                    os.startfile(save_path)
                else:
                    subprocess.Popen([save_path])
                QApplication.quit()
                sys.exit(0)
            except Exception as exc:
                QMessageBox.critical(
                    self,
                    "Error",
                    f"No se pudo ejecutar el instalador: {exc}\n\nPuedes abrirlo manualmente desde:\n{save_path}",
                )
                self.accept()
            return

        QMessageBox.information(
            self,
            "Descarga completa",
            f"El paquete de actualización se guardó en:\n{save_path}",
        )
        if sys.platform == "win32":
            try:
                os.startfile(os.path.dirname(save_path))
            except Exception:
                pass
        self.accept()

    def on_download_error(self, error_msg: str):
        QMessageBox.critical(
            self,
            "Error de descarga",
            f"No se pudo descargar la actualización:\n{error_msg}\n\n"
            f"Puedes descargarla manualmente con el botón 'Ver en GitHub'.",
        )
        self.btn_update.setEnabled(True)
        self.btn_skip.setEnabled(True)
        self.progress_bar.setVisible(False)
        self.info_label.setText("Error en la descarga.")

    def closeEvent(self, event):
        if self.download_thread and self.download_thread.isRunning():
            self.download_thread.cancel()
            self.download_thread.wait(2000)
        super().closeEvent(event)


def schedule_update_check(parent=None, delay_ms: int = 1500, force: bool = False) -> None:
    """
    Programa una comprobación no bloqueante de actualizaciones al iniciar la app.
    Se omite automáticamente si la app fue abierta desde UnifySuite Launcher.
    """
    if not force:
        if os.environ.get("UNIFYSUITE_LAUNCHED_BY_HUB") == "1":
            return
        if os.environ.get("UNIFYSUITE_DISABLE_UPDATER") == "1":
            return

    def _start():
        thread = CheckUpdateThread(parent)
        _ACTIVE_THREADS.append(thread)

        def _cleanup():
            try:
                _ACTIVE_THREADS.remove(thread)
            except ValueError:
                pass

        def _on_ready(info: dict):
            dialog = UpdateDialog(
                version=info["version"],
                description=info["notes"],
                download_url=info["download_url"],
                size_mb=info.get("size_mb", 0.0),
                parent=parent,
                current_version=info.get("current_version"),
                release_url=info.get("release_url"),
                asset_name=info.get("asset_name"),
                is_portable=info.get("is_portable"),
            )
            dialog.exec()

        thread.update_info_ready.connect(_on_ready)
        thread.finished.connect(_cleanup)
        thread.start()

    QTimer.singleShot(max(0, int(delay_ms)), _start)


def check_for_updates(parent=None) -> bool:
    """Comprobación síncrona (útil si se invoca desde un botón 'Buscar actualizaciones')."""
    info = fetch_latest_release()
    if not info:
        return False
    dialog = UpdateDialog(
        version=info["version"],
        description=info["notes"],
        download_url=info["download_url"],
        size_mb=info.get("size_mb", 0.0),
        parent=parent,
        current_version=info.get("current_version"),
        release_url=info.get("release_url"),
        asset_name=info.get("asset_name"),
        is_portable=info.get("is_portable"),
    )
    dialog.exec()
    return True


APP_VERSION = get_current_version()
