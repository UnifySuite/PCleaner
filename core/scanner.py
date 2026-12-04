"""Escáner no invasivo de discos y carpetas para PCleaner.

Prioriza los archivos de mayor tamaño omitiendo carpetas críticas del sistema
y sin seguir enlaces simbólicos.
"""

from __future__ import annotations

import ctypes
import heapq
import os
import sys
import time
from dataclasses import dataclass, field
from typing import List, Optional

import psutil
from PyQt6.QtCore import QThread, pyqtSignal

from core.safety import (
    SafetyAssessment,
    assess_file_safety,
    assess_path_safety,
    is_system_directory,
)


@dataclass
class DiskInfo:
    mountpoint: str
    device: str
    total_bytes: int
    used_bytes: int
    free_bytes: int
    percent: float
    label: str = ""
    is_removable: bool = False


def format_disk_display_name(disk: DiskInfo) -> str:
    """Devuelve un nombre corto y claro para el selector de unidades (ej. 'Disco D:\\ (Juegos)')."""
    prefix = "USB" if disk.is_removable else "Disco"
    if disk.label:
        return f"{prefix} {disk.mountpoint} ({disk.label})"
    return f"{prefix} {disk.mountpoint}"


def _read_volume_metadata(mountpoint: str, opts: str) -> tuple[str, bool]:
    """Lee la etiqueta del volumen y si la unidad es extraíble en Windows."""
    is_rem = "removable" in (opts or "").lower()
    if sys.platform != "win32":
        return "", is_rem
    label = ""
    try:
        drive_type = ctypes.windll.kernel32.GetDriveTypeW(mountpoint)
        if drive_type == 2:  # DRIVE_REMOVABLE
            is_rem = True
        buf = ctypes.create_unicode_buffer(261)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            mountpoint, buf, 261, None, None, None, None, 0
        )
        if ok:
            label = buf.value.strip()
    except OSError:
        pass
    return label, is_rem


@dataclass
class ScannedFile:
    name: str
    path: str
    directory: str
    size_bytes: int
    safety: SafetyAssessment


@dataclass
class FolderNode:
    """Representa una carpeta en el árbol jerárquico de espacio tipo WizTree."""

    name: str
    path: str
    parent_path: Optional[str]
    own_files_size: int = 0
    total_size: int = 0
    own_files_count: int = 0
    total_files_count: int = 0
    subdirs_count: int = 0
    child_dirs: List["FolderNode"] = field(default_factory=list)
    top_files: List[ScannedFile] = field(default_factory=list)
    safety: Optional[SafetyAssessment] = None


def list_available_disks() -> List[DiskInfo]:
    """Devuelve las unidades de disco fijas/accesibles con su uso de espacio."""
    disks: List[DiskInfo] = []
    seen = set()
    for part in psutil.disk_partitions(all=False):
        if part.mountpoint in seen:
            continue
        # Evitar unidades ópticas vacías o inaccesibles
        if "cdrom" in part.opts.lower() or not part.fstype:
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError):
            continue
        seen.add(part.mountpoint)
        vol_label, is_rem = _read_volume_metadata(part.mountpoint, part.opts)
        disks.append(
            DiskInfo(
                mountpoint=part.mountpoint,
                device=part.device,
                total_bytes=usage.total,
                used_bytes=usage.used,
                free_bytes=usage.free,
                percent=usage.percent,
                label=vol_label,
                is_removable=is_rem,
            )
        )
    return disks


def scan_directory_sync(
    root_path: str,
    min_size_bytes: int = 5 * 1024 * 1024,
    max_results: int = 500,
    should_stop=None,
    on_progress=None,
) -> tuple[List[ScannedFile], int, int, int]:
    """Escanea `root_path` de forma no invasiva y devuelve los archivos más grandes.

    Returns:
        (archivos_ordenados_desc, total_archivos_revisados, carpetas_sistema_omitidas, carpetas_sin_permisos)
    """
    heap: list[tuple[int, int, str, str, str]] = []
    counter = 0
    scanned_count = 0
    skipped_system_dirs = 0
    restricted_dirs = 0
    last_emit = time.monotonic()

    stack = [os.path.abspath(root_path)]

    while stack:
        if should_stop and should_stop():
            break

        current_dir = stack.pop()

        try:
            with os.scandir(current_dir) as it:
                for entry in it:
                    if should_stop and should_stop():
                        break

                    try:
                        # Nunca seguir enlaces simbólicos ni junctions
                        if entry.is_symlink():
                            continue

                        if entry.is_dir(follow_symlinks=False):
                            if is_system_directory(entry.path):
                                skipped_system_dirs += 1
                                continue
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            scanned_count += 1
                            stat_res = entry.stat(follow_symlinks=False)
                            size = stat_res.st_size
                            if size >= min_size_bytes:
                                counter += 1
                                item = (size, counter, entry.name, entry.path, current_dir)
                                if len(heap) < max_results:
                                    heapq.heappush(heap, item)
                                elif size > heap[0][0]:
                                    heapq.heapreplace(heap, item)
                    except PermissionError:
                        restricted_dirs += 1
                        continue
                    except OSError:
                        continue
        except PermissionError:
            restricted_dirs += 1
            continue
        except OSError:
            continue

        now = time.monotonic()
        if on_progress and (now - last_emit >= 0.12):
            last_emit = now
            on_progress(scanned_count, skipped_system_dirs, current_dir)

    # Ordenar de mayor a menor tamaño y evaluar seguridad
    heap.sort(key=lambda x: x[0], reverse=True)
    results: List[ScannedFile] = []
    for size, _, name, path, directory in heap:
        assessment = assess_file_safety(path)
        results.append(
            ScannedFile(
                name=name,
                path=path,
                directory=directory,
                size_bytes=size,
                safety=assessment,
            )
        )

    return results, scanned_count, skipped_system_dirs, restricted_dirs


class ScanWorker(QThread):
    """Hilo de escaneo para mantener la interfaz fluida y cancelable."""

    progress = pyqtSignal(int, int, str)  # archivos_revisados, omitidas, carpeta_actual
    finished_scan = pyqtSignal(list, int, int, int, bool)  # resultados, revisados, omitidas, sin_permisos, cancelado

    def __init__(
        self,
        root_path: str,
        min_size_bytes: int = 5 * 1024 * 1024,
        max_results: int = 500,
    ) -> None:
        super().__init__()
        self.root_path = root_path
        self.min_size_bytes = min_size_bytes
        self.max_results = max_results
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        results, scanned_count, skipped_dirs, restricted_dirs = scan_directory_sync(
            root_path=self.root_path,
            min_size_bytes=self.min_size_bytes,
            max_results=self.max_results,
            should_stop=lambda: self._cancelled,
            on_progress=lambda sc, sk, cur: self.progress.emit(sc, sk, cur),
        )
        self.finished_scan.emit(
            results, scanned_count, skipped_dirs, restricted_dirs, self._cancelled
        )


def scan_tree_sync(
    root_path: str,
    min_file_size_bytes: int = 5 * 1024 * 1024,
    max_file_results: int = 500,
    top_files_per_dir: int = 25,
    skip_system_dirs: bool = True,
    should_stop=None,
    on_progress=None,
) -> tuple[FolderNode, List[ScannedFile], int, int, int]:
    """Escanea `root_path` construyendo un árbol jerárquico de tamaños tipo WizTree.

    Realiza una única pasada iterativa con `os.scandir` sin seguir enlaces simbólicos,
    acumula tamaños de carpetas de abajo hacia arriba y recopila los archivos más grandes.
    """
    abs_root = os.path.abspath(root_path)
    root_name = os.path.basename(abs_root) or abs_root
    root_node = FolderNode(
        name=root_name,
        path=abs_root,
        parent_path=None,
        safety=assess_path_safety(abs_root, is_dir=True),
    )

    global_heap: list[tuple[int, int, str, str, str]] = []
    local_heaps: dict[int, list[tuple[int, int, str, str, str]]] = {}
    counter = 0
    scanned_count = 0
    skipped_system_dirs = 0
    restricted_dirs = 0
    last_emit = time.monotonic()

    visit_order: list[FolderNode] = []
    stack: list[FolderNode] = [root_node]

    while stack:
        if should_stop and should_stop():
            break

        node = stack.pop()
        visit_order.append(node)
        dir_heap: list[tuple[int, int, str, str, str]] = []
        local_heaps[id(node)] = dir_heap

        try:
            with os.scandir(node.path) as it:
                for entry in it:
                    if should_stop and should_stop():
                        break

                    try:
                        if entry.is_symlink():
                            continue

                        if entry.is_dir(follow_symlinks=False):
                            if skip_system_dirs and is_system_directory(entry.path):
                                skipped_system_dirs += 1
                                continue
                            child = FolderNode(
                                name=entry.name,
                                path=entry.path,
                                parent_path=node.path,
                                safety=assess_path_safety(entry.path, is_dir=True),
                            )
                            node.child_dirs.append(child)
                            stack.append(child)
                        elif entry.is_file(follow_symlinks=False):
                            scanned_count += 1
                            size = entry.stat(follow_symlinks=False).st_size
                            node.own_files_size += size
                            node.own_files_count += 1

                            counter += 1
                            if top_files_per_dir > 0 and size > 0:
                                f_item = (size, counter, entry.name, entry.path, node.path)
                                if len(dir_heap) < top_files_per_dir:
                                    heapq.heappush(dir_heap, f_item)
                                elif size > dir_heap[0][0]:
                                    heapq.heapreplace(dir_heap, f_item)

                            if size >= min_file_size_bytes:
                                g_item = (size, counter, entry.name, entry.path, node.path)
                                if len(global_heap) < max_file_results:
                                    heapq.heappush(global_heap, g_item)
                                elif size > global_heap[0][0]:
                                    heapq.heapreplace(global_heap, g_item)
                    except PermissionError:
                        restricted_dirs += 1
                        continue
                    except OSError:
                        continue
        except PermissionError:
            restricted_dirs += 1
            continue
        except OSError:
            continue

        now = time.monotonic()
        if on_progress and (now - last_emit >= 0.12):
            last_emit = now
            on_progress(scanned_count, skipped_system_dirs, node.path)

    # Acumulación post-order de abajo hacia arriba para calcular el tamaño total de cada carpeta
    for node in reversed(visit_order):
        dir_heap = local_heaps.pop(id(node), [])
        dir_heap.sort(key=lambda x: x[0], reverse=True)
        node.top_files = [
            ScannedFile(
                name=name,
                path=path,
                directory=directory,
                size_bytes=size,
                safety=assess_file_safety(path),
            )
            for size, _, name, path, directory in dir_heap
        ]

        total_size = node.own_files_size
        total_files = node.own_files_count
        total_subdirs = len(node.child_dirs)
        for child in node.child_dirs:
            total_size += child.total_size
            total_files += child.total_files_count
            total_subdirs += child.subdirs_count

        node.total_size = total_size
        node.total_files_count = total_files
        node.subdirs_count = total_subdirs
        node.child_dirs.sort(key=lambda c: c.total_size, reverse=True)

    global_heap.sort(key=lambda x: x[0], reverse=True)
    top_files_list = [
        ScannedFile(
            name=name,
            path=path,
            directory=directory,
            size_bytes=size,
            safety=assess_file_safety(path),
        )
        for size, _, name, path, directory in global_heap
    ]

    return root_node, top_files_list, scanned_count, skipped_system_dirs, restricted_dirs


class TreeScanWorker(QThread):
    """Hilo de escaneo jerárquico para el explorador tipo WizTree."""

    progress = pyqtSignal(int, int, str)  # archivos_revisados, omitidas, carpeta_actual
    finished_tree = pyqtSignal(object, list, int, int, int, bool)

    def __init__(
        self,
        root_path: str,
        min_file_size_bytes: int = 5 * 1024 * 1024,
        max_file_results: int = 500,
        skip_system_dirs: bool = True,
    ) -> None:
        super().__init__()
        self.root_path = root_path
        self.min_file_size_bytes = min_file_size_bytes
        self.max_file_results = max_file_results
        self.skip_system_dirs = skip_system_dirs
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        root_node, top_files, scanned, skipped, restricted = scan_tree_sync(
            root_path=self.root_path,
            min_file_size_bytes=self.min_file_size_bytes,
            max_file_results=self.max_file_results,
            skip_system_dirs=self.skip_system_dirs,
            should_stop=lambda: self._cancelled,
            on_progress=lambda sc, sk, cur: self.progress.emit(sc, sk, cur),
        )
        self.finished_tree.emit(
            root_node, top_files, scanned, skipped, restricted, self._cancelled
        )
