"""Escáner no invasivo de discos y carpetas para PCleaner.

Prioriza los archivos de mayor tamaño omitiendo carpetas críticas del sistema
y sin seguir enlaces simbólicos.
"""

from __future__ import annotations

import heapq
import os
import time
from dataclasses import dataclass
from typing import List

import psutil
from PyQt6.QtCore import QThread, pyqtSignal

from core.safety import SafetyAssessment, assess_file_safety, is_system_directory


@dataclass
class DiskInfo:
    mountpoint: str
    device: str
    total_bytes: int
    used_bytes: int
    free_bytes: int
    percent: float


@dataclass
class ScannedFile:
    name: str
    path: str
    directory: str
    size_bytes: int
    safety: SafetyAssessment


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
        disks.append(
            DiskInfo(
                mountpoint=part.mountpoint,
                device=part.device,
                total_bytes=usage.total,
                used_bytes=usage.used,
                free_bytes=usage.free,
                percent=usage.percent,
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
