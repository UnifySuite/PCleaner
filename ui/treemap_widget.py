"""Widget de mapa visual de espacio (Treemap) estilo WizTree para PCleaner."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple

from PyQt6.QtCore import QRectF, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QMouseEvent, QPainter, QPaintEvent, QPen
from PyQt6.QtWidgets import QToolTip, QWidget

from core.safety import SafetyLevel, format_size
from core.scanner import FolderNode, ScannedFile


@dataclass
class _TreemapBlock:
    rect: QRectF
    item: object  # FolderNode o ScannedFile
    name: str
    size_bytes: int
    is_dir: bool
    level: SafetyLevel
    category: str
    reason: str
    path: str


def _block_colors(level: SafetyLevel, is_dir: bool) -> Tuple[QColor, QColor]:
    """Devuelve (color_relleno, color_borde) según el nivel de seguridad."""
    if level == SafetyLevel.SAFE:
        base = QColor("#15803D") if is_dir else QColor("#10B981")
        return base, QColor("#34D399")
    if level == SafetyLevel.PROTECTED:
        base = QColor("#7F1D1D") if is_dir else QColor("#991B1B")
        return base, QColor("#F87171")
    # CAUTION: azul para carpetas de app/usuario, ámbar para archivos
    base = QColor("#1E3A8A") if is_dir else QColor("#B45309")
    border = QColor("#60A5FA") if is_dir else QColor("#FBBF24")
    return base, border


def _squarify_layout(
    entries: List[Tuple[int, object]],
    rect: QRectF,
) -> List[Tuple[QRectF, object]]:
    """Calcula rectángulos proporcionales usando división binaria equilibrada (slice-and-dice balanceado)."""
    results: List[Tuple[QRectF, object]] = []

    def _recurse(items: List[Tuple[int, object]], box: QRectF) -> None:
        if not items or box.width() < 2.0 or box.height() < 2.0:
            return
        if len(items) == 1:
            results.append((box, items[0][1]))
            return

        total = sum(sz for sz, _ in items)
        if total <= 0:
            return

        # Dividir en dos mitades lo más equilibradas posible para mantener bloques legibles
        half_target = total / 2.0
        running = 0
        split_idx = 1
        for idx, (sz, _) in enumerate(items[:-1], start=1):
            running += sz
            split_idx = idx
            if running >= half_target:
                break

        first = items[:split_idx]
        second = items[split_idx:]
        first_sum = sum(sz for sz, _ in first)
        ratio = max(0.05, min(0.95, first_sum / total))

        if box.width() >= box.height():
            w1 = box.width() * ratio
            box1 = QRectF(box.x(), box.y(), w1, box.height())
            box2 = QRectF(box.x() + w1, box.y(), box.width() - w1, box.height())
        else:
            h1 = box.height() * ratio
            box1 = QRectF(box.x(), box.y(), box.width(), h1)
            box2 = QRectF(box.x(), box.y() + h1, box.width(), box.height() - h1)

        _recurse(first, box1)
        _recurse(second, box2)

    _recurse(entries, rect)
    return results


class TreemapWidget(QWidget):
    """Mapa visual de bloques proporcionales al tamaño de carpetas y archivos."""

    node_selected = pyqtSignal(object)
    folder_activated = pyqtSignal(object)

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setMouseTracking(True)
        self.setMinimumHeight(200)
        self._current_folder: Optional[FolderNode] = None
        self._blocks: List[_TreemapBlock] = []
        self._hovered_idx: int = -1
        self._selected_path: Optional[str] = None
        self._theme: str = "dark"

    def set_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"
        self.update()

    def set_folder(self, folder: Optional[FolderNode]) -> None:
        """Actualiza el mapa visual para mostrar el contenido directo de `folder`."""
        self._current_folder = folder
        self._hovered_idx = -1
        self._rebuild_blocks()
        self.update()

    def set_selected_path(self, path: Optional[str]) -> None:
        self._selected_path = path
        self.update()

    def resizeEvent(self, event) -> None:  # type: ignore[override]
        super().resizeEvent(event)
        self._rebuild_blocks()

    def _rebuild_blocks(self) -> None:
        self._blocks = []
        if not self._current_folder:
            return

        candidates: List[Tuple[int, object, bool]] = []
        for child in self._current_folder.child_dirs:
            if child.total_size > 0:
                candidates.append((child.total_size, child, True))
        for file_item in self._current_folder.top_files:
            if file_item.size_bytes > 0:
                candidates.append((file_item.size_bytes, file_item, False))

        candidates.sort(key=lambda x: x[0], reverse=True)
        # Limitar a los 80 bloques más significativos para mantener el dibujo nítido y rápido
        top_candidates = candidates[:80]
        if not top_candidates:
            return

        area = QRectF(4.0, 4.0, max(10.0, self.width() - 8.0), max(10.0, self.height() - 8.0))
        laid_out = _squarify_layout([(sz, (obj, is_dir)) for sz, obj, is_dir in top_candidates], area)

        for rect, payload in laid_out:
            obj, is_dir = payload
            if is_dir:
                node: FolderNode = obj
                safety = node.safety
                level = safety.level if safety else SafetyLevel.CAUTION
                category = safety.category if safety else "Carpeta"
                reason = safety.reason if safety else ""
                self._blocks.append(
                    _TreemapBlock(
                        rect=rect.adjusted(1.5, 1.5, -1.5, -1.5),
                        item=node,
                        name=node.name,
                        size_bytes=node.total_size,
                        is_dir=True,
                        level=level,
                        category=category,
                        reason=reason,
                        path=node.path,
                    )
                )
            else:
                f_item: ScannedFile = obj
                self._blocks.append(
                    _TreemapBlock(
                        rect=rect.adjusted(1.5, 1.5, -1.5, -1.5),
                        item=f_item,
                        name=f_item.name,
                        size_bytes=f_item.size_bytes,
                        is_dir=False,
                        level=f_item.safety.level,
                        category=f_item.safety.category,
                        reason=f_item.safety.reason,
                        path=f_item.path,
                    )
                )

    def paintEvent(self, event: QPaintEvent) -> None:  # type: ignore[override]
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        is_light = self._theme == "light"
        painter.fillRect(self.rect(), QColor("#F1F5F9" if is_light else "#12151C"))

        if not self._current_folder or not self._blocks:
            painter.setPen(QColor("#64748B" if is_light else "#8D99AE"))
            msg = (
                "Pulsa 'Analizar' para ver el mapa de espacio."
                if not self._current_folder
                else "Sin elementos con tamaño medible en esta carpeta."
            )
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, msg)
            return

        total_parent = max(1, self._current_folder.total_size)
        label_font = QFont("Segoe UI", 8)
        label_font.setBold(True)
        sub_font = QFont("Segoe UI", 8)

        for idx, block in enumerate(self._blocks):
            if block.rect.width() < 2 or block.rect.height() < 2:
                continue

            fill_color, border_color = _block_colors(block.level, block.is_dir)
            is_hovered = idx == self._hovered_idx
            is_selected = self._selected_path == block.path

            if is_hovered:
                fill_color = fill_color.lighter(122)

            pen_width = 2.2 if is_selected else (1.5 if is_hovered else 1.0)
            selected_pen = QColor("#0F172A" if is_light else "#FFFFFF")
            pen_color = selected_pen if is_selected else border_color
            painter.setPen(QPen(pen_color, pen_width))
            painter.setBrush(fill_color)
            painter.drawRoundedRect(block.rect, 4.0, 4.0)

            # Dibujar etiquetas solo si el bloque tiene suficiente espacio
            if block.rect.width() >= 58 and block.rect.height() >= 26:
                text_rect = block.rect.adjusted(5.0, 3.0, -5.0, -3.0)
                display_name = f"{block.name}/" if block.is_dir else block.name
                painter.setPen(QColor("#F8FAFC"))
                painter.setFont(label_font)
                metrics = painter.fontMetrics()
                elided_name = metrics.elidedText(
                    display_name,
                    Qt.TextElideMode.ElideRight,
                    int(text_rect.width()),
                )
                painter.drawText(
                    text_rect,
                    Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop,
                    elided_name,
                )

                if block.rect.height() >= 42:
                    pct = (block.size_bytes / total_parent) * 100.0
                    painter.setFont(sub_font)
                    painter.setPen(QColor("#E2E8F0"))
                    sub_txt = f"{format_size(block.size_bytes)} ({pct:.1f}%)"
                    elided_sub = painter.fontMetrics().elidedText(
                        sub_txt,
                        Qt.TextElideMode.ElideRight,
                        int(text_rect.width()),
                    )
                    painter.drawText(
                        text_rect.adjusted(0, 16, 0, 0),
                        Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop,
                        elided_sub,
                    )

    def _hit_test(self, pos) -> int:
        for idx, block in enumerate(self._blocks):
            if block.rect.contains(pos):
                return idx
        return -1

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        idx = self._hit_test(event.position())
        if idx != self._hovered_idx:
            self._hovered_idx = idx
            self.update()
        if idx >= 0:
            block = self._blocks[idx]
            parent_total = max(1, self._current_folder.total_size) if self._current_folder else 1
            pct = (block.size_bytes / parent_total) * 100.0
            kind = "Carpeta" if block.is_dir else "Archivo"
            tooltip = (
                f"{kind}: {block.name}\n"
                f"Tamaño: {format_size(block.size_bytes)} ({pct:.1f}%)\n"
                f"Categoría: {block.category}\n"
                f"Ruta: {block.path}\n"
                f"{block.reason}"
            )
            QToolTip.showText(event.globalPosition().toPoint(), tooltip, self)
        else:
            QToolTip.hideText()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event) -> None:  # type: ignore[override]
        self._hovered_idx = -1
        self.update()
        super().leaveEvent(event)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            idx = self._hit_test(event.position())
            if idx >= 0:
                block = self._blocks[idx]
                self._selected_path = block.path
                self.update()
                self.node_selected.emit(block.item)
        super().mousePressEvent(event)

    def mouseDoubleClickEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            idx = self._hit_test(event.position())
            if idx >= 0:
                block = self._blocks[idx]
                if block.is_dir:
                    self.folder_activated.emit(block.item)
        super().mouseDoubleClickEvent(event)
