"""Ventana principal minimalista de PCleaner."""

from __future__ import annotations

import os
from typing import List, Optional

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.safety import SafetyLevel, format_size
from core.scanner import DiskInfo, ScannedFile, ScanWorker, list_available_disks
from core.trash import move_to_recycle_bin, reveal_in_explorer


STYLESHEET = """
QMainWindow, QWidget {
    background-color: #111318;
    color: #E6E9EF;
    font-family: "Segoe UI", sans-serif;
    font-size: 13px;
}
QFrame#card {
    background-color: #181C24;
    border: 1px solid #262C38;
    border-radius: 10px;
}
QLabel#title {
    font-size: 20px;
    font-weight: 700;
    color: #FFFFFF;
}
QLabel#subtitle {
    color: #94A0B8;
    font-size: 12px;
}
QLabel#muted {
    color: #8D99AE;
    font-size: 12px;
}
QComboBox, QLineEdit {
    background-color: #12151C;
    border: 1px solid #2B3240;
    border-radius: 7px;
    padding: 6px 10px;
    color: #E6E9EF;
    min-height: 20px;
}
QComboBox:focus, QLineEdit:focus {
    border: 1px solid #4C8BF5;
}
QPushButton {
    background-color: #232936;
    border: 1px solid #30384A;
    border-radius: 7px;
    padding: 7px 14px;
    color: #E6E9EF;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #2C3445;
}
QPushButton:disabled {
    background-color: #181C24;
    color: #5A6478;
    border-color: #232834;
}
QPushButton#primary {
    background-color: #3B82F6;
    border: none;
    color: #FFFFFF;
}
QPushButton#primary:hover {
    background-color: #2563EB;
}
QPushButton#danger {
    background-color: #DC2626;
    border: none;
    color: #FFFFFF;
}
QPushButton#danger:hover {
    background-color: #B91C1C;
}
QPushButton#danger:disabled {
    background-color: #2A1F23;
    color: #6E565B;
}
QTableWidget {
    background-color: #151922;
    alternate-background-color: #181D27;
    border: 1px solid #262C38;
    border-radius: 10px;
    gridline-color: #222834;
    selection-background-color: #253652;
    selection-color: #FFFFFF;
}
QHeaderView::section {
    background-color: #1A1F2B;
    color: #9BA7BE;
    padding: 8px;
    border: none;
    border-bottom: 1px solid #262C38;
    font-weight: 600;
}
QProgressBar {
    background-color: #12151C;
    border: 1px solid #262C38;
    border-radius: 5px;
    height: 8px;
    text-align: center;
}
QProgressBar::chunk {
    background-color: #3B82F6;
    border-radius: 4px;
}
"""


SAFETY_BADGE = {
    SafetyLevel.SAFE: ("Seguro", QColor("#34D399")),
    SafetyLevel.CAUTION: ("Precaución", QColor("#FBBF24")),
    SafetyLevel.PROTECTED: ("Protegido", QColor("#F87171")),
}


class SizeTableItem(QTableWidgetItem):
    """Permite ordenar la columna de tamaño numéricamente por bytes."""

    def __init__(self, size_bytes: int) -> None:
        super().__init__(format_size(size_bytes))
        self._size_bytes = size_bytes
        self.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

    def __lt__(self, other: QTableWidgetItem) -> bool:
        if isinstance(other, SizeTableItem):
            return self._size_bytes < other._size_bytes
        return super().__lt__(other)


class PCleanerWindow(QMainWindow):
    def __init__(self, lang: str = "es") -> None:
        super().__init__()
        self.lang = lang
        self.setWindowTitle("PCleaner — MediaHub")
        self.resize(1040, 680)
        self.setMinimumSize(860, 560)
        self.setStyleSheet(STYLESHEET)

        self._disks: List[DiskInfo] = []
        self._custom_folder: Optional[str] = None
        self._all_results: List[ScannedFile] = []
        self._filtered_results: List[ScannedFile] = []
        self._worker: Optional[ScanWorker] = None

        self._build_ui()
        self._load_disks()

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        # 1. Encabezado minimalista
        header = QHBoxLayout()
        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title = QLabel("PCleaner")
        title.setObjectName("title")
        subtitle = QLabel(
            "Analiza los archivos más pesados sin tocar carpetas del sistema. "
            "Toda eliminación envía el archivo a la Papelera de Reciclaje."
        )
        subtitle.setObjectName("subtitle")
        title_col.addWidget(title)
        title_col.addWidget(subtitle)
        header.addLayout(title_col)
        header.addStretch()
        root.addLayout(header)

        # 2. Barra de selección de disco / carpeta y escaneo
        scan_card = QFrame()
        scan_card.setObjectName("card")
        scan_layout = QVBoxLayout(scan_card)
        scan_layout.setContentsMargins(14, 12, 14, 12)
        scan_layout.setSpacing(8)

        top_controls = QHBoxLayout()
        top_controls.setSpacing(8)

        self.target_combo = QComboBox()
        self.target_combo.setMinimumWidth(280)
        self.target_combo.currentIndexChanged.connect(self._on_target_changed)

        self.folder_btn = QPushButton("Elegir carpeta...")
        self.folder_btn.clicked.connect(self._choose_folder)

        self.min_size_combo = QComboBox()
        self.min_size_combo.addItem("Mínimo: 1 MB", 1 * 1024 * 1024)
        self.min_size_combo.addItem("Mínimo: 5 MB", 5 * 1024 * 1024)
        self.min_size_combo.addItem("Mínimo: 25 MB", 25 * 1024 * 1024)
        self.min_size_combo.addItem("Mínimo: 100 MB", 100 * 1024 * 1024)
        self.min_size_combo.addItem("Mínimo: 500 MB", 500 * 1024 * 1024)
        self.min_size_combo.setCurrentIndex(1)

        self.scan_btn = QPushButton("Analizar")
        self.scan_btn.setObjectName("primary")
        self.scan_btn.setMinimumWidth(115)
        self.scan_btn.clicked.connect(self._toggle_scan)

        top_controls.addWidget(self.target_combo, 1)
        top_controls.addWidget(self.folder_btn)
        top_controls.addWidget(self.min_size_combo)
        top_controls.addWidget(self.scan_btn)
        scan_layout.addLayout(top_controls)

        # Barra de espacio del disco + estado del escaneo
        status_row = QHBoxLayout()
        self.disk_usage_label = QLabel("Selecciona un disco o carpeta para comenzar.")
        self.disk_usage_label.setObjectName("muted")
        self.progress_bar = QProgressBar()
        self.progress_bar.setMaximumWidth(220)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        status_row.addWidget(self.disk_usage_label, 1)
        status_row.addWidget(self.progress_bar)
        scan_layout.addLayout(status_row)

        root.addWidget(scan_card)

        # 3. Barra de búsqueda y filtro rápido en la misma app
        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Buscar por nombre de archivo, extensión o ruta...")
        self.search_input.textChanged.connect(self._apply_filters)

        self.safety_filter = QComboBox()
        self.safety_filter.addItem("Seguridad: Todos", "all")
        self.safety_filter.addItem("Solo Seguros", SafetyLevel.SAFE.value)
        self.safety_filter.addItem("Solo Precaución", SafetyLevel.CAUTION.value)
        self.safety_filter.addItem("Solo Protegidos", SafetyLevel.PROTECTED.value)
        self.safety_filter.currentIndexChanged.connect(self._apply_filters)

        self.summary_label = QLabel("0 archivos mostrados")
        self.summary_label.setObjectName("muted")

        filter_row.addWidget(self.search_input, 1)
        filter_row.addWidget(self.safety_filter)
        filter_row.addWidget(self.summary_label)
        root.addLayout(filter_row)

        # 4. Tabla de resultados ordenada por tamaño
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["Archivo", "Tamaño", "Seguridad", "Categoría", "Ubicación"]
        )
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.setSortingEnabled(True)

        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnWidth(0, 240)

        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.cellDoubleClicked.connect(self._on_row_double_clicked)
        root.addWidget(self.table, 1)

        # 5. Panel inferior de detalle y acciones seguras
        detail_card = QFrame()
        detail_card.setObjectName("card")
        detail_layout = QHBoxLayout(detail_card)
        detail_layout.setContentsMargins(14, 10, 14, 10)
        detail_layout.setSpacing(12)

        info_col = QVBoxLayout()
        info_col.setSpacing(3)
        self.detail_path_label = QLabel("Selecciona un archivo de la lista para ver detalles.")
        self.detail_path_label.setWordWrap(True)
        self.detail_safety_label = QLabel(
            "Los archivos del sistema y dependencias críticas están protegidos automáticamente."
        )
        self.detail_safety_label.setObjectName("muted")
        self.detail_safety_label.setWordWrap(True)
        info_col.addWidget(self.detail_path_label)
        info_col.addWidget(self.detail_safety_label)

        self.open_loc_btn = QPushButton("Abrir ubicación")
        self.open_loc_btn.setEnabled(False)
        self.open_loc_btn.clicked.connect(self._open_selected_location)

        self.trash_btn = QPushButton("Mover a la papelera")
        self.trash_btn.setObjectName("danger")
        self.trash_btn.setEnabled(False)
        self.trash_btn.clicked.connect(self._trash_selected_file)

        detail_layout.addLayout(info_col, 1)
        detail_layout.addWidget(self.open_loc_btn)
        detail_layout.addWidget(self.trash_btn)
        root.addWidget(detail_card)

    def _load_disks(self) -> None:
        self._disks = list_available_disks()
        self.target_combo.blockSignals(True)
        self.target_combo.clear()
        for disk in self._disks:
            label = (
                f"Disco {disk.mountpoint}  —  "
                f"Libre: {format_size(disk.free_bytes)} / {format_size(disk.total_bytes)}"
            )
            self.target_combo.addItem(label, disk.mountpoint)
        self.target_combo.blockSignals(False)
        self._on_target_changed()

    def _on_target_changed(self) -> None:
        target = self.target_combo.currentData()
        if not target:
            return
        for disk in self._disks:
            if disk.mountpoint == target:
                self.disk_usage_label.setText(
                    f"Unidad {disk.mountpoint} — Usado: {format_size(disk.used_bytes)} "
                    f"({disk.percent:.1f}%) · Libre: {format_size(disk.free_bytes)}"
                )
                self.progress_bar.setRange(0, 100)
                self.progress_bar.setValue(int(disk.percent))
                return
        self.disk_usage_label.setText(f"Carpeta seleccionada: {target}")
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)

    def _choose_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(
            self,
            "Seleccionar carpeta para analizar",
            os.path.expanduser("~"),
        )
        if not folder:
            return
        folder = os.path.abspath(folder)
        # Reutilizar si ya existe en el combo
        for idx in range(self.target_combo.count()):
            if self.target_combo.itemData(idx) == folder:
                self.target_combo.setCurrentIndex(idx)
                return
        self.target_combo.addItem(f"Carpeta: {folder}", folder)
        self.target_combo.setCurrentIndex(self.target_combo.count() - 1)

    def _toggle_scan(self) -> None:
        if self._worker and self._worker.isRunning():
            self._worker.cancel()
            self.scan_btn.setEnabled(False)
            self.scan_btn.setText("Deteniendo...")
            return

        target = self.target_combo.currentData()
        if not target or not os.path.exists(target):
            QMessageBox.warning(self, "Ruta no válida", "La unidad o carpeta seleccionada no existe.")
            return

        min_size = int(self.min_size_combo.currentData())
        self._all_results = []
        self._filtered_results = []
        self.table.setRowCount(0)
        self._reset_detail_panel()

        self.scan_btn.setText("Detener")
        self.target_combo.setEnabled(False)
        self.folder_btn.setEnabled(False)
        self.min_size_combo.setEnabled(False)
        self.progress_bar.setRange(0, 0)  # Indeterminado durante el escaneo
        self.disk_usage_label.setText(f"Analizando {target} (omitiendo carpetas del sistema)...")

        self._worker = ScanWorker(root_path=target, min_size_bytes=min_size, max_results=500)
        self._worker.progress.connect(self._on_scan_progress)
        self._worker.finished_scan.connect(self._on_scan_finished)
        self._worker.start()

    def _on_scan_progress(self, scanned: int, skipped: int, current_dir: str) -> None:
        short_dir = current_dir if len(current_dir) <= 65 else "..." + current_dir[-62:]
        self.disk_usage_label.setText(
            f"Revisados: {scanned:,} archivos · Carpetas de sistema omitidas: {skipped} · {short_dir}"
        )

    def _on_scan_finished(
        self,
        results: List[ScannedFile],
        scanned: int,
        skipped: int,
        restricted: int,
        cancelled: bool,
    ) -> None:
        self._all_results = results
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("Analizar")
        self.target_combo.setEnabled(True)
        self.folder_btn.setEnabled(True)
        self.min_size_combo.setEnabled(True)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(100 if not cancelled else 0)

        status = "Análisis detenido" if cancelled else "Análisis completado"
        extra_restricted = (
            f" · {restricted} rutas de bajo nivel sin permisos" if restricted > 0 else ""
        )
        self.disk_usage_label.setText(
            f"{status}: {scanned:,} archivos revisados · "
            f"{len(results)} archivos grandes encontrados · "
            f"{skipped} carpetas de sistema omitidas{extra_restricted}."
        )
        self._apply_filters()

    def _apply_filters(self) -> None:
        query = self.search_input.text().strip().lower()
        safety_mode = self.safety_filter.currentData()

        filtered: List[ScannedFile] = []
        for item in self._all_results:
            if safety_mode != "all" and item.safety.level.value != safety_mode:
                continue
            if query:
                haystack = f"{item.name} {item.path} {item.safety.category}".lower()
                if query not in haystack:
                    continue
            filtered.append(item)

        self._filtered_results = filtered
        self._populate_table(filtered)

        total_size = sum(f.size_bytes for f in filtered)
        self.summary_label.setText(
            f"{len(filtered)} archivos · {format_size(total_size)}"
        )

    def _populate_table(self, items: List[ScannedFile]) -> None:
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(items))

        bold_font = QFont()
        bold_font.setBold(True)

        for row, entry in enumerate(items):
            name_item = QTableWidgetItem(entry.name)
            name_item.setData(Qt.ItemDataRole.UserRole, entry.path)

            size_item = SizeTableItem(entry.size_bytes)

            badge_text, badge_color = SAFETY_BADGE[entry.safety.level]
            safety_item = QTableWidgetItem(badge_text)
            safety_item.setForeground(badge_color)
            safety_item.setFont(bold_font)
            safety_item.setToolTip(entry.safety.reason)

            cat_item = QTableWidgetItem(entry.safety.category)
            dir_item = QTableWidgetItem(entry.directory)
            dir_item.setToolTip(entry.path)

            self.table.setItem(row, 0, name_item)
            self.table.setItem(row, 1, size_item)
            self.table.setItem(row, 2, safety_item)
            self.table.setItem(row, 3, cat_item)
            self.table.setItem(row, 4, dir_item)

        self.table.setSortingEnabled(True)
        self._reset_detail_panel()

    def _get_selected_entry(self) -> Optional[ScannedFile]:
        selected = self.table.selectedItems()
        if not selected:
            return None
        row = selected[0].row()
        name_item = self.table.item(row, 0)
        if not name_item:
            return None
        path = name_item.data(Qt.ItemDataRole.UserRole)
        for item in self._all_results:
            if item.path == path:
                return item
        return None

    def _reset_detail_panel(self) -> None:
        self.detail_path_label.setText("Selecciona un archivo de la lista para ver detalles.")
        self.detail_safety_label.setText(
            "Los archivos del sistema y dependencias críticas están protegidos automáticamente."
        )
        self.open_loc_btn.setEnabled(False)
        self.trash_btn.setEnabled(False)

    def _on_selection_changed(self) -> None:
        entry = self._get_selected_entry()
        if not entry:
            self._reset_detail_panel()
            return

        badge_text, _ = SAFETY_BADGE[entry.safety.level]
        self.detail_path_label.setText(f"{entry.path}  ({format_size(entry.size_bytes)})")
        self.detail_safety_label.setText(f"[{badge_text}] {entry.safety.reason}")
        self.open_loc_btn.setEnabled(True)
        self.trash_btn.setEnabled(entry.safety.can_delete)

    def _on_row_double_clicked(self, _row: int, _col: int) -> None:
        self._open_selected_location()

    def _open_selected_location(self) -> None:
        entry = self._get_selected_entry()
        if not entry:
            return
        res = reveal_in_explorer(entry.path)
        if not res.success:
            if res.restricted:
                QMessageBox.warning(
                    self,
                    "Acceso restringido (bajo nivel)",
                    res.message,
                )
            else:
                QMessageBox.information(
                    self,
                    "No disponible",
                    res.message,
                )

    def _trash_selected_file(self) -> None:
        entry = self._get_selected_entry()
        if not entry:
            return

        if not entry.safety.can_delete or entry.safety.level == SafetyLevel.PROTECTED:
            QMessageBox.warning(
                self,
                "Archivo protegido",
                f"No se permite eliminar este archivo por seguridad:\n\n{entry.safety.reason}",
            )
            return

        if entry.safety.level == SafetyLevel.CAUTION:
            reply = QMessageBox.warning(
                self,
                "Confirmar envío a la papelera (Precaución)",
                (
                    f"Archivo: {entry.name}\n"
                    f"Tamaño: {format_size(entry.size_bytes)}\n\n"
                    f"Aviso: {entry.safety.reason}\n\n"
                    "El archivo se moverá a la Papelera de Reciclaje (puedes restaurarlo si lo necesitas). "
                    "¿Deseas continuar?"
                ),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
        else:
            reply = QMessageBox.question(
                self,
                "Mover a la Papelera de Reciclaje",
                (
                    f"¿Enviar '{entry.name}' ({format_size(entry.size_bytes)}) "
                    "a la Papelera de Reciclaje?"
                ),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )

        if reply != QMessageBox.StandardButton.Yes:
            return

        result = move_to_recycle_bin(entry.path)
        if not result.success:
            QMessageBox.warning(self, "No se pudo mover", result.message)
            return

        # Quitar de los resultados y refrescar
        self._all_results = [f for f in self._all_results if f.path != entry.path]
        self._apply_filters()
        self.disk_usage_label.setText(
            f"Enviado a la Papelera de Reciclaje: {entry.name} ({format_size(entry.size_bytes)} liberados)."
        )

    def closeEvent(self, event) -> None:  # type: ignore[override]
        if self._worker and self._worker.isRunning():
            self._worker.cancel()
            self._worker.wait(2000)
        super().closeEvent(event)
