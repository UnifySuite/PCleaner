"""Vista de Salud de Discos (SMART — estilo CrystalDiskInfo) para PCleaner.

Sin emojis en la interfaz; usa botones '?' contextuales y soporta modo claro/oscuro.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.disk_health import (
    DiskHealthGrade,
    DiskHealthScanWorker,
    PhysicalDiskHealth,
    SmartAttribute,
    is_user_admin,
)
from core.safety import format_size
from ui.help_widgets import HelpButton, make_stat_card, repolish_widget, show_help_popover


_GRADE_COLORS_DARK: Dict[DiskHealthGrade, Tuple[str, QColor]] = {
    DiskHealthGrade.GOOD: ("Bueno", QColor("#34D399")),
    DiskHealthGrade.CAUTION: ("Riesgo", QColor("#FBBF24")),
    DiskHealthGrade.BAD: ("Malo", QColor("#F87171")),
    DiskHealthGrade.UNKNOWN: ("Básico", QColor("#94A3B8")),
}

_GRADE_COLORS_LIGHT: Dict[DiskHealthGrade, Tuple[str, QColor]] = {
    DiskHealthGrade.GOOD: ("Bueno", QColor("#059669")),
    DiskHealthGrade.CAUTION: ("Riesgo", QColor("#B45309")),
    DiskHealthGrade.BAD: ("Malo", QColor("#DC2626")),
    DiskHealthGrade.UNKNOWN: ("Básico", QColor("#64748B")),
}


def _grade_badge_kind(grade: DiskHealthGrade) -> str:
    if grade == DiskHealthGrade.BAD:
        return "danger"
    if grade == DiskHealthGrade.CAUTION:
        return "caution"
    if grade == DiskHealthGrade.GOOD:
        return "safe"
    return "info"


class DiskHealthWidget(QWidget):
    """Panel estilo CrystalDiskInfo para supervisar salud física y SMART de SSD y HDD."""

    status_changed = pyqtSignal(str, str)  # (badge_text, badge_object_name)

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._theme: str = "dark"
        self._disks: List[PhysicalDiskHealth] = []
        self._selected_idx: int = 0
        self._disk_buttons: List[QPushButton] = []
        self._worker: Optional[DiskHealthScanWorker] = None

        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        # 1. Tarjeta Hero
        hero_card = QFrame()
        hero_card.setObjectName("heroCard")
        hero_h = QHBoxLayout(hero_card)
        hero_h.setContentsMargins(18, 14, 18, 14)
        hero_h.setSpacing(14)

        hero_text_col = QVBoxLayout()
        hero_text_col.setSpacing(4)
        title_row = QHBoxLayout()
        title_row.setSpacing(8)

        self.hero_title_label = QLabel("Salud de Discos (SMART)")
        self.hero_title_label.setObjectName("heroTitle")
        hero_help = HelpButton(
            "Monitor de Salud de Discos (SMART)",
            (
                "Analiza el estado físico de tus discos duros (HDD) y unidades SSD/NVMe "
                "al estilo de CrystalDiskInfo:\n\n"
                "• Análisis rápido: lee modelo, tipo SSD/HDD, bus NVMe/SATA, firmware y estado de Windows.\n"
                "• Lectura SMART (Admin): accede a los sensores internos del hardware para obtener "
                "temperatura (°C), vida útil restante (%), horas encendido y sectores reasignados.\n\n"
                "Nota: Windows exige permisos de Administrador (UAC) para leer sensores SMART directos."
            ),
            badge_text="SMART",
            badge_kind="safe",
            tooltip="¿Cómo funciona el análisis de discos?",
        )
        title_row.addWidget(self.hero_title_label)
        title_row.addWidget(hero_help)
        title_row.addStretch()

        self.hero_subtitle_label = QLabel(
            "Supervisa el estado físico, temperatura y vida útil de tus SSD y HDD."
        )
        self.hero_subtitle_label.setObjectName("heroSubtitle")

        hero_text_col.addLayout(title_row)
        hero_text_col.addWidget(self.hero_subtitle_label)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)

        self.scan_btn = QPushButton("Analizar Discos")
        self.scan_btn.setObjectName("heroPrimary")
        self.scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_btn.clicked.connect(lambda: self._run_scan(elevated=False))

        self.deep_smart_btn = QPushButton("Lectura SMART (Admin)")
        self.deep_smart_btn.setObjectName("ghostBtn")
        self.deep_smart_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.deep_smart_btn.setToolTip(
            "Solicita permiso de Administrador (UAC) para leer temperatura, desgaste SSD y atributos SMART."
        )
        self.deep_smart_btn.clicked.connect(self._run_elevated_smart)
        if is_user_admin():
            self.deep_smart_btn.setVisible(False)

        btn_row.addWidget(self.scan_btn)
        btn_row.addWidget(self.deep_smart_btn)

        hero_h.addLayout(hero_text_col, 1)
        hero_h.addLayout(btn_row)
        layout.addWidget(hero_card)

        # 2. Barra desplazable de pestañas de discos físicos (estilo CrystalDiskInfo)
        self.disk_tabs_scroll = QScrollArea()
        self.disk_tabs_scroll.setObjectName("transparentHost")
        self.disk_tabs_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.disk_tabs_scroll.setWidgetResizable(True)
        self.disk_tabs_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.disk_tabs_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.disk_tabs_scroll.setFixedHeight(42)
        self.disk_tabs_scroll.viewport().setObjectName("transparentHost")

        disk_tabs_host = QWidget()
        disk_tabs_host.setObjectName("transparentHost")
        self.disk_tabs_row = QHBoxLayout(disk_tabs_host)
        self.disk_tabs_row.setContentsMargins(0, 2, 0, 2)
        self.disk_tabs_row.setSpacing(8)
        self.no_disks_hint = QLabel("Pulsa 'Analizar Discos' para detectar tus unidades físicas.")
        self.no_disks_hint.setObjectName("muted")
        self.disk_tabs_row.addWidget(self.no_disks_hint)
        self.disk_tabs_row.addStretch()
        self.disk_tabs_scroll.setWidget(disk_tabs_host)
        layout.addWidget(self.disk_tabs_scroll)

        # 3. Cuatro tarjetas compactas de salud física
        stats_row = QHBoxLayout()
        stats_row.setSpacing(10)

        self.health_val_lbl, card_health = make_stat_card(
            "Estado de Salud",
            "—",
            "statSafe",
            help_title="Estado de Salud del Disco",
            help_body=(
                "Evaluación general del disco físico:\n\n"
                "• Bueno: sin fallos ni sectores críticos.\n"
                "• Riesgo: temperatura elevada, desgaste alto o sectores en observación.\n"
                "• Malo: fallo SMART inminente; respalda tus datos de inmediato."
            ),
            help_badge=("Salud", "safe"),
        )
        self.temp_val_lbl, card_temp = make_stat_card(
            "Temperatura",
            "—",
            "statValue",
            help_title="Temperatura del Disco",
            help_body=(
                "Temperatura actual del sensor interno:\n\n"
                "• Menos de 50 °C: óptimo.\n"
                "• 50 °C a 59 °C: tibio / moderado.\n"
                "• 60 °C o más: alto; revisa ventilación.\n\n"
                "Si aparece 'Admin', pulsa 'Lectura SMART (Admin)'."
            ),
            help_badge=("Sensor", "info"),
        )
        self.hours_val_lbl, card_hours = make_stat_card(
            "Horas Encendido",
            "—",
            "statValue",
            help_title="Horas de Uso",
            help_body="Tiempo total acumulado que la unidad ha estado encendida según su contador SMART.",
            help_badge=("Uso", "info"),
        )
        self.media_val_lbl, card_media = make_stat_card(
            "Tipo e Interfaz",
            "—",
            "statValue",
            help_title="Tipo de Unidad e Interfaz",
            help_body="Muestra si la unidad es SSD o disco mecánico (HDD) y su conexión física (NVMe, SATA o USB).",
            help_badge=("Hardware", "info"),
        )

        stats_row.addWidget(card_health, 1)
        stats_row.addWidget(card_temp, 1)
        stats_row.addWidget(card_hours, 1)
        stats_row.addWidget(card_media, 1)
        layout.addLayout(stats_row)

        # 4. Tarjeta compacta de especificaciones de hardware del disco seleccionado
        hw_card = QFrame()
        hw_card.setObjectName("card")
        hw_h = QHBoxLayout(hw_card)
        hw_h.setContentsMargins(14, 9, 14, 9)
        hw_h.setSpacing(10)

        self.hw_info_lbl = QLabel("Selecciona un disco para ver modelo, capacidad, firmware y número de serie.")
        self.hw_info_lbl.setObjectName("muted")
        self.hw_help_btn = HelpButton(
            tooltip="Ver resumen de diagnóstico de esta unidad",
            dynamic_provider=self._get_current_disk_help,
        )
        self.hw_help_btn.setEnabled(False)

        hw_h.addWidget(self.hw_info_lbl, 1)
        hw_h.addWidget(self.hw_help_btn)
        layout.addWidget(hw_card)

        # 5. Tabla de atributos SMART (6 columnas con '?' por fila)
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["ID", "Atributo SMART", "Actual", "Valor", "Estado", "Info"]
        )
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.setSortingEnabled(False)

        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(5, 48)
        layout.addWidget(self.table, 1)

        self.status_label = QLabel("Listo para analizar la salud física de tus discos.")
        self.status_label.setObjectName("muted")
        layout.addWidget(self.status_label)

    def _grade_style(self, grade: DiskHealthGrade) -> Tuple[str, QColor]:
        palette = _GRADE_COLORS_LIGHT if self._theme == "light" else _GRADE_COLORS_DARK
        return palette[grade]

    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"
        if self._disks and 0 <= self._selected_idx < len(self._disks):
            self._populate_attributes_table(self._disks[self._selected_idx].attributes)

    def _run_scan(self, elevated: bool = False) -> None:
        if self._worker and self._worker.isRunning():
            return
        self.scan_btn.setEnabled(False)
        self.deep_smart_btn.setEnabled(False)
        self.scan_btn.setText("Analizando...")
        self.status_label.setText(
            "Solicitando lectura SMART profunda (UAC)..." if elevated else "Consultando discos físicos..."
        )

        self._worker = DiskHealthScanWorker(elevated=elevated)
        self._worker.finished_disk_health.connect(self._on_scan_finished)
        self._worker.start()

    def _run_elevated_smart(self) -> None:
        reply = QMessageBox.question(
            self,
            "Lectura SMART Profunda",
            (
                "Para leer la temperatura (°C), vida útil del SSD y atributos SMART completos, "
                "Windows requiere permiso de Administrador (UAC).\n\n"
                "¿Deseas ejecutar la lectura SMART profunda ahora?"
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self._run_scan(elevated=True)

    def _on_scan_finished(self, ok: bool, disks: List[PhysicalDiskHealth], message: str) -> None:
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("Analizar Discos")
        self.deep_smart_btn.setEnabled(True)

        if not ok or not disks:
            self.status_label.setText(message)
            if not self._disks:
                self.status_changed.emit("Revisar", "badgeCaution")
            return

        prev_id = self._disks[self._selected_idx].device_id if (self._disks and self._selected_idx < len(self._disks)) else None
        self._disks = disks
        self._selected_idx = 0
        if prev_id:
            for i, d in enumerate(disks):
                if d.device_id == prev_id:
                    self._selected_idx = i
                    break

        self._rebuild_disk_tabs()
        self._select_disk(self._selected_idx)

        bad_cnt = sum(1 for d in disks if d.grade == DiskHealthGrade.BAD)
        caut_cnt = sum(1 for d in disks if d.grade == DiskHealthGrade.CAUTION)
        any_deep = any(d.smart_deep_loaded for d in disks)

        if bad_cnt > 0:
            self.status_changed.emit("1 fallo" if bad_cnt == 1 else f"{bad_cnt} fallos", "badgeDanger")
        elif caut_cnt > 0:
            self.status_changed.emit("1 riesgo" if caut_cnt == 1 else f"{caut_cnt} riesgos", "badgeCaution")
        else:
            self.status_changed.emit(
                "1 disco OK" if len(disks) == 1 else f"{len(disks)} discos OK",
                "badgeSafe",
            )

        if any_deep:
            self.status_label.setText(f"{message} · Datos SMART completos cargados.")
        else:
            self.status_label.setText(
                f"{message} · Pulsa 'Lectura SMART (Admin)' para ver temperatura, desgaste y atributos SMART."
            )

    def _rebuild_disk_tabs(self) -> None:
        while self.disk_tabs_row.count():
            item = self.disk_tabs_row.takeAt(0)
            if item and item.widget():
                w = item.widget()
                w.hide()
                w.setParent(None)
                w.deleteLater()
        self._disk_buttons.clear()

        for idx, disk in enumerate(self._disks):
            grade_lbl, _ = self._grade_style(disk.grade)
            letters_txt = "/".join(l.rstrip("\\") for l in disk.letters) if disk.letters else f"#{disk.device_id}"
            short_model = disk.model if len(disk.model) <= 14 else disk.model[:13].rstrip() + "…"
            temp_suffix = f" · {disk.temperature_c}°C" if disk.temperature_c is not None else ""
            btn = QPushButton(f"{grade_lbl} · {letters_txt} · {short_model}{temp_suffix}")
            btn.setObjectName("filterPill")
            btn.setCheckable(True)
            btn.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setToolTip(f"{disk.model} ({format_size(disk.size_bytes)})")
            btn.clicked.connect(lambda _c, i=idx: self._select_disk(i))
            self._disk_buttons.append(btn)
            self.disk_tabs_row.addWidget(btn)

        self.disk_tabs_row.addStretch()

    def _select_disk(self, idx: int) -> None:
        if not (0 <= idx < len(self._disks)):
            return
        self._selected_idx = idx
        for i, btn in enumerate(self._disk_buttons):
            btn.setChecked(i == idx)

        disk = self._disks[idx]
        grade_txt, _ = self._grade_style(disk.grade)

        # 1. Salud
        health_display = f"{grade_txt} ({disk.health_percent}%)" if disk.health_percent is not None else grade_txt
        self.health_val_lbl.setText(health_display)
        if disk.grade == DiskHealthGrade.GOOD:
            self.health_val_lbl.setObjectName("statSafe")
        elif disk.grade in (DiskHealthGrade.CAUTION, DiskHealthGrade.BAD):
            self.health_val_lbl.setObjectName("statCaution")
        else:
            self.health_val_lbl.setObjectName("statValue")
        repolish_widget(self.health_val_lbl)

        # 2. Temperatura
        if disk.temperature_c is not None:
            self.temp_val_lbl.setText(f"{disk.temperature_c} °C")
            self.temp_val_lbl.setObjectName("statCaution" if disk.temperature_c >= 50 else "statSafe")
        else:
            self.temp_val_lbl.setText("Requiere Admin" if not disk.smart_deep_loaded else "No reportada")
            self.temp_val_lbl.setObjectName("statValue")
        repolish_widget(self.temp_val_lbl)

        # 3. Horas encendido
        if disk.power_on_hours is not None:
            self.hours_val_lbl.setText(f"{disk.power_on_hours:,} h")
        else:
            self.hours_val_lbl.setText("—")

        # 4. Tipo e interfaz
        self.media_val_lbl.setText(f"{disk.media_type} · {disk.bus_type}")

        # 5. Barra de hardware
        letters_str = ", ".join(disk.letters) if disk.letters else "Sin letra"
        self.hw_info_lbl.setText(
            f"{disk.model}  ·  {format_size(disk.size_bytes)}  ·  "
            f"Unidades: {letters_str}  ·  Firmware: {disk.firmware}  ·  Serie: {disk.serial}"
        )
        self.hw_help_btn.setEnabled(True)

        # 6. Tabla de atributos SMART
        self._populate_attributes_table(disk.attributes)

    def _populate_attributes_table(self, attributes: List[SmartAttribute]) -> None:
        self.table.clearContents()
        self.table.setRowCount(0)
        self.table.setRowCount(len(attributes))

        bold = QFont()
        bold.setBold(True)

        for row, attr in enumerate(attributes):
            id_item = QTableWidgetItem(attr.attr_id)
            id_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            name_item = QTableWidgetItem(attr.name)
            name_item.setToolTip(attr.explanation)

            cur_item = QTableWidgetItem(attr.current)
            cur_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            raw_item = QTableWidgetItem(attr.raw_value)
            raw_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            grade_txt, grade_col = self._grade_style(attr.grade)
            status_item = QTableWidgetItem(grade_txt)
            status_item.setForeground(grade_col)
            status_item.setFont(bold)

            info_item = QTableWidgetItem("")
            info_item.setFlags(info_item.flags() & ~Qt.ItemFlag.ItemIsSelectable)

            self.table.setItem(row, 0, id_item)
            self.table.setItem(row, 1, name_item)
            self.table.setItem(row, 2, cur_item)
            self.table.setItem(row, 3, raw_item)
            self.table.setItem(row, 4, status_item)
            self.table.setItem(row, 5, info_item)

            cell_box = QWidget()
            cell_box.setObjectName("transparentHost")
            cell_l = QHBoxLayout(cell_box)
            cell_l.setContentsMargins(0, 0, 0, 0)
            cell_l.setAlignment(Qt.AlignmentFlag.AlignCenter)

            q_btn = QPushButton("?")
            q_btn.setObjectName("helpBtn")
            q_btn.setFixedSize(21, 21)
            q_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            q_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            q_btn.setToolTip(f"¿Qué significa '{attr.name}'?")
            q_btn.clicked.connect(
                lambda _c, a=attr, anchor=q_btn: self._show_attr_help(a, anchor)
            )
            cell_l.addWidget(q_btn)
            self.table.setCellWidget(row, 5, cell_box)

    def _show_attr_help(self, attr: SmartAttribute, anchor: QWidget) -> None:
        grade_txt, _ = self._grade_style(attr.grade)
        body = (
            f"ID: {attr.attr_id}\n"
            f"Valor registrado: {attr.raw_value}\n\n"
            f"{attr.explanation}"
        )
        show_help_popover(
            anchor,
            attr.name,
            body,
            badge_text=grade_txt,
            badge_kind=_grade_badge_kind(attr.grade),
        )

    def _get_current_disk_help(self):
        if not (0 <= self._selected_idx < len(self._disks)):
            return None
        disk = self._disks[self._selected_idx]
        grade_txt, _ = self._grade_style(disk.grade)
        body = (
            f"Tipo: {disk.media_type} ({disk.bus_type})\n"
            f"Capacidad: {format_size(disk.size_bytes)}\n"
            f"Firmware: {disk.firmware}\n"
            f"Número de serie: {disk.serial}\n\n"
            f"Diagnóstico:\n{disk.summary_reason}"
        )
        return (
            disk.model,
            body,
            grade_txt,
            _grade_badge_kind(disk.grade),
            None,
            None,
            None,
        )

    def stop_workers(self) -> None:
        if self._worker and self._worker.isRunning():
            self._worker.wait(2500)
