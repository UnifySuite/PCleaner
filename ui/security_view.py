"""Vista de Seguridad: Escáner de Malware, Spyware, Arranque y Windows Defender.

Sin emojis en la interfaz; usa botones '?' contextuales y respeta el tema claro/oscuro.
"""

from __future__ import annotations

import os
from typing import Dict, List, Optional, Tuple

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.security import (
    DefenderScanWorker,
    DefenderStatus,
    SecurityAuditWorker,
    SecurityFinding,
    ThreatSeverity,
    get_defender_status,
    quarantine_finding_file,
    terminate_suspicious_process,
)
from core.trash import reveal_in_explorer
from ui.help_widgets import HelpButton, make_stat_card, show_help_popover


_ROLE_FINDING_ID = Qt.ItemDataRole.UserRole

_SEVERITY_COLORS_DARK: Dict[ThreatSeverity, Tuple[str, QColor]] = {
    ThreatSeverity.HIGH: ("Alto Riesgo", QColor("#F87171")),
    ThreatSeverity.ADVISORY: ("Revisar", QColor("#FBBF24")),
    ThreatSeverity.CLEAN: ("Limpio", QColor("#34D399")),
}

_SEVERITY_COLORS_LIGHT: Dict[ThreatSeverity, Tuple[str, QColor]] = {
    ThreatSeverity.HIGH: ("Alto Riesgo", QColor("#DC2626")),
    ThreatSeverity.ADVISORY: ("Revisar", QColor("#B45309")),
    ThreatSeverity.CLEAN: ("Limpio", QColor("#059669")),
}


def _severity_badge_kind(severity: ThreatSeverity) -> str:
    if severity == ThreatSeverity.HIGH:
        return "danger"
    if severity == ThreatSeverity.ADVISORY:
        return "caution"
    return "safe"


class MalwareScannerWidget(QWidget):
    """Panel de análisis de amenazas, procesos sospechosos, inicio y Windows Defender."""

    status_changed = pyqtSignal(str, str)  # (badge_text, badge_object_name)
    recycle_bin_changed = pyqtSignal()

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._theme: str = "dark"
        self._findings: List[SecurityFinding] = []
        self._defender_status: Optional[DefenderStatus] = None
        self._audit_worker: Optional[SecurityAuditWorker] = None
        self._defender_worker: Optional[DefenderScanWorker] = None

        self._build_ui()
        self.refresh_initial_defender_badge()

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

        self.hero_title_label = QLabel("Malware y Spyware")
        self.hero_title_label.setObjectName("heroTitle")
        hero_help = HelpButton(
            "Escáner de Malware y Spyware",
            (
                "Combina 4 capas reales de revisión en tu equipo:\n\n"
                "1. Procesos activos: detecta suplantación de Windows, comandos ocultos y apps sin firma en Temp.\n"
                "2. Inicio de Windows: busca entradas sospechosas al encender el PC.\n"
                "3. Archivo hosts: detecta bloqueos de sitios de seguridad.\n"
                "4. Windows Defender: lanza escaneos oficiales bajo demanda."
            ),
            badge_text="Protección",
            badge_kind="safe",
            tooltip="¿Qué analiza este módulo?",
        )
        title_row.addWidget(self.hero_title_label)
        title_row.addWidget(hero_help)
        title_row.addStretch()

        self.hero_subtitle_label = QLabel(
            "Audita procesos, inicio de Windows y ejecuta análisis con Windows Defender."
        )
        self.hero_subtitle_label.setObjectName("heroSubtitle")

        hero_text_col.addLayout(title_row)
        hero_text_col.addWidget(self.hero_subtitle_label)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)

        self.audit_btn = QPushButton("Analizar Sistema")
        self.audit_btn.setObjectName("heroPrimary")
        self.audit_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.audit_btn.clicked.connect(self._toggle_audit)

        self.defender_quick_btn = QPushButton("Escaneo Rápido Defender")
        self.defender_quick_btn.setObjectName("ghostBtn")
        self.defender_quick_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.defender_quick_btn.clicked.connect(self._run_defender_quick)

        self.defender_folder_btn = QPushButton("Escanear Carpeta...")
        self.defender_folder_btn.setObjectName("ghostBtn")
        self.defender_folder_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.defender_folder_btn.clicked.connect(self._run_defender_folder)

        btn_row.addWidget(self.audit_btn)
        btn_row.addWidget(self.defender_quick_btn)
        btn_row.addWidget(self.defender_folder_btn)

        hero_h.addLayout(hero_text_col, 1)
        hero_h.addLayout(btn_row)
        layout.addWidget(hero_card)

        # 2. Tres tarjetas compactas de estado
        stats_row = QHBoxLayout()
        stats_row.setSpacing(10)

        self.defender_val_lbl, card_def = make_stat_card(
            "Windows Defender",
            "Verificando...",
            "statSafe",
            help_title="Estado de Windows Defender",
            help_body=(
                "Muestra si la protección en tiempo real de Windows Defender está activa y "
                "si el motor oficial (MpCmdRun.exe) está disponible para escaneos."
            ),
            help_badge=("Antivirus", "safe"),
        )
        self.audit_val_lbl, card_proc = make_stat_card(
            "Procesos y Arranque",
            "Pendiente",
            "statValue",
            help_title="Procesos y Arranque",
            help_body=(
                "Cantidad de alertas encontradas al revisar procesos en ejecución, "
                "programas al inicio de Windows y el archivo hosts."
            ),
            help_badge=("Auditoría", "info"),
        )
        self.health_val_lbl, card_health = make_stat_card(
            "Estado del Equipo",
            "Sin analizar",
            "statSafe",
            help_title="Estado General de Seguridad",
            help_body="Resume si existen alertas críticas que requieran atención inmediata.",
            help_badge=("Resumen", "info"),
        )

        stats_row.addWidget(card_def, 1)
        stats_row.addWidget(card_proc, 1)
        stats_row.addWidget(card_health, 1)
        layout.addLayout(stats_row)

        # 3. Tabla de hallazgos (5 columnas con botón '?' por fila)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["Elemento", "Área", "Nivel", "Ubicación", "Info"]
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
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(0, 240)
        self.table.setColumnWidth(4, 48)

        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        layout.addWidget(self.table, 1)

        # 4. Barra de acciones inferior
        action_card = QFrame()
        action_card.setObjectName("card")
        a_h = QHBoxLayout(action_card)
        a_h.setContentsMargins(12, 8, 12, 8)
        a_h.setSpacing(8)

        self.selected_lbl = QLabel("Pulsa 'Analizar Sistema' para revisar procesos, inicio y hosts.")
        self.selected_lbl.setObjectName("muted")

        self.selected_help_btn = HelpButton(
            tooltip="Ver detalles y recomendación del hallazgo",
            dynamic_provider=self._get_selected_help_data,
        )
        self.selected_help_btn.setEnabled(False)

        self.open_btn = QPushButton("Abrir ubicación")
        self.open_btn.setObjectName("ghostBtn")
        self.open_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_btn.setEnabled(False)
        self.open_btn.clicked.connect(self._open_selected_location)

        self.kill_btn = QPushButton("Terminar proceso")
        self.kill_btn.setObjectName("ghostBtn")
        self.kill_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.kill_btn.setEnabled(False)
        self.kill_btn.clicked.connect(self._terminate_selected_process)

        self.quarantine_btn = QPushButton("Enviar a Papelera")
        self.quarantine_btn.setObjectName("danger")
        self.quarantine_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.quarantine_btn.setEnabled(False)
        self.quarantine_btn.clicked.connect(self._quarantine_selected_file)

        a_h.addWidget(self.selected_lbl, 1)
        a_h.addWidget(self.selected_help_btn)
        a_h.addWidget(self.open_btn)
        a_h.addWidget(self.kill_btn)
        a_h.addWidget(self.quarantine_btn)
        layout.addWidget(action_card)

        self.status_label = QLabel("Listo para analizar.")
        self.status_label.setObjectName("muted")
        layout.addWidget(self.status_label)

    def refresh_initial_defender_badge(self) -> None:
        """Consulta el estado inicial de Windows Defender en el arranque."""
        status = get_defender_status()
        self._defender_status = status
        self._apply_defender_status_to_ui(status)
        if status.realtime_enabled:
            self.status_changed.emit("Defender OK", "badgeSafe")
        elif status.available:
            self.status_changed.emit("Defender off", "badgeCaution")
        else:
            self.status_changed.emit("Sin Defender", "badgeCaution")

    def _apply_defender_status_to_ui(self, status: DefenderStatus) -> None:
        self.defender_val_lbl.setText(status.summary_badge)
        self.defender_val_lbl.setObjectName("statSafe" if status.realtime_enabled else "statCaution")
        style = self.defender_val_lbl.style()
        if style:
            style.unpolish(self.defender_val_lbl)
            style.polish(self.defender_val_lbl)

        can_scan = bool(status.available and status.mpcmdrun_path)
        if not (self._defender_worker and self._defender_worker.isRunning()):
            self.defender_quick_btn.setEnabled(can_scan)
            self.defender_folder_btn.setEnabled(can_scan)

    def _severity_style(self, sev: ThreatSeverity) -> Tuple[str, QColor]:
        palette = _SEVERITY_COLORS_LIGHT if self._theme == "light" else _SEVERITY_COLORS_DARK
        return palette[sev]

    def apply_theme(self, theme: str) -> None:
        """Actualiza los colores de la tabla cuando cambia el modo Claro/Oscuro."""
        self._theme = "light" if theme == "light" else "dark"
        if self._findings:
            self._populate_table(self._findings)

    def _toggle_audit(self) -> None:
        if self._audit_worker and self._audit_worker.isRunning():
            self._audit_worker.cancel()
            self.audit_btn.setEnabled(False)
            self.audit_btn.setText("Deteniendo...")
            return

        self.audit_btn.setText("Detener")
        self.status_label.setText("Iniciando auditoría de seguridad...")
        self.selected_lbl.setText("Analizando procesos, inicio de Windows y archivo hosts...")

        self._audit_worker = SecurityAuditWorker()
        self._audit_worker.progress.connect(self.status_label.setText)
        self._audit_worker.finished_audit.connect(self._on_audit_finished)
        self._audit_worker.start()

    def _on_audit_finished(
        self,
        defender: DefenderStatus,
        findings: List[SecurityFinding],
        cancelled: bool,
    ) -> None:
        self._defender_status = defender
        self._findings = findings
        self._apply_defender_status_to_ui(defender)

        self.audit_btn.setEnabled(True)
        self.audit_btn.setText("Analizar Sistema")
        self._populate_table(findings)
        self._refresh_summary_cards(cancelled)

    def _refresh_summary_cards(self, cancelled: bool = False) -> None:
        high_cnt = sum(1 for f in self._findings if f.severity == ThreatSeverity.HIGH)
        adv_cnt = sum(1 for f in self._findings if f.severity == ThreatSeverity.ADVISORY)
        total = len(self._findings)

        self.audit_val_lbl.setText("1 alerta" if total == 1 else f"{total} alertas")
        self.audit_val_lbl.setObjectName("statCaution" if total > 0 else "statSafe")

        if high_cnt > 0:
            self.health_val_lbl.setText("1 crítica" if high_cnt == 1 else f"{high_cnt} críticas")
            self.health_val_lbl.setObjectName("statCaution")
            self.hero_title_label.setText(
                "Se detectó 1 alerta prioritaria"
                if high_cnt == 1
                else f"Se detectaron {high_cnt} alertas prioritarias"
            )
            self.status_changed.emit("1 alerta" if high_cnt == 1 else f"{high_cnt} alertas", "badgeDanger")
        elif adv_cnt > 0:
            self.health_val_lbl.setText(f"{adv_cnt} por revisar")
            self.health_val_lbl.setObjectName("statCaution")
            self.hero_title_label.setText(
                "1 elemento por revisar" if adv_cnt == 1 else f"{adv_cnt} elementos por revisar"
            )
            self.status_changed.emit(f"{adv_cnt} revisar", "badgeCaution")
        else:
            self.health_val_lbl.setText("Protegido")
            self.health_val_lbl.setObjectName("statSafe")
            self.hero_title_label.setText("Sin amenazas detectadas")
            self.status_changed.emit("Sin alertas", "badgeSafe")

        for lbl in (self.audit_val_lbl, self.health_val_lbl):
            st = lbl.style()
            if st:
                st.unpolish(lbl)
                st.polish(lbl)

        prefix = "Análisis detenido" if cancelled else "Auditoría lista"
        self.status_label.setText(f"{prefix}: {total} hallazgos registrados.")

    def _populate_table(self, findings: List[SecurityFinding]) -> None:
        self.table.blockSignals(True)
        self.table.setSortingEnabled(False)
        self.table.clearContents()
        self.table.setRowCount(0)
        self.table.setRowCount(len(findings))

        bold = QFont()
        bold.setBold(True)

        for row, f in enumerate(findings):
            title_item = QTableWidgetItem(f.title)
            title_item.setData(_ROLE_FINDING_ID, f.id)
            title_item.setToolTip(f.reason)

            area_item = QTableWidgetItem(f.category)

            badge_text, badge_color = self._severity_style(f.severity)
            level_item = QTableWidgetItem(badge_text)
            level_item.setForeground(badge_color)
            level_item.setFont(bold)

            loc_text = f.path or (f"PID {f.pid}" if f.pid else "Sistema")
            loc_item = QTableWidgetItem(loc_text)
            loc_item.setToolTip(loc_text)

            info_item = QTableWidgetItem("")
            info_item.setFlags(info_item.flags() & ~Qt.ItemFlag.ItemIsSelectable)

            self.table.setItem(row, 0, title_item)
            self.table.setItem(row, 1, area_item)
            self.table.setItem(row, 2, level_item)
            self.table.setItem(row, 3, loc_item)
            self.table.setItem(row, 4, info_item)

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
            q_btn.setToolTip("Ver explicación y recomendación")
            q_btn.clicked.connect(
                lambda _c, finding_id=f.id, anchor=q_btn: self._show_row_help(finding_id, anchor)
            )
            cell_l.addWidget(q_btn)
            self.table.setCellWidget(row, 4, cell_box)

        self.table.setSortingEnabled(True)
        self.table.blockSignals(False)
        self._on_selection_changed()

    def _find_by_id(self, finding_id: str) -> Optional[SecurityFinding]:
        for f in self._findings:
            if f.id == finding_id:
                return f
        return None

    def _get_selected_finding(self) -> Optional[SecurityFinding]:
        selected = self.table.selectedItems()
        if not selected:
            return None
        item = self.table.item(selected[0].row(), 0)
        fid = item.data(_ROLE_FINDING_ID) if item else None
        return self._find_by_id(str(fid)) if fid else None

    def _show_row_help(self, finding_id: str, anchor: QWidget) -> None:
        f = self._find_by_id(finding_id)
        if not f:
            return
        badge_text, _ = self._severity_style(f.severity)
        body = f"Motivo:\n{f.reason}\n\nRecomendación:\n{f.recommendation}"
        action_cb = (lambda p=f.path: self._reveal_path(p)) if f.path and os.path.exists(f.path) else None
        show_help_popover(
            anchor,
            f.title,
            body,
            badge_text=badge_text,
            badge_kind=_severity_badge_kind(f.severity),
            path_text=f.path,
            action_label="Abrir ubicación" if action_cb else None,
            action_callback=action_cb,
        )

    def _get_selected_help_data(self):
        f = self._get_selected_finding()
        if not f:
            return None
        badge_text, _ = self._severity_style(f.severity)
        body = f"Motivo:\n{f.reason}\n\nRecomendación:\n{f.recommendation}"
        action_cb = (lambda p=f.path: self._reveal_path(p)) if f.path and os.path.exists(f.path) else None
        return (
            f.title,
            body,
            badge_text,
            _severity_badge_kind(f.severity),
            f.path,
            "Abrir ubicación" if action_cb else None,
            action_cb,
        )

    def _on_selection_changed(self) -> None:
        f = self._get_selected_finding()
        if not f:
            msg = (
                "Selecciona una fila o pulsa '?' para ver detalles."
                if self._findings
                else "No hay alertas pendientes."
            )
            self.selected_lbl.setText(msg)
            self.selected_help_btn.setEnabled(False)
            self.open_btn.setEnabled(False)
            self.kill_btn.setEnabled(False)
            self.quarantine_btn.setEnabled(False)
            return

        badge_text, _ = self._severity_style(f.severity)
        target_text = f.path or (f"PID {f.pid}" if f.pid else f.category)
        self.selected_lbl.setText(f"[{badge_text}] {f.title} — {target_text}")
        self.selected_help_btn.setEnabled(True)
        self.open_btn.setEnabled(bool(f.path and os.path.exists(f.path)))
        self.kill_btn.setEnabled(bool(f.can_terminate_process and f.pid))
        self.quarantine_btn.setEnabled(bool(f.can_quarantine_to_bin and f.path and os.path.exists(f.path)))

    def _reveal_path(self, path: Optional[str]) -> None:
        if not path:
            return
        res = reveal_in_explorer(path)
        if not res.success:
            QMessageBox.information(self, "Ubicación", res.message)

    def _open_selected_location(self) -> None:
        f = self._get_selected_finding()
        if f and f.path:
            self._reveal_path(f.path)

    def _terminate_selected_process(self) -> None:
        f = self._get_selected_finding()
        if not f or not f.pid or not f.can_terminate_process:
            return
        reply = QMessageBox.warning(
            self,
            "Terminar proceso",
            f"¿Finalizar '{f.title}' (PID {f.pid})?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        ok, msg = terminate_suspicious_process(f.pid)
        if ok:
            self.status_label.setText(msg)
            if not f.can_quarantine_to_bin:
                self._findings = [item for item in self._findings if item.id != f.id]
                self._populate_table(self._findings)
                self._refresh_summary_cards()
        else:
            QMessageBox.warning(self, "No se pudo terminar", msg)

    def _quarantine_selected_file(self) -> None:
        f = self._get_selected_finding()
        if not f or not f.path or not f.can_quarantine_to_bin:
            return
        reply = QMessageBox.warning(
            self,
            "Enviar a Papelera",
            (
                f"¿Enviar este archivo a la Papelera de Reciclaje?\n\n{f.path}\n\n"
                "Si está en ejecución, PCleaner intentará cerrarlo primero."
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        res = quarantine_finding_file(f.path, pid=f.pid)
        if not res.success:
            QMessageBox.warning(self, "No se pudo mover", res.message)
            return

        self._findings = [item for item in self._findings if item.id != f.id]
        self._populate_table(self._findings)
        self._refresh_summary_cards()
        self.status_label.setText(f"Elemento enviado a la Papelera: {f.title}")
        self.recycle_bin_changed.emit()

    def _run_defender_quick(self) -> None:
        self._start_defender_scan(None)

    def _run_defender_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(
            self,
            "Seleccionar carpeta para analizar con Windows Defender",
            os.path.expanduser("~"),
        )
        if folder:
            self._start_defender_scan(folder)

    def _start_defender_scan(self, target_path: Optional[str]) -> None:
        status = self._defender_status or get_defender_status()
        if not status.available or not status.mpcmdrun_path:
            QMessageBox.warning(self, "Windows Defender", status.detail)
            return
        if self._defender_worker and self._defender_worker.isRunning():
            self._defender_worker.cancel()
            return

        self.defender_quick_btn.setEnabled(False)
        self.defender_folder_btn.setEnabled(False)
        self.status_label.setText("Iniciando análisis de Windows Defender...")

        self._defender_worker = DefenderScanWorker(status.mpcmdrun_path, target_path)
        self._defender_worker.progress.connect(self.status_label.setText)
        self._defender_worker.finished_defender_scan.connect(self._on_defender_scan_finished)
        self._defender_worker.start()

    def _on_defender_scan_finished(self, clean: bool, message: str) -> None:
        self.defender_quick_btn.setEnabled(True)
        self.defender_folder_btn.setEnabled(True)
        self.status_label.setText(message.splitlines()[0] if message else "Análisis finalizado.")
        if clean:
            QMessageBox.information(self, "Windows Defender", message)
        else:
            QMessageBox.warning(self, "Windows Defender", message)

    def stop_workers(self) -> None:
        """Detiene de forma segura los hilos activos al cerrar la aplicación."""
        for worker in (self._audit_worker, self._defender_worker):
            if worker and worker.isRunning():
                worker.cancel()
                worker.wait(2000)
