"""Vista de Privacidad y Rastros: limpieza de actividad local y permisos de Windows.

Sin emojis en la interfaz; usa botones '?' contextuales y soporta modo claro/oscuro.
"""

from __future__ import annotations

import os
from typing import Dict, List, Optional, Set

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from core.privacy import (
    PrivacyCleanWorker,
    PrivacyScanWorker,
    PrivacySettingItem,
    PrivacyTraceTarget,
    get_privacy_settings,
    open_windows_privacy_uri,
    set_hkcu_privacy_private,
)
from core.safety import format_size
from core.trash import reveal_in_explorer
from ui.help_widgets import HelpButton, make_stat_card, repolish_widget


class PrivacyProtectionWidget(QWidget):
    """Panel de limpieza de rastros de actividad y ajuste de permisos de Windows."""

    status_changed = pyqtSignal(str, str)
    recycle_bin_changed = pyqtSignal()

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._theme: str = "dark"
        self._traces: List[PrivacyTraceTarget] = []
        self._settings: List[PrivacySettingItem] = []
        self._checked_trace_ids: Set[str] = set()
        self._scan_worker: Optional[PrivacyScanWorker] = None
        self._clean_worker: Optional[PrivacyCleanWorker] = None

        self._sub_buttons: List[QPushButton] = []
        self._build_ui()
        self.refresh_settings_cards()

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

        self.hero_title_label = QLabel("Privacidad y Rastros")
        self.hero_title_label.setObjectName("heroTitle")
        hero_help = HelpButton(
            "Privacidad y Rastros de Actividad",
            (
                "Permite eliminar historiales locales que Windows guarda automáticamente "
                "(recientes, miniaturas, reportes WER, caché DNS) sin tocar tus documentos.\n\n"
                "También muestra el estado de permisos sensibles (telemetría, cámara, micrófono y ubicación)."
            ),
            badge_text="Privacidad",
            badge_kind="safe",
            tooltip="¿Qué hace esta herramienta?",
        )
        title_row.addWidget(self.hero_title_label)
        title_row.addWidget(hero_help)
        title_row.addStretch()

        self.hero_subtitle_label = QLabel("Elimina rastros locales y ajusta permisos de Windows.")
        self.hero_subtitle_label.setObjectName("heroSubtitle")

        hero_text_col.addLayout(title_row)
        hero_text_col.addWidget(self.hero_subtitle_label)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)

        self.scan_btn = QPushButton("Analizar")
        self.scan_btn.setObjectName("heroPrimary")
        self.scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_btn.clicked.connect(self._run_scan)

        self.clean_btn = QPushButton("Limpiar")
        self.clean_btn.setObjectName("heroClean")
        self.clean_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clean_btn.setEnabled(False)
        self.clean_btn.clicked.connect(self._run_clean)

        btn_row.addWidget(self.scan_btn)
        btn_row.addWidget(self.clean_btn)

        hero_h.addLayout(hero_text_col, 1)
        hero_h.addLayout(btn_row)
        layout.addWidget(hero_card)

        # 2. Tarjetas de resumen
        stats_row = QHBoxLayout()
        stats_row.setSpacing(10)

        self.traces_count_lbl, card_traces = make_stat_card(
            "Rastros detectados",
            "0",
            "statValue",
            help_title="Rastros de Actividad",
            help_body="Cantidad de categorías con archivos de historial o cachés locales detectados.",
            help_badge=("Rastros", "info"),
        )
        self.traces_size_lbl, card_size = make_stat_card(
            "Espacio en rastros",
            "0 B",
            "statSafe",
            help_title="Espacio Recuperable",
            help_body="Tamaño aproximado de los rastros locales que pasarán a la Papelera al limpiar.",
            help_badge=("Seguro", "safe"),
        )
        self.settings_score_lbl, card_perm = make_stat_card(
            "Permisos privados",
            "0 / 5",
            "statSafe",
            help_title="Permisos de Privacidad",
            help_body="Indica cuántos de los 5 permisos revisados están restringidos para mayor privacidad.",
            help_badge=("Windows", "info"),
        )

        stats_row.addWidget(card_traces, 1)
        stats_row.addWidget(card_size, 1)
        stats_row.addWidget(card_perm, 1)
        layout.addLayout(stats_row)

        # 3. Sub-navegación + botones rápidos
        nav_row = QHBoxLayout()
        nav_row.setSpacing(8)

        for idx, text in enumerate(("Rastros de Actividad", "Permisos de Windows")):
            pill = QPushButton(text)
            pill.setObjectName("filterPill")
            pill.setCheckable(True)
            pill.setChecked(idx == 0)
            pill.setCursor(Qt.CursorShape.PointingHandCursor)
            pill.clicked.connect(lambda _c, i=idx: self._switch_subview(i))
            self._sub_buttons.append(pill)
            nav_row.addWidget(pill)

        nav_row.addStretch()

        self.clipboard_btn = QPushButton("Vaciar portapapeles")
        self.clipboard_btn.setObjectName("ghostBtn")
        self.clipboard_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clipboard_btn.clicked.connect(self._clear_clipboard)

        self.select_safe_btn = QPushButton("Solo seguros")
        self.select_safe_btn.setObjectName("ghostBtn")
        self.select_safe_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.select_safe_btn.setEnabled(False)
        self.select_safe_btn.clicked.connect(self._select_safe_only)

        self.unselect_btn = QPushButton("Ninguno")
        self.unselect_btn.setObjectName("ghostBtn")
        self.unselect_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.unselect_btn.setEnabled(False)
        self.unselect_btn.clicked.connect(self._unselect_all)

        nav_row.addWidget(self.clipboard_btn)
        nav_row.addWidget(self.select_safe_btn)
        nav_row.addWidget(self.unselect_btn)
        layout.addLayout(nav_row)

        # 4. Contenedor de sub-vistas
        self.sub_stack = QStackedWidget()

        self.traces_scroll = QScrollArea()
        self.traces_scroll.setWidgetResizable(True)
        self.traces_host = QWidget()
        self.traces_host.setObjectName("transparentHost")
        self.traces_vbox = QVBoxLayout(self.traces_host)
        self.traces_vbox.setContentsMargins(0, 2, 0, 2)
        self.traces_vbox.setSpacing(6)
        self.traces_scroll.setWidget(self.traces_host)

        self.settings_scroll = QScrollArea()
        self.settings_scroll.setWidgetResizable(True)
        self.settings_host = QWidget()
        self.settings_host.setObjectName("transparentHost")
        self.settings_vbox = QVBoxLayout(self.settings_host)
        self.settings_vbox.setContentsMargins(0, 2, 0, 2)
        self.settings_vbox.setSpacing(6)
        self.settings_scroll.setWidget(self.settings_host)

        self.sub_stack.addWidget(self.traces_scroll)
        self.sub_stack.addWidget(self.settings_scroll)
        layout.addWidget(self.sub_stack, 1)

        self.status_label = QLabel("Pulsa 'Analizar' para buscar rastros locales.")
        self.status_label.setObjectName("muted")
        layout.addWidget(self.status_label)

        self._render_empty_traces_placeholder()

    def _switch_subview(self, index: int) -> None:
        self.sub_stack.setCurrentIndex(index)
        for i, btn in enumerate(self._sub_buttons):
            btn.setChecked(i == index)
        is_traces = index == 0
        self.clipboard_btn.setVisible(is_traces)
        self.select_safe_btn.setVisible(is_traces)
        self.unselect_btn.setVisible(is_traces)

    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"

    def _clear_layout(self, vbox: QVBoxLayout) -> None:
        while vbox.count():
            item = vbox.takeAt(0)
            if item is None:
                continue
            widget = item.widget()
            if widget is not None:
                widget.hide()
                widget.setParent(None)
                widget.deleteLater()

    def _render_empty_traces_placeholder(self) -> None:
        self._clear_layout(self.traces_vbox)
        placeholder = QLabel("Pulsa 'Analizar' para detectar archivos recientes, cachés y registros.")
        placeholder.setObjectName("muted")
        placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.traces_vbox.addStretch()
        self.traces_vbox.addWidget(placeholder)
        self.traces_vbox.addStretch()

    def _run_scan(self) -> None:
        if self._scan_worker and self._scan_worker.isRunning():
            return
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText("Analizando...")
        self.status_label.setText("Escaneando rastros de actividad y permisos de Windows...")

        self._scan_worker = PrivacyScanWorker()
        self._scan_worker.finished_privacy_scan.connect(self._on_scan_finished)
        self._scan_worker.start()

    def _on_scan_finished(
        self,
        traces: List[PrivacyTraceTarget],
        settings: List[PrivacySettingItem],
    ) -> None:
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("Analizar")

        self._traces = traces
        self._settings = settings
        self._checked_trace_ids = {t.id for t in traces if t.is_safe_default}

        self._render_trace_cards()
        self._render_settings_cards()
        self._update_summary()
        self.status_label.setText(f"Listo: {len(traces)} categorías de rastros detectadas.")

    def _render_trace_cards(self) -> None:
        self._clear_layout(self.traces_vbox)
        if not self._traces:
            empty = QLabel("No se encontraron rastros pendientes por limpiar.")
            empty.setObjectName("muted")
            empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.traces_vbox.addStretch()
            self.traces_vbox.addWidget(empty)
            self.traces_vbox.addStretch()
            return

        for t in self._traces:
            card = QFrame()
            card.setObjectName("groupCard")
            h = QHBoxLayout(card)
            h.setContentsMargins(14, 10, 14, 10)
            h.setSpacing(10)

            chk = QCheckBox()
            chk.setChecked(t.id in self._checked_trace_ids)
            chk.clicked.connect(lambda checked, tid=t.id: self._on_trace_toggled(tid, checked))

            t_lbl = QLabel(t.title)
            t_lbl.setObjectName("groupTitle")

            badge_lbl = QLabel("Seguro" if t.is_safe_default else "Opcional")
            badge_lbl.setObjectName("badgeSafe" if t.is_safe_default else "badgeCaution")

            help_btn = HelpButton(
                t.title,
                f"Qué es:\n{t.what_is_it}\n\nEfecto:\n{t.impact}",
                badge_text="Seguro" if t.is_safe_default else "Opcional",
                badge_kind="safe" if t.is_safe_default else "caution",
                tooltip=f"¿Qué es '{t.title}'?",
            )

            count_lbl = QLabel("Sistema" if t.virtual_action else f"{t.item_count:,} el.")
            count_lbl.setObjectName("muted")

            size_lbl = QLabel("Acción" if t.virtual_action else format_size(t.size_bytes))
            size_lbl.setObjectName("groupSize")

            open_btn = QPushButton("Abrir")
            open_btn.setObjectName("ghostBtn")
            open_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            can_open = bool(not t.virtual_action and os.path.exists(t.path))
            open_btn.setEnabled(can_open)
            if can_open:
                open_btn.clicked.connect(lambda _c, p=t.path: self._reveal_path(p))

            h.addWidget(chk)
            h.addWidget(t_lbl)
            h.addWidget(badge_lbl)
            h.addWidget(help_btn)
            h.addStretch()
            h.addWidget(count_lbl)
            h.addSpacing(4)
            h.addWidget(size_lbl)
            h.addSpacing(4)
            h.addWidget(open_btn)

            self.traces_vbox.addWidget(card)

        self.traces_vbox.addStretch()

    def refresh_settings_cards(self) -> None:
        """Carga y dibuja las tarjetas de permisos de Windows."""
        self._settings = get_privacy_settings()
        self._render_settings_cards()
        self._update_settings_score_only()

    def _update_settings_score_only(self) -> None:
        total = max(1, len(self._settings))
        private_cnt = sum(1 for s in self._settings if s.is_private)
        self.settings_score_lbl.setText(f"{private_cnt} / {total}")
        self.settings_score_lbl.setObjectName("statSafe" if private_cnt >= 2 else "statCaution")
        repolish_widget(self.settings_score_lbl)

    def _render_settings_cards(self) -> None:
        self._clear_layout(self.settings_vbox)
        for item in self._settings:
            card = QFrame()
            card.setObjectName("groupCard")
            h = QHBoxLayout(card)
            h.setContentsMargins(14, 10, 14, 10)
            h.setSpacing(10)

            t_lbl = QLabel(item.title)
            t_lbl.setObjectName("groupTitle")

            badge_lbl = QLabel(item.status_label)
            badge_lbl.setObjectName("badgeSafe" if item.is_private else "badgeCaution")

            help_btn = HelpButton(
                item.title,
                item.help_body,
                badge_text=item.status_label,
                badge_kind="safe" if item.is_private else "caution",
                tooltip="Ver detalle del permiso",
            )

            h.addWidget(t_lbl)
            h.addWidget(badge_lbl)
            h.addWidget(help_btn)
            h.addStretch()

            if item.can_toggle_directly:
                btn_text = "Restaurar" if item.is_private else "Proteger"
                action_btn = QPushButton(btn_text)
                action_btn.setObjectName("ghostBtn" if item.is_private else "primary")
                action_btn.setCursor(Qt.CursorShape.PointingHandCursor)
                action_btn.clicked.connect(
                    lambda _c, k=item.key, make_priv=not item.is_private: self._toggle_hkcu_setting(k, make_priv)
                )
            else:
                action_btn = QPushButton("Configurar en Windows")
                action_btn.setObjectName("ghostBtn")
                action_btn.setCursor(Qt.CursorShape.PointingHandCursor)
                action_btn.clicked.connect(
                    lambda _c, uri=item.settings_uri: self._open_windows_uri(uri)
                )

            h.addWidget(action_btn)
            self.settings_vbox.addWidget(card)

        self.settings_vbox.addStretch()

    def _toggle_hkcu_setting(self, key: str, make_private: bool) -> None:
        ok, msg = set_hkcu_privacy_private(key, make_private=make_private)
        self.status_label.setText(msg)
        if not ok:
            QMessageBox.warning(self, "Privacidad", msg)
        self.refresh_settings_cards()

    def _open_windows_uri(self, uri: str) -> None:
        ok, msg = open_windows_privacy_uri(uri)
        if not ok:
            QMessageBox.information(self, "Configuración de Windows", msg)

    def _reveal_path(self, path: str) -> None:
        res = reveal_in_explorer(path)
        if not res.success:
            QMessageBox.information(self, "Ubicación", res.message)

    def _on_trace_toggled(self, trace_id: str, checked: bool) -> None:
        if checked:
            self._checked_trace_ids.add(trace_id)
        else:
            self._checked_trace_ids.discard(trace_id)
        self._update_clean_button()

    def _select_safe_only(self) -> None:
        self._checked_trace_ids = {t.id for t in self._traces if t.is_safe_default}
        self._render_trace_cards()
        self._update_clean_button()

    def _unselect_all(self) -> None:
        self._checked_trace_ids.clear()
        self._render_trace_cards()
        self._update_clean_button()

    def _update_summary(self) -> None:
        total_sz = sum(t.size_bytes for t in self._traces)
        self.traces_count_lbl.setText(str(len(self._traces)))
        self.traces_size_lbl.setText(format_size(total_sz))
        self._update_settings_score_only()

        has_traces = len(self._traces) > 0
        self.select_safe_btn.setEnabled(has_traces)
        self.unselect_btn.setEnabled(has_traces)
        self._update_clean_button()

        if total_sz > 0:
            self.status_changed.emit(format_size(total_sz), "badgeCaution")
        else:
            self.status_changed.emit("Limpio", "badgeSafe")

    def _update_clean_button(self) -> None:
        selected = [t for t in self._traces if t.id in self._checked_trace_ids]
        if selected:
            sz = sum(t.size_bytes for t in selected)
            label = f"Limpiar {format_size(sz)} ({len(selected)})" if sz > 0 else f"Limpiar ({len(selected)})"
            self.clean_btn.setEnabled(True)
            self.clean_btn.setText(label)
        else:
            self.clean_btn.setEnabled(False)
            self.clean_btn.setText("Limpiar")

    def _clear_clipboard(self) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.clear()
            self.status_label.setText("Portapapeles de Windows vaciado.")

    def _run_clean(self) -> None:
        selected = [t for t in self._traces if t.id in self._checked_trace_ids]
        if not selected:
            return
        sz = sum(t.size_bytes for t in selected)
        reply = QMessageBox.question(
            self,
            "Limpiar rastros",
            (
                f"Se limpiarán {len(selected)} categorías de rastros ({format_size(sz)}).\n\n"
                "Los archivos eliminados se enviarán a la Papelera de Reciclaje."
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        self.scan_btn.setEnabled(False)
        self.clean_btn.setEnabled(False)
        self.status_label.setText("Limpiando rastros seleccionados...")

        self._clean_worker = PrivacyCleanWorker(selected)
        self._clean_worker.finished_privacy_clean.connect(self._on_clean_finished)
        self._clean_worker.start()

    def _on_clean_finished(self, cleaned: int, freed: int, skipped: int) -> None:
        self.scan_btn.setEnabled(True)
        self._traces = [t for t in self._traces if t.id not in self._checked_trace_ids]
        self._checked_trace_ids.clear()
        self._render_trace_cards()
        self._update_summary()

        extra = f" ({skipped} en uso omitidos)" if skipped > 0 else ""
        self.status_label.setText(
            f"Limpieza completada: {cleaned} categorías, {format_size(freed)} enviados a la Papelera{extra}."
        )
        self.recycle_bin_changed.emit()

    def stop_workers(self) -> None:
        """Espera de forma segura si hay tareas activas al cerrar la ventana."""
        for worker in (self._scan_worker, self._clean_worker):
            if worker and worker.isRunning():
                worker.wait(2000)
