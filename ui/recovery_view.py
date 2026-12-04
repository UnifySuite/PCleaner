"""Vista de Recuperación de Archivos: Papelera de Reciclaje, Respaldos y AutoGuardado.

Sin emojis en la interfaz; usa botones '?' contextuales y respeta el tema claro/oscuro.
"""

from __future__ import annotations

import os
from typing import List, Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.recovery import (
    RecoverableItem,
    RecoveryScanWorker,
    RecoverySource,
    ShadowCopyStatus,
    open_windows_backup_settings,
    recover_item_to_folder,
    restore_item_to_original,
)
from core.safety import format_size
from core.trash import get_recycle_bin_info, reveal_in_explorer
from ui.help_widgets import HelpButton, make_stat_card, repolish_widget, show_help_popover


_ROLE_ITEM_ID = Qt.ItemDataRole.UserRole


class _SizeSortItem(QTableWidgetItem):
    """Permite ordenar numéricamente la columna de tamaño en la tabla de recuperación."""

    def __init__(self, size_bytes: int) -> None:
        super().__init__(format_size(size_bytes))
        self._size_bytes = size_bytes
        self.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

    def __lt__(self, other: QTableWidgetItem) -> bool:
        if isinstance(other, _SizeSortItem):
            return self._size_bytes < other._size_bytes
        return super().__lt__(other)


class FileRecoveryWidget(QWidget):
    """Panel de recuperación de archivos eliminados en Papelera y copias de respaldo."""

    status_changed = pyqtSignal(str, str)  # (badge_text, badge_object_name)
    recycle_bin_changed = pyqtSignal()

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._theme: str = "dark"
        self._active_tab: int = 0  # 0 = Papelera, 1 = Respaldos
        self._recycle_items: List[RecoverableItem] = []
        self._backup_items: List[RecoverableItem] = []
        self._filtered_items: List[RecoverableItem] = []
        self._custom_folder: Optional[str] = None
        self._worker: Optional[RecoveryScanWorker] = None
        self._sub_buttons: List[QPushButton] = []

        self._build_ui()
        self.refresh_initial_badge()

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

        self.hero_title_label = QLabel("Recuperador de Archivos")
        self.hero_title_label.setObjectName("heroTitle")
        hero_help = HelpButton(
            "Recuperador de Archivos",
            (
                "Te ayuda a rescatar archivos perdidos en 2 fuentes seguras:\n\n"
                "1. Papelera de Reciclaje: lee los metadatos reales de todas tus unidades "
                "para buscar por nombre, fecha o tipo y restaurar a su carpeta original en 1 clic.\n"
                "2. Respaldos y AutoGuardado: localiza copias .bak, .old, .orig y autoguardados "
                "de Microsoft Office.\n\n"
                "Nunca sobrescribe archivos existentes: si ya hay uno con el mismo nombre, crea una copia numerada."
            ),
            badge_text="Seguro",
            badge_kind="safe",
            tooltip="¿Cómo funciona la recuperación?",
        )
        title_row.addWidget(self.hero_title_label)
        title_row.addWidget(hero_help)
        title_row.addStretch()

        self.hero_subtitle_label = QLabel(
            "Restaura archivos de la Papelera y localiza copias de respaldo locales."
        )
        self.hero_subtitle_label.setObjectName("heroSubtitle")

        hero_text_col.addLayout(title_row)
        hero_text_col.addWidget(self.hero_subtitle_label)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)

        self.scan_btn = QPushButton("Buscar Archivos")
        self.scan_btn.setObjectName("heroPrimary")
        self.scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_btn.clicked.connect(lambda: self._run_scan(None))

        self.folder_scan_btn = QPushButton("Escanear Carpeta...")
        self.folder_scan_btn.setObjectName("ghostBtn")
        self.folder_scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.folder_scan_btn.clicked.connect(self._scan_custom_folder)

        btn_row.addWidget(self.scan_btn)
        btn_row.addWidget(self.folder_scan_btn)

        hero_h.addLayout(hero_text_col, 1)
        hero_h.addLayout(btn_row)
        layout.addWidget(hero_card)

        # 2. Tres tarjetas compactas de métricas
        stats_row = QHBoxLayout()
        stats_row.setSpacing(10)

        self.rb_count_lbl, card_rb = make_stat_card(
            "En Papelera",
            "0",
            "statSafe",
            help_title="Archivos en Papelera",
            help_body="Cantidad de archivos y carpetas encontrados en la Papelera de todas las unidades listas para restaurar.",
            help_badge=("Papelera", "safe"),
        )
        self.bak_count_lbl, card_bak = make_stat_card(
            "Respaldos / AutoGuardado",
            "0",
            "statValue",
            help_title="Copias de Respaldo",
            help_body="Archivos .bak, .old, .orig y autoguardados de Office detectados en tu usuario o carpeta elegida.",
            help_badge=("Respaldos", "info"),
        )
        self.total_size_lbl, card_sz = make_stat_card(
            "Tamaño Recuperable",
            "0 B",
            "statValue",
            help_title="Tamaño Total Recuperable",
            help_body="Peso combinado de los elementos encontrados en la vista activa.",
            help_badge=("Resumen", "info"),
        )

        stats_row.addWidget(card_rb, 1)
        stats_row.addWidget(card_bak, 1)
        stats_row.addWidget(card_sz, 1)
        layout.addLayout(stats_row)

        # 3. Sub-navegación + filtros
        nav_row = QHBoxLayout()
        nav_row.setSpacing(8)

        for idx, text in enumerate(("Papelera", "Respaldos")):
            pill = QPushButton(text)
            pill.setObjectName("filterPill")
            pill.setCheckable(True)
            pill.setChecked(idx == 0)
            pill.setCursor(Qt.CursorShape.PointingHandCursor)
            pill.clicked.connect(lambda _c, i=idx: self._switch_tab(i))
            self._sub_buttons.append(pill)
            nav_row.addWidget(pill)

        self.search_input = QLineEdit()
        self.search_input.setMinimumWidth(140)
        self.search_input.setPlaceholderText("Buscar archivo o carpeta...")
        self.search_input.textChanged.connect(self._apply_filters)

        self.category_combo = QComboBox()
        self.category_combo.addItem("Todos", "all")
        for cat in ("Documentos", "Imágenes", "Videos", "Audio", "Comprimidos", "Carpetas", "Respaldos", "Otros"):
            self.category_combo.addItem(cat, cat)
        self.category_combo.currentIndexChanged.connect(self._apply_filters)

        self.backup_settings_btn = QPushButton("Copias Windows")
        self.backup_settings_btn.setObjectName("ghostBtn")
        self.backup_settings_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.backup_settings_btn.setToolTip("Abrir Historial de Archivos y Copias de Seguridad de Windows")
        self.backup_settings_btn.clicked.connect(self._open_backup_settings)

        nav_row.addWidget(self.search_input, 1)
        nav_row.addWidget(self.category_combo)
        nav_row.addWidget(self.backup_settings_btn)
        layout.addLayout(nav_row)

        # 4. Tabla de archivos recuperables (6 columnas con '?' por fila)
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["Nombre", "Tipo", "Tamaño", "Fecha", "Ruta Original", "Info"]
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
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(0, 220)
        self.table.setColumnWidth(5, 48)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        layout.addWidget(self.table, 1)

        # 5. Barra de acciones inferior
        action_card = QFrame()
        action_card.setObjectName("card")
        ah = QHBoxLayout(action_card)
        ah.setContentsMargins(12, 8, 12, 8)
        ah.setSpacing(8)

        self.selected_lbl = QLabel("Pulsa 'Buscar Archivos' para explorar elementos recuperables.")
        self.selected_lbl.setObjectName("muted")

        self.selected_help_btn = HelpButton(
            tooltip="Ver detalles del archivo seleccionado",
            dynamic_provider=self._get_selected_help,
        )
        self.selected_help_btn.setEnabled(False)

        self.restore_orig_btn = QPushButton("Restaurar en origen")
        self.restore_orig_btn.setObjectName("success")
        self.restore_orig_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.restore_orig_btn.setEnabled(False)
        self.restore_orig_btn.clicked.connect(self._restore_selected_to_original)

        self.recover_copy_btn = QPushButton("Guardar copia en...")
        self.recover_copy_btn.setObjectName("primary")
        self.recover_copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.recover_copy_btn.setEnabled(False)
        self.recover_copy_btn.clicked.connect(self._recover_selected_to_folder)

        ah.addWidget(self.selected_lbl, 1)
        ah.addWidget(self.selected_help_btn)
        ah.addWidget(self.restore_orig_btn)
        ah.addWidget(self.recover_copy_btn)
        layout.addWidget(action_card)

        self.status_label = QLabel("Listo para buscar archivos eliminados o respaldos.")
        self.status_label.setObjectName("muted")
        layout.addWidget(self.status_label)

    def refresh_initial_badge(self) -> None:
        """Actualiza el badge inicial del Hub con el conteo rápido de la Papelera."""
        size_b, count = get_recycle_bin_info()
        if count > 0:
            self.rb_count_lbl.setText(str(count))
            self.total_size_lbl.setText(format_size(size_b))
            label = "1 en Papelera" if count == 1 else f"{count} en Papelera"
            self.status_changed.emit(label, "badgeSafe")
        else:
            self.status_changed.emit("Listo", "hubCatBadge")

    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"

    def _switch_tab(self, index: int) -> None:
        self._active_tab = index
        for i, btn in enumerate(self._sub_buttons):
            btn.setChecked(i == index)
        self._apply_filters()

    def _scan_custom_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(
            self,
            "Seleccionar carpeta para buscar copias de respaldo",
            os.path.expanduser("~"),
        )
        if folder:
            self._switch_tab(1)
            self._run_scan(folder)

    def _run_scan(self, custom_folder: Optional[str]) -> None:
        if self._worker and self._worker.isRunning():
            return
        self._custom_folder = custom_folder
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText("Buscando...")
        self.folder_scan_btn.setEnabled(False)
        self.status_label.setText(
            f"Buscando respaldos en {custom_folder}..." if custom_folder else "Escaneando Papelera y copias de respaldo..."
        )

        self._worker = RecoveryScanWorker(custom_folder=custom_folder)
        self._worker.finished_recovery_scan.connect(self._on_scan_finished)
        self._worker.start()

    def _on_scan_finished(
        self,
        recycle_items: List[RecoverableItem],
        backup_items: List[RecoverableItem],
        shadow_status: ShadowCopyStatus,
    ) -> None:
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("Buscar Archivos")
        self.folder_scan_btn.setEnabled(True)

        self._recycle_items = recycle_items
        self._backup_items = backup_items
        self._update_metrics()
        self._apply_filters()

        total_found = len(recycle_items) + len(backup_items)
        self.status_label.setText(
            f"Listo: {len(recycle_items)} en Papelera, {len(backup_items)} respaldos · {shadow_status.summary}."
        )
        if len(recycle_items) > 0:
            lbl = "1 en Papelera" if len(recycle_items) == 1 else f"{len(recycle_items)} en Papelera"
            self.status_changed.emit(lbl, "badgeSafe")
        elif total_found > 0:
            self.status_changed.emit(f"{len(backup_items)} respaldos", "badgeSafe")
        else:
            self.status_changed.emit("Sin elementos", "hubCatBadge")

    def _update_metrics(self) -> None:
        self.rb_count_lbl.setText(str(len(self._recycle_items)))
        self.bak_count_lbl.setText(str(len(self._backup_items)))
        active_list = self._recycle_items if self._active_tab == 0 else self._backup_items
        total_sz = sum(i.size_bytes for i in active_list)
        self.total_size_lbl.setText(format_size(total_sz))

        if len(self._recycle_items) > 0:
            n = len(self._recycle_items)
            self.hero_title_label.setText(
                "1 elemento recuperable en Papelera"
                if n == 1
                else f"{n} elementos recuperables en Papelera"
            )
        elif len(self._backup_items) > 0:
            self.hero_title_label.setText(f"{len(self._backup_items)} copias de respaldo detectadas")
        else:
            self.hero_title_label.setText("Recuperador de Archivos")

        repolish_widget(self.rb_count_lbl)

    def _apply_filters(self) -> None:
        source_list = self._recycle_items if self._active_tab == 0 else self._backup_items
        query = self.search_input.text().strip().lower()
        cat_val = self.category_combo.currentData()

        filtered: List[RecoverableItem] = []
        for item in source_list:
            if cat_val != "all" and item.category != cat_val:
                continue
            if query:
                hay = f"{item.name} {item.original_path} {item.category}".lower()
                if query not in hay:
                    continue
            filtered.append(item)

        self._filtered_items = filtered
        self.total_size_lbl.setText(format_size(sum(i.size_bytes for i in filtered)))
        self._populate_table(filtered)

    def _populate_table(self, items: List[RecoverableItem]) -> None:
        self.table.blockSignals(True)
        self.table.setSortingEnabled(False)
        self.table.clearContents()
        self.table.setRowCount(0)
        self.table.setRowCount(len(items))

        for row, item in enumerate(items):
            name_item = QTableWidgetItem(item.name)
            name_item.setData(_ROLE_ITEM_ID, item.id)
            name_item.setToolTip(item.original_path)

            cat_item = QTableWidgetItem(item.category)
            size_item = _SizeSortItem(item.size_bytes)
            date_item = QTableWidgetItem(item.date_label)
            orig_item = QTableWidgetItem(item.original_path)
            orig_item.setToolTip(item.original_path)

            info_item = QTableWidgetItem("")
            info_item.setFlags(info_item.flags() & ~Qt.ItemFlag.ItemIsSelectable)

            self.table.setItem(row, 0, name_item)
            self.table.setItem(row, 1, cat_item)
            self.table.setItem(row, 2, size_item)
            self.table.setItem(row, 3, date_item)
            self.table.setItem(row, 4, orig_item)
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
            q_btn.setToolTip("Ver detalles del elemento")
            q_btn.clicked.connect(
                lambda _c, rec_item=item, anchor=q_btn: self._show_item_help(rec_item, anchor)
            )
            cell_l.addWidget(q_btn)
            self.table.setCellWidget(row, 5, cell_box)

        self.table.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self.table.setSortingEnabled(True)
        self.table.blockSignals(False)
        self._on_selection_changed()

    def _get_selected_item(self) -> Optional[RecoverableItem]:
        selected = self.table.selectedItems()
        if not selected:
            return None
        name_item = self.table.item(selected[0].row(), 0)
        item_id = name_item.data(_ROLE_ITEM_ID) if name_item else None
        if not item_id:
            return None
        for item in self._filtered_items:
            if item.id == item_id:
                return item
        return None

    def _show_item_help(self, item: RecoverableItem, anchor: QWidget) -> None:
        src_lbl = "Papelera de Reciclaje" if item.source == RecoverySource.RECYCLE_BIN else "Copia de Respaldo"
        kind_lbl = "Carpeta" if item.is_dir else "Archivo"
        body = (
            f"Origen: {src_lbl}\n"
            f"Tipo: {kind_lbl} ({item.category})\n"
            f"Tamaño: {format_size(item.size_bytes)}\n"
            f"Fecha: {item.date_label}\n\n"
            + (
                "Puedes restaurarlo a su ruta original o guardar una copia en otra carpeta sin sobrescribir nada."
                if item.can_restore_original
                else "Puedes guardar una copia limpia en la carpeta que elijas sin modificar este respaldo."
            )
        )
        parent_dir = os.path.dirname(item.original_path)
        action_cb = (
            (lambda p=item.data_path: self._reveal_path(p))
            if item.source == RecoverySource.BACKUP and os.path.exists(item.data_path)
            else ((lambda p=parent_dir: self._reveal_path(p)) if os.path.isdir(parent_dir) else None)
        )
        show_help_popover(
            anchor,
            item.name,
            body,
            badge_text=item.category,
            badge_kind="safe" if item.can_restore_original else "info",
            path_text=item.original_path,
            action_label="Abrir carpeta" if action_cb else None,
            action_callback=action_cb,
        )

    def _get_selected_help(self):
        item = self._get_selected_item()
        if not item:
            return None
        src_lbl = "Papelera de Reciclaje" if item.source == RecoverySource.RECYCLE_BIN else "Copia de Respaldo"
        body = (
            f"Origen: {src_lbl}\n"
            f"Tipo: {item.category}\n"
            f"Tamaño: {format_size(item.size_bytes)}\n"
            f"Fecha: {item.date_label}"
        )
        return (
            item.name,
            body,
            item.category,
            "safe" if item.can_restore_original else "info",
            item.original_path,
            None,
            None,
        )

    def _on_selection_changed(self) -> None:
        item = self._get_selected_item()
        if not item:
            msg = (
                "Selecciona una fila o pulsa '?' para ver detalles."
                if self._filtered_items
                else "No hay elementos en esta vista."
            )
            self.selected_lbl.setText(msg)
            self.selected_help_btn.setEnabled(False)
            self.restore_orig_btn.setEnabled(False)
            self.recover_copy_btn.setEnabled(False)
            return

        self.selected_lbl.setText(f"{item.name} ({format_size(item.size_bytes)}) — {item.original_path}")
        self.selected_help_btn.setEnabled(True)
        self.restore_orig_btn.setEnabled(item.can_restore_original)
        self.recover_copy_btn.setEnabled(True)

    def _restore_selected_to_original(self) -> None:
        item = self._get_selected_item()
        if not item or not item.can_restore_original:
            return
        reply = QMessageBox.question(
            self,
            "Restaurar archivo",
            (
                f"¿Restaurar '{item.name}' ({format_size(item.size_bytes)}) a su ubicación original?\n\n"
                f"{item.original_path}"
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        res = restore_item_to_original(item)
        if not res.success:
            QMessageBox.warning(self, "No se pudo restaurar", res.message)
            return

        self._recycle_items = [i for i in self._recycle_items if i.id != item.id]
        self._update_metrics()
        self._apply_filters()
        self.status_label.setText(f"Restaurado: {item.name}")
        self.recycle_bin_changed.emit()
        QMessageBox.information(self, "Archivo restaurado", res.message)

    def _recover_selected_to_folder(self) -> None:
        item = self._get_selected_item()
        if not item:
            return
        dest_folder = QFileDialog.getExistingDirectory(
            self,
            "Elegir carpeta de destino para recuperar la copia",
            os.path.expanduser("~"),
        )
        if not dest_folder:
            return

        res = recover_item_to_folder(item, dest_folder)
        if not res.success:
            QMessageBox.warning(self, "No se pudo recuperar", res.message)
            return

        self.status_label.setText(f"Copia recuperada: {res.restored_path}")
        QMessageBox.information(self, "Recuperación completada", res.message)

    def _open_backup_settings(self) -> None:
        ok, msg = open_windows_backup_settings()
        if not ok:
            QMessageBox.information(self, "Copias de Seguridad", msg)

    def _reveal_path(self, path: str) -> None:
        res = reveal_in_explorer(path)
        if not res.success:
            QMessageBox.information(self, "Ubicación", res.message)

    def stop_workers(self) -> None:
        if self._worker and self._worker.isRunning():
            self._worker.wait(2000)
