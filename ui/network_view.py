"""Vista de Seguridad y Aseguramiento de Red para PCleaner.

Sin emojis en la interfaz; usa botones '?' contextuales y respeta el tema claro/oscuro.
"""

from __future__ import annotations

import os
from typing import Dict, List, Optional, Tuple

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.network import (
    ActiveConnectionItem,
    DNS_PRESETS,
    LanDeviceItem,
    NetworkCheckItem,
    NetworkRisk,
    NetworkScanWorker,
    NetworkSnapshot,
    apply_dns_preset,
    flush_dns_cache,
    get_firewall_profiles_status,
    open_windows_network_tool,
)
from core.security import terminate_suspicious_process
from core.trash import reveal_in_explorer
from ui.help_widgets import HelpButton, make_stat_card, repolish_widget, show_help_popover


_ROLE_CONN_IDX = Qt.ItemDataRole.UserRole

_RISK_COLORS_DARK: Dict[NetworkRisk, Tuple[str, QColor]] = {
    NetworkRisk.HIGH: ("Alto Riesgo", QColor("#F87171")),
    NetworkRisk.ADVISORY: ("Revisar", QColor("#FBBF24")),
    NetworkRisk.SAFE: ("Seguro", QColor("#34D399")),
}

_RISK_COLORS_LIGHT: Dict[NetworkRisk, Tuple[str, QColor]] = {
    NetworkRisk.HIGH: ("Alto Riesgo", QColor("#DC2626")),
    NetworkRisk.ADVISORY: ("Revisar", QColor("#B45309")),
    NetworkRisk.SAFE: ("Seguro", QColor("#059669")),
}


def _risk_badge_kind(risk: NetworkRisk) -> str:
    if risk == NetworkRisk.HIGH:
        return "danger"
    if risk == NetworkRisk.ADVISORY:
        return "caution"
    return "safe"


def _risk_badge_obj(risk: NetworkRisk) -> str:
    if risk == NetworkRisk.HIGH:
        return "badgeDanger"
    if risk == NetworkRisk.ADVISORY:
        return "badgeCaution"
    return "badgeSafe"


class NetworkSecurityWidget(QWidget):
    """Panel de aseguramiento de red, monitor de conexiones/puertos y dispositivos LAN."""

    status_changed = pyqtSignal(str, str)  # (badge_text, badge_object_name)

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._theme: str = "dark"
        self._snapshot: Optional[NetworkSnapshot] = None
        self._filtered_conns: List[ActiveConnectionItem] = []
        self._worker: Optional[NetworkScanWorker] = None
        self._sub_buttons: List[QPushButton] = []

        self._build_ui()
        self.refresh_initial_firewall_badge()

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

        self.hero_title_label = QLabel("Seguridad de Red")
        self.hero_title_label.setObjectName("heroTitle")
        hero_help = HelpButton(
            "Seguridad y Aseguramiento de Red",
            (
                "Audita la protección de red de tu equipo en 3 áreas:\n\n"
                "1. Aseguramiento: verifica Firewall de Windows, SMBv1, Escritorio Remoto, Proxy y DNS.\n"
                "2. Conexiones y Puertos: muestra qué apps se conectan a Internet o abren puertos.\n"
                "3. Red Local (LAN): lista los dispositivos visibles en tu misma red (ARP)."
            ),
            badge_text="Red",
            badge_kind="safe",
            tooltip="¿Qué analiza Seguridad de Red?",
        )
        title_row.addWidget(self.hero_title_label)
        title_row.addWidget(hero_help)
        title_row.addStretch()

        self.hero_subtitle_label = QLabel(
            "Revisa firewall, DNS seguros, puertos abiertos y dispositivos en tu red."
        )
        self.hero_subtitle_label.setObjectName("heroSubtitle")

        hero_text_col.addLayout(title_row)
        hero_text_col.addWidget(self.hero_subtitle_label)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)

        self.scan_btn = QPushButton("Analizar Red")
        self.scan_btn.setObjectName("heroPrimary")
        self.scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_btn.clicked.connect(self._run_scan)

        self.flush_dns_btn = QPushButton("Limpiar Caché DNS")
        self.flush_dns_btn.setObjectName("ghostBtn")
        self.flush_dns_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.flush_dns_btn.clicked.connect(self._flush_dns)

        btn_row.addWidget(self.scan_btn)
        btn_row.addWidget(self.flush_dns_btn)

        hero_h.addLayout(hero_text_col, 1)
        hero_h.addLayout(btn_row)
        layout.addWidget(hero_card)

        # 2. Tres tarjetas compactas de estado
        stats_row = QHBoxLayout()
        stats_row.setSpacing(10)

        self.fw_val_lbl, card_fw = make_stat_card(
            "Firewall de Windows",
            "Verificando...",
            "statSafe",
            help_title="Firewall de Windows",
            help_body="Indica cuántos perfiles del Firewall (Dominio, Privado y Público) están activos.",
            help_badge=("Protección", "safe"),
        )
        self.dns_val_lbl, card_dns = make_stat_card(
            "Servidor DNS",
            "Pendiente",
            "statValue",
            help_title="Servidores DNS",
            help_body=(
                "Muestra el proveedor DNS de tu interfaz activa. Los DNS seguros como Cloudflare (1.1.1.1) "
                "o Quad9 (9.9.9.9) mejoran la privacidad y filtran dominios maliciosos."
            ),
            help_badge=("DNS", "info"),
        )
        self.conns_val_lbl, card_conns = make_stat_card(
            "Conexiones y Puertos",
            "Pendiente",
            "statValue",
            help_title="Conexiones Activas",
            help_body="Total de sockets activos/escuchando y si existe alguna alerta de seguridad.",
            help_badge=("Monitor", "info"),
        )

        stats_row.addWidget(card_fw, 1)
        stats_row.addWidget(card_dns, 1)
        stats_row.addWidget(card_conns, 1)
        layout.addLayout(stats_row)

        # 3. Sub-navegación por pestañas pill
        nav_row = QHBoxLayout()
        nav_row.setSpacing(8)
        for idx, label in enumerate(("Aseguramiento", "Conexiones y Puertos", "Red Local (LAN)")):
            pill = QPushButton(label)
            pill.setObjectName("filterPill")
            pill.setCheckable(True)
            pill.setChecked(idx == 0)
            pill.setCursor(Qt.CursorShape.PointingHandCursor)
            pill.clicked.connect(lambda _c, i=idx: self._switch_subview(i))
            self._sub_buttons.append(pill)
            nav_row.addWidget(pill)

        nav_row.addStretch()
        self.iface_info_lbl = QLabel("")
        self.iface_info_lbl.setObjectName("muted")
        nav_row.addWidget(self.iface_info_lbl)
        layout.addLayout(nav_row)

        # 4. Contenedor apilado de las 3 sub-vistas
        self.sub_stack = QStackedWidget()
        self.sub_stack.addWidget(self._build_hardening_subview())
        self.sub_stack.addWidget(self._build_connections_subview())
        self.sub_stack.addWidget(self._build_lan_subview())
        layout.addWidget(self.sub_stack, 1)

        self.status_label = QLabel("Pulsa 'Analizar Red' para revisar el aseguramiento y las conexiones.")
        self.status_label.setObjectName("muted")
        layout.addWidget(self.status_label)

    def _build_hardening_subview(self) -> QWidget:
        page = QWidget()
        page.setObjectName("transparentHost")
        v = QVBoxLayout(page)
        v.setContentsMargins(0, 2, 0, 0)
        v.setSpacing(8)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        self.checks_host = QWidget()
        self.checks_host.setObjectName("transparentHost")
        self.checks_vbox = QVBoxLayout(self.checks_host)
        self.checks_vbox.setContentsMargins(0, 0, 0, 0)
        self.checks_vbox.setSpacing(6)
        scroll.setWidget(self.checks_host)
        v.addWidget(scroll, 1)

        # Barra compacta de DNS Seguros (1 clic con confirmación UAC)
        dns_card = QFrame()
        dns_card.setObjectName("card")
        dh = QHBoxLayout(dns_card)
        dh.setContentsMargins(12, 8, 12, 8)
        dh.setSpacing(8)

        self.dns_bar_lbl = QLabel("DNS Seguro rápido:")
        self.dns_bar_lbl.setObjectName("sectionTitle")
        dns_help = HelpButton(
            "Cambiar a DNS Seguro",
            (
                "Aplica DNS confiables en tu adaptador principal:\n\n"
                "• Cloudflare (1.1.1.1): muy rápido y enfocado en privacidad.\n"
                "• Quad9 (9.9.9.9): bloquea dominios conocidos de malware y phishing.\n"
                "• Automático (DHCP): restaura el DNS de tu router.\n\n"
                "Windows pedirá confirmación de Administrador (UAC) para aplicar el cambio."
            ),
            badge_text="DNS",
            badge_kind="safe",
            tooltip="¿Qué hace el cambio de DNS?",
        )

        self.dns_cf_btn = QPushButton("Cloudflare (1.1.1.1)")
        self.dns_cf_btn.setObjectName("ghostBtn")
        self.dns_cf_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.dns_cf_btn.setEnabled(False)
        self.dns_cf_btn.clicked.connect(lambda: self._apply_dns("cloudflare"))

        self.dns_q9_btn = QPushButton("Quad9 (9.9.9.9)")
        self.dns_q9_btn.setObjectName("ghostBtn")
        self.dns_q9_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.dns_q9_btn.setEnabled(False)
        self.dns_q9_btn.clicked.connect(lambda: self._apply_dns("quad9"))

        self.dns_dhcp_btn = QPushButton("Automático (DHCP)")
        self.dns_dhcp_btn.setObjectName("ghostBtn")
        self.dns_dhcp_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.dns_dhcp_btn.setEnabled(False)
        self.dns_dhcp_btn.clicked.connect(lambda: self._apply_dns("dhcp"))

        dh.addWidget(self.dns_bar_lbl)
        dh.addWidget(dns_help)
        dh.addStretch()
        dh.addWidget(self.dns_cf_btn)
        dh.addWidget(self.dns_q9_btn)
        dh.addWidget(self.dns_dhcp_btn)
        v.addWidget(dns_card)

        self._render_empty_checks_placeholder()
        return page

    def _build_connections_subview(self) -> QWidget:
        page = QWidget()
        page.setObjectName("transparentHost")
        v = QVBoxLayout(page)
        v.setContentsMargins(0, 2, 0, 0)
        v.setSpacing(8)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)

        self.conn_search = QLineEdit()
        self.conn_search.setPlaceholderText("Buscar app, IP o puerto...")
        self.conn_search.textChanged.connect(self._apply_conn_filters)

        self.conn_mode = QComboBox()
        self.conn_mode.addItem("Todas las conexiones", "all")
        self.conn_mode.addItem("Solo Puertos (LISTEN)", "listen")
        self.conn_mode.addItem("Solo Alertas", "alerts")
        self.conn_mode.currentIndexChanged.connect(self._apply_conn_filters)

        conn_help = HelpButton(
            "Conexiones y Puertos",
            (
                "Lista los programas con actividad de red en tu PC:\n\n"
                "• LISTEN: el programa tiene un puerto abierto esperando conexiones.\n"
                "• ESTABLISHED: conexión activa con un servidor remoto.\n\n"
                "Pulsa '?' en cualquier fila para ver la ruta del ejecutable y si requiere atención."
            ),
            badge_text="Monitor",
            badge_kind="info",
            tooltip="¿Cómo leer las conexiones?",
        )

        filter_row.addWidget(self.conn_search, 1)
        filter_row.addWidget(self.conn_mode)
        filter_row.addWidget(conn_help)
        v.addLayout(filter_row)

        self.conn_table = QTableWidget(0, 6)
        self.conn_table.setHorizontalHeaderLabels(
            ["Aplicación", "Proto", "Puerto Local", "Destino", "Nivel", "Info"]
        )
        self.conn_table.setAlternatingRowColors(True)
        self.conn_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.conn_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.conn_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.conn_table.verticalHeader().setVisible(False)
        self.conn_table.setSortingEnabled(True)

        hdr = self.conn_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        self.conn_table.setColumnWidth(0, 210)
        self.conn_table.setColumnWidth(5, 48)
        self.conn_table.itemSelectionChanged.connect(self._on_conn_selection_changed)
        v.addWidget(self.conn_table, 1)

        action_card = QFrame()
        action_card.setObjectName("card")
        ah = QHBoxLayout(action_card)
        ah.setContentsMargins(12, 8, 12, 8)
        ah.setSpacing(8)

        self.conn_selected_lbl = QLabel("Selecciona una conexión o pulsa '?' para ver detalles.")
        self.conn_selected_lbl.setObjectName("muted")

        self.conn_help_btn = HelpButton(
            tooltip="Ver detalles de la conexión seleccionada",
            dynamic_provider=self._get_selected_conn_help,
        )
        self.conn_help_btn.setEnabled(False)

        self.conn_open_btn = QPushButton("Abrir ubicación")
        self.conn_open_btn.setObjectName("ghostBtn")
        self.conn_open_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.conn_open_btn.setEnabled(False)
        self.conn_open_btn.clicked.connect(self._open_selected_conn_exe)

        self.conn_kill_btn = QPushButton("Terminar proceso")
        self.conn_kill_btn.setObjectName("danger")
        self.conn_kill_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.conn_kill_btn.setEnabled(False)
        self.conn_kill_btn.clicked.connect(self._terminate_selected_conn)

        ah.addWidget(self.conn_selected_lbl, 1)
        ah.addWidget(self.conn_help_btn)
        ah.addWidget(self.conn_open_btn)
        ah.addWidget(self.conn_kill_btn)
        v.addWidget(action_card)
        return page

    def _build_lan_subview(self) -> QWidget:
        page = QWidget()
        page.setObjectName("transparentHost")
        v = QVBoxLayout(page)
        v.setContentsMargins(0, 2, 0, 0)
        v.setSpacing(8)

        lan_hdr = QHBoxLayout()
        lan_hdr.setSpacing(8)
        self.lan_summary_lbl = QLabel("Dispositivos visibles en tu red local (ARP)")
        self.lan_summary_lbl.setObjectName("sectionTitle")
        lan_help = HelpButton(
            "Dispositivos en tu Red Local",
            (
                "Muestra los equipos que tu PC ha detectado recientemente en tu red Wi-Fi o cableada "
                "mediante la tabla ARP de Windows (excluyendo direcciones broadcast y multicast).\n\n"
                "Sirve para verificar rápidamente tu router y dispositivos cercanos."
            ),
            badge_text="LAN",
            badge_kind="info",
            tooltip="¿Cómo se detectan estos dispositivos?",
        )
        lan_hdr.addWidget(self.lan_summary_lbl)
        lan_hdr.addWidget(lan_help)
        lan_hdr.addStretch()
        v.addLayout(lan_hdr)

        self.lan_table = QTableWidget(0, 4)
        self.lan_table.setHorizontalHeaderLabels(
            ["Dirección IP", "Dirección MAC", "Tipo", "Interfaz"]
        )
        self.lan_table.setAlternatingRowColors(True)
        self.lan_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.lan_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.lan_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.lan_table.verticalHeader().setVisible(False)
        self.lan_table.setSortingEnabled(True)

        lhdr = self.lan_table.horizontalHeader()
        lhdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        lhdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        lhdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        lhdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        v.addWidget(self.lan_table, 1)
        return page

    def _switch_subview(self, index: int) -> None:
        self.sub_stack.setCurrentIndex(index)
        for i, btn in enumerate(self._sub_buttons):
            btn.setChecked(i == index)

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

    def _render_empty_checks_placeholder(self) -> None:
        self._clear_layout(self.checks_vbox)
        lbl = QLabel("Pulsa 'Analizar Red' para evaluar Firewall, SMBv1, RDP, Proxy, DNS y puertos.")
        lbl.setObjectName("muted")
        lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.checks_vbox.addStretch()
        self.checks_vbox.addWidget(lbl)
        self.checks_vbox.addStretch()

    def refresh_initial_firewall_badge(self) -> None:
        """Lee el estado inicial del Firewall en el arranque para actualizar el Hub."""
        fw = get_firewall_profiles_status()
        on_cnt = sum(1 for v in fw.values() if v)
        total = len(fw)
        all_ok = on_cnt == total and total > 0
        self.fw_val_lbl.setText(f"Activo ({on_cnt}/{total})" if all_ok else f"Incompleto ({on_cnt}/{total})")
        self.fw_val_lbl.setObjectName("statSafe" if all_ok else "statCaution")
        repolish_widget(self.fw_val_lbl)
        if all_ok:
            self.status_changed.emit("Firewall OK", "badgeSafe")
        else:
            self.status_changed.emit("Revisar red", "badgeDanger")

    def apply_theme(self, theme: str) -> None:
        self._theme = "light" if theme == "light" else "dark"
        if self._filtered_conns:
            self._populate_conn_table(self._filtered_conns)

    def _risk_style(self, risk: NetworkRisk) -> Tuple[str, QColor]:
        palette = _RISK_COLORS_LIGHT if self._theme == "light" else _RISK_COLORS_DARK
        return palette[risk]

    def _run_scan(self) -> None:
        if self._worker and self._worker.isRunning():
            return
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText("Analizando...")
        self.status_label.setText("Analizando firewall, DNS, puertos abiertos y red local...")

        self._worker = NetworkScanWorker()
        self._worker.finished_network_scan.connect(self._on_scan_finished)
        self._worker.start()

    def _on_scan_finished(self, snapshot: NetworkSnapshot) -> None:
        self._snapshot = snapshot
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("Analizar Red")

        # Actualizar tarjetas superiores
        fw_ok = snapshot.firewall_active_count == snapshot.firewall_total_count
        self.fw_val_lbl.setText(
            f"Activo ({snapshot.firewall_active_count}/{snapshot.firewall_total_count})"
            if fw_ok
            else f"Incompleto ({snapshot.firewall_active_count}/{snapshot.firewall_total_count})"
        )
        self.fw_val_lbl.setObjectName("statSafe" if fw_ok else "statCaution")
        repolish_widget(self.fw_val_lbl)

        self.dns_val_lbl.setText(snapshot.dns_provider_name)
        dns_safe = any(c.key == "dns" and c.is_secure for c in snapshot.checks)
        self.dns_val_lbl.setObjectName("statSafe" if dns_safe else "statValue")
        repolish_widget(self.dns_val_lbl)

        high_cnt = sum(1 for c in snapshot.checks if c.risk == NetworkRisk.HIGH)
        adv_cnt = sum(1 for c in snapshot.checks if c.risk == NetworkRisk.ADVISORY)
        conn_alerts = sum(1 for c in snapshot.connections if c.risk != NetworkRisk.SAFE)
        self.conns_val_lbl.setText(
            f"{len(snapshot.connections)} ({conn_alerts} alerta)"
            if conn_alerts == 1
            else (f"{len(snapshot.connections)} ({conn_alerts} alertas)" if conn_alerts else f"{len(snapshot.connections)} activas")
        )
        self.conns_val_lbl.setObjectName("statCaution" if conn_alerts > 0 else "statSafe")
        repolish_widget(self.conns_val_lbl)

        if high_cnt > 0:
            self.hero_title_label.setText(
                "1 riesgo de red detectado" if high_cnt == 1 else f"{high_cnt} riesgos de red detectados"
            )
            self.status_changed.emit("1 riesgo" if high_cnt == 1 else f"{high_cnt} riesgos", "badgeDanger")
        elif adv_cnt > 0:
            self.hero_title_label.setText(
                "Red protegida · 1 mejora sugerida" if adv_cnt == 1 else f"Red protegida · {adv_cnt} mejoras sugeridas"
            )
            self.status_changed.emit("Firewall OK", "badgeSafe")
        else:
            self.hero_title_label.setText("Tu red está bien protegida")
            self.status_changed.emit("Red Segura", "badgeSafe")

        ip_str = f" · IP {snapshot.local_ips[0]}" if snapshot.local_ips else ""
        self.iface_info_lbl.setText(f"Interfaz: {snapshot.active_interface}{ip_str}")

        has_iface = bool(snapshot.active_interface and snapshot.active_interface != "Sin interfaz")
        self.dns_bar_lbl.setText(f"DNS Seguro ({snapshot.active_interface}):")
        self.dns_cf_btn.setEnabled(has_iface)
        self.dns_q9_btn.setEnabled(has_iface)
        self.dns_dhcp_btn.setEnabled(has_iface)

        self._render_check_cards(snapshot.checks)
        self._apply_conn_filters()
        self._populate_lan_table(snapshot.lan_devices)

        self.status_label.setText(
            f"Listo: {len(snapshot.connections)} conexiones y {len(snapshot.lan_devices)} dispositivos LAN."
        )

    def _render_check_cards(self, checks: List[NetworkCheckItem]) -> None:
        self._clear_layout(self.checks_vbox)
        for item in checks:
            card = QFrame()
            card.setObjectName("groupCard")
            h = QHBoxLayout(card)
            h.setContentsMargins(14, 10, 14, 10)
            h.setSpacing(10)

            t_lbl = QLabel(item.title)
            t_lbl.setObjectName("groupTitle")

            badge_lbl = QLabel(item.status_label)
            badge_lbl.setObjectName(_risk_badge_obj(item.risk))

            help_btn = HelpButton(
                item.title,
                item.help_body,
                badge_text=item.status_label,
                badge_kind=_risk_badge_kind(item.risk),
                tooltip=f"¿Qué revisa '{item.title}'?",
            )

            summary_lbl = QLabel(item.summary)
            summary_lbl.setObjectName("muted")

            h.addWidget(t_lbl)
            h.addWidget(badge_lbl)
            h.addWidget(help_btn)
            h.addStretch()
            h.addWidget(summary_lbl)

            if item.action_label and item.action_kind != "none":
                h.addSpacing(6)
                btn = QPushButton(item.action_label)
                btn.setObjectName("primary" if item.risk == NetworkRisk.HIGH else "ghostBtn")
                btn.setCursor(Qt.CursorShape.PointingHandCursor)
                btn.clicked.connect(lambda _c, k=item.action_kind: self._handle_check_action(k))
                h.addWidget(btn)

            self.checks_vbox.addWidget(card)
        self.checks_vbox.addStretch()

    def _handle_check_action(self, action_kind: str) -> None:
        if action_kind == "flush_dns":
            self._flush_dns()
            return
        if action_kind == "view_connections":
            self._switch_subview(1)
            return
        ok, msg = open_windows_network_tool(action_kind)
        if not ok:
            QMessageBox.information(self, "Red de Windows", msg)

    def _flush_dns(self) -> None:
        ok, msg = flush_dns_cache()
        self.status_label.setText(msg)
        if not ok:
            QMessageBox.warning(self, "Caché DNS", msg)

    def _apply_dns(self, preset_key: str) -> None:
        if not self._snapshot:
            return
        iface = self._snapshot.active_interface
        label = DNS_PRESETS[preset_key][0]
        reply = QMessageBox.question(
            self,
            "Cambiar Servidores DNS",
            (
                f"¿Cambiar el DNS de '{iface}' a {label}?\n\n"
                "Windows solicitará permiso de Administrador (UAC) para aplicar el cambio."
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        ok, msg = apply_dns_preset(iface, preset_key)
        self.status_label.setText(msg)
        if ok:
            QMessageBox.information(self, "DNS Actualizado", msg)
        else:
            QMessageBox.warning(self, "Cambio de DNS", msg)

    def _apply_conn_filters(self) -> None:
        if not self._snapshot:
            self._filtered_conns = []
            self._populate_conn_table([])
            return
        query = self.conn_search.text().strip().lower()
        mode = self.conn_mode.currentData()

        out: List[ActiveConnectionItem] = []
        for c in self._snapshot.connections:
            if mode == "listen" and c.status != "LISTEN":
                continue
            if mode == "alerts" and c.risk == NetworkRisk.SAFE:
                continue
            if query:
                hay = f"{c.process_name} {c.local_address}:{c.local_port} {c.remote_address}:{c.remote_port} {c.status}".lower()
                if query not in hay:
                    continue
            out.append(c)

        self._filtered_conns = out
        self._populate_conn_table(out)

    def _populate_conn_table(self, items: List[ActiveConnectionItem]) -> None:
        self.conn_table.blockSignals(True)
        self.conn_table.setSortingEnabled(False)
        self.conn_table.clearContents()
        self.conn_table.setRowCount(0)
        self.conn_table.setRowCount(len(items))

        bold = QFont()
        bold.setBold(True)

        for row, c in enumerate(items):
            app_item = QTableWidgetItem(f"{c.process_name} ({c.pid})" if c.pid > 0 else c.process_name)
            app_item.setData(_ROLE_CONN_IDX, row)
            if c.exe_path:
                app_item.setToolTip(c.exe_path)

            proto_item = QTableWidgetItem(f"{c.protocol} · {c.status}")
            local_item = QTableWidgetItem(f"{c.local_address}:{c.local_port}")
            remote_txt = f"{c.remote_address}:{c.remote_port}" if c.remote_port else c.remote_address
            remote_item = QTableWidgetItem(remote_txt)

            badge_txt, badge_col = self._risk_style(c.risk)
            level_item = QTableWidgetItem(badge_txt)
            level_item.setForeground(badge_col)
            level_item.setFont(bold)

            info_item = QTableWidgetItem("")
            info_item.setFlags(info_item.flags() & ~Qt.ItemFlag.ItemIsSelectable)

            self.conn_table.setItem(row, 0, app_item)
            self.conn_table.setItem(row, 1, proto_item)
            self.conn_table.setItem(row, 2, local_item)
            self.conn_table.setItem(row, 3, remote_item)
            self.conn_table.setItem(row, 4, level_item)
            self.conn_table.setItem(row, 5, info_item)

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
            q_btn.setToolTip("Ver detalles de esta conexión")
            q_btn.clicked.connect(
                lambda _c, conn=c, anchor=q_btn: self._show_conn_help(conn, anchor)
            )
            cell_l.addWidget(q_btn)
            self.conn_table.setCellWidget(row, 5, cell_box)

        self.conn_table.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self.conn_table.setSortingEnabled(True)
        self.conn_table.blockSignals(False)
        self._on_conn_selection_changed()

    def _get_selected_conn(self) -> Optional[ActiveConnectionItem]:
        selected = self.conn_table.selectedItems()
        if not selected:
            return None
        item = self.conn_table.item(selected[0].row(), 0)
        idx = item.data(_ROLE_CONN_IDX) if item else None
        if isinstance(idx, int) and 0 <= idx < len(self._filtered_conns):
            return self._filtered_conns[idx]
        return None

    def _show_conn_help(self, c: ActiveConnectionItem, anchor: QWidget) -> None:
        badge_txt, _ = self._risk_style(c.risk)
        remote = f"{c.remote_address}:{c.remote_port}" if c.remote_port else "Ninguno (escuchando)"
        body = (
            f"Proceso: {c.process_name} (PID {c.pid})\n"
            f"Local: {c.local_address}:{c.local_port} ({c.protocol} {c.status})\n"
            f"Remoto: {remote}\n\n"
            f"Evaluación:\n{c.reason}"
        )
        action_cb = (lambda p=c.exe_path: self._reveal_path(p)) if c.exe_path and os.path.exists(c.exe_path) else None
        show_help_popover(
            anchor,
            c.process_name,
            body,
            badge_text=badge_txt,
            badge_kind=_risk_badge_kind(c.risk),
            path_text=c.exe_path,
            action_label="Abrir ubicación" if action_cb else None,
            action_callback=action_cb,
        )

    def _get_selected_conn_help(self):
        c = self._get_selected_conn()
        if not c:
            return None
        badge_txt, _ = self._risk_style(c.risk)
        remote = f"{c.remote_address}:{c.remote_port}" if c.remote_port else "Ninguno (escuchando)"
        body = (
            f"Proceso: {c.process_name} (PID {c.pid})\n"
            f"Local: {c.local_address}:{c.local_port} ({c.protocol} {c.status})\n"
            f"Remoto: {remote}\n\n"
            f"Evaluación:\n{c.reason}"
        )
        action_cb = (lambda p=c.exe_path: self._reveal_path(p)) if c.exe_path and os.path.exists(c.exe_path) else None
        return (
            c.process_name,
            body,
            badge_txt,
            _risk_badge_kind(c.risk),
            c.exe_path,
            "Abrir ubicación" if action_cb else None,
            action_cb,
        )

    def _on_conn_selection_changed(self) -> None:
        c = self._get_selected_conn()
        if not c:
            self.conn_selected_lbl.setText("Selecciona una conexión o pulsa '?' para ver detalles.")
            self.conn_help_btn.setEnabled(False)
            self.conn_open_btn.setEnabled(False)
            self.conn_kill_btn.setEnabled(False)
            return
        badge_txt, _ = self._risk_style(c.risk)
        self.conn_selected_lbl.setText(
            f"[{badge_txt}] {c.process_name} · {c.local_address}:{c.local_port} ({c.status})"
        )
        self.conn_help_btn.setEnabled(True)
        self.conn_open_btn.setEnabled(bool(c.exe_path and os.path.exists(c.exe_path)))
        self.conn_kill_btn.setEnabled(c.can_terminate)

    def _reveal_path(self, path: Optional[str]) -> None:
        if not path:
            return
        res = reveal_in_explorer(path)
        if not res.success:
            QMessageBox.information(self, "Ubicación", res.message)

    def _open_selected_conn_exe(self) -> None:
        c = self._get_selected_conn()
        if c and c.exe_path:
            self._reveal_path(c.exe_path)

    def _terminate_selected_conn(self) -> None:
        c = self._get_selected_conn()
        if not c or not c.can_terminate:
            return
        reply = QMessageBox.warning(
            self,
            "Terminar proceso",
            f"¿Finalizar '{c.process_name}' (PID {c.pid}) para cerrar sus conexiones de red?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        ok, msg = terminate_suspicious_process(c.pid)
        self.status_label.setText(msg)
        if ok:
            self._run_scan()
        else:
            QMessageBox.warning(self, "No se pudo terminar", msg)

    def _populate_lan_table(self, devices: List[LanDeviceItem]) -> None:
        self.lan_table.setSortingEnabled(False)
        self.lan_table.clearContents()
        self.lan_table.setRowCount(0)
        self.lan_table.setRowCount(len(devices))

        for row, d in enumerate(devices):
            self.lan_table.setItem(row, 0, QTableWidgetItem(d.ip))
            self.lan_table.setItem(row, 1, QTableWidgetItem(d.mac))
            self.lan_table.setItem(row, 2, QTableWidgetItem(d.kind))
            self.lan_table.setItem(row, 3, QTableWidgetItem(d.interface_ip))

        self.lan_table.setSortingEnabled(True)
        self.lan_summary_lbl.setText(f"Dispositivos visibles en tu red local ({len(devices)})")

    def stop_workers(self) -> None:
        if self._worker and self._worker.isRunning():
            self._worker.wait(2000)
