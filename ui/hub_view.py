"""Vista de inicio Bento Grid (Centro de Herramientas) para PCleaner.

Nota de diseño: Sin emojis en las tarjetas ni encabezados (uso exclusivo en la barra lateral).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from ui.help_widgets import HelpButton, repolish_widget


@dataclass(frozen=True)
class _ToolCardSpec:
    key: str
    page_index: int
    filter_group: str  # "limpieza" | "seguridad" | "proximamente"
    category_tag: str
    title: str
    subtitle: str
    badge_text: str
    badge_object_name: str
    help_title: str
    help_body: str
    help_badge: Tuple[str, str]


_TOOL_SPECS: Tuple[_ToolCardSpec, ...] = (
    _ToolCardSpec(
        key="cleaner",
        page_index=1,
        filter_group="limpieza",
        category_tag="LIMPIEZA",
        title="Limpieza Rápida",
        subtitle="Temporales, cachés y basura del PC.",
        badge_text="Disponible",
        badge_object_name="badgeSafe",
        help_title="Limpieza Rápida",
        help_body=(
            "Analiza cachés de GPU (NVIDIA/AMD), navegadores, juegos, Windows Temp, "
            "Descargas y AppData.\n\nTodo lo eliminado se envía primero a la Papelera de Reciclaje."
        ),
        help_badge=("Seguro", "safe"),
    ),
    _ToolCardSpec(
        key="wiztree",
        page_index=2,
        filter_group="limpieza",
        category_tag="LIMPIEZA",
        title="Mapa de Espacio",
        subtitle="Árbol y mapa visual por carpetas.",
        badge_text="Explorador",
        badge_object_name="hubCatBadge",
        help_title="Mapa de Espacio (Estilo WizTree)",
        help_body=(
            "Muestra qué carpetas y archivos ocupan más espacio en tu disco mediante un "
            "árbol ordenado por tamaño y un mapa visual interactivo."
        ),
        help_badge=("Visual", "info"),
    ),
    _ToolCardSpec(
        key="top_files",
        page_index=3,
        filter_group="limpieza",
        category_tag="LIMPIEZA",
        title="Archivos Grandes",
        subtitle="Localiza los archivos más pesados.",
        badge_text="Filtro rápido",
        badge_object_name="hubCatBadge",
        help_title="Archivos Grandes",
        help_body=(
            "Lista los archivos individuales de mayor tamaño tras analizar una unidad o carpeta, "
            "filtrables por peso mínimo y nivel de seguridad."
        ),
        help_badge=("Análisis", "info"),
    ),
    _ToolCardSpec(
        key="security",
        page_index=4,
        filter_group="seguridad",
        category_tag="SEGURIDAD",
        title="Malware y Spyware",
        subtitle="Procesos, arranque y Windows Defender.",
        badge_text="Protección",
        badge_object_name="badgeSafe",
        help_title="Escáner de Malware y Spyware",
        help_body=(
            "Audita procesos activos sin firma o en carpetas temporales, elementos sospechosos "
            "al inicio de Windows y el archivo hosts.\n\nTambién ejecuta análisis oficiales con Windows Defender."
        ),
        help_badge=("Seguridad", "safe"),
    ),
    _ToolCardSpec(
        key="privacy",
        page_index=5,
        filter_group="seguridad",
        category_tag="SEGURIDAD",
        title="Privacidad y Rastros",
        subtitle="Actividad reciente y permisos de Windows.",
        badge_text="Privacidad",
        badge_object_name="badgeSafe",
        help_title="Privacidad y Rastros",
        help_body=(
            "Limpia accesos directos recientes, reportes WER, volcados, caché de miniaturas y DNS.\n\n"
            "Además permite revisar y endurecer permisos de telemetría, cámara, micrófono y ubicación."
        ),
        help_badge=("Privacidad", "safe"),
    ),
    _ToolCardSpec(
        key="network",
        page_index=6,
        filter_group="seguridad",
        category_tag="RED",
        title="Seguridad de Red",
        subtitle="Firewall, DNS, puertos y red local.",
        badge_text="Firewall OK",
        badge_object_name="badgeSafe",
        help_title="Seguridad y Aseguramiento de Red",
        help_body=(
            "Verifica el Firewall de Windows, protección anti-SMBv1, Escritorio Remoto (RDP), "
            "proxy del sistema y servidores DNS seguros (Cloudflare/Quad9).\n\n"
            "También monitorea conexiones activas, puertos abiertos y dispositivos en tu red local."
        ),
        help_badge=("Red", "safe"),
    ),
    _ToolCardSpec(
        key="recovery",
        page_index=7,
        filter_group="limpieza",
        category_tag="RECUPERACIÓN",
        title="Recuperador de Archivos",
        subtitle="Restaura archivos de la Papelera y respaldos.",
        badge_text="Listo",
        badge_object_name="hubCatBadge",
        help_title="Recuperador de Archivos",
        help_body=(
            "Explora la Papelera de Reciclaje de todas tus unidades con búsqueda por nombre, "
            "fecha o tipo y restaura archivos a su ubicación original en 1 clic.\n\n"
            "También encuentra copias .bak, .old, .orig y autoguardados de Microsoft Office."
        ),
        help_badge=("Seguro", "safe"),
    ),
    _ToolCardSpec(
        key="disk_health",
        page_index=8,
        filter_group="limpieza",
        category_tag="DISCOS",
        title="Salud de Discos",
        subtitle="Estado SMART, temperatura y vida útil.",
        badge_text="SMART",
        badge_object_name="badgeSafe",
        help_title="Salud de Discos (Estilo CrystalDiskInfo)",
        help_body=(
            "Inspecciona todos tus discos físicos (SSD NVMe, SSD SATA y HDD) para conocer "
            "su estado de salud, firmware, horas encendido, temperatura y desgaste SMART."
        ),
        help_badge=("SMART", "safe"),
    ),
)


class ToolsHubWidget(QWidget):
    """Centro de herramientas Bento Grid de 3 columnas con filtro y búsqueda."""

    tool_requested = pyqtSignal(int)

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._active_filter: str = "all"
        self._filter_buttons: Dict[str, QPushButton] = {}
        self._cards: List[Tuple[_ToolCardSpec, QFrame]] = []
        self._badge_labels: Dict[str, QLabel] = {}
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(12)

        # Barra superior del Hub
        top_bar = QHBoxLayout()
        top_bar.setSpacing(10)

        title_lbl = QLabel("Centro de Herramientas")
        title_lbl.setObjectName("heroTitle")
        hub_help = HelpButton(
            "Centro de Herramientas PCleaner",
            (
                "Elige una herramienta para mantener tu PC limpio, rápido y protegido.\n\n"
                "• Usa '?' en cualquier tarjeta para saber qué hace antes de abrirla.\n"
                "• Todas las eliminaciones pasan primero por la Papelera de Reciclaje."
            ),
            badge_text="Suite",
            badge_kind="info",
            tooltip="¿Cómo usar PCleaner?",
        )

        self.search_input = QLineEdit()
        self.search_input.setFixedWidth(175)
        self.search_input.setPlaceholderText("Buscar herramienta...")
        self.search_input.textChanged.connect(self._reflow_grid)

        top_bar.addWidget(title_lbl)
        top_bar.addWidget(hub_help)
        top_bar.addStretch()
        top_bar.addWidget(self.search_input)

        for key, label in (("all", "Todas"), ("limpieza", "Limpieza"), ("seguridad", "Seguridad")):
            pill = QPushButton(label)
            pill.setObjectName("filterPill")
            pill.setCheckable(True)
            pill.setChecked(key == "all")
            pill.setCursor(Qt.CursorShape.PointingHandCursor)
            pill.clicked.connect(lambda _c, k=key: self._set_filter(k))
            self._filter_buttons[key] = pill
            top_bar.addWidget(pill)

        root.addLayout(top_bar)

        # Área desplazable con Bento Grid de 3 columnas
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)

        grid_host = QWidget()
        grid_host.setObjectName("transparentHost")
        self._grid = QGridLayout(grid_host)
        self._grid.setContentsMargins(0, 2, 0, 6)
        self._grid.setSpacing(12)
        for col in range(3):
            self._grid.setColumnStretch(col, 1)

        for spec in _TOOL_SPECS:
            card = self._build_tool_card(spec)
            self._cards.append((spec, card))

        scroll.setWidget(grid_host)
        root.addWidget(scroll, 1)
        self._reflow_grid()

    def _build_tool_card(self, spec: _ToolCardSpec) -> QFrame:
        card = QFrame()
        card.setObjectName("hubToolCard")
        card.setMinimumHeight(170)

        v = QVBoxLayout(card)
        v.setContentsMargins(16, 14, 16, 14)
        v.setSpacing(8)

        # Fila superior: etiqueta de categoría + '?'
        top_row = QHBoxLayout()
        top_row.setSpacing(6)
        tag_lbl = QLabel(spec.category_tag)
        tag_lbl.setObjectName("hubCatBadge")
        help_btn = HelpButton(
            spec.help_title,
            spec.help_body,
            badge_text=spec.help_badge[0],
            badge_kind=spec.help_badge[1],
            tooltip=f"¿Qué hace '{spec.title}'?",
        )
        top_row.addWidget(tag_lbl)
        top_row.addStretch()
        top_row.addWidget(help_btn)

        title_lbl = QLabel(spec.title)
        title_lbl.setObjectName("groupTitle")

        sub_lbl = QLabel(spec.subtitle)
        sub_lbl.setObjectName("muted")
        sub_lbl.setWordWrap(True)

        v.addLayout(top_row)
        v.addWidget(title_lbl)
        v.addWidget(sub_lbl)
        v.addStretch()

        # Fila inferior: badge de estado vivo + botón Abrir
        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(8)

        badge_lbl = QLabel(spec.badge_text)
        badge_lbl.setObjectName(spec.badge_object_name)
        self._badge_labels[spec.key] = badge_lbl

        if spec.page_index >= 0:
            open_btn = QPushButton("Abrir")
            open_btn.setObjectName("primary")
            open_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            open_btn.clicked.connect(lambda _c, idx=spec.page_index: self.tool_requested.emit(idx))
        else:
            open_btn = QPushButton("Próximamente")
            open_btn.setObjectName("ghostBtn")
            open_btn.setEnabled(False)

        bottom_row.addWidget(badge_lbl)
        bottom_row.addStretch()
        bottom_row.addWidget(open_btn)
        v.addLayout(bottom_row)

        return card

    def _set_filter(self, filter_key: str) -> None:
        self._active_filter = filter_key
        for k, btn in self._filter_buttons.items():
            btn.setChecked(k == filter_key)
        self._reflow_grid()

    def _reflow_grid(self) -> None:
        query = self.search_input.text().strip().lower()
        while self._grid.count():
            item = self._grid.takeAt(0)
            if item and item.widget():
                item.widget().setVisible(False)

        visible_cards: List[QFrame] = []
        for spec, card in self._cards:
            if self._active_filter != "all" and spec.filter_group != self._active_filter:
                continue
            if query:
                haystack = f"{spec.title} {spec.subtitle} {spec.category_tag}".lower()
                if query not in haystack:
                    continue
            visible_cards.append(card)

        for idx, card in enumerate(visible_cards):
            row = idx // 3
            col = idx % 3
            card.setVisible(True)
            self._grid.addWidget(card, row, col)

        # Mantener alineación arriba sin estirar filas verticalmente
        last_row = (len(visible_cards) + 2) // 3
        self._grid.setRowStretch(last_row, 1)

    def update_tool_badge(self, key: str, text: str, object_name: str = "badgeSafe") -> None:
        """Actualiza la insignia de estado de una tarjeta en el Hub."""
        lbl = self._badge_labels.get(key)
        if lbl is None:
            return
        lbl.setText(text)
        lbl.setObjectName(object_name)
        repolish_widget(lbl)
