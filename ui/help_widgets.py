"""Componentes reutilizables de ayuda contextual (?) para PCleaner.

Permiten mantener la interfaz limpia y con poco texto, mostrando explicaciones claras
en una tarjeta flotante moderna solo cuando el usuario presiona el botón '?'.
Sin emojis en los componentes.
"""

from __future__ import annotations

from typing import Callable, Optional, Tuple

from PyQt6.QtCore import QPoint, Qt
from PyQt6.QtGui import QGuiApplication
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)


_POPOVER_STYLESHEET_DARK = """
QFrame#helpPopover {
    background-color: #1A2130;
    border: 1px solid #3B5278;
    border-radius: 12px;
}
QLabel#helpPopoverTitle {
    color: #FFFFFF;
    font-size: 14px;
    font-weight: 700;
    background-color: transparent;
}
QLabel#helpPopoverBody {
    color: #CBD5E1;
    font-size: 12px;
    background-color: transparent;
}
QLabel#helpPopoverPath {
    color: #93C5FD;
    font-size: 11px;
    background-color: #111622;
    border: 1px solid #263147;
    border-radius: 6px;
    padding: 5px 8px;
}
QLabel#helpBadgeSafe {
    background-color: #064E3B;
    color: #34D399;
    border: 1px solid #047857;
    border-radius: 5px;
    padding: 2px 7px;
    font-size: 10px;
    font-weight: 700;
}
QLabel#helpBadgeCaution {
    background-color: #451A03;
    color: #FBBF24;
    border: 1px solid #B45309;
    border-radius: 5px;
    padding: 2px 7px;
    font-size: 10px;
    font-weight: 700;
}
QLabel#helpBadgeDanger {
    background-color: #450A0A;
    color: #F87171;
    border: 1px solid #B91C1C;
    border-radius: 5px;
    padding: 2px 7px;
    font-size: 10px;
    font-weight: 700;
}
QLabel#helpBadgeInfo {
    background-color: #172554;
    color: #93C5FD;
    border: 1px solid #2563EB;
    border-radius: 5px;
    padding: 2px 7px;
    font-size: 10px;
    font-weight: 700;
}
QPushButton#helpPopoverAction {
    background-color: #232C3F;
    border: 1px solid #35435E;
    border-radius: 6px;
    padding: 5px 12px;
    color: #E2E8F0;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#helpPopoverAction:hover {
    background-color: #2E3A52;
}
QPushButton#helpPopoverClose {
    background-color: #3B82F6;
    border: none;
    border-radius: 6px;
    padding: 5px 14px;
    color: #FFFFFF;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#helpPopoverClose:hover {
    background-color: #2563EB;
}
"""

_POPOVER_STYLESHEET_LIGHT = """
QFrame#helpPopover {
    background-color: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 12px;
}
QLabel#helpPopoverTitle {
    color: #0F172A;
    font-size: 14px;
    font-weight: 700;
    background-color: transparent;
}
QLabel#helpPopoverBody {
    color: #334155;
    font-size: 12px;
    background-color: transparent;
}
QLabel#helpPopoverPath {
    color: #1D4ED8;
    font-size: 11px;
    background-color: #F1F5F9;
    border: 1px solid #CBD5E1;
    border-radius: 6px;
    padding: 5px 8px;
}
QLabel#helpBadgeSafe {
    background-color: #ECFDF5;
    color: #047857;
    border: 1px solid #A7F3D0;
    border-radius: 5px;
    padding: 2px 7px;
    font-size: 10px;
    font-weight: 700;
}
QLabel#helpBadgeCaution {
    background-color: #FFFBEB;
    color: #B45309;
    border: 1px solid #FDE68A;
    border-radius: 5px;
    padding: 2px 7px;
    font-size: 10px;
    font-weight: 700;
}
QLabel#helpBadgeDanger {
    background-color: #FEF2F2;
    color: #B91C1C;
    border: 1px solid #FECACA;
    border-radius: 5px;
    padding: 2px 7px;
    font-size: 10px;
    font-weight: 700;
}
QLabel#helpBadgeInfo {
    background-color: #EFF6FF;
    color: #1D4ED8;
    border: 1px solid #BFDBFE;
    border-radius: 5px;
    padding: 2px 7px;
    font-size: 10px;
    font-weight: 700;
}
QPushButton#helpPopoverAction {
    background-color: #F8FAFC;
    border: 1px solid #CBD5E1;
    border-radius: 6px;
    padding: 5px 12px;
    color: #1E293B;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#helpPopoverAction:hover {
    background-color: #E2E8F0;
}
QPushButton#helpPopoverClose {
    background-color: #2563EB;
    border: none;
    border-radius: 6px;
    padding: 5px 14px;
    color: #FFFFFF;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#helpPopoverClose:hover {
    background-color: #1D4ED8;
}
"""

_CURRENT_THEME = "dark"


def set_help_theme(theme: str) -> None:
    """Establece el tema activo ('dark' o 'light') para los popovers de ayuda."""
    global _CURRENT_THEME
    _CURRENT_THEME = "light" if theme == "light" else "dark"

_BADGE_OBJ_BY_KIND = {
    "safe": "helpBadgeSafe",
    "caution": "helpBadgeCaution",
    "danger": "helpBadgeDanger",
    "info": "helpBadgeInfo",
}


class HelpPopover(QFrame):
    """Tarjeta flotante ligera que se cierra automáticamente al hacer clic fuera o pulsar Esc."""

    def __init__(
        self,
        title: str,
        body: str,
        parent: Optional[QWidget] = None,
        badge_text: Optional[str] = None,
        badge_kind: str = "info",
        path_text: Optional[str] = None,
        action_label: Optional[str] = None,
        action_callback: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__(parent, Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint)
        self.setObjectName("helpPopover")
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        self.setStyleSheet(
            _POPOVER_STYLESHEET_LIGHT if _CURRENT_THEME == "light" else _POPOVER_STYLESHEET_DARK
        )

        popover_width = 368
        inner_width = popover_width - 28
        self.setFixedWidth(popover_width)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(10)

        header = QHBoxLayout()
        header.setSpacing(8)

        title_lbl = QLabel(title)
        title_lbl.setObjectName("helpPopoverTitle")
        title_lbl.setWordWrap(True)
        header.addWidget(title_lbl, 1)

        if badge_text:
            badge_lbl = QLabel(badge_text)
            badge_lbl.setObjectName(_BADGE_OBJ_BY_KIND.get(badge_kind, "helpBadgeInfo"))
            header.addWidget(badge_lbl, 0, Qt.AlignmentFlag.AlignTop)

        layout.addLayout(header)

        if path_text:
            path_lbl = QLabel(path_text)
            path_lbl.setObjectName("helpPopoverPath")
            path_lbl.setWordWrap(True)
            path_lbl.setFixedWidth(inner_width)
            path_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            layout.addWidget(path_lbl)

        body_lbl = QLabel(body)
        body_lbl.setObjectName("helpPopoverBody")
        body_lbl.setWordWrap(True)
        body_lbl.setFixedWidth(inner_width)
        layout.addWidget(body_lbl)

        footer = QHBoxLayout()
        footer.setSpacing(8)
        footer.addStretch()

        if action_label and action_callback is not None:
            action_btn = QPushButton(action_label)
            action_btn.setObjectName("helpPopoverAction")
            action_btn.setCursor(Qt.CursorShape.PointingHandCursor)

            def _run_action() -> None:
                self.close()
                action_callback()

            action_btn.clicked.connect(_run_action)
            footer.addWidget(action_btn)

        close_btn = QPushButton("Entendido")
        close_btn.setObjectName("helpPopoverClose")
        close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        close_btn.clicked.connect(self.close)
        footer.addWidget(close_btn)

        layout.addLayout(footer)
        layout.activate()
        self.setFixedHeight(layout.sizeHint().height())

    def show_near(self, anchor: QWidget) -> None:
        """Muestra la tarjeta alineada cerca del botón '?' sin salirse de la pantalla."""
        self.adjustSize()
        anchor_bottom_left = anchor.mapToGlobal(QPoint(0, anchor.height() + 6))
        x = anchor_bottom_left.x()
        y = anchor_bottom_left.y()

        screen = QGuiApplication.screenAt(anchor_bottom_left) or QGuiApplication.primaryScreen()
        if screen is not None:
            geo = screen.availableGeometry()
            if x + self.width() > geo.right() - 12:
                x = max(geo.left() + 12, anchor.mapToGlobal(QPoint(anchor.width(), 0)).x() - self.width())
            if y + self.height() > geo.bottom() - 12:
                above_y = anchor.mapToGlobal(QPoint(0, -self.height() - 6)).y()
                y = max(geo.top() + 12, above_y)

        self.move(x, y)
        self.show()


def show_help_popover(
    anchor: QWidget,
    title: str,
    body: str,
    *,
    badge_text: Optional[str] = None,
    badge_kind: str = "info",
    path_text: Optional[str] = None,
    action_label: Optional[str] = None,
    action_callback: Optional[Callable[[], None]] = None,
) -> HelpPopover:
    """Crea y abre un HelpPopover anclado junto a `anchor`."""
    pop = HelpPopover(
        title=title,
        body=body,
        parent=anchor.window(),
        badge_text=badge_text,
        badge_kind=badge_kind,
        path_text=path_text,
        action_label=action_label,
        action_callback=action_callback,
    )
    pop.show_near(anchor)
    return pop


class HelpButton(QPushButton):
    """Botón circular discreto '?' que abre una explicación clara al presionarlo."""

    def __init__(
        self,
        title: str = "",
        body: str = "",
        *,
        badge_text: Optional[str] = None,
        badge_kind: str = "info",
        tooltip: Optional[str] = None,
        dynamic_provider: Optional[
            Callable[[], Optional[Tuple[str, str, Optional[str], str, Optional[str], Optional[str], Optional[Callable[[], None]]]]]
        ] = None,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__("?", parent)
        self.setObjectName("helpBtn")
        self.setFixedSize(21, 21)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)

        self._title = title
        self._body = body
        self._badge_text = badge_text
        self._badge_kind = badge_kind
        self._dynamic_provider = dynamic_provider
        self._active_popover: Optional[HelpPopover] = None

        self.setToolTip(tooltip or "Ver explicación")
        self.clicked.connect(self._open_popover)

    def _open_popover(self) -> None:
        if self._dynamic_provider is not None:
            data = self._dynamic_provider()
            if not data:
                return
            title, body, badge_text, badge_kind, path_text, action_label, action_cb = data
            self._active_popover = show_help_popover(
                self,
                title,
                body,
                badge_text=badge_text,
                badge_kind=badge_kind,
                path_text=path_text,
                action_label=action_label,
                action_callback=action_cb,
            )
            return

        self._active_popover = show_help_popover(
            self,
            self._title,
            self._body,
            badge_text=self._badge_text,
            badge_kind=self._badge_kind,
        )


def repolish_widget(widget: QWidget) -> None:
    """Fuerza el recálculo de estilos Qt tras cambiar el `objectName` de un widget."""
    style = widget.style()
    if style is not None:
        style.unpolish(widget)
        style.polish(widget)


def make_stat_card(
    title: str,
    value: str,
    obj_name: str,
    *,
    help_title: str,
    help_body: str,
    help_badge: Tuple[str, str] = ("Info", "info"),
) -> Tuple[QLabel, QFrame]:
    """Crea una tarjeta métrica compacta con título, botón '?' y valor principal."""
    card = QFrame()
    card.setObjectName("card")
    v = QVBoxLayout(card)
    v.setContentsMargins(14, 10, 14, 10)
    v.setSpacing(4)

    top = QHBoxLayout()
    top.setSpacing(6)
    t_lbl = QLabel(title)
    t_lbl.setObjectName("muted")
    h_btn = HelpButton(
        help_title,
        help_body,
        badge_text=help_badge[0],
        badge_kind=help_badge[1],
        tooltip=f"¿Qué es '{title}'?",
    )
    top.addWidget(t_lbl)
    top.addStretch()
    top.addWidget(h_btn)

    v_lbl = QLabel(value)
    v_lbl.setObjectName(obj_name)

    v.addLayout(top)
    v.addWidget(v_lbl)
    return v_lbl, card
