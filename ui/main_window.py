"""Ventana principal de PCleaner: Diseño moderno con Barra Lateral, Dashboard 1-Clic y WizTree.

Nota de diseño: No se utilizan emojis en ninguna parte de la interfaz excepto en los botones
de navegación de la barra lateral izquierda.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

from PyQt6.QtCore import QRect, QSettings, Qt
from PyQt6.QtGui import QColor, QFont, QPainter
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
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
    QScrollArea,
    QSplitter,
    QStackedWidget,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTableWidget,
    QTableWidgetItem,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.cleaner import (
    CleanExecutionItemResult,
    CleanTarget,
    SmartCleanExecuteWorker,
    SmartCleanScanWorker,
)
from core.safety import SafetyLevel, format_size
from core.scanner import (
    DiskInfo,
    FolderNode,
    ScannedFile,
    TreeScanWorker,
    format_disk_display_name,
    list_available_disks,
)
from core.trash import (
    clean_directory_contents_to_recycle_bin,
    empty_windows_recycle_bin,
    get_recycle_bin_info,
    move_to_recycle_bin,
    reveal_in_explorer,
)
from ui.disk_health_view import DiskHealthWidget
from ui.help_widgets import HelpButton, make_stat_card, show_help_popover, set_help_theme
from ui.hub_view import ToolsHubWidget
from ui.network_view import NetworkSecurityWidget
from ui.privacy_view import PrivacyProtectionWidget
from ui.recovery_view import FileRecoveryWidget
from ui.security_view import MalwareScannerWidget
from ui.treemap_widget import TreemapWidget


DARK_STYLESHEET = """
QMainWindow, QWidget {
    background-color: #0F1218;
    color: #E6E9EF;
    font-family: "Segoe UI", sans-serif;
    font-size: 13px;
}
QToolTip {
    background-color: #1A2130;
    color: #E6E9EF;
    border: 1px solid #354461;
    padding: 5px 8px;
    border-radius: 6px;
}
QWidget#transparentHost, QLabel, QCheckBox {
    background-color: transparent;
}
QCheckBox::indicator {
    width: 17px;
    height: 17px;
    border-radius: 5px;
    border: 1.5px solid #475569;
    background-color: #111622;
}
QCheckBox::indicator:hover {
    border-color: #60A5FA;
}
QCheckBox::indicator:checked {
    background-color: #3B82F6;
    border: 1.5px solid #60A5FA;
}
QCheckBox::indicator:indeterminate {
    background-color: #D97706;
    border: 1.5px solid #FBBF24;
}
QCheckBox::indicator:disabled {
    background-color: #151923;
    border: 1.5px solid #283042;
}
QFrame#sidebar {
    background-color: #151922;
    border-right: 1px solid #232A38;
}
QLabel#brandTitle {
    font-size: 21px;
    font-weight: 800;
    color: #FFFFFF;
}
QLabel#brandSub {
    font-size: 11px;
    color: #7D89A3;
}
QLabel#sidebarSection {
    font-size: 10px;
    font-weight: 700;
    color: #64748B;
    padding: 6px 4px 2px 6px;
}
QPushButton#navBtn {
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: 8px;
    padding: 6px 11px;
    text-align: left;
    color: #9BA7BE;
    font-size: 13px;
    font-weight: 600;
}
QPushButton#navBtn:hover {
    background-color: #1B212E;
    color: #E6E9EF;
}
QPushButton#navBtn:checked {
    background-color: #1E293B;
    border: 1px solid #3B82F6;
    color: #FFFFFF;
}
QFrame#sidebarBinCard {
    background-color: #11151E;
    border: 1px solid #232A38;
    border-radius: 9px;
}
QFrame#card {
    background-color: #161B24;
    border: 1px solid #242C3B;
    border-radius: 11px;
}
QFrame#heroCard {
    background-color: #172032;
    border: 1px solid #2C3D5C;
    border-radius: 12px;
}
QFrame#groupCard {
    background-color: #151A23;
    border: 1px solid #232B3A;
    border-radius: 10px;
}
QFrame#groupCard:hover {
    background-color: #181E2A;
    border: 1px solid #354461;
}
QLabel#heroTitle {
    font-size: 19px;
    font-weight: 700;
    color: #FFFFFF;
}
QLabel#heroSubtitle {
    color: #9EB0CE;
    font-size: 12px;
}
QLabel#sectionTitle {
    font-size: 14px;
    font-weight: 700;
    color: #E2E8F0;
}
QLabel#groupTitle {
    font-size: 14px;
    font-weight: 700;
    color: #FFFFFF;
}
QLabel#groupSize {
    font-size: 15px;
    font-weight: 700;
    color: #E2E8F0;
}
QLabel#badgeSafe {
    background-color: #064E3B;
    color: #34D399;
    border: 1px solid #047857;
    border-radius: 5px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 700;
}
QLabel#badgeCaution {
    background-color: #451A03;
    color: #FBBF24;
    border: 1px solid #B45309;
    border-radius: 5px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 700;
}
QLabel#badgeDanger {
    background-color: #450A0A;
    color: #F87171;
    border: 1px solid #B91C1C;
    border-radius: 5px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 700;
}
QLabel#muted {
    color: #8D99AE;
    font-size: 12px;
}
QLabel#statValue {
    font-size: 17px;
    font-weight: 700;
    color: #FFFFFF;
}
QLabel#statSafe {
    font-size: 17px;
    font-weight: 700;
    color: #34D399;
}
QLabel#statCaution {
    font-size: 17px;
    font-weight: 700;
    color: #FBBF24;
}
QComboBox, QLineEdit {
    background-color: #11141C;
    border: 1px solid #2B3240;
    border-radius: 7px;
    padding: 6px 10px;
    color: #E6E9EF;
    min-height: 20px;
}
QComboBox:focus, QLineEdit:focus {
    border: 1px solid #4C8BF5;
}
QComboBox#driveCombo {
    background-color: #1D2433;
    border: 1px solid #2F3A52;
    border-radius: 7px;
    padding: 4px 10px;
    color: #FFFFFF;
    font-size: 13px;
    font-weight: 700;
    min-width: 145px;
}
QComboBox#driveCombo:hover {
    background-color: #252E42;
    border-color: #3B82F6;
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
    background-color: #171B23;
    color: #566074;
    border-color: #222733;
}
QPushButton#helpBtn {
    background-color: #1D2433;
    border: 1px solid #323D54;
    border-radius: 10px;
    padding: 0px;
    color: #94A3B8;
    font-size: 11px;
    font-weight: 700;
}
QPushButton#helpBtn:hover {
    background-color: #253652;
    border-color: #3B82F6;
    color: #FFFFFF;
}
QPushButton#helpBtn:disabled {
    background-color: #151922;
    border-color: #222836;
    color: #475569;
}
QPushButton#ghostBtn {
    background-color: #1B212E;
    border: 1px solid #2A3244;
    border-radius: 7px;
    padding: 5px 11px;
    color: #CBD5E1;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#ghostBtn:hover {
    background-color: #242C3D;
    border-color: #3A4763;
    color: #FFFFFF;
}
QPushButton#ghostBtn:disabled {
    background-color: #151922;
    border-color: #202634;
    color: #4D586E;
}
QPushButton#primary {
    background-color: #3B82F6;
    border: none;
    color: #FFFFFF;
}
QPushButton#primary:hover {
    background-color: #2563EB;
}
QPushButton#primary:disabled {
    background-color: #1D2536;
    color: #5C6B84;
}
QPushButton#heroPrimary {
    background-color: #3B82F6;
    border: none;
    border-radius: 8px;
    padding: 10px 20px;
    font-size: 14px;
    font-weight: 700;
    color: #FFFFFF;
}
QPushButton#heroPrimary:hover {
    background-color: #2563EB;
}
QPushButton#heroClean {
    background-color: #059669;
    border: none;
    border-radius: 8px;
    padding: 10px 20px;
    font-size: 14px;
    font-weight: 700;
    color: #FFFFFF;
}
QPushButton#heroClean:hover {
    background-color: #047857;
}
QPushButton#heroClean:disabled {
    background-color: #1B2825;
    color: #527067;
}
QPushButton#success {
    background-color: #059669;
    border: none;
    color: #FFFFFF;
}
QPushButton#success:hover {
    background-color: #047857;
}
QPushButton#success:disabled {
    background-color: #172A24;
    color: #4D7366;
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
QTableWidget, QTreeWidget {
    background-color: #141821;
    alternate-background-color: #171C26;
    border: 1px solid #252C3A;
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
    background-color: #11141B;
    border: 1px solid #252C3A;
    border-radius: 5px;
    height: 8px;
    text-align: center;
}
QProgressBar::chunk {
    background-color: #3B82F6;
    border-radius: 4px;
}
QScrollArea {
    border: none;
    background-color: transparent;
}
QPushButton#themeToggleBtn {
    background-color: #1A202D;
    border: 1px solid #2A3346;
    border-radius: 8px;
    padding: 8px 12px;
    text-align: left;
    color: #CBD5E1;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#themeToggleBtn:hover {
    background-color: #232B3D;
    border-color: #3B82F6;
    color: #FFFFFF;
}
QComboBox QAbstractItemView {
    background-color: #171C26;
    color: #E6E9EF;
    border: 1px solid #2E374A;
    selection-background-color: #253652;
    selection-color: #FFFFFF;
}
QFrame#hubToolCard {
    background-color: #151B26;
    border: 1px solid #242E42;
    border-radius: 12px;
}
QFrame#hubToolCard:hover {
    background-color: #192130;
    border: 1px solid #3B5278;
}
QLabel#hubCatBadge {
    background-color: #172554;
    color: #93C5FD;
    border: 1px solid #1E40AF;
    border-radius: 5px;
    padding: 2px 8px;
    font-size: 10px;
    font-weight: 700;
}
QPushButton#filterPill {
    background-color: #1A202D;
    border: 1px solid #2B3447;
    border-radius: 15px;
    padding: 5px 14px;
    color: #9BA7BE;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#filterPill:hover {
    background-color: #232C3F;
    color: #FFFFFF;
}
QPushButton#filterPill:checked {
    background-color: #1E3A8A;
    border: 1px solid #3B82F6;
    color: #FFFFFF;
}
"""

LIGHT_STYLESHEET = """
QMainWindow, QWidget {
    background-color: #F4F6FA;
    color: #0F172A;
    font-family: "Segoe UI", sans-serif;
    font-size: 13px;
}
QToolTip {
    background-color: #FFFFFF;
    color: #0F172A;
    border: 1px solid #CBD5E1;
    padding: 5px 8px;
    border-radius: 6px;
}
QWidget#transparentHost, QLabel, QCheckBox {
    background-color: transparent;
}
QCheckBox::indicator {
    width: 17px;
    height: 17px;
    border-radius: 5px;
    border: 1.5px solid #94A3B8;
    background-color: #FFFFFF;
}
QCheckBox::indicator:hover {
    border-color: #2563EB;
}
QCheckBox::indicator:checked {
    background-color: #2563EB;
    border: 1.5px solid #2563EB;
}
QCheckBox::indicator:indeterminate {
    background-color: #D97706;
    border: 1.5px solid #D97706;
}
QCheckBox::indicator:disabled {
    background-color: #F1F5F9;
    border: 1.5px solid #CBD5E1;
}
QFrame#sidebar {
    background-color: #FFFFFF;
    border-right: 1px solid #E2E8F0;
}
QLabel#brandTitle {
    font-size: 21px;
    font-weight: 800;
    color: #0F172A;
}
QLabel#brandSub {
    font-size: 11px;
    color: #64748B;
}
QLabel#sidebarSection {
    font-size: 10px;
    font-weight: 700;
    color: #64748B;
    padding: 6px 4px 2px 6px;
}
QPushButton#navBtn {
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: 8px;
    padding: 6px 11px;
    text-align: left;
    color: #475569;
    font-size: 13px;
    font-weight: 600;
}
QPushButton#navBtn:hover {
    background-color: #F1F5F9;
    color: #0F172A;
}
QPushButton#navBtn:checked {
    background-color: #EFF6FF;
    border: 1px solid #3B82F6;
    color: #1D4ED8;
}
QPushButton#themeToggleBtn {
    background-color: #F8FAFC;
    border: 1px solid #CBD5E1;
    border-radius: 8px;
    padding: 8px 12px;
    text-align: left;
    color: #334155;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#themeToggleBtn:hover {
    background-color: #EFF6FF;
    border-color: #3B82F6;
    color: #1D4ED8;
}
QFrame#sidebarBinCard {
    background-color: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 9px;
}
QFrame#card {
    background-color: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 11px;
}
QFrame#heroCard {
    background-color: #EFF6FF;
    border: 1px solid #BFDBFE;
    border-radius: 12px;
}
QFrame#groupCard {
    background-color: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 10px;
}
QFrame#groupCard:hover {
    background-color: #F8FAFC;
    border: 1px solid #CBD5E1;
}
QLabel#heroTitle {
    font-size: 19px;
    font-weight: 700;
    color: #0F172A;
}
QLabel#heroSubtitle {
    color: #475569;
    font-size: 12px;
}
QLabel#sectionTitle {
    font-size: 14px;
    font-weight: 700;
    color: #0F172A;
}
QLabel#groupTitle {
    font-size: 14px;
    font-weight: 700;
    color: #0F172A;
}
QLabel#groupSize {
    font-size: 15px;
    font-weight: 700;
    color: #0F172A;
}
QLabel#badgeSafe {
    background-color: #ECFDF5;
    color: #047857;
    border: 1px solid #A7F3D0;
    border-radius: 5px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 700;
}
QLabel#badgeCaution {
    background-color: #FFFBEB;
    color: #B45309;
    border: 1px solid #FDE68A;
    border-radius: 5px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 700;
}
QLabel#badgeDanger {
    background-color: #FEF2F2;
    color: #B91C1C;
    border: 1px solid #FECACA;
    border-radius: 5px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 700;
}
QLabel#muted {
    color: #64748B;
    font-size: 12px;
}
QLabel#statValue {
    font-size: 17px;
    font-weight: 700;
    color: #0F172A;
}
QLabel#statSafe {
    font-size: 17px;
    font-weight: 700;
    color: #059669;
}
QLabel#statCaution {
    font-size: 17px;
    font-weight: 700;
    color: #D97706;
}
QComboBox, QLineEdit {
    background-color: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 7px;
    padding: 6px 10px;
    color: #0F172A;
    min-height: 20px;
}
QComboBox:focus, QLineEdit:focus {
    border: 1px solid #2563EB;
}
QComboBox#driveCombo {
    background-color: #F8FAFC;
    border: 1px solid #CBD5E1;
    border-radius: 7px;
    padding: 4px 10px;
    color: #0F172A;
    font-size: 13px;
    font-weight: 700;
    min-width: 145px;
}
QComboBox#driveCombo:hover {
    background-color: #EFF6FF;
    border-color: #2563EB;
}
QComboBox QAbstractItemView {
    background-color: #FFFFFF;
    color: #0F172A;
    border: 1px solid #CBD5E1;
    selection-background-color: #DBEAFE;
    selection-color: #0F172A;
}
QPushButton {
    background-color: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 7px;
    padding: 7px 14px;
    color: #1E293B;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #F1F5F9;
}
QPushButton:disabled {
    background-color: #F8FAFC;
    color: #94A3B8;
    border-color: #E2E8F0;
}
QPushButton#helpBtn {
    background-color: #F1F5F9;
    border: 1px solid #CBD5E1;
    border-radius: 10px;
    padding: 0px;
    color: #475569;
    font-size: 11px;
    font-weight: 700;
}
QPushButton#helpBtn:hover {
    background-color: #DBEAFE;
    border-color: #2563EB;
    color: #1D4ED8;
}
QPushButton#helpBtn:disabled {
    background-color: #F8FAFC;
    border-color: #E2E8F0;
    color: #94A3B8;
}
QPushButton#ghostBtn {
    background-color: #F8FAFC;
    border: 1px solid #CBD5E1;
    border-radius: 7px;
    padding: 5px 11px;
    color: #334155;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#ghostBtn:hover {
    background-color: #E2E8F0;
    border-color: #94A3B8;
    color: #0F172A;
}
QPushButton#ghostBtn:disabled {
    background-color: #F8FAFC;
    border-color: #E2E8F0;
    color: #94A3B8;
}
QPushButton#primary {
    background-color: #2563EB;
    border: none;
    color: #FFFFFF;
}
QPushButton#primary:hover {
    background-color: #1D4ED8;
}
QPushButton#primary:disabled {
    background-color: #E2E8F0;
    color: #94A3B8;
}
QPushButton#heroPrimary {
    background-color: #2563EB;
    border: none;
    border-radius: 8px;
    padding: 10px 20px;
    font-size: 14px;
    font-weight: 700;
    color: #FFFFFF;
}
QPushButton#heroPrimary:hover {
    background-color: #1D4ED8;
}
QPushButton#heroClean {
    background-color: #059669;
    border: none;
    border-radius: 8px;
    padding: 10px 20px;
    font-size: 14px;
    font-weight: 700;
    color: #FFFFFF;
}
QPushButton#heroClean:hover {
    background-color: #047857;
}
QPushButton#heroClean:disabled {
    background-color: #E2E8F0;
    color: #94A3B8;
}
QPushButton#success {
    background-color: #059669;
    border: none;
    color: #FFFFFF;
}
QPushButton#success:hover {
    background-color: #047857;
}
QPushButton#success:disabled {
    background-color: #E2E8F0;
    color: #94A3B8;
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
    background-color: #F1F5F9;
    color: #94A3B8;
}
QTableWidget, QTreeWidget {
    background-color: #FFFFFF;
    alternate-background-color: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 10px;
    gridline-color: #E2E8F0;
    selection-background-color: #DBEAFE;
    selection-color: #0F172A;
}
QHeaderView::section {
    background-color: #F8FAFC;
    color: #475569;
    padding: 8px;
    border: none;
    border-bottom: 1px solid #E2E8F0;
    font-weight: 600;
}
QProgressBar {
    background-color: #E2E8F0;
    border: 1px solid #CBD5E1;
    border-radius: 5px;
    height: 8px;
    text-align: center;
}
QProgressBar::chunk {
    background-color: #2563EB;
    border-radius: 4px;
}
QScrollArea {
    border: none;
    background-color: transparent;
}
QFrame#hubToolCard {
    background-color: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 12px;
}
QFrame#hubToolCard:hover {
    background-color: #F8FAFC;
    border: 1px solid #3B82F6;
}
QLabel#hubCatBadge {
    background-color: #EFF6FF;
    color: #1D4ED8;
    border: 1px solid #BFDBFE;
    border-radius: 5px;
    padding: 2px 8px;
    font-size: 10px;
    font-weight: 700;
}
QPushButton#filterPill {
    background-color: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 15px;
    padding: 5px 14px;
    color: #475569;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#filterPill:hover {
    background-color: #F1F5F9;
    color: #0F172A;
}
QPushButton#filterPill:checked {
    background-color: #2563EB;
    border: 1px solid #2563EB;
    color: #FFFFFF;
}
"""

STYLESHEET = DARK_STYLESHEET

SAFETY_BADGE = {
    SafetyLevel.SAFE: ("Seguro", QColor("#34D399")),
    SafetyLevel.CAUTION: ("Precaución", QColor("#FBBF24")),
    SafetyLevel.PROTECTED: ("Protegido", QColor("#F87171")),
}

SAFETY_BADGE_LIGHT = {
    SafetyLevel.SAFE: ("Seguro", QColor("#059669")),
    SafetyLevel.CAUTION: ("Precaución", QColor("#B45309")),
    SafetyLevel.PROTECTED: ("Protegido", QColor("#DC2626")),
}

_ROLE_PAYLOAD = Qt.ItemDataRole.UserRole
_ROLE_SORT = Qt.ItemDataRole.UserRole + 1
_ROLE_PERCENT = Qt.ItemDataRole.UserRole + 2
_ROLE_LOADED = Qt.ItemDataRole.UserRole + 3


def _safety_badge_kind(level: SafetyLevel) -> str:
    if level == SafetyLevel.SAFE:
        return "safe"
    if level == SafetyLevel.PROTECTED:
        return "danger"
    return "caution"


@dataclass(frozen=True)
class _FriendlyGroupSpec:
    key: str
    title: str
    badge_text: str
    is_safe_default: bool
    help_body: str


_FRIENDLY_GROUPS: Tuple[_FriendlyGroupSpec, ...] = (
    _FriendlyGroupSpec(
        key="gpu_games",
        title="Gráficos, Drivers y Juegos",
        badge_text="Seguro",
        is_safe_default=True,
        help_body=(
            "Qué incluye:\n"
            "• Cachés de shaders de NVIDIA (DXCache, GLCache), Direct3D y AMD.\n"
            "• Archivos temporales de Steam, Epic Games e instaladores antiguos de drivers.\n\n"
            "¿Es seguro limpiarlo?\n"
            "Sí. Tus juegos y programas volverán a generar los shaders cuando los necesiten; "
            "no borra partidas guardadas ni configuraciones."
        ),
    ),
    _FriendlyGroupSpec(
        key="browsers_apps",
        title="Navegadores y Apps",
        badge_text="Seguro",
        is_safe_default=True,
        help_body=(
            "Qué incluye:\n"
            "• Caché web y multimedia temporal de Chrome, Edge, Firefox, Brave, Opera, "
            "Discord, Spotify, Teams, Slack y OBS.\n\n"
            "¿Pierdo mis contraseñas o sesiones?\n"
            "No. Solo limpia archivos temporales de carga rápida; tus cuentas, historial y favoritos quedan intactos."
        ),
    ),
    _FriendlyGroupSpec(
        key="windows_system",
        title="Temporales de Windows",
        badge_text="Seguro",
        is_safe_default=True,
        help_body=(
            "Qué incluye:\n"
            "• Carpetas temporales de Windows y de usuario (Temp).\n"
            "• Descargas residuales de Windows Update, registros (.log), volcados (.dmp) y Prefetch.\n\n"
            "¿Afecta al sistema?\n"
            "No. Los archivos que Windows esté usando en este momento se omiten automáticamente."
        ),
    ),
    _FriendlyGroupSpec(
        key="downloads",
        title="Descargas e Instaladores",
        badge_text="Revisar",
        is_safe_default=False,
        help_body=(
            "Qué incluye:\n"
            "• Descargas interrumpidas (.crdownload, .part).\n"
            "• Instaladores antiguos (.exe, .msi, .iso) acumulados en tu carpeta Descargas.\n\n"
            "Recomendación:\n"
            "Pulsa 'Ver' antes de marcarla si quieres conservar algún instalador importante."
        ),
    ),
    _FriendlyGroupSpec(
        key="appdata_dev",
        title="AppData y Proyectos",
        badge_text="Opcional",
        is_safe_default=False,
        help_body=(
            "Qué incluye:\n"
            "• Carpetas pesadas de programas en AppData.\n"
            "• Cachés y entornos de desarrollo (node_modules, .venv, .gradle, .cache).\n\n"
            "Recomendación:\n"
            "Márcala solo para programas que ya desinstalaste o proyectos que no necesitas en este momento."
        ),
    ),
)


def _classify_target_into_group(target: CleanTarget) -> str:
    """Asigna cada CleanTarget a una de las 5 tarjetas amigables para el usuario común."""
    cat = target.category
    if cat == "Descargas e Instaladores":
        return "downloads"
    if target.safety.level != SafetyLevel.SAFE:
        return "appdata_dev"
    if cat in {"GPU y Shaders", "Juegos y Launchers", "Temporales y Drivers en Raíz", "ProgramData y Drivers"}:
        return "gpu_games"
    if cat in {"Cachés de Navegadores", "Cachés de Aplicaciones", "Cachés Detectadas en AppData"}:
        return "browsers_apps"
    if cat in {"Cachés de Desarrollo", "Artefactos de Proyectos y Desarrollo", "Análisis de AppData por Usuario"}:
        return "appdata_dev"
    return "windows_system"


class _StackTabsAdapter:
    """Adaptador ligero para mantener compatibilidad con referencias a `window.tabs`."""

    def __init__(self, stack: QStackedWidget, labels: List[str], select_fn) -> None:
        self._stack = stack
        self._labels = labels
        self._select_fn = select_fn

    def count(self) -> int:
        return self._stack.count()

    def currentIndex(self) -> int:
        return self._stack.currentIndex()

    def setCurrentIndex(self, idx: int) -> None:
        self._select_fn(idx)

    def tabText(self, idx: int) -> str:
        if 0 <= idx < len(self._labels):
            return self._labels[idx]
        return ""


class SizeTableItem(QTableWidgetItem):
    """Permite ordenar la columna de tamaño numéricamente por bytes."""

    def __init__(self, size_bytes: int, text: Optional[str] = None) -> None:
        super().__init__(text if text is not None else format_size(size_bytes))
        self._size_bytes = size_bytes
        self.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

    def __lt__(self, other: QTableWidgetItem) -> bool:
        if isinstance(other, SizeTableItem):
            return self._size_bytes < other._size_bytes
        return super().__lt__(other)


class NumericTreeWidgetItem(QTreeWidgetItem):
    """Permite ordenar numéricamente columnas de bytes, porcentajes y conteos en QTreeWidget."""

    def __lt__(self, other: QTreeWidgetItem) -> bool:
        col = self.treeWidget().sortColumn() if self.treeWidget() else 0
        v1 = self.data(col, _ROLE_SORT)
        v2 = other.data(col, _ROLE_SORT)
        if isinstance(v1, (int, float)) and isinstance(v2, (int, float)):
            return v1 < v2
        return super().__lt__(other)


class PercentBarDelegate(QStyledItemDelegate):
    """Dibuja una barra visual de porcentaje estilo WizTree dentro de la columna %."""

    def __init__(self, parent=None, is_light_fn=None) -> None:
        super().__init__(parent)
        self._is_light_fn = is_light_fn

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index) -> None:
        super().paint(painter, option, index)
        pct = index.data(_ROLE_PERCENT)
        if pct is None:
            return
        pct_val = max(0.0, min(100.0, float(pct)))
        bar_rect = QRect(
            option.rect.left() + 6,
            option.rect.bottom() - 5,
            max(0, int((option.rect.width() - 12) * (pct_val / 100.0))),
            3,
        )
        is_light = bool(self._is_light_fn()) if self._is_light_fn else False
        track_color = QColor("#E2E8F0") if is_light else QColor("#232936")
        painter.save()
        painter.fillRect(
            QRect(option.rect.left() + 6, option.rect.bottom() - 5, option.rect.width() - 12, 3),
            track_color,
        )
        color = QColor("#2563EB" if is_light else "#3B82F6") if pct_val < 50 else QColor("#F59E0B")
        painter.fillRect(bar_rect, color)
        painter.restore()


class _AutoRefreshComboBox(QComboBox):
    """ComboBox que refresca automáticamente las unidades conectadas al desplegarse."""

    def __init__(self, before_popup=None, parent=None) -> None:
        super().__init__(parent)
        self._before_popup = before_popup

    def showPopup(self) -> None:
        if self._before_popup is not None:
            self._before_popup()
        super().showPopup()


class PCleanerWindow(QMainWindow):
    def __init__(self, lang: str = "es") -> None:
        super().__init__()
        self.lang = lang
        self.setWindowTitle("PCleaner — Analizador de Espacio y Limpieza Inteligente")
        self.resize(1240, 800)
        self.setMinimumSize(980, 640)

        saved_theme = str(QSettings("UnifySuite", "PCleaner").value("theme", "dark"))
        self._theme: str = "light" if saved_theme == "light" else "dark"

        self._disks: List[DiskInfo] = []
        self._selected_disk_mount: Optional[str] = None
        self._root_node: Optional[FolderNode] = None
        self._active_treemap_folder: Optional[FolderNode] = None
        self._selected_tree_payload: object = None
        self._node_by_path: Dict[str, FolderNode] = {}
        self._tree_worker: Optional[TreeScanWorker] = None

        self._all_results: List[ScannedFile] = []
        self._filtered_results: List[ScannedFile] = []

        self._smart_targets: List[CleanTarget] = []
        self._filtered_smart_targets: List[CleanTarget] = []
        self._checked_target_ids: Set[str] = set()
        self._active_group_filter: Optional[str] = None
        self._group_widgets: Dict[str, Tuple[QCheckBox, QLabel, QLabel, QPushButton]] = {}
        self._smart_scan_worker: Optional[SmartCleanScanWorker] = None
        self._smart_exec_worker: Optional[SmartCleanExecuteWorker] = None

        self._nav_buttons: Dict[int, QPushButton] = {}

        self._build_ui()
        self._apply_theme(self._theme, persist=False)
        self._load_targets()
        self._refresh_recycle_bin_button()

    # ------------------------------------------------------------------
    # Construcción de la Interfaz (Barra Lateral + Vistas)
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        main_h = QHBoxLayout(central)
        main_h.setContentsMargins(0, 0, 0, 0)
        main_h.setSpacing(0)

        # 1. Barra Lateral Moderna (Único lugar donde se permiten emojis)
        sidebar = self._build_sidebar()
        main_h.addWidget(sidebar)

        # 2. Área Principal Derecha (Barra de Salud del Disco + Vistas apiladas)
        right_area = QWidget()
        right_v = QVBoxLayout(right_area)
        right_v.setContentsMargins(18, 14, 18, 14)
        right_v.setSpacing(12)

        right_v.addWidget(self._build_disk_health_banner())

        self.stack = QStackedWidget()
        self.hub_view = ToolsHubWidget()
        self.security_view = MalwareScannerWidget()
        self.privacy_view = PrivacyProtectionWidget()
        self.network_view = NetworkSecurityWidget()
        self.recovery_view = FileRecoveryWidget()
        self.disk_health_view = DiskHealthWidget()

        self.stack.addWidget(self.hub_view)
        self.stack.addWidget(self._build_smart_cleaner_tab())
        self.stack.addWidget(self._build_wiztree_tab())
        self.stack.addWidget(self._build_top_files_tab())
        self.stack.addWidget(self.security_view)
        self.stack.addWidget(self.privacy_view)
        self.stack.addWidget(self.network_view)
        self.stack.addWidget(self.recovery_view)
        self.stack.addWidget(self.disk_health_view)
        right_v.addWidget(self.stack, 1)

        main_h.addWidget(right_area, 1)

        # Conectar señales de Hub, Seguridad, Privacidad, Red, Recuperación y Discos
        self.hub_view.tool_requested.connect(self._switch_page)
        self.security_view.status_changed.connect(
            lambda txt, obj: self.hub_view.update_tool_badge("security", txt, obj)
        )
        self.security_view.recycle_bin_changed.connect(self._on_external_recycle_bin_change)
        self.privacy_view.status_changed.connect(
            lambda txt, obj: self.hub_view.update_tool_badge("privacy", txt, obj)
        )
        self.privacy_view.recycle_bin_changed.connect(self._on_external_recycle_bin_change)
        self.network_view.status_changed.connect(
            lambda txt, obj: self.hub_view.update_tool_badge("network", txt, obj)
        )
        self.recovery_view.status_changed.connect(
            lambda txt, obj: self.hub_view.update_tool_badge("recovery", txt, obj)
        )
        self.recovery_view.recycle_bin_changed.connect(self._on_external_recycle_bin_change)
        self.disk_health_view.status_changed.connect(
            lambda txt, obj: self.hub_view.update_tool_badge("disk_health", txt, obj)
        )

        # Adaptador compatible con `.tabs`
        self.tabs = _StackTabsAdapter(
            self.stack,
            [
                "Inicio — Centro de Herramientas",
                "Limpieza Inteligente (Todo el PC)",
                "Explorador de Espacio (WizTree)",
                "Archivos Más Pesados",
                "Malware y Spyware",
                "Privacidad y Rastros",
                "Seguridad de Red",
                "Recuperador de Archivos",
                "Salud de Discos (SMART)",
            ],
            self._switch_page,
        )
        self._switch_page(0)
        self.security_view.refresh_initial_defender_badge()
        self.network_view.refresh_initial_firewall_badge()
        self.recovery_view.refresh_initial_badge()

    def _on_external_recycle_bin_change(self) -> None:
        self._refresh_recycle_bin_button()
        self._update_disk_health_banner()

    def _build_sidebar(self) -> QFrame:
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(235)
        v = QVBoxLayout(sidebar)
        v.setContentsMargins(14, 12, 14, 12)
        v.setSpacing(3)

        brand_title = QLabel("PCleaner")
        brand_title.setObjectName("brandTitle")
        brand_sub = QLabel("Centro de Herramientas")
        brand_sub.setObjectName("brandSub")
        v.addWidget(brand_title)
        v.addWidget(brand_sub)
        v.addSpacing(4)

        # Botones de navegación con emojis únicamente aquí
        nav_entries = [
            (None, "🏠  Inicio", 0),
            ("ESPACIO Y ARCHIVOS", "🧹  Limpieza Rápida", 1),
            (None, "📊  Mapa de Espacio", 2),
            (None, "📦  Archivos Grandes", 3),
            (None, "♻️  Recuperar Archivos", 7),
            (None, "💽  Salud de Discos", 8),
            ("SEGURIDAD Y RED", "🛡️  Malware y Spyware", 4),
            (None, "🔒  Privacidad", 5),
            (None, "🌐  Seguridad de Red", 6),
        ]
        for section_title, text, page_idx in nav_entries:
            if section_title:
                sec_lbl = QLabel(section_title)
                sec_lbl.setObjectName("sidebarSection")
                v.addWidget(sec_lbl)
            btn = QPushButton(text)
            btn.setObjectName("navBtn")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _checked, idx=page_idx: self._switch_page(idx))
            self._nav_buttons[page_idx] = btn
            v.addWidget(btn)

        v.addStretch()

        # Botón de cambio de tema (Modo Claro / Modo Oscuro) en la barra lateral
        self.theme_toggle_btn = QPushButton("☀️  Modo Claro")
        self.theme_toggle_btn.setObjectName("themeToggleBtn")
        self.theme_toggle_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.theme_toggle_btn.setToolTip("Cambiar entre modo claro y modo oscuro")
        self.theme_toggle_btn.clicked.connect(self._toggle_theme)
        v.addWidget(self.theme_toggle_btn)

        # Tarjeta inferior de Papelera de Reciclaje en la barra lateral
        bin_card = QFrame()
        bin_card.setObjectName("sidebarBinCard")
        bin_v = QVBoxLayout(bin_card)
        bin_v.setContentsMargins(10, 10, 10, 10)
        bin_v.setSpacing(7)

        bin_hdr = QHBoxLayout()
        bin_hdr.setSpacing(6)
        bin_lbl = QLabel("Papelera")
        bin_lbl.setObjectName("muted")
        bin_help = HelpButton(
            "Papelera de Windows",
            (
                "Todo lo que limpias con PCleaner se envía primero a la Papelera de Reciclaje "
                "para que puedas restaurarlo si te arrepientes.\n\n"
                "Cuando estés seguro, pulsa 'Vaciar' para liberar el espacio definitivamente en tu disco."
            ),
            badge_text="Reversible",
            badge_kind="safe",
            tooltip="¿Por qué vaciar la papelera?",
        )
        bin_hdr.addWidget(bin_lbl)
        bin_hdr.addStretch()
        bin_hdr.addWidget(bin_help)

        self.smart_empty_bin_btn = QPushButton("🗑️  Vaciar (0 B)")
        self.smart_empty_bin_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.smart_empty_bin_btn.setToolTip("Vacía la Papelera de Windows para liberar espacio definitivo.")
        self.smart_empty_bin_btn.clicked.connect(self._empty_recycle_bin)

        bin_v.addLayout(bin_hdr)
        bin_v.addWidget(self.smart_empty_bin_btn)
        v.addWidget(bin_card)

        return sidebar

    def _build_disk_health_banner(self) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        h = QHBoxLayout(card)
        h.setContentsMargins(14, 10, 14, 10)
        h.setSpacing(10)

        self.health_drive_combo = _AutoRefreshComboBox(before_popup=self._refresh_disks_for_popup)
        self.health_drive_combo.setObjectName("driveCombo")
        self.health_drive_combo.setCursor(Qt.CursorShape.PointingHandCursor)
        self.health_drive_combo.setToolTip("Cambiar de disco o unidad conectada")
        self.health_drive_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        self.health_drive_combo.currentIndexChanged.connect(self._on_health_drive_changed)

        self.health_badge_label = QLabel("Saludable")
        self.health_badge_label.setObjectName("badgeSafe")
        health_help = HelpButton(
            "Estado del Disco",
            (
                "Cambia entre cualquiera de tus discos o unidades USB conectadas desde el selector.\n\n"
                "• Saludable (< 78%): Espacio cómodo para Windows y tus apps.\n"
                "• Moderado (78% - 89%): Conviene limpiar temporales pronto.\n"
                "• Crítico (90% o más): El disco está casi lleno y el PC puede volverse lento."
            ),
            badge_text="Indicador",
            badge_kind="info",
            tooltip="¿Qué significan los colores del disco?",
        )

        self.health_detail_label = QLabel("Calculando espacio...")
        self.health_detail_label.setObjectName("muted")

        self.health_progress = QProgressBar()
        self.health_progress.setFixedWidth(210)
        self.health_progress.setTextVisible(False)
        self.health_progress.setRange(0, 100)
        self.health_progress.setValue(0)

        h.addWidget(self.health_drive_combo)
        h.addWidget(self.health_badge_label)
        h.addWidget(health_help)
        h.addSpacing(6)
        h.addWidget(self.health_detail_label, 1)
        h.addWidget(self.health_progress)
        return card

    def _switch_page(self, index: int) -> None:
        if 0 <= index < self.stack.count():
            self.stack.setCurrentIndex(index)
            for page_idx, btn in self._nav_buttons.items():
                btn.setChecked(page_idx == index)

    def _safety_badge(self, level: SafetyLevel) -> Tuple[str, QColor]:
        table = SAFETY_BADGE_LIGHT if self._theme == "light" else SAFETY_BADGE
        return table[level]

    def _toggle_theme(self) -> None:
        next_theme = "light" if self._theme == "dark" else "dark"
        self._apply_theme(next_theme, persist=True)

    def _apply_theme(self, theme: str, persist: bool = True) -> None:
        self._theme = "light" if theme == "light" else "dark"
        is_light = self._theme == "light"

        self.setStyleSheet(LIGHT_STYLESHEET if is_light else DARK_STYLESHEET)
        set_help_theme(self._theme)
        self.treemap.set_theme(self._theme)
        self.security_view.apply_theme(self._theme)
        self.privacy_view.apply_theme(self._theme)
        self.network_view.apply_theme(self._theme)
        self.recovery_view.apply_theme(self._theme)
        self.disk_health_view.apply_theme(self._theme)

        # Botón ubicado en la barra lateral (único lugar donde se permiten emojis)
        self.theme_toggle_btn.setText("🌙  Modo Oscuro" if is_light else "☀️  Modo Claro")

        # Refrescar colores dinámicos en tablas, árbol y banner de disco
        if self._disks:
            self._update_disk_health_banner()
        if self._root_node is not None:
            self._refresh_tree_root_view()
        if self._filtered_smart_targets:
            self._populate_smart_table(self._filtered_smart_targets)
        if self._filtered_results:
            self._populate_table(self._filtered_results)

        if persist:
            QSettings("UnifySuite", "PCleaner").setValue("theme", self._theme)

    # ------------------------------------------------------------------
    # Vista 0: Limpieza Rápida (Hero 1-Clic + Tarjetas Amigables + Detalle)
    # ------------------------------------------------------------------
    def _build_smart_cleaner_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        # 1. Panel Hero de 1-Clic
        hero_card = QFrame()
        hero_card.setObjectName("heroCard")
        hero_h = QHBoxLayout(hero_card)
        hero_h.setContentsMargins(18, 14, 18, 14)
        hero_h.setSpacing(16)

        hero_text_col = QVBoxLayout()
        hero_text_col.setSpacing(4)

        hero_title_row = QHBoxLayout()
        hero_title_row.setSpacing(8)
        self.hero_title_label = QLabel("Limpieza Rápida")
        self.hero_title_label.setObjectName("heroTitle")
        hero_help = HelpButton(
            "¿Cómo funciona la Limpieza Rápida?",
            (
                "Escanea todo tu equipo buscando archivos temporales, cachés de gráficos (NVIDIA/AMD), "
                "navegadores, juegos, descargas y carpetas pesadas en AppData.\n\n"
                "• Nada se borra de forma permanente: todo se envía a la Papelera de Reciclaje.\n"
                "• Los archivos en uso por Windows o programas abiertos se omiten solos."
            ),
            badge_text="Seguro",
            badge_kind="safe",
            tooltip="¿Qué hace la Limpieza Rápida?",
        )
        hero_title_row.addWidget(self.hero_title_label)
        hero_title_row.addWidget(hero_help)
        hero_title_row.addStretch()

        self.hero_subtitle_label = QLabel("Todo se envía a la Papelera de Reciclaje.")
        self.hero_subtitle_label.setObjectName("heroSubtitle")
        hero_text_col.addLayout(hero_title_row)
        hero_text_col.addWidget(self.hero_subtitle_label)

        hero_btn_col = QHBoxLayout()
        hero_btn_col.setSpacing(10)

        self.smart_scan_btn = QPushButton("Analizar PC")
        self.smart_scan_btn.setObjectName("heroPrimary")
        self.smart_scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.smart_scan_btn.clicked.connect(self._toggle_smart_scan)

        self.smart_clean_btn = QPushButton("Limpiar")
        self.smart_clean_btn.setObjectName("heroClean")
        self.smart_clean_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.smart_clean_btn.setEnabled(False)
        self.smart_clean_btn.clicked.connect(self._execute_smart_clean)

        hero_btn_col.addWidget(self.smart_scan_btn)
        hero_btn_col.addWidget(self.smart_clean_btn)

        hero_h.addLayout(hero_text_col, 1)
        hero_h.addLayout(hero_btn_col)
        layout.addWidget(hero_card)

        # 2. Tarjetas de resumen rápido (limpias, con '?' explicativo)
        stats_row = QHBoxLayout()
        stats_row.setSpacing(10)

        self.smart_safe_val, card_safe = self._make_stat_card(
            "Seguro para liberar",
            "0 B",
            "statSafe",
            help_title="Espacio Seguro para Liberar",
            help_body=(
                "Suma de archivos temporales y cachés que puedes limpiar sin riesgo: "
                "shaders de GPU, navegadores, juegos, Windows Temp y descargas antiguas de Windows Update."
            ),
            help_badge=("Seguro", "safe"),
        )
        self.smart_caution_val, card_caution = self._make_stat_card(
            "Opcional por revisar",
            "0 B",
            "statCaution",
            help_title="Elementos Opcionales",
            help_body=(
                "Instaladores antiguos en Descargas, carpetas pesadas en AppData y entornos de proyectos.\n\n"
                "No se marcan automáticamente: revísalos antes si deseas ganar espacio extra."
            ),
            help_badge=("Revisar", "caution"),
        )
        self.smart_total_val, card_total = self._make_stat_card(
            "Total detectado",
            "0 B",
            "statValue",
            help_title="Total Detectado",
            help_body="Suma combinada de todos los elementos seguros y opcionales encontrados en tu equipo.",
            help_badge=("Resumen", "info"),
        )

        stats_row.addWidget(card_safe, 1)
        stats_row.addWidget(card_caution, 1)
        stats_row.addWidget(card_total, 1)
        layout.addLayout(stats_row)

        # 3. Tarjetas Categorizadas Amigables (1 sola línea limpia + '?')
        groups_header = QHBoxLayout()
        groups_header.setSpacing(8)
        self.groups_title_label = QLabel("Categorías")
        self.groups_title_label.setObjectName("sectionTitle")
        groups_help = HelpButton(
            "Categorías de Limpieza",
            (
                "Marca las categorías que quieras enviar a la Papelera de Reciclaje.\n\n"
                "• Pulsa '?' en cualquier categoría para saber exactamente qué incluye.\n"
                "• Pulsa 'Ver' para inspeccionar cada carpeta individual antes de limpiar."
            ),
            badge_text="Guía",
            badge_kind="info",
            tooltip="¿Cómo usar las categorías?",
        )

        self.smart_select_safe_btn = QPushButton("Solo seguros")
        self.smart_select_safe_btn.setObjectName("ghostBtn")
        self.smart_select_safe_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.smart_select_safe_btn.setEnabled(False)
        self.smart_select_safe_btn.clicked.connect(self._select_all_safe_smart)

        self.smart_unselect_btn = QPushButton("Ninguno")
        self.smart_unselect_btn.setObjectName("ghostBtn")
        self.smart_unselect_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.smart_unselect_btn.setEnabled(False)
        self.smart_unselect_btn.clicked.connect(self._unselect_all_smart)

        self.toggle_details_btn = QPushButton("Ver detalles")
        self.toggle_details_btn.setObjectName("ghostBtn")
        self.toggle_details_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_details_btn.clicked.connect(self._toggle_details_panel)

        groups_header.addWidget(self.groups_title_label)
        groups_header.addWidget(groups_help)
        groups_header.addStretch()
        groups_header.addWidget(self.smart_select_safe_btn)
        groups_header.addWidget(self.smart_unselect_btn)
        groups_header.addWidget(self.toggle_details_btn)
        layout.addLayout(groups_header)

        self.cards_container = QWidget()
        cards_v = QVBoxLayout(self.cards_container)
        cards_v.setContentsMargins(0, 0, 0, 0)
        cards_v.setSpacing(7)

        for spec in _FRIENDLY_GROUPS:
            cards_v.addWidget(self._create_friendly_group_card(spec))

        cards_v.addStretch()
        layout.addWidget(self.cards_container, 1)

        # 4. Panel Desplegable de Lista Detallada (para ver rutas individuales)
        self.details_container = QWidget()
        details_v = QVBoxLayout(self.details_container)
        details_v.setContentsMargins(0, 4, 0, 0)
        details_v.setSpacing(8)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)

        self.smart_search_input = QLineEdit()
        self.smart_search_input.setPlaceholderText("Buscar (nvidia, steam, chrome, temp...)")
        self.smart_search_input.textChanged.connect(self._apply_smart_filters)

        self.smart_user_filter = QComboBox()
        self.smart_user_filter.addItem("Todos los usuarios", "all")
        self.smart_user_filter.currentIndexChanged.connect(self._apply_smart_filters)

        self.smart_cat_filter = QComboBox()
        self.smart_cat_filter.addItem("Todas las categorías", "all")
        self.smart_cat_filter.currentIndexChanged.connect(self._apply_smart_filters)

        self.clear_group_filter_btn = QPushButton("Ver todas")
        self.clear_group_filter_btn.setObjectName("ghostBtn")
        self.clear_group_filter_btn.setVisible(False)
        self.clear_group_filter_btn.clicked.connect(self._clear_group_filter)

        filter_row.addWidget(self.smart_search_input, 1)
        filter_row.addWidget(self.smart_user_filter)
        filter_row.addWidget(self.smart_cat_filter)
        filter_row.addWidget(self.clear_group_filter_btn)
        details_v.addLayout(filter_row)

        self.smart_table = QTableWidget(0, 7)
        self.smart_table.setHorizontalHeaderLabels(
            [
                "Elemento",
                "Usuario",
                "Categoría",
                "Tamaño",
                "Archivos",
                "Seguridad",
                "Info",
            ]
        )
        self.smart_table.setAlternatingRowColors(True)
        self.smart_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.smart_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.smart_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.smart_table.verticalHeader().setVisible(False)
        self.smart_table.setSortingEnabled(True)

        s_hdr = self.smart_table.horizontalHeader()
        s_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        s_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        s_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        s_hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        s_hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        s_hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        s_hdr.setSectionResizeMode(6, QHeaderView.ResizeMode.Fixed)
        self.smart_table.setColumnWidth(6, 48)

        self.smart_table.itemSelectionChanged.connect(self._on_smart_selection_changed)
        self.smart_table.itemChanged.connect(self._on_smart_item_changed)
        details_v.addWidget(self.smart_table, 1)

        detail_card = QFrame()
        detail_card.setObjectName("card")
        d_layout = QHBoxLayout(detail_card)
        d_layout.setContentsMargins(12, 8, 12, 8)
        d_layout.setSpacing(10)

        self.smart_detail_title = QLabel("Selecciona una fila o pulsa '?' para ver detalles.")
        self.smart_detail_title.setObjectName("muted")

        self.smart_detail_help_btn = HelpButton(
            tooltip="Ver qué es y si conviene limpiarlo",
            dynamic_provider=self._get_smart_selected_help,
        )
        self.smart_detail_help_btn.setEnabled(False)

        self.smart_open_btn = QPushButton("Abrir carpeta")
        self.smart_open_btn.setObjectName("ghostBtn")
        self.smart_open_btn.setEnabled(False)
        self.smart_open_btn.clicked.connect(self._open_smart_selected)

        d_layout.addWidget(self.smart_detail_title, 1)
        d_layout.addWidget(self.smart_detail_help_btn)
        d_layout.addWidget(self.smart_open_btn)
        details_v.addWidget(detail_card)

        self.details_container.setVisible(False)
        layout.addWidget(self.details_container, 1)

        self.smart_status_label = QLabel("Listo para analizar.")
        self.smart_status_label.setObjectName("muted")
        layout.addWidget(self.smart_status_label)

        return page

    def _create_friendly_group_card(self, spec: _FriendlyGroupSpec) -> QFrame:
        card = QFrame()
        card.setObjectName("groupCard")
        h = QHBoxLayout(card)
        h.setContentsMargins(14, 10, 14, 10)
        h.setSpacing(10)

        chk = QCheckBox()
        chk.setEnabled(False)
        chk.clicked.connect(lambda checked, k=spec.key: self._on_group_checkbox_clicked(k, checked))

        t_lbl = QLabel(spec.title)
        t_lbl.setObjectName("groupTitle")

        badge_lbl = QLabel(spec.badge_text)
        badge_lbl.setObjectName("badgeSafe" if spec.is_safe_default else "badgeCaution")

        help_btn = HelpButton(
            spec.title,
            spec.help_body,
            badge_text=spec.badge_text,
            badge_kind="safe" if spec.is_safe_default else "caution",
            tooltip=f"¿Qué incluye '{spec.title}'?",
        )

        size_lbl = QLabel("0 B")
        size_lbl.setObjectName("groupSize")
        count_lbl = QLabel("—")
        count_lbl.setObjectName("muted")

        view_btn = QPushButton("Ver")
        view_btn.setObjectName("ghostBtn")
        view_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        view_btn.setEnabled(False)
        view_btn.clicked.connect(lambda _c, k=spec.key: self._show_group_in_detail_table(k))

        h.addWidget(chk)
        h.addWidget(t_lbl)
        h.addWidget(badge_lbl)
        h.addWidget(help_btn)
        h.addStretch()
        h.addWidget(count_lbl)
        h.addSpacing(4)
        h.addWidget(size_lbl)
        h.addSpacing(4)
        h.addWidget(view_btn)

        self._group_widgets[spec.key] = (chk, size_lbl, count_lbl, view_btn)
        return card

    # ------------------------------------------------------------------
    # Vista 1: Mapa de Espacio (Explorador tipo WizTree + Treemap)
    # ------------------------------------------------------------------
    def _build_wiztree_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        scan_card = QFrame()
        scan_card.setObjectName("card")
        scan_layout = QVBoxLayout(scan_card)
        scan_layout.setContentsMargins(12, 10, 12, 10)
        scan_layout.setSpacing(8)

        controls = QHBoxLayout()
        controls.setSpacing(8)

        self.target_combo = QComboBox()
        self.target_combo.setMinimumWidth(280)
        self.target_combo.currentIndexChanged.connect(self._on_target_changed)

        self.folder_btn = QPushButton("Carpeta...")
        self.folder_btn.setObjectName("ghostBtn")
        self.folder_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.folder_btn.clicked.connect(self._choose_folder)

        self.skip_sys_check = QCheckBox("Omitir sistema")
        self.skip_sys_check.setChecked(True)
        self.skip_sys_check.setToolTip("Omite Windows y Program Files para escanear más rápido.")

        skip_sys_help = HelpButton(
            "Omitir carpetas del sistema",
            (
                "Al mantener esta opción activa, se omiten Windows y Program Files.\n\n"
                "• El análisis es mucho más rápido.\n"
                "• Te enfocas solo en carpetas que realmente puedes limpiar sin riesgo."
            ),
            badge_text="Recomendado",
            badge_kind="safe",
            tooltip="¿Qué hace 'Omitir sistema'?",
        )

        self.scan_btn = QPushButton("Analizar")
        self.scan_btn.setObjectName("primary")
        self.scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_btn.setMinimumWidth(115)
        self.scan_btn.clicked.connect(self._toggle_tree_scan)

        controls.addWidget(self.target_combo, 1)
        controls.addWidget(self.folder_btn)
        controls.addWidget(self.skip_sys_check)
        controls.addWidget(skip_sys_help)
        controls.addWidget(self.scan_btn)
        scan_layout.addLayout(controls)

        status_row = QHBoxLayout()
        self.disk_usage_label = QLabel("Elige un disco o carpeta y pulsa Analizar.")
        self.disk_usage_label.setObjectName("muted")
        self.progress_bar = QProgressBar()
        self.progress_bar.setMaximumWidth(210)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        status_row.addWidget(self.disk_usage_label, 1)
        status_row.addWidget(self.progress_bar)
        scan_layout.addLayout(status_row)
        layout.addWidget(scan_card)

        nav_row = QHBoxLayout()
        nav_row.setSpacing(8)
        self.up_level_btn = QPushButton("Subir")
        self.up_level_btn.setObjectName("ghostBtn")
        self.up_level_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.up_level_btn.setEnabled(False)
        self.up_level_btn.clicked.connect(self._navigate_up_treemap)

        self.breadcrumb_label = QLabel("—")
        self.breadcrumb_label.setObjectName("muted")

        self.tree_filter_input = QLineEdit()
        self.tree_filter_input.setMaximumWidth(240)
        self.tree_filter_input.setPlaceholderText("Filtrar...")
        self.tree_filter_input.textChanged.connect(self._refresh_tree_root_view)

        treemap_help = HelpButton(
            "Mapa de Espacio",
            (
                "Los bloques más grandes muestran qué ocupa más espacio en tu disco.\n\n"
                "Colores:\n"
                "• Verde: Temporales o cachés seguros.\n"
                "• Azul / Ámbar: Carpetas o archivos que conviene revisar.\n"
                "• Rojo: Archivos protegidos del sistema.\n\n"
                "Consejo: Haz doble clic en una carpeta del mapa para entrar en ella."
            ),
            badge_text="Guía visual",
            badge_kind="info",
            tooltip="¿Cómo leer el mapa de espacio?",
        )

        nav_row.addWidget(self.up_level_btn)
        nav_row.addWidget(self.breadcrumb_label, 1)
        nav_row.addWidget(self.tree_filter_input)
        nav_row.addWidget(treemap_help)
        layout.addLayout(nav_row)

        splitter = QSplitter(Qt.Orientation.Vertical)

        self.tree = QTreeWidget()
        self.tree.setColumnCount(7)
        self.tree.setHeaderLabels(
            ["Nombre", "Tamaño", "%", "Archivos", "Carpetas", "Seguridad", "Categoría"]
        )
        self.tree.setAlternatingRowColors(True)
        self.tree.setSortingEnabled(True)
        self.tree.sortByColumn(1, Qt.SortOrder.DescendingOrder)
        self.tree.setItemDelegateForColumn(
            2, PercentBarDelegate(self.tree, is_light_fn=lambda: self._theme == "light")
        )

        t_hdr = self.tree.header()
        t_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        t_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        t_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        t_hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        t_hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        t_hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        t_hdr.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.tree.setColumnWidth(0, 310)
        self.tree.setColumnWidth(2, 90)

        self.tree.itemExpanded.connect(self._on_tree_item_expanded)
        self.tree.itemSelectionChanged.connect(self._on_tree_selection_changed)
        self.tree.itemDoubleClicked.connect(self._on_tree_item_double_clicked)

        self.treemap = TreemapWidget()
        self.treemap.node_selected.connect(self._on_treemap_selected)
        self.treemap.folder_activated.connect(self._on_treemap_folder_activated)

        splitter.addWidget(self.tree)
        splitter.addWidget(self.treemap)
        splitter.setSizes([340, 240])
        layout.addWidget(splitter, 1)

        detail_card = QFrame()
        detail_card.setObjectName("card")
        detail_layout = QHBoxLayout(detail_card)
        detail_layout.setContentsMargins(12, 8, 12, 8)
        detail_layout.setSpacing(8)

        self.tree_detail_path = QLabel("Selecciona una carpeta o archivo.")
        self.tree_detail_path.setObjectName("muted")

        self.tree_detail_help_btn = HelpButton(
            tooltip="Ver qué es este elemento y si es seguro borrarlo",
            dynamic_provider=self._get_tree_selected_help,
        )
        self.tree_detail_help_btn.setEnabled(False)

        self.tree_open_btn = QPushButton("Abrir")
        self.tree_open_btn.setObjectName("ghostBtn")
        self.tree_open_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.tree_open_btn.setEnabled(False)
        self.tree_open_btn.clicked.connect(self._open_tree_selected)

        self.tree_clean_cache_btn = QPushButton("Limpiar caché")
        self.tree_clean_cache_btn.setObjectName("success")
        self.tree_clean_cache_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.tree_clean_cache_btn.setEnabled(False)
        self.tree_clean_cache_btn.setToolTip(
            "Limpia el contenido interno de esta carpeta de caché sin borrar la carpeta raíz."
        )
        self.tree_clean_cache_btn.clicked.connect(self._clean_tree_folder_contents)

        self.tree_trash_btn = QPushButton("Papelera")
        self.tree_trash_btn.setObjectName("danger")
        self.tree_trash_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.tree_trash_btn.setEnabled(False)
        self.tree_trash_btn.clicked.connect(self._trash_tree_selected)

        detail_layout.addWidget(self.tree_detail_path, 1)
        detail_layout.addWidget(self.tree_detail_help_btn)
        detail_layout.addWidget(self.tree_open_btn)
        detail_layout.addWidget(self.tree_clean_cache_btn)
        detail_layout.addWidget(self.tree_trash_btn)
        layout.addWidget(detail_card)

        return tab

    # ------------------------------------------------------------------
    # Vista 2: Archivos Grandes (Top Archivos Pesados)
    # ------------------------------------------------------------------
    def _build_top_files_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Buscar archivo...")
        self.search_input.textChanged.connect(self._apply_filters)

        self.min_size_combo = QComboBox()
        self.min_size_combo.addItem("Tamaño: Todos", 0)
        self.min_size_combo.addItem("5 MB+", 5 * 1024 * 1024)
        self.min_size_combo.addItem("25 MB+", 25 * 1024 * 1024)
        self.min_size_combo.addItem("100 MB+", 100 * 1024 * 1024)
        self.min_size_combo.addItem("500 MB+", 500 * 1024 * 1024)
        self.min_size_combo.setCurrentIndex(1)
        self.min_size_combo.currentIndexChanged.connect(self._apply_filters)

        self.safety_filter = QComboBox()
        self.safety_filter.addItem("Seguridad: Todos", "all")
        self.safety_filter.addItem("Seguros", SafetyLevel.SAFE.value)
        self.safety_filter.addItem("Precaución", SafetyLevel.CAUTION.value)
        self.safety_filter.addItem("Protegidos", SafetyLevel.PROTECTED.value)
        self.safety_filter.currentIndexChanged.connect(self._apply_filters)

        self.summary_label = QLabel("0 archivos")
        self.summary_label.setObjectName("muted")

        top_files_help = HelpButton(
            "Archivos Grandes",
            (
                "Lista los archivos individuales más pesados encontrados al analizar un disco "
                "en 'Mapa de Espacio'.\n\n"
                "• Seguro: Temporales o archivos que puedes borrar sin riesgo.\n"
                "• Precaución: Revisa antes de moverlo a la papelera.\n"
                "• Protegido: Archivos críticos del sistema bloqueados por seguridad."
            ),
            badge_text="Guía",
            badge_kind="info",
            tooltip="¿De dónde salen estos archivos?",
        )

        filter_row.addWidget(self.search_input, 1)
        filter_row.addWidget(self.min_size_combo)
        filter_row.addWidget(self.safety_filter)
        filter_row.addWidget(self.summary_label)
        filter_row.addWidget(top_files_help)
        layout.addLayout(filter_row)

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
        layout.addWidget(self.table, 1)

        detail_card = QFrame()
        detail_card.setObjectName("card")
        detail_layout = QHBoxLayout(detail_card)
        detail_layout.setContentsMargins(12, 8, 12, 8)
        detail_layout.setSpacing(8)

        self.detail_path_label = QLabel("Analiza un disco en 'Mapa de Espacio' para ver archivos grandes.")
        self.detail_path_label.setObjectName("muted")

        self.detail_help_btn = HelpButton(
            tooltip="Ver información del archivo seleccionado",
            dynamic_provider=self._get_top_file_selected_help,
        )
        self.detail_help_btn.setEnabled(False)

        self.open_loc_btn = QPushButton("Abrir")
        self.open_loc_btn.setObjectName("ghostBtn")
        self.open_loc_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_loc_btn.setEnabled(False)
        self.open_loc_btn.clicked.connect(self._open_selected_location)

        self.trash_btn = QPushButton("Papelera")
        self.trash_btn.setObjectName("danger")
        self.trash_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.trash_btn.setEnabled(False)
        self.trash_btn.clicked.connect(self._trash_selected_file)

        detail_layout.addWidget(self.detail_path_label, 1)
        detail_layout.addWidget(self.detail_help_btn)
        detail_layout.addWidget(self.open_loc_btn)
        detail_layout.addWidget(self.trash_btn)
        layout.addWidget(detail_card)

        return tab

    @staticmethod
    def _make_stat_card(
        title: str,
        value: str,
        obj_name: str,
        *,
        help_title: str,
        help_body: str,
        help_badge: Tuple[str, str] = ("Info", "info"),
    ) -> Tuple[QLabel, QFrame]:
        return make_stat_card(
            title,
            value,
            obj_name,
            help_title=help_title,
            help_body=help_body,
            help_badge=help_badge,
        )

    # ------------------------------------------------------------------
    # Salud del Disco y Selección de Unidades
    # ------------------------------------------------------------------
    def _load_targets(self, preserve_selection: bool = False) -> None:
        prev_target = self.target_combo.currentData() if preserve_selection else None
        custom_folders: List[Tuple[str, str]] = []
        if preserve_selection:
            existing_mounts = {d.mountpoint for d in self._disks}
            for idx in range(self.target_combo.count()):
                txt = self.target_combo.itemText(idx)
                data = self.target_combo.itemData(idx)
                if txt.startswith("Carpeta: ") and data not in existing_mounts:
                    custom_folders.append((txt, data))

        self._disks = list_available_disks()
        self.target_combo.blockSignals(True)
        self.target_combo.clear()
        for disk in self._disks:
            label = (
                f"{format_disk_display_name(disk)}  —  "
                f"Libre: {format_size(disk.free_bytes)} / {format_size(disk.total_bytes)}"
            )
            self.target_combo.addItem(label, disk.mountpoint)

        user_home = os.path.abspath(os.path.expanduser("~"))
        if os.path.isdir(user_home):
            self.target_combo.addItem(f"Mi Usuario ({user_home})", user_home)
        local_appdata = os.path.join(user_home, "AppData", "Local")
        if os.path.isdir(local_appdata):
            self.target_combo.addItem(f"Mi AppData\\Local ({local_appdata})", local_appdata)
        users_dir = os.path.join(os.path.splitdrive(user_home)[0] or "C:", os.sep, "Users")
        if os.path.isdir(users_dir):
            self.target_combo.addItem(f"Todos los Usuarios ({users_dir})", users_dir)

        for txt, data in custom_folders:
            self.target_combo.addItem(txt, data)

        if prev_target:
            for idx in range(self.target_combo.count()):
                if self.target_combo.itemData(idx) == prev_target:
                    self.target_combo.setCurrentIndex(idx)
                    break

        self.target_combo.blockSignals(False)
        self._populate_health_drive_combo(self._selected_disk_mount)
        self._update_disk_health_banner(self._selected_disk_mount)
        if not preserve_selection:
            self._on_target_changed()

    def _populate_health_drive_combo(self, preferred_mount: Optional[str] = None) -> None:
        target_mount = preferred_mount or self._selected_disk_mount
        self.health_drive_combo.blockSignals(True)
        self.health_drive_combo.clear()
        selected_idx = 0
        for idx, disk in enumerate(self._disks):
            self.health_drive_combo.addItem(format_disk_display_name(disk), disk.mountpoint)
            if target_mount and disk.mountpoint == target_mount:
                selected_idx = idx
        if self._disks:
            self.health_drive_combo.setCurrentIndex(selected_idx)
            self._selected_disk_mount = self._disks[selected_idx].mountpoint
        self.health_drive_combo.blockSignals(False)

    def _refresh_disks_for_popup(self) -> None:
        """Detecta unidades conectadas o desconectadas justo antes de abrir el selector."""
        latest = list_available_disks()
        if not latest:
            return
        old_sig = [(d.mountpoint, d.label, d.is_removable) for d in self._disks]
        new_sig = [(d.mountpoint, d.label, d.is_removable) for d in latest]
        if old_sig != new_sig:
            self._load_targets(preserve_selection=True)
        else:
            self._disks = latest

    def _on_health_drive_changed(self) -> None:
        mount = self.health_drive_combo.currentData()
        if not mount:
            return
        self._selected_disk_mount = mount
        self._update_disk_health_banner(mount)

        # Sincronizar el selector de Mapa de Espacio si no hay un análisis en curso
        if not (self._tree_worker and self._tree_worker.isRunning()):
            for idx in range(self.target_combo.count()):
                if self.target_combo.itemData(idx) == mount:
                    if self.target_combo.currentIndex() != idx:
                        self.target_combo.blockSignals(True)
                        self.target_combo.setCurrentIndex(idx)
                        self.target_combo.blockSignals(False)
                        self._sync_wiztree_disk_usage_label(mount)
                    break

    def _sync_wiztree_disk_usage_label(self, mount: str) -> None:
        for disk in self._disks:
            if disk.mountpoint == mount:
                self.disk_usage_label.setText(
                    f"{format_disk_display_name(disk)} — Usado: {format_size(disk.used_bytes)} "
                    f"({disk.percent:.1f}%) · Libre: {format_size(disk.free_bytes)}"
                )
                self.progress_bar.setRange(0, 100)
                self.progress_bar.setValue(int(disk.percent))
                return

    def _update_disk_health_banner(self, preferred_mount: Optional[str] = None) -> None:
        self._disks = list_available_disks() or self._disks
        if not self._disks:
            return
        want_mount = preferred_mount or self._selected_disk_mount
        disk = self._disks[0]
        if want_mount:
            for d in self._disks:
                if d.mountpoint == want_mount:
                    disk = d
                    break

        self._selected_disk_mount = disk.mountpoint
        if self.health_drive_combo.count() != len(self._disks) or self.health_drive_combo.currentData() != disk.mountpoint:
            self._populate_health_drive_combo(disk.mountpoint)

        pct = disk.percent
        self.health_detail_label.setText(
            f"{format_size(disk.free_bytes)} libres de {format_size(disk.total_bytes)} ({pct:.0f}% usado)"
        )
        self.health_progress.setValue(int(pct))

        if pct >= 90.0:
            self.health_badge_label.setText("Crítico")
            self.health_badge_label.setObjectName("badgeDanger")
            chunk_color = "#EF4444"
        elif pct >= 78.0:
            self.health_badge_label.setText("Moderado")
            self.health_badge_label.setObjectName("badgeCaution")
            chunk_color = "#F59E0B"
        else:
            self.health_badge_label.setText("Saludable")
            self.health_badge_label.setObjectName("badgeSafe")
            chunk_color = "#10B981"

        self.health_badge_label.style().unpolish(self.health_badge_label)
        self.health_badge_label.style().polish(self.health_badge_label)
        self.health_progress.setStyleSheet(
            f"QProgressBar::chunk {{ background-color: {chunk_color}; border-radius: 4px; }}"
        )

    def _on_target_changed(self) -> None:
        target = self.target_combo.currentData()
        if not target:
            return
        for disk in self._disks:
            if disk.mountpoint == target:
                self._update_disk_health_banner(disk.mountpoint)
                self._sync_wiztree_disk_usage_label(disk.mountpoint)
                return
        self.disk_usage_label.setText(f"Carpeta objetivo: {target}")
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
        for idx in range(self.target_combo.count()):
            if self.target_combo.itemData(idx) == folder:
                self.target_combo.setCurrentIndex(idx)
                return
        self.target_combo.addItem(f"Carpeta: {folder}", folder)
        self.target_combo.setCurrentIndex(self.target_combo.count() - 1)

    # ------------------------------------------------------------------
    # Mapa de Espacio (WizTree + Treemap, sin emojis)
    # ------------------------------------------------------------------
    def _toggle_tree_scan(self) -> None:
        if self._tree_worker and self._tree_worker.isRunning():
            self._tree_worker.cancel()
            self.scan_btn.setEnabled(False)
            self.scan_btn.setText("Deteniendo...")
            return

        target = self.target_combo.currentData()
        if not target or not os.path.exists(target):
            QMessageBox.warning(self, "Ruta no válida", "La unidad o carpeta seleccionada no existe.")
            return

        self._root_node = None
        self._active_treemap_folder = None
        self._node_by_path.clear()
        self.tree.clear()
        self.treemap.set_folder(None)
        self._reset_tree_detail()

        self._all_results = []
        self._filtered_results = []
        self.table.setRowCount(0)
        self._reset_detail_panel()

        self.scan_btn.setText("Detener")
        self.target_combo.setEnabled(False)
        self.folder_btn.setEnabled(False)
        self.skip_sys_check.setEnabled(False)
        self.progress_bar.setRange(0, 0)
        self.disk_usage_label.setText(f"Escaneando estructura de carpetas en {target}...")

        self._tree_worker = TreeScanWorker(
            root_path=target,
            min_file_size_bytes=1 * 1024 * 1024,
            max_file_results=500,
            skip_system_dirs=self.skip_sys_check.isChecked(),
        )
        self._tree_worker.progress.connect(self._on_tree_scan_progress)
        self._tree_worker.finished_tree.connect(self._on_tree_scan_finished)
        self._tree_worker.start()

    def _on_tree_scan_progress(self, scanned: int, skipped: int, current_dir: str) -> None:
        short_dir = current_dir if len(current_dir) <= 65 else "..." + current_dir[-62:]
        self.disk_usage_label.setText(
            f"Revisados: {scanned:,} archivos · Omitidas: {skipped} · {short_dir}"
        )

    def _on_tree_scan_finished(
        self,
        root_node: FolderNode,
        top_files: List[ScannedFile],
        scanned: int,
        skipped: int,
        restricted: int,
        cancelled: bool,
    ) -> None:
        self._root_node = root_node
        self._active_treemap_folder = root_node
        self._index_nodes(root_node)

        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("Analizar")
        self.target_combo.setEnabled(True)
        self.folder_btn.setEnabled(True)
        self.skip_sys_check.setEnabled(True)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(100 if not cancelled else 0)

        status = "Detenido" if cancelled else "Listo"
        extra = f" · {restricted} sin permisos" if restricted > 0 else ""
        self.disk_usage_label.setText(
            f"{status}: {format_size(root_node.total_size)} en {scanned:,} archivos "
            f"({root_node.subdirs_count:,} carpetas){extra}."
        )

        self._refresh_tree_root_view()
        self._set_treemap_folder(root_node)

        self._all_results = top_files
        self._apply_filters()

        self.hub_view.update_tool_badge("wiztree", format_size(root_node.total_size), "hubCatBadge")
        if top_files:
            self.hub_view.update_tool_badge("top_files", f"{len(top_files)} arch.", "hubCatBadge")

    def _index_nodes(self, root_node: FolderNode) -> None:
        self._node_by_path.clear()
        stack = [root_node]
        while stack:
            n = stack.pop()
            self._node_by_path[n.path] = n
            stack.extend(n.child_dirs)

    def _refresh_tree_root_view(self) -> None:
        self.tree.setSortingEnabled(False)
        self.tree.clear()
        if not self._root_node:
            self.tree.setSortingEnabled(True)
            return

        query = self.tree_filter_input.text().strip().lower()
        if query:
            matches: List[Tuple[object, int]] = []
            stack = [self._root_node]
            while stack:
                node = stack.pop()
                if node is not self._root_node and query in node.name.lower():
                    matches.append((node, max(1, self._root_node.total_size)))
                for f in node.top_files:
                    if query in f.name.lower():
                        matches.append((f, max(1, self._root_node.total_size)))
                stack.extend(node.child_dirs)

            matches.sort(
                key=lambda pair: pair[0].total_size if isinstance(pair[0], FolderNode) else pair[0].size_bytes,
                reverse=True,
            )
            for payload, ref_size in matches[:300]:
                if isinstance(payload, FolderNode):
                    self.tree.addTopLevelItem(self._make_folder_tree_item(payload, ref_size))
                else:
                    self.tree.addTopLevelItem(self._make_file_tree_item(payload, ref_size))
        else:
            root_item = self._make_folder_tree_item(self._root_node, max(1, self._root_node.total_size))
            self.tree.addTopLevelItem(root_item)
            self._populate_folder_tree_children(root_item, self._root_node)
            root_item.setExpanded(True)

        self.tree.setSortingEnabled(True)
        self.tree.sortByColumn(1, Qt.SortOrder.DescendingOrder)

    def _make_folder_tree_item(self, node: FolderNode, parent_total: int) -> NumericTreeWidgetItem:
        pct = (node.total_size / max(1, parent_total)) * 100.0
        safety = node.safety
        badge_text, badge_color = self._safety_badge(safety.level if safety else SafetyLevel.CAUTION)
        category = safety.category if safety else "Carpeta"
        guide = f"{category}: {safety.reason}" if safety else "Carpeta"

        item = NumericTreeWidgetItem(
            [
                node.name,
                format_size(node.total_size),
                f"{pct:.1f}%",
                f"{node.total_files_count:,}",
                f"{node.subdirs_count:,}",
                badge_text,
                category,
            ]
        )
        item.setData(0, _ROLE_PAYLOAD, node)
        item.setData(0, _ROLE_LOADED, False)
        item.setData(1, _ROLE_SORT, node.total_size)
        item.setData(2, _ROLE_SORT, pct)
        item.setData(2, _ROLE_PERCENT, pct)
        item.setData(3, _ROLE_SORT, node.total_files_count)
        item.setData(4, _ROLE_SORT, node.subdirs_count)
        item.setTextAlignment(1, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        item.setTextAlignment(2, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        item.setTextAlignment(3, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        item.setTextAlignment(4, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        bold = QFont()
        bold.setBold(True)
        item.setFont(0, bold)
        folder_color = QColor("#0F172A") if self._theme == "light" else QColor("#F8FAFC")
        item.setForeground(0, folder_color)
        item.setForeground(5, badge_color)
        item.setFont(5, bold)
        item.setToolTip(0, node.path)
        item.setToolTip(6, guide)

        if node.child_dirs or node.top_files:
            item.addChild(NumericTreeWidgetItem(["Cargando..."]))
        return item

    def _make_file_tree_item(self, file_item: ScannedFile, parent_total: int) -> NumericTreeWidgetItem:
        pct = (file_item.size_bytes / max(1, parent_total)) * 100.0
        badge_text, badge_color = self._safety_badge(file_item.safety.level)
        category = file_item.safety.category
        guide = f"{category}: {file_item.safety.reason}"

        item = NumericTreeWidgetItem(
            [
                file_item.name,
                format_size(file_item.size_bytes),
                f"{pct:.1f}%",
                "1",
                "0",
                badge_text,
                category,
            ]
        )
        item.setData(0, _ROLE_PAYLOAD, file_item)
        item.setData(0, _ROLE_LOADED, True)
        item.setData(1, _ROLE_SORT, file_item.size_bytes)
        item.setData(2, _ROLE_SORT, pct)
        item.setData(2, _ROLE_PERCENT, pct)
        item.setData(3, _ROLE_SORT, 1)
        item.setData(4, _ROLE_SORT, 0)
        item.setTextAlignment(1, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        item.setTextAlignment(2, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        item.setTextAlignment(3, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        item.setTextAlignment(4, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        bold = QFont()
        bold.setBold(True)
        file_color = QColor("#334155") if self._theme == "light" else QColor("#CBD5E1")
        item.setForeground(0, file_color)
        item.setForeground(5, badge_color)
        item.setFont(5, bold)
        item.setToolTip(0, file_item.path)
        item.setToolTip(6, guide)
        return item

    def _populate_folder_tree_children(self, tree_item: QTreeWidgetItem, node: FolderNode) -> None:
        if tree_item.data(0, _ROLE_LOADED):
            return
        tree_item.takeChildren()
        parent_total = max(1, node.total_size)
        for child_dir in node.child_dirs:
            tree_item.addChild(self._make_folder_tree_item(child_dir, parent_total))
        for f in node.top_files:
            tree_item.addChild(self._make_file_tree_item(f, parent_total))
        tree_item.setData(0, _ROLE_LOADED, True)

    def _on_tree_item_expanded(self, item: QTreeWidgetItem) -> None:
        payload = item.data(0, _ROLE_PAYLOAD)
        if isinstance(payload, FolderNode):
            self._populate_folder_tree_children(item, payload)

    def _set_treemap_folder(self, folder: Optional[FolderNode]) -> None:
        self._active_treemap_folder = folder
        self.treemap.set_folder(folder)
        if folder:
            self.breadcrumb_label.setText(f"{folder.path}  ({format_size(folder.total_size)})")
            can_up = bool(
                folder.parent_path
                and self._root_node
                and folder.path != self._root_node.path
                and folder.parent_path in self._node_by_path
            )
            self.up_level_btn.setEnabled(can_up)
        else:
            self.breadcrumb_label.setText("—")
            self.up_level_btn.setEnabled(False)

    def _navigate_up_treemap(self) -> None:
        if not self._active_treemap_folder or not self._active_treemap_folder.parent_path:
            return
        parent = self._node_by_path.get(self._active_treemap_folder.parent_path)
        if parent:
            self._set_treemap_folder(parent)
            self._update_tree_detail(parent)

    def _on_tree_selection_changed(self) -> None:
        selected = self.tree.selectedItems()
        if not selected:
            self._reset_tree_detail()
            return
        payload = selected[0].data(0, _ROLE_PAYLOAD)
        self._update_tree_detail(payload)
        if isinstance(payload, FolderNode):
            self._set_treemap_folder(payload)
            self.treemap.set_selected_path(payload.path)
        elif isinstance(payload, ScannedFile):
            parent = self._node_by_path.get(payload.directory)
            if parent and parent is not self._active_treemap_folder:
                self._set_treemap_folder(parent)
            self.treemap.set_selected_path(payload.path)

    def _on_tree_item_double_clicked(self, item: QTreeWidgetItem, _col: int) -> None:
        payload = item.data(0, _ROLE_PAYLOAD)
        if isinstance(payload, ScannedFile):
            self._reveal_path_with_feedback(payload.path)

    def _on_treemap_selected(self, payload: object) -> None:
        self._update_tree_detail(payload)

    def _on_treemap_folder_activated(self, payload: object) -> None:
        if isinstance(payload, FolderNode):
            self._set_treemap_folder(payload)
            self._update_tree_detail(payload)

    def _reset_tree_detail(self) -> None:
        self._selected_tree_payload = None
        self.tree_detail_path.setText("Selecciona una carpeta o archivo.")
        self.tree_detail_help_btn.setEnabled(False)
        self.tree_open_btn.setEnabled(False)
        self.tree_clean_cache_btn.setEnabled(False)
        self.tree_trash_btn.setEnabled(False)

    def _update_tree_detail(self, payload: object) -> None:
        if isinstance(payload, FolderNode):
            self._selected_tree_payload = payload
            safety = payload.safety
            badge = SAFETY_BADGE[safety.level][0] if safety else "Precaución"
            can_del = bool(safety and safety.can_delete and safety.level != SafetyLevel.PROTECTED)
            is_safe_folder = bool(safety and safety.level == SafetyLevel.SAFE and safety.can_delete)

            self.tree_detail_path.setText(
                f"[{badge}] {payload.path}  ({format_size(payload.total_size)} · {payload.total_files_count:,} archivos)"
            )
            self.tree_detail_help_btn.setEnabled(True)
            self.tree_open_btn.setEnabled(True)
            self.tree_clean_cache_btn.setEnabled(is_safe_folder)
            self.tree_trash_btn.setEnabled(can_del)
        elif isinstance(payload, ScannedFile):
            self._selected_tree_payload = payload
            badge = SAFETY_BADGE[payload.safety.level][0]
            self.tree_detail_path.setText(f"[{badge}] {payload.path}  ({format_size(payload.size_bytes)})")
            self.tree_detail_help_btn.setEnabled(True)
            self.tree_open_btn.setEnabled(True)
            self.tree_clean_cache_btn.setEnabled(False)
            self.tree_trash_btn.setEnabled(payload.safety.can_delete)
        else:
            self._reset_tree_detail()

    def _get_tree_selected_help(self):
        payload = self._get_tree_selected_payload()
        if isinstance(payload, FolderNode):
            safety = payload.safety
            level = safety.level if safety else SafetyLevel.CAUTION
            badge = SAFETY_BADGE[level][0]
            category = safety.category if safety else "Carpeta"
            reason = safety.reason if safety else "Carpeta de usuario."
            body = (
                f"Categoría: {category}\n"
                f"Tamaño: {format_size(payload.total_size)} ({payload.total_files_count:,} archivos)\n\n"
                f"{reason}"
            )
            return (
                payload.name,
                body,
                badge,
                _safety_badge_kind(level),
                payload.path,
                "Abrir carpeta",
                lambda p=payload.path: self._reveal_path_with_feedback(p),
            )
        if isinstance(payload, ScannedFile):
            level = payload.safety.level
            badge = SAFETY_BADGE[level][0]
            body = (
                f"Categoría: {payload.safety.category}\n"
                f"Tamaño: {format_size(payload.size_bytes)}\n\n"
                f"{payload.safety.reason}"
            )
            return (
                payload.name,
                body,
                badge,
                _safety_badge_kind(level),
                payload.path,
                "Abrir ubicación",
                lambda p=payload.path: self._reveal_path_with_feedback(p),
            )
        return None

    def _get_tree_selected_payload(self) -> object:
        if self._selected_tree_payload is not None:
            return self._selected_tree_payload
        selected = self.tree.selectedItems()
        if selected:
            return selected[0].data(0, _ROLE_PAYLOAD)
        return None

    def _open_tree_selected(self) -> None:
        payload = self._get_tree_selected_payload()
        if isinstance(payload, (FolderNode, ScannedFile)):
            self._reveal_path_with_feedback(payload.path)

    def _clean_tree_folder_contents(self) -> None:
        payload = self._get_tree_selected_payload()
        if not isinstance(payload, FolderNode):
            return
        reply = QMessageBox.question(
            self,
            "Limpiar caché interna",
            (
                f"¿Limpiar el contenido de '{payload.name}' ({format_size(payload.total_size)}) "
                "enviándolo a la Papelera de Reciclaje?\n\n"
                "La carpeta raíz se conservará y cualquier archivo en uso se omitirá automáticamente."
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        res = clean_directory_contents_to_recycle_bin(payload.path)
        if not res.success:
            QMessageBox.warning(self, "No se pudo limpiar", res.message)
            return

        QMessageBox.information(
            self,
            "Limpieza completada",
            f"{res.message}\nEspacio enviado a la papelera: {format_size(res.bytes_freed)}",
        )
        self._deduct_folder_size(payload, res.bytes_freed)
        payload.child_dirs = [c for c in payload.child_dirs if os.path.exists(c.path)]
        payload.top_files = [f for f in payload.top_files if os.path.exists(f.path)]
        self._refresh_tree_root_view()
        self._set_treemap_folder(payload)
        self._refresh_recycle_bin_button()
        self._update_disk_health_banner()

    def _trash_tree_selected(self) -> None:
        payload = self._get_tree_selected_payload()
        if not isinstance(payload, (FolderNode, ScannedFile)):
            return

        if isinstance(payload, FolderNode):
            safety = payload.safety
            size_bytes = payload.total_size
            kind_lbl = "carpeta completa"
        else:
            safety = payload.safety
            size_bytes = payload.size_bytes
            kind_lbl = "archivo"

        if not safety or not safety.can_delete or safety.level == SafetyLevel.PROTECTED:
            QMessageBox.warning(
                self,
                "Protegido",
                f"Eliminación bloqueada por seguridad:\n\n{safety.reason if safety else ''}",
            )
            return

        reply = QMessageBox.warning(
            self,
            "Enviar a la Papelera de Reciclaje",
            (
                f"Vas a enviar esta {kind_lbl} a la Papelera de Reciclaje:\n"
                f"{payload.path}\n"
                f"Tamaño: {format_size(size_bytes)}\n\n"
                f"Guía: {safety.reason}\n\n"
                "¿Deseas continuar?"
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        res = move_to_recycle_bin(payload.path)
        if not res.success:
            QMessageBox.warning(self, "No se pudo mover", res.message)
            return

        if isinstance(payload, FolderNode):
            self._remove_folder_from_tree(payload)
        else:
            self._remove_file_from_tree(payload)

        self.disk_usage_label.setText(
            f"Enviado a la Papelera: {payload.name} ({format_size(size_bytes)} liberados)."
        )
        self._refresh_recycle_bin_button()
        self._update_disk_health_banner()

    def _deduct_folder_size(self, folder: FolderNode, bytes_removed: int) -> None:
        if bytes_removed <= 0:
            return
        cur: Optional[FolderNode] = folder
        while cur is not None:
            cur.total_size = max(0, cur.total_size - bytes_removed)
            cur = self._node_by_path.get(cur.parent_path) if cur.parent_path else None

    def _remove_folder_from_tree(self, folder: FolderNode) -> None:
        self._deduct_folder_size(folder, folder.total_size)
        if folder.parent_path and folder.parent_path in self._node_by_path:
            parent = self._node_by_path[folder.parent_path]
            parent.child_dirs = [c for c in parent.child_dirs if c.path != folder.path]
            self._set_treemap_folder(parent)
        self._all_results = [f for f in self._all_results if not f.path.startswith(folder.path + os.sep)]
        self._apply_filters()
        self._refresh_tree_root_view()

    def _remove_file_from_tree(self, file_item: ScannedFile) -> None:
        parent = self._node_by_path.get(file_item.directory)
        if parent:
            parent.own_files_size = max(0, parent.own_files_size - file_item.size_bytes)
            parent.own_files_count = max(0, parent.own_files_count - 1)
            parent.top_files = [f for f in parent.top_files if f.path != file_item.path]
            self._deduct_folder_size(parent, file_item.size_bytes)
            self._set_treemap_folder(parent)
        self._all_results = [f for f in self._all_results if f.path != file_item.path]
        self._apply_filters()
        self._refresh_tree_root_view()

    # ------------------------------------------------------------------
    # Lógica de Limpieza Rápida (Tarjetas + Tabla Detallada sincronizadas)
    # ------------------------------------------------------------------
    def _set_details_mode(self, show_details: bool) -> None:
        self.details_container.setVisible(show_details)
        self.cards_container.setVisible(not show_details)
        self.toggle_details_btn.setText("Volver a categorías" if show_details else "Ver detalles")
        if not show_details:
            self.groups_title_label.setText("Categorías")
        elif self._active_group_filter:
            group_title = next(
                (s.title for s in _FRIENDLY_GROUPS if s.key == self._active_group_filter),
                "Detalles",
            )
            self.groups_title_label.setText(f"Detalles · {group_title}")
        else:
            self.groups_title_label.setText("Detalles")

    def _toggle_details_panel(self) -> None:
        show_details = not self.details_container.isVisible()
        if not show_details:
            self._active_group_filter = None
            self.clear_group_filter_btn.setVisible(False)
        self._set_details_mode(show_details)
        if show_details:
            self._apply_smart_filters()

    def _show_group_in_detail_table(self, group_key: str) -> None:
        self._active_group_filter = group_key
        self.clear_group_filter_btn.setVisible(True)
        self._set_details_mode(True)
        self._apply_smart_filters()

    def _clear_group_filter(self) -> None:
        self._active_group_filter = None
        self.clear_group_filter_btn.setVisible(False)
        if self.details_container.isVisible():
            self.groups_title_label.setText("Detalles")
        self._apply_smart_filters()

    def _on_group_checkbox_clicked(self, group_key: str, checked: bool) -> None:
        for t in self._smart_targets:
            if not t.safety.can_delete or t.safety.level == SafetyLevel.PROTECTED:
                continue
            if _classify_target_into_group(t) == group_key:
                if checked:
                    self._checked_target_ids.add(t.id)
                else:
                    self._checked_target_ids.discard(t.id)
        self._sync_table_checks_from_set()
        self._refresh_group_cards()
        self._update_smart_clean_button()

    def _toggle_smart_scan(self) -> None:
        if self._smart_scan_worker and self._smart_scan_worker.isRunning():
            self._smart_scan_worker.cancel()
            self.smart_scan_btn.setEnabled(False)
            self.smart_scan_btn.setText("Deteniendo...")
            return

        self._smart_targets = []
        self._filtered_smart_targets = []
        self._checked_target_ids.clear()
        self._active_group_filter = None
        self.clear_group_filter_btn.setVisible(False)
        self.smart_table.setRowCount(0)
        self.smart_select_safe_btn.setEnabled(False)
        self.smart_unselect_btn.setEnabled(False)
        self.smart_clean_btn.setEnabled(False)
        self._refresh_group_cards()

        self.smart_scan_btn.setText("Detener")
        self.hero_title_label.setText("Analizando tu PC...")
        self.hero_subtitle_label.setText("Buscando temporales y cachés en el equipo.")
        self.smart_status_label.setText("Analizando...")

        self._smart_scan_worker = SmartCleanScanWorker(min_appdata_folder_bytes=30 * 1024 * 1024)
        self._smart_scan_worker.progress.connect(self.smart_status_label.setText)
        self._smart_scan_worker.finished_smart_scan.connect(self._on_smart_scan_finished)
        self._smart_scan_worker.start()

    def _on_smart_scan_finished(self, targets: List[CleanTarget], cancelled: bool) -> None:
        self._smart_targets = targets
        self._checked_target_ids = {
            t.id
            for t in targets
            if t.safety.level == SafetyLevel.SAFE and t.safety.can_delete
        }
        self.smart_scan_btn.setEnabled(True)
        self.smart_scan_btn.setText("Reanalizar")

        users = sorted({t.user_profile for t in targets})
        cats = sorted({t.category for t in targets})

        self.smart_user_filter.blockSignals(True)
        self.smart_user_filter.clear()
        self.smart_user_filter.addItem("Todos los usuarios", "all")
        for u in users:
            self.smart_user_filter.addItem(u, u)
        self.smart_user_filter.blockSignals(False)

        self.smart_cat_filter.blockSignals(True)
        self.smart_cat_filter.clear()
        self.smart_cat_filter.addItem("Todas las categorías", "all")
        for c in cats:
            self.smart_cat_filter.addItem(c, c)
        self.smart_cat_filter.blockSignals(False)

        self._update_smart_stats()
        self._refresh_group_cards()
        self._apply_smart_filters()

        has_items = len(targets) > 0
        self.smart_select_safe_btn.setEnabled(has_items)
        self.smart_unselect_btn.setEnabled(has_items)
        self._update_smart_clean_button()

        prefix = "Detenido" if cancelled else "Listo"
        self.smart_status_label.setText(f"{prefix}: {len(targets)} ubicaciones encontradas.")

    def _update_smart_stats(self) -> None:
        safe_bytes = sum(t.size_bytes for t in self._smart_targets if t.safety.level == SafetyLevel.SAFE)
        caution_bytes = sum(t.size_bytes for t in self._smart_targets if t.safety.level == SafetyLevel.CAUTION)
        total_bytes = sum(t.size_bytes for t in self._smart_targets)
        self.smart_safe_val.setText(format_size(safe_bytes))
        self.smart_caution_val.setText(format_size(caution_bytes))
        self.smart_total_val.setText(format_size(total_bytes))

        if safe_bytes > 0:
            self.hero_title_label.setText(f"{format_size(safe_bytes)} seguros para liberar")
            if caution_bytes > 0:
                self.hero_subtitle_label.setText(f"+ {format_size(caution_bytes)} opcionales por revisar.")
            else:
                self.hero_subtitle_label.setText("Todo se envía a la Papelera de Reciclaje.")
        elif total_bytes > 0:
            self.hero_title_label.setText(f"{format_size(total_bytes)} opcionales por revisar")
            self.hero_subtitle_label.setText("No hay basura temporal crítica pendiente.")
        else:
            self.hero_title_label.setText("Tu PC está limpio")
            self.hero_subtitle_label.setText("Sin temporales relevantes pendientes.")

        if safe_bytes > 0:
            self.hub_view.update_tool_badge("cleaner", f"{format_size(safe_bytes)} seguros", "badgeSafe")
        elif total_bytes > 0:
            self.hub_view.update_tool_badge("cleaner", f"{format_size(total_bytes)} opcional", "badgeCaution")
        else:
            self.hub_view.update_tool_badge("cleaner", "Limpio", "badgeSafe")

    def _refresh_group_cards(self) -> None:
        grouped: Dict[str, List[CleanTarget]] = {spec.key: [] for spec in _FRIENDLY_GROUPS}
        for t in self._smart_targets:
            g_key = _classify_target_into_group(t)
            grouped.setdefault(g_key, []).append(t)

        for spec in _FRIENDLY_GROUPS:
            chk, size_lbl, count_lbl, view_btn = self._group_widgets[spec.key]
            items = grouped.get(spec.key, [])
            deletable = [t for t in items if t.safety.can_delete and t.safety.level != SafetyLevel.PROTECTED]
            total_sz = sum(t.size_bytes for t in items)

            size_lbl.setText(format_size(total_sz))
            if not items:
                count_lbl.setText("—")
            elif len(items) == 1:
                count_lbl.setText("1 ruta")
            else:
                count_lbl.setText(f"{len(items)} rutas")
            view_btn.setEnabled(len(items) > 0)

            chk.blockSignals(True)
            if not deletable:
                chk.setEnabled(False)
                chk.setCheckState(Qt.CheckState.Unchecked)
            else:
                chk.setEnabled(True)
                checked_count = sum(1 for t in deletable if t.id in self._checked_target_ids)
                if checked_count == 0:
                    chk.setCheckState(Qt.CheckState.Unchecked)
                elif checked_count == len(deletable):
                    chk.setCheckState(Qt.CheckState.Checked)
                else:
                    chk.setCheckState(Qt.CheckState.PartiallyChecked)
            chk.blockSignals(False)

    def _apply_smart_filters(self) -> None:
        query = self.smart_search_input.text().strip().lower()
        user_val = self.smart_user_filter.currentData()
        cat_val = self.smart_cat_filter.currentData()

        filtered: List[CleanTarget] = []
        for t in self._smart_targets:
            if self._active_group_filter and _classify_target_into_group(t) != self._active_group_filter:
                continue
            if user_val != "all" and t.user_profile != user_val:
                continue
            if cat_val != "all" and t.category != cat_val:
                continue
            if query:
                haystack = f"{t.title} {t.path} {t.category} {t.user_profile} {t.what_is_it}".lower()
                if query not in haystack:
                    continue
            filtered.append(t)

        self._filtered_smart_targets = filtered
        self._populate_smart_table(filtered)

    def _populate_smart_table(self, targets: List[CleanTarget]) -> None:
        self.smart_table.blockSignals(True)
        self.smart_table.setSortingEnabled(False)
        self.smart_table.clearContents()
        self.smart_table.setRowCount(0)
        self.smart_table.setRowCount(len(targets))

        bold = QFont()
        bold.setBold(True)

        for row, t in enumerate(targets):
            title_item = QTableWidgetItem(t.title)
            title_item.setData(_ROLE_PAYLOAD, t.id)
            title_item.setToolTip(t.path)
            if t.safety.can_delete and t.safety.level != SafetyLevel.PROTECTED:
                title_item.setFlags(title_item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                title_item.setCheckState(
                    Qt.CheckState.Checked if t.id in self._checked_target_ids else Qt.CheckState.Unchecked
                )
            else:
                title_item.setFlags(title_item.flags() & ~Qt.ItemFlag.ItemIsUserCheckable)

            user_item = QTableWidgetItem(t.user_profile)
            cat_item = QTableWidgetItem(t.category)
            size_item = SizeTableItem(t.size_bytes)
            files_item = SizeTableItem(t.file_count, f"{t.file_count:,}")

            badge_text, badge_color = self._safety_badge(t.safety.level)
            safety_item = QTableWidgetItem(badge_text)
            safety_item.setForeground(badge_color)
            safety_item.setFont(bold)

            info_placeholder = QTableWidgetItem("")
            info_placeholder.setFlags(info_placeholder.flags() & ~Qt.ItemFlag.ItemIsSelectable)

            self.smart_table.setItem(row, 0, title_item)
            self.smart_table.setItem(row, 1, user_item)
            self.smart_table.setItem(row, 2, cat_item)
            self.smart_table.setItem(row, 3, size_item)
            self.smart_table.setItem(row, 4, files_item)
            self.smart_table.setItem(row, 5, safety_item)
            self.smart_table.setItem(row, 6, info_placeholder)

            # Botón '?' compacto por fila para ver explicación bajo demanda
            cell_box = QWidget()
            cell_box.setObjectName("transparentHost")
            cell_l = QHBoxLayout(cell_box)
            cell_l.setContentsMargins(0, 0, 0, 0)
            cell_l.setAlignment(Qt.AlignmentFlag.AlignCenter)
            row_help_btn = QPushButton("?")
            row_help_btn.setObjectName("helpBtn")
            row_help_btn.setFixedSize(21, 21)
            row_help_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            row_help_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            row_help_btn.setToolTip(f"¿Qué es '{t.title}'?")
            row_help_btn.clicked.connect(
                lambda _c, target_id=t.id, anchor=row_help_btn: self._show_smart_target_help(target_id, anchor)
            )
            cell_l.addWidget(row_help_btn)
            self.smart_table.setCellWidget(row, 6, cell_box)

        self.smart_table.setSortingEnabled(True)
        self.smart_table.blockSignals(False)
        self._update_smart_clean_button()

    def _show_smart_target_help(self, target_id: str, anchor: QWidget) -> None:
        target = self._find_smart_target_by_id(target_id)
        if not target:
            return
        badge = SAFETY_BADGE[target.safety.level][0]
        body = (
            f"Qué es:\n{target.what_is_it}\n\n"
            f"Recomendación:\n{target.recommendation}\n\n"
            f"Tamaño: {format_size(target.size_bytes)} · {target.file_count:,} archivos"
        )
        show_help_popover(
            anchor,
            target.title,
            body,
            badge_text=badge,
            badge_kind=_safety_badge_kind(target.safety.level),
            path_text=target.path,
            action_label="Abrir carpeta",
            action_callback=lambda p=target.path: self._reveal_path_with_feedback(p),
        )

    def _sync_table_checks_from_set(self) -> None:
        self.smart_table.blockSignals(True)
        for row in range(self.smart_table.rowCount()):
            item = self.smart_table.item(row, 0)
            if not item or not (item.flags() & Qt.ItemFlag.ItemIsUserCheckable):
                continue
            t_id = item.data(_ROLE_PAYLOAD)
            item.setCheckState(
                Qt.CheckState.Checked if t_id in self._checked_target_ids else Qt.CheckState.Unchecked
            )
        self.smart_table.blockSignals(False)

    def _find_smart_target_by_id(self, target_id: str) -> Optional[CleanTarget]:
        for t in self._smart_targets:
            if t.id == target_id:
                return t
        return None

    def _get_checked_smart_targets(self) -> List[CleanTarget]:
        return [t for t in self._smart_targets if t.id in self._checked_target_ids]

    def _update_smart_clean_button(self) -> None:
        checked = self._get_checked_smart_targets()
        total_checked_bytes = sum(t.size_bytes for t in checked)
        if checked:
            self.smart_clean_btn.setEnabled(True)
            self.smart_clean_btn.setText(
                f"Liberar {format_size(total_checked_bytes)} ({len(checked)})"
            )
        else:
            self.smart_clean_btn.setEnabled(False)
            self.smart_clean_btn.setText("Limpiar")

    def _on_smart_item_changed(self, item: QTableWidgetItem) -> None:
        if item.column() != 0:
            return
        t_id = item.data(_ROLE_PAYLOAD)
        if not t_id:
            return
        if item.checkState() == Qt.CheckState.Checked:
            self._checked_target_ids.add(t_id)
        else:
            self._checked_target_ids.discard(t_id)
        self._refresh_group_cards()
        self._update_smart_clean_button()

    def _select_all_safe_smart(self) -> None:
        self._checked_target_ids = {
            t.id
            for t in self._smart_targets
            if t.safety.level == SafetyLevel.SAFE and t.safety.can_delete
        }
        self._sync_table_checks_from_set()
        self._refresh_group_cards()
        self._update_smart_clean_button()

    def _unselect_all_smart(self) -> None:
        self._checked_target_ids.clear()
        self._sync_table_checks_from_set()
        self._refresh_group_cards()
        self._update_smart_clean_button()

    def _get_smart_selected_target(self) -> Optional[CleanTarget]:
        selected = self.smart_table.selectedItems()
        if not selected:
            return None
        item = self.smart_table.item(selected[0].row(), 0)
        return self._find_smart_target_by_id(item.data(_ROLE_PAYLOAD)) if item else None

    def _get_smart_selected_help(self):
        target = self._get_smart_selected_target()
        if not target:
            return None
        badge = SAFETY_BADGE[target.safety.level][0]
        body = (
            f"Qué es:\n{target.what_is_it}\n\n"
            f"Recomendación:\n{target.recommendation}\n\n"
            f"Tamaño: {format_size(target.size_bytes)} · {target.file_count:,} archivos"
        )
        return (
            target.title,
            body,
            badge,
            _safety_badge_kind(target.safety.level),
            target.path,
            "Abrir carpeta",
            lambda p=target.path: self._reveal_path_with_feedback(p),
        )

    def _on_smart_selection_changed(self) -> None:
        target = self._get_smart_selected_target()
        if not target:
            self.smart_detail_title.setText("Selecciona una fila o pulsa '?' para ver detalles.")
            self.smart_detail_help_btn.setEnabled(False)
            self.smart_open_btn.setEnabled(False)
            return
        badge = SAFETY_BADGE[target.safety.level][0]
        self.smart_detail_title.setText(
            f"[{badge}] {target.path}  ({format_size(target.size_bytes)})"
        )
        self.smart_detail_help_btn.setEnabled(True)
        self.smart_open_btn.setEnabled(True)

    def _open_smart_selected(self) -> None:
        target = self._get_smart_selected_target()
        if target:
            self._reveal_path_with_feedback(target.path)

    def _execute_smart_clean(self) -> None:
        checked = self._get_checked_smart_targets()
        if not checked:
            return

        caution_items = [t for t in checked if t.safety.level == SafetyLevel.CAUTION]
        total_bytes = sum(t.size_bytes for t in checked)
        extra_warn = (
            f"\n\nATENCIÓN: Has incluido {len(caution_items)} ubicaciones opcionales marcadas como 'Precaución'. "
            "Asegúrate de no necesitar esos instaladores o datos de aplicaciones."
            if caution_items
            else ""
        )

        reply = QMessageBox.question(
            self,
            "Confirmar Limpieza",
            (
                f"Se enviarán {len(checked)} ubicaciones (~{format_size(total_bytes)}) "
                "a la Papelera de Reciclaje de Windows.\n"
                "Los archivos bloqueados por programas en ejecución se omitirán automáticamente."
                f"{extra_warn}\n\n¿Deseas iniciar la limpieza?"
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        self.smart_scan_btn.setEnabled(False)
        self.smart_clean_btn.setEnabled(False)
        self.smart_select_safe_btn.setEnabled(False)
        self.smart_unselect_btn.setEnabled(False)

        self._smart_exec_worker = SmartCleanExecuteWorker(checked)
        self._smart_exec_worker.progress.connect(self.smart_status_label.setText)
        self._smart_exec_worker.finished_execution.connect(self._on_smart_clean_finished)
        self._smart_exec_worker.start()

    def _on_smart_clean_finished(self, results: List[CleanExecutionItemResult]) -> None:
        self.smart_scan_btn.setEnabled(True)
        self.smart_select_safe_btn.setEnabled(True)
        self.smart_unselect_btn.setEnabled(True)

        freed_total = sum(r.bytes_freed for r in results)
        deleted_items = sum(r.deleted_count for r in results)
        skipped_locked = sum(r.skipped_locked_count for r in results)

        cleaned_ids = {r.target_id for r in results if r.success}
        self._smart_targets = [t for t in self._smart_targets if t.id not in cleaned_ids]
        self._checked_target_ids -= cleaned_ids

        self._update_smart_stats()
        self._refresh_group_cards()
        self._apply_smart_filters()

        msg = (
            f"Limpieza finalizada.\n\n"
            f"- Espacio enviado a la Papelera: {format_size(freed_total)}\n"
            f"- Elementos movidos: {deleted_items:,}\n"
            f"- Archivos en uso omitidos: {skipped_locked:,}"
        )
        self.smart_status_label.setText(
            f"Limpieza completada: {format_size(freed_total)} enviados a la Papelera ({skipped_locked} en uso omitidos)."
        )
        self._refresh_recycle_bin_button()
        self._update_disk_health_banner()
        QMessageBox.information(self, "Limpieza Completada", msg)

    def _refresh_recycle_bin_button(self) -> None:
        size_b, count = get_recycle_bin_info()
        # Este botón vive en la barra lateral, donde los emojis sí están permitidos
        self.smart_empty_bin_btn.setText(f"🗑️  Vaciar ({format_size(size_b)})")
        self.smart_empty_bin_btn.setEnabled(count > 0 or size_b > 0)

    def _empty_recycle_bin(self) -> None:
        size_b, count = get_recycle_bin_info()
        if count == 0 and size_b == 0:
            self._refresh_recycle_bin_button()
            QMessageBox.information(self, "Papelera vacía", "La Papelera de Reciclaje ya está vacía.")
            return

        reply = QMessageBox.warning(
            self,
            "Vaciar Papelera de Reciclaje",
            (
                f"Hay {count:,} elementos ({format_size(size_b)}) en la Papelera de Reciclaje de Windows.\n\n"
                "Al vaciarla, ese espacio quedará libre de forma definitiva en el disco y ya no se podrá restaurar.\n"
                "¿Deseas vaciar la Papelera?"
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        res = empty_windows_recycle_bin()
        self._refresh_recycle_bin_button()
        self._update_disk_health_banner()
        if res.success:
            QMessageBox.information(self, "Papelera vaciada", res.message)
        else:
            QMessageBox.warning(self, "No se pudo vaciar", res.message)

    # ------------------------------------------------------------------
    # Archivos Grandes
    # ------------------------------------------------------------------
    def _apply_filters(self) -> None:
        query = self.search_input.text().strip().lower()
        safety_mode = self.safety_filter.currentData()
        min_bytes = int(self.min_size_combo.currentData() or 0)

        filtered: List[ScannedFile] = []
        for item in self._all_results:
            if item.size_bytes < min_bytes:
                continue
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
        self.summary_label.setText(f"{len(filtered)} archivos · {format_size(total_size)}")

    def _populate_table(self, items: List[ScannedFile]) -> None:
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(items))

        bold_font = QFont()
        bold_font.setBold(True)

        for row, entry in enumerate(items):
            name_item = QTableWidgetItem(entry.name)
            name_item.setData(_ROLE_PAYLOAD, entry.path)

            size_item = SizeTableItem(entry.size_bytes)

            badge_text, badge_color = self._safety_badge(entry.safety.level)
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
        path = name_item.data(_ROLE_PAYLOAD)
        for item in self._all_results:
            if item.path == path:
                return item
        return None

    def _reset_detail_panel(self) -> None:
        msg = (
            "Selecciona un archivo de la lista."
            if self._all_results
            else "Analiza un disco en 'Mapa de Espacio' para ver archivos grandes."
        )
        self.detail_path_label.setText(msg)
        self.detail_help_btn.setEnabled(False)
        self.open_loc_btn.setEnabled(False)
        self.trash_btn.setEnabled(False)

    def _get_top_file_selected_help(self):
        entry = self._get_selected_entry()
        if not entry:
            return None
        badge = SAFETY_BADGE[entry.safety.level][0]
        body = (
            f"Categoría: {entry.safety.category}\n"
            f"Tamaño: {format_size(entry.size_bytes)}\n\n"
            f"{entry.safety.reason}"
        )
        return (
            entry.name,
            body,
            badge,
            _safety_badge_kind(entry.safety.level),
            entry.path,
            "Abrir ubicación",
            lambda p=entry.path: self._reveal_path_with_feedback(p),
        )

    def _on_selection_changed(self) -> None:
        entry = self._get_selected_entry()
        if not entry:
            self._reset_detail_panel()
            return

        badge_text, _ = SAFETY_BADGE[entry.safety.level]
        self.detail_path_label.setText(f"[{badge_text}] {entry.path}  ({format_size(entry.size_bytes)})")
        self.detail_help_btn.setEnabled(True)
        self.open_loc_btn.setEnabled(True)
        self.trash_btn.setEnabled(entry.safety.can_delete)

    def _on_row_double_clicked(self, _row: int, _col: int) -> None:
        self._open_selected_location()

    def _open_selected_location(self) -> None:
        entry = self._get_selected_entry()
        if entry:
            self._reveal_path_with_feedback(entry.path)

    def _reveal_path_with_feedback(self, path: str) -> None:
        res = reveal_in_explorer(path)
        if not res.success:
            if res.restricted:
                QMessageBox.warning(self, "Acceso restringido (bajo nivel)", res.message)
            else:
                QMessageBox.information(self, "No disponible", res.message)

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

        self._remove_file_from_tree(entry)
        self.disk_usage_label.setText(
            f"Enviado a la Papelera de Reciclaje: {entry.name} ({format_size(entry.size_bytes)} liberados)."
        )
        self._refresh_recycle_bin_button()
        self._update_disk_health_banner()

    def closeEvent(self, event) -> None:  # type: ignore[override]
        for worker in (self._tree_worker, self._smart_scan_worker):
            if worker and worker.isRunning():
                worker.cancel()
                worker.wait(2000)
        if self._smart_exec_worker and self._smart_exec_worker.isRunning():
            self._smart_exec_worker.wait(3000)
        self.security_view.stop_workers()
        self.privacy_view.stop_workers()
        self.network_view.stop_workers()
        self.recovery_view.stop_workers()
        self.disk_health_view.stop_workers()
        super().closeEvent(event)
