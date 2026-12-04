"""Motor de diagnóstico y aseguramiento de red para PCleaner (Windows).

Inspecciona firewall, SMBv1, RDP, proxy del sistema, servidores DNS, conexiones activas,
puertos abiertos y vecinos en red local (ARP) sin requerir elevación para lectura.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from enum import Enum
import os
import re
import subprocess
import sys
from typing import Dict, List, Optional, Tuple

import psutil
from PyQt6.QtCore import QThread, pyqtSignal

from core.security import (
    _CRITICAL_WINDOWS_PROCESSES,
    _IMPERSONATED_SYSTEM_EXES,
    is_trusted_os_binary_path,
    terminate_suspicious_process,
    verify_embedded_signature,
)

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover
    winreg = None  # type: ignore[assignment]


_CREATE_NO_WINDOW = 0x08000000

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_ARP_LINE_RE = re.compile(
    r"^\s*((?:\d{1,3}\.){3}\d{1,3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\S+)",
)

_HIGH_RISK_PORTS = {
    21: "FTP sin cifrado",
    23: "Telnet sin cifrado",
    135: "RPC expuesto",
    445: "SMB / Compartición de archivos",
    1337: "Puerto habitualmente usado por herramientas remotas",
    3389: "Escritorio Remoto (RDP)",
    4444: "Puerto frecuentemente usado por shells inversas",
    5900: "VNC remoto",
    31337: "Puerto sospechoso de acceso remoto",
}

_KNOWN_SAFE_DNS: Dict[str, str] = {
    "1.1.1.1": "Cloudflare",
    "1.0.0.1": "Cloudflare",
    "1.1.1.2": "Cloudflare Seguridad",
    "1.0.0.2": "Cloudflare Seguridad",
    "9.9.9.9": "Quad9 (Antimalware)",
    "149.112.112.112": "Quad9 (Antimalware)",
    "8.8.8.8": "Google DNS",
    "8.8.4.4": "Google DNS",
    "94.140.14.14": "AdGuard DNS",
    "94.140.15.15": "AdGuard DNS",
    "208.67.222.222": "OpenDNS",
    "208.67.220.220": "OpenDNS",
}

DNS_PRESETS: Dict[str, Tuple[str, str, str]] = {
    "cloudflare": ("Cloudflare (1.1.1.1)", "1.1.1.1", "1.0.0.1"),
    "quad9": ("Quad9 Antimalware (9.9.9.9)", "9.9.9.9", "149.112.112.112"),
    "google": ("Google (8.8.8.8)", "8.8.8.8", "8.8.4.4"),
    "dhcp": ("Automático (DHCP)", "", ""),
}


class NetworkRisk(str, Enum):
    SAFE = "safe"
    ADVISORY = "advisory"
    HIGH = "high"


@dataclass(frozen=True)
class NetworkCheckItem:
    key: str
    title: str
    is_secure: bool
    status_label: str
    risk: NetworkRisk
    summary: str
    help_body: str
    action_kind: str = "none"
    action_label: Optional[str] = None


@dataclass(frozen=True)
class ActiveConnectionItem:
    pid: int
    process_name: str
    exe_path: Optional[str]
    protocol: str
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    status: str
    risk: NetworkRisk
    reason: str
    can_terminate: bool


@dataclass(frozen=True)
class LanDeviceItem:
    ip: str
    mac: str
    kind: str
    interface_ip: str


@dataclass(frozen=True)
class NetworkSnapshot:
    active_interface: str
    local_ips: List[str]
    dns_servers: List[str]
    dns_provider_name: str
    firewall_active_count: int
    firewall_total_count: int
    checks: List[NetworkCheckItem]
    connections: List[ActiveConnectionItem]
    lan_devices: List[LanDeviceItem]


def _run_hidden_oem(cmd: List[str], timeout: int = 6) -> Tuple[int, str]:
    """Ejecuta un comando de Windows sin consola y decodifica usando la página OEM."""
    if sys.platform != "win32":
        return 1, ""
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            creationflags=_CREATE_NO_WINDOW,
        )
        raw = res.stdout or b""
        return res.returncode, raw.decode("oem", errors="replace")
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""


def _read_reg_dword(hive, subkey: str, val_name: str, default: Optional[int] = None) -> Optional[int]:
    if sys.platform != "win32" or winreg is None:
        return default
    try:
        with winreg.OpenKey(hive, subkey) as key:
            val, _ = winreg.QueryValueEx(key, val_name)
            return int(val)
    except OSError:
        return default


def _read_reg_str(hive, subkey: str, val_name: str, default: str = "") -> str:
    if sys.platform != "win32" or winreg is None:
        return default
    try:
        with winreg.OpenKey(hive, subkey) as key:
            val, _ = winreg.QueryValueEx(key, val_name)
            return str(val)
    except OSError:
        return default


def get_firewall_profiles_status() -> Dict[str, bool]:
    """Lee el estado del Firewall de Windows (Dominio, Privado y Público) desde el registro."""
    if sys.platform != "win32" or winreg is None:
        return {"Dominio": False, "Privado": False, "Público": False}

    profiles = {
        "Dominio": r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
        "Privado": r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        "Público": r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
    }
    status: Dict[str, bool] = {}
    for label, path in profiles.items():
        val = _read_reg_dword(winreg.HKEY_LOCAL_MACHINE, path, "EnableFirewall", default=1)
        status[label] = val == 1
    return status


def parse_netsh_dns_output(output: str, active_interfaces: Optional[List[str]] = None) -> Tuple[str, List[str]]:
    """Extrae la interfaz principal y sus servidores DNS IPv4 desde la salida de `netsh`."""
    blocks: List[Tuple[str, List[str]]] = []
    cur_iface: Optional[str] = None
    cur_ips: List[str] = []

    for line in (output or "").splitlines():
        m_iface = re.search(r'"([^"]+)"', line)
        if m_iface and not line.startswith(" "):
            if cur_iface is not None:
                blocks.append((cur_iface, cur_ips))
            cur_iface = m_iface.group(1).strip()
            cur_ips = []
            continue
        if cur_iface is not None:
            for ip in _IPV4_RE.findall(line):
                if ip not in cur_ips and not ip.startswith("127."):
                    cur_ips.append(ip)
    if cur_iface is not None:
        blocks.append((cur_iface, cur_ips))

    active_set = {a.lower() for a in (active_interfaces or [])}

    # Priorizar interfaz activa que además tenga DNS configurados
    for iface, ips in blocks:
        low = iface.lower()
        if "loopback" in low:
            continue
        if active_set and low in active_set and ips:
            return iface, ips

    for iface, ips in blocks:
        if "loopback" not in iface.lower() and ips:
            return iface, ips

    for iface, ips in blocks:
        if "loopback" not in iface.lower() and (not active_set or iface.lower() in active_set):
            return iface, ips

    return (active_interfaces[0] if active_interfaces else "Sin interfaz"), []


def identify_dns_provider(dns_servers: List[str]) -> Tuple[str, bool]:
    """Devuelve (nombre_proveedor, es_dns_seguro_conocido) para una lista de servidores DNS."""
    if not dns_servers:
        return "Automático / Sin DNS", False
    for ip in dns_servers:
        if ip in _KNOWN_SAFE_DNS:
            return _KNOWN_SAFE_DNS[ip], True
    first = dns_servers[0]
    if first.startswith(("192.168.", "10.", "172.")):
        return f"Router local ({first})", False
    return f"ISP / Personalizado ({first})", False


def _get_active_interfaces_and_ips() -> Tuple[List[str], List[str]]:
    active_ifaces: List[str] = []
    local_ips: List[str] = []
    try:
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        for iface, st in stats.items():
            if not st.isup or "loopback" in iface.lower():
                continue
            active_ifaces.append(iface)
            for addr in addrs.get(iface, []):
                if getattr(addr.family, "name", "") == "AF_INET" and addr.address:
                    if not addr.address.startswith(("127.", "169.254.")):
                        local_ips.append(addr.address)
    except OSError:
        pass
    return active_ifaces, local_ips


def scan_active_connections() -> List[ActiveConnectionItem]:
    """Inspecciona conexiones TCP/UDP activas y puertos escuchando en el equipo."""
    items: List[ActiveConnectionItem] = []
    proc_cache: Dict[int, Tuple[str, Optional[str]]] = {}
    own_pid = os.getpid()
    win_root = os.path.normcase(os.path.abspath(os.environ.get("SystemRoot", r"C:\Windows")))

    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return []

    seen_keys = set()
    for c in conns:
        laddr_ip = c.laddr.ip if c.laddr else ""
        laddr_port = int(c.laddr.port) if c.laddr else 0
        raddr_ip = c.raddr.ip if c.raddr else ""
        raddr_port = int(c.raddr.port) if c.raddr else 0
        proto = "TCP" if c.type == 1 else "UDP"
        raw_status = (c.status or "").upper()
        if proto == "UDP" and raw_status in {"", "NONE"}:
            status = "OPEN"
        else:
            status = raw_status

        # Mantener conexiones relevantes (LISTEN, ESTABLISHED o sockets UDP abiertos)
        if status not in {"LISTEN", "ESTABLISHED"} and not (proto == "UDP" and laddr_port > 0):
            continue

        pid = int(c.pid or 0)
        dedup_key = (pid, proto, laddr_ip, laddr_port, raddr_ip, raddr_port, status)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        if pid not in proc_cache:
            if pid <= 4:
                proc_cache[pid] = ("Sistema", None)
            else:
                try:
                    p = psutil.Process(pid)
                    p_name = p.name() or f"PID {pid}"
                    try:
                        p_exe = p.exe() or None
                    except (psutil.AccessDenied, psutil.NoSuchProcess):
                        p_exe = None
                    proc_cache[pid] = (p_name, p_exe)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    proc_cache[pid] = (f"PID {pid}", None)

        proc_name, exe_path = proc_cache[pid]
        name_low = proc_name.lower()
        norm_exe = os.path.normcase(os.path.abspath(exe_path)) if exe_path else ""
        can_terminate = pid > 4 and pid != own_pid and name_low not in _CRITICAL_WINDOWS_PROCESSES

        risk = NetworkRisk.SAFE
        reason = "Conexión estándar de una aplicación conocida o del sistema."

        is_exposed_listen = status == "LISTEN" and laddr_ip in {"0.0.0.0", "::", ""}
        is_temp_or_dl = bool(
            norm_exe
            and (
                "\\appdata\\local\\temp\\" in norm_exe
                or "\\windows\\temp\\" in norm_exe
                or "\\downloads\\" in norm_exe
                or "\\users\\public\\" in norm_exe
            )
        )

        if name_low in _IMPERSONATED_SYSTEM_EXES and norm_exe and not norm_exe.startswith(win_root + os.sep):
            risk = NetworkRisk.HIGH
            reason = f"Proceso '{proc_name}' conectado a red desde fuera de C:\\Windows."
        elif is_temp_or_dl and exe_path and not verify_embedded_signature(exe_path):
            risk = NetworkRisk.HIGH
            reason = "Aplicación sin firma digital ejecutándose desde Temp/Descargas con actividad de red."
        elif is_exposed_listen and laddr_port in _HIGH_RISK_PORTS:
            desc = _HIGH_RISK_PORTS[laddr_port]
            risk = NetworkRisk.HIGH if laddr_port in {23, 4444, 1337, 31337} else NetworkRisk.ADVISORY
            reason = f"Puerto {laddr_port} ({desc}) abierto en todas las interfaces ({laddr_ip or '0.0.0.0'})."
        elif is_exposed_listen and exe_path and not is_trusted_os_binary_path(exe_path):
            if not verify_embedded_signature(exe_path):
                risk = NetworkRisk.ADVISORY
                reason = "Aplicación sin firma digital escuchando conexiones entrantes en la red."
            else:
                reason = "Aplicación firmada aceptando conexiones locales o de red."
        elif status == "ESTABLISHED" and exe_path and not is_trusted_os_binary_path(exe_path):
            if not verify_embedded_signature(exe_path) and raddr_ip not in {"127.0.0.1", "::1"}:
                risk = NetworkRisk.ADVISORY
                reason = "Conexión saliente desde un ejecutable sin firma digital verificable."

        items.append(
            ActiveConnectionItem(
                pid=pid,
                process_name=proc_name,
                exe_path=exe_path,
                protocol=proto,
                local_address=laddr_ip or "0.0.0.0",
                local_port=laddr_port,
                remote_address=raddr_ip or "—",
                remote_port=raddr_port,
                status=status or "OPEN",
                risk=risk,
                reason=reason,
                can_terminate=can_terminate,
            )
        )

    order = {NetworkRisk.HIGH: 0, NetworkRisk.ADVISORY: 1, NetworkRisk.SAFE: 2}
    items.sort(key=lambda x: (order[x.risk], 0 if x.status == "LISTEN" else 1, x.process_name.lower(), x.local_port))
    return items[:250]


def parse_arp_output(output: str, local_ips: Optional[List[str]] = None) -> List[LanDeviceItem]:
    """Parsea la salida de `arp -a` excluyendo broadcast y multicast."""
    devices: List[LanDeviceItem] = []
    current_iface_ip = ""
    local_set = set(local_ips or [])

    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if "---" in line:
            m_ip = _IPV4_RE.search(line)
            if m_ip:
                current_iface_ip = m_ip.group(0)
            continue

        m = _ARP_LINE_RE.match(raw)
        if not m:
            continue
        ip, mac, raw_kind = m.group(1), m.group(2).lower(), m.group(3).lower()

        # Excluir broadcast, multicast y direcciones reservadas
        if mac == "ff-ff-ff-ff-ff-ff" or mac.startswith(("01-00-5e", "33-33")):
            continue
        first_octet = int(ip.split(".")[0])
        if first_octet >= 224 or ip.endswith(".255"):
            continue

        if ip in local_set:
            kind_label = "Este PC"
        elif ip.endswith(".1") or ip.endswith(".254"):
            kind_label = "Router / Puerta de enlace"
        elif raw_kind.startswith("din") or raw_kind.startswith("dyn"):
            kind_label = "Dispositivo LAN (Dinámico)"
        else:
            kind_label = "Dispositivo LAN (Estático)"

        devices.append(
            LanDeviceItem(
                ip=ip,
                mac=mac.upper(),
                kind=kind_label,
                interface_ip=current_iface_ip or "Local",
            )
        )

    # Eliminar duplicados preservando orden
    unique: List[LanDeviceItem] = []
    seen = set()
    for d in devices:
        key = (d.ip, d.mac)
        if key not in seen:
            seen.add(key)
            unique.append(d)
    return unique


def scan_lan_devices(local_ips: Optional[List[str]] = None) -> List[LanDeviceItem]:
    """Lista los dispositivos visibles en la red local mediante la tabla ARP."""
    rc, out = _run_hidden_oem(["arp", "-a"])
    if rc != 0:
        return []
    return parse_arp_output(out, local_ips=local_ips)


def run_network_audit_sync() -> NetworkSnapshot:
    """Ejecuta el diagnóstico completo de red: firewall, SMBv1, RDP, proxy, DNS, puertos y LAN."""
    active_ifaces, local_ips = _get_active_interfaces_and_ips()
    fw_status = get_firewall_profiles_status()
    fw_on = sum(1 for v in fw_status.values() if v)
    fw_total = len(fw_status)

    _, dns_out = _run_hidden_oem(["netsh", "interface", "ipv4", "show", "dnsservers"])
    main_iface, dns_servers = parse_netsh_dns_output(dns_out, active_ifaces)
    dns_provider, is_known_safe_dns = identify_dns_provider(dns_servers)

    connections = scan_active_connections()
    lan_devices = scan_lan_devices(local_ips)

    checks: List[NetworkCheckItem] = []

    # 1. Firewall de Windows
    fw_off_names = [k for k, v in fw_status.items() if not v]
    if fw_on == fw_total:
        checks.append(
            NetworkCheckItem(
                key="firewall",
                title="Firewall de Windows",
                is_secure=True,
                status_label="Protegido",
                risk=NetworkRisk.SAFE,
                summary=f"{fw_on}/{fw_total} perfiles activos",
                help_body=(
                    "Los 3 perfiles del Firewall de Windows (Dominio, Privado y Público) están activos.\n\n"
                    "Esto bloquea conexiones entrantes no autorizadas desde tu red o Internet."
                ),
                action_kind="open_firewall",
                action_label="Ver Firewall",
            )
        )
    else:
        checks.append(
            NetworkCheckItem(
                key="firewall",
                title="Firewall de Windows",
                is_secure=False,
                status_label="Riesgo",
                risk=NetworkRisk.HIGH,
                summary=f"Desactivado en: {', '.join(fw_off_names)}",
                help_body=(
                    "Uno o más perfiles del Firewall de Windows están desactivados.\n\n"
                    "Actívalo desde Seguridad de Windows salvo que uses otro firewall dedicado."
                ),
                action_kind="open_firewall",
                action_label="Activar Firewall",
            )
        )

    # 2. Protocolo SMBv1 (vulnerabilidad clásica de ransomware)
    smb1_val = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE if winreg else None,
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
        default=0,
    )
    smb1_enabled = smb1_val == 1
    checks.append(
        NetworkCheckItem(
            key="smb1",
            title="Protección anti-SMBv1",
            is_secure=not smb1_enabled,
            status_label="Riesgo" if smb1_enabled else "Protegido",
            risk=NetworkRisk.HIGH if smb1_enabled else NetworkRisk.SAFE,
            summary="SMBv1 habilitado" if smb1_enabled else "Desactivado (Seguro)",
            help_body=(
                "SMBv1 es un protocolo de red antiguo explotado por gusanos y ransomware (como WannaCry).\n\n"
                "Mantenerlo desactivado protege tu red local contra propagación lateral."
            ),
            action_kind="open_network_settings" if smb1_enabled else "none",
            action_label="Ajustes de red" if smb1_enabled else None,
        )
    )

    # 3. Escritorio Remoto (RDP)
    rdp_deny = _read_reg_dword(
        winreg.HKEY_LOCAL_MACHINE if winreg else None,
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
        default=1,
    )
    rdp_enabled = rdp_deny == 0
    checks.append(
        NetworkCheckItem(
            key="rdp",
            title="Escritorio Remoto (RDP)",
            is_secure=not rdp_enabled,
            status_label="Revisar" if rdp_enabled else "Protegido",
            risk=NetworkRisk.ADVISORY if rdp_enabled else NetworkRisk.SAFE,
            summary="Activo (Puerto 3389)" if rdp_enabled else "Desactivado",
            help_body=(
                "Escritorio Remoto permite controlar el PC a distancia.\n\n"
                "Si no te conectas remotamente a este equipo, desactivarlo reduce la superficie de ataque."
            ),
            action_kind="open_rdp",
            action_label="Configurar RDP" if rdp_enabled else "Ver ajuste",
        )
    )

    # 4. Proxy del sistema (posible intercepción de tráfico por adware)
    proxy_enabled = (
        _read_reg_dword(
            winreg.HKEY_CURRENT_USER if winreg else None,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "ProxyEnable",
            default=0,
        )
        == 1
    )
    proxy_server = _read_reg_str(
        winreg.HKEY_CURRENT_USER if winreg else None,
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "ProxyServer",
        default="",
    )
    checks.append(
        NetworkCheckItem(
            key="proxy",
            title="Proxy del sistema",
            is_secure=not proxy_enabled,
            status_label="Revisar" if proxy_enabled else "Protegido",
            risk=NetworkRisk.ADVISORY if proxy_enabled else NetworkRisk.SAFE,
            summary=f"Activo ({proxy_server or 'manual'})" if proxy_enabled else "Sin proxy manual",
            help_body=(
                "Algunos programas espía o adware configuran un servidor proxy para interceptar tu navegación.\n\n"
                "Si no usas un proxy corporativo ni VPN que lo requiera, debería estar desactivado."
            ),
            action_kind="open_proxy",
            action_label="Revisar proxy",
        )
    )

    # 5. Servidores DNS seguros
    checks.append(
        NetworkCheckItem(
            key="dns",
            title="Servidores DNS",
            is_secure=is_known_safe_dns,
            status_label="Seguro" if is_known_safe_dns else "Estándar",
            risk=NetworkRisk.SAFE if is_known_safe_dns else NetworkRisk.ADVISORY,
            summary=dns_provider,
            help_body=(
                "Los servidores DNS traducen los nombres de sitios web a direcciones IP.\n\n"
                "Usar DNS privados como Cloudflare (1.1.1.1) o Quad9 (9.9.9.9) mejora la privacidad y "
                "ayuda a bloquear dominios maliciosos automáticamente."
            ),
            action_kind="flush_dns",
            action_label="Limpiar caché DNS",
        )
    )

    # 6. Puertos expuestos / alertas de conexiones
    high_conns = sum(1 for c in connections if c.risk == NetworkRisk.HIGH)
    adv_conns = sum(1 for c in connections if c.risk == NetworkRisk.ADVISORY)
    if high_conns > 0:
        conn_risk = NetworkRisk.HIGH
        conn_badge = "Riesgo"
        conn_summary = f"{high_conns} conexión(es) de alto riesgo"
    elif adv_conns > 0:
        conn_risk = NetworkRisk.ADVISORY
        conn_badge = "Revisar"
        conn_summary = f"{adv_conns} puerto(s) o app(s) por revisar"
    else:
        conn_risk = NetworkRisk.SAFE
        conn_badge = "Protegido"
        conn_summary = "Sin conexiones sospechosas"

    checks.append(
        NetworkCheckItem(
            key="ports",
            title="Conexiones y puertos abiertos",
            is_secure=(high_conns == 0 and adv_conns == 0),
            status_label=conn_badge,
            risk=conn_risk,
            summary=conn_summary,
            help_body=(
                "Revisa las aplicaciones que tienen puertos abiertos escuchando conexiones o tráfico saliente.\n\n"
                "Cambia a la pestaña 'Conexiones y Puertos' para inspeccionar cada proceso."
            ),
            action_kind="view_connections",
            action_label="Ver conexiones",
        )
    )

    return NetworkSnapshot(
        active_interface=main_iface,
        local_ips=local_ips,
        dns_servers=dns_servers,
        dns_provider_name=dns_provider,
        firewall_active_count=fw_on,
        firewall_total_count=fw_total,
        checks=checks,
        connections=connections,
        lan_devices=lan_devices,
    )


def flush_dns_cache() -> Tuple[bool, str]:
    """Limpia la caché local de resolución DNS de Windows sin mostrar consola."""
    if sys.platform != "win32":
        return False, "Solo disponible en Windows."
    rc, _ = _run_hidden_oem(["ipconfig", "/flushdns"])
    if rc == 0:
        return True, "Caché DNS vaciada correctamente."
    return False, "No se pudo vaciar la caché DNS."


def apply_dns_preset(interface_name: str, preset_key: str) -> Tuple[bool, str]:
    """Aplica un perfil DNS seguro (o DHCP) solicitando elevación estándar de Windows (UAC)."""
    if sys.platform != "win32":
        return False, "Disponible solo en Windows."
    if preset_key not in DNS_PRESETS:
        return False, "Perfil DNS no válido."

    active_ifaces, _ = _get_active_interfaces_and_ips()
    if interface_name not in active_ifaces:
        return False, f"La interfaz '{interface_name}' no está activa actualmente."

    label, primary, secondary = DNS_PRESETS[preset_key]
    safe_iface = interface_name.replace('"', "")

    if preset_key == "dhcp":
        cmd_args = f'/c netsh interface ipv4 set dnsservers name="{safe_iface}" source=dhcp && ipconfig /flushdns'
    else:
        cmd_args = (
            f'/c netsh interface ipv4 set dnsservers name="{safe_iface}" static {primary} primary validate=no '
            f'&& netsh interface ipv4 add dnsservers name="{safe_iface}" {secondary} index=2 validate=no '
            f'&& ipconfig /flushdns'
        )

    try:
        # ShellExecuteW con verbo "runas" abre el diálogo oficial UAC de Windows (SW_HIDE = 0)
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", "cmd.exe", cmd_args, None, 0)
        if rc > 32:
            return True, f"Se solicitó cambiar DNS de '{safe_iface}' a {label}. Pulsa 'Analizar Red' en unos segundos para confirmar."
        return False, "Operación cancelada o sin permisos de administrador."
    except OSError as exc:
        return False, f"No se pudo solicitar el cambio de DNS ({exc})."


def open_windows_network_tool(kind: str) -> Tuple[bool, str]:
    """Abre el panel nativo de Windows correspondiente a un ajuste de red."""
    if sys.platform != "win32":
        return False, "Disponible solo en Windows."
    targets = {
        "open_firewall": "windowsdefender://network",
        "open_network_settings": "ms-settings:network-status",
        "open_proxy": "ms-settings:network-proxy",
        "open_rdp": "ms-settings:remotedesktop",
    }
    uri = targets.get(kind)
    if not uri:
        return False, "Ajuste no reconocido."
    try:
        os.startfile(uri)  # type: ignore[attr-defined]
        return True, "Panel de Windows abierto."
    except OSError as exc:
        return False, f"No se pudo abrir el panel de Windows ({exc})."


class NetworkScanWorker(QThread):
    """Ejecuta el diagnóstico de red completo en segundo plano."""

    finished_network_scan = pyqtSignal(object)

    def run(self) -> None:
        snapshot = run_network_audit_sync()
        self.finished_network_scan.emit(snapshot)
