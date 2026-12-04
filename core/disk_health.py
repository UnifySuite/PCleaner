"""Motor de diagnóstico físico y SMART de discos (estilo CrystalDiskInfo) para Windows.

Combina:
1. Consulta rápida sin permisos de administrador vía Windows Storage (`Get-PhysicalDisk` + `Get-Partition`):
   modelo, SSD/HDD, interfaz NVMe/SATA/USB, firmware, número de serie, letras y estado de salud.
2. Lectura SMART profunda (automática si es Administrador, o bajo demanda vía UAC):
   `Get-StorageReliabilityCounter` (NVMe y SATA: temperatura, desgaste, horas encendido, errores)
   + decodificación binaria de atributos SMART SATA (`MSStorageDriver_ATAPISmartData` y
   `MSStorageDriver_FailurePredictStatus`).
"""

from __future__ import annotations

import base64
import ctypes
from dataclasses import dataclass, field
from enum import Enum
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Dict, List, Optional, Tuple

from PyQt6.QtCore import QThread, pyqtSignal


_CREATE_NO_WINDOW = 0x08000000


class DiskHealthGrade(str, Enum):
    GOOD = "good"
    CAUTION = "caution"
    BAD = "bad"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class SmartAttribute:
    attr_id: str
    name: str
    current: str
    raw_value: str
    grade: DiskHealthGrade
    explanation: str


@dataclass(frozen=True)
class PhysicalDiskHealth:
    device_id: str
    model: str
    media_type: str
    bus_type: str
    letters: List[str]
    size_bytes: int
    firmware: str
    serial: str
    health_status_raw: str
    operational_status: str
    grade: DiskHealthGrade
    health_percent: Optional[int]
    temperature_c: Optional[int]
    temperature_max_c: Optional[int]
    power_on_hours: Optional[int]
    start_stop_cycles: Optional[int]
    read_errors_uncorrected: Optional[int]
    write_errors_uncorrected: Optional[int]
    predict_failure: Optional[bool]
    smart_deep_loaded: bool
    attributes: List[SmartAttribute] = field(default_factory=list)
    summary_reason: str = ""


# Atributos SMART SATA estándar más relevantes (ID hex -> (nombre, descripción))
_SATA_SMART_DEFS: Dict[int, Tuple[str, str]] = {
    0x01: (
        "Errores de lectura",
        "Frecuencia de errores de hardware al leer datos de la superficie o memoria del disco.",
    ),
    0x05: (
        "Sectores reasignados",
        "Cantidad de sectores dañados que el disco reemplazó por sectores de reserva. Si sube, haz respaldo pronto.",
    ),
    0x09: (
        "Horas de encendido",
        "Tiempo total acumulado que el disco ha estado encendido a lo largo de su vida útil.",
    ),
    0x0C: (
        "Ciclos de encendido",
        "Número total de veces que el disco se ha encendido y apagado.",
    ),
    0xA9: (
        "Vida útil restante (SSD)",
        "Porcentaje estimado de vida útil restante de las celdas NAND del SSD.",
    ),
    0xBB: (
        "Errores incorregibles reportados",
        "Cantidad de errores que no pudieron recuperarse mediante corrección ECC.",
    ),
    0xBE: (
        "Temperatura de flujo de aire",
        "Temperatura interna reportada por el sensor térmico del disco.",
    ),
    0xC2: (
        "Temperatura del disco",
        "Temperatura actual del disco en grados Celsius. Lo ideal es mantenerse por debajo de 50 °C.",
    ),
    0xC4: (
        "Eventos de reasignación",
        "Número total de intentos de reubicar datos desde sectores defectuosos.",
    ),
    0xC5: (
        "Sectores pendientes actuales",
        "Sectores inestables esperando reasignación. Si es mayor que 0, vigila el disco y respalda tus archivos.",
    ),
    0xC6: (
        "Sectores no corregibles",
        "Sectores que fallaron de forma definitiva al leerse o escribirse. Indica desgaste físico severo.",
    ),
    0xC7: (
        "Errores CRC UltraDMA",
        "Errores de comunicación entre el disco y la placa base (frecuentemente causados por un cable SATA flojo).",
    ),
    0xCA: (
        "Vida útil restante (SSD)",
        "Porcentaje de vida restante reportado por el controlador del SSD.",
    ),
    0xE7: (
        "Vida útil restante (SSD)",
        "Indicador de salud y desgaste de las celdas flash del SSD.",
    ),
    0xE9: (
        "Indicador de desgaste (SSD)",
        "Porcentaje de vida restante estimado según ciclos de escritura del SSD.",
    ),
    0xF1: (
        "Escrituras totales del host",
        "Volumen acumulado de escrituras realizadas sobre la unidad.",
    ),
}


def is_user_admin() -> bool:
    """Devuelve True si el proceso actual corre con privilegios de Administrador en Windows."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def parse_sata_smart_vendor_bytes(vendor_bytes: List[int]) -> Tuple[List[SmartAttribute], Dict[str, int]]:
    """Decodifica los 512 bytes de `MSStorageDriver_ATAPISmartData.VendorSpecific`."""
    if not vendor_bytes or len(vendor_bytes) < 14:
        return [], {}

    attrs: List[SmartAttribute] = []
    metrics: Dict[str, int] = {}

    # Los primeros 2 bytes son versión; luego vienen bloques de 12 bytes por atributo
    limit = min(len(vendor_bytes) - 12, 2 + 30 * 12)
    for offset in range(2, limit + 1, 12):
        attr_id = int(vendor_bytes[offset]) & 0xFF
        if attr_id == 0:
            continue
        current_val = int(vendor_bytes[offset + 3]) & 0xFF
        raw_slice = vendor_bytes[offset + 5 : offset + 11]
        raw_val = 0
        for idx, b in enumerate(raw_slice):
            raw_val |= (int(b) & 0xFF) << (8 * idx)

        if attr_id not in _SATA_SMART_DEFS:
            continue

        name, explanation = _SATA_SMART_DEFS[attr_id]
        hex_id = f"{attr_id:02X}"
        grade = DiskHealthGrade.GOOD
        raw_display = f"{raw_val:,}"

        if attr_id in (0xC2, 0xBE):
            temp_c = raw_val & 0xFF
            if 5 <= temp_c <= 110:
                metrics.setdefault("temperature_c", temp_c)
                raw_display = f"{temp_c} °C"
                if temp_c >= 60:
                    grade = DiskHealthGrade.BAD
                elif temp_c >= 50:
                    grade = DiskHealthGrade.CAUTION
        elif attr_id == 0x09:
            hours = raw_val & 0xFFFFFFFF
            metrics.setdefault("power_on_hours", hours)
            raw_display = f"{hours:,} h"
        elif attr_id == 0x0C:
            cycles = raw_val & 0xFFFFFFFF
            metrics.setdefault("start_stop_cycles", cycles)
            raw_display = f"{cycles:,}"
        elif attr_id in (0xA9, 0xCA, 0xE7, 0xE9):
            life_pct = current_val if 0 <= current_val <= 100 else max(0, min(100, 100 - (raw_val & 0xFF)))
            metrics.setdefault("health_percent", life_pct)
            raw_display = f"{life_pct}%"
            if life_pct <= 10:
                grade = DiskHealthGrade.BAD
            elif life_pct <= 25:
                grade = DiskHealthGrade.CAUTION
        elif attr_id == 0x05:
            if raw_val >= 50:
                grade = DiskHealthGrade.BAD
            elif raw_val > 0:
                grade = DiskHealthGrade.CAUTION
        elif attr_id == 0xC5:
            if raw_val >= 20:
                grade = DiskHealthGrade.BAD
            elif raw_val > 0:
                grade = DiskHealthGrade.CAUTION
        elif attr_id == 0xC6:
            if raw_val > 0:
                grade = DiskHealthGrade.BAD
        elif attr_id in (0xBB, 0xC4, 0xC7):
            if raw_val > 0:
                grade = DiskHealthGrade.CAUTION

        attrs.append(
            SmartAttribute(
                attr_id=hex_id,
                name=name,
                current=str(current_val),
                raw_value=raw_display,
                grade=grade,
                explanation=explanation,
            )
        )

    return attrs, metrics


def _safe_int(val) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _build_reliability_attributes(item: dict) -> List[SmartAttribute]:
    """Convierte los contadores de `Get-StorageReliabilityCounter` en filas estilo CrystalDisk."""
    attrs: List[SmartAttribute] = []

    temp = _safe_int(item.get("Temperature"))
    temp_max = _safe_int(item.get("TemperatureMax"))
    if temp is not None and 1 <= temp <= 120:
        t_grade = DiskHealthGrade.BAD if temp >= 65 else (DiskHealthGrade.CAUTION if temp >= 52 else DiskHealthGrade.GOOD)
        max_txt = f" (máx. {temp_max} °C)" if temp_max else ""
        attrs.append(
            SmartAttribute(
                attr_id="TEMP",
                name="Temperatura actual",
                current=f"{temp} °C",
                raw_value=f"{temp} °C{max_txt}",
                grade=t_grade,
                explanation="Temperatura medida por el sensor SMART de la unidad. Bajo 50 °C es óptimo.",
            )
        )

    wear = _safe_int(item.get("Wear"))
    if wear is not None and 0 <= wear <= 100:
        life = max(0, 100 - wear)
        w_grade = DiskHealthGrade.BAD if life <= 10 else (DiskHealthGrade.CAUTION if life <= 25 else DiskHealthGrade.GOOD)
        attrs.append(
            SmartAttribute(
                attr_id="WEAR",
                name="Vida útil restante (Desgaste)",
                current=f"{life}%",
                raw_value=f"{wear}% usado",
                grade=w_grade,
                explanation="Porcentaje de vida restante de las celdas del SSD según el contador SMART oficial.",
            )
        )

    hours = _safe_int(item.get("PowerOnHours"))
    if hours is not None and hours >= 0:
        days = hours // 24
        attrs.append(
            SmartAttribute(
                attr_id="HOURS",
                name="Horas de encendido",
                current="—",
                raw_value=f"{hours:,} h ({days:,} días)",
                grade=DiskHealthGrade.GOOD,
                explanation="Horas totales acumuladas de funcionamiento de la unidad.",
            )
        )

    cycles = _safe_int(item.get("StartStopCycleCount"))
    if cycles is not None and cycles >= 0:
        attrs.append(
            SmartAttribute(
                attr_id="CYCLES",
                name="Ciclos de encendido",
                current="—",
                raw_value=f"{cycles:,}",
                grade=DiskHealthGrade.GOOD,
                explanation="Cantidad de arranques/paradas registrados por la unidad.",
            )
        )

    read_err = _safe_int(item.get("ReadErrorsUncorrected"))
    if read_err is not None:
        attrs.append(
            SmartAttribute(
                attr_id="RERR",
                name="Errores de lectura incorregibles",
                current="—",
                raw_value=f"{read_err:,}",
                grade=DiskHealthGrade.BAD if read_err > 0 else DiskHealthGrade.GOOD,
                explanation="Errores de lectura que la unidad no pudo corregir. Idealmente debe ser 0.",
            )
        )

    write_err = _safe_int(item.get("WriteErrorsUncorrected"))
    if write_err is not None:
        attrs.append(
            SmartAttribute(
                attr_id="WERR",
                name="Errores de escritura incorregibles",
                current="—",
                raw_value=f"{write_err:,}",
                grade=DiskHealthGrade.BAD if write_err > 0 else DiskHealthGrade.GOOD,
                explanation="Errores al grabar datos que no pudieron corregirse. Idealmente debe ser 0.",
            )
        )

    read_lat = _safe_int(item.get("ReadLatencyMax"))
    if read_lat is not None and read_lat >= 0:
        attrs.append(
            SmartAttribute(
                attr_id="RLAT",
                name="Latencia máxima de lectura",
                current="—",
                raw_value=f"{read_lat:,} ms",
                grade=DiskHealthGrade.CAUTION if read_lat >= 500 else DiskHealthGrade.GOOD,
                explanation="Tiempo pico de respuesta en lectura registrado por Windows.",
            )
        )

    return attrs


def _evaluate_disk_grade(
    health_raw: str,
    predict_failure: Optional[bool],
    health_percent: Optional[int],
    temp_c: Optional[int],
    attributes: List[SmartAttribute],
) -> Tuple[DiskHealthGrade, str]:
    raw_low = (health_raw or "").lower()
    if predict_failure is True or raw_low == "unhealthy":
        return DiskHealthGrade.BAD, "SMART reporta predicción de fallo inminente. Haz copia de seguridad cuanto antes."

    has_bad_attr = any(a.grade == DiskHealthGrade.BAD for a in attributes)
    if has_bad_attr or (health_percent is not None and health_percent <= 10):
        return DiskHealthGrade.BAD, "Se detectaron indicadores críticos de desgaste o sectores defectuosos."

    has_caution_attr = any(a.grade == DiskHealthGrade.CAUTION for a in attributes)
    if (
        raw_low == "warning"
        or has_caution_attr
        or (health_percent is not None and health_percent <= 25)
        or (temp_c is not None and temp_c >= 55)
    ):
        return DiskHealthGrade.CAUTION, "Existen alertas preventivas (temperatura, sectores o desgaste). Vigila la unidad."

    if raw_low == "healthy" or attributes:
        return DiskHealthGrade.GOOD, "El disco funciona con normalidad y sin alertas SMART críticas."

    return DiskHealthGrade.UNKNOWN, "Estado básico detectado; usa 'Lectura SMART (Admin)' para el diagnóstico completo."


def _build_powershell_collector_script(output_file: Optional[str] = None) -> str:
    """Construye el script PowerShell que recolecta discos físicos, letras y datos SMART en JSON UTF-8."""
    emit_line = (
        f"$json | Set-Content -LiteralPath '{output_file}' -Encoding UTF8"
        if output_file
        else "Write-Output $json"
    )
    return f"""
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$smartStatusList = @()
$smartDataList = @()
try {{ $smartStatusList = @(Get-CimInstance -Namespace root\\wmi -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction Stop) }} catch {{}}
try {{ $smartDataList = @(Get-CimInstance -Namespace root\\wmi -ClassName MSStorageDriver_ATAPISmartData -ErrorAction Stop) }} catch {{}}

$disks = @(Get-PhysicalDisk | ForEach-Object {{
    $d = $_
    $rel = $null
    try {{ $rel = $d | Get-StorageReliabilityCounter -ErrorAction Stop }} catch {{}}
    $letters = @()
    try {{
        $letters = @(Get-Partition -DiskNumber ([int]$d.DeviceId) -ErrorAction SilentlyContinue | Where-Object {{ $_.DriveLetter }} | ForEach-Object {{ ([string]$_.DriveLetter) + ':\\' }})
    }} catch {{}}
    [PSCustomObject]@{{
        DeviceId = [string]$d.DeviceId
        FriendlyName = [string]$d.FriendlyName
        MediaType = [string]$d.MediaType
        BusType = [string]$d.BusType
        HealthStatus = [string]$d.HealthStatus
        OperationalStatus = [string]$d.OperationalStatus
        Size = [int64]$d.Size
        FirmwareVersion = [string]$d.FirmwareVersion
        SerialNumber = [string]$d.SerialNumber
        Letters = $letters
        Temperature = if ($rel) {{ $rel.Temperature }} else {{ $null }}
        TemperatureMax = if ($rel) {{ $rel.TemperatureMax }} else {{ $null }}
        Wear = if ($rel) {{ $rel.Wear }} else {{ $null }}
        PowerOnHours = if ($rel) {{ $rel.PowerOnHours }} else {{ $null }}
        ReadErrorsTotal = if ($rel) {{ $rel.ReadErrorsTotal }} else {{ $null }}
        ReadErrorsUncorrected = if ($rel) {{ $rel.ReadErrorsUncorrected }} else {{ $null }}
        WriteErrorsTotal = if ($rel) {{ $rel.WriteErrorsTotal }} else {{ $null }}
        WriteErrorsUncorrected = if ($rel) {{ $rel.WriteErrorsUncorrected }} else {{ $null }}
        StartStopCycleCount = if ($rel) {{ $rel.StartStopCycleCount }} else {{ $null }}
        ReadLatencyMax = if ($rel) {{ $rel.ReadLatencyMax }} else {{ $null }}
        WriteLatencyMax = if ($rel) {{ $rel.WriteLatencyMax }} else {{ $null }}
    }}
}})

$wmiSmart = @()
foreach ($st in $smartStatusList) {{
    $inst = [string]$st.InstanceName
    $matchData = $smartDataList | Where-Object {{ [string]$_.InstanceName -eq $inst }} | Select-Object -First 1
    $vs = if ($matchData -and $matchData.VendorSpecific) {{ [int[]]$matchData.VendorSpecific }} else {{ @() }}
    $wmiSmart += [PSCustomObject]@{{
        InstanceName = $inst
        PredictFailure = [bool]$st.PredictFailure
        VendorSpecific = $vs
    }}
}}

$payload = [PSCustomObject]@{{
    Disks = $disks
    WmiSmart = $wmiSmart
}}
$json = $payload | ConvertTo-Json -Depth 5 -Compress
{emit_line}
""".strip()


def _match_wmi_smart_for_disk(model: str, serial: str, wmi_entries: List[dict]) -> Optional[dict]:
    """Empareja una entrada WMI `InstanceName` con el disco físico por modelo o número de serie."""
    if not wmi_entries:
        return None
    norm_serial = (serial or "").strip().lower().replace("_", "").replace(".", "")
    tokens = [t.lower() for t in (model or "").split() if len(t) >= 4]

    for entry in wmi_entries:
        inst = str(entry.get("InstanceName") or "").lower()
        if norm_serial and len(norm_serial) >= 6 and norm_serial[:8] in inst.replace("_", ""):
            return entry
    for entry in wmi_entries:
        inst = str(entry.get("InstanceName") or "").lower()
        if tokens and any(tok in inst for tok in tokens):
            return entry
    return None


def parse_disk_health_payload(json_text: str) -> List[PhysicalDiskHealth]:
    """Parsea el JSON devuelto por el recolector PowerShell en objetos `PhysicalDiskHealth`."""
    if not json_text or not json_text.strip():
        return []
    try:
        # Eliminar posible BOM UTF-8
        clean = json_text.lstrip("\ufeff").strip()
        payload = json.loads(clean)
    except json.JSONDecodeError:
        return []

    raw_disks = payload.get("Disks") if isinstance(payload, dict) else payload
    if isinstance(raw_disks, dict):
        raw_disks = [raw_disks]
    if not isinstance(raw_disks, list):
        return []

    wmi_smart = payload.get("WmiSmart") if isinstance(payload, dict) else []
    if isinstance(wmi_smart, dict):
        wmi_smart = [wmi_smart]
    if not isinstance(wmi_smart, list):
        wmi_smart = []

    results: List[PhysicalDiskHealth] = []
    for d in raw_disks:
        if not isinstance(d, dict):
            continue
        dev_id = str(d.get("DeviceId") or "")
        model = str(d.get("FriendlyName") or f"Disco {dev_id}").strip()
        media_type = str(d.get("MediaType") or "Desconocido")
        if media_type.lower() == "unspecified":
            media_type = "SSD / Disco"
        bus_type = str(d.get("BusType") or "—")
        health_raw = str(d.get("HealthStatus") or "Unknown")
        op_status = str(d.get("OperationalStatus") or "OK")
        size_b = _safe_int(d.get("Size")) or 0
        firmware = str(d.get("FirmwareVersion") or "—").strip() or "—"
        serial = str(d.get("SerialNumber") or "—").strip() or "—"

        raw_letters = d.get("Letters") or []
        if isinstance(raw_letters, str):
            letters = [raw_letters]
        elif isinstance(raw_letters, list):
            letters = [str(x) for x in raw_letters if x]
        else:
            letters = []

        rel_attrs = _build_reliability_attributes(d)

        # Emparejar SMART binario SATA (si disponible)
        wmi_match = _match_wmi_smart_for_disk(model, serial, wmi_smart)
        predict_fail: Optional[bool] = None
        sata_attrs: List[SmartAttribute] = []
        sata_metrics: Dict[str, int] = {}
        if wmi_match:
            predict_fail = bool(wmi_match.get("PredictFailure", False))
            vs = wmi_match.get("VendorSpecific") or []
            if isinstance(vs, list) and vs:
                sata_attrs, sata_metrics = parse_sata_smart_vendor_bytes(vs)

        temp_c = _safe_int(d.get("Temperature"))
        if temp_c is not None and not (1 <= temp_c <= 120):
            temp_c = None
        if temp_c is None:
            temp_c = sata_metrics.get("temperature_c")

        temp_max_c = _safe_int(d.get("TemperatureMax"))
        wear = _safe_int(d.get("Wear"))
        health_pct: Optional[int] = None
        if wear is not None and 0 <= wear <= 100:
            health_pct = max(0, 100 - wear)
        elif "health_percent" in sata_metrics:
            health_pct = sata_metrics["health_percent"]

        hours = _safe_int(d.get("PowerOnHours"))
        if hours is None:
            hours = sata_metrics.get("power_on_hours")

        cycles = _safe_int(d.get("StartStopCycleCount"))
        if cycles is None:
            cycles = sata_metrics.get("start_stop_cycles")

        read_err = _safe_int(d.get("ReadErrorsUncorrected"))
        write_err = _safe_int(d.get("WriteErrorsUncorrected"))

        # Combinar atributos evitando duplicar temperatura/horas/vida útil si ya vienen en SATA SMART
        attributes: List[SmartAttribute] = list(sata_attrs)
        existing_names = {a.name.lower() for a in attributes}
        for ra in rel_attrs:
            if ra.name.lower() not in existing_names:
                attributes.append(ra)

        deep_loaded = bool(
            rel_attrs
            or sata_attrs
            or temp_c is not None
            or health_pct is not None
            or hours is not None
            or predict_fail is not None
        )

        # Si no hay SMART profundo aún, poblar filas básicas de Windows Storage para que la vista sea útil
        if not attributes:
            win_grade = (
                DiskHealthGrade.GOOD
                if health_raw.lower() == "healthy"
                else (DiskHealthGrade.CAUTION if health_raw.lower() == "warning" else DiskHealthGrade.BAD)
            )
            attributes = [
                SmartAttribute(
                    attr_id="WIN",
                    name="Estado de salud (Windows Storage)",
                    current=health_raw,
                    raw_value=op_status,
                    grade=win_grade,
                    explanation="Estado oficial reportado por el subsistema de almacenamiento de Windows.",
                ),
                SmartAttribute(
                    attr_id="BUS",
                    name="Tipo de medio e interfaz",
                    current=media_type,
                    raw_value=bus_type,
                    grade=DiskHealthGrade.GOOD,
                    explanation="Tecnología de almacenamiento (SSD/HDD) y bus físico (NVMe/SATA/USB).",
                ),
                SmartAttribute(
                    attr_id="FW",
                    name="Versión de Firmware",
                    current="—",
                    raw_value=firmware,
                    grade=DiskHealthGrade.GOOD,
                    explanation="Versión interna del controlador del disco.",
                ),
            ]

        grade, reason = _evaluate_disk_grade(health_raw, predict_fail, health_pct, temp_c, attributes)

        results.append(
            PhysicalDiskHealth(
                device_id=dev_id,
                model=model,
                media_type=media_type,
                bus_type=bus_type,
                letters=letters,
                size_bytes=size_b,
                firmware=firmware,
                serial=serial,
                health_status_raw=health_raw,
                operational_status=op_status,
                grade=grade,
                health_percent=health_pct,
                temperature_c=temp_c,
                temperature_max_c=temp_max_c,
                power_on_hours=hours,
                start_stop_cycles=cycles,
                read_errors_uncorrected=read_err,
                write_errors_uncorrected=write_err,
                predict_failure=predict_fail,
                smart_deep_loaded=deep_loaded,
                attributes=attributes,
                summary_reason=reason,
            )
        )

    # Ordenar poniendo C:\ primero, luego por letra o DeviceId
    def _sort_key(d: PhysicalDiskHealth) -> Tuple[int, str, str]:
        has_c = 0 if any(l.upper().startswith("C:") for l in d.letters) else 1
        first_l = d.letters[0].upper() if d.letters else "ZZ"
        return (has_c, first_l, d.device_id)

    results.sort(key=_sort_key)
    return results


def scan_physical_disks_sync() -> List[PhysicalDiskHealth]:
    """Consulta discos físicos y SMART disponible con los privilegios actuales."""
    if sys.platform != "win32":
        return []
    ps_script = _build_powershell_collector_script(output_file=None)
    enc = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
            capture_output=True,
            timeout=15,
            creationflags=_CREATE_NO_WINDOW,
        )
        out = (res.stdout or b"").decode("utf-8", errors="replace")
        return parse_disk_health_payload(out)
    except (OSError, subprocess.TimeoutExpired):
        return []


def scan_physical_disks_elevated_sync(timeout_seconds: float = 18.0) -> Tuple[bool, List[PhysicalDiskHealth], str]:
    """Lanza el recolector SMART con elevación UAC para obtener temperatura, desgaste y atributos SMART."""
    if sys.platform != "win32":
        return False, [], "Disponible solo en Windows."
    if is_user_admin():
        disks = scan_physical_disks_sync()
        return True, disks, "Lectura SMART completada."

    out_path = os.path.join(tempfile.gettempdir(), f"pcleaner_smart_{uuid.uuid4().hex}.json")
    ps_script = _build_powershell_collector_script(output_file=out_path)
    enc = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")
    params = f"-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand {enc}"

    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", "powershell.exe", params, None, 0)
        if rc <= 32:
            return False, [], "Elevación cancelada por el usuario."

        deadline = time.monotonic() + timeout_seconds
        last_size = -1
        while time.monotonic() < deadline:
            if os.path.isfile(out_path):
                cur_size = os.path.getsize(out_path)
                if cur_size > 2 and cur_size == last_size:
                    break
                last_size = cur_size
            time.sleep(0.25)

        if not os.path.isfile(out_path):
            return False, [], "No se recibió respuesta del análisis SMART elevado."

        with open(out_path, "r", encoding="utf-8-sig", errors="replace") as f:
            raw_json = f.read()
        disks = parse_disk_health_payload(raw_json)
        if not disks:
            return False, [], "No se pudieron interpretar los datos SMART devueltos."
        return True, disks, "Lectura SMART profunda completada."
    except OSError as exc:
        return False, [], f"Error al ejecutar lectura SMART ({exc})."
    finally:
        if os.path.isfile(out_path):
            try:
                os.unlink(out_path)
            except OSError:
                pass


class DiskHealthScanWorker(QThread):
    """Ejecuta el análisis de salud física/SMART en segundo plano."""

    finished_disk_health = pyqtSignal(bool, list, str)

    def __init__(self, elevated: bool = False) -> None:
        super().__init__()
        self.elevated = elevated

    def run(self) -> None:
        if self.elevated:
            ok, disks, msg = scan_physical_disks_elevated_sync()
            self.finished_disk_health.emit(ok, disks, msg)
        else:
            disks = scan_physical_disks_sync()
            msg = (
                f"{len(disks)} disco(s) físico(s) analizado(s)."
                if disks
                else "No se detectaron discos físicos."
            )
            self.finished_disk_health.emit(bool(disks), disks, msg)
