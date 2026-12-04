import glob
import json
import os
import re
import struct
import sys
import tempfile
import unittest

from PyQt6.QtWidgets import QApplication

from core.disk_health import (
    DiskHealthGrade,
    parse_disk_health_payload,
    parse_sata_smart_vendor_bytes,
    scan_physical_disks_sync,
)

from core.network import (
    apply_dns_preset,
    get_firewall_profiles_status,
    identify_dns_provider,
    parse_arp_output,
    parse_netsh_dns_output,
    run_network_audit_sync,
)
from core.privacy import (
    clean_privacy_traces,
    get_privacy_settings,
    scan_privacy_traces,
)
from core.recovery import (
    RecoverySource,
    classify_file_category,
    parse_recycle_metadata,
    recover_item_to_folder,
    restore_item_to_original,
    scan_backup_and_autorecover,
    scan_recycle_bin_items,
)
from core.scanner import DiskInfo, format_disk_display_name
from core.security import (
    ThreatSeverity,
    audit_hosts_file,
    audit_startup_persistence,
    get_defender_status,
    is_trusted_os_binary_path,
    verify_embedded_signature,
)
from ui.main_window import PCleanerWindow


_APP: QApplication | None = None


def _get_qapp() -> QApplication:
    global _APP
    inst = QApplication.instance()
    if isinstance(inst, QApplication):
        return inst
    if _APP is None:
        _APP = QApplication([])
    return _APP


class TestSecurityAndPrivacy(unittest.TestCase):
    def test_defender_status_and_embedded_signatures(self):
        status = get_defender_status()
        self.assertIsInstance(status.summary_badge, str)
        if status.available and status.mpcmdrun_path:
            self.assertTrue(os.path.isfile(status.mpcmdrun_path))
            self.assertTrue(verify_embedded_signature(status.mpcmdrun_path))

        # Un archivo no firmado en carpeta temporal debe devolver False
        with tempfile.TemporaryDirectory(dir=os.path.dirname(__file__)) as tmpdir:
            fake_exe = os.path.join(tmpdir, "unsigned_fake.exe")
            with open(fake_exe, "wb") as f:
                f.write(b"MZ" + b"\x00" * 256)
            self.assertFalse(verify_embedded_signature(fake_exe))

    def test_trusted_os_binary_paths(self):
        self.assertTrue(is_trusted_os_binary_path(r"C:\Windows\System32\svchost.exe"))
        self.assertTrue(is_trusted_os_binary_path(r"C:\Windows\explorer.exe"))
        self.assertFalse(is_trusted_os_binary_path(r"C:\Windows\Temp\evil.exe"))
        self.assertFalse(is_trusted_os_binary_path(r"C:\Users\Demo\AppData\Local\Temp\svchost.exe"))

    def test_audit_startup_persistence_flags_suspicious_entries(self):
        extra = [
            ("HKCU\\Run", "EvilUpdater", r'"C:\Users\Demo\AppData\Local\Temp\updater.exe" --silent'),
            ("HKCU\\Run", "HiddenPS", r'powershell.exe -WindowStyle Hidden -EncodedCommand SQBFAFgA'),
        ]
        findings = audit_startup_persistence(extra_entries=extra)
        titles = {f.title: f for f in findings}
        self.assertIn("Inicio sospechoso: EvilUpdater", titles)
        self.assertEqual(titles["Inicio sospechoso: EvilUpdater"].severity, ThreatSeverity.HIGH)
        self.assertIn("Inicio sospechoso: HiddenPS", titles)
        self.assertEqual(titles["Inicio sospechoso: HiddenPS"].severity, ThreatSeverity.HIGH)

    def test_audit_hosts_file_ignores_localhost_and_flags_hijack(self):
        with tempfile.TemporaryDirectory(dir=os.path.dirname(__file__)) as tmpdir:
            hosts_file = os.path.join(tmpdir, "sample_hosts.txt")
            with open(hosts_file, "w", encoding="utf-8") as f:
                f.write(
                    "# Comentario\n"
                    "127.0.0.1 localhost\n"
                    "::1 ip6-localhost\n"
                    "127.0.0.1 windowsupdate.microsoft.com\n"
                )
            findings = audit_hosts_file(hosts_path=hosts_file)
            self.assertTrue(
                any(f.severity == ThreatSeverity.HIGH and "seguridad" in f.title.lower() for f in findings),
                findings,
            )

            # Solo localhost no debe generar alertas
            with open(hosts_file, "w", encoding="utf-8") as f:
                f.write("127.0.0.1 localhost\n127.0.0.1 app.local\n")
            self.assertEqual(audit_hosts_file(hosts_path=hosts_file), [])

    def test_scan_and_clean_privacy_traces_recent_lnk_safe(self):
        with tempfile.TemporaryDirectory(dir=os.path.dirname(__file__)) as tmpdir:
            user_home = os.path.join(tmpdir, "DemoUser")
            recent_dir = os.path.join(user_home, "AppData", "Roaming", "Microsoft", "Windows", "Recent")
            auto_dest = os.path.join(recent_dir, "AutomaticDestinations")
            os.makedirs(auto_dest)

            lnk_path = os.path.join(recent_dir, "doc.lnk")
            jl_path = os.path.join(auto_dest, "abc.automaticDestinations-ms")
            with open(lnk_path, "wb") as f:
                f.write(b"L" * 1024)
            with open(jl_path, "wb") as f:
                f.write(b"J" * 2048)

            traces = scan_privacy_traces(user_home=user_home, include_system=False)
            by_id = {t.id: t for t in traces}
            self.assertIn("trace_recent_links", by_id)
            self.assertTrue(by_id["trace_recent_links"].is_safe_default)
            self.assertEqual(by_id["trace_recent_links"].specific_files, [lnk_path])
            self.assertIn("trace_jump_lists", by_id)
            self.assertFalse(by_id["trace_jump_lists"].is_safe_default)

            # Limpiar solo trace_recent_links debe respetar AutomaticDestinations
            cleaned, freed, skipped = clean_privacy_traces([by_id["trace_recent_links"]])
            self.assertEqual(cleaned, 1)
            self.assertEqual(skipped, 0)
            self.assertGreaterEqual(freed, 1024)
            self.assertFalse(os.path.exists(lnk_path))
            self.assertTrue(os.path.exists(jl_path))

    def test_privacy_settings_readable(self):
        items = get_privacy_settings()
        self.assertEqual(len(items), 5)
        keys = {i.key for i in items}
        self.assertEqual(keys, {"advertising_id", "tailored_experiences", "webcam", "microphone", "location"})

    def test_network_parsers_dns_arp_and_firewall(self):
        fw = get_firewall_profiles_status()
        self.assertEqual(set(fw.keys()), {"Dominio", "Privado", "Público"})

        sample_netsh = (
            'Configuración para la interfaz "Ethernet"\n'
            "    Servidores DNS configurados a través de DHCP:  1.1.1.1\n"
            "                                                   1.0.0.1\n"
            'Configuración para la interfaz "Loopback Pseudo-Interface 1"\n'
            "    Servidores DNS configurados estáticamente:   127.0.0.1\n"
        )
        iface, dns = parse_netsh_dns_output(sample_netsh, active_interfaces=["Ethernet"])
        self.assertEqual(iface, "Ethernet")
        self.assertEqual(dns, ["1.1.1.1", "1.0.0.1"])

        provider, is_safe = identify_dns_provider(dns)
        self.assertEqual(provider, "Cloudflare")
        self.assertTrue(is_safe)

        router_prov, router_safe = identify_dns_provider(["192.168.1.1"])
        self.assertIn("192.168.1.1", router_prov)
        self.assertFalse(router_safe)

        sample_arp = (
            "Interfaz: 192.168.1.20 --- 0x5\n"
            "  Dirección de Internet          Dirección física      Tipo\n"
            "  192.168.1.1           aa-bb-cc-dd-ee-01     dinámico\n"
            "  192.168.1.255         ff-ff-ff-ff-ff-ff     estático\n"
            "  224.0.0.22            01-00-5e-00-00-16     estático\n"
            "  192.168.1.45          11-22-33-44-55-66     dinámico\n"
        )
        devs = parse_arp_output(sample_arp, local_ips=["192.168.1.20"])
        self.assertEqual([d.ip for d in devs], ["192.168.1.1", "192.168.1.45"])
        self.assertIn("Router", devs[0].kind)

        # Rechazar interfaz inexistente al intentar aplicar DNS
        ok, _msg = apply_dns_preset("InterfazFalsa_NoExiste", "cloudflare")
        self.assertFalse(ok)

    def test_run_network_audit_sync_returns_snapshot(self):
        snap = run_network_audit_sync()
        self.assertEqual(len(snap.checks), 6)
        check_keys = {c.key for c in snap.checks}
        self.assertEqual(check_keys, {"firewall", "smb1", "rdp", "proxy", "dns", "ports"})

    def test_recovery_parse_recycle_bin_and_restore_without_overwrite(self):
        self.assertEqual(classify_file_category("informe.pdf"), "Documentos")
        self.assertEqual(classify_file_category("foto.png"), "Imágenes")
        self.assertEqual(classify_file_category("carpeta", is_dir=True), "Carpetas")

        with tempfile.TemporaryDirectory(dir=os.path.dirname(__file__)) as tmpdir:
            # Simular unidad con $Recycle.Bin/<SID>/$I... y $R...
            drive_dir = os.path.join(tmpdir, "DriveSim")
            sid_dir = os.path.join(drive_dir, "$Recycle.Bin", "S-1-5-21-999")
            orig_dir = os.path.join(tmpdir, "Origin")
            os.makedirs(sid_dir)
            os.makedirs(orig_dir)

            orig_path = os.path.join(orig_dir, "proyecto.docx")
            # Construir cabecera $I versión 2 (Windows 10/11)
            encoded_path = (orig_path + "\x00").encode("utf-16le")
            filetime_2025 = 133800000000000000
            header_v2 = struct.pack("<QqQI", 2, 1234, filetime_2025, len(orig_path) + 1) + encoded_path

            i_file = os.path.join(sid_dir, "$IABC123.docx")
            r_file = os.path.join(sid_dir, "$RABC123.docx")
            with open(i_file, "wb") as f:
                f.write(header_v2)
            with open(r_file, "wb") as f:
                f.write(b"CONTENIDO_DOCX" * 20)

            parsed = parse_recycle_metadata(i_file)
            self.assertIsNotNone(parsed)
            size_b, ts, path_str = parsed
            self.assertEqual(size_b, 1234)
            self.assertGreater(ts, 0)
            self.assertEqual(path_str, orig_path)

            items = scan_recycle_bin_items(drives=[drive_dir])
            self.assertEqual(len(items), 1)
            item = items[0]
            self.assertEqual(item.name, "proyecto.docx")
            self.assertEqual(item.category, "Documentos")
            self.assertEqual(item.source, RecoverySource.RECYCLE_BIN)

            # Guardar copia en otra carpeta (no destructivo)
            copy_dir = os.path.join(tmpdir, "RecoveredCopy")
            os.makedirs(copy_dir)
            copy_res = recover_item_to_folder(item, copy_dir)
            self.assertTrue(copy_res.success)
            self.assertTrue(os.path.isfile(copy_res.restored_path))
            self.assertTrue(os.path.isfile(r_file))

            # Crear archivo preexistente en ruta original para verificar que nunca sobrescribe
            with open(orig_path, "wb") as f:
                f.write(b"NO_SOBRESCRIBIR")

            restore_res = restore_item_to_original(item)
            self.assertTrue(restore_res.success)
            self.assertNotEqual(restore_res.restored_path, orig_path)
            self.assertIn("(recuperado 1)", restore_res.restored_path)
            self.assertTrue(os.path.isfile(restore_res.restored_path))
            self.assertFalse(os.path.exists(i_file))
            with open(orig_path, "rb") as f:
                self.assertEqual(f.read(), b"NO_SOBRESCRIBIR")

    def test_recovery_scan_backup_and_autorecover(self):
        with tempfile.TemporaryDirectory(dir=os.path.dirname(__file__)) as tmpdir:
            docs = os.path.join(tmpdir, "Documents")
            os.makedirs(docs)
            bak = os.path.join(docs, "notas.bak")
            lock = os.path.join(docs, "~$notas.docx")
            with open(bak, "wb") as f:
                f.write(b"BACKUP_DATA" * 10)
            with open(lock, "wb") as f:
                f.write(b"LOCK")

            found = scan_backup_and_autorecover(user_home=tmpdir)
            names = [i.name for i in found]
            self.assertIn("notas.bak", names)
            self.assertNotIn("~$notas.docx", names)

    def test_disk_banner_selector_formats_and_syncs_drives(self):
        self.assertEqual(
            format_disk_display_name(DiskInfo("C:\\", "C:\\", 100, 50, 50, 50.0, label="", is_removable=False)),
            "Disco C:\\",
        )
        self.assertEqual(
            format_disk_display_name(DiskInfo("D:\\", "D:\\", 100, 50, 50, 50.0, label="Juegos", is_removable=False)),
            "Disco D:\\ (Juegos)",
        )
        self.assertEqual(
            format_disk_display_name(DiskInfo("F:\\", "F:\\", 100, 50, 50, 50.0, label="Backup", is_removable=True)),
            "USB F:\\ (Backup)",
        )

        _get_qapp()
        win = PCleanerWindow()
        try:
            self.assertGreaterEqual(win.health_drive_combo.count(), 1)
            if win.health_drive_combo.count() >= 2:
                second_mount = win.health_drive_combo.itemData(1)
                win.health_drive_combo.setCurrentIndex(1)
                self.assertEqual(win._selected_disk_mount, second_mount)
                self.assertEqual(win.target_combo.currentData(), second_mount)
        finally:
            win.close()

    def test_disk_health_sata_smart_and_nvme_payload_parsing(self):
        # Construir tabla binaria SATA SMART (512 bytes) con 0x05=3 (Caution), 0x09=1500h, 0xC2=41°C, 0xE7=94%
        raw = [0] * 512
        entries = [
            (0x05, 99, 3),      # Sectores reasignados = 3 -> CAUTION
            (0x09, 98, 1500),   # Horas encendido = 1500
            (0xC2, 59, 41),     # Temperatura = 41 °C
            (0xE7, 94, 6),      # Vida útil SSD = 94%
        ]
        for idx, (attr_id, current, raw_val) in enumerate(entries):
            off = 2 + idx * 12
            raw[off] = attr_id
            raw[off + 3] = current
            for b in range(6):
                raw[off + 5 + b] = (raw_val >> (8 * b)) & 0xFF

        attrs, metrics = parse_sata_smart_vendor_bytes(raw)
        by_id = {a.attr_id: a for a in attrs}
        self.assertEqual(metrics["temperature_c"], 41)
        self.assertEqual(metrics["power_on_hours"], 1500)
        self.assertEqual(metrics["health_percent"], 94)
        self.assertEqual(by_id["05"].grade, DiskHealthGrade.CAUTION)

        sample_json = json.dumps(
            {
                "Disks": [
                    {
                        "DeviceId": "2",
                        "FriendlyName": "WD Green SN350 500GB",
                        "MediaType": "SSD",
                        "BusType": "NVMe",
                        "HealthStatus": "Healthy",
                        "OperationalStatus": "OK",
                        "Size": 500107862016,
                        "FirmwareVersion": "236050WD",
                        "SerialNumber": "SN-NVME-1234",
                        "Letters": ["C:\\"],
                        "Temperature": 39,
                        "TemperatureMax": 51,
                        "Wear": 4,
                        "PowerOnHours": 2100,
                        "ReadErrorsUncorrected": 0,
                        "WriteErrorsUncorrected": 0,
                    },
                    {
                        "DeviceId": "1",
                        "FriendlyName": "KINGSTON SA400S37480G",
                        "MediaType": "SSD",
                        "BusType": "SATA",
                        "HealthStatus": "Healthy",
                        "OperationalStatus": "OK",
                        "Size": 480103981056,
                        "FirmwareVersion": "SBFKK1C3",
                        "SerialNumber": "50026B778593050E",
                        "Letters": ["D:\\"],
                    },
                ],
                "WmiSmart": [
                    {
                        "InstanceName": "SCSI\\Disk&Ven_KINGSTON&Prod_SA400S37480G\\50026B778593050E_0",
                        "PredictFailure": False,
                        "VendorSpecific": raw,
                    }
                ],
            }
        )
        parsed = parse_disk_health_payload(sample_json)
        self.assertEqual(len(parsed), 2)
        nvme, sata = parsed[0], parsed[1]
        self.assertEqual(nvme.letters, ["C:\\"])
        self.assertEqual(nvme.grade, DiskHealthGrade.GOOD)
        self.assertEqual(nvme.health_percent, 96)
        self.assertEqual(nvme.temperature_c, 39)
        self.assertTrue(nvme.smart_deep_loaded)

        self.assertEqual(sata.letters, ["D:\\"])
        self.assertEqual(sata.grade, DiskHealthGrade.CAUTION)
        self.assertEqual(sata.temperature_c, 41)
        self.assertEqual(sata.power_on_hours, 1500)

        # Consulta en vivo en Windows debe devolver al menos 1 disco físico
        live_disks = scan_physical_disks_sync()
        self.assertGreaterEqual(len(live_disks), 1)

    def test_main_window_nine_pages_theme_toggle_and_strict_emoji_rule(self):
        _get_qapp()
        win = PCleanerWindow()
        try:
            self.assertEqual(win.tabs.count(), 9)
            self.assertEqual(win.tabs.currentIndex(), 0)
            for idx in range(9):
                win.tabs.setCurrentIndex(idx)
                self.assertEqual(win.tabs.currentIndex(), idx)

            win._apply_theme("light", persist=False)
            self.assertEqual(win._theme, "light")
            win._apply_theme("dark", persist=False)
            self.assertEqual(win._theme, "dark")
        finally:
            win.close()

        # Verificar regla estricta de emojis: cero emojis fuera de los botones de la barra lateral
        base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")

        no_emoji_files = [
            os.path.join(base_dir, "ui", "hub_view.py"),
            os.path.join(base_dir, "ui", "security_view.py"),
            os.path.join(base_dir, "ui", "privacy_view.py"),
            os.path.join(base_dir, "ui", "network_view.py"),
            os.path.join(base_dir, "ui", "recovery_view.py"),
            os.path.join(base_dir, "ui", "disk_health_view.py"),
            os.path.join(base_dir, "ui", "help_widgets.py"),
            os.path.join(base_dir, "ui", "treemap_widget.py"),
            os.path.join(base_dir, "core", "security.py"),
            os.path.join(base_dir, "core", "privacy.py"),
            os.path.join(base_dir, "core", "network.py"),
            os.path.join(base_dir, "core", "recovery.py"),
            os.path.join(base_dir, "core", "disk_health.py"),
        ]
        for path in no_emoji_files:
            with open(path, encoding="utf-8") as f:
                content = f.read()
            self.assertIsNone(emoji_re.search(content), f"Emoji inesperado encontrado en {path}")

        # En main_window.py solo se permiten emojis en los botones de la barra lateral
        allowed_sidebar_markers = ("nav_entries", "theme_toggle_btn", "smart_empty_bin_btn")
        with open(os.path.join(base_dir, "ui", "main_window.py"), encoding="utf-8") as f:
            lines = f.readlines()
        for lineno, line in enumerate(lines, 1):
            if emoji_re.search(line):
                ctx = "".join(lines[max(0, lineno - 14) : lineno + 1])
                self.assertTrue(
                    any(m in ctx for m in allowed_sidebar_markers),
                    f"Emoji fuera de la barra lateral en main_window.py:{lineno}: {line.strip()}",
                )


if __name__ == "__main__":
    unittest.main()
