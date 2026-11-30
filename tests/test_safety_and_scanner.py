import os
import tempfile
import unittest

from core.cleaner import scan_smart_clean_targets
from core.safety import (
    SafetyLevel,
    assess_file_safety,
    assess_path_safety,
    is_system_directory,
)
from core.scanner import scan_directory_sync, scan_tree_sync
from core.trash import (
    clean_directory_contents_to_recycle_bin,
    clean_specific_files_to_recycle_bin,
    move_to_recycle_bin,
    reveal_in_explorer,
)


class TestSafetyAndScanner(unittest.TestCase):
    def test_system_directories_detected(self):
        self.assertTrue(is_system_directory(r"C:\Windows"))
        self.assertTrue(is_system_directory(r"C:\Program Files"))
        self.assertTrue(is_system_directory(r"C:\$Recycle.Bin"))
        self.assertFalse(is_system_directory(r"C:\Users\Demo\Downloads"))

    def test_protected_files_blocked(self):
        cases = [
            r"C:\Windows\System32\kernel32.dll",
            r"C:\pagefile.sys",
            r"C:\Users\Demo\app\helper.dll",
            r"C:\Users\Demo\driver.sys",
        ]
        for path in cases:
            res = assess_file_safety(path)
            self.assertEqual(res.level, SafetyLevel.PROTECTED, path)
            self.assertFalse(res.can_delete, path)

    def test_caution_files_flagged(self):
        res_dep = assess_file_safety(r"C:\Users\Demo\project\node_modules\pkg\bundle.bin")
        self.assertEqual(res_dep.level, SafetyLevel.CAUTION)
        self.assertTrue(res_dep.can_delete)

        res_db = assess_file_safety(r"C:\Users\Demo\Documents\data.sqlite3")
        self.assertEqual(res_db.level, SafetyLevel.CAUTION)
        self.assertTrue(res_db.can_delete)

    def test_safe_files_detected(self):
        res_tmp = assess_file_safety(r"C:\Users\Demo\AppData\Local\Temp\old_cache.tmp")
        self.assertEqual(res_tmp.level, SafetyLevel.SAFE)
        self.assertTrue(res_tmp.can_delete)

        res_vid = assess_file_safety(r"C:\Users\Demo\Videos\recording.mp4")
        self.assertEqual(res_vid.level, SafetyLevel.SAFE)
        self.assertTrue(res_vid.can_delete)

    def test_move_to_recycle_bin_refuses_protected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            dll_path = os.path.join(tmpdir, "critical.dll")
            with open(dll_path, "wb") as f:
                f.write(b"0" * 1024)
            res = move_to_recycle_bin(dll_path)
            self.assertFalse(res.success)
            self.assertTrue(os.path.exists(dll_path))

    def test_scanner_skips_system_dirs_and_sorts_by_size(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Carpeta simulada de sistema que debe omitirse
            sys_dir = os.path.join(tmpdir, "Windows")
            os.makedirs(sys_dir)
            with open(os.path.join(sys_dir, "big_sys.bin"), "wb") as f:
                f.write(b"x" * 50_000)

            # Archivos de usuario
            small = os.path.join(tmpdir, "small.log")
            big = os.path.join(tmpdir, "big.mp4")
            with open(small, "wb") as f:
                f.write(b"a" * 5_000)
            with open(big, "wb") as f:
                f.write(b"b" * 20_000)

            results, scanned, skipped, restricted = scan_directory_sync(
                tmpdir, min_size_bytes=1_000, max_results=10
            )
            self.assertEqual(skipped, 1)
            self.assertEqual(scanned, 2)
            self.assertEqual(restricted, 0)
            self.assertEqual([r.name for r in results], ["big.mp4", "small.log"])

    def test_reveal_missing_or_restricted_returns_clear_message(self):
        res = reveal_in_explorer(r"C:\__no_existe_pcleaner__\sub\archivo.bin")
        self.assertFalse(res.success)
        self.assertTrue(res.restricted)
        self.assertIn("bajo nivel", res.message.lower())

    def test_gpu_and_browser_caches_classified_as_safe(self):
        safe_paths = [
            (r"C:\Users\Demo\AppData\Local\NVIDIA\DXCache", True),
            (r"C:\Users\Demo\AppData\Local\NVIDIA\GLCache\shader.bin", False),
            (r"C:\Users\Demo\AppData\Local\D3DSCache", True),
            (r"C:\Users\Demo\AppData\Local\Google\Chrome\User Data\Default\Cache", True),
            (r"C:\Users\Demo\AppData\Roaming\discord\Cache", True),
            (r"C:\Users\Demo\AppData\Local\pip\cache", True),
        ]
        for path, is_dir in safe_paths:
            res = assess_path_safety(path, is_dir=is_dir)
            self.assertEqual(res.level, SafetyLevel.SAFE, path)
            self.assertTrue(res.can_delete, path)

    def test_appdata_app_folders_caution_and_windowsapps_protected(self):
        app_res = assess_path_safety(r"C:\Users\Demo\AppData\Local\MiJuegoGuardado", is_dir=True)
        self.assertEqual(app_res.level, SafetyLevel.CAUTION)
        self.assertTrue(app_res.can_delete)

        winapps_res = assess_path_safety(
            r"C:\Users\Demo\AppData\Local\Microsoft\WindowsApps", is_dir=True
        )
        self.assertEqual(winapps_res.level, SafetyLevel.PROTECTED)
        self.assertFalse(winapps_res.can_delete)

    def test_scan_tree_sync_aggregates_folder_sizes_and_orders_desc(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            dir_a = os.path.join(tmpdir, "CarpetaGrande")
            dir_a_sub = os.path.join(dir_a, "Sub")
            dir_b = os.path.join(tmpdir, "CarpetaPequena")
            os.makedirs(dir_a_sub)
            os.makedirs(dir_b)

            with open(os.path.join(dir_a_sub, "video.bin"), "wb") as f:
                f.write(b"x" * 15_000)
            with open(os.path.join(dir_a, "nota.bin"), "wb") as f:
                f.write(b"y" * 5_000)
            with open(os.path.join(dir_b, "tiny.bin"), "wb") as f:
                f.write(b"z" * 2_000)
            with open(os.path.join(tmpdir, "root.bin"), "wb") as f:
                f.write(b"r" * 3_000)

            root_node, top_files, scanned, skipped, restricted = scan_tree_sync(
                tmpdir, min_file_size_bytes=2_500, max_file_results=10
            )
            self.assertEqual(scanned, 4)
            self.assertEqual(skipped, 0)
            self.assertEqual(restricted, 0)
            self.assertEqual(root_node.total_size, 25_000)
            self.assertEqual(root_node.total_files_count, 4)
            self.assertEqual(root_node.subdirs_count, 3)
            self.assertEqual([c.name for c in root_node.child_dirs], ["CarpetaGrande", "CarpetaPequena"])
            self.assertEqual(root_node.child_dirs[0].total_size, 20_000)
            self.assertEqual([f.name for f in top_files], ["video.bin", "nota.bin", "root.bin"])

    def test_smart_clean_targets_detects_nvidia_temp_and_appdata(self):
        # Evitar usar %TEMP% del sistema como raíz porque su ruta ya contiene AppData\Local\Temp
        with tempfile.TemporaryDirectory(dir=os.path.dirname(__file__)) as tmpdir:
            user_home = os.path.join(tmpdir, "Alan")
            nv_dx = os.path.join(user_home, "AppData", "Local", "NVIDIA", "DXCache")
            user_temp = os.path.join(user_home, "AppData", "Local", "Temp")
            custom_app = os.path.join(user_home, "AppData", "Local", "MiAppPesada")
            custom_cache = os.path.join(custom_app, "GPUCache")
            os.makedirs(nv_dx)
            os.makedirs(user_temp)
            os.makedirs(custom_cache)

            with open(os.path.join(nv_dx, "shader.bin"), "wb") as f:
                f.write(b"s" * 20_000)
            with open(os.path.join(user_temp, "install.tmp"), "wb") as f:
                f.write(b"t" * 12_000)
            with open(os.path.join(custom_cache, "gpu.cache"), "wb") as f:
                f.write(b"c" * 8_000)
            with open(os.path.join(custom_app, "save.dat"), "wb") as f:
                f.write(b"d" * 35_000)

            targets = scan_smart_clean_targets(
                user_profiles=[("Alan", user_home)],
                min_appdata_folder_bytes=30_000,
                min_cache_bytes=1_000,
                include_system_temp=False,
            )
            paths = {os.path.normcase(t.path): t for t in targets}
            self.assertIn(os.path.normcase(nv_dx), paths)
            self.assertEqual(paths[os.path.normcase(nv_dx)].safety.level, SafetyLevel.SAFE)
            self.assertIn(os.path.normcase(user_temp), paths)
            self.assertIn(os.path.normcase(custom_cache), paths)
            self.assertEqual(paths[os.path.normcase(custom_cache)].safety.level, SafetyLevel.SAFE)
            self.assertIn(os.path.normcase(custom_app), paths)
            self.assertEqual(paths[os.path.normcase(custom_app)].safety.level, SafetyLevel.CAUTION)

    def test_clean_directory_contents_blocks_protected_dir(self):
        res = clean_directory_contents_to_recycle_bin(r"C:\Windows")
        self.assertFalse(res.success)
        self.assertEqual(res.deleted_count, 0)

    def test_global_system_root_and_game_paths_classified_as_safe(self):
        cases = [
            (r"C:\Windows\SoftwareDistribution\Download", True),
            (r"C:\ProgramData\NVIDIA Corporation\Downloader", True),
            (r"C:\AMD", True),
            (r"C:\Users\Demo\.cache\huggingface", True),
            (r"C:\Program Files (x86)\Steam\steamapps\shadercache", True),
        ]
        for path, is_dir in cases:
            res = assess_path_safety(path, is_dir=is_dir)
            self.assertEqual(res.level, SafetyLevel.SAFE, path)
            self.assertTrue(res.can_delete, path)

        # Carpetas estructurales siguen estrictamente protegidas
        for protected_dir in (r"C:\Windows", r"C:\Windows\System32", r"C:\ProgramData"):
            res = assess_path_safety(protected_dir, is_dir=True)
            self.assertEqual(res.level, SafetyLevel.PROTECTED, protected_dir)
            self.assertFalse(res.can_delete, protected_dir)

    def test_heuristic_junk_and_downloads_detection(self):
        with tempfile.TemporaryDirectory(dir=os.path.dirname(__file__)) as tmpdir:
            user_home = os.path.join(tmpdir, "Alan")
            proj_dir = os.path.join(user_home, "Documents", "MiProyecto")
            pycache_dir = os.path.join(proj_dir, "__pycache__")
            dl_dir = os.path.join(user_home, "Downloads")
            os.makedirs(pycache_dir)
            os.makedirs(dl_dir)

            with open(os.path.join(proj_dir, "error.log"), "wb") as f:
                f.write(b"l" * 3_000)
            with open(os.path.join(proj_dir, "crash.dmp"), "wb") as f:
                f.write(b"d" * 4_000)
            with open(os.path.join(pycache_dir, "mod.cpython-313.pyc"), "wb") as f:
                f.write(b"p" * 2_500)
            with open(os.path.join(dl_dir, "descarga.crdownload"), "wb") as f:
                f.write(b"c" * 3_500)

            targets = scan_smart_clean_targets(
                user_profiles=[("Alan", user_home)],
                min_appdata_folder_bytes=50_000,
                min_cache_bytes=1_000,
                include_system_temp=False,
            )
            titles = [t.title for t in targets]
            self.assertTrue(any("Temporales y logs sueltos" in t for t in titles), titles)
            self.assertTrue(any("__pycache__" in t for t in titles), titles)
            self.assertTrue(any("Descargas incompletas" in t for t in titles), titles)

    def test_clean_specific_files_refuses_protected_and_keeps_normal_files(self):
        with tempfile.TemporaryDirectory(dir=os.path.dirname(__file__)) as tmpdir:
            dll_path = os.path.join(tmpdir, "keep.dll")
            doc_path = os.path.join(tmpdir, "documento.txt")
            with open(dll_path, "wb") as f:
                f.write(b"1" * 1024)
            with open(doc_path, "wb") as f:
                f.write(b"2" * 1024)

            res = clean_specific_files_to_recycle_bin([dll_path])
            self.assertFalse(res.success)
            self.assertTrue(os.path.exists(dll_path))
            self.assertTrue(os.path.exists(doc_path))


if __name__ == "__main__":
    unittest.main()
