import os
import tempfile
import unittest

from core.safety import SafetyLevel, assess_file_safety, is_system_directory
from core.scanner import scan_directory_sync
from core.trash import move_to_recycle_bin, reveal_in_explorer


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


if __name__ == "__main__":
    unittest.main()
