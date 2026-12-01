import hashlib, tempfile, unittest
from pathlib import Path
from main import validate_bag

class BagCheckTests(unittest.TestCase):
    def make_bag(self, root, content=b"archive"):
        (root / "data").mkdir()
        (root / "data" / "item.txt").write_bytes(content)
        (root / "bagit.txt").write_text("BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n", encoding="utf-8")
        digest = hashlib.sha256(content).hexdigest()
        (root / "manifest-sha256.txt").write_text(f"{digest}  data/item.txt\n", encoding="utf-8")
    def test_valid_bag(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.make_bag(root); self.assertTrue(validate_bag(root)["valid"])
    def test_bad_checksum(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.make_bag(root)
            (root/"manifest-sha256.txt").write_text("0"*64+"  data/item.txt\n")
            self.assertFalse(validate_bag(root)["valid"])
    def test_unmanifested_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.make_bag(root); (root/"data"/"extra.bin").write_bytes(b"x")
            self.assertFalse(validate_bag(root)["valid"])
if __name__ == "__main__": unittest.main()
