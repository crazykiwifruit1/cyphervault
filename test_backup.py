from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from backup import copy_vault
from flaskserver2 import create_app


class BackupTests(unittest.TestCase):
    def test_backup_restore_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, backup, restored = (root / name for name in ("vault.db", "backup.db", "restored.db"))
            client = create_app(source).test_client()
            credentials = {"username": "alice", "password": "master password"}
            self.assertEqual(client.post("/api/register", json=credentials).status_code, 201)
            self.assertEqual(client.post("/api/login", json=credentials).status_code, 200)
            profile = {"profile": "private-profile", "username": "private-user", "password": "private-password"}
            self.assertEqual(client.post("/api/profile/store", json=profile).status_code, 200)
            with closing(sqlite3.connect(source)) as db:
                index, data = db.execute("SELECT profile,data FROM profiles").fetchone()
                self.assertIsInstance(index, bytes)
                for value in profile.values():
                    self.assertNotIn(value.encode(), index + data)
            copy_vault(source, backup)
            with self.assertRaises(FileExistsError):
                copy_vault(source, backup)
            copy_vault(backup, restored)
            restored_client = create_app(restored).test_client()
            self.assertEqual(restored_client.post("/api/login", json=credentials).status_code, 200)
            self.assertEqual(restored_client.get("/api/profiles").json["profiles"], [profile])

    def test_reject_non_vault(self):
        with tempfile.TemporaryDirectory() as folder:
            source, target = Path(folder) / "other.db", Path(folder) / "target.db"
            with closing(sqlite3.connect(source)) as db:
                db.execute("CREATE TABLE other (id INTEGER)")
            with self.assertRaises(ValueError):
                copy_vault(source, target)
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
