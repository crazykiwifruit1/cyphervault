"""Copy a vault consistently using SQLite's online backup API.

The destination must not exist. The resulting database remains encrypted.
"""
import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3


def copy_vault(source, destination):
    source = Path(source).expanduser().resolve(strict=True)
    destination = Path(destination).expanduser().resolve()
    if not source.is_file() or source == destination:
        raise ValueError("Source must be a file distinct from destination")
    # Reserve the destination exclusively. Never overwrite an existing vault.
    fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    try:
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as src:
            with closing(sqlite3.connect(destination)) as dst:
                src.backup(dst)
                check = dst.execute("PRAGMA integrity_check").fetchall()
                if check != [("ok",)]:
                    raise ValueError("Database integrity check failed")
                tables = {row[0] for row in dst.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
                if not {"accounts", "profiles"} <= tables:
                    raise ValueError("Not a CypherVault database")
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description="Back up or restore an encrypted CypherVault database to a new file.")
    parser.add_argument("source", help="Existing vault or backup database")
    parser.add_argument("destination", help="New database file, which must not exist")
    args = parser.parse_args()
    try:
        copy_vault(args.source, args.destination)
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.exit(1, f"Copy failed: {exc}\n")
    print("Encrypted database copied successfully.")


if __name__ == "__main__":
    main()
