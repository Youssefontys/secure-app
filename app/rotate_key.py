# Key rotation (MIT-17, MIT-18): encrypts every value again with the current key, so the previous key can go.
# Set the new key as DATA_ENCRYPTION_KEY (with DATA_ENCRYPTION_KEY_VERSION, such as v2) and the old one as
# DATA_ENCRYPTION_KEY_PREVIOUS (with its version), then in the container of the app:  python rotate_key.py
# Safe to run twice and while the app runs. Prints only numbers. Exit 1 if a value could not be read: keep the old key.

import os
import sys

import encryption
import psycopg

# What is encrypted: table, column and the context the app uses where it writes it.
COLUMNS = (("users", "totp_secret", "totp_secret"), ("notes", "title", "note_title"), ("notes", "body", "note_body"))


def main():
    done = current = unreadable = lost_race = 0
    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
        for table, column, kind in COLUMNS:
            owner = "id" if table == "users" else "user_id"
            rows = conn.execute(f"SELECT id, {owner}, {column} FROM {table} WHERE {column} IS NOT NULL").fetchall()
            for row_id, user_id, stored in rows:
                if encryption.is_current(stored):
                    current += 1
                    continue
                fresh = encryption.reencrypt(stored, kind, user_id)
                if fresh is None:
                    unreadable += 1
                    continue
                # Only if the value is still the one we read: a note that changed in the meantime is already current.
                changed = conn.execute(
                    f"UPDATE {table} SET {column} = %s WHERE id = %s AND {column} = %s", (fresh, row_id, stored)
                ).rowcount
                done, lost_race = done + changed, lost_race + (1 - changed)
    print(
        f"rotated to {encryption.KEY_VERSION}: {done}; already current: {current}; changed in the meantime: {lost_race}; not readable: {unreadable}"
    )
    return 1 if unreadable else 0


if __name__ == "__main__":
    sys.exit(main())
