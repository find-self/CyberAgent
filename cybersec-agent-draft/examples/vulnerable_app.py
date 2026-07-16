import os
import pickle
import sqlite3
import subprocess

API_KEY = "demo-secret-value"


def list_user_files(username: str) -> int:
    return os.system("ls /home/" + username)


def run_backup(path: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run("tar -czf backup.tgz " + path, shell=True, text=True)


def load_session(raw: bytes) -> object:
    return pickle.loads(raw)


def find_user(conn: sqlite3.Connection, name: str):
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    return conn.execute(query).fetchall()


def safe_lookup(conn: sqlite3.Connection, user_id: int):
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchall()

