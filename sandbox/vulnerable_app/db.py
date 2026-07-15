"""Database helper with injection-prone query builder."""

import sqlite3


class Database:
    def __init__(self, path: str) -> None:
        self._conn = sqlite3.connect(path)

    def search(self, table: str, column: str, value: str) -> list[tuple]:
        cursor = self._conn.cursor()
        # VULN: Dynamic SQL
        cursor.execute(f"SELECT * FROM {table} WHERE {column} = '{value}'")
        return cursor.fetchall()

    def run_raw(self, sql: str) -> None:
        cursor = self._conn.cursor()
        cursor.execute(sql)
        self._conn.commit()
