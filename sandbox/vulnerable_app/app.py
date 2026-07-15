"""Intentionally vulnerable sample application for security auditor demos."""

from __future__ import annotations

import hashlib
import os
import pickle
import subprocess

import requests

# VULN: Hardcoded secret
API_KEY = "sk-abcdefghijklmnopqrstuvwxyz123456"
AWS_ACCESS_KEY = "AKIAIOSFODNN7SECURE1"
PASSWORD = "super_secret_admin_password"

DEBUG = True


def run_user_command(user_input: str) -> str:
    """VULN: Command injection via shell=True."""
    result = subprocess.run(
        f"echo Processing: {user_input}",
        shell=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def lookup_user(user_id: str, cursor) -> None:
    """VULN: SQL injection via f-string."""
    query = f"SELECT * FROM users WHERE id = '{user_id}'"
    cursor.execute(query)


def load_session(data: bytes) -> object:
    """VULN: Insecure deserialization."""
    return pickle.loads(data)


def evaluate_expression(expression: str) -> object:
    """VULN: Code injection via eval."""
    return eval(expression)


def hash_password(password: str) -> str:
    """VULN: Weak MD5 hashing."""
    return hashlib.md5(password.encode()).hexdigest()


def fetch_external(url: str) -> requests.Response:
    """VULN: TLS verification disabled."""
    return requests.get(url, verify=False)


def main() -> None:
    print("Vulnerable demo app. Do not deploy to production!")
    print(f"Debug mode: {DEBUG}")
    print(f"API key prefix: {API_KEY[:6]}...")


if __name__ == "__main__":
    main()
