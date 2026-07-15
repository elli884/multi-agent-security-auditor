"""Insecure configuration module."""

DEBUG = True
SECRET_KEY = "hardcoded-flask-secret-key-12345"
DATABASE_URL = "postgresql://admin:password123@localhost/production_db"

ALLOWED_HOSTS = ["*"]
