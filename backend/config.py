import os
from datetime import timedelta
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
load_dotenv(os.path.join(BASE_DIR, ".env"))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "cybershield-dev-secret-change-me")
    JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY", "cybershield-jwt-dev-secret-change-me")
    JWT_EXPIRATION_HOURS = int(os.environ.get("JWT_EXPIRATION_HOURS", "24"))

    default_db_path = os.path.join(BASE_DIR, "backend", "instance", "cybershield.db")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{default_db_path.replace(os.sep, '/')}",
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    CORS_ORIGINS = [
        origin.strip()
        for origin in os.environ.get(
            "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
        ).split(",")
        if origin.strip()
    ]

    VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "").strip()

    LOGIN_RATE_LIMIT_MAX = int(os.environ.get("LOGIN_RATE_LIMIT_MAX", "10"))
    LOGIN_RATE_LIMIT_WINDOW_SEC = int(os.environ.get("LOGIN_RATE_LIMIT_WINDOW_SEC", "300"))
    API_RATE_LIMIT_MAX = int(os.environ.get("API_RATE_LIMIT_MAX", "120"))
    API_RATE_LIMIT_WINDOW_SEC = int(os.environ.get("API_RATE_LIMIT_WINDOW_SEC", "60"))
    DEFAULT_FAILED_LOGIN_THRESHOLD = int(os.environ.get("DEFAULT_FAILED_LOGIN_THRESHOLD", "3"))

    PASSWORD_RESET_EXPIRY_MINUTES = 15
    JWT_EXPIRY_DELTA = timedelta(hours=JWT_EXPIRATION_HOURS)


class TestConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    LOGIN_RATE_LIMIT_MAX = 15
    API_RATE_LIMIT_MAX = 500
