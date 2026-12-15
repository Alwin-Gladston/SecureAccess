import os
from urllib.parse import quote_plus

from dotenv import load_dotenv


load_dotenv()


class Config:

    SECRET_KEY = os.environ.get(
        "SECRET_KEY"
    )

    MYSQL_USER = os.environ.get("MYSQL_USER", "secureaccess")

    MYSQL_PASSWORD = os.environ.get(
        "MYSQL_PASSWORD"
    )

    MYSQL_HOST = os.environ.get("MYSQL_HOST", "localhost")

    MYSQL_DATABASE = os.environ.get("MYSQL_DATABASE", "secure_access_db")

    if not SECRET_KEY:
        raise RuntimeError(
            "SECRET_KEY is not configured."
        )

    if not MYSQL_PASSWORD:
        raise RuntimeError(
            "MYSQL_PASSWORD is not configured."
        )

    SQLALCHEMY_DATABASE_URI = (
        f"mysql+pymysql://"
        f"{quote_plus(MYSQL_USER)}:"
        f"{quote_plus(MYSQL_PASSWORD)}"
        f"@{MYSQL_HOST}/"
        f"{MYSQL_DATABASE}"
    )

    SQLALCHEMY_TRACK_MODIFICATIONS = False