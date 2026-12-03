"""Teacher credentials and short-lived, server-side sessions."""

import argparse
import getpass
import hashlib
import json
import logging
import os
import secrets
from pathlib import Path
from time import monotonic

from fastapi import HTTPException, Request
from pydantic import BaseModel, Field, TypeAdapter, ValidationError

TEACHERS_FILE = Path(__file__).with_name("teachers.json")
SESSION_COOKIE = "teacher_session"
SESSION_SECONDS = 8 * 60 * 60
sessions: dict[str, tuple[str, float]] = {}
logger = logging.getLogger(__name__)


class TeacherCredential(BaseModel):
    salt: str = Field(pattern=r"^[0-9a-f]{32}$")
    password_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


def password_hash(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), 600_000
    ).hex()


def load_teachers() -> dict[str, TeacherCredential]:
    return TypeAdapter(dict[str, TeacherCredential]).validate_json(
        TEACHERS_FILE.read_text()
    )


def authenticate(username: str, password: str) -> bool:
    try:
        teachers = load_teachers()
    except (OSError, UnicodeError, ValidationError) as error:
        logger.error("Teacher credentials could not be loaded (%s)", type(error).__name__)
        raise HTTPException(
            status_code=503, detail="Teacher login is unavailable. Contact the administrator."
        ) from error
    credential = teachers.get(username)
    # Do the same expensive check even for an unknown username.
    salt = credential.salt if credential else "0" * 32
    expected = credential.password_hash if credential else "0" * 64
    matches = secrets.compare_digest(password_hash(password, salt), expected)
    return credential is not None and matches


def check_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    if origin and origin != str(request.base_url).rstrip("/"):
        raise HTTPException(status_code=403, detail="Cross-origin changes are not allowed")


def current_teacher(request: Request) -> str | None:
    token = request.cookies.get(SESSION_COOKIE, "")
    session = sessions.get(token)
    if session is None:
        return None
    username, expires = session
    if expires <= monotonic():
        sessions.pop(token, None)
        return None
    return username


def require_teacher(request: Request) -> str:
    check_origin(request)
    username = current_teacher(request)
    if username is None:
        raise HTTPException(status_code=401, detail="Teacher login required")
    return username


def assign_teacher() -> None:
    parser = argparse.ArgumentParser(description="Assign or reset a teacher password")
    parser.add_argument("username")
    args = parser.parse_args()
    if not args.username.strip() or len(args.username) > 100:
        parser.error("Username must contain 1 to 100 nonblank characters")
    password = getpass.getpass("Assigned password (at least 12 characters): ")
    if not 12 <= len(password) <= 1024:
        parser.error("Password must contain 12 to 1024 characters")
    if password != getpass.getpass("Confirm password: "):
        parser.error("Passwords do not match")
    teachers = load_teachers() if TEACHERS_FILE.exists() else {}
    salt = secrets.token_hex(16)
    teachers[args.username] = TeacherCredential(
        salt=salt, password_hash=password_hash(password, salt)
    )
    with open(TEACHERS_FILE, "w", opener=lambda path, flags: os.open(path, flags, 0o600)) as output:
        json.dump({name: value.model_dump() for name, value in teachers.items()}, output, indent=2)
        output.write("\n")
    print(f"Password assigned for {args.username}. Restart the server to revoke existing sessions.")


if __name__ == "__main__":
    assign_teacher()
