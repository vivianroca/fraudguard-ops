"""Autenticación local por tokens bearer y autorización por rol."""
from __future__ import annotations

import hmac
import os
from dataclasses import dataclass

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Principal:
    subject: str
    role: str


def principal(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)) -> Principal:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(401, "Autenticación requerida", headers={"WWW-Authenticate": "Bearer"})
    token = credentials.credentials
    configured = (
        ("analista", os.getenv("FRAUDGUARD_API_TOKEN_ANALISTA", ""),
         os.getenv("FRAUDGUARD_API_ANALISTA_ID", "analista-local")),
        ("administrador", os.getenv("FRAUDGUARD_API_TOKEN_ADMIN", ""),
         os.getenv("FRAUDGUARD_API_ADMIN_ID", "administrador-local")),
        ("servicio_airflow", os.getenv("FRAUDGUARD_API_TOKEN_AIRFLOW", ""), "airflow"),
    )
    matches = [(role, subject) for role, secret, subject in configured
               if secret and hmac.compare_digest(token, secret)]
    if len(matches) != 1:
        raise HTTPException(401, "Credencial inválida", headers={"WWW-Authenticate": "Bearer"})
    role, subject = matches[0]
    return Principal(subject=subject, role=role)


def allow(*roles: str):
    def dependency(user: Principal = Depends(principal)) -> Principal:
        if user.role not in roles:
            raise HTTPException(403, "Permiso insuficiente")
        return user
    return dependency
