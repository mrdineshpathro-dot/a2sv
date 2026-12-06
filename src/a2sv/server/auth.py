from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from fastapi import Depends, HTTPException, Request, WebSocket, status

ROLE_RANK = {"viewer": 1, "auditor": 2, "operator": 3, "agent": 3, "admin": 4}


@dataclass
class Principal:
    subject: str
    role: str = "viewer"
    allow_cidrs: list[str] = field(default_factory=list)
    auth_method: str = "token"


class AuthManager:
    def __init__(self) -> None:
        self._tokens: dict[str, Principal] = {}
        raw_json = os.environ.get("A2SV_API_TOKENS")
        if raw_json:
            try:
                parsed = json.loads(raw_json)
                for token, spec in parsed.items():
                    self.add_token(token, spec.get("user", "api"), spec.get("role", "viewer"), spec.get("allow_cidrs", []))
            except Exception:
                pass
        admin_tok = os.environ.get("A2SV_ADMIN_TOKEN")
        self.generated_admin_token: str | None = None
        if admin_tok:
            self.add_token(admin_tok, "admin", "admin")
        elif not self._tokens and os.environ.get("A2SV_DEV_NO_AUTH", "").lower() not in ("1", "true", "yes"):
            self.generated_admin_token = secrets.token_urlsafe(32)
            self.add_token(self.generated_admin_token, "bootstrap-admin", "admin")
        self.dev_no_auth = os.environ.get("A2SV_DEV_NO_AUTH", "").lower() in ("1", "true", "yes")
        self.oidc_jwks_url = os.environ.get("A2SV_OIDC_JWKS_URL")
        self.oidc_issuer = os.environ.get("A2SV_OIDC_ISSUER")
        self.oidc_audience = os.environ.get("A2SV_OIDC_AUDIENCE")
        self._jwks_cache: dict[str, Any] = {}
        self._jwks_fetched_at = 0.0

    @staticmethod
    def _hash(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def add_token(self, token: str, subject: str, role: str = "viewer", allow_cidrs: list[str] | None = None) -> None:
        if role not in ROLE_RANK:
            raise ValueError(f"Unknown role: {role}")
        self._tokens[self._hash(token)] = Principal(subject, role, allow_cidrs or [], "token")

    def _b64url(self, data: str) -> bytes:
        return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))

    async def _get_jwks(self) -> dict[str, Any]:
        if time.time() - self._jwks_fetched_at > 600 or not self._jwks_cache:
            async with httpx.AsyncClient(timeout=8.0) as client:
                r = await client.get(self.oidc_jwks_url or "")
                r.raise_for_status()
                self._jwks_cache = {k["kid"]: k for k in r.json().get("keys", []) if "kid" in k}
                self._jwks_fetched_at = time.time()
        return self._jwks_cache

    async def verify_oidc_jwt(self, token: str) -> Principal:
        try:
            h_b64, p_b64, s_b64 = token.split(".")
            header = json.loads(self._b64url(h_b64))
            claims = json.loads(self._b64url(p_b64))
            sig = self._b64url(s_b64)
        except Exception as exc:
            raise HTTPException(status_code=401, detail="Malformed bearer JWT") from exc
        now = int(time.time())
        if claims.get("exp") and int(claims["exp"]) < now:
            raise HTTPException(status_code=401, detail="Expired JWT")
        if self.oidc_issuer and claims.get("iss") != self.oidc_issuer:
            raise HTTPException(status_code=401, detail="Invalid JWT issuer")
        if self.oidc_audience:
            aud = claims.get("aud")
            auds = aud if isinstance(aud, list) else [aud]
            if self.oidc_audience not in auds:
                raise HTTPException(status_code=401, detail="Invalid JWT audience")
        jwks = await self._get_jwks()
        jwk = jwks.get(header.get("kid"))
        if not jwk:
            raise HTTPException(status_code=401, detail="Unknown JWT signing key (kid)")
        signing_input = f"{h_b64}.{p_b64}".encode()
        alg = header.get("alg")
        kty = jwk.get("kty")
        try:
            if kty == "RSA":
                n = int.from_bytes(self._b64url(jwk["n"]), "big")
                e = int.from_bytes(self._b64url(jwk["e"]), "big")
                pub = rsa.RSAPublicNumbers(e, n).public_key()
                from cryptography.hazmat.primitives import hashes

                hash_alg = {"RS256": hashes.SHA256(), "RS384": hashes.SHA384(), "RS512": hashes.SHA512()}[alg]
                pub.verify(sig, signing_input, padding.PKCS1v15(), hash_alg)
            elif kty == "EC":
                from cryptography.hazmat.primitives import hashes

                curve = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1()}[jwk["crv"]]
                x = int.from_bytes(self._b64url(jwk["x"]), "big")
                y = int.from_bytes(self._b64url(jwk["y"]), "big")
                pub = ec.EllipticCurvePublicNumbers(x, y, curve).public_key()
                hash_alg = hashes.SHA256() if alg == "ES256" else hashes.SHA384()
                pub.verify(sig, signing_input, ec.ECDSA(hash_alg))
            else:
                raise ValueError(f"Unsupported JWK kty {kty}")
        except Exception as exc:
            raise HTTPException(status_code=401, detail="Invalid JWT signature") from exc
        role_claim = claims.get("a2sv_role") or (claims.get("roles") or ["viewer"])[0]
        role = role_claim if role_claim in ROLE_RANK else "viewer"
        return Principal(str(claims.get("sub", "oidc-user")), role, claims.get("allow_cidrs", []), "oidc")

    async def authenticate(self, token: str | None) -> Principal:
        if not token:
            if self.dev_no_auth:
                return Principal("dev-local", "admin", [], "dev")
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing API token")
        if self.oidc_jwks_url and token.count(".") == 2:
            return await self.verify_oidc_jwt(token)
        principal = self._tokens.get(self._hash(token))
        if not principal:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API token")
        return principal


def extract_token(request: Request) -> str | None:
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.headers.get("X-A2SV-Token") or request.cookies.get("a2sv_token")


def require_role(min_role: str):
    async def dependency(request: Request) -> Principal:
        auth: AuthManager = request.app.state.auth
        principal = await auth.authenticate(extract_token(request))
        if ROLE_RANK.get(principal.role, 0) < ROLE_RANK[min_role]:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Requires role '{min_role}' (have '{principal.role}')")
        request.state.principal = principal
        return principal

    return Depends(dependency)


async def authenticate_ws(websocket: WebSocket, auth: AuthManager) -> Principal | None:
    token = websocket.query_params.get("token") or websocket.headers.get("X-A2SV-Token")
    hdr = websocket.headers.get("Authorization", "")
    if not token and hdr.lower().startswith("bearer "):
        token = hdr[7:].strip()
    try:
        return await auth.authenticate(token)
    except HTTPException:
        return None
