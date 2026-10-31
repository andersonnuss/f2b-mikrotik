#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
f2b-mikrotik google - "Entrar com Google" no painel, via OAuth 2.0 / OpenID Connect.

Fluxo de codigo com PKCE, `state` e `nonce`, sem bibliotecas externas:
    https://developers.google.com/identity/openid-connect/openid-connect

O painel so aceita contas cujo e-mail verificado pelo Google e igual ao e-mail de um usuario
ativo cadastrado; ninguem cria acesso sozinho. O client_id e o client_secret ficam no
config.ini ([web] google_client_id / google_client_secret), fora do alcance do painel.
"""

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
ISSUERS = ("https://accounts.google.com", "accounts.google.com")
CALLBACK_PATH = "/auth/google/retorno"
PENDING_TTL = 600  # tempo para concluir o login no Google
MAX_PENDING = 500  # /auth/google e publico: limita a memoria usada por logins nunca concluidos


class GoogleError(Exception):
    """Login com Google recusado; a mensagem vai para o usuario."""


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _same(a, b):
    return hmac.compare_digest(str(a or "").encode("utf-8"), str(b or "").encode("utf-8"))


class GoogleAuth:
    def __init__(self, client_id, client_secret, public_url="", timeout=10):
        self.client_id = client_id.strip()
        self.client_secret = client_secret.strip()
        self.public_url = public_url.strip().rstrip("/")
        self.timeout = timeout
        self.lock = threading.Lock()
        self.pending = {}  # cookie do login em andamento -> {state, nonce, verifier, created}

    @property
    def configured(self):
        return bool(self.client_id and self.client_secret)

    # -- enderecos ------------------------------------------------------------------
    def base_url(self, host, scheme):
        return self.public_url or "%s://%s" % (scheme, host)

    def redirect_uri(self, host, scheme):
        """Precisa ser identica a cadastrada no Google Cloud. Atras de proxy, defina [web] public_url."""
        return self.base_url(host, scheme) + CALLBACK_PATH

    def other_address(self, host, path):
        """O cookie do login e do endereco acessado: se o login comecou por outro endereco (ex.: IP
        local), a volta do Google em public_url nao o enxergaria. Devolve o endereco certo, ou None."""
        if not self.public_url:
            return None
        public = urllib.parse.urlsplit(self.public_url)
        return None if (host or "").lower() == public.netloc.lower() else "%s://%s%s" % (
            public.scheme, public.netloc, path)

    # -- fluxo ----------------------------------------------------------------------
    def start(self, host, scheme):
        """Retorna (cookie do login em andamento, URL do Google)."""
        pending = {"state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
                   "verifier": secrets.token_urlsafe(48), "created": time.time(),
                   "redirect_uri": self.redirect_uri(host, scheme)}
        token = secrets.token_urlsafe(32)
        with self.lock:
            now = time.time()
            for t in [t for t, p in self.pending.items() if now - p["created"] > PENDING_TTL]:
                del self.pending[t]
            while len(self.pending) >= MAX_PENDING:  # descarta o mais antigo
                del self.pending[min(self.pending, key=lambda t: self.pending[t]["created"])]
            self.pending[token] = pending
        params = {
            "client_id": self.client_id, "redirect_uri": pending["redirect_uri"], "response_type": "code",
            "scope": "openid email profile", "state": pending["state"], "nonce": pending["nonce"],
            "code_challenge": _b64url(hashlib.sha256(pending["verifier"].encode("ascii")).digest()),
            "code_challenge_method": "S256", "prompt": "select_account",
        }
        return token, AUTH_URL + "?" + urllib.parse.urlencode(params)

    def finish(self, token, query):
        """Trata a volta do Google. Retorna {'email', 'name'} ou levanta GoogleError.
        Na excecao, `.reason` traz o motivo tecnico (para o log/auditoria) e `.code`, o codigo da tela."""
        with self.lock:
            pending = self.pending.pop(token or "", None)  # uso unico
        if query.get("error"):
            raise _error("Login com Google cancelado.", "google: %s" % query["error"], "cancelado")
        if pending is None:
            raise _error("O login com Google expirou ou nao foi iniciado aqui. Tente de novo.",
                         "sem o login em andamento (cookie nao foi gravado ou nao voltou)", "expirado")
        if time.time() - pending["created"] > PENDING_TTL:
            raise _error("O login com Google expirou. Tente de novo.", "login em andamento expirado", "expirado")
        if not _same(query.get("state"), pending["state"]):
            raise _error("O login com Google expirou ou nao foi iniciado aqui. Tente de novo.",
                         "state diferente do iniciado", "expirado")
        if not query.get("code"):
            raise _error("Resposta do Google sem codigo de autorizacao.", "sem code")

        body = urllib.parse.urlencode({
            "code": query["code"], "client_id": self.client_id, "client_secret": self.client_secret,
            "redirect_uri": pending["redirect_uri"], "grant_type": "authorization_code",
            "code_verifier": pending["verifier"],
        }).encode("ascii")
        req = urllib.request.Request(TOKEN_URL, data=body, method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            try:
                detail = json.loads(e.read().decode("utf-8"))
                detail = "%s %s" % (detail.get("error", ""), detail.get("error_description", ""))
            except (ValueError, OSError):
                detail = ""
            raise _error("O Google recusou o login. Tente de novo.",
                         "troca do codigo falhou: HTTP %d %s" % (e.code, detail.strip()))
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise _error("Nao foi possivel falar com o Google. Tente de novo.", "troca do codigo: %s" % e, "indisponivel")
        return self.validate_id_token(data.get("id_token"), pending["nonce"])

    def validate_id_token(self, id_token, nonce):
        """Confere as afirmacoes do id_token. Ele vem direto do Google por HTTPS (troca do codigo no
        servidor), entao a especificacao dispensa conferir a assinatura."""
        parts = str(id_token or "").split(".")
        if len(parts) != 3:
            raise _error("Resposta do Google invalida.", "id_token mal formado")
        try:
            claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise _error("Resposta do Google invalida.", "id_token ilegivel")
        if not isinstance(claims, dict):
            raise _error("Resposta do Google invalida.", "id_token ilegivel")
        audience = claims.get("aud") if isinstance(claims.get("aud"), list) else [claims.get("aud")]
        if claims.get("iss") not in ISSUERS:
            raise _error("Emissor do token invalido.", "iss=%r" % claims.get("iss"))
        if self.client_id not in audience:
            raise _error("Token emitido para outro aplicativo.", "aud=%r" % claims.get("aud"))
        try:
            expired = float(claims.get("exp")) <= time.time()
        except (TypeError, ValueError):
            expired = True
        if expired:
            raise _error("Token do Google expirado.", "exp=%r" % claims.get("exp"))
        if not _same(claims.get("nonce"), nonce):
            raise _error("Token do Google nao corresponde a este login.", "nonce diferente")
        if claims.get("email_verified") is not True or not claims.get("email"):
            raise _error("A conta Google nao tem e-mail verificado.", "email nao verificado", "nao_verificado")
        return {"email": str(claims["email"]).strip().lower(), "name": str(claims.get("name") or "")}


def _error(message, reason, code="recusado"):
    """`code` vai para a tela de login, que mostra uma mensagem fixa para cada codigo."""
    e = GoogleError(message)
    e.reason, e.code = reason, code
    return e
