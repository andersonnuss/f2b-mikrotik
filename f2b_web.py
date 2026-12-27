#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
f2b-mikrotik web - painel do f2b-mikrotik.

Consulta o que esta bloqueado (fail2ban, blacklist e cada MikroTik), mostra estatisticas e
permite operar: desbanir, manter blacklist e whitelist, cadastrar roteadores, ajustar as
configuracoes de operacao e gerenciar usuarios. Tudo o que muda fica na trilha de auditoria.

A configuracao editavel fica no banco SQLite (f2b_store.py); o agente percebe as mudancas em
~2 s e replica nos roteadores. Login por sessao (cookie HttpOnly/SameSite=Strict), com papeis:
    leitura   - so consulta
    operador  - + desbanir e blacklist
    admin     - + whitelist, roteadores, configuracoes, usuarios e auditoria

Entrar com Google (opcional): OAuth 2.0 / OpenID Connect, so para usuarios ativos cujo e-mail
cadastrado e o da conta Google (f2b_google.py; credenciais em [web] google_client_id/secret).

Sem dependencias externas (Python 3.7+).

    python3 f2b_web.py -c /etc/f2b-mikrotik/config.ini [--port 8088]
"""

import argparse
import collections
import csv
import io
import ipaddress
import json
import logging
import os
import re
import secrets
import ssl
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import f2b_countries  # noqa: E402
import f2b_geo  # noqa: E402
import f2b_google  # noqa: E402
import f2b_http  # noqa: E402
import f2b_mikrotik as core  # noqa: E402
import f2b_sensor  # noqa: E402
import f2b_sources  # noqa: E402
import f2b_store  # noqa: E402

STATIC_DIR = os.path.join(HERE, "web")
PUBLIC_FILES = {"/login": ("login.html", "text/html; charset=utf-8"),
                "/login.js": ("login.js", "application/javascript; charset=utf-8"),
                "/app.css": ("app.css", "text/css; charset=utf-8")}
PRIVATE_FILES = {"/": ("index.html", "text/html; charset=utf-8"),
                 "/app.js": ("app.js", "application/javascript; charset=utf-8")}
MAX_BODY = 64 * 1024
QUERY_TIMEOUT = 5.0  # o painel nao espera um roteador fora do ar pelo timeout inteiro do agente
COOKIE = "f2b_session"
# motivo de cada bloqueio no historico (grafico de estatisticas), na ordem das cores do painel
REASONS = (
    ("fail2ban", "kind = 'ban' AND jail NOT LIKE 'http:%'"),
    ("http", "kind = 'ban' AND jail LIKE 'http:%' AND jail NOT LIKE 'http:combo:%' AND jail != 'http:honeypot'"),
    ("combo", "kind = 'ban' AND jail LIKE 'http:combo:%'"),
    ("honeypot", "kind = 'ban' AND jail = 'http:honeypot'"),
    ("blacklist", "kind = 'bl-add'"),
)
OAUTH_COOKIE = "f2b_oauth"  # login com Google em andamento (so vale em /auth/google)
SESSION_IDLE = 8 * 3600
ROLE_RANK = {"leitura": 0, "operador": 1, "admin": 2}
EXPIRY_CHOICES = {0, 3600, 6 * 3600, 86400, 7 * 86400, 30 * 86400, 90 * 86400}
MAX_STATS_HOURS = 366 * 24

log = logging.getLogger("f2b-web")


class ApiError(Exception):
    def __init__(self, status, message, extra=None):
        super().__init__(message)
        self.status = status
        self.extra = extra or {}


def relation(target, entry):
    """Como `target` (IP ou rede consultado) se relaciona com `entry`: 'igual', 'dentro', 'contem' ou None."""
    if entry is None or target.version != entry.version:
        return None
    t_net, e_net = core.is_network(target), core.is_network(entry)
    if not t_net and not e_net:
        return "igual" if target == entry else None
    if not t_net:
        return "dentro" if target in entry else None
    if not e_net:
        return "contem" if entry in target else None
    if target == entry:
        return "igual"
    if target.subnet_of(entry):
        return "dentro"
    if entry.subnet_of(target):
        return "contem"
    return None


def sort_key(key):
    entry = core.normalize_ip(key)
    if entry is None:
        return (9, 0, key)
    addr = entry.network_address if core.is_network(entry) else entry
    return (entry.version, int(addr), key)


def service_state(name):
    try:
        p = subprocess.run(["systemctl", "is-active", name], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, timeout=5)
        return p.stdout.strip() or "desconhecido"
    except (OSError, subprocess.TimeoutExpired):
        return "desconhecido"


def public_router(r):
    out = {k: r[k] for k in ("id", "name", "host", "port", "username", "use_ssl", "timeout", "enabled")}
    out["has_password"] = bool(r.get("password"))
    for k in ("created_at", "created_by", "updated_at", "updated_by"):
        out[k] = r.get(k)
    return out


# --------------------------------------------------------------------------- #
# Sessoes e limite de tentativas de login
# --------------------------------------------------------------------------- #
class Sessions:
    def __init__(self):
        self.lock = threading.Lock()
        self.data = {}

    def create(self, username):
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.data[token] = {"username": username, "seen": time.time()}
        return token

    def get(self, token):
        with self.lock:
            s = self.data.get(token or "")
            if s is None:
                return None
            if time.time() - s["seen"] > SESSION_IDLE:
                del self.data[token]
                return None
            s["seen"] = time.time()
            return s["username"]

    def drop(self, token):
        with self.lock:
            self.data.pop(token or "", None)

    def drop_user(self, username, keep=None):
        with self.lock:
            for t in [t for t, s in self.data.items() if s["username"].lower() == username.lower() and t != keep]:
                del self.data[t]


class LoginLimiter:
    """5 falhas em 15 min a partir do mesmo IP bloqueiam novas tentativas por 15 min."""
    WINDOW, MAX_FAILS = 900, 5

    def __init__(self):
        self.lock = threading.Lock()
        self.fails = collections.defaultdict(collections.deque)

    def blocked_for(self, ip):
        with self.lock:
            q = self.fails[ip]
            while q and time.time() - q[0] > self.WINDOW:
                q.popleft()
            return int(self.WINDOW - (time.time() - q[0])) if len(q) >= self.MAX_FAILS else 0

    def fail(self, ip):
        # um login certo nao zera o contador: senao quem tem uma conta valida intercalaria logins
        # corretos para testar senhas de outros usuarios sem nunca ser bloqueado
        with self.lock:
            self.fails[ip].append(time.time())


# --------------------------------------------------------------------------- #
# Painel
# --------------------------------------------------------------------------- #
class Panel:
    def __init__(self, cfg):
        self.agent = core.Agent(cfg)
        self.store = self.agent.store
        self.agent_log = cfg["agent"].get("logfile").strip()
        self.write_lock = threading.Lock()
        self.install_lock = threading.Lock()  # uma instalacao de sensor por vez
        self.pool = ThreadPoolExecutor(max_workers=8)
        self.events = self.agent.open_events()  # o agente grava; o painel so consulta
        web = cfg["web"]
        self.geo_file = web.get("geo_file").strip() or f2b_geo.DEFAULT_FILE
        self.ipinfo_url = web.get("ipinfo_url").strip() or None
        self.geo = self.geo_updater = self.ipinfo = None
        self.country_sizes = f2b_countries.Sizes()
        self.google = f2b_google.GoogleAuth(web.get("google_client_id"), web.get("google_client_secret"),
                                            web.get("public_url"))
        self._geo_sig = None
        self.apply_settings()

    # -- configuracao vinda do banco ------------------------------------------------
    def refresh(self, force=False):
        """Rele o banco (mudancas do agente/outro processo, ou forcado apos uma gravacao deste)."""
        if self.agent.reload(force=force):
            self.apply_settings()

    def apply_settings(self):
        s = self.agent.settings
        sig = (s["geoip"], s["geo_provider"], s["ipinfo_token"], s["geo_cache_days"])
        if sig == self._geo_sig:
            return
        self._geo_sig = sig
        if s["geoip"]:
            self._start_geo()
        self.geo_enabled = bool(s["geoip"])
        if self.ipinfo is not None:
            self.ipinfo.disabled = True  # a thread antiga fica ociosa
            self.ipinfo = None
        if s["geo_provider"] == "ipinfo":
            if not s["ipinfo_token"]:
                log.error("fonte do pais = ipinfo, mas o token esta vazio; usando so as tabelas dos RIRs")
                return
            try:
                self.ipinfo = f2b_geo.IpinfoLite(
                    s["ipinfo_token"], os.path.join(os.path.dirname(self.geo_file) or ".", "geo_cache.db"),
                    ttl_days=int(s["geo_cache_days"]), url=self.ipinfo_url)
                log.info("geo: pais via ipinfo Lite (cache %s dias), com as tabelas dos RIRs como reserva",
                         s["geo_cache_days"])
            except (core.sqlite3.Error, OSError) as e:
                log.error("geo: nao foi possivel abrir o cache do ipinfo: %s; usando so os RIRs", e)

    def _start_geo(self):
        if self.geo is None:
            self.geo = f2b_geo.GeoDB(self.geo_file)
            self.geo_updater = f2b_geo.GeoUpdater(self.geo)
            self.geo_updater.start()
        if not self.geo.ready:  # tabela ja no disco: carrega agora, sem esperar a thread
            try:
                self.geo.load()
            except (OSError, EOFError, ValueError):
                pass  # o GeoUpdater registra o erro

    # -- bloqueio de paises -----------------------------------------------------------
    def _rir_country(self, value):
        """Pais pelas tabelas dos RIRs: e por elas (e nao pelo ipinfo) que o bloqueio de paises decide."""
        self._start_geo()
        return self.geo.lookup(value) if self.geo.ready else None

    def _own_countries(self, client_ip=""):
        """{cc: [de onde]}: paises da propria rede, da whitelist e de quem esta usando o painel."""
        out = {}
        own = (self.store.get_meta_json("own_ips", {}) or {}).get("ips", {})
        for ip, origins in own.items():
            out.setdefault(self._rir_country(ip), []).append("%s (%s)" % (ip, ", ".join(origins)))
        for row in self.store.whitelist():
            out.setdefault(self._rir_country(row["entry"]), []).append("whitelist: %s" % row["entry"])
        if client_ip:
            out.setdefault(self._rir_country(client_ip), []).append("seu acesso ao painel: %s" % client_ip)
        out.pop(None, None)
        return out

    def countries(self, client_ip=""):
        self.refresh()
        s = self.agent.settings
        self._start_geo()
        try:
            sizes = self.country_sizes.get(self.geo_file)
        except (OSError, EOFError, ValueError) as e:
            log.warning("tabela de paises invalida: %s", e)
            sizes = {}
        attacks = {}
        for ip, n in self._events("SELECT ip, COUNT(*) FROM events WHERE kind = 'ban' AND ts >= ? GROUP BY ip",
                                  (int(time.time()) - 30 * 86400,)):
            cc = self._rir_country(ip)
            if cc:
                row = attacks.setdefault(cc, [0, 0])
                row[0] += 1
                row[1] += n
        own = self._own_countries(client_ip)
        selected = s["country_block"]
        rows = [{"cc": cc, "v4": sizes.get(cc, [0, 0])[0], "v6": sizes.get(cc, [0, 0])[1],
                 "ips": attacks.get(cc, [0, 0])[0], "bans": attacks.get(cc, [0, 0])[1],
                 "risk": f2b_countries.RISK.get(cc), "own": own.get(cc, [])[:5],
                 "impact": f2b_countries.HIGH_IMPACT.get(cc, "")}
                for cc in sorted((set(sizes) | set(f2b_countries.RISK) | set(selected))
                                 - set(f2b_countries.NOT_COUNTRIES))]
        status = self.store.get_meta_json("country_status", {}) or {}
        return {"enabled": bool(s["country_enabled"]), "selected": selected, "countries": rows,
                "ipv6": bool(s["ipv6"]), "ready": bool(sizes) and self.geo.ready,
                "own_ready": self.store.get_meta_json("own_ips") is not None, "updated": self.geo.updated_at(),
                "geo_error": self.geo_updater.last_error,
                "routers": [{"id": r["id"], "name": r["name"], "status": status.get(r["id"])}
                            for r in self.agent.routers if r["enabled"]]}

    def update_countries(self, data, who, ip):
        """Grava a selecao. Pais da propria rede ou de grande impacto so com confirm=true."""
        try:
            codes = f2b_countries.parse_codes(data.get("countries") or [])
        except ValueError as e:
            raise ApiError(400, str(e))
        enabled = data.get("enabled") is True
        if enabled and not codes:
            raise ApiError(400, "selecione pelo menos um país para ligar o bloqueio")
        s = self.agent.settings
        if enabled:  # sem isto nao da para saber qual e o pais da propria rede
            self._start_geo()
            if not self.geo.ready:
                raise ApiError(409, "as tabelas de países ainda estão sendo baixadas; tente de novo em um minuto")
            if self.store.get_meta_json("own_ips") is None:
                raise ApiError(409, "o agente ainda não descobriu os IPs da sua rede; confira se ele está rodando "
                                    "e tente de novo em um minuto")
        if enabled and data.get("confirm") is not True:
            new = [c for c in codes if not s["country_enabled"] or c not in s["country_block"]]
            own = self._own_countries(ip)
            risky = [{"cc": c, "own": own.get(c, [])[:5], "impact": f2b_countries.HIGH_IMPACT.get(c, "")}
                     for c in new if c in own or c in f2b_countries.HIGH_IMPACT]
            if risky:
                return {"confirm": risky}
        with self.write_lock:
            diff = self.store.update_settings({"country_enabled": enabled, "country_block": codes}, who, ip)
        self.refresh(force=True)
        return {"changed": sorted(diff)}

    def country_blocked(self, target):
        """Codigo do pais, se conexoes novas deste IP/rede sao barradas pelo bloqueio de paises."""
        s = self.agent.settings
        if not s["country_enabled"] or target.version not in self.agent.families:
            return None
        cc = self._rir_country(target)
        if cc not in s["country_block"]:
            return None
        net = ipaddress.ip_network(str(target), strict=False)
        allow = (self.agent.country_allowed() or {}).get(net.version, ())
        return None if any(net.subnet_of(ipaddress.ip_network(a)) for a in allow) else cc

    def routers(self):
        self.refresh()
        return list(self.agent.routers)

    # -- observabilidade ------------------------------------------------------------
    def country_info(self, key):
        """{'cc', 'source', 'asn', 'as_name'} de um IP/rede. cc None = desconhecido.

        Com o ipinfo ligado: usa o cache dele; se o IP ainda nao foi consultado, agenda a consulta
        (em segundo plano) e responde por enquanto com o pais dos RIRs."""
        entry = core.normalize_ip(key) if isinstance(key, str) else key
        info = {"cc": None, "source": None, "asn": "", "as_name": ""}
        if entry is None:
            return info
        if self.geo is not None and self.geo_enabled and self.geo.ready:
            cc = self.geo.lookup(entry)
            if cc:
                info.update(cc=cc, source="rir")
        if self.ipinfo is not None and not core.is_network(entry) and f2b_geo.is_public(entry):
            hit = self.ipinfo.get(str(entry))
            if hit is None:
                self.ipinfo.enqueue(str(entry))
            else:
                info.update(asn=hit["asn"], as_name=hit["as_name"])
                if hit["cc"]:
                    info.update(cc=hit["cc"], source="ipinfo")
        return info

    def country(self, key):
        return self.country_info(key)["cc"]

    def _events(self, sql, args=()):
        if self.events is None:
            return []
        try:
            return self.events.query(sql, args)
        except core.sqlite3.Error as e:
            log.warning("historico indisponivel: %s", e)
            return []

    def block_counts(self):
        """{ip: (vezes bloqueado, ultimo bloqueio)} de todo o historico."""
        rows = self._events("SELECT ip, COUNT(*), MAX(ts) FROM events WHERE kind IN ('ban', 'bl-add') GROUP BY ip")
        return {ip: (n, last) for ip, n, last in rows}

    def meta(self):
        first = self._events("SELECT MIN(ts) FROM events")
        geo_on = self.geo is not None and self.geo_enabled
        return {"events": self.events is not None, "events_since": first[0][0] if first else None,
                "geo": geo_on, "geo_ready": bool(geo_on and self.geo.ready),
                "geo_updated": self.geo.updated_at() if geo_on else None,
                "geo_error": self.geo_updater.last_error if geo_on and self.geo_updater else None,
                "geo_provider": "ipinfo" if self.ipinfo is not None else "rir",
                "ipinfo": self.ipinfo.status() if self.ipinfo is not None else None}

    def _series(self, hours, country=None, jail=None):
        """Bloqueios/desbloqueios por hora (ate 7 dias) ou por dia (local). Retorna (inicio, serie)."""
        now = int(time.time())
        if hours <= 168:
            end = (now // 3600 + 1) * 3600
            start = end - hours * 3600
            bucket_sql = "ts / 3600"
            keys = [(h, h * 3600) for h in range(start // 3600, end // 3600)]
        else:
            today = time.localtime(now)
            days = [int(time.mktime((today.tm_year, today.tm_mon, today.tm_mday - i, 0, 0, 0, 0, 0, -1)))
                    for i in range(hours // 24 - 1, -1, -1)]
            start = days[0]
            bucket_sql = "date(ts, 'unixepoch', 'localtime')"
            keys = [(time.strftime("%Y-%m-%d", time.localtime(d)), d) for d in days]
        where, args = "ts >= ?", [start]
        if jail:
            where += " AND jail = ?"
            args.append(jail)
        width = len(REASONS) + 1
        counts = {k: [0] * width for k, _ in keys}
        sums = ", ".join(["SUM(%s)" % cond for _key, cond in REASONS] + ["SUM(kind IN ('unban', 'bl-del'))"])
        if country:  # o pais nao esta no historico: agrupa por IP e filtra aqui
            rows = self._events("SELECT %s, ip, %s FROM events WHERE %s GROUP BY 1, ip" % (bucket_sql, sums, where),
                                tuple(args))
            rows = [(r[0],) + tuple(r[2:]) for r in rows if (self.country(r[1]) or "??") == country]
        else:
            rows = self._events("SELECT %s, %s FROM events WHERE %s GROUP BY 1" % (bucket_sql, sums, where), tuple(args))
        for r in rows:
            if r[0] in counts:
                for i, v in enumerate(r[1:]):
                    counts[r[0]][i] += v or 0
        series = []
        for k, ts in keys:
            c = counts[k]
            reasons = {key: c[i] for i, (key, _cond) in enumerate(REASONS)}
            series.append({"ts": ts, "blocks": sum(reasons.values()), "unblocks": c[-1], "reasons": reasons})
        return start, series

    def stats(self, hours, country=None, jail=None):
        now = int(time.time())
        start, series = self._series(hours, country, jail)

        def count(kinds, since):
            marks = ",".join("?" * len(kinds))
            row = self._events("SELECT COUNT(*) FROM events WHERE kind IN (%s) AND ts >= ?" % marks,
                               tuple(kinds) + (since,))
            return row[0][0] if row else 0

        # os totais sao do periodo inteiro; o filtro de pais/jail vale so para o grafico
        blocks = count(core.EventStore.BLOCK_KINDS, start)
        unblocks = count(core.EventStore.UNBLOCK_KINDS, start)
        peak = max(series, key=lambda s: s["blocks"]) if series else None
        totals = {"blocks_1h": count(core.EventStore.BLOCK_KINDS, now - 3600),
                  "unblocks_1h": count(core.EventStore.UNBLOCK_KINDS, now - 3600),
                  "blocks": blocks, "unblocks": unblocks, "avg_per_hour": round(blocks / hours, 1),
                  "avg_per_day": round(blocks / max(1, hours / 24), 1),
                  "peak_ts": peak["ts"] if peak and peak["blocks"] else None,
                  "peak_blocks": peak["blocks"] if peak else 0}

        per_ip = self._events(
            "SELECT ip, COUNT(*), MAX(ts), GROUP_CONCAT(DISTINCT jail) FROM events "
            "WHERE kind IN ('ban', 'bl-add') AND ts >= ? GROUP BY ip", (start,))
        all_time = self.block_counts()
        countries = {}
        for ip, n, _last, _jails in per_ip:
            cc = self.country(ip) or "??"
            c = countries.setdefault(cc, {"country": cc if cc != "??" else None, "blocks": 0, "ips": 0})
            c["blocks"] += n
            c["ips"] += 1
        top_ips = sorted(per_ip, key=lambda r: (-r[1], -r[2]))[:20]
        jails = self._events("SELECT jail, COUNT(*) FROM events WHERE kind IN ('ban', 'bl-add') AND ts >= ? "
                             "GROUP BY jail ORDER BY 2 DESC LIMIT 10", (start,))
        recent = self._events("SELECT ts, kind, ip, jail FROM events WHERE kind != 'restore' "
                              "ORDER BY ts DESC, rowid DESC LIMIT 30")
        return {
            "hours": hours, "bucket": "hour" if hours <= 168 else "day", "series": series,
            "filter": {"country": country, "jail": jail}, "totals": totals, "unique_ips": len(per_ip),
            "top_ips": [{"ip": ip, "blocks": n, "last": last, "jails": (j or "").split(","),
                         "total": all_time.get(ip, (n, last))[0], "country": self.country(ip)}
                        for ip, n, last, j in top_ips],
            "top_countries": sorted(countries.values(), key=lambda c: -c["blocks"])[:15],
            "top_jails": [{"jail": j, "blocks": n} for j, n in jails],
            "recent": [{"ts": ts, "kind": k, "ip": ip, "jail": j, "country": self.country(ip)}
                       for ts, k, ip, j in recent],
            "meta": self.meta(),
        }

    def history(self, target):
        """Historico de um IP (ou de tudo dentro de uma rede consultada)."""
        if core.is_network(target):
            rows = [r for r in self._events("SELECT ts, kind, ip, jail FROM events ORDER BY ts DESC")
                    if relation(target, core.normalize_ip(r[2])) in ("igual", "contem")]
        else:
            rows = self._events("SELECT ts, kind, ip, jail FROM events WHERE ip = ? ORDER BY ts DESC",
                                (str(target),))
        blocks = [r for r in rows if r[1] in core.EventStore.BLOCK_KINDS]
        return {"blocks": len(blocks), "unblocks": sum(1 for r in rows if r[1] in core.EventStore.UNBLOCK_KINDS),
                "first": blocks[-1][0] if blocks else None, "last": blocks[0][0] if blocks else None,
                "recent": [{"ts": ts, "kind": k, "ip": ip, "jail": j} for ts, k, ip, j in rows[:15]]}

    # -- leitura ------------------------------------------------------------------
    def _skip_reason(self, entry):
        """Por que o agente nao bloqueia esta entrada (ou None se bloqueia)."""
        if entry is None:
            return "invalido"
        if self.agent._whitelisted(entry):
            return "whitelist"
        if entry.version not in self.agent.families:
            return "IPv6 desativado"
        return None

    def _sources(self):
        """Fail2ban local, fontes externas, blacklist e o conjunto desejado, sem tocar nos roteadores.
        Retorna (f2b, bl, per_jail, blacklist, desejado, jails replicadas)."""
        a = self.agent
        f2b = {"ok": True, "error": None, "jails": []}
        try:
            per_jail = a.f2b.per_jail()
            banned = a._from_fail2ban(per_jail)
            for jail in sorted(per_jail):
                f2b["jails"].append({"name": jail, "replicated": not a.f2b.jails or jail in a.f2b.jails,
                                     "ips": sorted(per_jail[jail], key=sort_key), "source": ""})
        except core.Fail2banError as e:
            f2b.update(ok=False, error=str(e))
            per_jail, banned = {}, {}
        for item in a.remote_per_jail():  # fontes externas: jails como "sshd@web01"
            per_jail[item["jail"]] = item["ips"]
            f2b["jails"].append({"name": item["jail"], "replicated": item["replicated"], "source": item["source"],
                                 "ips": sorted(item["ips"], key=sort_key)})
        for key, (ip, jails) in a._from_sources().items():
            banned.setdefault(key, (ip, set()))[1].update(jails)
        replicated = {j["name"] for j in f2b["jails"] if j["replicated"]}
        blacklist = a._blacklist()
        items = []
        for row in self.store.blacklist():
            entry = core.normalize_ip(row["entry"])
            items.append(dict(row, ignored=self._skip_reason(entry)))
        bl = {"ok": True, "error": None, "entries": sorted(blacklist, key=sort_key),
              "items": sorted(items, key=lambda i: sort_key(i["entry"]))}
        return f2b, bl, per_jail, blacklist, a._merge(banned, blacklist, a._extra()), replicated

    def holds(self):
        """Retencoes ativas no MikroTik, por IP (vazio se a retencao estiver desligada)."""
        if not f2b_store.parse_duration(self.agent.settings["router_hold"]):
            return {}
        return {r["ip"]: r for r in self.store.holds_active()}

    def _query_router(self, router):
        out = public_router(router)
        if not router["enabled"]:
            out.update(status="desabilitado", rows=[])
            return out
        started = time.monotonic()
        try:
            with self.agent.api(dict(router, timeout=min(router["timeout"], QUERY_TIMEOUT))) as api:
                res, _ = api.talk(["/system/resource/print"])
                info = res[0] if res else {}
                ident, _ = api.talk(["/system/identity/print"])
                rows = self.agent.router_rows(api)
            out.update(status="online", board=info.get("board-name", ""), version=info.get("version", ""),
                       uptime=info.get("uptime", ""), identity=ident[0].get("name", "") if ident else "",
                       rows=rows)
        except (core.RouterOSError, OSError) as e:
            out.update(status="offline", error=str(e) or e.__class__.__name__, rows=[])
        out["latency_ms"] = int((time.monotonic() - started) * 1000)
        return out

    def _query_routers(self):
        return list(self.pool.map(self._query_router, self.routers()))

    def overview(self):
        a = self.agent
        self.refresh()
        # fontes no pool e roteadores nesta thread: em paralelo, e nenhuma tarefa do pool espera outra
        sources_future = self.pool.submit(self._sources)
        routers = self._query_routers()
        f2b, bl, per_jail, blacklist, desired, replicated = sources_future.result()
        ignored = {ip for _sid, ip in self.store.source_ignores()}

        # tudo que esta banido no fail2ban (inclusive o que o agente nao replica), por IP
        f2b_ips = {}
        for jail, ips in per_jail.items():
            for raw in ips:
                ip = core.normalize_ip(raw)
                f2b_ips.setdefault(str(ip) if ip is not None else raw, set()).add(jail)
        bl_networks = [e for e, _ in blacklist.values() if core.is_network(e)]

        holds = self.holds()
        http_blocks = {r["ip"]: r for r in self.store.http_blocks_active()}
        keys = set(desired) | set(f2b_ips) | set(holds) | set(http_blocks)
        for r in routers:
            keys.update(row["key"] for row in r["rows"])
        counts = self.block_counts()
        entries = []
        for key in sorted(keys, key=sort_key):
            jails = sorted(f2b_ips.get(key, ()))
            entry = core.normalize_ip(key)
            hold = holds.get(key)
            web = http_blocks.get(key)
            geo = self.country_info(entry) if entry is not None else {}  # so le o cache do ipinfo
            item = {"key": key, "jails": jails, "blacklist": key in blacklist, "expected": key in desired,
                    "sources": jails + (["blacklist"] if key in blacklist else []) + (["retencao"] if hold else [])
                    + (["http:" + web["rule"]] if web else []),
                    "http": {"rule": web["rule"], "server": web["server"], "release_at": web["release_at"],
                             "cycles": web["cycles"]} if web else None,
                    "hold": {"release_at": hold["release_at"], "cycles": hold["cycles"], "jails": hold["jails"]}
                    if hold else None, "note": "",
                    "whitelisted": entry is not None and a._whitelisted(entry), "routers": {},
                    "blocks": counts.get(key, (0, None))[0],
                    # ultimo bloqueio: historico de eventos ou, se mais recente, o bloqueio por ataque web
                    "last_block": max(counts.get(key, (0, None))[1] or 0,
                                      (web["last_at"] or web["created_at"] or 0) if web else 0) or None,
                    "country": geo.get("cc"), "asn": geo.get("asn", ""), "as_name": geo.get("as_name", "")}
            if jails and key not in desired:
                cover = next((n for n in bl_networks if entry is not None and entry.version == n.version
                              and entry in n), None)
                if cover is not None:
                    item["note"] = "coberto pela blacklist %s" % cover
                elif self._skip_reason(entry):
                    item["note"] = "não replicado: %s" % self._skip_reason(entry)
                elif key in ignored:
                    item["note"] = "desbanido no painel: ignorado até a fonte liberar"
                elif not set(jails) & replicated:
                    item["note"] = "não replicado: jail fora da lista"
            entries.append(item)
        index = {e["key"]: e for e in entries}

        for r in routers:
            by_key = {row["key"]: row for row in r["rows"]}
            missing, extra = [], []
            for key, item in index.items():
                row = by_key.get(key)
                if r["status"] != "online":
                    state = "?"
                elif row is None:
                    state = "faltando" if key in desired else ""
                    if state:
                        missing.append(key)
                elif row["managed"]:
                    state = "agente" if key in desired else "a remover"
                    if key not in desired:
                        extra.append(key)
                else:
                    state = "manual"
                if row is not None and row["disabled"]:
                    state = "desativado"
                item["routers"][r["id"]] = state
            r["managed_count"] = sum(1 for row in r["rows"] if row["managed"])
            r["other_count"] = len(r["rows"]) - r["managed_count"]
            r["missing"], r["extra"] = missing, extra
            del r["rows"]

        return {"generated_at": time.strftime("%Y-%m-%d %H:%M:%S"), "version": core.__version__,
                "list_name": a.list_name, "families": a.families, "fail2ban": f2b, "blacklist": bl,
                "whitelist": [str(n) for n in a.whitelist], "desired_count": len(desired),
                "whitelist_items": self.store.whitelist(),
                "own_ips": (self.store.get_meta_json("own_ips", {}) or {}).get("ips", {}),
                "holds_count": len(holds), "router_hold": a.settings["router_hold"],
                "routers": routers, "entries": entries, "agent_service": service_state("f2b-mikrotik"),
                "alerts": self.health_alerts(), "meta": self.meta(),
                "http_detections_24h": self.store.query("SELECT COUNT(*) AS n FROM http_detections WHERE ts >= ?",
                                                        (int(time.time()) - 86400,))[0]["n"]}

    # -- saude: alertas de roteadores, fontes e fail2ban (gravados pelo agente) -------------
    def health_alerts(self):
        """Problemas atuais (bad) e instabilidade recente (warn), sem consultar os roteadores."""
        self.refresh()
        routers = {r["id"]: r for r in self.agent.routers}
        sources = {"fonte:" + s["id"]: s for s in self.agent.sources if s["kind"] == "ssh"}
        http_sources = {"http:" + s["id"]: s for s in self.agent.sources if s["kind"] == "http"}
        sensors = {"sensor:" + s["id"]: s for s in self.agent.sources if s["kind"] == "honeypot"}
        alerts = []
        for h in self.store.health():
            if h["kind"] == "roteador" and not routers.get(h["key"], {}).get("enabled"):
                continue  # roteador excluido ou desabilitado
            if h["kind"] == "fonte" and not sources.get(h["key"], {}).get("enabled"):
                continue
            if h["kind"] == "http" and not (http_sources.get(h["key"], {}).get("enabled")
                                            or (h["key"] == "httplog:local" and self.agent.local_http_logs())):
                continue
            if h["kind"] == "sensor" and not sensors.get(h["key"], {}).get("enabled"):
                continue
            if h["kind"] == "ia" and not self.agent.settings.get("ai_enabled"):
                continue
            if h["kind"] == "honeypot" and not self.agent.settings.get("honeypot_enabled"):
                continue
            if h["kind"] == "paises" and not (self.agent.settings.get("country_enabled")
                                              and routers.get(h["key"][len("paises:"):], {}).get("enabled")):
                continue
            if h["kind"] == "saida" and not (self.agent.settings.get("egress_enabled")
                                             and routers.get(h["key"][len("egress:"):], {}).get("enabled")):
                continue
            if h["fails"]:
                alerts.append(dict(h, level="bad"))
            elif h["fails_6h"]:
                alerts.append(dict(h, level="warn"))
        stale = f2b_store.parse_duration(self.agent.settings["source_stale"])
        snaps = self.store.source_snapshots()
        for key, src in sources.items():
            snap = snaps.get(src["id"])
            if src["enabled"] and stale and snap and time.time() - snap["fetched_at"] > stale:
                alerts.append({"key": key, "kind": "fonte", "name": src["name"], "level": "bad", "stale": True,
                               "last_ok": snap["fetched_at"], "fails": 0, "fails_6h": 0, "last_error": ""})
        if self.agent.settings.get("egress_enabled"):
            t = self.store.egress_totals(int(time.time()) - 86400)
            if t["n"]:
                alerts.append({"key": "egress-hits", "kind": "saida-hits", "name": "", "level": "bad", "fails": 0,
                               "fails_6h": 0, "last_error": "", "hits": t["n"], "sources": t["srcs"],
                               "targets": t["dsts"], "last": t["last"]})
        return sorted(alerts, key=lambda x: (x["level"] != "bad", x["kind"], x["name"]))

    def health(self):
        return {"alerts": self.health_alerts(), "agent_service": service_state("f2b-mikrotik")}

    def check(self, text):
        target = core.normalize_ip(text or "")
        if target is None:
            raise ApiError(400, "informe um IP ou rede valido (ex.: 203.0.113.5 ou 198.51.100.0/24)")
        a = self.agent
        self.refresh()
        sources_future = self.pool.submit(self._sources)
        routers = self._query_routers()
        f2b, bl, per_jail, blacklist, desired, _replicated = sources_future.result()

        result = {"query": str(target), "is_network": core.is_network(target),
                  "whitelist": [], "fail2ban": {"ok": f2b["ok"], "error": f2b["error"], "matches": []},
                  "blacklist": {"ok": bl["ok"], "error": bl["error"], "matches": []},
                  "desired": [], "routers": [], "country_info": self.country_info(target),
                  "history": self.history(target), "meta": self.meta(), "hold": None}
        own = (self.store.get_meta_json("own_ips", {}) or {}).get("ips", {})
        result["country_block"] = self.country_blocked(target)
        result["own_ip"] = own.get(str(target)) if not core.is_network(target) else None
        if not core.is_network(target):
            web = next((r for r in self.store.http_blocks_active() if r["ip"] == str(target)), None)
            result["honeypot"] = self.store.honeypot_hits(0, 5, str(target))
            result["http"] = {"block": web, "detections": self.store.query(
                "SELECT ts, rule, server, host, method, path, status, action FROM http_detections WHERE ip = ? "
                "ORDER BY id DESC LIMIT 10", (str(target),))}
            hold = self.holds().get(str(target))
            if hold:
                result["hold"] = {"release_at": hold["release_at"], "cycles": hold["cycles"], "jails": hold["jails"],
                                  "last_unban": hold["last_unban"]}
        for net in a.whitelist:
            rel = relation(target, net)
            if rel:
                result["whitelist"].append({"entry": str(net), "relation": rel})
        for jail, ips in sorted(per_jail.items()):
            for raw in ips:
                rel = relation(target, core.normalize_ip(raw))
                if rel:
                    result["fail2ban"]["matches"].append({"jail": jail, "entry": raw, "relation": rel,
                                                          "replicated": not a.f2b.jails or jail in a.f2b.jails})
        bl_rows = {r["entry"]: r for r in self.store.blacklist()}
        for key, (entry, _tags) in sorted(blacklist.items()):
            rel = relation(target, entry)
            if rel:
                row = bl_rows.get(key, {})
                result["blacklist"]["matches"].append({"entry": key, "relation": rel,
                                                       "expires_at": row.get("expires_at"),
                                                       "comment": row.get("comment", "")})
        for key, (entry, tags) in sorted(desired.items()):
            rel = relation(target, entry)
            if rel:
                result["desired"].append({"entry": key, "relation": rel, "sources": sorted(tags)})

        for r in routers:
            matches = []
            for row in r["rows"]:
                rel = relation(target, row["entry"])
                if rel:
                    matches.append({"entry": row["key"], "relation": rel, "comment": row["comment"],
                                    "managed": row["managed"], "timeout": row["timeout"],
                                    "disabled": row["disabled"]})
            del r["rows"]
            r["matches"] = matches
            r["blocked"] = any(m["relation"] in ("igual", "dentro") and not m["disabled"] for m in matches)
            result["routers"].append(r)
        return result

    def agent_log_tail(self, lines):
        if not self.agent_log:
            return {"file": "", "lines": [], "error": "log do agente desativado no config.ini"}
        try:
            with open(self.agent_log, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - 512 * 1024))
                data = fh.read().decode("utf-8", "replace").splitlines()
        except OSError as e:
            return {"file": self.agent_log, "lines": [], "error": str(e)}
        return {"file": self.agent_log, "lines": data[-lines:], "error": None}

    # -- acoes: unban, blacklist e whitelist ----------------------------------------
    def unban(self, data, who, ip):
        try:
            target = ipaddress.ip_address(str(data.get("ip", "")).strip())
        except ValueError:
            raise ApiError(400, "informe um IP valido")
        jail_filter = data.get("jail") or None
        f2b = self.agent.f2b
        self.refresh()
        try:
            per_jail, local_error = f2b.per_jail(), None
        except core.Fail2banError as e:
            per_jail, local_error = {}, e
        local = [(jail, raw) for jail, ips in sorted(per_jail.items()) if not jail_filter or jail == jail_filter
                 for raw in ips if core.normalize_ip(raw) == target]
        # fontes externas: a chave SSH so le, entao o IP passa a ser ignorado ate a fonte parar de manda-lo
        remote = [(item["jail"], item["source_id"]) for item in self.agent.remote_per_jail()
                  if (not jail_filter or item["jail"] == jail_filter)
                  and any(core.normalize_ip(raw) == target for raw in item["ips"])]
        if local_error is not None and not remote:
            raise ApiError(502, str(local_error))
        if local or remote:
            # desbanir no painel libera de verdade: a liberacao do fail2ban nao gera retencao no MikroTik
            self.store.hold_skip(str(target))
        done = []
        for jail, raw in local:
            try:
                f2b.unban(raw, jail)
            except core.Fail2banError as e:
                self.store.audit(who, "fail2ban.unban_falhou", str(target), {"jail": jail, "erro": str(e)}, ip)
                raise ApiError(502, "falha ao desbanir de %s: %s" % (jail, e))
            done.append(jail)
        for jail, sid in remote:
            self.store.source_ignore(sid, str(target), who)
            done.append(jail)
        if not done:
            raise ApiError(404, "%s nao esta banido %s" % (target, "na jail " + jail_filter if jail_filter
                                                              else "no fail2ban"))
        details = {"jails": done}
        if remote:
            details["ignorado_nas_fontes"] = sorted({j for j, _sid in remote})
        self.store.audit(who, "fail2ban.unban", str(target), details, ip)
        self.store.hold_release(str(target), who, ip, "desbanido no painel")
        self.refresh(force=True)
        in_blacklist = any(relation(target, e) in ("igual", "dentro") for e, _ in self.agent._blacklist().values())
        return {"ip": str(target), "jails": done, "remote": sorted({j for j, _sid in remote}),
                "in_blacklist": in_blacklist}

    def release_hold(self, data, who, ip):
        try:
            target = ipaddress.ip_address(str(data.get("ip", "")).strip())
        except ValueError:
            raise ApiError(400, "informe um IP valido")
        if not self.store.hold_release(str(target), who, ip, "liberado no painel"):
            raise ApiError(404, "%s nao esta retido no MikroTik" % target)
        self.refresh(force=True)
        still = [jail for jail, ips in self._safe_per_jail().items() for raw in ips if core.normalize_ip(raw) == target]
        in_blacklist = any(relation(target, e) in ("igual", "dentro") for e, _ in self.agent._blacklist().values())
        return {"ip": str(target), "still_banned": still, "in_blacklist": in_blacklist}

    def _safe_per_jail(self):
        try:
            return self.agent.f2b.per_jail()
        except core.Fail2banError:
            return {}

    def blacklist_add(self, data, who, ip):
        entry = core.normalize_ip(str(data.get("entry", "")).strip())
        if entry is None:
            raise ApiError(400, "informe um IP ou rede valido (ex.: 203.0.113.5 ou 198.51.100.0/24)")
        if core.is_network(entry) and entry.prefixlen < (8 if entry.version == 4 else 32):
            raise ApiError(400, "rede grande demais (/%d): isso cortaria boa parte da internet" % entry.prefixlen)
        reason = self._skip_reason(entry)
        if reason == "whitelist":
            nets = [str(n) for n in self.agent.whitelist if relation(entry, n)]
            raise ApiError(400, "%s esta na whitelist (%s); o agente nao o bloquearia" % (entry, ", ".join(nets)))
        if reason:
            raise ApiError(400, "%s nao seria bloqueado: %s" % (entry, reason))
        try:
            expires = int(data.get("expires") or 0)
        except (TypeError, ValueError):
            expires = -1
        if expires not in EXPIRY_CHOICES:
            raise ApiError(400, "validade invalida")
        with self.write_lock:
            self.store.list_add("blacklist", entry, data.get("comment"), who, ip,
                                expires_at=int(time.time()) + expires if expires else None)
        self.refresh(force=True)
        return {"entry": str(entry)}

    def _blacklist_candidate(self, entry):
        """Motivo para nao incluir na blacklist (ou None)."""
        if entry is None:
            return "invalido"
        if core.is_network(entry) and entry.prefixlen < (8 if entry.version == 4 else 32):
            return "rede grande demais"
        return self._skip_reason(entry)

    def repeat_offenders(self, min_blocks, days):
        """IPs bloqueados pelo fail2ban (local ou fontes) pelo menos `min_blocks` vezes em `days` dias,
        fora os que ja estao na blacklist ou nao seriam bloqueados."""
        rows = self._events("SELECT ip, COUNT(*), MAX(ts), GROUP_CONCAT(DISTINCT jail) FROM events "
                            "WHERE kind = 'ban' AND ts >= ? GROUP BY ip HAVING COUNT(*) >= ? "
                            "ORDER BY 2 DESC, 3 DESC LIMIT 5000", (int(time.time()) - days * 86400, min_blocks))
        self.refresh()
        blacklist = [e for e, _ in self.agent._blacklist().values()]
        items, skipped = [], collections.Counter()
        for raw, n, last, jails in rows:
            entry = core.normalize_ip(raw)
            if entry is not None and any(relation(entry, b) in ("igual", "dentro") for b in blacklist):
                skipped["já na blacklist"] += 1
                continue
            reason = self._blacklist_candidate(entry)
            if reason:
                skipped[reason] += 1
                continue
            items.append({"ip": str(entry), "blocks": n, "last": last, "country": self.country(entry),
                          "jails": sorted({j for j in (jails or "").split(",") if j})})
        return {"items": items, "skipped": dict(skipped), "min": min_blocks, "days": days}

    def blacklist_bulk(self, data, who, ip):
        entries = data.get("entries")
        if not isinstance(entries, list) or not entries:
            raise ApiError(400, "nenhum IP informado")
        if len(entries) > 5000:
            raise ApiError(400, "no maximo 5000 IPs por vez")
        try:
            expires = int(data.get("expires") or 0)
        except (TypeError, ValueError):
            expires = -1
        if expires not in EXPIRY_CHOICES:
            raise ApiError(400, "validade invalida")
        valid, refused = [], []
        for text in entries:
            entry = core.normalize_ip(str(text))
            (refused if self._blacklist_candidate(entry) else valid).append(str(entry) if entry else str(text))
        with self.write_lock:
            added = self.store.blacklist_add_many(valid, data.get("comment"), who, ip,
                                                  expires_at=int(time.time()) + expires if expires else None,
                                                  origin=str(data.get("origin") or "")[:40])
        self.refresh(force=True)
        return {"added": len(added), "existing": len(valid) - len(added), "refused": refused}

    def sources_info(self):
        self.refresh()
        try:
            public_key, key_error = self.agent.ssh.ensure_key(), None
        except f2b_sources.SourceError as e:
            public_key, key_error = None, str(e)
        snaps = self.store.source_snapshots()
        health = {h["key"]: h for h in self.store.health()}
        stale = f2b_store.parse_duration(self.agent.settings["source_stale"])
        out = []
        day = int(time.time()) - 86400
        sensor_hits = {r["sensor"]: r for r in self.store.query(
            "SELECT sensor, COUNT(*) AS n, COUNT(DISTINCT ip) AS ips, MAX(ts) AS last FROM honeypot_hits "
            "WHERE sensor != '' AND ts >= ? GROUP BY sensor", (day,))}
        for src in self.store.sources():
            if src["kind"] == "honeypot":
                hits = sensor_hits.get(src["name"], {})
                out.append(dict(src, fetched_at=None, stale=False, jail_counts={}, ip_count=hits.get("ips", 0),
                                hits_24h=hits.get("n", 0), last_hit=hits.get("last"),
                                health=health.get("sensor:" + src["id"]),
                                host_keys=self.agent.ssh.host_fingerprints(src["host"], src["port"])))
                continue
            if src["kind"] == "http":
                out.append(dict(src, fetched_at=None, stale=False, jail_counts={}, ip_count=0,
                                health=health.get("http:" + src["id"]),
                                host_keys=self.agent.ssh.host_fingerprints(src["host"], src["port"])))
                continue
            snap = snaps.get(src["id"])
            jails = snap["jails"] if snap else {}
            out.append(dict(src, fetched_at=snap["fetched_at"] if snap else None,
                            stale=bool(snap and stale and time.time() - snap["fetched_at"] > stale),
                            jail_counts={j: len(v) for j, v in sorted(jails.items())},
                            ip_count=len({i for v in jails.values() for i in v}),
                            health=health.get("fonte:" + src["id"]),
                            host_keys=self.agent.ssh.host_fingerprints(src["host"], src["port"])))
        return {"sources": out, "public_key": public_key, "key_error": key_error,
                "authorized_keys": f2b_sources.authorized_keys_line(public_key) if public_key else None,
                "authorized_keys_root": f2b_sources.authorized_keys_line(public_key, "root") if public_key else None,
                "authorized_keys_http": f2b_http.authorized_keys_line(public_key) if public_key else None,
                "authorized_keys_sensor": f2b_sensor.authorized_keys_line(public_key) if public_key else None,
                "http_logs": self.agent.local_http_logs(),
                "source_stale": self.agent.settings["source_stale"]}

    def _skip_source_holds(self, sid):
        """Fonte excluida ou desligada: os IPs dela saem dos roteadores sem retencao."""
        snap = self.store.source_snapshots().get(sid)  # fontes de log HTTP nao tem lista
        for ip_ in {i for v in (snap["jails"].values() if snap else []) for i in v}:
            self.store.hold_skip(ip_)

    def create_source(self, data, who, ip):
        with self.write_lock:
            src = self.store.validate_source(data)
            self.store.save_source(src, who, ip, created=True)
        self.refresh(force=True)
        return src

    def update_source(self, sid, data, who, ip):
        with self.write_lock:
            cur = self.store.get_source(sid)
            src = self.store.validate_source(data, cur)
            if cur["enabled"] and not src["enabled"]:
                self._skip_source_holds(sid)
            self.store.save_source(src, who, ip)
        self.refresh(force=True)
        return src

    def delete_source(self, sid, who, ip):
        with self.write_lock:
            self._skip_source_holds(sid)
            self.store.delete_source(sid, who, ip)
        self.refresh(force=True)
        return {"ok": True}

    def test_source(self, data):
        current = self.store.get_source(data["id"]) if data.get("id") else None
        src = self.store.validate_source(dict(data, name=data.get("name") or (current or {}).get("name") or "teste"),
                                         current) if (current is None or len(data) > 1) else current
        if src["kind"] == "honeypot":
            out = f2b_sensor.sample(self.agent.ssh, src)
            out["kind"] = "honeypot"
            out["host_keys"] = self.agent.ssh.host_fingerprints(src["host"], src["port"])
            return out
        if src["kind"] == "http":
            out = f2b_http.sample(self.agent.ssh, src)
            out["kind"] = "http"
            out["host_keys"] = self.agent.ssh.host_fingerprints(src["host"], src["port"])
            return out
        try:
            per_jail = self.agent.ssh.fetch(src)
        except f2b_sources.SourceError as e:
            return {"ok": False, "kind": "ssh", "error": str(e),
                    "host_keys": self.agent.ssh.host_fingerprints(src["host"], src["port"])}
        wanted = set(core.parse_list(src["jails"]))
        return {"ok": True, "kind": "ssh", "jails": {j: len(v) for j, v in sorted(per_jail.items())},
                "replicated": sorted(j for j in per_jail if not wanted or j in wanted),
                "total": len({i for v in per_jail.values() for i in v}),
                "host_keys": self.agent.ssh.host_fingerprints(src["host"], src["port"])}

    def http_overview(self, hours=24, rule="", server="", text=""):
        """Deteccoes de ataques web, regras, bloqueios ativos e os logs acompanhados."""
        self.refresh()
        since = int(time.time()) - hours * 3600
        where, args = "ts >= ?", [since]
        if rule:
            where += " AND rule = ?"
            args.append(rule)
        if server:
            where += " AND server = ?"
            args.append(server)
        if text:
            where += " AND (ip LIKE ? OR path LIKE ? OR ua LIKE ? OR host LIKE ?)"
            args += ["%" + text + "%"] * 4
        q = self.store.query
        detections = q("SELECT * FROM http_detections WHERE %s ORDER BY id DESC LIMIT 300" % where, tuple(args))
        top = q("SELECT ip, COUNT(*) AS n, GROUP_CONCAT(DISTINCT rule) AS rules, GROUP_CONCAT(DISTINCT server) AS servers,"
                " GROUP_CONCAT(DISTINCT NULLIF(host, '')) AS hosts,"
                " MAX(ts) AS last FROM http_detections WHERE %s GROUP BY ip ORDER BY n DESC, last DESC LIMIT 20" % where,
                tuple(args))
        by_rule = {r["rule"]: r for r in q("SELECT rule, COUNT(*) AS n, COUNT(DISTINCT ip) AS ips FROM http_detections "
                                           "WHERE ts >= ? GROUP BY rule", (since,))}
        blocks = self.store.http_blocks_active()
        blocked = {b["ip"] for b in blocks}
        for row in detections + top + blocks:
            row["country"] = self.country(row["ip"])
            row["proxy"] = f2b_http.proxy_kind(row["ip"])
        for row in top:
            row["blocked"] = row["ip"] in blocked
        settings = self.agent.settings
        health = {h["key"]: h for h in self.store.health()}
        servers = [{"name": self.agent.http_name, "kind": "arquivo", "host": "", "path": path, "enabled": True,
                    "health": health.get("httplog:local")} for path in self.agent.local_http_logs()]
        servers += [{"name": s["name"], "kind": "ssh", "host": s["host"], "path": s["path"], "enabled": s["enabled"],
                     "health": health.get("http:" + s["id"])} for s in self.agent.sources if s["kind"] == "http"]
        names = sorted({d["server"] for d in q("SELECT DISTINCT server FROM http_detections")} |
                       {x["name"] for x in servers})
        return {
            "hours": hours,
            "rules": [{"name": k, "label": label, "description": desc, "action": settings["http_rule_" + k],
                       "count": by_rule.get(k, {}).get("n", 0), "ips": by_rule.get(k, {}).get("ips", 0)}
                      for k, (label, desc) in f2b_http.RULES.items()],
            "totals": {"detections": sum(r["n"] for r in by_rule.values()),
                       "ips": q("SELECT COUNT(DISTINCT ip) AS n FROM http_detections WHERE ts >= ?", (since,))[0]["n"],
                       "blocked": len(blocks)},
            "detections": detections, "top_ips": top, "blocks": blocks, "servers": servers, "server_names": names,
            "proxy_suspects": sorted({r["ip"] for r in detections + top if r["proxy"] in ("cloudflare", "privado")}),
            "ai": self.ai_info(since),
            "honeypot": self.honeypot_info(since),
            "egress": self.egress_info(since),
            "combo_hits": [dict(h, country=self.country(h["ip"])) for h in self.store.combo_hits(since)],
        }

    # -- logs HTTP desta maquina: descobertos no nginx, extras e ignorados ----------------
    def http_logs(self):
        self.refresh()
        s = self.agent.settings
        return {"discover": bool(s["http_discover"]),
                "discovery": self.store.get_meta_json("nginx_discovery", {}) or {},
                "config_logs": self.agent.http_logs, "extras": s["http_extra_logs"], "skip": s["http_skip_logs"],
                "effective": self.agent.local_http_logs(), "nginx": " ".join(self.agent.nginx_cmd)}

    def http_logs_discover(self, who, ip):
        disc = self.agent.discover_nginx()  # o painel tambem roda como root: le a configuracao na hora
        self.store.audit(who, "http.descoberta", " ".join(self.agent.nginx_cmd),
                         {"logs": len(disc["logs"]), "erro": disc["error"]} if disc["error"] else {"logs": len(disc["logs"])},
                         ip)
        self.refresh(force=True)
        return self.http_logs()

    def http_logs_save(self, data, who, ip):
        extras = data.get("extras", self.agent.settings["http_extra_logs"])
        if not isinstance(extras, list) or not all(isinstance(x, str) for x in extras):
            raise ApiError(400, "lista de logs invalida")
        bad = [x for x in extras if not f2b_http.extra_log_ok(x.strip())]
        if bad:
            raise ApiError(400, "so arquivos .log dentro de /var/log podem ser incluidos pelo painel: %s"
                           % ", ".join(bad[:3]))
        values = {"http_extra_logs": [x.strip() for x in extras]}
        if "skip" in data:
            values["http_skip_logs"] = data["skip"]
        if "discover" in data:
            values["http_discover"] = bool(data["discover"])
        with self.write_lock:
            diff = self.store.update_settings(values, who, ip)
        self.refresh(force=True)
        return dict(self.http_logs(), changed=sorted(diff))

    # -- honeypot ---------------------------------------------------------------------
    def honeypot_info(self, since):
        s = self.agent.settings
        hits = self.store.honeypot_hits(since, 200)
        active = {r["ip"] for r in self.store.http_blocks_active() if r["rule"] == "honeypot"}
        for h in hits:
            h["country"] = self.country(h["ip"])
            h["active"] = h["ip"] in active
        totals = self.store.query("SELECT COUNT(*) AS n, COUNT(DISTINCT ip) AS ips, "
                                  "COUNT(DISTINCT CASE WHEN outcome = 'bloqueado' THEN ip END) AS blocked "
                                  "FROM honeypot_hits WHERE ts >= ?", (since,))[0]
        all_health = {h["key"]: h for h in self.store.health()}
        sensors = [{"id": x["id"], "name": x["name"], "host": x["host"], "port": x["listen_port"],
                    "enabled": x["enabled"], "health": all_health.get("sensor:" + x["id"])}
                   for x in self.agent.sources if x["kind"] == "honeypot"]
        return {"enabled": bool(s["honeypot_enabled"]), "port": s["honeypot_port"], "mode": s["honeypot_mode"],
                "block_time": s["honeypot_block_time"], "bind": self.agent.honeypot_bind,
                "health": all_health.get("honeypot"), "sensors": sensors, "totals": totals, "hits": hits}

    # -- trafego de saida para IPs bloqueados ----------------------------------------------
    def egress_info(self, since):
        s = self.agent.settings
        all_health = {h["key"]: h for h in self.store.health()}
        routers = [{"id": r["id"], "name": r["name"], "health": all_health.get("egress:" + r["id"])}
                   for r in self.agent.routers if r["enabled"]]
        hits = self.store.egress_hits(since)
        for h in hits:
            h["country"] = self.country(h["dst"])
        return {"enabled": bool(s["egress_enabled"]), "list_name": self.agent.list_name, "routers": routers,
                "totals": self.store.egress_totals(since), "hits": hits}

    # -- regras combinadas ---------------------------------------------------------------
    def combos(self):
        labels = dict((k, v[0]) for k, v in f2b_http.RULES.items())
        labels["ia"] = "IA: malicioso (>= %d%%)" % f2b_store.COMBO_IA_CONFIDENCE
        return {"combos": self.store.http_combos(),
                "terms": [{"name": t, "label": labels[t],
                           "action": self.agent.settings.get("http_rule_" + t, "") if t != "ia" else ""}
                          for t in f2b_store.COMBO_TERMS],
                "windows": list(f2b_store.COMBO_WINDOWS), "ai_enabled": bool(self.agent.settings["ai_enabled"]),
                "modes": list(f2b_store.COMBO_MODES), "hits_24h": self.combo_hit_counts(int(time.time()) - 86400)}

    def combo_hit_counts(self, since):
        """{combo_id: {"bloqueado": n, "observado": n, "protegido": n}} (IPs distintos)."""
        out = {}
        for r in self.store.query("SELECT combo_id, outcome, COUNT(DISTINCT ip) AS n FROM combo_hits WHERE ts >= ? "
                                  "GROUP BY combo_id, outcome", (since,)):
            out.setdefault(r["combo_id"], {})[r["outcome"]] = r["n"]
        return out

    def combo_create(self, data, who, ip):
        with self.write_lock:
            combo = self.store.save_combo(self.store.validate_combo(data), who, ip, created=True)
        self.refresh(force=True)
        return combo

    def combo_update(self, cid, data, who, ip):
        with self.write_lock:
            combo = self.store.save_combo(self.store.validate_combo(data, self.store.get_combo(cid)), who, ip)
        self.refresh(force=True)
        return combo

    def combo_delete(self, cid, who, ip):
        with self.write_lock:
            self.store.delete_combo(cid, who, ip)
        self.refresh(force=True)
        return {"ok": True}

    def combo_simulate(self, data, days=7):
        """Quais IPs a regra teria bloqueado nos ultimos `days` dias (sem gravar nada)."""
        current = self.store.get_combo(data["id"]) if data.get("id") else None
        combo = self.store.validate_combo(dict(data, name=data.get("name") or "simulacao"), current) \
            if not current else self.store.validate_combo(dict(data, name=current["name"]), current)
        now = int(time.time())
        since = now - days * 86400
        q = self.store.query
        events = {}
        for row in q("SELECT ip, ts, rule, host, server FROM http_detections WHERE ts >= ? ORDER BY ts",
                     (since - combo["window"],)):
            events.setdefault(row["ip"], []).append(row)
        for row in q("SELECT ip, ts, server FROM ai_verdicts WHERE ts >= ? AND verdict = 'malicioso' AND confidence >= ? "
                     "ORDER BY ts", (since - combo["window"], f2b_store.COMBO_IA_CONFIDENCE)):
            events.setdefault(row["ip"], []).append(dict(row, rule="ia", host=""))
        blocked = {b["ip"] for b in self.store.http_blocks_active()}
        matches, protected = [], 0
        for ip_, evs in events.items():
            evs.sort(key=lambda e: e["ts"])
            start = 0
            for i, ev in enumerate(evs):  # cada deteccao e um momento em que a regra seria testada
                while evs[start]["ts"] < ev["ts"] - combo["window"]:
                    start += 1
                if ev["ts"] < since:
                    continue
                window = evs[start:i + 1]
                present = {e["rule"] for e in window}
                if not self.store.combo_matches(combo, present):
                    continue
                entry = core.normalize_ip(ip_)
                guard = f2b_http.proxy_kind(ip_) or ("whitelist" if entry is None or self.agent._whitelisted(entry) else None)
                counts = {}
                for e in window:
                    counts[e["rule"]] = counts.get(e["rule"], 0) + 1
                matches.append({"ip": ip_, "ts": ev["ts"], "counts": counts, "country": self.country(ip_),
                                "hosts": sorted({e["host"] for e in window if e.get("host")}),
                                "servers": sorted({e["server"] for e in window if e.get("server")}),
                                "protected": guard, "blocked_now": ip_ in blocked})
                protected += 1 if guard else 0
                break
        matches.sort(key=lambda m: -m["ts"])
        return {"days": days, "total": len(matches), "would_block": len(matches) - protected,
                "protected": protected, "matches": matches[:200]}

    # -- triagem por IA ---------------------------------------------------------------
    def ai_info(self, since):
        s = self.agent.settings
        verdicts = self.store.ai_verdicts(since)
        for v in verdicts:
            v["country"] = self.country(v["ip"])
        runs = self.store.ai_runs(since, 100)
        tests = self.store.query("SELECT id, ts, ok FROM ai_runs WHERE trigger LIKE 'teste%' ORDER BY id DESC LIMIT 1")
        last_test = dict(tests[0], ok=bool(tests[0]["ok"])) if tests else None
        return {"enabled": bool(s["ai_enabled"]), "model": s["ai_model"], "interval": s["ai_interval"],
                "last": self.store.get_meta_json("ai_last", None), "pending": bool(self.store.get_meta("ai_run_now")),
                "verdicts": verdicts, "runs": runs, "last_test": last_test}

    def ai_test(self, who, ip):
        """Teste do claude com a amostra conhecida, na hora (o painel tambem roda como root)."""
        self.refresh()
        result = self.agent.ai_test("teste (painel)")
        self.store.audit(who, "ia.teste", "ok" if result["ok"] else "falhou",
                         {"verificacoes": ["%s: %s" % (c[0], "ok" if c[1] else "falhou") for c in result["checks"]]}, ip)
        run = result["run"] or {}
        return {"ok": result["ok"], "checks": [{"name": c[0], "ok": c[1], "detail": c[2]} for c in result["checks"]],
                "risk": run.get("risk", ""), "summary": run.get("summary", ""), "raw": result.get("raw", "")[-2000:]}

    def ai_run(self, who, ip):
        if not self.agent.settings.get("ai_enabled"):
            raise ApiError(409, "a triagem por IA esta desligada (Configuracoes)")
        self.store.set_meta("ai_run_now", str(int(time.time())))
        self.store.audit(who, "ia.rodar", "", None, ip)
        return {"ok": True}

    def ai_decide(self, data, who, ip):
        try:
            vid = int(data.get("id"))
        except (TypeError, ValueError):
            raise ApiError(400, "sugestao invalida")
        action = data.get("action")
        if action not in ("bloquear", "descartar"):
            raise ApiError(400, "acao invalida")
        row = next((v for v in self.store.ai_verdicts(0, 100000) if v["id"] == vid), None)
        if row is None:
            raise ApiError(404, "sugestao nao encontrada")
        if action == "bloquear":
            entry = core.normalize_ip(row["ip"])
            if entry is None or self.agent._whitelisted(entry) or f2b_http.proxy_kind(row["ip"]):
                raise ApiError(409, "%s esta na whitelist ou e de proxy/rede privada: nao sera bloqueado" % row["ip"])
        with self.write_lock:
            self.store.ai_decide(vid, "bloqueado" if action == "bloquear" else "descartado", who, ip)
            if action == "bloquear":
                blk = self.store.http_block(row["ip"], "ia", row["server"] or "ia", self.agent.settings)
                if self.agent.events is not None and blk:
                    self.agent.record([(int(time.time()), "ban", row["ip"], "http:ia", row["server"] or "ia")])
        self.refresh(force=True)
        return {"ip": row["ip"], "action": action}

    def http_release(self, data, who, ip):
        try:
            target = ipaddress.ip_address(str(data.get("ip", "")).strip())
        except ValueError:
            raise ApiError(400, "informe um IP valido")
        if not self.store.http_release(str(target), who, ip, "liberado no painel"):
            raise ApiError(404, "%s nao esta bloqueado por ataque web" % target)
        self.refresh(force=True)
        return {"ip": str(target)}

    def install_sensor(self, sid, data, who, ip):
        """Instala (ou atualiza) o honeypot remoto entrando UMA vez com usuario e senha. A senha so
        passa pela memoria deste pedido: nao vai para o banco, o log nem a auditoria."""
        src = self.store.get_source(sid)
        if src["kind"] != "honeypot":
            raise ApiError(400, "so fontes do tipo honeypot remoto sao instaladas pelo painel")
        admin_user = str(data.get("admin_user") or "root").strip()
        try:
            admin_port = int(data.get("admin_port") or src["port"])
        except (TypeError, ValueError):
            raise ApiError(400, "porta SSH invalida")
        if not 1 <= admin_port <= 65535:
            raise ApiError(400, "porta SSH invalida")
        password = str(data.get("password") or "")
        here = os.path.dirname(os.path.abspath(__file__))
        try:
            with open(os.path.join(here, "f2b_honeypot.py"), encoding="utf-8") as fh:
                code = fh.read()
        except OSError as e:
            raise ApiError(500, "nao foi possivel ler o f2b_honeypot.py: %s" % e)
        if not self.install_lock.acquire(blocking=False):
            raise ApiError(409, "ja ha uma instalacao em andamento")
        try:
            res = f2b_sensor.install(self.agent.ssh, src, admin_user, password, code, admin_port)
        finally:
            self.install_lock.release()
            password = None  # noqa: F841 - nao guarda a senha
        self.store.audit(who, "fonte.sensor_instalado" if res["ok"] else "fonte.sensor_falhou", src["name"],
                         {"host": src["host"], "usuario": admin_user, "porta_honeypot": src["listen_port"],
                          **({"portas_com_falha": [x["port"] for x in res["ports_failed"]]}
                             if res["ok"] and res.get("ports_failed") else {}),
                          **({} if res["ok"] else {"erro": res["error"][:200]})}, ip)
        res["host_keys"] = self.agent.ssh.host_fingerprints(src["host"], src["port"])
        if res["ok"]:
            self.refresh(force=True)
        return res

    def forget_source_host(self, sid, who, ip):
        src = self.store.get_source(sid)
        try:
            self.agent.ssh.forget_host(src["host"], src["port"])
        except f2b_sources.SourceError as e:
            raise ApiError(500, str(e))
        self.store.audit(who, "fonte.chave_esquecida", src["name"], {"host": src["host"], "porta": src["port"]}, ip)
        return {"ok": True}

    def blacklist_remove(self, data, who, ip):
        entry = core.normalize_ip(str(data.get("entry", "")).strip())
        if entry is None:
            raise ApiError(400, "entrada invalida")
        with self.write_lock:
            self.store.list_remove("blacklist", entry, who, ip)
        self.refresh(force=True)
        return {"entry": str(entry)}

    def whitelist_add(self, data, who, ip):
        entry = core.normalize_ip(str(data.get("entry", "")).strip())
        if entry is None:
            raise ApiError(400, "informe um IP ou rede valido (ex.: 200.200.200.10 ou 10.0.0.0/8)")
        if core.is_network(entry) and entry.prefixlen < (8 if entry.version == 4 else 16):
            raise ApiError(400, "rede grande demais (/%d): o agente deixaria de bloquear boa parte da internet"
                           % entry.prefixlen)
        with self.write_lock:
            self.store.list_add("whitelist", entry, data.get("comment"), who, ip)
        self.refresh(force=True)
        # o que deixa de ser bloqueado por causa da nova entrada
        released = [r["entry"] for r in self.store.blacklist() if relation(core.normalize_ip(r["entry"]), entry)]
        return {"entry": str(entry), "blacklist_ignored": released}

    def whitelist_remove(self, data, who, ip):
        entry = core.normalize_ip(str(data.get("entry", "")).strip())
        if entry is None:
            raise ApiError(400, "entrada invalida")
        client = core.normalize_ip(ip)
        if client is not None and relation(client, entry) in ("igual", "dentro") and not data.get("confirm"):
            raise ApiError(409, "%s inclui o seu IP atual (%s). Sem ela, se o fail2ban banir o seu IP, os "
                                "MikroTiks bloqueiam o seu acesso. Confirme para remover." % (entry, ip),
                           {"needs_confirm": True})
        with self.write_lock:
            self.store.list_remove("whitelist", entry, who, ip)
        self.refresh(force=True)
        return {"entry": str(entry)}

    # -- roteadores -----------------------------------------------------------------
    def _router_or_404(self, rid):
        try:
            return self.store.get_router(rid)
        except f2b_store.StoreError as e:
            raise ApiError(e.status, str(e))

    def create_router(self, data, who, ip):
        with self.write_lock:
            router = self.store.validate_router(data)
            self.store.save_router(router, who, ip, created=True)
        self.refresh(force=True)
        log.info("roteador cadastrado por %s: %s (%s:%s)", who, router["name"], router["host"], router["port"])
        return public_router(router)

    def update_router(self, rid, data, who, ip):
        with self.write_lock:
            router = self.store.validate_router(data, self._router_or_404(rid))
            self.store.save_router(router, who, ip)
        self.refresh(force=True)
        return public_router(router)

    def delete_router(self, rid, flush, who, ip):
        with self.write_lock:
            cur = self._router_or_404(rid)
            removed = 0
            if flush:
                try:
                    with self.agent.api(cur) as api:
                        managed, _ = self.agent._router_entries(api)
                        for _key, (fam, entry_id, _c) in managed.items():
                            api.talk([core.LIST_PATHS[fam] + "/remove", "=.id=" + entry_id])
                            removed += 1
                except (core.RouterOSError, OSError) as e:
                    self.store.audit(who, "roteador.limpeza_falhou", cur["name"], {"erro": str(e)}, ip)
                    raise ApiError(502, "nao foi possivel limpar os bloqueios em %s (%s); o roteador nao foi "
                                        "excluido. Tente de novo ou exclua sem limpar." % (cur["name"], e))
            self.store.delete_router(rid, who, ip, {"bloqueios_removidos": removed, "limpeza": bool(flush)})
        self.refresh(force=True)
        return {"removed_entries": removed}

    def test_router(self, data):
        current = None
        if data.get("id"):
            current = self._router_or_404(data["id"])
        router = self.store.validate_router(dict(data, name=data.get("name") or (current or {}).get("name") or "teste"),
                                            current) if (current is None or len(data) > 1) else current
        out = self._query_router(dict(router, enabled=True))
        out["entries"] = len(out.pop("rows"))
        return out

    # -- configuracoes, usuarios e auditoria ---------------------------------------
    def settings(self):
        return {"values": self.store.public_settings(),
                "schema": {k: {"type": v[0], "min": v[2] if v[0] in ("int", "float") else None,
                               "max": v[3] if v[0] in ("int", "float") else None,
                               "options": list(v[2]) if v[0] == "choice" else None, "label": v[4]}
                           for k, v in f2b_store.SETTINGS.items()},
                "whitelist": self.store.whitelist(),
                "own_ips": self.store.get_meta_json("own_ips", {}) or {},
                "readonly": {"address_list": self.agent.list_name, "comment_prefix": self.agent.prefix,
                             "fail2ban_log": self.agent.f2b_log, "config_db": self.store.path,
                             "events_db": self.agent.events_db, "nginx": " ".join(self.agent.nginx_cmd),
                             "claude": " ".join(self.agent.ai_cli), "ai_run_as": self.agent.ai_run_as or "(o proprio agente)",
                             "ai_key": "arquivo %s" % self.agent.ai_key_file if self.agent.ai_key_file
                             else "login do claude do usuario"}}

    def update_settings(self, data, who, ip):
        if any(str(k).startswith("country_") for k in data.get("values") or {}):
            raise ApiError(400, "o bloqueio de países é alterado na aba Países")  # la ha as confirmacoes
        with self.write_lock:
            diff = self.store.update_settings(data.get("values") or {}, who, ip)
            released = []
            if "router_hold" in diff and not f2b_store.parse_duration(diff["router_hold"][1]):
                # desligar a retencao libera os retidos (e eles nao voltam se ela for religada)
                released = self.store.end_active_holds(who, ip, "retencao desligada nas configuracoes")
        self.refresh(force=True)
        return {"changed": sorted(diff), "holds_released": released}


def _err(fn, *args, **kwargs):
    """Converte StoreError em ApiError."""
    try:
        return fn(*args, **kwargs)
    except f2b_store.StoreError as e:
        raise ApiError(e.status, str(e))


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #
class Handler(BaseHTTPRequestHandler):
    server_version = "f2b-web"
    sys_version = ""
    panel = None
    sessions = Sessions()
    limiter = LoginLimiter()
    secure_cookie = False
    scheme = "http"

    def log_message(self, fmt, *args):
        log.debug("%s %s", self.client_address[0], fmt % args)

    # -- respostas ----------------------------------------------------------------
    def _headers(self, status, ctype, length, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        for k, v in (extra or {}).items():
            for item in (v if isinstance(v, list) else [v]):
                self.send_header(k, item)

    def _send(self, status, body, ctype, extra=None):
        self._headers(status, ctype, len(body), extra)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status, data, extra=None):
        self._send(status, json.dumps(data, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8", extra)

    def _static(self, name, ctype):
        try:
            with open(os.path.join(STATIC_DIR, name), "rb") as fh:
                body = fh.read()
        except OSError:
            raise ApiError(404, "arquivo %s nao encontrado" % name)
        self._send(200, body, ctype)

    def _cookie_token(self, name=COOKIE):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return None

    def _set_cookie(self, token, clear=False):
        attrs = "Path=/; HttpOnly; SameSite=Strict" + ("; Secure" if self.secure_cookie else "")
        if clear:
            return {"Set-Cookie": "%s=; Max-Age=0; %s" % (COOKIE, attrs)}
        return {"Set-Cookie": "%s=%s; %s" % (COOKIE, token, attrs)}

    def _body(self):
        # exige cabecalho proprio e JSON: um site de terceiros nao consegue forjar o pedido (CSRF)
        if self.headers.get("X-Requested-With") != "f2b-web" or \
                not self.headers.get("Content-Type", "").startswith("application/json"):
            raise ApiError(403, "requisicao recusada")
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise ApiError(413, "corpo muito grande")
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            raise ApiError(400, "JSON invalido")
        if not isinstance(data, dict):
            raise ApiError(400, "JSON invalido")
        return data

    @property
    def ip(self):
        return self.client_address[0]

    # -- autenticacao -------------------------------------------------------------
    def _current_user(self):
        username = self.sessions.get(self._cookie_token())
        if not username:
            return None
        user = self.panel.store.get_user(username)
        if user is None or not user["enabled"]:
            self.sessions.drop(self._cookie_token())
            return None
        return user

    def _login(self):
        data = self._body()
        wait = self.limiter.blocked_for(self.ip)
        if wait:
            self.panel.store.audit(str(data.get("username", ""))[:40] or "?", "login.bloqueado", "",
                                   {"motivo": "muitas tentativas"}, self.ip)
            raise ApiError(429, "muitas tentativas de login; tente de novo em %d min" % (wait // 60 + 1))
        user = self.panel.store.authenticate(data.get("username"), data.get("password"))
        if user is None and self.panel.store.is_google_only(self.panel.store.get_user_by_login(data.get("username"))):
            self.limiter.fail(self.ip)
            self.panel.store.audit(str(data.get("username", ""))[:40], "login.falha", "",
                                   {"motivo": "senha em usuario que entra com o Google"}, self.ip)
            raise ApiError(401, "este usuario entra com a conta Google: use o botao \"Entrar com Google\"")
        if user is None:
            self.limiter.fail(self.ip)
            self.panel.store.audit(str(data.get("username", ""))[:40] or "?", "login.falha", "", None, self.ip)
            log.warning("login invalido de %s (usuario %r)", self.ip, data.get("username"))
            time.sleep(1)  # freia forca bruta
            raise ApiError(401, "usuario ou senha incorretos")
        token = self.sessions.create(user["username"])
        self.panel.store.audit(user["username"], "login.ok", "", {"via": "senha"}, self.ip)
        return self._json(200, self._me(user), self._set_cookie(token))

    @staticmethod
    def _me(user):
        return {"username": user["username"], "name": user["name"], "email": user["email"], "role": user["role"],
                "role_label": f2b_store.ROLE_LABEL[user["role"]],
                "access": "google" if f2b_store.ConfigStore.is_google_only(user) else "senha"}

    # -- entrar com Google ----------------------------------------------------------
    def _oauth_cookie(self, token, clear=False):
        # Lax (e nao Strict): a volta do Google e uma navegacao vinda de outro site
        attrs = "Path=/auth/google; HttpOnly; SameSite=Lax" + ("; Secure" if self.secure_cookie else "")
        return "%s=%s; Max-Age=%d; %s" % (OAUTH_COOKIE, "" if clear else token,
                                          0 if clear else f2b_google.PENDING_TTL, attrs)

    def _redirect(self, location, cookies=None):
        return self._send(302, b"", "text/plain", dict({"Location": location},
                                                       **({"Set-Cookie": cookies} if cookies else {})))

    def _login_failed(self, code, reason, actor="?"):
        self.panel.store.audit(actor, "login.falha", "", {"via": "google", "motivo": reason}, self.ip)
        log.warning("login com Google recusado de %s: %s", self.ip, reason)
        return self._redirect("/login?google=" + quote(code), [self._oauth_cookie("", clear=True)])

    def h_google_start(self):
        google = self.panel.google
        if not google.configured:
            return self._redirect("/login")
        other = google.other_address(self.headers.get("Host"), "/auth/google")
        if other:  # o cookie do login precisa ser do endereco para onde o Google volta
            return self._redirect(other)
        token, url = google.start(self.headers.get("Host") or "", self.scheme)
        return self._redirect(url, [self._oauth_cookie(token)])

    def h_google_return(self, query):
        google = self.panel.google
        if not google.configured:
            return self._redirect("/login")
        try:
            account = google.finish(self._cookie_token(OAUTH_COOKIE), {k: v[0] for k, v in query.items()})
        except f2b_google.GoogleError as e:
            return self._login_failed(e.code, "%s (%s)" % (e, e.reason))
        user = self.panel.store.get_user_by_email(account["email"])
        if user is None:
            return self._login_failed("nao_cadastrado", "conta Google %s nao cadastrada" % account["email"],
                                      account["email"])
        if not user["enabled"]:
            return self._login_failed("desativado", "usuario desativado", user["username"])
        token = self.sessions.create(user["username"])
        self.panel.store.touch_login(user["username"])
        self.panel.store.audit(user["username"], "login.ok", "", {"via": "google", "email": account["email"]}, self.ip)
        # o cookie da sessao e SameSite=Strict: numa navegacao vinda do Google ele ainda nao seria enviado
        # num redirecionamento direto para "/". Esta pagina abre o painel a partir do proprio site.
        body = (b'<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">'
                b'<meta http-equiv="refresh" content="0;url=/"><title>Entrando...</title></head>'
                b'<body><p><a href="/">Abrir o painel</a></p></body></html>')
        return self._send(200, body, "text/html; charset=utf-8",
                          {"Set-Cookie": [self._set_cookie(token)["Set-Cookie"], self._oauth_cookie("", clear=True)]})

    def h_login_options(self):
        return self._json(200, {"google": self.panel.google.configured})

    # -- rotas --------------------------------------------------------------------
    def _dispatch(self):
        url = urlparse(self.path)
        path, query = unquote(url.path), parse_qs(url.query)  # usuarios podem ter @ e + (vem como %40, %2B)
        method = "GET" if self.command == "HEAD" else self.command
        try:
            if method == "GET" and path in PUBLIC_FILES:
                return self._static(*PUBLIC_FILES[path])
            if method == "POST" and path == "/api/login":
                return self._login()
            if method == "GET" and path == "/api/login/options":
                return self.h_login_options()
            if method == "GET" and path == "/auth/google":
                return self.h_google_start()
            if method == "GET" and path == f2b_google.CALLBACK_PATH:
                return self.h_google_return(query)
            user = self._current_user()
            if user is None:
                if method == "GET" and not path.startswith("/api/"):
                    return self._send(302, b"", "text/plain", {"Location": "/login"})
                raise ApiError(401, "sessao expirada; entre novamente")
            if method == "GET" and path in PRIVATE_FILES:
                return self._static(*PRIVATE_FILES[path])
            for m, pattern, role, handler in ROUTES:
                match = re.fullmatch(pattern, path)
                if m == method and match:
                    if ROLE_RANK[user["role"]] < ROLE_RANK[role]:
                        self.panel.store.audit(user["username"], "acesso.negado", "%s %s" % (method, path), None,
                                               self.ip)
                        raise ApiError(403, "seu usuario (%s) nao tem permissao para isso"
                                       % f2b_store.ROLE_LABEL[user["role"]])
                    return handler(self, user, query, *match.groups())
            raise ApiError(404, "nao encontrado")
        except ApiError as e:
            self._json(e.status, dict({"error": str(e)}, **e.extra))
        except f2b_store.StoreError as e:
            self._json(e.status, {"error": str(e)})
        except Exception as e:
            log.exception("erro em %s %s", method, path)
            self._json(500, {"error": "erro interno: %s" % e})

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = _dispatch

    # -- manipuladores (self, user, query, *grupos) ---------------------------------
    def h_logout(self, user, _q):
        self._body()
        self.sessions.drop(self._cookie_token())
        self.panel.store.audit(user["username"], "logout", "", None, self.ip)
        return self._json(200, {"ok": True}, self._set_cookie("", clear=True))

    def h_me(self, user, _q):
        return self._json(200, self._me(user))

    def h_password(self, user, _q):
        data = self._body()
        _err(self.panel.store.change_own_password, user["username"], data.get("current"), data.get("new"), self.ip)
        self.sessions.drop_user(user["username"], keep=self._cookie_token())  # derruba outras sessoes
        return self._json(200, {"ok": True})

    def h_overview(self, _u, _q):
        return self._json(200, self.panel.overview())

    def h_check(self, _u, q):
        return self._json(200, self.panel.check(q.get("ip", [""])[0]))

    def h_stats(self, _u, q):
        try:
            hours = int(q.get("hours", ["24"])[0])
        except ValueError:
            hours = 24
        country = (q.get("country", [""])[0] or "").strip().upper()[:2] or None
        jail = (q.get("jail", [""])[0] or "").strip()[:80] or None
        return self._json(200, self.panel.stats(max(1, min(hours, MAX_STATS_HOURS)), country, jail))

    def h_health(self, _u, _q):
        return self._json(200, self.panel.health())

    def h_exported(self, user, _q):
        data = self._body()
        self.panel.store.audit(user["username"], "bloqueios.exportados", "%s registro(s)" % int(data.get("count") or 0),
                               {"formato": str(data.get("format", ""))[:10],
                                "filtro": str(data.get("filter", ""))[:200]}, self.ip)
        return self._json(200, {"ok": True})

    def h_repeat(self, _u, q):
        try:
            min_blocks = max(2, min(int(q.get("min", ["5"])[0]), 1000))
            days = max(1, min(int(q.get("days", ["30"])[0]), 366))
        except ValueError:
            raise ApiError(400, "parametros invalidos")
        return self._json(200, self.panel.repeat_offenders(min_blocks, days))

    def h_bl_bulk(self, user, _q):
        return self._json(200, _err(self.panel.blacklist_bulk, self._body(), user["username"], self.ip))

    def h_http(self, _u, q):
        def first(k, default=""):
            return (q.get(k, [default])[0] or default).strip()
        try:
            hours = max(1, min(int(first("hours", "24")), 24 * 31))
        except ValueError:
            hours = 24
        return self._json(200, self.panel.http_overview(hours, first("rule")[:20], first("server")[:40],
                                                        first("text")[:80]))

    def h_http_logs(self, _u, _q):
        return self._json(200, self.panel.http_logs())

    def h_http_logs_put(self, user, _q):
        return self._json(200, _err(self.panel.http_logs_save, self._body(), user["username"], self.ip))

    def h_http_discover(self, user, _q):
        self._body()
        return self._json(200, self.panel.http_logs_discover(user["username"], self.ip))

    def h_ai_run(self, user, _q):
        self._body()
        return self._json(200, self.panel.ai_run(user["username"], self.ip))

    def h_combos(self, _u, _q):
        return self._json(200, self.panel.combos())

    def h_combo_add(self, user, _q):
        return self._json(201, _err(self.panel.combo_create, self._body(), user["username"], self.ip))

    def h_combo_put(self, user, _q, cid):
        return self._json(200, _err(self.panel.combo_update, cid, self._body(), user["username"], self.ip))

    def h_combo_del(self, user, _q, cid):
        self._body()
        return self._json(200, _err(self.panel.combo_delete, cid, user["username"], self.ip))

    def h_combo_sim(self, _u, _q):
        return self._json(200, _err(self.panel.combo_simulate, self._body()))

    def h_ai_test(self, user, _q):
        self._body()
        return self._json(200, self.panel.ai_test(user["username"], self.ip))

    def h_ai_decide(self, user, _q):
        return self._json(200, _err(self.panel.ai_decide, self._body(), user["username"], self.ip))

    def h_http_release(self, user, _q):
        return self._json(200, self.panel.http_release(self._body(), user["username"], self.ip))

    def h_sources(self, _u, _q):
        return self._json(200, self.panel.sources_info())

    def h_source_add(self, user, _q):
        return self._json(201, _err(self.panel.create_source, self._body(), user["username"], self.ip))

    def h_source_test(self, _u, _q):
        return self._json(200, _err(self.panel.test_source, self._body()))

    def h_source_put(self, user, _q, sid):
        return self._json(200, _err(self.panel.update_source, sid, self._body(), user["username"], self.ip))

    def h_source_del(self, user, _q, sid):
        self._body()
        return self._json(200, _err(self.panel.delete_source, sid, user["username"], self.ip))

    def h_source_install(self, user, _q, sid):
        return self._json(200, _err(self.panel.install_sensor, sid, self._body(), user["username"], self.ip))

    def h_source_forget(self, user, _q, sid):
        self._body()
        return self._json(200, _err(self.panel.forget_source_host, sid, user["username"], self.ip))

    def h_log(self, _u, q):
        try:
            lines = int(q.get("lines", ["300"])[0] or 300)
        except ValueError:
            lines = 300
        return self._json(200, self.panel.agent_log_tail(max(10, min(lines, 5000))))

    def h_unban(self, user, _q):
        return self._json(200, self.panel.unban(self._body(), user["username"], self.ip))

    def h_release(self, user, _q):
        return self._json(200, self.panel.release_hold(self._body(), user["username"], self.ip))

    def h_bl_add(self, user, _q):
        return self._json(201, _err(self.panel.blacklist_add, self._body(), user["username"], self.ip))

    def h_bl_del(self, user, _q):
        return self._json(200, _err(self.panel.blacklist_remove, self._body(), user["username"], self.ip))

    def h_wl_add(self, user, _q):
        return self._json(201, _err(self.panel.whitelist_add, self._body(), user["username"], self.ip))

    def h_wl_del(self, user, _q):
        return self._json(200, _err(self.panel.whitelist_remove, self._body(), user["username"], self.ip))

    def h_routers(self, _u, _q):
        return self._json(200, {"routers": [public_router(r) for r in self.panel.routers()]})

    def h_router_add(self, user, _q):
        return self._json(201, _err(self.panel.create_router, self._body(), user["username"], self.ip))

    def h_router_test(self, _u, _q):
        return self._json(200, _err(self.panel.test_router, self._body()))

    def h_router_put(self, user, _q, rid):
        return self._json(200, _err(self.panel.update_router, rid, self._body(), user["username"], self.ip))

    def h_router_del(self, user, q, rid):
        self._body()
        flush = q.get("flush", ["0"])[0] == "1"
        return self._json(200, _err(self.panel.delete_router, rid, flush, user["username"], self.ip))

    def h_countries(self, _u, _q):
        return self._json(200, self.panel.countries(self.ip))

    def h_countries_put(self, user, _q):
        return self._json(200, _err(self.panel.update_countries, self._body(), user["username"], self.ip))

    def h_settings(self, _u, _q):
        return self._json(200, self.panel.settings())

    def h_settings_put(self, user, _q):
        return self._json(200, _err(self.panel.update_settings, self._body(), user["username"], self.ip))

    def h_users(self, _u, _q):
        return self._json(200, {"users": self.panel.store.users(), "roles": f2b_store.ROLE_LABEL,
                                "google": self.panel.google.configured})

    def h_user_add(self, user, _q):
        username = _err(self.panel.store.create_user, self._body(), user["username"], self.ip)
        return self._json(201, {"ok": True, "username": username})

    def h_user_put(self, user, _q, username):
        data = self._body()
        mine = username.lower() == user["username"].lower()
        if mine and data.get("access") == "google" and not self.panel.store.is_google_only(user) \
                and not self.panel.google.configured:
            raise ApiError(409, "o login com Google ainda nao esta configurado no servidor ([web] google_client_id "
                                "no config.ini). Se mudar agora, voce nao conseguira entrar.")
        diff = _err(self.panel.store.update_user, username, data, user["username"], self.ip)
        if diff and ("ativo" in diff or "papel" in diff or "senha" in diff or "acesso" in diff):
            # perdeu acesso, mudou de papel ou teve a senha redefinida: derruba as sessoes dele
            keep = self._cookie_token() if username.lower() == user["username"].lower() else None
            self.sessions.drop_user(username, keep=keep)
        return self._json(200, {"changed": sorted(diff)})

    def h_user_del(self, user, _q, username):
        self._body()
        _err(self.panel.store.delete_user, username, user["username"], self.ip)
        self.sessions.drop_user(username)
        return self._json(200, {"ok": True})

    def _audit_filters(self, q):
        def first(k):
            return (q.get(k, [""])[0] or "").strip()
        since = until = None
        try:
            if first("since"):
                since = int(first("since"))
            if first("until"):
                until = int(first("until"))
        except ValueError:
            raise ApiError(400, "periodo invalido")
        return dict(actor=first("actor"), action=first("action"), text=first("text"), since=since, until=until)

    def h_audit(self, _u, q):
        limit = 200
        before = q.get("before", [""])[0]
        rows = self.panel.store.audit_query(limit=limit + 1, before_id=int(before) if before.isdigit() else None,
                                            **self._audit_filters(q))
        actors = [r["actor"] for r in self.panel.store.query("SELECT DISTINCT actor FROM audit ORDER BY actor")]
        return self._json(200, {"rows": rows[:limit], "more": len(rows) > limit, "actors": actors})

    def h_audit_csv(self, user, q):
        filters = self._audit_filters(q)
        rows = self.panel.store.audit_query(limit=100000, **filters)
        buf = io.StringIO()
        w = csv.writer(buf, delimiter=";")
        w.writerow(["id", "data_hora", "usuario", "ip", "acao", "alvo", "detalhes"])
        for r in rows:
            w.writerow([r["id"], time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"])), r["actor"], r["ip"],
                        r["action"], r["target"],
                        json.dumps(r["details"], ensure_ascii=False) if r["details"] else ""])
        self.panel.store.audit(user["username"], "auditoria.exportada", "%d registro(s)" % len(rows),
                               {k: v for k, v in filters.items() if v}, self.ip)
        body = ("\ufeff" + buf.getvalue()).encode("utf-8")  # BOM: o Excel abre os acentos certos
        return self._send(200, body, "text/csv; charset=utf-8",
                          {"Content-Disposition": "attachment; filename=auditoria-%s.csv" % time.strftime("%Y%m%d-%H%M")})


# (metodo, rota, papel minimo, manipulador)
ROUTES = [
    ("POST", r"/api/logout", "leitura", Handler.h_logout),
    ("GET", r"/api/me", "leitura", Handler.h_me),
    ("POST", r"/api/me/password", "leitura", Handler.h_password),
    ("GET", r"/api/overview", "leitura", Handler.h_overview),
    ("GET", r"/api/check", "leitura", Handler.h_check),
    ("GET", r"/api/stats", "leitura", Handler.h_stats),
    ("GET", r"/api/log", "leitura", Handler.h_log),
    ("GET", r"/api/health", "leitura", Handler.h_health),
    ("POST", r"/api/entries/exported", "leitura", Handler.h_exported),
    ("GET", r"/api/repeat-offenders", "operador", Handler.h_repeat),
    ("POST", r"/api/blacklist/bulk", "operador", Handler.h_bl_bulk),
    ("GET", r"/api/http", "leitura", Handler.h_http),
    ("POST", r"/api/http/release", "operador", Handler.h_http_release),
    ("GET", r"/api/http/logs", "admin", Handler.h_http_logs),
    ("PUT", r"/api/http/logs", "admin", Handler.h_http_logs_put),
    ("POST", r"/api/http/logs/discover", "admin", Handler.h_http_discover),
    ("POST", r"/api/ai/run", "admin", Handler.h_ai_run),
    ("POST", r"/api/ai/test", "admin", Handler.h_ai_test),
    ("GET", r"/api/http/combos", "admin", Handler.h_combos),
    ("POST", r"/api/http/combos", "admin", Handler.h_combo_add),
    ("POST", r"/api/http/combos/simulate", "admin", Handler.h_combo_sim),
    ("PUT", r"/api/http/combos/([0-9a-f]+)", "admin", Handler.h_combo_put),
    ("DELETE", r"/api/http/combos/([0-9a-f]+)", "admin", Handler.h_combo_del),
    ("POST", r"/api/ai/decide", "operador", Handler.h_ai_decide),
    ("GET", r"/api/sources", "admin", Handler.h_sources),
    ("POST", r"/api/sources", "admin", Handler.h_source_add),
    ("POST", r"/api/sources/test", "admin", Handler.h_source_test),
    ("PUT", r"/api/sources/([0-9a-f]+)", "admin", Handler.h_source_put),
    ("DELETE", r"/api/sources/([0-9a-f]+)", "admin", Handler.h_source_del),
    ("POST", r"/api/sources/([0-9a-f]+)/forget-host", "admin", Handler.h_source_forget),
    ("POST", r"/api/sources/([0-9a-f]+)/install", "admin", Handler.h_source_install),
    ("POST", r"/api/unban", "operador", Handler.h_unban),
    ("POST", r"/api/release", "operador", Handler.h_release),
    ("POST", r"/api/blacklist", "operador", Handler.h_bl_add),
    ("DELETE", r"/api/blacklist", "operador", Handler.h_bl_del),
    ("POST", r"/api/whitelist", "admin", Handler.h_wl_add),
    ("DELETE", r"/api/whitelist", "admin", Handler.h_wl_del),
    ("GET", r"/api/routers", "leitura", Handler.h_routers),
    ("POST", r"/api/routers", "admin", Handler.h_router_add),
    ("POST", r"/api/routers/test", "admin", Handler.h_router_test),
    ("PUT", r"/api/routers/([0-9A-Za-z_-]+)", "admin", Handler.h_router_put),
    ("DELETE", r"/api/routers/([0-9A-Za-z_-]+)", "admin", Handler.h_router_del),
    ("GET", r"/api/countries", "admin", Handler.h_countries),
    ("PUT", r"/api/countries", "admin", Handler.h_countries_put),
    ("GET", r"/api/settings", "admin", Handler.h_settings),
    ("PUT", r"/api/settings", "admin", Handler.h_settings_put),
    ("GET", r"/api/users", "admin", Handler.h_users),
    ("POST", r"/api/users", "admin", Handler.h_user_add),
    ("PUT", r"/api/users/([A-Za-z0-9._@-]+)", "admin", Handler.h_user_put),
    ("DELETE", r"/api/users/([A-Za-z0-9._@-]+)", "admin", Handler.h_user_del),
    ("GET", r"/api/audit", "admin", Handler.h_audit),
    ("GET", r"/api/audit\.csv", "admin", Handler.h_audit_csv),
]


def main():
    ap = argparse.ArgumentParser(description="Painel web do f2b-mikrotik.")
    ap.add_argument("-c", "--config", default="/etc/f2b-mikrotik/config.ini", help="arquivo de configuracao")
    ap.add_argument("--bind", help="endereco de escuta (padrao: [web] bind)")
    ap.add_argument("--port", type=int, help="porta (padrao: [web] port = 8088)")
    ap.add_argument("-v", "--verbose", action="store_true", help="log detalhado")
    args = ap.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    core.log.addHandler(logging.StreamHandler())  # migracao e erros do agente aparecem no journal do painel
    core.log.setLevel(logging.INFO)
    core.log.propagate = False

    cfg = core.load_config(args.config)
    web = cfg["web"]
    bind = args.bind or web.get("bind").strip() or "0.0.0.0"
    port = args.port or web.getint("port")
    Handler.panel = Panel(cfg)

    try:
        server = ThreadingHTTPServer((bind, port), Handler)
    except OSError as e:
        raise SystemExit("nao foi possivel escutar em %s:%s (%s). Porta em uso? Troque [web] port "
                         "ou use --port." % (bind, port, e))
    server.daemon_threads = True
    scheme = "http"
    cert, key = web.get("tls_cert").strip(), web.get("tls_key").strip()
    if cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key or None)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        scheme = "https"
        Handler.secure_cookie = True
    Handler.scheme = scheme
    Handler.panel.store.audit("sistema", "painel.iniciado", "%s://%s:%s" % (scheme, bind, port), None)
    log.info("f2b-mikrotik web %s em %s://%s:%s/", core.__version__, scheme, bind, port)
    google = Handler.panel.google
    if google.configured:
        log.info("entrar com Google ativo; endereco de retorno: %s", google.public_url + f2b_google.CALLBACK_PATH
                 if google.public_url else "%s://<endereco acessado>%s" % (scheme, f2b_google.CALLBACK_PATH))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
