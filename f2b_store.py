#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
f2b-mikrotik store - configuracao em SQLite, editada pelo painel.

Guarda roteadores, blacklist, whitelist, configuracoes de operacao, usuarios do painel e a
trilha de auditoria. O config.ini fica so com o que nao pode ser editado pela web (caminhos de
comandos e arquivos, porta/TLS do painel): o agente e o painel rodam como root, e deixar um
caminho de comando editavel pela web daria a quem tem uma senha do painel o controle do servidor.

Na primeira abertura importa a configuracao antiga (config.ini, routers.json, blacklist.txt).
"""

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import threading
import time

import f2b_countries
import f2b_honeypot

ROLES = ("leitura", "operador", "admin")
ROLE_LABEL = {"leitura": "somente leitura", "operador": "operador", "admin": "administrador"}
PBKDF2_ITER = 200000
MIN_PASSWORD = 8

# chave: (tipo, padrao, minimo/opcoes, maximo, descricao)
SETTINGS = {
    "sync_interval": ("int", 60, 10, 3600, "reconciliacao completa a cada (segundos)"),
    "debounce": ("float", 2.0, 0, 60, "espera apos um evento antes de sincronizar (segundos)"),
    "retry_delay": ("int", 15, 5, 3600, "nova tentativa apos falha (segundos)"),
    "entry_timeout": ("duration", "", None, None, "validade da entrada no roteador (ex.: 7d; vazio = permanente)"),
    "ipv6": ("bool", False, None, None, "replicar tambem IPv6"),
    "jails": ("list", "", None, None, "jails replicadas (vazio = todas)"),
    "events_retention_days": ("int", 365, 0, 3650, "dias de historico de eventos (0 = sem limite)"),
    "audit_retention_days": ("int", 365, 0, 3650, "dias de auditoria (0 = sem limite)"),
    "geoip": ("bool", True, None, None, "pais pelas tabelas dos RIRs"),
    "geo_provider": ("choice", "rir", ("rir", "ipinfo"), None, "fonte do pais"),
    "ipinfo_token": ("secret", "", None, None, "token do ipinfo Lite"),
    "geo_cache_days": ("int", 180, 1, 365, "dias de cache do ipinfo"),
    "router_hold": ("duration", "", None, None,
                    "retencao no MikroTik depois que o fail2ban libera (ex.: 7d; vazio = segue o fail2ban)"),
    "router_hold_increment": ("bool", False, None, None, "dobrar a retencao a cada reincidencia (em 30 dias)"),
    "router_hold_max": ("duration", "90d", None, None, "retencao maxima com reincidencia"),
    "source_stale": ("duration", "24h", None, None,
                     "fonte externa sem resposta: depois deste tempo os IPs dela deixam de valer (vazio = nunca)"),
    # analise dos logs HTTP (f2b_http.py): acao por regra e limites
    "http_rule_sondagem": ("choice", "alertar", ("desligada", "alertar", "bloquear"), None, "regra: sondagem de caminhos"),
    "http_rule_injecao": ("choice", "alertar", ("desligada", "alertar", "bloquear"), None, "regra: injecao na URL"),
    "http_rule_scanner": ("choice", "alertar", ("desligada", "alertar", "bloquear"), None, "regra: scanner conhecido"),
    "http_rule_erros": ("choice", "alertar", ("desligada", "alertar", "bloquear"), None, "regra: excesso de erros"),
    "http_rule_login": ("choice", "alertar", ("desligada", "alertar", "bloquear"), None, "regra: forca bruta em login"),
    "http_rule_malformada": ("choice", "alertar", ("desligada", "alertar", "bloquear"), None,
                             "regra: requisicao malformada"),
    "http_probe_count": ("int", 2, 1, 100, "sondagem: pedidos de caminhos sensiveis em 10 min"),
    "http_errors_count": ("int", 30, 5, 10000, "excesso de erros: respostas 4xx"),
    "http_errors_window": ("int", 60, 10, 3600, "excesso de erros: em quantos segundos"),
    "http_login_count": ("int", 10, 3, 10000, "forca bruta: tentativas de login"),
    "http_login_window": ("int", 300, 10, 3600, "forca bruta: em quantos segundos"),
    "http_block_time": ("duration", "24h", None, None, "bloqueio automatico por ataque web (ex.: 24h)"),
    "http_block_increment": ("bool", True, None, None, "dobrar o bloqueio a cada reincidencia (em 30 dias)"),
    "http_block_max": ("duration", "30d", None, None, "bloqueio maximo com reincidencia"),
    "http_retention_days": ("int", 30, 1, 3650, "dias de deteccoes de ataques web guardadas"),
    # logs HTTP desta maquina: descobertos no nginx (nginx -T), extras (so .log em /var/log) e ignorados
    "http_discover": ("bool", True, None, None, "ler os logs encontrados na configuracao do nginx"),
    "http_extra_logs": ("paths", [], None, None, "logs extras (arquivos .log em /var/log)"),
    "http_skip_logs": ("paths", [], None, None, "logs descobertos que nao devem ser lidos"),
    # triagem por IA (f2b_ai.py, claude CLI): so sugestoes, nunca bloqueia sozinha
    "ai_enabled": ("bool", False, None, None, "triagem por IA ligada"),
    "ai_interval": ("int", 15, 5, 1440, "triagem por IA a cada (minutos)"),
    "ai_max_ips": ("int", 20, 1, 50, "IPs por rodada da triagem"),
    "ai_min_requests": ("int", 3, 1, 100, "requisicoes estranhas para um IP entrar na triagem"),
    "ai_model": ("token", "claude-opus-5-5", None, None, "modelo do claude (ex.: claude-opus-5-5, sonnet)"),
    "ai_budget_usd": ("float", 0.5, 0.05, 20, "gasto maximo por rodada (US$)"),
    # honeypot (f2b_honeypot.py): porta que ninguem legitimo usa; quem conecta e bloqueado
    "honeypot_enabled": ("bool", False, None, None, "honeypot ligado"),
    "honeypot_port": ("ports", "8888", None, None, "portas do honeypot (ex.: 8888, 2323, 3389)"),
    "honeypot_mode": ("choice", "bloquear", ("observar", "bloquear"), None, "honeypot: bloquear ou so registrar"),
    "honeypot_block_time": ("duration", "7d", None, None, "bloqueio de quem conecta no honeypot (ex.: 7d)"),
    # trafego de saida para IPs bloqueados (f2b_egress.py): regra de log nos MikroTiks, so registra
    "egress_enabled": ("bool", False, None, None, "registrar trafego de saida para IPs bloqueados"),
    "egress_retention_days": ("int", 90, 1, 3650, "dias de registros de trafego de saida"),
    # bloqueio de paises (f2b_countries.py): uma address-list por pais em cada MikroTik
    "country_enabled": ("bool", False, None, None, "bloqueio de paises ligado"),
    "country_block": ("countries", [], None, None, "paises bloqueados (codigos ISO, ex.: RU, CN)"),
}
HEALTH_WINDOW = 86400  # falhas recentes guardadas por roteador/fonte (para o alerta de instabilidade)
SENSOR_USER = "f2bhp"  # usuario do honeypot remoto (f2b_sensor.SENSOR_USER)
SOURCE_KINDS = ("ssh", "http", "honeypot")  # fail2ban remoto; log do nginx (f2b_http.py); sensor (f2b_sensor.py)
LOG_PATH_RE = re.compile(r"^/[A-Za-z0-9_./-]{1,250}$")
SOURCE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,30}$")  # vai no nome da jail: "sshd@web01"
SSH_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
# regras combinadas: bloqueiam quando o mesmo IP junta deteccoes de regras diferentes numa janela
COMBO_TERMS = ("sondagem", "injecao", "scanner", "erros", "login", "malformada", "ia")
COMBO_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
COMBO_WINDOWS = (3600, 6 * 3600, 86400)
COMBO_IA_CONFIDENCE = 90  # "ia" = a triagem deu malicioso com pelo menos esta confianca
# desligada: nao avalia; observar: registra "teria bloqueado" sem bloquear; bloquear: bloqueia
COMBO_MODES = ("desligada", "observar", "bloquear")
COMBO_SUGGESTIONS = [  # cadastradas inativas na primeira vez, para simular e ligar
    ("varredura-exploracao", ["sondagem", "injecao"], []),
    ("exploracao-ruidosa", ["injecao"], ["malformada", "erros"]),
    ("scanner-ativo", ["scanner"], ["sondagem", "injecao"]),
    ("forca-bruta-reconhecimento", ["login"], ["sondagem", "scanner"]),
    ("varredura-completa", ["sondagem", "injecao", "erros"], []),
]
HOLD_WINDOW = 30 * 86400  # reincidencia: nova liberacao ate 30 dias depois da anterior
DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_duration(text):
    """'7d', '1d12h', '90m' -> segundos; vazio/'0' -> 0."""
    text = str(text or "").strip().lower()
    if not text or text == "0":
        return 0
    if not DURATION_RE.match(text):
        raise ValueError("duracao invalida: %r" % text)
    return sum(int(n) * DURATION_UNITS[u] for n, u in re.findall(r"(\d+)([smhdw])", text))
SECRET_MASK = "********"
DURATION_RE = re.compile(r"^(\d+[smhdw])+$")
HOST_RE = re.compile(r"^[A-Za-z0-9.:\-\[\]]{1,253}$")
# quem entra com o Google usa o proprio e-mail como usuario
USERNAME_RE = re.compile(r"^[A-Za-z0-9._@+-]{2,120}$")
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
# usuario que entra so com a conta Google: nao tem senha no painel. Este marcador nunca confere
# com nenhuma senha digitada (check_password exige o formato pbkdf2_sha256$...).
GOOGLE_ONLY = "!"
ACCESS = ("google", "senha")


class StoreError(Exception):
    """Erro de validacao/regra; a mensagem vai para o usuario."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def now():
    return int(time.time())


def normalize_entry(text):
    """'1.2.3.4', '1.2.3.0/24' -> objeto ipaddress (endereco ou rede); invalido -> None."""
    try:
        net = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        return None
    return net.network_address if net.num_addresses == 1 else net


def hash_password(password, salt=None, iterations=PBKDF2_ITER):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256$%d$%s$%s" % (iterations, salt.hex(), digest.hex())


def check_password(password, stored):
    try:
        algo, iterations, salt, digest = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iterations))
        return hmac.compare_digest(calc.hex(), digest)
    except (ValueError, AttributeError):
        return False


def mask(key, value):
    return SECRET_MASK if SETTINGS.get(key, ("",))[0] == "secret" and value else value


class ConfigStore:
    def __init__(self, path):
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        self.path = path
        fresh = not os.path.exists(path)
        self.db = sqlite3.connect(path, timeout=15, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        if fresh:
            try:
                os.chmod(path, 0o600)  # contem senhas de roteadores e hashes de usuarios
            except OSError:
                pass
        self.lock = threading.RLock()
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL,
                updated_at INTEGER, updated_by TEXT);
            CREATE TABLE IF NOT EXISTS routers (id TEXT PRIMARY KEY, name TEXT NOT NULL, host TEXT NOT NULL,
                port INTEGER NOT NULL, username TEXT NOT NULL, password TEXT NOT NULL, use_ssl INTEGER NOT NULL,
                timeout REAL NOT NULL, enabled INTEGER NOT NULL, created_at INTEGER, created_by TEXT,
                updated_at INTEGER, updated_by TEXT);
            CREATE TABLE IF NOT EXISTS blacklist (entry TEXT PRIMARY KEY, comment TEXT NOT NULL DEFAULT '',
                created_at INTEGER, created_by TEXT, expires_at INTEGER);
            CREATE TABLE IF NOT EXISTS whitelist (entry TEXT PRIMARY KEY, comment TEXT NOT NULL DEFAULT '',
                created_at INTEGER, created_by TEXT);
            CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY COLLATE NOCASE, name TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL, password_hash TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER, created_by TEXT, updated_at INTEGER, updated_by TEXT, last_login INTEGER);
            CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
                actor TEXT NOT NULL, ip TEXT NOT NULL DEFAULT '', action TEXT NOT NULL,
                target TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '');
            CREATE INDEX IF NOT EXISTS audit_ts ON audit (ts);
            CREATE INDEX IF NOT EXISTS audit_actor ON audit (actor);
            CREATE TABLE IF NOT EXISTS holds (ip TEXT PRIMARY KEY, jails TEXT NOT NULL DEFAULT '',
                first_at INTEGER, last_unban INTEGER, cycles INTEGER NOT NULL DEFAULT 0, release_at INTEGER,
                ended INTEGER NOT NULL DEFAULT 1, released_by TEXT, released_at INTEGER, skip_until INTEGER);
            CREATE INDEX IF NOT EXISTS holds_release ON holds (ended, release_at);
            CREATE TABLE IF NOT EXISTS health (key TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL DEFAULT '',
                fails INTEGER NOT NULL DEFAULT 0, last_ok INTEGER, last_fail INTEGER,
                last_error TEXT NOT NULL DEFAULT '', recent TEXT NOT NULL DEFAULT '[]');
            CREATE TABLE IF NOT EXISTS sources (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                kind TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, username TEXT NOT NULL,
                jails TEXT NOT NULL DEFAULT '', interval INTEGER NOT NULL, enabled INTEGER NOT NULL,
                created_at INTEGER, created_by TEXT, updated_at INTEGER, updated_by TEXT);
            CREATE TABLE IF NOT EXISTS source_snapshots (source_id TEXT PRIMARY KEY, fetched_at INTEGER NOT NULL,
                data TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS source_ignores (source_id TEXT NOT NULL, ip TEXT NOT NULL, created_at INTEGER,
                created_by TEXT, PRIMARY KEY (source_id, ip));
            CREATE TABLE IF NOT EXISTS http_detections (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
                ip TEXT NOT NULL, rule TEXT NOT NULL, server TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '',
                method TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', status INTEGER, ua TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL DEFAULT 'alertar');
            CREATE INDEX IF NOT EXISTS http_detections_ts ON http_detections (ts);
            CREATE INDEX IF NOT EXISTS http_detections_ip ON http_detections (ip);
            CREATE TABLE IF NOT EXISTS ai_verdicts (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
                ip TEXT NOT NULL, server TEXT NOT NULL DEFAULT '', verdict TEXT NOT NULL, confidence INTEGER NOT NULL,
                reason TEXT NOT NULL DEFAULT '', sample TEXT NOT NULL DEFAULT '[]', requests INTEGER NOT NULL DEFAULT 0,
                model TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'sugestao', decided_by TEXT,
                decided_at INTEGER);
            CREATE INDEX IF NOT EXISTS ai_verdicts_ts ON ai_verdicts (ts);
            CREATE TABLE IF NOT EXISTS ai_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
                trigger TEXT NOT NULL, model TEXT NOT NULL DEFAULT '', ok INTEGER NOT NULL, sent INTEGER NOT NULL DEFAULT 0,
                results INTEGER NOT NULL DEFAULT 0, malicious INTEGER NOT NULL DEFAULT 0,
                suspicious INTEGER NOT NULL DEFAULT 0, risk TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '',
                error TEXT NOT NULL DEFAULT '', duration_ms INTEGER, cost REAL, raw TEXT NOT NULL DEFAULT '',
                ips TEXT NOT NULL DEFAULT '[]');
            CREATE INDEX IF NOT EXISTS ai_runs_ts ON ai_runs (ts);
            CREATE TABLE IF NOT EXISTS http_combos (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                all_rules TEXT NOT NULL DEFAULT '', any_rules TEXT NOT NULL DEFAULT '', window INTEGER NOT NULL,
                block TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER, created_by TEXT,
                updated_at INTEGER, updated_by TEXT, mode TEXT NOT NULL DEFAULT 'desligada');
            CREATE TABLE IF NOT EXISTS honeypot_hits (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
                ip TEXT NOT NULL, port INTEGER NOT NULL, src_port INTEGER, protocol TEXT NOT NULL DEFAULT '',
                method TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', host TEXT NOT NULL DEFAULT '',
                ua TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '', bytes INTEGER NOT NULL DEFAULT 0,
                outcome TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '');
            CREATE INDEX IF NOT EXISTS honeypot_hits_ts ON honeypot_hits (ts);
            CREATE INDEX IF NOT EXISTS honeypot_hits_ip ON honeypot_hits (ip);
            CREATE TABLE IF NOT EXISTS combo_hits (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
                ip TEXT NOT NULL, combo_id TEXT NOT NULL, combo_name TEXT NOT NULL, outcome TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '', rules TEXT NOT NULL DEFAULT '', server TEXT NOT NULL DEFAULT '',
                host TEXT NOT NULL DEFAULT '');
            CREATE INDEX IF NOT EXISTS combo_hits_ts ON combo_hits (ts);
            CREATE INDEX IF NOT EXISTS combo_hits_ip ON combo_hits (ip, combo_id);
            CREATE TABLE IF NOT EXISTS egress_hits (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
                router TEXT NOT NULL, chain TEXT NOT NULL DEFAULT '', src TEXT NOT NULL, src_port INTEGER,
                dst TEXT NOT NULL, dst_port INTEGER, proto TEXT NOT NULL DEFAULT '', in_if TEXT NOT NULL DEFAULT '',
                out_if TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '', hits INTEGER NOT NULL DEFAULT 1,
                last_ts INTEGER);
            CREATE INDEX IF NOT EXISTS egress_hits_ts ON egress_hits (ts);
            CREATE TABLE IF NOT EXISTS http_blocks (ip TEXT PRIMARY KEY, rule TEXT NOT NULL, server TEXT NOT NULL,
                created_at INTEGER, last_at INTEGER, release_at INTEGER, cycles INTEGER NOT NULL DEFAULT 1,
                ended INTEGER NOT NULL DEFAULT 0, released_by TEXT, released_at INTEGER);
        """)
        # 2.2: e-mail do usuario (minusculo, unico), usado tambem para entrar com a conta Google
        if "email" not in [r[1] for r in self.db.execute("PRAGMA table_info(users)")]:
            try:
                self.db.execute("ALTER TABLE users ADD COLUMN email TEXT")
            except sqlite3.OperationalError:
                pass  # o agente e o painel sobem juntos: o outro processo ja incluiu a coluna
        self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_email ON users (email) WHERE email IS NOT NULL")
        # 2.9: modo das regras combinadas (antes: ativa = bloquear, inativa = desligada)
        if "mode" not in [r[1] for r in self.db.execute("PRAGMA table_info(http_combos)")]:
            try:
                self.db.execute("ALTER TABLE http_combos ADD COLUMN mode TEXT NOT NULL DEFAULT 'desligada'")
                self.db.execute("UPDATE http_combos SET mode = CASE WHEN enabled = 1 THEN 'bloquear' ELSE 'desligada' END")
            except sqlite3.OperationalError:
                pass  # o outro processo ja migrou
        self._seed_combos()
        # 2.7: site (Host) pedido nas deteccoes de ataques web
        if "host" not in [r[1] for r in self.db.execute("PRAGMA table_info(http_detections)")]:
            try:
                self.db.execute("ALTER TABLE http_detections ADD COLUMN host TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError:
                pass  # o outro processo ja incluiu a coluna
        # 2.4: fontes de log HTTP (arquivo de log no servidor remoto)
        if "path" not in [r[1] for r in self.db.execute("PRAGMA table_info(sources)")]:
            try:
                self.db.execute("ALTER TABLE sources ADD COLUMN path TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError:
                pass  # o outro processo ja incluiu a coluna
        # 2.13: honeypot remoto (sensor): porta que o sensor ouve e de qual sensor veio cada conexao
        if "listen_port" not in [r[1] for r in self.db.execute("PRAGMA table_info(sources)")]:
            try:
                self.db.execute("ALTER TABLE sources ADD COLUMN listen_port INTEGER NOT NULL DEFAULT 8888")
            except sqlite3.OperationalError:
                pass
        if "sensor" not in [r[1] for r in self.db.execute("PRAGMA table_info(honeypot_hits)")]:
            try:
                self.db.execute("ALTER TABLE honeypot_hits ADD COLUMN sensor TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError:
                pass
        self.db.execute("CREATE INDEX IF NOT EXISTS honeypot_hits_sensor ON honeypot_hits (sensor, ts)")
        # 2.13.1: o honeypot remoto e lido sempre pelo usuario criado na instalacao
        self.db.execute("UPDATE sources SET username = ? WHERE kind = 'honeypot' AND username != ?",
                        (SENSOR_USER, SENSOR_USER))

    # -- infraestrutura -------------------------------------------------------------
    def query(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def _tx(self, immediate=False):
        return _Transaction(self, immediate)

    def data_version(self):
        """Muda quando OUTRO processo grava no banco (o agente usa para perceber edicoes do painel)."""
        with self.lock:
            return self.db.execute("PRAGMA data_version").fetchone()[0]

    def get_meta(self, key, default=None):
        rows = self.query("SELECT value FROM meta WHERE key = ?", (key,))
        return rows[0]["value"] if rows else default

    def set_meta(self, key, value):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, str(value)))

    def get_meta_json(self, key, default=None):
        try:
            return json.loads(self.get_meta(key) or "null") or default
        except ValueError:
            return default

    # -- auditoria ------------------------------------------------------------------
    def audit(self, actor, action, target="", details=None, ip=""):
        """Registra uma acao. Nunca levanta excecao: auditoria falhar nao pode derrubar a operacao."""
        try:
            with self.lock:
                self.db.execute("INSERT INTO audit (ts, actor, ip, action, target, details) VALUES (?, ?, ?, ?, ?, ?)",
                                (now(), actor or "?", ip or "", action, str(target or ""),
                                 json.dumps(details, ensure_ascii=False, sort_keys=True) if details else ""))
        except sqlite3.Error:
            pass

    def audit_query(self, actor="", action="", text="", since=None, until=None, limit=200, before_id=None):
        sql, args = "SELECT * FROM audit WHERE 1=1", []
        if actor:
            sql += " AND actor = ?"
            args.append(actor)
        if action:
            sql += " AND action LIKE ?"
            args.append(action + "%")
        if text:
            sql += " AND (target LIKE ? OR details LIKE ? OR ip LIKE ?)"
            args += ["%" + text + "%"] * 3
        if since:
            sql += " AND ts >= ?"
            args.append(int(since))
        if until:
            sql += " AND ts < ?"
            args.append(int(until))
        if before_id:
            sql += " AND id < ?"
            args.append(int(before_id))
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(int(limit))
        rows = self.query(sql, args)
        for r in rows:
            try:
                r["details"] = json.loads(r["details"]) if r["details"] else None
            except ValueError:
                pass
        return rows

    def audit_purge(self, days):
        if days <= 0:
            return 0
        with self.lock:
            return self.db.execute("DELETE FROM audit WHERE ts < ?", (now() - days * 86400,)).rowcount

    # -- configuracoes --------------------------------------------------------------
    def settings(self):
        values = {k: spec[1] for k, spec in SETTINGS.items()}
        for row in self.query("SELECT key, value FROM settings"):
            if row["key"] in SETTINGS:
                try:
                    values[row["key"]] = json.loads(row["value"])
                    if SETTINGS[row["key"]][0] == "ports":  # ate a 2.13 era uma porta so (numero)
                        values[row["key"]] = f2b_honeypot.format_ports(values[row["key"]])
                except ValueError:
                    pass
        return values

    def public_settings(self):
        return {k: (bool(v) if SETTINGS[k][0] == "secret" else v) for k, v in self.settings().items()}

    @staticmethod
    def validate_setting(key, value):
        if key not in SETTINGS:
            raise StoreError("configuracao desconhecida: %s" % key)
        kind, _default, lo, hi, label = SETTINGS[key]
        try:
            if kind == "int":
                value = int(value)
            elif kind == "float":
                value = float(value)
            elif kind == "bool":
                value = value if isinstance(value, bool) else str(value).lower() in ("1", "true", "yes", "sim", "on")
            elif kind == "list":
                items = value if isinstance(value, list) else re.split(r"[,\s]+", str(value or ""))
                value = ",".join(sorted({str(i).strip() for i in items if str(i).strip()}))
                if value and not re.match(r"^[A-Za-z0-9_.,-]+$", value):
                    raise ValueError
            elif kind == "duration":
                value = str(value or "").strip()
                if value and not DURATION_RE.match(value):
                    raise ValueError
            elif kind == "choice":
                value = str(value)
                if value not in lo:
                    raise ValueError
            elif kind == "paths":
                items = value if isinstance(value, list) else [v for v in re.split(r"[,\s]+", str(value or ""))]
                value = sorted({str(i).strip() for i in items if str(i).strip()})
                if len(value) > 50 or not all(LOG_PATH_RE.match(v) and ".." not in v.split("/") for v in value):
                    raise ValueError
            elif kind == "countries":
                try:
                    value = f2b_countries.parse_codes(value)
                except ValueError as e:
                    raise StoreError("%s: %s" % (label, e))
            elif kind == "ports":
                try:
                    value = f2b_honeypot.format_ports(value)
                except ValueError as e:
                    raise StoreError("%s: %s" % (label, e))
            elif kind == "token":
                value = str(value or "").strip()
                if not re.match(r"^[A-Za-z0-9._:-]{1,80}$", value):
                    raise ValueError
            else:
                value = str(value or "").strip()
        except (TypeError, ValueError):
            raise StoreError("valor invalido para %s (%s)" % (key, label))
        if kind in ("int", "float") and not lo <= value <= hi:
            raise StoreError("%s deve estar entre %s e %s" % (key, lo, hi))
        return value

    def update_settings(self, changes, actor, ip=""):
        current = self.settings()
        diff = {}
        for key, value in changes.items():
            if SETTINGS.get(key, ("",))[0] == "secret" and value in (SECRET_MASK, None):
                continue  # campo de segredo nao reenviado: mantem o atual
            value = self.validate_setting(key, value)
            if value != current[key]:
                diff[key] = [mask(key, current[key]), mask(key, value)]
                current[key] = value
        if not diff:
            return {}
        with self._tx() as db:
            for key in diff:
                db.execute("INSERT OR REPLACE INTO settings VALUES (?, ?, ?, ?)",
                           (key, json.dumps(current[key]), now(), actor))
        self.audit(actor, "config.alterada", ", ".join(sorted(diff)), diff, ip)
        return diff

    # -- roteadores -----------------------------------------------------------------
    def routers(self):
        return [dict(r, use_ssl=bool(r["use_ssl"]), enabled=bool(r["enabled"]))
                for r in self.query("SELECT * FROM routers ORDER BY created_at, name")]

    def get_router(self, rid):
        for r in self.routers():
            if r["id"] == rid:
                return r
        raise StoreError("roteador nao encontrado", 404)

    @staticmethod
    def validate_router(data, current=None):
        if not isinstance(data, dict):
            raise StoreError("dados invalidos")

        def text(field, limit):
            value = data.get(field, current.get(field) if current else "")
            value = "" if value is None else str(value).strip()
            if not value:
                raise StoreError("campo obrigatorio: %s" % field)
            if len(value) > limit:
                raise StoreError("campo muito longo: %s" % field)
            return value

        use_ssl = bool(data.get("use_ssl", current["use_ssl"] if current else False))
        host = text("host", 253)
        if not HOST_RE.match(host):
            raise StoreError("host invalido")
        try:
            port = int(data.get("port") or (current["port"] if current else (8729 if use_ssl else 8728)))
            timeout = float(data.get("timeout") or (current["timeout"] if current else 10))
        except (TypeError, ValueError):
            raise StoreError("porta ou timeout invalido")
        if not 1 <= port <= 65535 or not 1 <= timeout <= 60:
            raise StoreError("porta (1-65535) ou timeout (1-60 s) fora do intervalo")
        password = data.get("password") or (current["password"] if current else "")
        if not password:
            raise StoreError("campo obrigatorio: password")
        return dict(id=current["id"] if current else secrets.token_hex(4), name=text("name", 40), host=host,
                    port=port, username=text("username", 64), password=str(password), use_ssl=use_ssl,
                    timeout=timeout, enabled=bool(data.get("enabled", current["enabled"] if current else True)))

    def save_router(self, router, actor, ip="", created=False):
        before = None if created else self.get_router(router["id"])
        with self._tx() as db:
            if created:
                db.execute("INSERT INTO routers (id, name, host, port, username, password, use_ssl, timeout, "
                           "enabled, created_at, created_by, updated_at, updated_by) "
                           "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           (router["id"], router["name"], router["host"], router["port"], router["username"],
                            router["password"], int(router["use_ssl"]), router["timeout"], int(router["enabled"]),
                            now(), actor, now(), actor))
            else:
                db.execute("UPDATE routers SET name=?, host=?, port=?, username=?, password=?, use_ssl=?, timeout=?, "
                           "enabled=?, updated_at=?, updated_by=? WHERE id=?",
                           (router["name"], router["host"], router["port"], router["username"], router["password"],
                            int(router["use_ssl"]), router["timeout"], int(router["enabled"]), now(), actor,
                            router["id"]))
        if created:
            self.audit(actor, "roteador.criado", router["name"],
                       {k: router[k] for k in ("host", "port", "username", "use_ssl", "enabled")}, ip)
        else:
            diff = {k: [before[k], router[k]] for k in ("name", "host", "port", "username", "use_ssl", "timeout",
                                                         "enabled") if before[k] != router[k]}
            if before["password"] != router["password"]:
                diff["password"] = [SECRET_MASK, "(alterada)"]
            self.audit(actor, "roteador.alterado", router["name"], diff, ip)
        return router

    def delete_router(self, rid, actor, ip="", details=None):
        router = self.get_router(rid)
        with self._tx() as db:
            db.execute("DELETE FROM routers WHERE id = ?", (rid,))
            db.execute("DELETE FROM health WHERE key = ?", (rid,))
        self.audit(actor, "roteador.removido", router["name"], dict(details or {}, host=router["host"]), ip)
        return router

    # -- saude de roteadores e fontes (gravada pelo agente, lida pelo painel) ---------
    def health_report(self, key, kind, name, error=None):
        """Registra o resultado de uma tentativa do agente. error None = sucesso."""
        t = now()
        with self._tx() as db:
            row = db.execute("SELECT * FROM health WHERE key = ?", (key,)).fetchone()
            recent = [x for x in json.loads(row["recent"]) if t - x < HEALTH_WINDOW] if row else []
            if error is None:
                # sucesso repetido: grava no maximo a cada 5 min (o agente sincroniza a cada minuto)
                if row and not row["fails"] and row["name"] == name and row["last_ok"] and t - row["last_ok"] < 300:
                    return
                db.execute("INSERT OR REPLACE INTO health (key, kind, name, fails, last_ok, last_fail, last_error, "
                           "recent) VALUES (?, ?, ?, 0, ?, ?, ?, ?)",
                           (key, kind, name, t, row["last_fail"] if row else None,
                            row["last_error"] if row else "", json.dumps(recent)))
            else:
                recent = (recent + [t])[-500:]
                db.execute("INSERT OR REPLACE INTO health (key, kind, name, fails, last_ok, last_fail, last_error, "
                           "recent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                           (key, kind, name, (row["fails"] if row else 0) + 1, row["last_ok"] if row else None, t,
                            str(error)[:300], json.dumps(recent)))

    def health(self):
        """Estado de cada roteador/fonte, com as falhas das ultimas 6 e 24 h."""
        t = now()
        out = []
        for r in self.query("SELECT * FROM health ORDER BY kind, name"):
            recent = json.loads(r.pop("recent") or "[]")
            r["fails_6h"] = sum(1 for x in recent if t - x < 6 * 3600)
            r["fails_24h"] = sum(1 for x in recent if t - x < HEALTH_WINDOW)
            out.append(r)
        return out

    def health_delete(self, key):
        with self._tx() as db:
            db.execute("DELETE FROM health WHERE key = ?", (key,))

    # -- fontes externas de fail2ban (outros servidores, via SSH) ----------------------
    def sources(self):
        out = []
        for r in self.query("SELECT * FROM sources ORDER BY created_at, name"):
            try:  # ate a 2.13 era uma porta so; a coluna guarda a lista "8888,2323"
                ports = f2b_honeypot.format_ports(r["listen_port"])
            except ValueError:
                ports = "8888"
            out.append(dict(r, enabled=bool(r["enabled"]), listen_port=ports))
        return out

    def get_source(self, sid):
        for s in self.sources():
            if s["id"] == sid:
                return s
        raise StoreError("fonte nao encontrada", 404)

    def validate_source(self, data, current=None):
        if not isinstance(data, dict):
            raise StoreError("dados invalidos")

        def field(key, default=""):
            value = data.get(key, current.get(key) if current else default)
            return "" if value is None else str(value).strip()

        name = field("name")
        if not SOURCE_NAME_RE.match(name):
            raise StoreError("nome invalido: use 1 a 30 letras, numeros ou . _ - (aparece como jail@nome)")
        other = [s for s in self.sources() if s["name"].lower() == name.lower() and (not current or s["id"] != current["id"])]
        if other:
            raise StoreError("ja existe uma fonte chamada %s" % name, 409)
        kind = field("kind", "ssh")
        if kind not in SOURCE_KINDS:
            raise StoreError("tipo de fonte invalido")
        host = field("host")
        if not host or host.startswith("-") or not HOST_RE.match(host):
            raise StoreError("host invalido")
        username = field("username", {"http": "f2blog"}.get(kind, "root"))
        if kind == "honeypot":
            username = SENSOR_USER  # a instalacao cria este usuario e grava a chave so nele
        if not SSH_USER_RE.match(username):
            raise StoreError("usuario SSH invalido")
        default_path = {"http": "/var/log/nginx/access.log", "honeypot": "/var/log/f2b-honeypot/hits.jsonl"}
        path = field("path", default_path.get(kind, "")) if kind in default_path else ""
        if kind in default_path and (not LOG_PATH_RE.match(path) or ".." in path.split("/")):
            raise StoreError("arquivo de log invalido (ex.: %s)" % default_path[kind])
        try:
            port = int(field("port", "22") or 22)
            interval = int(field("interval", "300") or 300)
        except ValueError:
            raise StoreError("porta ou intervalo invalido")
        try:
            listen_port = f2b_honeypot.format_ports(field("listen_port", "8888") or "8888") if kind == "honeypot" else "8888"
        except ValueError as e:
            raise StoreError("portas do honeypot: %s" % e)
        if not 1 <= port <= 65535 or not 60 <= interval <= 3600:
            raise StoreError("porta (1-65535) ou intervalo (60-3600 s) fora do intervalo")
        jails = "" if kind != "ssh" else ",".join(sorted({j for j in re.split(r"[,\s]+", field("jails")) if j}))
        if jails and not re.match(r"^[A-Za-z0-9_.,-]+$", jails):
            raise StoreError("jails invalidas")
        enabled = data.get("enabled", current["enabled"] if current else True)
        return dict(id=current["id"] if current else secrets.token_hex(4), name=name, kind=kind, host=host, port=port,
                    username=username, jails=jails, interval=interval, enabled=bool(enabled), path=path,
                    listen_port=listen_port)

    def save_source(self, source, actor, ip="", created=False):
        fields = ("name", "kind", "host", "port", "username", "jails", "interval", "enabled", "path", "listen_port")
        before = None if created else self.get_source(source["id"])
        with self._tx() as db:
            if created:
                db.execute("INSERT INTO sources (id, name, kind, host, port, username, jails, interval, enabled, path, "
                           "listen_port, created_at, created_by, updated_at, updated_by) "
                           "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           (source["id"], source["name"], source["kind"], source["host"], source["port"],
                            source["username"], source["jails"], source["interval"], int(source["enabled"]),
                            source["path"], source["listen_port"], now(), actor, now(), actor))
            else:
                db.execute("UPDATE sources SET name=?, kind=?, host=?, port=?, username=?, jails=?, interval=?, "
                           "enabled=?, path=?, listen_port=?, updated_at=?, updated_by=? WHERE id=?",
                           (source["name"], source["kind"], source["host"], source["port"], source["username"],
                            source["jails"], source["interval"], int(source["enabled"]), source["path"],
                            source["listen_port"], now(), actor, source["id"]))
        if created:
            self.audit(actor, "fonte.criada", source["name"], {k: source[k] for k in fields if k != "name"}, ip)
        else:
            self.audit(actor, "fonte.alterada", source["name"],
                       {k: [before[k], source[k]] for k in fields if before[k] != source[k]}, ip)
        return source

    def delete_source(self, sid, actor, ip=""):
        source = self.get_source(sid)
        with self._tx() as db:
            db.execute("DELETE FROM sources WHERE id = ?", (sid,))
            db.execute("DELETE FROM source_snapshots WHERE source_id = ?", (sid,))
            db.execute("DELETE FROM source_ignores WHERE source_id = ?", (sid,))
            db.execute("DELETE FROM health WHERE key IN (?, ?, ?)", ("fonte:" + sid, "http:" + sid, "sensor:" + sid))
        self.audit(actor, "fonte.removida", source["name"], {"host": source["host"]}, ip)
        return source

    def source_snapshots(self):
        """{source_id: {"fetched_at": ts, "jails": {jail: [ips]}}} - a ultima lista boa de cada fonte."""
        out = {}
        for r in self.query("SELECT * FROM source_snapshots"):
            try:
                out[r["source_id"]] = {"fetched_at": r["fetched_at"], "jails": json.loads(r["data"])}
            except ValueError:
                pass
        return out

    def save_source_snapshot(self, sid, per_jail, fetched_at=None):
        """Guarda a lista da fonte e desfaz os 'ignorar' de IPs que a fonte ja nao manda."""
        present = {ip for ips in per_jail.values() for ip in ips}
        with self._tx() as db:
            db.execute("INSERT OR REPLACE INTO source_snapshots VALUES (?, ?, ?)",
                       (sid, fetched_at or now(), json.dumps(per_jail, sort_keys=True)))
            for row in db.execute("SELECT ip FROM source_ignores WHERE source_id = ?", (sid,)).fetchall():
                if row["ip"] not in present:
                    db.execute("DELETE FROM source_ignores WHERE source_id = ? AND ip = ?", (sid, row["ip"]))

    def source_ignores(self):
        return {(r["source_id"], r["ip"]) for r in self.query("SELECT source_id, ip FROM source_ignores")}

    def source_ignore(self, sid, ip, actor):
        """Desbanido no painel: a fonte continua mandando o IP, mas ele deixa de valer ate ela parar."""
        with self._tx() as db:
            db.execute("INSERT OR REPLACE INTO source_ignores VALUES (?, ?, ?, ?)", (sid, ip, now(), actor))

    # -- blacklist e whitelist ------------------------------------------------------
    def blacklist(self, include_expired=False):
        sql = "SELECT * FROM blacklist"
        if not include_expired:
            sql += " WHERE expires_at IS NULL OR expires_at > %d" % now()
        return self.query(sql + " ORDER BY created_at")

    def whitelist(self):
        return self.query("SELECT * FROM whitelist ORDER BY created_at")

    def list_add(self, table, entry, comment, actor, ip="", expires_at=None):
        assert table in ("blacklist", "whitelist")
        key = str(entry)
        comment = re.sub(r"[\r\n]+", " ", str(comment or "")).strip()[:120]
        with self._tx() as db:
            if db.execute("SELECT 1 FROM %s WHERE entry = ?" % table, (key,)).fetchone():
                raise StoreError("%s ja esta na %s" % (key, table), 409)
            if table == "blacklist":
                db.execute("INSERT INTO blacklist VALUES (?, ?, ?, ?, ?)", (key, comment, now(), actor, expires_at))
            else:
                db.execute("INSERT INTO whitelist VALUES (?, ?, ?, ?)", (key, comment, now(), actor))
        details = {"comentario": comment} if comment else {}
        if expires_at:
            details["expira_em"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(expires_at))
        self.audit(actor, "%s.incluido" % table, key, details or None, ip)

    def blacklist_add_many(self, entries, comment, actor, ip="", expires_at=None, origin=""):
        """Inclui varias entradas numa transacao so (ex.: reincidentes). Pula as que ja existem.
        Retorna as incluidas."""
        comment = re.sub(r"[\r\n]+", " ", str(comment or "")).strip()[:120]
        added = []
        with self._tx() as db:
            for entry in entries:
                key = str(entry)
                if db.execute("SELECT 1 FROM blacklist WHERE entry = ?", (key,)).fetchone():
                    continue
                db.execute("INSERT INTO blacklist VALUES (?, ?, ?, ?, ?)", (key, comment, now(), actor, expires_at))
                added.append(key)
        for key in added:
            details = {"comentario": comment} if comment else {}
            if expires_at:
                details["expira_em"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(expires_at))
            if origin:
                details["origem"] = origin
            self.audit(actor, "blacklist.incluido", key, details or None, ip)
        return added

    def list_remove(self, table, entry, actor, ip="", action=None):
        assert table in ("blacklist", "whitelist")
        key = str(entry)
        with self._tx() as db:
            row = db.execute("SELECT * FROM %s WHERE entry = ?" % table, (key,)).fetchone()
            if row is None:
                raise StoreError("%s nao esta na %s" % (key, table), 404)
            db.execute("DELETE FROM %s WHERE entry = ?" % table, (key,))
        self.audit(actor, action or "%s.removido" % table, key,
                   {"comentario": row["comment"]} if row["comment"] else None, ip)

    def expire_blacklist(self, actor="agente"):
        """Remove as entradas vencidas da blacklist. Retorna as removidas."""
        expired = self.query("SELECT * FROM blacklist WHERE expires_at IS NOT NULL AND expires_at <= ?", (now(),))
        for row in expired:
            try:
                self.list_remove("blacklist", row["entry"], actor, action="blacklist.expirado")
            except StoreError:
                pass
        return expired

    # -- retencao no MikroTik depois do unban do fail2ban ------------------------------
    @staticmethod
    def hold_duration(settings, cycles):
        base = parse_duration(settings.get("router_hold"))
        if not base:
            return 0
        if not settings.get("router_hold_increment"):
            return base
        cap = parse_duration(settings.get("router_hold_max")) or base
        return min(base * (2 ** max(0, cycles - 1)), max(cap, base))

    def hold_unbanned(self, ip, jails, ts, settings):
        """O fail2ban liberou `ip` em `ts`: retem no MikroTik. Retorna a linha da retencao, ou None se
        nao houve retencao (desativada, liberacao pedida no painel ou evento repetido)."""
        if not parse_duration(settings.get("router_hold")):
            return None
        with self._tx() as db:
            row = db.execute("SELECT * FROM holds WHERE ip = ?", (ip,)).fetchone()
            if row is not None and row["skip_until"] and row["skip_until"] >= ts:
                db.execute("UPDATE holds SET skip_until = NULL WHERE ip = ?", (ip,))
                return None  # desbanido no painel: libera tudo, sem retencao
            recent = row is not None and row["last_unban"] and ts - row["last_unban"] <= HOLD_WINDOW
            cycles = (row["cycles"] + 1) if recent else 1
            release = ts + self.hold_duration(settings, cycles)
            if row is not None and not row["ended"] and row["release_at"] and row["release_at"] > release:
                release = row["release_at"]  # nunca encurta uma retencao em andamento
            names = sorted(set(filter(None, (row["jails"].split(",") if row else []) + str(jails or "").split(","))))
            if row is None:
                db.execute("INSERT INTO holds (ip, jails, first_at, last_unban, cycles, release_at, ended) "
                           "VALUES (?, ?, ?, ?, ?, ?, 0)", (ip, ",".join(names), ts, ts, cycles, release))
            else:
                db.execute("UPDATE holds SET jails=?, last_unban=?, cycles=?, release_at=?, ended=0, "
                           "released_by=NULL, released_at=NULL WHERE ip=?",
                           (",".join(names), ts, cycles, release, ip))
        self.audit("agente", "retencao.iniciada", ip,
                   {"jails": ",".join(names), "ate": time.strftime("%Y-%m-%d %H:%M", time.localtime(release)),
                    "reincidencia": cycles})
        return {"ip": ip, "release_at": release, "cycles": cycles, "jails": ",".join(names)}

    def holds_active(self):
        return self.query("SELECT * FROM holds WHERE ended = 0 AND release_at > ? ORDER BY release_at", (now(),))

    def hold_skip(self, ip, seconds=180):
        """O painel vai desbanir `ip`: a proxima liberacao do fail2ban nao gera retencao."""
        with self._tx() as db:  # sem ON CONFLICT: funciona tambem com SQLite antigo (< 3.24)
            if db.execute("SELECT 1 FROM holds WHERE ip = ?", (ip,)).fetchone():
                db.execute("UPDATE holds SET skip_until = ? WHERE ip = ?", (now() + seconds, ip))
            else:
                db.execute("INSERT INTO holds (ip, skip_until) VALUES (?, ?)", (ip, now() + seconds))

    def hold_release(self, ip, actor, ip_addr="", reason=None):
        """Libera agora uma retencao em andamento. Retorna True se havia uma."""
        with self._tx() as db:
            row = db.execute("SELECT * FROM holds WHERE ip = ? AND ended = 0 AND release_at > ?", (ip, now())).fetchone()
            if row is None:
                return False
            db.execute("UPDATE holds SET ended=1, released_by=?, released_at=? WHERE ip=?", (actor, now(), ip))
        self.audit(actor, "retencao.liberada", ip,
                   dict({"previsto": time.strftime("%Y-%m-%d %H:%M", time.localtime(row["release_at"]))},
                        **({"motivo": reason} if reason else {})), ip_addr)
        return True

    def end_active_holds(self, actor, ip_addr="", reason=""):
        """Encerra todas as retencoes em andamento (ex.: retencao desligada). Retorna os IPs."""
        rows = self.query("SELECT ip FROM holds WHERE ended = 0")
        if not rows:
            return []
        for r in rows:
            self.hold_release(r["ip"], actor, ip_addr, reason)
        with self._tx() as db:  # inclui as que ja tinham vencido e ainda nao foram marcadas
            db.execute("UPDATE holds SET ended = 1 WHERE ended = 0")
        return [r["ip"] for r in rows]

    def expire_holds(self, actor="agente"):
        """Marca como encerradas as retencoes vencidas. Retorna as encerradas."""
        rows = self.query("SELECT * FROM holds WHERE ended = 0 AND release_at <= ?", (now(),))
        for r in rows:
            with self._tx() as db:
                db.execute("UPDATE holds SET ended=1, released_by=?, released_at=? WHERE ip=? AND ended=0",
                           (actor, now(), r["ip"]))
            self.audit(actor, "retencao.expirada", r["ip"], {"jails": r["jails"], "reincidencia": r["cycles"]})
        return rows

    def next_hold_release(self):
        rows = self.query("SELECT MIN(release_at) AS t FROM holds WHERE ended = 0 AND release_at > ?", (now(),))
        return rows[0]["t"] if rows else None

    # -- ataques web: deteccoes e bloqueios automaticos (f2b_http.py) -------------------
    def http_detection_add(self, det):
        with self.lock:
            self.db.execute("INSERT INTO http_detections (ts, ip, rule, server, reason, method, path, status, ua, action, "
                            "host) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (det["ts"], det["ip"], det["rule"], det["server"], det.get("reason", ""),
                             det.get("method", ""), det.get("path", ""), det.get("status"), det.get("ua", ""),
                             det.get("action", "alertar"), det.get("host", "")))

    def http_purge(self, days):
        with self.lock:
            self.db.execute("DELETE FROM ai_runs WHERE ts < ?", (now() - days * 86400,))
            self.db.execute("DELETE FROM combo_hits WHERE ts < ?", (now() - days * 86400,))
            self.db.execute("DELETE FROM honeypot_hits WHERE ts < ?", (now() - days * 86400,))
            self.db.execute("DELETE FROM ai_verdicts WHERE ts < ?", (now() - days * 86400,))
            return self.db.execute("DELETE FROM http_detections WHERE ts < ?", (now() - days * 86400,)).rowcount

    @staticmethod
    def http_block_duration(settings, cycles):
        base = parse_duration(settings.get("http_block_time")) or 86400
        if not settings.get("http_block_increment"):
            return base
        cap = parse_duration(settings.get("http_block_max")) or base
        return min(base * (2 ** max(0, cycles - 1)), max(cap, base))

    def http_block(self, ip, rule, server, settings, ts=None):
        """Bloqueia `ip` por ataque web. Retorna a linha do bloqueio novo, ou None se ja estava bloqueado."""
        ts = int(ts or now())
        with self._tx() as db:
            row = db.execute("SELECT * FROM http_blocks WHERE ip = ?", (ip,)).fetchone()
            if row is not None and not row["ended"] and row["release_at"] > ts:
                return None
            recent = row is not None and row["last_at"] and ts - row["last_at"] <= HOLD_WINDOW
            cycles = (row["cycles"] + 1) if recent else 1
            release = ts + self.http_block_duration(settings, cycles)
            db.execute("INSERT OR REPLACE INTO http_blocks (ip, rule, server, created_at, last_at, release_at, cycles, "
                       "ended) VALUES (?, ?, ?, ?, ?, ?, ?, 0)", (ip, rule, server, ts, ts, release, cycles))
        self.audit("agente", "http.bloqueio", ip, {"regra": rule, "servidor": server, "reincidencia": cycles,
                                                   "ate": time.strftime("%Y-%m-%d %H:%M", time.localtime(release))})
        return {"ip": ip, "rule": rule, "server": server, "release_at": release, "cycles": cycles}

    def http_blocks_active(self):
        return self.query("SELECT * FROM http_blocks WHERE ended = 0 AND release_at > ? ORDER BY release_at", (now(),))

    def http_release(self, ip, actor, ip_addr="", reason=""):
        """Libera agora um bloqueio por ataque web. Retorna True se havia um."""
        with self._tx() as db:
            row = db.execute("SELECT * FROM http_blocks WHERE ip = ? AND ended = 0 AND release_at > ?",
                             (ip, now())).fetchone()
            if row is None:
                return False
            db.execute("UPDATE http_blocks SET ended=1, released_by=?, released_at=? WHERE ip=?", (actor, now(), ip))
        self.audit(actor, "http.liberado", ip, dict({"regra": row["rule"]}, **({"motivo": reason} if reason else {})),
                   ip_addr)
        return True

    def expire_http_blocks(self):
        """Encerra os bloqueios vencidos. Retorna os encerrados."""
        rows = self.query("SELECT * FROM http_blocks WHERE ended = 0 AND release_at <= ?", (now(),))
        for r in rows:
            with self._tx() as db:
                db.execute("UPDATE http_blocks SET ended=1, released_by='agente', released_at=? WHERE ip=? AND ended=0",
                           (now(), r["ip"]))
            self.audit("agente", "http.expirado", r["ip"], {"regra": r["rule"], "reincidencia": r["cycles"]})
        return rows

    # -- regras combinadas ---------------------------------------------------------------
    def _seed_combos(self):
        """Primeira vez: cadastra as sugestoes em observacao (apagadas depois, nao voltam)."""
        with self._tx(immediate=True) as db:
            if db.execute("SELECT 1 FROM meta WHERE key = 'combos_seeded'").fetchone():
                return
            for name, all_r, any_r in COMBO_SUGGESTIONS:
                db.execute("INSERT OR IGNORE INTO http_combos (id, name, all_rules, any_rules, window, block, enabled, "
                           "created_at, created_by, updated_at, updated_by, mode) VALUES (?, ?, ?, ?, 3600, '', 1, ?, "
                           "'sugestao', ?, 'sugestao', 'observar')",
                           (secrets.token_hex(4), name, ",".join(all_r), ",".join(any_r), now(), now()))
            db.execute("INSERT INTO meta VALUES ('combos_seeded', ?)", (str(now()),))

    def http_combos(self):
        return [dict(r, enabled=r["mode"] != "desligada", all_rules=[x for x in r["all_rules"].split(",") if x],
                     any_rules=[x for x in r["any_rules"].split(",") if x])
                for r in self.query("SELECT * FROM http_combos ORDER BY created_at, rowid")]

    def get_combo(self, cid):
        for c in self.http_combos():
            if c["id"] == cid:
                return c
        raise StoreError("regra combinada nao encontrada", 404)

    def validate_combo(self, data, current=None):
        if not isinstance(data, dict):
            raise StoreError("dados invalidos")
        name = str(data.get("name", current["name"] if current else "") or "").strip()
        if not COMBO_NAME_RE.match(name):
            raise StoreError("nome invalido: use 1 a 40 letras, numeros ou . _ -")
        if any(c["name"].lower() == name.lower() and (not current or c["id"] != current["id"]) for c in self.http_combos()):
            raise StoreError("ja existe uma regra combinada chamada %s" % name, 409)

        def terms(key):
            value = data.get(key, current[key] if current else [])
            if not isinstance(value, list) or not all(v in COMBO_TERMS for v in value):
                raise StoreError("regra desconhecida em %s" % key)
            return sorted(set(value), key=COMBO_TERMS.index)
        all_r, any_r = terms("all_rules"), terms("any_rules")
        if set(all_r) & set(any_r):
            raise StoreError("uma regra nao pode ser obrigatoria e estar no 'pelo menos uma' ao mesmo tempo")
        if len(all_r) + (1 if any_r else 0) < 2:
            raise StoreError("a combinacao precisa de pelo menos duas condicoes (para uma so, use a acao da propria regra)")
        if not (set(all_r) | set(any_r)) - {"ia"} or (all_r == ["ia"] and not (set(any_r) - {"ia"})):
            raise StoreError("a IA nao pode bloquear sozinha: combine com pelo menos uma regra")
        if any_r == ["ia"] and not all_r:
            raise StoreError("a IA nao pode bloquear sozinha: combine com pelo menos uma regra")
        try:
            window = int(data.get("window", current["window"] if current else 3600))
        except (TypeError, ValueError):
            window = -1
        if window not in COMBO_WINDOWS:
            raise StoreError("janela invalida")
        block = str(data.get("block", current["block"] if current else "") or "").strip()
        if block and (not DURATION_RE.match(block) or not parse_duration(block)):
            raise StoreError("tempo de bloqueio invalido")
        mode = data.get("mode")
        if mode is None and "enabled" in data:  # compatibilidade: ativa = bloquear, inativa = desligada
            mode = "bloquear" if data["enabled"] else "desligada"
        if mode is None:
            mode = current["mode"] if current else "observar"  # regra nova comeca so observando
        if mode not in COMBO_MODES:
            raise StoreError("modo invalido (desligada, observar ou bloquear)")
        return dict(id=current["id"] if current else secrets.token_hex(4), name=name, all_rules=all_r, any_rules=any_r,
                    window=window, block=block, mode=mode, enabled=mode != "desligada")

    def save_combo(self, combo, actor, ip="", created=False):
        before = None if created else self.get_combo(combo["id"])
        row = (combo["name"], ",".join(combo["all_rules"]), ",".join(combo["any_rules"]), combo["window"], combo["block"],
               int(combo["mode"] != "desligada"), combo["mode"], now(), actor)
        with self._tx() as db:
            if created:
                db.execute("INSERT INTO http_combos (name, all_rules, any_rules, window, block, enabled, mode, updated_at, "
                           "updated_by, id, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           row + (combo["id"], now(), actor))
            else:
                db.execute("UPDATE http_combos SET name=?, all_rules=?, any_rules=?, window=?, block=?, enabled=?, mode=?, "
                           "updated_at=?, updated_by=? WHERE id=?", row + (combo["id"],))
        fields = ("name", "all_rules", "any_rules", "window", "block", "mode")
        if created:
            self.audit(actor, "http.combo_criada", combo["name"], {k: combo[k] for k in fields if k != "name"}, ip)
        else:
            self.audit(actor, "http.combo_alterada", combo["name"],
                       {k: [before[k], combo[k]] for k in fields if before[k] != combo[k]}, ip)
        return combo

    def delete_combo(self, cid, actor, ip=""):
        combo = self.get_combo(cid)
        with self._tx() as db:
            db.execute("DELETE FROM http_combos WHERE id = ?", (cid,))
        self.audit(actor, "http.combo_removida", combo["name"], None, ip)
        return combo

    def honeypot_hit_add(self, h):
        with self.lock:
            self.db.execute("INSERT INTO honeypot_hits (ts, ip, port, src_port, protocol, method, path, host, ua, detail, "
                            "bytes, outcome, reason, sensor) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (h.get("ts") or now(), h["ip"], h["port"], h.get("src_port"), h.get("protocol", ""),
                             h.get("method", ""), h.get("path", "")[:300], h.get("host", "")[:255], h.get("ua", "")[:200],
                             h.get("detail", "")[:300], h.get("bytes", 0), h["outcome"], h.get("reason", ""),
                             h.get("sensor", "")))

    def sensor_seen(self, sensor, limit=3000):
        """Chaves (ts, ip, src_port, port) das ultimas conexoes gravadas de um sensor, da mais antiga
        para a mais nova: ao reconectar, o agente rele as ultimas linhas do arquivo e pula as ja lidas."""
        rows = self.query("SELECT ts, ip, src_port, port FROM honeypot_hits WHERE sensor = ? ORDER BY id DESC LIMIT ?",
                          (sensor, limit))
        return [(r["ts"], r["ip"], r["src_port"], r["port"]) for r in reversed(rows)]

    def honeypot_hits(self, since, limit=200, ip=None):
        sql, args = "SELECT * FROM honeypot_hits WHERE ts >= ?", [since]
        if ip:
            sql += " AND ip = ?"
            args.append(ip)
        return self.query(sql + " ORDER BY id DESC LIMIT ?", tuple(args) + (limit,))

    # -- trafego de saida para IPs bloqueados (f2b_egress.py) --------------------------
    def egress_add(self, rows):
        with self._tx() as db:
            db.executemany("INSERT INTO egress_hits (ts, router, chain, src, src_port, dst, dst_port, proto, in_if, "
                           "out_if, reason, hits, last_ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           [(r["ts"], r["router"], r["chain"], r["src"], r["src_port"], r["dst"], r["dst_port"],
                             r["proto"], r["in_if"][:40], r["out_if"][:40], r["reason"][:200], r["hits"],
                             r.get("last_ts") or r["ts"]) for r in rows])

    def egress_hits(self, since, limit=300):
        return self.query("SELECT * FROM egress_hits WHERE ts >= ? ORDER BY ts DESC, id DESC LIMIT ?", (since, limit))

    def egress_totals(self, since):
        return self.query("SELECT COALESCE(SUM(hits), 0) AS n, COUNT(DISTINCT src) AS srcs, COUNT(DISTINCT dst) AS dsts, "
                          "MAX(COALESCE(last_ts, ts)) AS last FROM egress_hits WHERE ts >= ?", (since,))[0]

    def egress_purge(self, days):
        with self.lock:
            return self.db.execute("DELETE FROM egress_hits WHERE ts < ?", (now() - days * 86400,)).rowcount

    def combo_hit_add(self, hit):
        """Registro das atuacoes: bloqueado, observado (teria bloqueado) ou protegido."""
        with self.lock:
            self.db.execute("INSERT INTO combo_hits (ts, ip, combo_id, combo_name, outcome, reason, rules, server, host) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (hit.get("ts") or now(), hit["ip"], hit["combo_id"], hit["combo_name"], hit["outcome"],
                             hit.get("reason", ""), ",".join(hit.get("rules", [])), hit.get("server", ""),
                             hit.get("host", "")))

    def combo_hit_recent(self, ip, combo_id, since):
        """Ja ha registro desta regra para este IP na janela? (evita repetir a cada deteccao)"""
        return bool(self.query("SELECT 1 FROM combo_hits WHERE ip = ? AND combo_id = ? AND ts >= ? LIMIT 1",
                               (ip, combo_id, since)))

    def combo_hits(self, since, limit=200):
        rows = self.query("SELECT * FROM combo_hits WHERE ts >= ? ORDER BY id DESC LIMIT ?", (since, limit))
        for r in rows:
            r["rules"] = [x for x in r["rules"].split(",") if x]
        return rows

    @staticmethod
    def combo_matches(combo, present):
        """`present`: regras vistas para o IP dentro da janela (inclui 'ia')."""
        return set(combo["all_rules"]) <= present and (not combo["any_rules"] or bool(set(combo["any_rules"]) & present))

    def ip_terms(self, ip, since):
        """[(ts, regra)] do IP desde `since`: deteccoes e vereditos 'malicioso' confiantes da IA (termo 'ia')."""
        rows = [(r["ts"], r["rule"]) for r in self.query("SELECT ts, rule FROM http_detections WHERE ip = ? AND ts >= ?",
                                                         (ip, since))]
        rows += [(r["ts"], "ia") for r in self.query(
            "SELECT ts FROM ai_verdicts WHERE ip = ? AND ts >= ? AND verdict = 'malicioso' AND confidence >= ?",
            (ip, since, COMBO_IA_CONFIDENCE))]
        return rows

    # -- triagem por IA ---------------------------------------------------------------
    def ai_add(self, rows, model):
        """Grava os vereditos de uma rodada. rows: [{ip, server, verdict, confidence, reason, sample, requests}]"""
        with self._tx() as db:
            for r in rows:
                db.execute("INSERT INTO ai_verdicts (ts, ip, server, verdict, confidence, reason, sample, requests, model) "
                           "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           (now(), r["ip"], r.get("server", ""), r["verdict"], r["confidence"], r.get("reason", ""),
                            json.dumps(r.get("sample", []), ensure_ascii=False), r.get("requests", 0), model))

    def ai_run_add(self, run):
        """Registro da IA: uma linha por rodada (agendada, manual ou teste), com sucesso ou erro."""
        with self.lock:
            cur = self.db.execute(
                "INSERT INTO ai_runs (ts, trigger, model, ok, sent, results, malicious, suspicious, risk, summary, "
                "error, duration_ms, cost, raw, ips) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (run.get("ts") or now(), run["trigger"], run.get("model", ""), int(bool(run.get("ok"))),
                 run.get("sent", 0), run.get("results", 0), run.get("malicious", 0), run.get("suspicious", 0),
                 run.get("risk", ""), str(run.get("summary", ""))[:800], str(run.get("error", ""))[:500],
                 run.get("duration_ms"), run.get("cost"), str(run.get("raw", ""))[:4000],
                 json.dumps(run.get("ips", []))))
            return cur.lastrowid

    def ai_runs(self, since, limit=100):
        rows = self.query("SELECT * FROM ai_runs WHERE ts >= ? ORDER BY id DESC LIMIT ?", (since, limit))
        for r in rows:
            r["ok"] = bool(r["ok"])
            try:
                r["ips"] = json.loads(r["ips"])
            except ValueError:
                r["ips"] = []
        return rows

    def ai_verdicts(self, since, limit=200):
        rows = self.query("SELECT * FROM ai_verdicts WHERE ts >= ? ORDER BY id DESC LIMIT ?", (since, limit))
        for r in rows:
            try:
                r["sample"] = json.loads(r["sample"])
            except ValueError:
                r["sample"] = []
        return rows

    def ai_recent_ips(self, since):
        return {r["ip"] for r in self.query("SELECT DISTINCT ip FROM ai_verdicts WHERE ts >= ?", (since,))}

    def ai_decide(self, vid, status, actor, ip=""):
        """Operador decide uma sugestao: 'bloqueado' ou 'descartado'. Retorna a linha."""
        with self._tx() as db:
            row = db.execute("SELECT * FROM ai_verdicts WHERE id = ?", (vid,)).fetchone()
            if row is None:
                raise StoreError("sugestao nao encontrada", 404)
            if row["status"] != "sugestao":
                raise StoreError("esta sugestao ja foi decidida (%s)" % row["status"], 409)
            db.execute("UPDATE ai_verdicts SET status=?, decided_by=?, decided_at=? WHERE id=?",
                       (status, actor, now(), vid))
        self.audit(actor, "ia." + status, row["ip"], {"veredito": row["verdict"], "confianca": row["confidence"]}, ip)
        return dict(row)

    # -- usuarios -------------------------------------------------------------------
    def users(self):
        return self.query("SELECT username, name, email, role, enabled, created_at, created_by, updated_at, "
                          "updated_by, last_login, CASE WHEN password_hash = ? THEN 'google' ELSE 'senha' END "
                          "AS access FROM users ORDER BY username", (GOOGLE_ONLY,))

    def get_user(self, username):
        rows = self.query("SELECT * FROM users WHERE username = ?", (username,))
        return rows[0] if rows else None

    def get_user_by_login(self, login):
        """Usuario pelo nome de usuario ou pelo e-mail cadastrado (o nome de usuario tem preferencia)."""
        login = str(login or "").strip()
        rows = self.query("SELECT * FROM users WHERE username = ? OR email = ? "
                          "ORDER BY username = ? COLLATE NOCASE DESC LIMIT 1", (login, login.lower(), login))
        return rows[0] if rows else None

    def get_user_by_email(self, email):
        rows = self.query("SELECT * FROM users WHERE email = ?", (str(email or "").strip().lower(),))
        return rows[0] if rows else None

    @staticmethod
    def is_google_only(user):
        return user is not None and user["password_hash"] == GOOGLE_ONLY

    def _validate_email(self, email, current=None):
        """E-mail opcional (em minusculas); nao pode repetir entre usuarios."""
        email = str(email or "").strip().lower() or None
        if email is None:
            return None
        if len(email) > 254 or not EMAIL_RE.match(email):
            raise StoreError("e-mail invalido")
        owner = self.get_user_by_email(email)
        if owner is not None and (current is None or owner["username"].lower() != current.lower()):
            raise StoreError("o e-mail %s ja esta cadastrado para o usuario %s" % (email, owner["username"]), 409)
        return email

    def _admins(self, exclude=None):
        return [u for u in self.query("SELECT username FROM users WHERE role = 'admin' AND enabled = 1")
                if u["username"].lower() != (exclude or "").lower()]

    @staticmethod
    def validate_password(password):
        if not isinstance(password, str) or len(password) < MIN_PASSWORD:
            raise StoreError("a senha precisa ter pelo menos %d caracteres" % MIN_PASSWORD)
        return password

    def create_user(self, data, actor, ip=""):
        """Forma de acesso (`access`): 'senha' (usuario e senha) ou 'google' (entra com a conta Google do
        e-mail, sem senha no painel; o proprio e-mail vira o nome de usuario)."""
        access = data.get("access") or "senha"
        if access not in ACCESS:
            raise StoreError("forma de acesso invalida")
        email = self._validate_email(data.get("email"))
        if access == "google":
            if not email:
                raise StoreError("informe o e-mail da conta Google (ex.: maria@gmail.com)")
            username = email
        else:
            username = str(data.get("username") or "").strip()
        if not USERNAME_RE.match(username):
            raise StoreError("usuario invalido: use 2 a 120 letras, numeros ou . _ @ + -")
        role = data.get("role") or "leitura"
        if role not in ROLES:
            raise StoreError("papel invalido")
        password_hash = GOOGLE_ONLY if access == "google" else hash_password(self.validate_password(data.get("password")))
        name = str(data.get("name") or "").strip()[:80]
        enabled = bool(data.get("enabled", True))
        with self._tx() as db:
            if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
                raise StoreError("o usuario %s ja existe" % username, 409)
            db.execute("INSERT INTO users (username, name, email, role, password_hash, enabled, created_at, created_by, "
                       "updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (username, name, email, role, password_hash, int(enabled), now(), actor, now(), actor))
        self.audit(actor, "usuario.criado", username, {"nome": name, "email": email, "papel": role, "ativo": enabled,
                                                      "acesso": access}, ip)
        return username

    def update_user(self, username, data, actor, ip=""):
        user = self.get_user(username)
        if user is None:
            raise StoreError("usuario nao encontrado", 404)
        role = data.get("role", user["role"])
        if role not in ROLES:
            raise StoreError("papel invalido")
        enabled = bool(data.get("enabled", user["enabled"]))
        name = str(data.get("name", user["name"]) or "").strip()[:80]
        email = self._validate_email(data.get("email", user["email"]), current=user["username"])
        old_access = "google" if self.is_google_only(user) else "senha"
        access = data.get("access") or old_access
        if access not in ACCESS:
            raise StoreError("forma de acesso invalida")
        if access == "google" and not email:
            raise StoreError("para entrar com o Google, informe o e-mail da conta Google")
        if access == "senha" and old_access == "google" and not data.get("password"):
            raise StoreError("para entrar com usuario e senha, defina uma senha")
        if user["role"] == "admin" and user["enabled"] and (role != "admin" or not enabled) \
                and not self._admins(exclude=user["username"]):
            raise StoreError("nao e possivel: este e o ultimo administrador ativo", 409)
        diff = {}
        if role != user["role"]:
            diff["papel"] = [user["role"], role]
        if enabled != bool(user["enabled"]):
            diff["ativo"] = [bool(user["enabled"]), enabled]
        if name != user["name"]:
            diff["nome"] = [user["name"], name]
        if email != user["email"]:
            diff["email"] = [user["email"], email]
        if access != old_access:
            diff["acesso"] = [old_access, access]
        new_hash = user["password_hash"]
        if access == "google":
            new_hash = GOOGLE_ONLY
        elif data.get("password"):
            new_hash = hash_password(self.validate_password(data["password"]))
            if old_access == "senha":
                diff["senha"] = "redefinida"
        if not diff:
            return {}
        with self._tx() as db:
            db.execute("UPDATE users SET name=?, email=?, role=?, enabled=?, password_hash=?, updated_at=?, "
                       "updated_by=? WHERE username=?",
                       (name, email, role, int(enabled), new_hash, now(), actor, user["username"]))
        self.audit(actor, "usuario.alterado", user["username"], diff, ip)
        return diff

    def delete_user(self, username, actor, ip=""):
        user = self.get_user(username)
        if user is None:
            raise StoreError("usuario nao encontrado", 404)
        if user["username"].lower() == (actor or "").lower():
            raise StoreError("voce nao pode excluir o proprio usuario", 409)
        if user["role"] == "admin" and user["enabled"] and not self._admins(exclude=user["username"]):
            raise StoreError("nao e possivel: este e o ultimo administrador ativo", 409)
        with self._tx() as db:
            db.execute("DELETE FROM users WHERE username = ?", (user["username"],))
        self.audit(actor, "usuario.removido", user["username"], {"papel": user["role"]}, ip)

    def change_own_password(self, username, current, new, ip=""):
        user = self.get_user(username)
        if self.is_google_only(user):
            raise StoreError("voce entra com a conta Google %s: nao ha senha no painel. A senha e a da "
                             "conta Google, trocada no proprio Google." % user["email"], 409)
        if user is None or not check_password(current or "", user["password_hash"]):
            self.audit(username, "senha.falha", username, {"motivo": "senha atual incorreta"}, ip)
            raise StoreError("senha atual incorreta", 403)
        self.validate_password(new)
        with self._tx() as db:
            db.execute("UPDATE users SET password_hash=?, updated_at=?, updated_by=? WHERE username=?",
                       (hash_password(new), now(), username, user["username"]))
        self.audit(username, "senha.alterada", username, None, ip)

    def authenticate(self, username, password):
        """Retorna o usuario (dict) ou None. Aceita o nome de usuario ou o e-mail cadastrado.
        Nao audita: quem chama sabe o IP e o contexto."""
        user = self.get_user_by_login(username)
        if user is None or self.is_google_only(user):
            check_password(password or "", hash_password("x"))  # tempo parecido com usuario existente
            return None
        if not user["enabled"] or not check_password(password or "", user["password_hash"]):
            return None
        self.touch_login(user["username"])
        return user

    def touch_login(self, username):
        with self.lock:
            self.db.execute("UPDATE users SET last_login = ? WHERE username = ?", (now(), username))

    def reset_password(self, username, password, actor="terminal"):
        """Recuperacao pelo terminal: redefine (ou cria como admin) e reativa o usuario."""
        self.validate_password(password)
        user = self.get_user(username)
        with self._tx() as db:
            if user is None:
                db.execute("INSERT INTO users (username, name, role, password_hash, enabled, created_at, created_by, "
                           "updated_at, updated_by) VALUES (?, '', 'admin', ?, 1, ?, ?, ?, ?)",
                           (username, hash_password(password), now(), actor, now(), actor))
            else:
                db.execute("UPDATE users SET password_hash=?, enabled=1, updated_at=?, updated_by=? WHERE username=?",
                           (hash_password(password), now(), actor, user["username"]))
        self.audit(actor, "usuario.senha_redefinida" if user else "usuario.criado", username,
                   {"via": "terminal", "papel": user["role"] if user else "admin"})

    # -- migracao da configuracao antiga ---------------------------------------------
    def migrate(self, legacy):
        """Importa a configuracao antiga uma unica vez. legacy: dict montado pelo agente a partir dos arquivos."""
        with self._tx(immediate=True) as db:
            if db.execute("SELECT 1 FROM meta WHERE key = 'migrated'").fetchone():
                return None
            summary = {}
            for key, value in legacy.get("settings", {}).items():
                try:
                    value = self.validate_setting(key, value)
                except StoreError:
                    continue
                db.execute("INSERT OR REPLACE INTO settings VALUES (?, ?, ?, ?)",
                           (key, json.dumps(value), now(), "migracao"))
            routers = legacy.get("routers", [])
            for r in routers:
                db.execute("INSERT OR IGNORE INTO routers (id, name, host, port, username, password, use_ssl, timeout, "
                           "enabled, created_at, created_by, updated_at, updated_by) "
                           "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'migracao', ?, 'migracao')",
                           (r["id"], r["name"], r["host"], r["port"], r["username"], r["password"],
                            int(r["use_ssl"]), r["timeout"], int(r["enabled"]), now(), now()))
            for table in ("blacklist", "whitelist"):
                for entry, comment in legacy.get(table, []):
                    if table == "blacklist":
                        db.execute("INSERT OR IGNORE INTO blacklist VALUES (?, ?, ?, 'migracao', NULL)",
                                   (entry, comment, now()))
                    else:
                        db.execute("INSERT OR IGNORE INTO whitelist VALUES (?, ?, ?, 'migracao')",
                                   (entry, comment, now()))
            admin_password = legacy.get("admin_password") or ""
            generated = None
            if not db.execute("SELECT 1 FROM users").fetchone():
                if len(admin_password) < MIN_PASSWORD:
                    generated = admin_password = secrets.token_urlsafe(12)
                db.execute("INSERT INTO users (username, name, role, password_hash, enabled, created_at, created_by, "
                           "updated_at, updated_by) VALUES ('admin', 'Administrador', 'admin', ?, 1, ?, 'migracao', "
                           "?, 'migracao')", (hash_password(admin_password), now(), now()))
            db.execute("INSERT INTO meta VALUES ('migrated', ?)", (str(now()),))
            summary = {"roteadores": len(routers), "blacklist": len(legacy.get("blacklist", [])),
                       "whitelist": len(legacy.get("whitelist", [])),
                       "configuracoes": sorted(legacy.get("settings", {}))}
        self.audit("sistema", "sistema.migracao", "config.ini/routers.json/blacklist.txt", summary)
        return {"summary": summary, "generated_admin_password": generated}


class _Transaction:
    def __init__(self, store, immediate=False):
        self.store = store
        self.immediate = immediate

    def __enter__(self):
        self.store.lock.acquire()
        self.store.db.execute("BEGIN IMMEDIATE" if self.immediate else "BEGIN")
        return self.store.db

    def __exit__(self, exc_type, exc, tb):
        try:
            self.store.db.execute("ROLLBACK" if exc_type else "COMMIT")
        finally:
            self.store.lock.release()
        return False
