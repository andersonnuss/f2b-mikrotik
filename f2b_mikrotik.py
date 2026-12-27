#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
f2b-mikrotik - replica os bloqueios do fail2ban para um roteador MikroTik (bloqueio na borda).

Funcionamento
  * Acompanha o log do fail2ban (Ban / Unban / Restore Ban) para reagir em poucos segundos.
  * A cada `sync_interval` segundos faz uma reconciliacao completa:
        IPs banidos no fail2ban (fail2ban-client)  x  address-list no MikroTik
    adicionando o que falta e removendo o que foi liberado. Assim nada se perde se o
    roteador estiver fora do ar, se o agente for reiniciado ou se o log rotacionar.
  * So mexe nas entradas da address-list cujo comentario comeca com `comment_prefix`;
    entradas manuais na mesma lista sao preservadas.
  * Se o fail2ban nao responder, nada e removido do roteador (fail-safe).
  * Blacklist: arquivo texto com um IP ou rede por linha, bloqueados independentemente do
    fail2ban. O arquivo e relido sozinho quando alterado; apagar a linha libera no roteador.
  * Varios roteadores, cadastrados no painel (f2b_web.py). Todos recebem os mesmos bloqueios;
    a falha de um nao atrapalha os outros.
  * Fontes externas: outros servidores com fail2ban, lidos por SSH (f2b_sources.py). Se uma
    fonte nao responder, vale a ultima lista boa dela.
  * Ataques web: analisa os logs de acesso do nginx, locais ou remotos por SSH (f2b_http.py), e
    alerta ou bloqueia por um tempo os IPs com atividade maliciosa, conforme a regra.

Fala com o roteador pela API do RouterOS (porta 8728, ou 8729 com SSL), implementada
aqui mesmo: nenhuma dependencia externa, apenas Python 3.6+.

Modos
  (padrao)   daemon - fica rodando (use com o systemd)
  --once     uma sincronizacao e sai (para usar no cron)
  --test     testa fail2ban e roteador e mostra o que seria feito, sem alterar nada
  --flush    remove do roteador todas as entradas criadas pelo agente
"""

import argparse
import ast
import binascii
import collections
import configparser
import glob
import gzip
import hashlib
import ipaddress
import json
import logging
import logging.handlers
import os
import re
import shlex
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time

import f2b_ai
import f2b_countries
import f2b_egress
import f2b_geo
import f2b_honeypot
import f2b_http
import f2b_sensor
import f2b_sources
import f2b_store

__version__ = "2.16"
COUNTRY_CHECK = 300  # confere regras e quantidade de entradas do bloqueio de paises
COUNTRY_RETRY = 60  # depois de uma falha
COUNTRY_FULL = 86400  # compara entrada por entrada e renova a validade
EGRESS_POLL = 15  # leitura do log dos MikroTiks (trafego de saida para IPs bloqueados)
EGRESS_RULES_EVERY = 300  # confere as regras de log nos roteadores
SENSOR_SEEN = 3000  # conexoes lembradas por sensor (o tail rele no maximo 1000 ao reconectar)

log = logging.getLogger("f2b-mikrotik")


# --------------------------------------------------------------------------- #
# Cliente minimo da API do RouterOS
# --------------------------------------------------------------------------- #
class RouterOSError(Exception):
    """Falha de conexao/protocolo com o roteador."""


class RouterOSTrap(RouterOSError):
    """Erro retornado pelo roteador para um comando (!trap). A conexao continua valida."""


class RouterOSApi:
    def __init__(self, host, port, username, password, use_ssl=False, timeout=10.0):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.use_ssl = use_ssl
        self.timeout = timeout
        self.sock = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *exc):
        self.close()

    def connect(self):
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        if self.use_ssl:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                # aceita tambem o api-ssl sem certificado (ADH) do RouterOS
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            sock = ctx.wrap_socket(sock, server_hostname=self.host)
        self.sock = sock
        try:
            self._login()
        except Exception:
            self.close()
            raise

    def close(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _login(self):
        try:
            _, done = self.talk(["/login", "=name=" + self.username, "=password=" + self.password])
            if "ret" in done:
                # RouterOS anterior a 6.43: desafio MD5
                challenge = binascii.unhexlify(done["ret"])
                digest = hashlib.md5(b"\x00" + self.password.encode() + challenge).hexdigest()
                self.talk(["/login", "=name=" + self.username, "=response=00" + digest])
        except RouterOSTrap as e:
            raise RouterOSError("falha no login no MikroTik: %s" % e)

    # -- codificacao de palavras ------------------------------------------------
    @staticmethod
    def _encode_len(n):
        if n < 0x80:
            return bytes([n])
        if n < 0x4000:
            return (n | 0x8000).to_bytes(2, "big")
        if n < 0x200000:
            return (n | 0xC00000).to_bytes(3, "big")
        if n < 0x10000000:
            return (n | 0xE0000000).to_bytes(4, "big")
        return b"\xF0" + n.to_bytes(4, "big")

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise RouterOSError("conexao fechada pelo roteador")
            buf += chunk
        return buf

    def _read_len(self):
        b = self._recv_exact(1)[0]
        if b < 0x80:
            return b
        if b < 0xC0:
            return ((b & 0x3F) << 8) | self._recv_exact(1)[0]
        if b < 0xE0:
            return ((b & 0x1F) << 16) | int.from_bytes(self._recv_exact(2), "big")
        if b < 0xF0:
            return ((b & 0x0F) << 24) | int.from_bytes(self._recv_exact(3), "big")
        return int.from_bytes(self._recv_exact(4), "big")

    def _write_sentence(self, words):
        data = b""
        for w in words:
            raw = w.encode("utf-8")
            data += self._encode_len(len(raw)) + raw
        self.sock.sendall(data + b"\x00")

    def _read_sentence(self):
        words = []
        while True:
            n = self._read_len()
            if n == 0:
                return words
            words.append(self._recv_exact(n).decode("utf-8", "replace"))

    def talk(self, words):
        """Envia um comando. Retorna (lista de respostas !re, atributos do !done)."""
        if self.sock is None:
            raise RouterOSError("nao conectado")
        self._write_sentence(words)
        replies, trap = [], None
        while True:
            sentence = self._read_sentence()
            if not sentence:
                continue
            kind, attrs = sentence[0], {}
            for w in sentence[1:]:
                if w.startswith("="):
                    key, _, value = w[1:].partition("=")
                    attrs[key] = value
            if kind == "!re":
                replies.append(attrs)
            elif kind == "!trap":
                trap = attrs.get("message", str(attrs))
            elif kind == "!fatal":
                self.close()
                raise RouterOSError("erro fatal do roteador: %s" % " ".join(sentence[1:]))
            elif kind == "!done":
                if trap is not None:
                    raise RouterOSTrap(trap)
                return replies, attrs

    def talk_many(self, commands):
        """Envia varios comandos de uma vez e le as respostas. Retorna [None ou texto do erro] por comando.

        Com milhares de entradas, esperar a resposta de cada uma levaria minutos em roteador remoto."""
        if self.sock is None:
            raise RouterOSError("nao conectado")
        data = b""
        for n, words in enumerate(commands):
            for w in list(words) + [".tag=%d" % n]:
                raw = w.encode("utf-8")
                data += self._encode_len(len(raw)) + raw
            data += b"\x00"
        self.sock.sendall(data)
        errors, pending = [None] * len(commands), len(commands)
        while pending:
            sentence = self._read_sentence()
            if not sentence:
                continue
            kind = sentence[0]
            if kind == "!fatal":
                self.close()
                raise RouterOSError("erro fatal do roteador: %s" % " ".join(sentence[1:]))
            tag = next((w[5:] for w in sentence[1:] if w.startswith(".tag=")), "")
            if not tag.isdigit() or int(tag) >= len(commands):
                continue
            if kind == "!trap":
                errors[int(tag)] = next((w[9:] for w in sentence[1:] if w.startswith("=message=")), "erro")
            elif kind == "!done":
                pending -= 1
        return errors


# --------------------------------------------------------------------------- #
# fail2ban
# --------------------------------------------------------------------------- #
class Fail2banError(Exception):
    pass


class Fail2ban:
    def __init__(self, client, jails, timeout=30):
        self.cmd = shlex.split(client)
        self.jails = set(jails)  # vazio = todas
        self.timeout = timeout

    def _run(self, *args):
        try:
            p = subprocess.run(self.cmd + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               universal_newlines=True, timeout=self.timeout)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise Fail2banError("falha ao executar fail2ban-client: %s" % e)
        if p.returncode != 0:
            msg = (p.stderr.strip() or p.stdout.strip()).splitlines()
            raise Fail2banError("fail2ban-client %s retornou %d: %s"
                                % (" ".join(args), p.returncode, msg[-1] if msg else ""))
        return p.stdout

    def _per_jail(self):
        # fail2ban >= 0.11.2: "fail2ban-client banned" -> [{'sshd': ['1.2.3.4']}, {'nginx': []}]
        try:
            data = ast.literal_eval(self._run("banned").strip())
            per_jail = {}
            for item in data:
                per_jail.update(item)
            return per_jail
        except (Fail2banError, ValueError, SyntaxError, TypeError, AttributeError):
            pass
        # versoes antigas: status de cada jail
        out = self._run("status")
        m = re.search(r"Jail list:[ \t]*(.*)", out)
        jails = [j.strip() for j in m.group(1).split(",") if j.strip()] if m else []
        per_jail = {}
        for jail in jails:
            if self.jails and jail not in self.jails:
                continue
            m = re.search(r"Banned IP list:[ \t]*(.*)", self._run("status", jail))
            per_jail[jail] = m.group(1).split() if m else []
        return per_jail

    def per_jail(self):
        """{jail: [ips]} de todas as jails, como o fail2ban informa."""
        return self._per_jail()

    def unban(self, ip, jail):
        """Libera um IP de uma jail (funciona em todas as versoes do fail2ban)."""
        self._run("set", jail, "unbanip", ip)

    def banned(self, per_jail=None):
        """Retorna {ip: set(jails)} com tudo que esta banido agora (nas jails configuradas)."""
        result = {}
        for jail, ips in (self._per_jail() if per_jail is None else per_jail).items():
            if self.jails and jail not in self.jails:
                continue
            for ip in ips:
                result.setdefault(str(ip), set()).add(jail)
        return result


EVENT_RE = re.compile(r"fail2ban\.actions.*?\[(?P<jail>[^\]]+)\]\s+"
                      r"(?P<action>Restore Ban|Ban|Unban)\s+(?P<ip>[0-9A-Fa-f:.]+)")
LINE_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")
EVENT_KINDS = {"Ban": "ban", "Unban": "unban", "Restore Ban": "restore"}


def parse_event_line(line):
    """Linha do fail2ban.log -> (ts, tipo, jail, ip) ou None. Sem data na linha, usa a hora atual."""
    m = EVENT_RE.search(line)
    if not m:
        return None
    ts = None
    t = LINE_TS_RE.match(line)
    if t:
        try:
            ts = int(time.mktime(time.strptime(t.group(1), "%Y-%m-%d %H:%M:%S")))
        except (ValueError, OverflowError):
            ts = None
    return (ts or int(time.time()), EVENT_KINDS[m.group("action")], m.group("jail"), m.group("ip"))


class EventStore:
    """Historico de bloqueios/desbloqueios (SQLite), para contagens e estatisticas.

    tipos: ban / unban / restore (fail2ban) e bl-add / bl-del (blacklist)."""

    BLOCK_KINDS = ("ban", "bl-add")
    UNBLOCK_KINDS = ("unban", "bl-del")

    def __init__(self, path):
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        self.path = path
        self.db = sqlite3.connect(path, timeout=10, isolation_level=None, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS events (ts INTEGER NOT NULL, kind TEXT NOT NULL, "
                        "ip TEXT NOT NULL, jail TEXT NOT NULL, source TEXT NOT NULL)")
        self.db.execute("CREATE INDEX IF NOT EXISTS events_ts ON events (ts)")
        self.db.execute("CREATE INDEX IF NOT EXISTS events_ip ON events (ip, kind)")
        self.lock = threading.Lock()

    def add_many(self, rows):
        """rows: [(ts, tipo, ip, jail, origem)]"""
        if rows:
            with self.lock:
                # uma transacao so: em autocommit cada linha seria um commit (lento e visivel pela metade)
                self.db.execute("BEGIN")
                try:
                    self.db.executemany("INSERT INTO events VALUES (?, ?, ?, ?, ?)", rows)
                    self.db.execute("COMMIT")
                except sqlite3.Error:
                    self.db.execute("ROLLBACK")
                    raise

    def is_empty(self):
        with self.lock:
            return self.db.execute("SELECT 1 FROM events LIMIT 1").fetchone() is None

    def purge(self, days):
        with self.lock:
            return self.db.execute("DELETE FROM events WHERE ts < ?", (int(time.time()) - days * 86400,)).rowcount

    def query(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()


def import_fail2ban_history(store, logfile):
    """Primeira execucao: importa os eventos que ainda estao no fail2ban.log e nos logs rotacionados."""
    paths = sorted(glob.glob(logfile + ".*"), reverse=True) + [logfile]
    rows = []
    for path in paths:
        opener = gzip.open if path.endswith(".gz") else open
        try:
            with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    ev = parse_event_line(line)
                    if ev:
                        ts, kind, jail, ip = ev
                        key = normalize_ip(ip)
                        rows.append((ts, kind, str(key) if key is not None else ip, jail, "fail2ban"))
        except OSError as e:
            log.warning("historico: nao foi possivel ler %s: %s", path, e)
    store.add_many(rows)
    return len(rows)


class LogWatcher:
    """Acompanha o log do fail2ban (como tail -F), sobrevivendo a rotacao/truncamento."""

    def __init__(self, path, parse=None, label="do fail2ban"):
        self.path = path
        self.parse = parse or parse_event_line
        self.label = label
        self.fh = None
        self.ino = None
        self.partial = ""
        self.opened_once = False
        self.warned = False
        self._open()

    def _open(self):
        try:
            fh = open(self.path, "r", encoding="utf-8", errors="replace")
        except OSError as e:
            if not self.warned:
                log.warning("nao foi possivel abrir o log %s (%s)%s", self.label, e,
                            "; seguindo apenas com a sincronizacao periodica" if self.parse is parse_event_line else "")
                self.warned = True
            return False
        if not self.opened_once:
            fh.seek(0, os.SEEK_END)  # na partida, so interessa o que vier daqui pra frente
        self.fh, self.ino = fh, os.fstat(fh.fileno()).st_ino
        self.opened_once = True
        self.warned = False
        return True

    def _read(self):
        data = self.fh.read()
        if not data:
            return []
        parts = (self.partial + data).split("\n")
        self.partial = parts.pop()
        return parts

    def poll(self):
        if self.fh is None and not self._open():
            return []
        lines = self._read()
        try:
            st = os.stat(self.path)
        except OSError:
            st = None
        if st is None or st.st_ino != self.ino:
            log.debug("log %s rotacionado, reabrindo", self.label)
            self.fh.close()
            self.fh, self.partial = None, ""
            if st is not None and self._open():
                lines += self._read()
        elif st.st_size < self.fh.tell():
            log.debug("log %s truncado, relendo do inicio", self.label)
            self.fh.seek(0)
            self.partial = ""
            lines += self._read()
        return [ev for ev in map(self.parse, lines) if ev]


# --------------------------------------------------------------------------- #
# Agente
# --------------------------------------------------------------------------- #
LIST_PATHS = {4: "/ip/firewall/address-list", 6: "/ipv6/firewall/address-list"}
BLACKLIST_TAG = "blacklist"
HOLD_TAG = "retencao"


class BlacklistError(Exception):
    pass


def is_network(entry):
    return isinstance(entry, (ipaddress.IPv4Network, ipaddress.IPv6Network))


def normalize_ip(text):
    """'1.2.3.4', '1.2.3.4/32', '2001:db8::1/128' -> endereco; prefixos -> rede; invalido -> None."""
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None
    return net.network_address if net.num_addresses == 1 else net


def parse_blacklist_line(line):
    """'198.51.100.0/24   # scanner' -> ('198.51.100.0/24', 'scanner'); linha vazia/comentario -> ('', ...)."""
    text, _, comment = line.partition("#")
    tokens = text.split()
    return (tokens[0] if tokens else ""), comment.strip()


def parse_list(value):
    return [v.strip() for v in re.split(r"[,\s]+", value or "") if v.strip()]


class RoutersFileError(Exception):
    pass


PRIMARY_ID = "principal"
ROUTER_FIELDS = ("id", "name", "host", "port", "username", "password", "use_ssl", "timeout", "enabled")


def file_signature(path):
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def read_routers_file(path):
    """Roteadores adicionais (cadastrados pela interface web). Arquivo ausente = nenhum."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as e:
        raise RoutersFileError("nao foi possivel ler %s: %s" % (path, e))
    if not isinstance(data, dict) or not isinstance(data.get("routers", []), list):
        raise RoutersFileError("formato invalido em %s" % path)
    routers = []
    for r in data.get("routers", []):
        try:
            routers.append(dict(id=str(r["id"]), name=str(r.get("name") or r["host"]), host=str(r["host"]),
                                port=int(r.get("port", 8728)), username=str(r["username"]),
                                password=str(r.get("password", "")), use_ssl=bool(r.get("use_ssl", False)),
                                timeout=float(r.get("timeout", 10)), enabled=bool(r.get("enabled", True)),
                                primary=False))
        except (KeyError, TypeError, ValueError, AttributeError):
            raise RoutersFileError("roteador invalido em %s: %r" % (path, r))
    return routers


def legacy_config(cfg):
    """Configuracao das versoes anteriores (config.ini, routers.json, blacklist.txt) para a migracao."""
    mk, f2b, ag, web = cfg["mikrotik"], cfg["fail2ban"], cfg["agent"], cfg["web"]
    out = {"settings": {}, "routers": [], "blacklist": [], "whitelist": [],
           "admin_password": web.get("password", "").strip()}
    sources = {"sync_interval": (ag, "sync_interval"), "debounce": (ag, "debounce"),
               "retry_delay": (ag, "retry_delay"), "entry_timeout": (mk, "entry_timeout"), "ipv6": (mk, "ipv6"),
               "jails": (f2b, "jails"), "events_retention_days": (ag, "events_retention_days"),
               "geoip": (web, "geoip"), "geo_provider": (web, "geo_provider"),
               "ipinfo_token": (web, "ipinfo_token"), "geo_cache_days": (web, "geo_cache_days")}
    for key, (section, option) in sources.items():
        if section.get(option) is not None:
            out["settings"][key] = section.get(option).strip()
    if mk.get("host", "").strip() and mk.get("username", "").strip() and mk.get("password", "").strip():
        out["routers"].append(dict(id=PRIMARY_ID, name=mk.get("name", "").strip() or PRIMARY_ID,
                                   host=mk.get("host").strip(), port=mk.getint("port"),
                                   username=mk.get("username").strip(), password=mk.get("password").strip(),
                                   use_ssl=mk.getboolean("use_ssl"), timeout=mk.getfloat("timeout"), enabled=True))
    routers_file = ag.get("routers_file", "").strip()
    if routers_file:
        try:
            out["routers"] += [r for r in read_routers_file(routers_file) if r["id"] != PRIMARY_ID]
        except RoutersFileError as e:
            log.warning("migracao: %s", e)
    bl_file = cfg["blacklist"].get("file", "").strip()
    if bl_file and os.path.exists(bl_file):
        try:
            with open(bl_file, encoding="utf-8") as fh:
                for line in fh:
                    token, comment = parse_blacklist_line(line)
                    entry = normalize_ip(token) if token else None
                    if entry is not None:
                        out["blacklist"].append((str(entry), comment))
        except OSError as e:
            log.warning("migracao: nao foi possivel ler %s: %s", bl_file, e)
    for item in parse_list(f2b.get("whitelist")):
        entry = normalize_ip(item)
        if entry is not None:
            out["whitelist"].append((str(entry), ""))
    return out


class Agent:
    def __init__(self, cfg, dry_run=False):
        mk, f2b, ag = cfg["mikrotik"], cfg["fail2ban"], cfg["agent"]
        self.list_name = mk.get("address_list")
        self.prefix = mk.get("comment_prefix")
        self.f2b_client = f2b.get("client")
        self.f2b_log = f2b.get("logfile").strip()
        self.events_db = ag.get("events_db").strip()
        self.events = None
        self._last_f2b = None
        self.dry_run = dry_run
        self._ignored_logged = set()
        self._errors = {}
        self._stop = False
        # configuracao editavel pelo painel: banco SQLite (migrado das versoes anteriores na 1a vez)
        self.store = f2b_store.ConfigStore(ag.get("config_db").strip())
        result = self.store.migrate(legacy_config(cfg))
        if result is not None:
            log.info("configuracao migrada para %s: %s", self.store.path, result["summary"])
            log.info("a partir de agora roteadores, blacklist, whitelist e configuracoes sao editados no painel; "
                     "routers.json, blacklist.txt e as opcoes antigas do config.ini deixam de ser usados")
            if result["generated_admin_password"]:
                log.warning("[web] password estava vazio: o usuario admin foi criado com senha aleatoria. "
                            "Defina uma com: f2b_mikrotik.py --reset-password admin")
        self._data_version = None
        self._force_reload = False
        self._config_sig = None
        self._hold_prev = None
        self._unban_seen = set()
        self.ssh = f2b_sources.SshSources(ag.get("ssh_client"), ag.get("ssh_keygen"), ag.get("ssh_dir").strip())
        self.sources = []
        self._sources_sig = None
        self._source_next = {}  # proxima leitura de cada fonte (relogio monotonico)
        self._sources_changed = threading.Event()
        # IPs publicos da propria rede (WAN dos MikroTiks, /ip cloud, este servidor): nunca bloqueados
        # automaticamente. Descobertos a cada 10 min; os ultimos conhecidos valem desde a partida.
        self.own_ips = (self.store.get_meta_json("own_ips", {}) or {}).get("ips", {})
        self._own_ips_now = threading.Event()
        # ataques web: logs HTTP locais ([http] logs) e remotos (fontes do tipo http)
        self.http_logs = [x.strip() for x in cfg["http"].get("logs", "").split(",") if x.strip()]  # do config.ini
        self.http_name = cfg["http"].get("name", "").strip() or "local"
        self.nginx_cmd = shlex.split(cfg["http"].get("nginx", "").strip() or "nginx")
        # triagem por IA: comando do claude, usuario comum para roda-lo e chave de API (opcional)
        self.ai_cli = shlex.split(cfg["ai"].get("claude", "").strip() or "claude")
        self.ai_run_as = cfg["ai"].get("run_as", "").strip()
        self.ai_key_file = cfg["ai"].get("api_key_file", "").strip()
        # honeypot: endereco de escuta no config.ini; porta, modo e tempo no painel
        self.honeypot_bind = cfg["honeypot"].get("bind", "").strip() or "0.0.0.0"
        self._honeypots = {}  # porta -> f2b_honeypot.Honeypot (uma thread por porta)
        self._honeypot_errors = {}  # porta -> erro ao abrir (as outras portas seguem funcionando)
        self._honeypot_lock = threading.Lock()
        self._honeypot_cfg = None
        self._honeypot_rate = {}  # ip -> (minuto, conexoes): no maximo 60 registros por IP por minuto
        self.analyzer = f2b_http.Analyzer(lambda: self.settings)
        self._http_threads = {}
        self._sensor_seen = {}  # sensor -> (set, deque) das ultimas conexoes lidas: pula as repetidas ao reconectar
        self._sensor_lock = threading.Lock()
        self._sensor_conn = {}  # id da fonte -> erro da leitura por SSH (None = conectado)
        self._sensor_ports = {}  # id da fonte -> {porta: (ts, erro)} informado pelo proprio sensor
        self._sensor_health = {}  # id da fonte -> ultimo problema gravado (so grava quando muda)
        self.geo_file = cfg["web"].get("geo_file", "").strip() or f2b_geo.DEFAULT_FILE
        self._country_now = threading.Event()  # configuracao mudou: aplica ja
        self._desired_now = {}  # ultimo "o que deve estar bloqueado" (motivo de um destino bloqueado)
        self._egress_last = {}  # id do roteador -> ultimo .id lido do /log (persistido no meta)
        self._egress_checked = {}  # id do roteador -> (monotonico, configuracao) da ultima conferencia das regras
        self._egress_cleanup = set()  # roteadores dos quais ainda falta tirar as regras (monitor desligado)
        self.reload(force=True)

    # -- configuracao do banco ------------------------------------------------------
    def reload(self, force=False):
        """Rele a configuracao do banco quando o painel a altera. Retorna True se algo relevante mudou.

        Toda gravacao de outro processo (o painel) conta como mudanca: liberar uma retencao ou um
        bloqueio por ataque web, ou desbanir um IP de fonte, muda o estado sem mudar a configuracao.
        A configuracao em si so e reaplicada (e registrada no log) quando ela muda."""
        version = self.store.data_version()
        if not force and not self._force_reload and version == self._data_version:
            return False
        other_wrote = self._data_version is not None and version != self._data_version
        self._data_version = version
        self._force_reload = False
        settings = self.store.settings()
        routers = self.store.routers()
        whitelist = [r["entry"] for r in self.store.whitelist()]
        blacklist = [(r["entry"], r["expires_at"]) for r in self.store.blacklist()]
        sources = self.store.sources()
        sig = json.dumps([settings, routers, whitelist, blacklist, sources], sort_keys=True, default=str)
        if sig == self._config_sig:
            return other_wrote
        first = self._config_sig is None
        self._config_sig = sig
        self.settings = settings
        self.sync_interval = float(settings["sync_interval"])
        self.debounce = float(settings["debounce"])
        self.retry_delay = float(settings["retry_delay"])
        self.entry_timeout = settings["entry_timeout"]
        self.families = [4, 6] if settings["ipv6"] else [4]
        self.events_retention = int(settings["events_retention_days"])
        self.f2b = Fail2ban(self.f2b_client, parse_list(settings["jails"]))
        if routers != getattr(self, "routers", None):
            self._own_ips_now.set()  # roteador novo ou alterado: descobre os IPs de saida de novo
        self.routers = routers
        sources_sig = json.dumps(sources, sort_keys=True, default=str)
        if sources_sig != self._sources_sig:  # fonte nova ou alterada: le de novo ja
            self._sources_sig = sources_sig
            self._source_next = {}
            self._own_ips_now.set()  # servidor cadastrado como fonte tambem e da rede: nunca bloqueado
        self.sources = sources
        self.whitelist = []
        for entry in whitelist:
            try:
                self.whitelist.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                pass
        self.blacklist_entries = [e for e, _exp in blacklist]
        self._country_now.set()
        self._ignored_logged.clear()
        if not first:
            log.info("configuracao atualizada pelo painel; roteadores: %s", self.describe_routers() or "nenhum")
        return True

    def audit(self, action, target="", details=None):
        self.store.audit("agente", action, target, details)

    def _health(self, key, kind, name, error=None):
        """Saude de roteador/fonte para o painel (alertas). Nunca derruba o agente."""
        if self.dry_run:
            return
        try:
            self.store.health_report(key, kind, name, error)
        except sqlite3.Error as e:
            log.debug("falha ao gravar a saude de %s: %s", key, e)

    # -- historico de eventos -------------------------------------------------------
    def open_events(self, import_history=False):
        """Abre o historico (SQLite). Na primeira vez importa o que ainda esta no log do fail2ban."""
        if not self.events_db:
            return None
        try:
            self.events = EventStore(self.events_db)
            if import_history and self.f2b_log and self.events.is_empty():
                n = import_fail2ban_history(self.events, self.f2b_log)
                log.info("historico: %d evento(s) importados de %s*", n, self.f2b_log)
            if import_history and self.events_retention > 0:
                purged = self.events.purge(self.events_retention)
                if purged:
                    log.info("historico: %d evento(s) com mais de %d dias removidos", purged, self.events_retention)
        except (sqlite3.Error, OSError) as e:
            log.error("historico desativado: nao foi possivel abrir %s: %s", self.events_db, e)
            self.events = None
        return self.events

    def record(self, rows):
        """Grava eventos [(ts, tipo, ip, jail, origem)] sem nunca derrubar o agente."""
        if self.events is None or not rows:
            return
        try:
            self.events.add_many(rows)
        except sqlite3.Error as e:
            self._report_error("eventos", "falha ao gravar o historico em %s: %s" % (self.events_db, e))

    def _record_diff(self, before, after, add_kind, del_kind, source, now=None):
        """Registra o que entrou e saiu entre dois estados {ip: jails}."""
        now = now or int(time.time())
        rows = [(now, add_kind, k, ",".join(sorted(after[k])) or source, source) for k in after if k not in before]
        rows += [(now, del_kind, k, ",".join(sorted(before[k])) or source, source) for k in before if k not in after]
        self.record(rows)

    def describe_routers(self):
        return ", ".join("%s (%s:%s%s)" % (r["name"], r["host"], r["port"], "" if r["enabled"] else ", desabilitado")
                         for r in self.routers)

    def api(self, router):
        return RouterOSApi(host=router["host"], port=router["port"], username=router["username"],
                           password=router["password"], use_ssl=router["use_ssl"], timeout=router["timeout"])

    # -- auxiliares -------------------------------------------------------------
    def _whitelisted(self, entry):
        for net in self.whitelist:
            if entry.version == net.version and (entry.overlaps(net) if is_network(entry) else entry in net):
                return True
        return False

    def _protected(self, ip, entry):
        """Motivo para nunca bloquear automaticamente este IP (ou None): rede privada, Cloudflare,
        whitelist, IP de saida da propria rede ou IPv6 desativado."""
        reason = f2b_http.proxy_kind(ip)
        if reason:
            return reason
        if entry is None or self._whitelisted(entry):
            return "whitelist"
        if str(entry) in self.own_ips:
            return "IP de saída da rede"
        return None if entry.version in self.families else "IPv6 desativado"

    # -- IPs de saida da propria rede ----------------------------------------------------
    def discover_own_ips(self):
        """Pergunta aos MikroTiks (enderecos publicos das interfaces e /ip cloud) e a este servidor
        quais sao os IPs publicos da rede. Bloqueio ativo de um deles e liberado na hora."""
        found, errors = {}, []

        def add(text, origin):
            try:
                addr = ipaddress.ip_address(str(text).split("/")[0].strip())
            except ValueError:
                return
            if addr.is_global:
                found.setdefault(str(addr), [])
                if origin not in found[str(addr)]:
                    found[str(addr)].append(origin)

        for router in self.routers:
            if not router["enabled"]:
                continue
            try:
                with self.api(router) as api:
                    for path in ("/ip/address/print", "/ipv6/address/print"):
                        try:
                            res, _ = api.talk([path, "=.proplist=address,disabled"])
                        except RouterOSTrap:
                            continue  # sem IPv6 no roteador
                        for row in res:
                            if row.get("disabled") != "true":
                                add(row.get("address", ""), "MikroTik %s" % router["name"])
                    try:
                        res, _ = api.talk(["/ip/cloud/print"])
                        for row in res:
                            add(row.get("public-address", ""), "MikroTik %s (ip cloud)" % router["name"])
                    except RouterOSTrap:
                        pass
            except (RouterOSError, OSError) as e:
                errors.append(router["name"])
                log.debug("IPs de saida: MikroTik [%s] indisponivel: %s", router["name"], e)
        try:
            out = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True, text=True, timeout=5).stdout
            for m in re.finditer(r"\binet6? ([0-9a-fA-F:.]+)/", out):
                add(m.group(1), "este servidor")
        except (OSError, subprocess.SubprocessError):
            pass
        for src in self.sources:  # servidores cadastrados como fonte (fail2ban, nginx, honeypot remoto)
            if not src["enabled"]:
                continue
            origin = "fonte %s" % src["name"]
            try:
                addrs = {a[4][0] for a in socket.getaddrinfo(src["host"].strip("[]"), None, proto=socket.IPPROTO_TCP)}
            except (OSError, UnicodeError):
                addrs = None
            if addrs is None:  # sem DNS agora: mantem o que ja sabia
                errors_src = [ip for ip, origins in self.own_ips.items() if origin in origins]
                for ip in errors_src:
                    add(ip, origin)
                continue
            for a in addrs:
                add(a.split("%")[0], origin)
        if errors:  # roteador fora do ar: mantem o que ele tinha informado antes
            for ip, origins in self.own_ips.items():
                for origin in origins:
                    if any(origin.startswith("MikroTik %s" % n) for n in errors):
                        found.setdefault(ip, [])
                        if origin not in found[ip]:
                            found[ip].append(origin)
        if found != self.own_ips:
            log.info("IPs de saida da rede (protegidos): %s", ", ".join(sorted(found)) or "nenhum")
        self.own_ips = found
        try:
            self.store.set_meta("own_ips", json.dumps({"ts": int(time.time()), "ips": found}))
            for blk in self.store.http_blocks_active():
                if blk["ip"] in found and self.store.http_release(blk["ip"], "agente", "",
                                                                  "IP de saída da própria rede"):
                    log.warning("LIBERADO %s: e IP de saida da propria rede (%s)", blk["ip"], ", ".join(found[blk["ip"]]))
                    self._sources_changed.set()
        except sqlite3.Error as e:
            log.debug("falha ao gravar os IPs de saida: %s", e)
        return found

    def _own_ips_loop(self):
        while not self._stop:
            try:
                self.discover_own_ips()
            except Exception:
                log.exception("erro ao descobrir os IPs de saida da rede")
            self._own_ips_now.wait(600)
            self._own_ips_now.clear()

    def _blacklist(self):
        """Blacklist ativa (do banco): {chave: (ip_ou_rede, {"blacklist"})}."""
        result = {}
        for text in self.blacklist_entries:
            entry = normalize_ip(text)
            if entry is None:
                self._log_ignored(text, "entrada invalida na blacklist")
            elif self._whitelisted(entry):
                self._log_ignored(str(entry), "esta na blacklist, mas tambem na whitelist")
            elif entry.version not in self.families:
                self._log_ignored(str(entry), "IPv6 desabilitado na configuracao")
            else:
                result[str(entry)] = (entry, {BLACKLIST_TAG})
        return result

    @staticmethod
    def _merge(banned, blacklist, holds=None):
        desired = {k: (entry, set(tags)) for k, (entry, tags) in blacklist.items()}
        networks = [entry for entry, _ in blacklist.values() if is_network(entry)]
        individual = {k: (ip, set(tags)) for k, (ip, tags) in banned.items()}
        for key, (ip, tags) in (holds or {}).items():  # retidos no MikroTik depois do unban do fail2ban
            if key in individual:
                individual[key][1].update(tags)
            else:
                individual[key] = (ip, set(tags))
        for key, (ip, tags) in individual.items():
            if key in desired:
                desired[key][1].update(tags)
            elif not any(ip.version == net.version and ip in net for net in networks):
                desired[key] = (ip, tags)  # IP dentro de uma rede da blacklist ja esta bloqueado
        return desired

    def _holds(self):
        """Retencoes ativas no MikroTik (IPs que o fail2ban ja liberou): {chave: (ip, {"retencao"})}."""
        if not f2b_store.parse_duration(self.settings["router_hold"]):
            return {}
        result = {}
        for row in self.store.holds_active():
            ip = normalize_ip(row["ip"])
            if ip is not None and not self._whitelisted(ip) and ip.version in self.families:
                result[str(ip)] = (ip, {HOLD_TAG})
        return result

    def _http_blocks(self):
        """IPs bloqueados por ataque web: {chave: (ip, {"http:regra"})}."""
        result = {}
        for row in self.store.http_blocks_active():
            ip = normalize_ip(row["ip"])
            if ip is not None and not self._whitelisted(ip) and ip.version in self.families:
                result[str(ip)] = (ip, {"http:" + row["rule"]})
        return result

    def _extra(self):
        """Retencoes no MikroTik e bloqueios por ataque web (o que vale alem do fail2ban e da blacklist)."""
        extra = {k: (ip, set(tags)) for k, (ip, tags) in self._holds().items()}
        for key, (ip, tags) in self._http_blocks().items():
            extra.setdefault(key, (ip, set()))[1].update(tags)
        return extra

    # -- ataques web ------------------------------------------------------------------
    def on_http_line(self, server, line, fmt_re=None):
        for det in self.analyzer.feed(server, line, fmt_re=fmt_re):
            self.on_detection(det)

    def on_detection(self, det):
        """Uma regra disparou: registra e, se a regra manda bloquear, bloqueia nos MikroTiks."""
        entry = normalize_ip(det["ip"])
        why_not = self._protected(det["ip"], entry)
        if det["action"] == "bloquear" and why_not:
            det["action"] = "alertar"
            det["reason"] += " (não bloqueado: %s)" % why_not
        try:
            self.store.http_detection_add(det)
        except sqlite3.Error as e:
            self._report_error("banco", "falha ao gravar a deteccao de ataque web: %s" % e)
            return
        log.info("ATAQUE WEB [%s] %s: %s - %s %s -> %s (%s)", det["server"], det["ip"], det["rule"], det["method"],
                 det["path"][:120], det["status"], det["reason"])
        if det["action"] == "bloquear" and not self.dry_run:
            try:
                blk = self.store.http_block(str(entry), det["rule"], det["server"], self.settings, det["ts"])
            except sqlite3.Error as e:
                self._report_error("banco", "falha ao registrar o bloqueio de %s: %s" % (det["ip"], e))
                return
            if blk:
                log.info("BLOQUEADO por ataque web: %s ate %s (%s, reincidencia %d)", blk["ip"],
                         time.strftime("%Y-%m-%d %H:%M", time.localtime(blk["release_at"])), det["rule"], blk["cycles"])
                self.record([(det["ts"], "ban", blk["ip"], "http:" + det["rule"], det["server"])])
                self._sources_changed.set()
                return
        self.check_combos(det["ip"], det["server"], det.get("host", ""))  # pode completar uma combinacao

    def check_combos(self, ip, server, host=""):
        """Regras combinadas: o IP juntou, dentro da janela, as deteccoes que uma regra exige.
        Em observacao so registra "teria bloqueado"; em bloqueio, bloqueia (a mais severa, se varias).
        IPs protegidos (whitelist, rede privada, Cloudflare) nunca sao bloqueados, mas a atuacao fica
        registrada. Retorna o bloqueio criado ou None."""
        try:
            combos = [c for c in self.store.http_combos() if c["mode"] != "desligada"]
            entry = normalize_ip(ip)
            if not combos or entry is None:
                return None
            key = str(entry)
            if any(r["ip"] == key for r in self.store.http_blocks_active()):
                return None  # ja bloqueado
            protected = self._protected(ip, entry)
            now = int(time.time())
            terms = self.store.ip_terms(key, now - max(c["window"] for c in combos))
            hits = []
            for combo in combos:
                present = {rule for ts, rule in terms if ts >= now - combo["window"]}
                if self.store.combo_matches(combo, present):
                    hits.append((combo, [t for t in f2b_store.COMBO_TERMS if t in present
                                         and t in set(combo["all_rules"]) | set(combo["any_rules"])]))
            if not hits:
                return None
            blk = chosen = None
            blockers = [h for h in hits if h[0]["mode"] == "bloquear"]
            if blockers and not protected and not self.dry_run:
                # mais de uma em bloqueio: vale a mais severa (maior tempo); as outras vao para a auditoria
                default = f2b_store.parse_duration(self.settings["http_block_time"]) or 86400
                chosen = max(blockers, key=lambda h: f2b_store.parse_duration(h[0]["block"]) or default)
                combo, matched = chosen
                # tempo proprio da regra (fixo) ou o dos ataques web (que dobra na reincidencia)
                settings = self.settings if not combo["block"] else dict(
                    self.settings, http_block_time=combo["block"], http_block_increment=False)
                blk = self.store.http_block(key, "combo:" + combo["name"], server, settings, now)
                if blk:
                    log.info("BLOQUEADO por regra combinada [%s]: %s ate %s (deteccoes: %s)", combo["name"], key,
                             time.strftime("%Y-%m-%d %H:%M", time.localtime(blk["release_at"])), ", ".join(matched))
                    details = {"regra": combo["name"], "deteccoes": matched, "servidor": server}
                    others = [h[0]["name"] for h in blockers if h is not chosen]
                    if others:
                        details["tambem_atendidas"] = others
                    self.audit("http.combo_bloqueio", key, details)
                    self.record([(now, "ban", key, "http:combo:" + combo["name"], server)])
                    self._sources_changed.set()
            for combo, matched in hits:
                if chosen is not None and combo["mode"] == "bloquear" and combo is not chosen[0]:
                    continue  # outra regra em bloqueio ja agiu (registrada na auditoria)
                if chosen is not None and combo is chosen[0]:
                    if not blk:
                        continue
                    outcome, reason = "bloqueado", ""
                elif protected:
                    outcome, reason = "protegido", protected
                else:
                    outcome, reason = "observado", "modo observacao" if combo["mode"] == "observar" else "dry-run"
                    if self.store.combo_hit_recent(key, combo["id"], now - combo["window"]):
                        continue  # uma atuacao por IP e regra a cada janela
                    log.info("OBSERVACAO regra combinada [%s]: %s teria sido bloqueado (deteccoes: %s)",
                             combo["name"], key, ", ".join(matched))
                if outcome == "protegido" and self.store.combo_hit_recent(key, combo["id"], now - combo["window"]):
                    continue
                self.store.combo_hit_add({"ts": now, "ip": key, "combo_id": combo["id"], "combo_name": combo["name"],
                                          "outcome": outcome, "reason": reason, "rules": matched, "server": server,
                                          "host": host})
            return blk
        except sqlite3.Error as e:
            self._report_error("banco", "falha ao avaliar as regras combinadas para %s: %s" % (ip, e))
        return None

    def _http_state(self, src, error):
        key = "http:" + src["id"]
        self._health(key, "http", src["name"], error)
        if error:
            self._report_error(key, "falha ao ler o log HTTP [%s] %s:%s: %s"
                               % (src["name"], src["host"], src["path"], error))
        else:
            self._clear_error(key, "log HTTP [%s] conectado" % src["name"])

    def _sync_http_sources(self):
        """Uma conexao SSH (tail -F) por fonte de log HTTP ativa; reinicia a que mudou."""
        wanted = {s["id"]: s for s in self.sources if s["kind"] in ("http", "honeypot") and s["enabled"]}
        for sid, (thread, src) in list(self._http_threads.items()):
            if wanted.get(sid) != src:
                thread.stop()
                del self._http_threads[sid]
        for sid, src in wanted.items():
            if sid not in self._http_threads:
                if src["kind"] == "honeypot":
                    thread = f2b_http.RemoteLog(self.ssh, src, self.on_sensor_line,
                                                lambda err, s=src: self._sensor_state(s, err),
                                                remote=f2b_sensor.tail_command(src["path"]))
                else:
                    thread = f2b_http.RemoteLog(self.ssh, src, lambda s, line: self.on_http_line(s["name"], line),
                                                lambda err, s=src: self._http_state(s, err))
                thread.start()
                self._http_threads[sid] = (thread, src)
                log.info("%s [%s]: acompanhando %s:%s", "honeypot remoto" if src["kind"] == "honeypot" else "log HTTP",
                         src["name"], src["host"], src["path"])

    def local_http_logs(self):
        """Logs HTTP desta maquina: config.ini + descobertos no nginx (compativeis) + extras - ignorados."""
        s = self.settings
        logs = set(self.http_logs) | set(s.get("http_extra_logs") or [])
        if s.get("http_discover"):
            disc = self.store.get_meta_json("nginx_discovery", {}) or {}
            logs |= {x["path"] for x in disc.get("logs", []) if x.get("compatible") and x.get("exists")}
        return sorted(logs - set(s.get("http_skip_logs") or []))

    def discover_nginx(self):
        """Le a configuracao do nginx (nginx -T) e guarda os logs encontrados para o painel."""
        disc = f2b_http.discover_nginx(self.nginx_cmd)
        old = self.store.get_meta_json("nginx_discovery", {}) or {}
        self.store.set_meta("nginx_discovery", json.dumps(disc))
        if disc["ok"] and [x["path"] for x in disc["logs"]] != [x["path"] for x in old.get("logs", [])]:
            log.info("nginx: %d log(s) de acesso na configuracao (%d compativeis)", len(disc["logs"]),
                     sum(1 for x in disc["logs"] if x["compatible"]))
        return disc

    def _watch_local_http(self):
        """Thread: acompanha os logs HTTP desta maquina. A lista muda sem reiniciar: config.ini, os
        descobertos no nginx (relidos a cada 10 min ou quando o painel pede) e os extras do painel."""
        watchers, formats = {}, {}
        last_health = next_discovery = 0.0
        while not self._stop:
            try:
                asked = self.store.get_meta("nginx_discover_now")
                if self.settings.get("http_discover") and (time.monotonic() >= next_discovery or asked):
                    next_discovery = time.monotonic() + 600
                    if asked:
                        self.store.set_meta("nginx_discover_now", "")
                    self.discover_nginx()
                wanted = set(self.local_http_logs())
                # o log_format de cada log achado no nginx: le os campos (e o host) onde o formato diz
                patterns = {x["path"]: x.get("pattern", "") for x in
                            (self.store.get_meta_json("nginx_discovery", {}) or {}).get("logs", []) if x.get("compatible")}
            except sqlite3.Error as e:
                self._report_error("banco", "falha ao ler a lista de logs HTTP: %s" % e)
                wanted, patterns = set(watchers), {}
            for path in sorted(set(watchers) - wanted):
                del watchers[path]
                log.info("ataques web: deixou de acompanhar %s", path)
            for path in sorted(wanted - set(watchers)):
                watchers[path] = LogWatcher(path, parse=lambda line: line or None, label=path)
                log.info("ataques web: acompanhando %s", path)
            for path, w in list(watchers.items()):
                pattern = patterns.get(path, "")
                if pattern not in formats:
                    formats[pattern] = f2b_http.compile_format(pattern) if pattern else None
                for line in w.poll():
                    try:
                        self.on_http_line(self.http_name, line, formats[pattern])
                    except Exception:
                        log.exception("erro inesperado ao analisar o log %s", path)
            if watchers and time.monotonic() - last_health > 30:
                last_health = time.monotonic()
                down = [path for path, w in watchers.items() if w.fh is None]
                self._health("httplog:local", "http", self.http_name,
                             ("nao foi possivel abrir %s" % ", ".join(down)) if down else None)
            time.sleep(1)

    # -- triagem por IA ---------------------------------------------------------------
    def ai_api_key(self):
        if not self.ai_key_file:
            return ""
        try:
            with open(self.ai_key_file, encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError as e:
            raise f2b_ai.AiError("nao foi possivel ler [ai] api_key_file: %s" % e)

    def ai_record(self, trigger, run=None, error=None, candidates=(), raw=""):
        """Registro da IA (banco e log do agente): o que foi enviado e o que o claude respondeu."""
        s = self.settings
        results = (run or {}).get("results", [])
        row = {"trigger": trigger, "model": s["ai_model"], "ok": error is None, "sent": len(candidates),
               "results": len(results), "malicious": sum(1 for r in results if r["verdict"] == "malicioso"),
               "suspicious": sum(1 for r in results if r["verdict"] == "suspeito"),
               "risk": (run or {}).get("risk", ""), "summary": (run or {}).get("summary", ""),
               "error": str(error or ""), "duration_ms": (run or {}).get("duration_ms"),
               "cost": (run or {}).get("cost"), "raw": (run or {}).get("raw", raw),
               "ips": [c["ip"] for c in candidates]}
        try:
            self.store.ai_run_add(row)
        except sqlite3.Error as e:
            self._report_error("banco", "falha ao gravar o registro da IA: %s" % e)
        if error is not None:
            log.warning("IA [%s]: falhou: %s", trigger, error)
        elif candidates:
            log.info("IA [%s]: risco %s, %d IP(s) enviados, %d malicioso(s), %d suspeito(s), %.1f s%s - %s", trigger,
                     row["risk"] or "?", row["sent"], row["malicious"], row["suspicious"],
                     (row["duration_ms"] or 0) / 1000.0,
                     (", US$ %.4f" % row["cost"]) if isinstance(row["cost"], (int, float)) else "", row["summary"])
        return row

    def ai_test(self, trigger="teste"):
        """Valida o claude com a amostra conhecida (f2b_ai.CANARY) e grava no registro."""
        s = self.settings
        try:
            key = self.ai_api_key()
        except f2b_ai.AiError as e:
            result = {"ok": False, "checks": [("ler a chave de API", False, str(e))], "run": None, "error": str(e),
                      "raw": ""}
        else:
            result = f2b_ai.test_cli(self.ai_cli, s["ai_model"], s["ai_budget_usd"], run_as=self.ai_run_as, api_key=key)
        failed = [c for c in result["checks"] if not c[1]]
        self.ai_record(trigger, result["run"], error=None if result["ok"] else "; ".join(
            "%s: %s" % (c[0], c[2]) for c in failed), candidates=f2b_ai.CANARY, raw=result.get("raw", ""))
        self._health("ia", "ia", "triagem por IA", None if result["run"] else result["error"])
        return result

    def ai_round(self, trigger="agendada"):
        """Uma rodada: IPs da zona cinzenta (que nenhuma regra pegou) -> claude -> sugestoes no painel."""
        s = self.settings
        since = int(time.time()) - 86400
        exclude = {r["ip"] for r in self.store.query("SELECT DISTINCT ip FROM http_detections WHERE ts >= ?", (since,))}
        exclude |= {r["ip"] for r in self.store.http_blocks_active()} | self.store.ai_recent_ips(since)
        candidates = []
        for c in self.analyzer.take_candidates(int(s["ai_min_requests"]), int(s["ai_max_ips"]) * 3, exclude):
            entry = normalize_ip(c["ip"])
            if self._protected(c["ip"], entry):
                continue  # nunca sugerimos bloquear proxy, rede privada ou whitelist
            candidates.append(c)
        candidates = candidates[:int(s["ai_max_ips"])]
        info = {"ts": int(time.time()), "sent": len(candidates), "results": 0, "cost": None, "error": "",
                "risk": "", "summary": ""}
        if not candidates:
            self.ai_record(trigger, {"results": [], "summary": "nada a enviar: nenhum IP na zona cinzenta"})
        else:
            try:
                run = f2b_ai.triage(self.ai_cli, s["ai_model"], s["ai_budget_usd"], candidates,
                                    run_as=self.ai_run_as, api_key=self.ai_api_key())
            except f2b_ai.AiError as e:
                self.ai_record(trigger, None, error=e, candidates=candidates, raw=e.raw)
                raise
            by_ip = {c["ip"]: c for c in candidates}
            rows = [dict(r, server=by_ip[r["ip"]]["server"], sample=by_ip[r["ip"]]["lines"],
                         requests=by_ip[r["ip"]]["count"]) for r in run["results"]]
            self.store.ai_add(rows, s["ai_model"])
            for row in rows:
                if row["verdict"] == "malicioso" and row["confidence"] >= f2b_store.COMBO_IA_CONFIDENCE:
                    self.check_combos(row["ip"], row["server"])
            info.update(results=len(rows), cost=run["cost"], risk=run["risk"], summary=run["summary"])
            self.ai_record(trigger, run, candidates=candidates)
            bad = [r for r in rows if r["verdict"] != "legitimo"]
            self.audit("ia.triagem", "%d IP(s)" % len(candidates),
                       {"maliciosos": [r["ip"] for r in bad if r["verdict"] == "malicioso"], "modelo": s["ai_model"],
                        "risco": run["risk"]})
        self.store.set_meta("ai_last", json.dumps(info))
        return info

    def _ai_loop(self):
        """Thread: roda a triagem no intervalo configurado, ou na hora quando o painel pede."""
        next_run = time.monotonic() + 60
        while not self._stop:
            time.sleep(5)
            try:
                if not self.settings.get("ai_enabled"):
                    continue
                asked = self.store.get_meta("ai_run_now")
                if time.monotonic() < next_run and not asked:
                    continue
                next_run = time.monotonic() + int(self.settings["ai_interval"]) * 60
                if asked:
                    self.store.set_meta("ai_run_now", "")
                try:
                    self.ai_round("manual" if asked else "agendada")
                    self._health("ia", "ia", "triagem por IA")
                    self._clear_error("ia", "triagem por IA funcionando novamente")
                except f2b_ai.AiError as e:
                    self._health("ia", "ia", "triagem por IA", str(e))
                    self._report_error("ia", "triagem por IA: %s" % e)
                    self.store.set_meta("ai_last", json.dumps({"ts": int(time.time()), "sent": 0, "results": 0,
                                                               "cost": None, "error": str(e)}))
            except sqlite3.Error as e:
                self._report_error("banco", "triagem por IA: falha no banco: %s" % e)
            except Exception:
                log.exception("erro inesperado na triagem por IA")

    # -- honeypot ---------------------------------------------------------------------
    def _sync_honeypot(self):
        """Liga, desliga ou troca as portas do honeypot conforme as configuracoes (sem reiniciar).
        So abre/fecha as portas que mudaram: as que continuam na lista nao sao interrompidas."""
        try:
            ports = f2b_honeypot.parse_ports(self.settings["honeypot_port"])
        except ValueError:
            ports = [8888]
        want = set(ports) if self.settings["honeypot_enabled"] else set()
        if want == self._honeypot_cfg:
            return
        self._honeypot_cfg = want
        with self._honeypot_lock:
            gone = sorted(set(self._honeypots) - want)
            had_error = any(p in self._honeypot_errors for p in gone)
            stopping = [self._honeypots.pop(p) for p in gone]
            for p in gone:
                self._honeypot_errors.pop(p, None)
            new = [p for p in sorted(want) if p not in self._honeypots]
            for port in new:
                self._honeypots[port] = f2b_honeypot.Honeypot(
                    self.honeypot_bind, port, self.on_honeypot_hit,
                    lambda error, port=port: self._honeypot_state(port, error))
            starting = [self._honeypots[p] for p in new]
        for hp, port in zip(stopping, gone):
            hp.stop()
            log.info("honeypot: porta %d fechada", port)
        for hp in starting:
            hp.start()
        if not want:
            try:
                self.store.health_delete("honeypot")
            except sqlite3.Error:
                pass
        elif had_error:
            self._honeypot_state(None, None)  # a porta com erro saiu da lista: atualiza a saude

    def _honeypot_state(self, port, error):
        """Aviso de uma das portas (ou port=None: so recalcula). A saude junta os erros de todas."""
        with self._honeypot_lock:
            if port is not None:
                if port not in self._honeypots:
                    return  # porta ja fechada (aviso atrasado da thread)
                if error:
                    self._honeypot_errors[port] = error
                else:
                    self._honeypot_errors.pop(port, None)
            ports = ",".join(str(p) for p in sorted(self._honeypots)) or "-"
            problem = "; ".join(self._honeypot_errors[p] for p in sorted(self._honeypot_errors)) or None
        if port is not None and not error:
            log.info("honeypot: ouvindo em %s:%d (%s)", self.honeypot_bind, port, self.settings["honeypot_mode"])
        self._health("honeypot", "honeypot", "honeypot %s porta(s) %s" % (self.honeypot_bind, ports), problem)
        if problem:
            self._report_error("honeypot", "honeypot: %s" % problem)
        else:
            self._clear_error("honeypot", "honeypot ouvindo novamente")

    def on_honeypot_hit(self, info, sensor=""):
        """Alguem conectou no honeypot (deste servidor ou de um sensor remoto): registra e bloqueia o IP
        (salvo whitelist, IPs de saida da rede, rede privada e Cloudflare)."""
        ip, now = info["ip"], int(time.time())
        ts = min(int(info.get("ts") or now), now)  # sensor com relogio adiantado nao grava no futuro
        entry = normalize_ip(ip)
        protected = self._protected(ip, entry)
        outcome = "protegido" if protected else (
            "observado" if self.settings["honeypot_mode"] == "observar" or self.dry_run else "bloqueado")
        reason = protected or ""
        block_time = f2b_store.parse_duration(self.settings["honeypot_block_time"]) or 0
        if outcome == "bloqueado" and block_time and now - ts > block_time:
            outcome, reason = "observado", "registro antigo do sensor (de %s)" % time.strftime(
                "%Y-%m-%d %H:%M", time.localtime(ts))
        where = ("honeypot@%s:%d" % (sensor, info["port"])) if sensor else "honeypot:%d" % info["port"]
        try:
            if outcome == "bloqueado":
                settings = dict(self.settings, http_block_time=self.settings["honeypot_block_time"])
                blk = self.store.http_block(str(entry), "honeypot", where, settings, now)
                if blk:
                    log.info("BLOQUEADO pelo honeypot%s: %s ate %s (porta %d, %s)", (" " + sensor) if sensor else "",
                             blk["ip"], time.strftime("%Y-%m-%d %H:%M", time.localtime(blk["release_at"])),
                             info["port"], info["protocol"])
                    self.record([(now, "ban", blk["ip"], "http:honeypot", where)])
                    self._sources_changed.set()
                else:
                    outcome = "ja bloqueado"
            minute, count = self._honeypot_rate.get(ip, (0, 0))
            count = count + 1 if minute == now // 60 else 1
            self._honeypot_rate[ip] = (now // 60, count)
            if len(self._honeypot_rate) > 10000:
                self._honeypot_rate = {k: v for k, v in self._honeypot_rate.items() if v[0] == now // 60}
            if count > 60:
                return  # rajada do mesmo IP: o resto do minuto nao vai para o banco nem para o log
            self.store.honeypot_hit_add(dict(info, ts=ts, outcome=outcome, reason=reason, sensor=sensor))
            what = ("%s %s" % (info["method"], info["path"])) if info["protocol"] == "http" else info["detail"]
            log.info("HONEYPOT %sporta %d: %s (%s%s) %s -> %s", (sensor + " ") if sensor else "", info["port"], ip,
                     info["protocol"],
                     (" " + info["host"]) if info["host"] else "", what[:120], outcome)
        except sqlite3.Error as e:
            self._report_error("banco", "falha ao registrar a conexao no honeypot: %s" % e)

    def on_sensor_line(self, src, line):
        """Uma linha do arquivo de um sensor remoto (lido por SSH). Ao reconectar o agente rele as
        ultimas linhas: as ja vistas (mesmo instante, IP, porta de origem e porta) sao puladas."""
        status = f2b_sensor.parse_status(line)
        if status is not None:
            with self._sensor_lock:
                ports = self._sensor_ports.setdefault(src["id"], {})
                old = ports.get(status["port"])
                if old is None or status["ts"] >= old[0]:  # ao reler o arquivo, vale a linha mais nova
                    ports[status["port"]] = (status["ts"], status["error"])
            self._sensor_report(src)
            return
        hit = f2b_sensor.parse_line(line)
        if hit is None:
            return
        name = src["name"]
        key = (hit["ts"], hit["ip"], hit["src_port"], hit["port"])
        with self._sensor_lock:
            if name not in self._sensor_seen:
                try:
                    recent = self.store.sensor_seen(name, SENSOR_SEEN)
                except sqlite3.Error:
                    recent = []
                self._sensor_seen[name] = (set(recent), collections.deque(recent))
            seen, order = self._sensor_seen[name]
            if key in seen:
                return
            seen.add(key)
            order.append(key)
            while len(order) > SENSOR_SEEN:
                seen.discard(order.popleft())
            self.on_honeypot_hit(hit, sensor=name)

    def _sensor_state(self, src, error):
        """Estado da leitura por SSH (chamado pela thread que le o sensor)."""
        self._sensor_conn[src["id"]] = error
        self._sensor_report(src, force=True)

    def _sensor_port_problem(self, src):
        """Portas configuradas na fonte que o sensor diz nao estar ouvindo. Sensor antigo (sem linhas de
        estado) nao gera alerta; sensor novo sem estado de uma porta configurada precisa de Instalar."""
        try:
            want = f2b_honeypot.parse_ports(src["listen_port"])
        except ValueError:
            return None
        with self._sensor_lock:
            ports = dict(self._sensor_ports.get(src["id"], {}))
        if not ports:
            return None
        bad = ["porta %d: %s" % (p, ports[p][1]) for p in want if p in ports and ports[p][1]]
        missing = [str(p) for p in want if p not in ports]
        if missing:
            bad.append("o sensor nao ouve na(s) porta(s) %s (use Instalar para atualizar)" % ", ".join(missing))
        return "; ".join(bad) or None

    def _sensor_report(self, src, force=False):
        key, sid = "sensor:" + src["id"], src["id"]
        conn = self._sensor_conn.get(sid)
        problem = conn or self._sensor_port_problem(src)
        if not force and self._sensor_health.get(sid, "") == (problem or ""):
            return  # nada mudou: nao conta falha repetida
        self._sensor_health[sid] = problem or ""
        self._health(key, "sensor", src["name"], problem)
        if conn:
            self._report_error(key, "falha ao ler o honeypot remoto [%s] %s: %s" % (src["name"], src["host"], conn))
        elif problem:
            self._report_error(key, "honeypot remoto [%s] %s: %s" % (src["name"], src["host"], problem))
        else:
            self._clear_error(key, "honeypot remoto [%s] conectado" % src["name"])

    # -- bloqueio de paises (f2b_countries.py) --------------------------------------------
    def country_allowed(self):
        """{4: redes, 6: redes} que passam mesmo vindo de pais bloqueado: whitelist, IPs da rede e Cloudflare.
        None enquanto os IPs da propria rede nunca foram descobertos (nada e bloqueado sem eles)."""
        own = self.store.get_meta_json("own_ips")
        if own is None:
            return None
        out = {4: set(), 6: set()}
        for net in list(self.whitelist) + list(f2b_http.CLOUDFLARE) + [ipaddress.ip_network(i) for i in own.get("ips", {})]:
            out[net.version].add(net)
        return {fam: {str(n) for n in ipaddress.collapse_addresses(nets)} for fam, nets in out.items()}

    def _country_loop(self):
        state = {}  # id do roteador -> {"sig", "next", "full"}
        cache = (None, {})  # (paises, mtime) -> redes
        geo_retry = 0.0
        while not self._stop:
            self._country_now.wait(5)
            self._country_now.clear()
            try:
                codes = list(self.settings["country_block"]) if self.settings["country_enabled"] else []
                applied = self.store.get_meta_json("country_applied", {}) or {}
                routers = [r for r in self.routers if r["enabled"]]
                nets, allow, problem = {}, None, None
                if codes:
                    if f2b_geo.outdated(self.geo_file) and time.monotonic() >= geo_retry:
                        geo_retry = time.monotonic() + 3600
                        try:
                            log.info("paises: baixando as tabelas dos RIRs")
                            log.info("paises: %d faixas gravadas em %s", f2b_geo.build(self.geo_file), self.geo_file)
                        except Exception as e:  # rede fora ou RIR fora do ar: segue com a tabela que tem
                            log.warning("paises: nao foi possivel baixar as tabelas: %s", e)
                    try:
                        key = (tuple(codes), os.stat(self.geo_file).st_mtime)
                        if key != cache[0]:
                            cache = (key, f2b_countries.networks(self.geo_file, codes))
                        nets = cache[1]
                    except (OSError, EOFError, ValueError) as e:
                        problem = "tabela de paises indisponivel: %s" % e
                    allow = self.country_allowed()
                    if allow is None:
                        continue  # a descoberta dos IPs da rede roda na partida; tenta de novo em 5 s
                for router in routers:
                    if self._stop:
                        break
                    rid = router["id"]
                    if not codes:
                        if rid in applied:
                            if time.monotonic() >= state.get(rid, {}).get("next", 0) or state[rid].get("sig") is not None:
                                state[rid] = {"sig": None, "next": time.monotonic() + COUNTRY_RETRY}
                                self._country_cleanup(router, applied[rid])
                        continue
                    if problem:
                        self._health("paises:" + rid, "paises", router["name"], problem)
                        continue
                    sig = (cache[0], json.dumps([sorted(v) for v in allow.values()]), tuple(self.families),
                           router["host"], router["port"])
                    st = state.setdefault(rid, {"sig": None, "next": 0, "full": 0})
                    now = time.monotonic()
                    if st["sig"] == sig and now < st["next"]:
                        continue
                    full = st["sig"] != sig or now >= st.get("full", 0)
                    ok = self.country_sync(router, codes, nets, allow, applied.get(rid) or {}, full)
                    now = time.monotonic()
                    st.update(sig=sig, next=now + (COUNTRY_CHECK if ok else COUNTRY_RETRY))
                    if full:
                        st["full"] = now + COUNTRY_FULL if ok else 0
                if problem:
                    for _ in range(COUNTRY_RETRY * 2):
                        if self._stop or self._country_now.is_set():
                            break
                        time.sleep(0.5)
            except Exception:
                log.exception("erro inesperado no bloqueio de paises")
                time.sleep(5)

    def _country_meta(self, key, rid, value):
        data = self.store.get_meta_json(key, {}) or {}
        if value is None:
            data.pop(rid, None)
        else:
            data[rid] = value
        self.store.set_meta(key, json.dumps(data))

    def country_sync(self, router, codes, nets, allow, before, full):
        """Aplica os paises num roteador. Retorna True se deu certo."""
        rid, name, started = router["id"], router["name"], time.time()
        old, old_fams = set(before.get("ccs", [])), set(before.get("fams", []))
        if full:  # antes de mexer: se cair no meio, a limpeza sabe o que pode ter ficado no roteador
            self._country_meta("country_applied", rid, {"ccs": sorted(old | set(codes)),
                                                        "fams": sorted(old_fams | set(self.families))})

        def progress(text):
            self._country_meta("country_status", rid, {"ts": int(time.time()), "progress": text})
        lists, added, removed = {}, 0, 0
        try:
            with self.api(router) as api:
                run = f2b_countries.RouterSync(api, self.prefix, RouterOSTrap, progress, lambda: self._stop)
                for fam in self.families:
                    wanted = {cc: nets.get((cc, fam), set()) for cc in codes}
                    changes, out = run.apply(fam, wanted, allow[fam], old - set(codes), full)
                    if changes:
                        log.info("paises: regras IPv%d no MikroTik [%s]: %s", fam, name, ", ".join(changes))
                    for cc, row in out.items():
                        acc = lists.setdefault(cc, {"entries": 0, "packets": 0, "bytes": 0})
                        for k in acc:
                            acc[k] += row[k]
                for fam in old_fams - set(self.families):  # IPv6 desligado depois
                    run.cleanup(fam, old | set(codes))
                added, removed = run.added, run.removed
        except f2b_countries.Stopped:
            return False
        except (RouterOSError, OSError) as e:
            err = str(e) or e.__class__.__name__
            if isinstance(e, RouterOSTrap):  # roteador fora do ar ja tem o alerta dele
                self._health("paises:" + rid, "paises", name, err)
            self._country_meta("country_status", rid, {"ts": int(time.time()), "error": err})
            log.warning("paises: falha no MikroTik [%s]: %s", name, err)
            return False
        self._country_meta("country_applied", rid, {"ccs": sorted(codes), "fams": sorted(self.families)})
        self._country_meta("country_status", rid, {"ts": int(time.time()), "lists": lists})
        self._health("paises:" + rid, "paises", name)
        if added or removed:
            log.info("paises: MikroTik [%s] com %s: +%d -%d redes em %d s", name, ", ".join(codes), added, removed,
                     time.time() - started)
            self.audit("agente.paises", name, {"paises": codes, "incluidas": added, "removidas": removed})
        return True

    def _country_cleanup(self, router, before):
        """Bloqueio desligado: tira regras e listas do roteador. Tenta de novo se ele estiver fora do ar."""
        rid, name = router["id"], router["name"]
        try:
            with self.api(router) as api:
                run = f2b_countries.RouterSync(api, self.prefix, RouterOSTrap, stopped=lambda: self._stop)
                for fam in before.get("fams", [4]):
                    run.cleanup(fam, before.get("ccs", []))
        except f2b_countries.Stopped:
            return False
        except (RouterOSError, OSError) as e:
            log.warning("paises: nao foi possivel limpar o MikroTik [%s]: %s", name, e)
            self._country_meta("country_status", rid, {"ts": int(time.time()), "error": "limpeza pendente: %s" % e})
            return False
        self._country_meta("country_applied", rid, None)
        self._country_meta("country_status", rid, None)
        self.store.health_delete("paises:" + rid)
        log.info("paises: bloqueio removido do MikroTik [%s] (%d redes)", name, run.removed)
        self.audit("agente.paises", name, {"paises": [], "removidas": run.removed})
        return True

    # -- trafego de saida para IPs bloqueados (f2b_egress.py) ---------------------------
    def _block_reason(self, ip):
        """Por que um destino esta na address-list: origens do bloqueio, ou entrada manual."""
        desired = self._desired_now or {}
        hit = desired.get(ip)
        if hit is None:
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                addr = None
            for entry, jails in desired.values():
                if addr is not None and is_network(entry) and entry.version == addr.version and addr in entry:
                    hit = (entry, jails)
                    break
        if hit is not None:
            return ",".join(sorted(hit[1])) or "bloqueado"
        return "entrada manual na lista %s" % self.list_name

    def _egress_loop(self):
        saved = self.store.get_meta_json("egress_last", {}) or {}
        self._egress_last = {k: int(v) for k, v in saved.items() if isinstance(v, int)}
        was_on = None
        while not self._stop:
            on = bool(self.settings.get("egress_enabled"))
            if on != was_on:
                self._egress_checked = {}
                # desligado (ou partida ja desligado): tira as regras de todos os roteadores, uma vez
                self._egress_cleanup = set() if on else {r["id"] for r in self.routers if r["enabled"]}
                if not on:
                    for r in self.routers:
                        self.store.health_delete("egress:" + r["id"])
                was_on = on
            for router in list(self.routers):
                if self._stop:
                    break
                if not router["enabled"]:
                    continue
                if on:
                    self.egress_poll(router)
                elif router["id"] in self._egress_cleanup:
                    try:
                        with self.api(router) as api:
                            done = f2b_egress.ensure_rules(api.talk, (4, 6), self.list_name,
                                                           f2b_egress.rule_comment(self.prefix), False, RouterOSTrap)
                        self._egress_cleanup.discard(router["id"])
                        if done:
                            log.info("trafego de saida: regras de log removidas do MikroTik [%s]", router["name"])
                            self.audit("agente.saida_regras", router["name"], {"alteracoes": done})
                    except (RouterOSError, OSError) as e:
                        log.debug("trafego de saida: MikroTik [%s] indisponivel para tirar as regras: %s",
                                  router["name"], e)
            for _ in range(EGRESS_POLL * 2):
                if self._stop:
                    break
                time.sleep(0.5)

    def egress_poll(self, router):
        """Confere as regras de log (a cada 5 min ou quando a lista muda) e le as linhas novas do log."""
        key = "egress:" + router["id"]
        name = router["name"]
        comment = f2b_egress.rule_comment(self.prefix)
        cfg = (self.list_name, tuple(self.families))
        try:
            with self.api(router) as api:
                last = self._egress_checked.get(router["id"])
                if last is None or last[1] != cfg or time.monotonic() - last[0] >= EGRESS_RULES_EVERY:
                    done = f2b_egress.ensure_rules(api.talk, self.families, self.list_name, comment, True, RouterOSTrap)
                    if done:
                        log.info("trafego de saida: regras de log no MikroTik [%s]: %s", name, ", ".join(done))
                        self.audit("agente.saida_regras", name, {"alteracoes": done})
                    logging_rows, _ = api.talk(["/system/logging/print"])
                    if not f2b_egress.memory_logs_firewall(logging_rows):
                        raise RouterOSTrap("o log de firewall nao vai para a memoria do roteador: em System > Logging "
                                           "inclua uma regra topics=firewall action=memory")
                    self._egress_checked[router["id"]] = (time.monotonic(), cfg)
                rows, _ = api.talk(["/log/print", "=.proplist=.id,time,topics,message"])
        except RouterOSTrap as e:
            self._egress_checked.pop(router["id"], None)
            self._health(key, "saida", name, str(e))
            log.warning("trafego de saida: MikroTik [%s]: %s", name, e)
            return
        except (RouterOSError, OSError) as e:  # roteador fora: o alerta do proprio roteador ja aparece
            log.debug("trafego de saida: MikroTik [%s] indisponivel: %s", name, e)
            return
        self._health(key, "saida", name)
        fresh, top = f2b_egress.new_lines(rows, self._egress_last.get(router["id"]))
        if top != self._egress_last.get(router["id"]):
            self._egress_last[router["id"]] = top
            try:
                self.store.set_meta("egress_last", json.dumps(self._egress_last))
            except sqlite3.Error as e:
                log.debug("falha ao gravar o ultimo log lido: %s", e)
        self.on_egress_lines(router, fresh)

    def on_egress_lines(self, router, lines):
        """Linhas novas do log do roteador -> registros (agrupados por origem, destino e porta)."""
        now = int(time.time())
        groups = {}
        for line in lines:
            if "firewall" not in line.get("topics", ""):
                continue
            hit = f2b_egress.parse_line(line.get("message", ""))
            if hit is None:
                continue
            ts = f2b_egress.parse_time(line.get("time", ""), now)
            k = (hit["chain"], hit["src"], hit["dst"], hit["dst_port"], hit["proto"])
            if k in groups:
                g = groups[k]
                g["hits"] += 1
                g["ts"], g["last_ts"] = min(g["ts"], ts), max(g["last_ts"], ts)
            else:
                groups[k] = dict(hit, ts=ts, last_ts=ts, hits=1, router=router["name"],
                                 reason=self._block_reason(hit["dst"]))
        if not groups:
            return []
        rows = sorted(groups.values(), key=lambda r: r["ts"])
        for r in rows:
            log.warning("SAIDA PARA IP BLOQUEADO no MikroTik [%s]: %s%s -> %s%s %s (%s, %s) %dx; bloqueado por: %s",
                        r["router"], r["src"], ":%s" % r["src_port"] if r["src_port"] else "", r["dst"],
                        ":%s" % r["dst_port"] if r["dst_port"] else "", r["proto"], r["chain"],
                        "%s -> %s" % (r["in_if"], r["out_if"]), r["hits"], r["reason"])
        try:
            self.store.egress_add(rows)
        except sqlite3.Error as e:
            self._report_error("banco", "falha ao gravar o trafego de saida em %s: %s" % (self.store.path, e))
        return rows

    def on_unban(self, key, jails, ts=None):
        """O fail2ban liberou um IP: mantem bloqueado no MikroTik pelo periodo de retencao."""
        if not f2b_store.parse_duration(self.settings["router_hold"]):
            return None
        entry = normalize_ip(key)
        if entry is None or self._whitelisted(entry) or entry.version not in self.families:
            return None
        # uma liberacao por ciclo de ban: o log e a sincronizacao podem ver a mesma liberacao
        if str(entry) in self._unban_seen:
            return None
        self._unban_seen.add(str(entry))
        try:
            hold = self.store.hold_unbanned(str(entry), jails, int(ts or time.time()), self.settings)
        except sqlite3.Error as e:
            self._report_error("banco", "falha ao registrar a retencao de %s: %s" % (key, e))
            return None
        if hold:
            log.info("RETIDO no MikroTik: %s ate %s (o fail2ban liberou; reincidencia %d)", hold["ip"],
                     time.strftime("%Y-%m-%d %H:%M", time.localtime(hold["release_at"])), hold["cycles"])
        return hold

    def _detect_unbans(self, banned):
        """Deduz liberacoes do fail2ban entre duas sincronizacoes (sem log, ou evento perdido)."""
        prev, self._hold_prev = self._hold_prev, {k: jails for k, (_ip, jails) in banned.items()}
        self._unban_seen.difference_update(banned)  # banido de novo: a proxima liberacao conta
        if prev is None:
            return
        for key in prev:
            if key not in banned:
                self.on_unban(key, ",".join(sorted(prev[key])))

    def _desired(self):
        """O que deve estar bloqueado nos roteadores: ({chave: (ip_ou_rede, origens)}, fail2ban_ok).

        Se o fail2ban local estiver fora do ar, aplica so as fontes externas, a blacklist e as
        retencoes e sinaliza para nada ser removido."""
        blacklist = self._blacklist()
        remote = self._from_sources()
        try:
            banned = self._from_fail2ban()
        except Fail2banError as e:
            self._health("fail2ban", "fail2ban", "fail2ban local", str(e))
            holds = self._extra()
            if not blacklist and not holds and not remote:
                raise
            self._report_error("fontes", "fail2ban indisponivel; aplicando apenas fontes externas, blacklist e "
                                         "retencoes, nada sera removido: %s" % e)
            return self._merge(remote, blacklist, holds), False
        self._health("fail2ban", "fail2ban", "fail2ban local")
        for key, (ip, jails) in remote.items():
            if key in banned:
                banned[key][1].update(jails)
            else:
                banned[key] = (ip, set(jails))
        self._detect_unbans(banned)  # antes de ler as retencoes: um IP recem-liberado nao sai do roteador
        return self._merge(banned, blacklist, self._extra()), True

    def _live_snapshots(self):
        """Ultima lista boa de cada fonte ativa, sem as que passaram do prazo sem responder."""
        stale = f2b_store.parse_duration(self.settings.get("source_stale"))
        snaps = self.store.source_snapshots()
        now = time.time()
        out = []
        for src in self.sources:
            snap = snaps.get(src["id"])
            if src["enabled"] and src["kind"] == "ssh" and snap is not None \
                    and not (stale and now - snap["fetched_at"] > stale):
                out.append((src, snap))
        return out

    def remote_per_jail(self):
        """Para o painel: [{"jail": "sshd@web01", "source", "source_id", "ips", "replicated"}]."""
        out = []
        for src, snap in self._live_snapshots():
            wanted = set(parse_list(src["jails"]))
            for jail, ips in sorted(snap["jails"].items()):
                out.append({"jail": "%s@%s" % (jail, src["name"]), "source": src["name"], "source_id": src["id"],
                            "ips": ips, "replicated": not wanted or jail in wanted})
        return out

    def _from_sources(self):
        """IPs banidos nas fontes externas: {ip_str: (ip, {"jail@fonte"})}."""
        ignores = self.store.source_ignores()
        desired = {}
        for item in self.remote_per_jail():
            if not item["replicated"]:
                continue
            for raw in item["ips"]:
                ip = normalize_ip(raw)
                if ip is None or is_network(ip):
                    self._log_ignored(raw, "endereco invalido na fonte %s" % item["source"])
                elif (item["source_id"], str(ip)) in ignores:
                    continue  # desbanido no painel: vale de novo quando a fonte parar de manda-lo
                elif self._whitelisted(ip):
                    self._log_ignored(raw, "esta na whitelist")
                elif ip.version not in self.families:
                    self._log_ignored(raw, "IPv6 desabilitado na configuracao")
                else:
                    desired.setdefault(str(ip), (ip, set()))[1].add(item["jail"])
        return desired

    def poll_source(self, src, save=True):
        """Le uma fonte externa. Retorna {jail: [ips]} ou None se falhou."""
        key = "fonte:" + src["id"]
        try:
            per_jail = self.ssh.fetch(src)
        except f2b_sources.SourceError as e:
            self._health(key, "fonte", src["name"], str(e))
            self._report_error(key, "falha ao ler a fonte [%s] %s: %s" % (src["name"], src["host"], e))
            return None
        if not save:
            return per_jail
        try:
            old = self.store.source_snapshots().get(src["id"])
            self.store.save_source_snapshot(src["id"], per_jail)
        except sqlite3.Error as e:
            self._report_error("banco", "falha ao gravar a lista da fonte %s: %s" % (src["name"], e))
            return None
        self._health(key, "fonte", src["name"])
        self._clear_error(key, "fonte [%s] respondendo novamente" % src["name"])

        def by_ip(jails):
            out = {}
            for jail, ips in (jails or {}).items():
                for raw in ips:
                    ip = normalize_ip(raw)
                    out.setdefault(str(ip) if ip is not None else raw, set()).add("%s@%s" % (jail, src["name"]))
            return out
        if old is not None:  # historico: bloqueios e desbloqueios desta fonte
            self._record_diff(by_ip(old["jails"]), by_ip(per_jail), "ban", "unban", src["name"])
        if old is None or old["jails"] != per_jail:
            log.info("fonte [%s]: %d IP(s) banido(s) em %d jail(s)", src["name"],
                     sum(len(v) for v in per_jail.values()), len(per_jail))
            self._sources_changed.set()
        return per_jail

    def _poll_sources(self):
        """Thread: le cada fonte externa no intervalo dela (o SSH nao trava a sincronizacao)."""
        while not self._stop:
            for src in list(self.sources):
                if not src["enabled"] or src["kind"] != "ssh" or time.monotonic() < self._source_next.get(src["id"], 0):
                    continue
                self._source_next[src["id"]] = time.monotonic() + src["interval"]
                try:
                    self.poll_source(src)
                except Exception:
                    log.exception("erro inesperado ao ler a fonte %s", src["name"])
            time.sleep(2)

    def _from_fail2ban(self, per_jail=None):
        """IPs banidos no fail2ban: {ip_str: (ip, jails)}."""
        desired = {}
        for raw, jails in self.f2b.banned(per_jail).items():
            ip = normalize_ip(raw)
            if ip is None or not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
                self._log_ignored(raw, "endereco invalido")
                continue
            if self._whitelisted(ip):
                self._log_ignored(raw, "esta na whitelist")
                continue
            if ip.version not in self.families:
                self._log_ignored(raw, "IPv6 desabilitado na configuracao")
                continue
            desired[str(ip)] = (ip, jails)
        self._last_f2b = {k: jails for k, (_ip, jails) in desired.items()}
        return desired

    def _log_ignored(self, ip, why):
        if ip not in self._ignored_logged:
            log.warning("IGNORADO %s (%s) - nao sera bloqueado no MikroTik", ip, why)
            self._ignored_logged.add(ip)

    def router_rows(self, api):
        """Todas as entradas da address-list no roteador."""
        rows = []
        for fam in self.families:
            res, _ = api.talk([LIST_PATHS[fam] + "/print", "=.proplist=.id,address,comment,timeout,disabled",
                               "?list=" + self.list_name])
            for r in res:
                addr = r.get("address", "")
                ip = normalize_ip(addr)
                comment = r.get("comment", "")
                rows.append(dict(key=str(ip) if ip is not None else addr, entry=ip, family=fam, id=r.get(".id"),
                                 comment=comment, managed=comment.startswith(self.prefix),
                                 timeout=r.get("timeout", ""), disabled=r.get("disabled") == "true"))
        return rows

    def _router_entries(self, api):
        """Retorna (gerenciadas {ip_str: (familia, .id, comentario)}, demais enderecos da lista)."""
        managed, others = {}, set()
        for r in self.router_rows(api):
            if r["managed"]:
                managed[r["key"]] = (r["family"], r["id"], r["comment"])
            else:
                others.add(r["key"])
        return managed, others

    # -- operacoes ----------------------------------------------------------------
    def sync(self, reason="periodica"):
        """Reconciliacao completa com todos os roteadores. Retorna True se nao houve erros."""
        # se fail2ban e blacklist falharem, levanta excecao antes de tocar nos roteadores
        desired, f2b_ok = self._desired()
        self._desired_now = desired
        if f2b_ok:
            self._clear_error("fontes", "fail2ban respondendo novamente")
        ok = f2b_ok
        if not any(r["enabled"] for r in self.routers):
            self._report_error("roteadores", "nenhum roteador ativo cadastrado: cadastre os MikroTiks no painel")
            return False
        self._clear_error("roteadores", "roteador(es) cadastrado(s): %s" % self.describe_routers())
        for router in self.routers:
            if not router["enabled"]:
                continue
            try:
                errors = self._sync_router(router, desired, f2b_ok, reason)
                self._clear_error(router["id"], "comunicacao com o MikroTik [%s] restabelecida" % router["name"])
                self._health(router["id"], "roteador", router["name"])
                ok = ok and errors == 0
            except (RouterOSError, OSError) as e:
                ok = False
                self._health(router["id"], "roteador", router["name"], str(e) or e.__class__.__name__)
                self._report_error(router["id"], "falha ao comunicar com o MikroTik [%s] %s:%s: %s"
                                   % (router["name"], router["host"], router["port"], e))
        return ok

    def _sync_router(self, router, desired, f2b_ok, reason):
        name = router["name"]
        added = removed = errors = 0
        with self.api(router) as api:
            managed, others = self._router_entries(api)
            to_add = sorted(k for k in desired if k not in managed and k not in others)
            to_remove = sorted(k for k in managed if k not in desired) if f2b_ok else []
            stamp = time.strftime("%Y-%m-%d %H:%M:%S")

            for key in to_add:
                ip, jails = desired[key]
                jail_txt = ",".join(sorted(jails))
                words = [LIST_PATHS[ip.version] + "/add", "=list=" + self.list_name, "=address=" + key,
                         "=comment=%s [%s] %s" % (self.prefix, jail_txt, stamp)]
                if self.entry_timeout:
                    words.append("=timeout=" + self.entry_timeout)
                if self.dry_run:
                    log.info("[dry-run] BLOQUEARIA no MikroTik [%s]: %s (jail: %s)", name, key, jail_txt)
                    continue
                try:
                    api.talk(words)
                    added += 1
                    log.info("BLOQUEADO no MikroTik [%s]: %s (jail: %s)", name, key, jail_txt)
                    self.audit("agente.bloqueio", key, {"roteador": name, "origem": jail_txt})
                except RouterOSTrap as e:
                    errors += 1
                    log.error("erro ao bloquear %s no MikroTik [%s]: %s", key, name, e)
                    self.audit("agente.erro", key, {"roteador": name, "operacao": "bloquear", "erro": str(e)})

            for key in to_remove:
                fam, rid, comment = managed[key]
                if self.dry_run:
                    log.info("[dry-run] LIBERARIA no MikroTik [%s]: %s", name, key)
                    continue
                try:
                    api.talk([LIST_PATHS[fam] + "/remove", "=.id=" + rid])
                    removed += 1
                    log.info("LIBERADO no MikroTik [%s]: %s (%s)", name, key, comment)
                    self.audit("agente.liberacao", key, {"roteador": name, "entrada": comment})
                except RouterOSTrap as e:
                    errors += 1
                    log.error("erro ao liberar %s no MikroTik [%s]: %s", key, name, e)
                    self.audit("agente.erro", key, {"roteador": name, "operacao": "liberar", "erro": str(e)})

        level = logging.INFO if (to_add or to_remove or errors) else logging.DEBUG
        log.log(level, "sincronizacao %s [%s]: %d a bloquear (fail2ban, fontes e blacklist), %d no roteador | "
                       "+%d -%d, %d erro(s)", reason, name, len(desired), len(managed) + added - removed,
                added, removed, errors)
        return errors

    def flush(self):
        applied = self.store.get_meta_json("country_applied", {}) or {}
        for router in self.routers:
            if not router["enabled"]:
                continue
            if router["id"] in applied:
                if self.dry_run:
                    log.info("[dry-run] REMOVERIA o bloqueio de paises do MikroTik [%s]", router["name"])
                else:
                    self._country_cleanup(router, applied[router["id"]])
            try:
                with self.api(router) as api:
                    managed, _ = self._router_entries(api)
                    for key, (fam, rid, _comment) in sorted(managed.items()):
                        if self.dry_run:
                            log.info("[dry-run] REMOVERIA do MikroTik [%s]: %s", router["name"], key)
                            continue
                        api.talk([LIST_PATHS[fam] + "/remove", "=.id=" + rid])
                        log.info("REMOVIDO do MikroTik [%s]: %s", router["name"], key)
                log.info("flush [%s] concluido: %d entrada(s) do agente %s", router["name"], len(managed),
                         "seriam removidas" if self.dry_run else "removidas")
            except (RouterOSError, OSError) as e:
                log.error("flush [%s] falhou: %s", router["name"], e)

    def test(self):
        ok = True
        desired = None
        print("configuracao ... OK - %s: %d roteador(es), %d na blacklist, %d na whitelist, %d usuario(s)" % (
            self.store.path, len(self.routers), len(self.blacklist_entries), len(self.whitelist),
            len(self.store.users())))
        blacklist = self._blacklist()
        hold_txt = self.settings["router_hold"]
        print("retencao no MikroTik ... %s" % ("%s apos o unban do fail2ban, %d IP(s) retido(s) agora"
                                                % (hold_txt, len(self._holds())) if hold_txt else "desativada"))
        if not self.routers:
            print("  nenhum roteador cadastrado: cadastre os MikroTiks no painel (aba Roteadores)")
            ok = False
        disc = f2b_http.discover_nginx(self.nginx_cmd)
        print("nginx ... %s" % ("%d log(s) de acesso na configuracao" % len(disc["logs"]) if disc["ok"]
                                else "nao lido (%s)" % disc["error"]))
        for path in self.local_http_logs():
            print("log HTTP local %s ... %s" % (path, "OK" if os.access(path, os.R_OK) else "FALHOU: sem acesso"))
            ok = ok and os.access(path, os.R_OK)
        if self.settings.get("ai_enabled"):
            print("triagem por IA ... ligada, %s a cada %s min (%s)" % (
                self.settings["ai_model"], self.settings["ai_interval"], " ".join(self.ai_cli)))
        for src in self.sources:
            print("fonte [%s] %s@%s:%s ..." % (src["name"], src["username"], src["host"], src["port"]), end=" ",
                  flush=True)
            if not src["enabled"]:
                print("desabilitada")
                continue
            if src["kind"] == "http":
                t = f2b_http.sample(self.ssh, src, seconds=3)
                print(("OK - log %s, %d linha(s) em 3 s%s" % (src["path"], t["lines"],
                                                             (" (%s)" % t["warning"]) if t["warning"] else ""))
                      if t["ok"] else "FALHOU: %s" % t["error"])
                ok = ok and t["ok"]
                continue
            try:
                per_jail = self.ssh.fetch(src)
                print("OK - %d IP(s) em %d jail(s)" % (sum(len(v) for v in per_jail.values()), len(per_jail)))
            except f2b_sources.SourceError as e:
                print("FALHOU: %s" % e)
                ok = False
        print("fail2ban ...", end=" ", flush=True)
        try:
            banned = self._from_fail2ban()
            print("OK - %d IP(s) banido(s) a replicar" % len(banned))
            if ok:
                for key, (ip, jails) in self._from_sources().items():
                    banned.setdefault(key, (ip, set()))[1].update(jails)
                desired = self._merge(banned, blacklist, self._extra())
        except Fail2banError as e:
            print("FALHOU: %s" % e)
            ok = False
        for router in self.routers:
            print("MikroTik [%s] %s:%s ..." % (router["name"], router["host"], router["port"]), end=" ", flush=True)
            if not router["enabled"]:
                print("desabilitado")
                continue
            try:
                with self.api(router) as api:
                    res, _ = api.talk(["/system/resource/print"])
                    info = res[0] if res else {}
                    managed, others = self._router_entries(api)
                print("OK - %s RouterOS %s" % (info.get("board-name", "?"), info.get("version", "?")))
                print("  lista '%s': %d entrada(s) do agente, %d outra(s)"
                      % (self.list_name, len(managed), len(others)))
                if desired is not None:
                    print("  a adicionar: %d   a remover: %d" % (
                        len([k for k in desired if k not in managed and k not in others]),
                        len([k for k in managed if k not in desired])))
            except (RouterOSError, OSError) as e:
                print("FALHOU: %s" % e)
                ok = False
        return ok

    def safe_sync(self, reason):
        try:
            return self.sync(reason)
        except Fail2banError as e:
            self._report_error("fontes", "fail2ban indisponivel, nada foi alterado nos roteadores: %s" % e)
        except BlacklistError as e:
            self._report_error("fontes", "%s; nada foi alterado nos roteadores" % e)
        except Exception:
            log.exception("erro inesperado na sincronizacao")
        return False

    def _report_error(self, key, msg):
        # evita encher o log com o mesmo erro a cada tentativa: repete no maximo a cada 5 min
        last_msg, last_time = self._errors.get(key, (None, 0.0))
        now = time.monotonic()
        if msg != last_msg or now - last_time >= 300:
            log.error("%s (nova tentativa em %ds)", msg, self.retry_delay)
            self._errors[key] = (msg, now)
            self.audit("agente.erro", key, {"erro": msg})

    def _clear_error(self, key, msg):
        if self._errors.pop(key, None) is not None:
            log.info(msg)

    def run_forever(self):
        def on_signal(signum, _frame):
            log.info("sinal %d recebido, encerrando", signum)
            self._stop = True

        signal.signal(signal.SIGTERM, on_signal)
        signal.signal(signal.SIGINT, on_signal)

        # o log passa a ser acompanhado antes da importacao do historico: nada escrito durante ela se perde
        watcher = LogWatcher(self.f2b_log) if self.f2b_log else None
        self.open_events(import_history=True)
        threading.Thread(target=self._poll_sources, daemon=True, name="fontes").start()
        threading.Thread(target=self._watch_local_http, daemon=True, name="http-local").start()
        threading.Thread(target=self._ai_loop, daemon=True, name="ia").start()
        threading.Thread(target=self._own_ips_loop, daemon=True, name="ips-saida").start()
        threading.Thread(target=self._egress_loop, daemon=True, name="trafego-saida").start()
        threading.Thread(target=self._country_loop, daemon=True, name="paises").start()
        self._sync_http_sources()
        self._sync_honeypot()
        self.audit("agente.iniciado", __version__, {"roteadores": self.describe_routers()})
        bl_snapshot = self._blacklist_snapshot()
        f2b_snapshot = None  # so usado sem log do fail2ban: eventos deduzidos entre sincronizacoes
        next_sync = 0.0
        next_housekeeping = next_purge = 0.0
        pending_since = last_event = None
        labels = {"ban": "Ban", "unban": "Unban", "restore": "Restore Ban"}

        while not self._stop:
            now = time.monotonic()
            changed = False
            if watcher is not None:
                rows = []
                for ts, kind, jail, ip in watcher.poll():
                    log.info("fail2ban: [%s] %s %s", jail, labels[kind], ip)
                    key = normalize_ip(ip)
                    rows.append((ts, kind, str(key) if key is not None else ip, jail, "fail2ban"))
                    if kind == "unban":
                        self.on_unban(ip, jail, ts)  # retem no MikroTik antes de sincronizar
                    else:
                        self._unban_seen.discard(str(key) if key is not None else ip)  # novo ciclo de ban
                    changed = True
                self.record(rows)
            if now >= next_housekeeping:  # validades (blacklist e retencoes) e limpeza da auditoria
                next_housekeeping = now + 15
                try:
                    for row in self.store.expire_blacklist():
                        log.info("blacklist: %s expirou", row["entry"])
                    for row in self.store.expire_holds():
                        log.info("retencao de %s no MikroTik terminou", row["ip"])
                        changed = True
                    for row in self.store.expire_http_blocks():
                        log.info("bloqueio por ataque web de %s terminou", row["ip"])
                        self.record([(int(time.time()), "unban", row["ip"], "http:" + row["rule"], row["server"])])
                        changed = True
                    if not f2b_store.parse_duration(self.settings["router_hold"]):
                        for ip_ in self.store.end_active_holds("agente", reason="retencao desligada"):
                            log.info("retencao de %s encerrada: retencao desligada", ip_)
                    if now >= next_purge:
                        next_purge = now + 3600
                        self.store.audit_purge(int(self.settings["audit_retention_days"]))
                        self.store.http_purge(int(self.settings["http_retention_days"]))
                        self.store.egress_purge(int(self.settings["egress_retention_days"]))
                        if self.events is not None and self.events_retention > 0:
                            self.events.purge(self.events_retention)
                except sqlite3.Error as e:
                    self._report_error("banco", "falha ao acessar %s: %s" % (self.store.path, e))
                self._force_reload = True  # forca reler (as remocoes acima sao deste mesmo processo)
            try:
                if self.reload():
                    changed = True
                    self._sync_http_sources()
                    self._sync_honeypot()
                    snapshot = self._blacklist_snapshot()
                    self._record_diff(bl_snapshot, snapshot, "bl-add", "bl-del", BLACKLIST_TAG)
                    bl_snapshot = snapshot
                    self._clear_error("banco", "banco de configuracao acessivel novamente")
            except sqlite3.Error as e:
                self._report_error("banco", "falha ao ler a configuracao em %s: %s" % (self.store.path, e))
            if self._sources_changed.is_set():  # uma fonte externa mandou uma lista diferente
                self._sources_changed.clear()
                changed = True
            if changed:
                last_event = now
                if pending_since is None:
                    pending_since = now

            due_event = pending_since is not None and (
                now - last_event >= self.debounce or now - pending_since >= 10)
            if due_event or now >= next_sync:
                reason = "por evento" if due_event else "periodica"
                pending_since = last_event = None
                ok = self.safe_sync(reason)
                next_sync = time.monotonic() + (self.sync_interval if ok else self.retry_delay)
                if watcher is None and self._last_f2b is not None:
                    if f2b_snapshot is not None:
                        self._record_diff(f2b_snapshot, self._last_f2b, "ban", "unban", "fail2ban")
                    f2b_snapshot = self._last_f2b

            time.sleep(0.5)
        for thread, _src in self._http_threads.values():
            thread.stop()
        for hp in list(self._honeypots.values()):
            hp.stop()
        self.audit("agente.encerrado", __version__)
        log.info("agente finalizado")

    def _blacklist_snapshot(self):
        return {k: set() for k in self._blacklist()}


# --------------------------------------------------------------------------- #
# Configuracao, log e entrada
# --------------------------------------------------------------------------- #
DEFAULTS = {
    "mikrotik": {"name": PRIMARY_ID, "port": "8728", "use_ssl": "no", "timeout": "10", "address_list": "fail2ban",
                 "comment_prefix": "f2b-agent", "entry_timeout": "", "ipv6": "no"},
    "fail2ban": {"client": "/usr/bin/fail2ban-client", "logfile": "/var/log/fail2ban.log", "jails": "",
                 "whitelist": "127.0.0.0/8, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10"},
    "blacklist": {"file": "/etc/f2b-mikrotik/blacklist.txt"},
    "agent": {"sync_interval": "60", "debounce": "2", "retry_delay": "15",
              "logfile": "/var/log/f2b-mikrotik.log", "log_level": "INFO",
              "log_max_bytes": "10485760", "log_backups": "5", "lockfile": "/run/f2b-mikrotik.lock",
              "routers_file": "/etc/f2b-mikrotik/routers.json", "config_db": "/var/lib/f2b-mikrotik/config.db",
              "events_db": "/var/lib/f2b-mikrotik/events.db", "events_retention_days": "365",
              "ssh_client": "/usr/bin/ssh", "ssh_keygen": "/usr/bin/ssh-keygen", "ssh_dir": "/var/lib/f2b-mikrotik/ssh"},
    "http": {"logs": "", "name": "local", "nginx": "nginx"},
    "ai": {"claude": "claude", "run_as": "", "api_key_file": ""},
    "honeypot": {"bind": "0.0.0.0"},
    "web": {"bind": "0.0.0.0", "port": "8088", "username": "admin", "password": "",
            "tls_cert": "", "tls_key": "", "geoip": "yes", "geo_file": "/var/lib/f2b-mikrotik/geo.tsv.gz",
            "geo_provider": "rir", "ipinfo_token": "", "geo_cache_days": "180","ipinfo_url": "",
            "public_url": "", "google_client_id": "", "google_client_secret": ""},
}


def load_config(path):
    cfg = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=(";",))
    cfg.read_dict(DEFAULTS)
    if not cfg.read(path, encoding="utf-8"):
        raise SystemExit("arquivo de configuracao nao encontrado: %s" % path)
    if not cfg["agent"].get("config_db", "").strip():
        raise SystemExit("configuracao: [agent] config_db e obrigatorio")
    return cfg


def reset_password(agent, username):
    """Recuperacao de acesso pelo terminal: redefine a senha (ou cria o usuario como admin)."""
    import getpass
    password = os.environ.get("F2B_NEW_PASSWORD", "")
    generated = False
    if not password and sys.stdin.isatty():
        password = getpass.getpass("nova senha para %s: " % username)
        if password != getpass.getpass("repita a senha: "):
            raise SystemExit("as senhas nao conferem")
    if not password:
        password, generated = f2b_store.secrets.token_urlsafe(12), True
    try:
        agent.store.reset_password(username, password)
    except f2b_store.StoreError as e:
        raise SystemExit(str(e))
    print("senha de %s redefinida%s" % (username, (": " + password) if generated else ""))


def test_ai(agent):
    """--test-ai: valida o claude de ponta a ponta e mostra cada verificacao."""
    print("claude: %s (modelo %s, usuario %s)" % (" ".join(agent.ai_cli), agent.settings["ai_model"],
                                                  agent.ai_run_as or "o deste processo"))
    print("enviando a amostra de teste (2 IPs de documentacao)...", flush=True)
    result = agent.ai_test("teste (terminal)")
    for name, ok, detail in result["checks"]:
        print("  [%s] %s%s" % ("OK" if ok else "FALHOU", name, (": " + detail) if detail else ""))
    if not result["ok"] and result.get("raw"):
        print("resposta do claude (trecho):\n" + result["raw"][-1500:])
    print("resultado: %s (gravado no registro da IA, aba Ataques web)" % ("claude funcionando" if result["ok"]
                                                                          else "FALHOU"))
    return result["ok"]


def setup_logging(cfg, verbose):
    ag = cfg["agent"]
    level = logging.DEBUG if verbose else getattr(logging, ag.get("log_level").upper(), logging.INFO)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")
    log.setLevel(level)
    logfile = ag.get("logfile").strip()
    if logfile:
        fh = logging.handlers.RotatingFileHandler(logfile, maxBytes=ag.getint("log_max_bytes"),
                                                  backupCount=ag.getint("log_backups"), encoding="utf-8")
        fh.setFormatter(fmt)
        log.addHandler(fh)
    if verbose or sys.stderr.isatty() or not logfile:
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        log.addHandler(sh)


def acquire_lock(path):
    try:
        import fcntl
    except ImportError:  # sem fcntl (ex.: Windows) - segue sem trava
        return None
    fh = open(path, "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise SystemExit("outra instancia ja esta em execucao (trava %s)" % path)
    fh.write(str(os.getpid()))
    fh.flush()
    return fh


def main():
    ap = argparse.ArgumentParser(description="Replica os bloqueios do fail2ban para um roteador MikroTik.")
    ap.add_argument("-c", "--config", default="/etc/f2b-mikrotik/config.ini", help="arquivo de configuracao")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="faz uma sincronizacao e sai (modo cron)")
    mode.add_argument("--test", action="store_true", help="testa fail2ban e roteador sem alterar nada")
    mode.add_argument("--flush", action="store_true", help="remove do roteador todas as entradas do agente")
    mode.add_argument("--release", metavar="IP",
                      help="libera um IP bloqueado por ataque web ou honeypot (sem precisar do painel)")
    mode.add_argument("--test-ai", action="store_true",
                      help="testa o claude CLI da triagem por IA com uma amostra conhecida e grava no registro")
    mode.add_argument("--reset-password", metavar="USUARIO",
                      help="redefine a senha de um usuario do painel (cria como admin se nao existir); "
                           "a senha vem de F2B_NEW_PASSWORD, do teclado ou e gerada")
    ap.add_argument("--dry-run", action="store_true", help="mostra o que faria, sem alterar o roteador")
    ap.add_argument("-v", "--verbose", action="store_true", help="log em DEBUG e tambem no terminal")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args()

    cfg = load_config(args.config)
    setup_logging(cfg, args.verbose)  # antes do Agent: a migracao da configuracao registra no log
    agent = Agent(cfg, dry_run=args.dry_run or args.test)

    if args.test:
        sys.exit(0 if agent.test() else 1)
    if args.reset_password:
        return reset_password(agent, args.reset_password)
    if args.test_ai:
        sys.exit(0 if test_ai(agent) else 1)
    if args.release:
        sys.exit(release_cli(agent, args.release))

    lock = acquire_lock(cfg["agent"].get("lockfile"))  # noqa: F841 (mantem a trava ate o fim)

    if args.flush:
        agent.flush()
    elif args.once:
        agent.open_events()
        for src in agent.sources:  # sem a thread das fontes: le cada uma agora
            if src["enabled"] and src["kind"] == "ssh":
                agent.poll_source(src)
        sys.exit(0 if agent.safe_sync("cron") else 1)
    else:
        log.info("f2b-mikrotik %s iniciado: lista=%s jails=%s%s", __version__, agent.list_name,
                 ",".join(sorted(agent.f2b.jails)) or "todas", " [DRY-RUN]" if agent.dry_run else "")
        log.info("roteadores: %s", agent.describe_routers())
        agent.run_forever()


def release_cli(agent, text):
    """--release IP: encerra o bloqueio por ataque web/honeypot; o agente em execucao tira dos MikroTiks."""
    entry = normalize_ip(text)
    if entry is None or is_network(entry):
        print("informe um IP valido")
        return 2
    ip = str(entry)
    web = agent.store.http_release(ip, "linha de comando", "", "liberado pela linha de comando")
    hold = agent.store.hold_release(ip, "linha de comando", "", "liberado pela linha de comando")
    if not (web or hold):
        print("%s nao esta bloqueado por ataque web, honeypot nem retencao" % ip)
        print("(se veio do fail2ban ou da blacklist, desbana no fail2ban ou remova da blacklist)")
        return 1
    print("%s liberado. Com o servico rodando, sai dos MikroTiks em 1 a 2 s." % ip)
    print("Para nao ser bloqueado de novo, inclua-o na whitelist (Configuracoes -> Whitelist).")
    return 0


if __name__ == "__main__":
    main()
