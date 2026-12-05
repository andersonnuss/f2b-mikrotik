#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
f2b-mikrotik http - analise dos logs de acesso do nginx (ou de outro servidor HTTP no formato
"combined") para detectar atividade maliciosa: sondagem de caminhos sensiveis, injecao na URL,
scanners conhecidos, excesso de erros, forca bruta em login e requisicoes malformadas.

Cada deteccao vira um alerta no painel. Por regra, o administrador escolhe "alertar" (padrao,
para calibrar) ou "bloquear" (o IP vai para os MikroTiks por um tempo, que dobra na reincidencia).

Os logs sao lidos de dois jeitos, sem nada a instalar:
  * local: o arquivo, acompanhado como tail -F ([http] logs no config.ini);
  * remoto: por SSH, com `tail -n 0 -F <arquivo>`, usando a mesma chave das fontes externas.
    No servidor remoto a chave fica presa a esse comando, num usuario que so le os logs.
"""

import collections
import ipaddress
import re
import subprocess
import threading
import time
import urllib.parse

# formato "combined" do nginx (o "main" padrao tem ainda "$http_x_forwarded_for" no fim, ignorado)
LINE_RE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) \S+'
                     r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?')
METHODS = {"GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS"}

PROBE_RE = re.compile(
    r"(?:/\.env\b|/\.git/|/\.svn/|/\.hg/|/\.aws/|/\.ssh/|/\.htpasswd|/\.ds_store|/\.vscode/|/\.idea/"
    r"|/wp-login\.php|/xmlrpc\.php|/wp-admin|/wp-content/|/wp-includes/|/wp-config|/phpmyadmin|/pma/|/myadmin"
    r"|/adminer|/vendor/phpunit|/eval-stdin\.php|/cgi-bin/|/boaform|/hnap1|/actuator|/server-status"
    r"|/solr/|/manager/html|/owa/|/autodiscover/|/remote/login|/sslvpn|/geoserver|/telescope/|/_ignition/"
    r"|/backup\.(?:sql|zip|tar)|/dump\.sql|/database\.sql|/shell\.php|/config\.php\.bak|/\.bash_history)",
    re.I)
INJECTION_RE = re.compile(
    r"(?:union(?:\s|\+|/\*.*?\*/)+(?:all(?:\s|\+)+)?select|select.{1,80}from.{1,80}information_schema"
    r"|'\s*(?:or|and)\s*'?\d+'?\s*=\s*'?\d+|\bsleep\(\s*\d+\s*\)|benchmark\(|waitfor\s+delay"
    r"|<script|javascript:|onerror\s*=|onload\s*=|\.\./\.\./|/etc/passwd|/proc/self/environ|c:\\windows"
    r"|\$\{jndi:|\$\{\$\{|;\s*(?:wget|curl)\s|\|\s*(?:sh|bash)\b|`[^`]*`|\$\((?:wget|curl|id|uname)"
    r"|/bin/(?:sh|bash)\b|cmd\.exe|base64_decode\(|php://(?:input|filter)|allow_url_include|auto_prepend_file)",
    re.I)
SCANNER_RE = re.compile(
    r"(?:sqlmap|nikto|nuclei|masscan|zgrab|wpscan|gobuster|dirbuster|feroxbuster|\bffuf\b|nmap|acunetix|nessus"
    r"|openvas|w3af|whatweb|\bhydra\b|jaeles|l9explore|l9tcpid|censysinspect|expanse|netsystemsresearch|odin\.io)",
    re.I)
WP_LOGIN_RE = re.compile(r"^/(?:wp-login\.php|xmlrpc\.php)", re.I)

# regras: nome -> (rotulo, descricao)
RULES = collections.OrderedDict([
    ("sondagem", ("sondagem de caminhos", "pede arquivos e painéis sensíveis que não existem aqui "
                                          "(.env, .git, wp-login, phpmyadmin, phpunit...)")),
    ("injecao", ("injeção na URL", "SQL injection, XSS, path traversal, Log4Shell ou comandos na URL")),
    ("scanner", ("scanner conhecido", "User-Agent de ferramenta de varredura (sqlmap, nikto, nuclei, masscan...)")),
    ("erros", ("excesso de erros", "muitas respostas 4xx em pouco tempo (varredura de diretórios)")),
    ("login", ("força bruta em login", "muitos POST recusados (401/403/429) ou em wp-login/xmlrpc")),
    ("malformada", ("requisição malformada", "requisições inválidas: status 400, método estranho, lixo binário")),
])
ACTIONS = ("desligada", "alertar", "bloquear")
COOLDOWN = 600  # uma deteccao por IP e regra a cada 10 min (as seguintes so somam)

# redes da Cloudflare (o IP no log seria o do proxy, nunca o do atacante)
CLOUDFLARE = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32")]


def proxy_kind(ip):
    """'cloudflare', 'privado' ou None: IPs que nunca sao bloqueados automaticamente."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "invalido"
    if any(addr.version == n.version and addr in n for n in CLOUDFLARE):
        return "cloudflare"
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
        return "privado"
    return None


def parse_line(line):
    """Linha do log -> dict (ip, method, path, proto, status, ua, bad) ou None se nao reconhecida."""
    m = LINE_RE.match(line)
    if not m:
        return None
    request = m.group("request")
    parts = request.split(" ")
    bad = len(parts) != 3 or parts[0] not in METHODS or not parts[1].startswith(("/", "http"))
    return {"ip": m.group("ip"), "method": parts[0][:16] if parts else "", "path": parts[1] if len(parts) > 1 else request,
            "request": request, "status": int(m.group("status")), "ua": m.group("ua") or "", "bad": bad}


def _decoded(path):
    once = urllib.parse.unquote_plus(path)
    return once + " " + urllib.parse.unquote_plus(once)  # pega tambem a codificacao dupla (%252e)


class Analyzer:
    """Aplica as regras linha a linha. `settings()` devolve as configuracoes atuais (do banco)."""

    def __init__(self, settings):
        self.settings = settings
        self.lock = threading.Lock()
        self.windows = collections.defaultdict(lambda: collections.defaultdict(collections.deque))
        self.cooldown = {}
        self.lines = self.parsed = 0
        self._last_prune = time.time()

    def action(self, rule):
        value = self.settings().get("http_rule_" + rule, "alertar")
        return value if value in ACTIONS else "alertar"

    def _count(self, ip, rule, now, window):
        q = self.windows[ip][rule]
        q.append(now)
        while q and now - q[0] > window:
            q.popleft()
        return len(q)

    def feed(self, server, line, now=None):
        """Retorna as deteccoes desta linha (lista, normalmente vazia)."""
        now = now or time.time()
        hit = parse_line(line.rstrip("\r\n"))
        with self.lock:
            self.lines += 1
            if hit is None:
                return []
            self.parsed += 1
            s = self.settings()
            found = []
            path, status = hit["path"], hit["status"]
            if self.action("sondagem") != "desligada" and status in (400, 401, 403, 404, 405, 444) \
                    and PROBE_RE.search(path):
                n = self._count(hit["ip"], "sondagem", now, 600)
                if n >= int(s.get("http_probe_count", 2)):
                    found.append(("sondagem", "%d pedido(s) de caminhos sensíveis em 10 min" % n))
            if self.action("injecao") != "desligada" and INJECTION_RE.search(_decoded(path)):
                found.append(("injecao", "padrão de ataque na URL"))
            if self.action("scanner") != "desligada" and hit["ua"] and SCANNER_RE.search(hit["ua"]):
                found.append(("scanner", "User-Agent de scanner"))
            if self.action("erros") != "desligada" and 400 <= status < 500:
                window = int(s.get("http_errors_window", 60))
                n = self._count(hit["ip"], "erros", now, window)
                if n >= int(s.get("http_errors_count", 30)):
                    found.append(("erros", "%d respostas 4xx em %d s" % (n, window)))
            if self.action("login") != "desligada" and hit["method"] == "POST" and (
                    status in (401, 403, 429) or WP_LOGIN_RE.match(path)):
                window = int(s.get("http_login_window", 300))
                n = self._count(hit["ip"], "login", now, window)
                if n >= int(s.get("http_login_count", 10)):
                    found.append(("login", "%d tentativas de login em %d s" % (n, window)))
            if self.action("malformada") != "desligada" and (hit["bad"] or status == 400):
                n = self._count(hit["ip"], "malformada", now, 300)
                if n >= 3:
                    found.append(("malformada", "%d requisições malformadas em 5 min" % n))
            out = []
            for rule, reason in found:
                key = (hit["ip"], rule)
                last = self.cooldown.get(key)
                if last and now - last < COOLDOWN:
                    continue
                self.cooldown[key] = now
                out.append({"ts": int(now), "ip": hit["ip"], "rule": rule, "server": server, "reason": reason,
                            "method": hit["method"], "path": hit["path"][:300], "status": status,
                            "ua": hit["ua"][:200], "action": self.action(rule)})
            if now - self._last_prune > 60:
                self._prune(now)
            return out

    def _prune(self, now):
        self._last_prune = now
        for ip in [ip for ip, rules in self.windows.items()
                   if all(not q or now - q[-1] > 900 for q in rules.values())]:
            del self.windows[ip]
        for key in [k for k, t in self.cooldown.items() if now - t > COOLDOWN]:
            del self.cooldown[key]


def authorized_keys_line(public_key, path="/var/log/nginx/access.log"):
    return ('command="tail -n 0 -F %s",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding %s'
            % (path, public_key.strip()))


class RemoteLog(threading.Thread):
    """Acompanha o log de um servidor remoto por SSH (tail -F) e entrega cada linha a `on_line`.
    Reconecta sozinho; `on_state(erro_ou_None)` informa a saude da conexao."""

    def __init__(self, ssh, source, on_line, on_state):
        super().__init__(daemon=True, name="http-" + source["name"])
        self.ssh, self.source = ssh, source
        self.on_line, self.on_state = on_line, on_state
        self.stopped = threading.Event()
        self.proc = None

    def command(self):
        return self.ssh.base_command(self.source, ["-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=3"]) \
            + ["tail", "-n", "0", "-F", self.source["path"]]

    def stop(self):
        self.stopped.set()
        if self.proc is not None:
            try:
                self.proc.terminate()
            except OSError:
                pass

    def run(self):
        delay = 15
        while not self.stopped.is_set():
            started = time.time()
            ok_reported = False
            try:
                self.ssh.ensure_key()
                self.proc = subprocess.Popen(self.command(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                             stderr=subprocess.PIPE, universal_newlines=True, errors="replace")
                timer = threading.Timer(5, lambda: self.proc.poll() is None and not self.stopped.is_set()
                                        and self.on_state(None))
                timer.daemon = True
                timer.start()
                for line in self.proc.stdout:
                    if self.stopped.is_set():
                        break
                    if not ok_reported:
                        ok_reported = True
                        self.on_state(None)
                    self.on_line(self.source, line)
                timer.cancel()
                self.proc.wait(timeout=10)
                err = (self.proc.stderr.read() or "").strip().splitlines()
                msg = err[-1] if err else "conexao encerrada (ssh retornou %s)" % self.proc.returncode
            except Exception as e:  # noqa: BLE001 - qualquer falha so reinicia a conexao
                msg = "falha ao ler o log por SSH: %s" % e
            if self.stopped.is_set():
                break
            self.on_state(msg)
            if time.time() - started > 120:
                delay = 15  # ficou conectado um bom tempo: volta a tentar rapido
            self.stopped.wait(delay)
            delay = min(delay * 2, 300)


def sample(ssh, source, seconds=5):
    """Teste de uma fonte de log: conecta, le por alguns segundos e diz o que chegou."""
    cmd = RemoteLog(ssh, source, None, None).command()
    try:
        ssh.ensure_key()
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             universal_newlines=True, errors="replace")
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": "nao foi possivel executar o ssh: %s" % e}
    try:
        out, err = p.communicate(timeout=seconds)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
        lines = [x for x in out.splitlines() if x.strip()]
        parsed = [x for x in lines if parse_line(x)]
        warn = (err or "").strip().splitlines()  # ex.: tail: cannot open '...' (o tail continua tentando)
        return {"ok": True, "lines": len(lines), "parsed": len(parsed), "sample": lines[-3:],
                "warning": warn[-1] if warn else ""}
    err_lines = (err or "").strip().splitlines()
    return {"ok": False, "error": err_lines[-1] if err_lines else "conexao encerrada (ssh retornou %s)" % p.returncode}
