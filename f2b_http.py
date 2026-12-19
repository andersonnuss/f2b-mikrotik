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
import os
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
ODD_QUERY_RE = re.compile(r"""['"<>{}`;|\\]|%00|\.\.""")
GRAY_MAX = 5000      # IPs guardados na zona cinzenta
GRAY_TTL = 6 * 3600  # e por quanto tempo sem novas requisicoes estranhas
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


# host (site) pedido: so existe no log se o log_format tiver $host, $http_host ou $server_name
HOSTNAME_RE = re.compile(r"^(?:localhost|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,63})(?::\d{1,5})?$")
TRAIL_QUOTED_RE = re.compile(r'\s+"((?:[^"\\]|\\.)*)"')
LEAD_HOST_RE = re.compile(r'^(?P<host>[^\s"]+)\s+(?P<rest>\S+ \S+ \S+ \[.*)$', re.S)


def _hit(ip, request, status, ua, host):
    parts = request.split(" ")
    bad = len(parts) != 3 or parts[0] not in METHODS or not parts[1].startswith(("/", "http"))
    return {"ip": ip, "method": parts[0][:16] if parts else "", "path": parts[1] if len(parts) > 1 else request,
            "request": request, "status": int(status), "ua": ua or "", "bad": bad, "host": (host or "")[:255]}


def parse_line(line, fmt_re=None):
    """Linha do log -> dict (ip, method, path, request, status, ua, bad, host) ou None se nao reconhecida.

    Com `fmt_re` (o log_format do nginx compilado por compile_format) le cada campo onde o formato
    diz. Sem ele (log remoto ou extra), usa o combined e reconhece o host nos dois jeitos comuns:
    no comeco da linha (estilo vhost) ou como o ultimo campo entre aspas que parece um nome de site."""
    if fmt_re is not None:
        m = fmt_re.match(line)
        if not m:
            return None
        g = m.groupdict()
        host = g.get("host") or ""
        return _hit(g["ip"], g["request"], g["status"], g.get("ua"), host if host != "-" else "")
    m = LINE_RE.match(line)
    host = ""
    if m:
        for q in reversed(TRAIL_QUOTED_RE.findall(line[m.end():])):
            if HOSTNAME_RE.match(q):
                host = q
                break
    else:
        lead = LEAD_HOST_RE.match(line)
        if lead and HOSTNAME_RE.match(lead.group("host")):
            m = LINE_RE.match(lead.group("rest"))
            host = lead.group("host") if m else ""
    if not m:
        return None
    return _hit(m.group("ip"), m.group("request"), m.group("status"), m.group("ua"), host)


# -- log_format do nginx -> expressao regular -------------------------------------------
VAR_RE = re.compile(r"\$\{?([A-Za-z0-9_]+)\}?")
FIELD_OF = {"remote_addr": "ip", "request": "request", "status": "status", "http_user_agent": "ua",
            "host": "host", "http_host": "host", "server_name": "host", "time_local": "time"}


def compile_format(fmt):
    """Texto do log_format -> regex com os grupos ip, request, status (obrigatorios), ua e host;
    None se o formato nao tiver o necessario. Funciona tambem com formatos JSON (escape=json)."""
    out, seen, pos = [], set(), 0
    for m in VAR_RE.finditer(fmt or ""):
        out.append(re.escape(fmt[pos:m.start()]))
        name = m.group(1)
        quoted = m.start() > 0 and fmt[m.start() - 1] == '"'
        if quoted:
            body = r'(?:[^"\\]|\\.)*'
        elif name == "status":
            body = r"\d{3}"
        elif name == "time_local":
            body = r"[^\]]+"
        else:
            body = r"\S*"
        group = FIELD_OF.get(name)
        if group and group not in seen:
            out.append("(?P<%s>%s)" % (group, body))
            seen.add(group)
        else:
            out.append("(?:%s)" % body)
        pos = m.end()
    out.append(re.escape((fmt or "")[pos:]))
    if not {"ip", "request", "status"} <= seen:
        return None
    try:
        return re.compile("^" + "".join(out), re.S)
    except re.error:
        return None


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
        # zona cinzenta: IPs com requisicoes estranhas que nenhuma regra pegou (para a triagem por IA)
        self.gray = collections.OrderedDict()

    def action(self, rule):
        value = self.settings().get("http_rule_" + rule, "alertar")
        return value if value in ACTIONS else "alertar"

    def _count(self, ip, rule, now, window):
        q = self.windows[ip][rule]
        q.append(now)
        while q and now - q[0] > window:
            q.popleft()
        return len(q)

    def feed(self, server, line, now=None, fmt_re=None):
        """Retorna as deteccoes desta linha (lista, normalmente vazia). `fmt_re`: o log_format do log."""
        now = now or time.time()
        hit = parse_line(line.rstrip("\r\n"), fmt_re)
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
            if found:
                self.gray.pop(hit["ip"], None)  # as regras ja cuidam deste IP
            elif self._odd(hit):
                self._add_gray(server, hit, now)
            out = []
            for rule, reason in found:
                key = (hit["ip"], rule)
                last = self.cooldown.get(key)
                if last and now - last < COOLDOWN:
                    continue
                self.cooldown[key] = now
                out.append({"ts": int(now), "ip": hit["ip"], "rule": rule, "server": server, "reason": reason,
                            "method": hit["method"], "path": hit["path"][:300], "status": status,
                            "ua": hit["ua"][:200], "host": hit["host"], "action": self.action(rule)})
            if now - self._last_prune > 60:
                self._prune(now)
            return out

    @staticmethod
    def _odd(hit):
        """Requisicao estranha, mas abaixo das regras: erro, metodo incomum, URL longa ou com sinais."""
        if hit["status"] >= 400 or hit["bad"] or hit["method"] not in ("GET", "HEAD", "POST"):
            return True
        path = hit["path"]
        return len(path) > 300 or ("?" in path and bool(ODD_QUERY_RE.search(_decoded(path))))

    def _add_gray(self, server, hit, now):
        g = self.gray.pop(hit["ip"], None) or {"ip": hit["ip"], "server": server, "count": 0, "first": int(now),
                                                "lines": collections.deque(maxlen=12), "statuses": collections.Counter()}
        g["count"] += 1
        g["last"] = int(now)
        g["statuses"][hit["status"]] += 1
        g["lines"].append({"method": hit["method"][:16], "path": hit["path"][:240], "status": hit["status"],
                           "ua": hit["ua"][:160], "host": hit["host"]})
        self.gray[hit["ip"]] = g  # mais recente no fim
        while len(self.gray) > GRAY_MAX:
            self.gray.popitem(last=False)

    def take_candidates(self, min_count=3, limit=20, exclude=()):
        """Retira da zona cinzenta os IPs com mais requisicoes estranhas (para uma rodada da triagem)."""
        with self.lock:
            ranked = sorted((g for ip, g in self.gray.items() if g["count"] >= min_count and ip not in exclude),
                            key=lambda g: -g["count"])[:limit]
            for g in ranked:
                del self.gray[g["ip"]]
        return [dict(g, lines=list(g["lines"]), statuses={str(k): v for k, v in g["statuses"].items()})
                for g in ranked]

    def _prune(self, now):
        self._last_prune = now
        for ip in [ip for ip, rules in self.windows.items()
                   if all(not q or now - q[-1] > 900 for q in rules.values())]:
            del self.windows[ip]
        for key in [k for k, t in self.cooldown.items() if now - t > COOLDOWN]:
            del self.cooldown[key]
        for ip in [ip for ip, g in self.gray.items() if now - g["last"] > GRAY_TTL]:
            del self.gray[ip]


# -- descoberta dos logs de acesso na configuracao do nginx (nginx -T) -------------------------
COMBINED = '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"'
EXTRA_LOG_RE = re.compile(r"^/var/log/[A-Za-z0-9_.+-][A-Za-z0-9_./+-]*\.log$")


def extra_log_ok(path):
    """Log extra cadastrado pelo painel: so arquivos .log dentro de /var/log (o agente le como root)."""
    return bool(EXTRA_LOG_RE.match(path or "")) and ".." not in path.split("/") and "//" not in path


def _directives(text):
    """Texto da configuracao -> [(arquivo, [palavras])], respeitando aspas e comentarios."""
    out, current, words, word = [], "", [], None
    quote = None
    for raw in text.splitlines():
        m = re.match(r"^# configuration file (.+):$", raw)
        if m and quote is None:
            current = m.group(1)
            continue
        line = raw + "\n"
        i = 0
        while i < len(line):
            ch = line[i]
            if quote:
                if ch == "\\" and i + 1 < len(line):
                    word += line[i + 1]
                    i += 2
                    continue
                if ch == quote:
                    quote = None
                else:
                    word += ch
            elif ch in "'\"":
                quote, word = ch, word if word is not None else ""
            elif ch == "#":
                break  # comentario ate o fim da linha
            elif ch.isspace() or ch in ";{}":
                if word is not None:
                    words.append(word)
                    word = None
                if ch in ";{}":
                    if words:
                        out.append((current, words))
                    words = []
            else:
                word = (word or "") + ch
            i += 1
        if quote is None and word is not None:
            words.append(word)
            word = None
    return out


def parse_nginx_config(text):
    """Saida do `nginx -T` -> [{path, format, compatible, file, reason}] dos access_log."""
    formats = {"combined": COMBINED}
    logs = []
    for file, words in _directives(text):
        if words[0] == "log_format" and len(words) >= 3:
            rest = words[2:]
            if rest and rest[0].startswith("escape="):
                rest = rest[1:]
            formats[words[1]] = "".join(rest)  # o nginx junta as partes do formato sem separador
        elif words[0] == "access_log" and len(words) >= 2:
            logs.append((file, words[1:]))
    found = {}
    for file, args in logs:
        path = args[0]
        fmt = args[1] if len(args) > 1 and "=" not in args[1] else "combined"
        if path == "off":
            continue
        item = {"path": path, "format": fmt, "file": file, "compatible": True, "reason": "",
                "pattern": formats.get(fmt, ""), "host": False}
        if path.startswith("syslog:") or path.startswith("memory:"):
            item.update(compatible=False, reason="envia para %s, não grava arquivo" % path.split(":")[0])
        elif "$" in path:
            item.update(compatible=False, reason="caminho com variável")
        elif not path.startswith("/"):
            item.update(compatible=False, reason="caminho relativo")
        elif fmt not in formats:
            item.update(compatible=False, reason="log_format %s não encontrado" % fmt)
        elif compile_format(formats[fmt]) is None:
            item.update(compatible=False, reason="log_format %s não tem $remote_addr, $request e $status" % fmt)
        else:
            item["host"] = "host" in compile_format(formats[fmt]).groupindex  # o log traz o site pedido
        prev = found.get(path)
        if prev is None or (item["compatible"] and not prev["compatible"]):
            found[path] = item
    return sorted(found.values(), key=lambda x: x["path"])


def discover_nginx(cmd, timeout=20):
    """Roda `nginx -T` e devolve {ok, error, logs, ts}."""
    try:
        p = subprocess.run(list(cmd) + ["-T"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, errors="replace", timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"ok": False, "error": "nao foi possivel executar o nginx: %s" % e, "logs": [], "ts": int(time.time())}
    if p.returncode != 0 or not p.stdout.strip():
        err = (p.stderr or "").strip().splitlines()
        return {"ok": False, "error": err[-1] if err else "nginx -T retornou %d" % p.returncode, "logs": [],
                "ts": int(time.time())}
    logs = parse_nginx_config(p.stdout)
    for item in logs:
        item["exists"] = os.path.exists(item["path"])
    return {"ok": True, "error": "", "logs": logs, "ts": int(time.time())}


def authorized_keys_line(public_key, path="/var/log/nginx/access.log"):
    return ('command="tail -n 0 -F %s",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding %s'
            % (path, public_key.strip()))


class RemoteLog(threading.Thread):
    """Acompanha o log de um servidor remoto por SSH (tail -F) e entrega cada linha a `on_line`.
    Reconecta sozinho; `on_state(erro_ou_None)` informa a saude da conexao."""

    def __init__(self, ssh, source, on_line, on_state, remote=None):
        super().__init__(daemon=True, name="%s-%s" % (source.get("kind", "http"), source["name"]))
        self.ssh, self.source = ssh, source
        self.remote = remote or ["tail", "-n", "0", "-F", source["path"]]
        self.on_line, self.on_state = on_line, on_state
        self.stopped = threading.Event()
        self.proc = None

    def command(self):
        return self.ssh.base_command(self.source, ["-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=3"]) \
            + list(self.remote)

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
