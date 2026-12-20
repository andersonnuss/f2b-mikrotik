#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
f2b-mikrotik sensor - honeypot remoto: um servidor em outra regiao roda so o honeypot (f2b_honeypot.py
--sensor), que grava cada conexao como uma linha JSON. O agente central le esse arquivo por SSH
(tail -F, como os logs do nginx) e decide aqui o que bloquear: whitelist, IPs de saida da rede,
modo observar/bloquear e tempo de bloqueio valem para todos os sensores.

Instalacao com senha de uso unico: o painel entra uma vez no servidor com usuario e senha (o
OpenSSH le a senha por SSH_ASKPASS, sem programas extras), instala o sensor como servico, cria o
usuario restrito e grava a chave do agente presa ao `tail` do arquivo. A senha nao e gravada em
lugar nenhum; dali em diante o agente entra so com a chave.
"""

import base64
import ipaddress
import json
import os
import re
import shlex
import stat
import subprocess
import tempfile

import f2b_honeypot

SENSOR_USER = "f2bhp"
SENSOR_LOG = "/var/log/f2b-honeypot/hits.jsonl"
SENSOR_DIR = "/opt/f2b-honeypot"
SENSOR_BACKLOG = 1000  # linhas relidas a cada conexao: cobre o que chegou enquanto o SSH estava fora
MAX_LINE = 8192
TEXT_LIMITS = {"protocol": 10, "method": 10, "path": 300, "host": 255, "ua": 200, "detail": 300}
INSTALL_TIMEOUT = 120
ADMIN_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")


def tail_command(path):
    return ["tail", "-n", str(SENSOR_BACKLOG), "-F", path]


def authorized_keys_line(public_key, path=SENSOR_LOG):
    return ('command="%s",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding %s'
            % (" ".join(tail_command(path)), public_key.strip()))


def parse_line(line):
    """Linha do sensor -> dict pronto para o agente, ou None se nao for uma linha valida."""
    line = line.strip()
    if not line or len(line) > MAX_LINE or not line.startswith("{"):
        return None
    try:
        data = json.loads(line)
        ip = str(ipaddress.ip_address(str(data["ip"]).split("%")[0]))
        ts = int(data["ts"])
        port = int(data.get("port") or 0)
        src_port = data.get("src_port")
        src_port = int(src_port) if src_port is not None else None
        size = max(0, int(data.get("bytes") or 0))
    except (ValueError, TypeError, KeyError, AttributeError):
        return None
    if not 0 < port <= 65535 or ts <= 0:
        return None
    out = {"ip": ip, "ts": ts, "port": port, "src_port": src_port, "bytes": size}
    for key, limit in TEXT_LIMITS.items():
        value = data.get(key)
        out[key] = "" if value is None else str(value)[:limit]
    if out["protocol"] not in ("http", "tls", "ssh", "tcp"):
        out["protocol"] = "tcp"
    return out


def parse_status(line):
    """Linha de estado de uma porta gravada pelo sensor -> {ts, port, ok, error} ou None."""
    if '"status"' not in line or len(line) > MAX_LINE:
        return None
    try:
        data = json.loads(line)
        if not isinstance(data, dict) or data.get("type") != "status":
            return None
        port, ts = int(data.get("port") or 0), int(data.get("ts") or 0)
    except (ValueError, TypeError):
        return None
    if not 0 < port <= 65535 or ts <= 0:
        return None
    error = "" if data.get("ok") else (str(data.get("error") or "nao abriu")[:300])
    return {"ts": ts, "port": port, "ok": not error, "error": error}


# confere, depois de reiniciar o servico, o estado que o sensor gravou para cada porta
# (python3 ja e requisito; compativel com python 3.5)
PORT_CHECK = r"""
import json, sys, time
log, since, ports = sys.argv[1], int(sys.argv[2]), [int(p) for p in sys.argv[3:]]
state = {}
end = time.time() + 10
while time.time() < end:
    try:
        with open(log, "rb") as fh:
            fh.seek(0, 2)
            fh.seek(max(0, fh.tell() - 262144))
            lines = fh.read().decode("ascii", "replace").splitlines()
    except OSError:
        lines = []
    for line in lines:
        if '"status"' not in line:
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if d.get("type") == "status" and int(d.get("ts") or 0) >= since and d.get("port") in ports:
            state[d["port"]] = "" if d.get("ok") else (d.get("error") or "nao abriu")
    if len(state) == len(ports):
        break
    time.sleep(1)
for p in ports:
    if p not in state:
        print("F2B-PORTA %d ? o sensor nao informou o estado desta porta" % p)
    elif state[p]:
        print("F2B-PORTA %d erro %s" % (p, state[p].replace("\n", " ")[:300]))
    else:
        print("F2B-PORTA %d ok" % p)
"""


# -- instalacao (senha de uso unico) -------------------------------------------------------
UNIT = """[Unit]
Description=f2b-mikrotik - honeypot (modo sensor)
After=network-online.target
Wants=network-online.target

[Service]
User={user}
ExecStart=/usr/bin/env python3 {dir}/f2b_honeypot.py --sensor --bind {bind} --port {port} --log {log}
{caps}Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
ReadWritePaths={logdir}

[Install]
WantedBy=multi-user.target
"""


def install_script(source, public_key, honeypot_code):
    """Script (sh, como root) que instala ou atualiza o sensor no servidor remoto."""
    path = source["path"] or SENSOR_LOG
    ports = f2b_honeypot.parse_ports(source["listen_port"])
    port = ",".join(str(p) for p in ports)
    logdir = os.path.dirname(path) if "/" in path else "/var/log/f2b-honeypot"
    q = shlex.quote
    # porta abaixo de 1024 (ex.: 23, 445) precisa so desta capacidade; o usuario continua sem root
    caps = ("AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
            if ports[0] < 1024 else "")
    unit = UNIT.format(user=SENSOR_USER, dir=SENSOR_DIR, bind="0.0.0.0", port=port, log=path, logdir=logdir,
                       caps=caps)
    code64 = base64.b64encode(honeypot_code.encode("utf-8")).decode("ascii")
    unit64 = base64.b64encode(unit.encode("utf-8")).decode("ascii")
    keys64 = base64.b64encode((authorized_keys_line(public_key, path) + "\n").encode("ascii")).decode("ascii")
    return "\n".join([
        "set -e",
        "U=%s; LOG=%s; LOGDIR=%s; DIR=%s; PORTS=%s" % (SENSOR_USER, q(path), q(logdir), SENSOR_DIR,
                                                       q(" ".join(str(p) for p in ports))),
        'fail() { echo "F2B-ERRO: $*"; exit 3; }',
        '[ "$(id -u)" = 0 ] || fail "precisa de root (use o root ou um usuario com sudo)"',
        'command -v python3 >/dev/null 2>&1 || fail "python3 nao encontrado (instale: apt install python3)"',
        'command -v systemctl >/dev/null 2>&1 || fail "systemd nao encontrado"',
        'command -v base64 >/dev/null 2>&1 || fail "base64 nao encontrado"',
        'id -u "$U" >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/f2b-honeypot '
        '--shell /bin/sh "$U"',
        "usermod -p '*' \"$U\"  # sem senha, mas nao bloqueado (o sshd recusa conta bloqueada)",
        'H=$(getent passwd "$U" | cut -d: -f6)',
        '[ -n "$H" ] || fail "nao foi possivel achar a pasta do usuario $U"',
        'mkdir -p "$DIR" "$LOGDIR" "$H/.ssh"',
        "echo %s | base64 -d > \"$DIR/f2b_honeypot.py.new\"" % code64,
        'mv "$DIR/f2b_honeypot.py.new" "$DIR/f2b_honeypot.py"',
        'chown -R root:root "$DIR"; chmod 755 "$DIR"; chmod 644 "$DIR/f2b_honeypot.py"',
        'touch "$LOG"; chown "$U": "$LOGDIR" "$LOG"; chmod 750 "$LOGDIR"; chmod 640 "$LOG"',
        "echo %s | base64 -d > \"$H/.ssh/authorized_keys\"" % keys64,
        'chown -R "$U": "$H/.ssh"; chmod 700 "$H/.ssh"; chmod 600 "$H/.ssh/authorized_keys"',
        "echo %s | base64 -d > /etc/systemd/system/f2b-honeypot.service" % unit64,
        "systemctl daemon-reload",
        "systemctl enable f2b-honeypot >/dev/null 2>&1",
        "T0=$(date +%s)",
        "systemctl restart f2b-honeypot",
        "sleep 2",
        'if ! systemctl is-active --quiet f2b-honeypot; then',
        '  echo "F2B-ERRO: o servico f2b-honeypot nao subiu:"; journalctl -u f2b-honeypot -n 5 --no-pager -o cat; exit 4',
        "fi",
        "echo %s | base64 -d > \"$DIR/check_ports.py\"" % base64.b64encode(PORT_CHECK.encode("ascii")).decode("ascii"),
        'python3 "$DIR/check_ports.py" "$LOG" "$T0" $PORTS || true',
        'if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then',
        '  for P in $PORTS; do ufw allow "$P/tcp" >/dev/null; done && echo "F2B-UFW"',
        "fi",
        'echo "F2B-OK $(python3 -V 2>&1)"',
        ""])


def remote_command(script, admin_user):
    """Comando passado ao ssh: o script vai em base64 no proprio comando (a entrada fica so para a
    senha do sudo, que o sudo le e descarta; se o sudo nao pedir senha, ela nao vai a lugar nenhum)."""
    inner = "echo %s | base64 -d | sh" % base64.b64encode(script.encode("utf-8")).decode("ascii")
    if admin_user == "root":
        return "sh -c %s" % shlex.quote(inner)
    return "sudo -S -p '' sh -c %s" % shlex.quote(inner)


def install(ssh, source, admin_user, password, honeypot_code, admin_port=None):
    """Entra uma vez com usuario e senha e instala o sensor. Retorna {ok, error|ufw, output}."""
    if not ADMIN_USER_RE.match(admin_user or ""):
        return {"ok": False, "error": "usuario invalido"}
    if not password or len(password) > 1024 or "\n" in password or "\r" in password:
        return {"ok": False, "error": "informe a senha"}
    public_key = ssh.ensure_key()
    if not public_key:
        return {"ok": False, "error": "a chave do agente nao foi gerada"}
    script = install_script(source, public_key, honeypot_code)
    if source.get("username") != SENSOR_USER:
        return {"ok": False, "error": "o usuario de leitura da fonte deve ser %s" % SENSOR_USER}
    login = dict(source, username=admin_user, port=int(admin_port or source["port"]))
    fd, askpass = tempfile.mkstemp(prefix="askpass-", suffix=".sh", dir=ssh.dir)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write('#!/bin/sh\nprintf "%s\\n" "$F2B_SSH_SECRET"\n')
        os.chmod(askpass, stat.S_IRWXU)
        env = dict(os.environ, SSH_ASKPASS=askpass, SSH_ASKPASS_REQUIRE="force", DISPLAY=os.environ.get("DISPLAY", ":0"),
                   F2B_SSH_SECRET=password)
        cmd = ssh.password_command(login) + [remote_command(script, admin_user)]
        try:
            p = subprocess.run(cmd, input=(password + "\n") if admin_user != "root" else "", env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                               errors="replace", timeout=INSTALL_TIMEOUT, start_new_session=True)
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "sem resposta em %d s" % INSTALL_TIMEOUT}
        except OSError as e:
            return {"ok": False, "error": "nao foi possivel executar o ssh: %s" % e}
    finally:
        try:
            os.unlink(askpass)
        except OSError:
            pass
    out = (p.stdout or "").replace(password, "***")
    err = (p.stderr or "").replace(password, "***")
    lines = [x.strip() for x in out.splitlines() if x.strip()]
    if any(x.startswith("F2B-OK") for x in lines):
        ports_ok, ports_failed = [], []
        for x in lines:
            m = re.match(r"^F2B-PORTA (\d+) (ok|erro|\?)\s*(.*)$", x)
            if m:
                if m.group(2) == "ok":
                    ports_ok.append(int(m.group(1)))
                else:
                    ports_failed.append({"port": int(m.group(1)), "error": m.group(3)})
        return {"ok": True, "ufw": "F2B-UFW" in lines, "output": lines[-1], "ports_ok": ports_ok,
                "ports_failed": ports_failed}
    for i, x in enumerate(lines):
        if x.startswith("F2B-ERRO:"):
            extra = lines[i + 1:i + 6]  # ex.: as ultimas linhas do journal do servico
            return {"ok": False, "error": x[len("F2B-ERRO:"):].strip() + (" " + " | ".join(extra) if extra else "")}
    err_lines = [x for x in err.splitlines() if x.strip()]
    text = err_lines[-1] if err_lines else (lines[-1] if lines else "ssh retornou %s" % p.returncode)
    low = text.lower()
    if "permission denied" in low:
        text = "usuario ou senha recusados pelo servidor (ou o login por senha esta desligado no sshd)"
    elif "sudo" in low and ("password" in low or "senha" in low or "incorrect" in low):
        text = "o sudo recusou a senha: %s" % text
    elif "not in the sudoers" in low:
        text = "o usuario %s nao pode usar sudo" % admin_user
    return {"ok": False, "error": text}


def sample(ssh, source, seconds=4):
    """Teste de um sensor: conecta, le as ultimas linhas e diz o que chegou."""
    import f2b_http  # noqa: PLC0415 - evita import circular no carregamento
    reader = f2b_http.RemoteLog(ssh, source, None, None, remote=tail_command(source["path"] or SENSOR_LOG))
    try:
        ssh.ensure_key()
        p = subprocess.Popen(reader.command(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, universal_newlines=True, errors="replace")
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": "nao foi possivel executar o ssh: %s" % e}
    try:
        out, err = p.communicate(timeout=seconds)
        finished = True
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
        finished = False
    lines = [x for x in out.splitlines() if x.strip()]
    hits = [h for h in (parse_line(x) for x in lines) if h]
    if finished and not lines:
        err_lines = (err or "").strip().splitlines()
        return {"ok": False, "error": err_lines[-1] if err_lines else "conexao encerrada (ssh retornou %s)" % p.returncode}
    warn = (err or "").strip().splitlines()
    return {"ok": True, "lines": len(lines), "parsed": len(hits),
            "last_ts": max((h["ts"] for h in hits), default=None), "warning": warn[-1] if warn else ""}
