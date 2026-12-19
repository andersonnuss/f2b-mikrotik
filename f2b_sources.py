#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
f2b-mikrotik sources - fontes externas de fail2ban: outros servidores Linux, lidos por SSH.

Nada e instalado no servidor remoto. O agente usa o cliente `ssh` do sistema (OpenSSH) com uma
chave propria, gerada na primeira vez em [agent] ssh_dir, e executa `fail2ban-client banned`.
No servidor remoto a chave fica presa a esse unico comando no authorized_keys:

    command="sudo -n /usr/bin/fail2ban-client banned",no-pty,no-port-forwarding,... ssh-ed25519 AAAA...

Assim, mesmo que a chave vaze, ela so serve para listar os IPs banidos. A chave do servidor e
gravada na primeira conexao (known_hosts proprio) e conferida nas seguintes.
"""

import ast
import os
import re
import shlex
import subprocess

MAX_IPS = 200000  # trava de seguranca contra uma resposta absurda


class SourceError(Exception):
    """Falha ao ler uma fonte; a mensagem vai para o log, a auditoria e o painel."""


def remote_command(username):
    """Comando executado no servidor remoto (ignorado se o authorized_keys forcar o seu)."""
    return ["fail2ban-client", "banned"] if username == "root" else ["sudo", "-n", "fail2ban-client", "banned"]


def authorized_keys_line(public_key, username="f2b"):
    cmd = "/usr/bin/fail2ban-client banned" if username == "root" else "sudo -n /usr/bin/fail2ban-client banned"
    return ('command="%s",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding %s'
            % (cmd, public_key.strip()))


def parse_banned(text):
    """Saida do `fail2ban-client banned` (>= 0.11.2) -> {jail: [ips]}."""
    try:
        data = ast.literal_eval(text.strip())
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        raise SourceError("resposta inesperada do fail2ban-client (o servidor remoto precisa do fail2ban 0.11.2 "
                          "ou mais novo): %s" % _short(text))
    if not isinstance(data, list) or not all(isinstance(i, dict) for i in data):
        raise SourceError("resposta inesperada do fail2ban-client: %s" % _short(text))
    per_jail, total = {}, 0
    for item in data:
        for jail, ips in item.items():
            if not isinstance(ips, (list, tuple)) or not re.match(r"^[A-Za-z0-9_.-]{1,64}$", str(jail)):
                raise SourceError("resposta inesperada do fail2ban-client: jail %r" % (jail,))
            per_jail[str(jail)] = sorted({str(ip) for ip in ips})
            total += len(per_jail[str(jail)])
    if total > MAX_IPS:
        raise SourceError("a fonte mandou %d IPs (limite %d)" % (total, MAX_IPS))
    return per_jail


def _short(text, limit=160):
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[:limit] + "..."


class SshSources:
    def __init__(self, ssh_client, ssh_keygen, ssh_dir, timeout=30):
        self.ssh = shlex.split(ssh_client)
        self.keygen = shlex.split(ssh_keygen)
        self.dir = ssh_dir
        self.key = os.path.join(ssh_dir, "id_ed25519")
        self.known_hosts = os.path.join(ssh_dir, "known_hosts")
        self.timeout = timeout

    # -- chave do agente --------------------------------------------------------------
    def ensure_key(self):
        """Gera a chave do agente na primeira vez. Retorna a chave publica."""
        if not os.path.exists(self.key):
            os.makedirs(self.dir, exist_ok=True)
            try:
                os.chmod(self.dir, 0o700)
            except OSError:
                pass
            self._run(self.keygen + ["-q", "-t", "ed25519", "-N", "", "-C", "f2b-mikrotik", "-f", self.key],
                      "gerar a chave SSH")
        return self.public_key()

    def public_key(self):
        try:
            with open(self.key + ".pub", encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError:
            return None

    # -- chave do servidor remoto (known_hosts) ----------------------------------------
    @staticmethod
    def _host_name(host, port):
        return host if int(port) == 22 else "[%s]:%d" % (host, int(port))

    def host_fingerprints(self, host, port):
        """Impressoes digitais gravadas para o servidor (vazio = ainda nao conectou)."""
        if not os.path.exists(self.known_hosts):
            return []
        try:
            p = subprocess.run(self.keygen + ["-l", "-F", self._host_name(host, port), "-f", self.known_hosts],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return []
        return re.findall(r"(SHA256:\S+)\s*\(?([A-Z0-9-]*)", p.stdout)

    def forget_host(self, host, port):
        """Apaga a chave gravada do servidor (ex.: o servidor foi reinstalado)."""
        if os.path.exists(self.known_hosts):
            self._run(self.keygen + ["-R", self._host_name(host, port), "-f", self.known_hosts],
                      "apagar a chave do servidor")

    # -- leitura --------------------------------------------------------------------
    def base_command(self, source, extra=()):
        """ssh ... -- host (sem o comando remoto)."""
        return self.ssh + [
            "-F", os.devnull, "-i", self.key, "-p", str(int(source["port"])), "-l", source["username"],
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=10",
            "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" + self.known_hosts,
            "-o", "GlobalKnownHostsFile=" + os.devnull, "-o", "LogLevel=ERROR"] + list(extra) + ["--", source["host"]]

    def password_command(self, source):
        """ssh ... -- host para entrar UMA vez com senha (instalacao do sensor): a senha vem do
        SSH_ASKPASS; a chave do servidor e gravada no known_hosts do agente, como nas leituras."""
        return self.ssh + [
            "-F", os.devnull, "-p", str(int(source["port"])), "-l", source["username"],
            "-o", "BatchMode=no", "-o", "PubkeyAuthentication=no", "-o", "IdentitiesOnly=yes",
            "-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "NumberOfPasswordPrompts=1",
            "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=accept-new",
            "-o", "UserKnownHostsFile=" + self.known_hosts, "-o", "GlobalKnownHostsFile=" + os.devnull,
            "-o", "LogLevel=ERROR", "-T", "--", source["host"]]

    def command(self, source):
        return self.base_command(source) + remote_command(source["username"])

    def fetch(self, source):
        """Le os IPs banidos da fonte: {jail: [ips]} (todas as jails; o filtro e aplicado por quem chama)."""
        if not os.path.exists(self.key):
            self.ensure_key()
        try:
            p = subprocess.run(self.command(source), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            raise SourceError("sem resposta em %d s" % self.timeout)
        except OSError as e:
            raise SourceError("nao foi possivel executar o ssh: %s" % e)
        if p.returncode != 0:
            err = _short(p.stderr.strip().splitlines()[-1] if p.stderr.strip() else p.stdout)
            if "host key" in err.lower() and ("changed" in err.lower() or "verification failed" in err.lower()):
                err = "a chave do servidor mudou desde a primeira conexao (use 'Esquecer chave do servidor' " \
                      "se ele foi reinstalado): " + err
            raise SourceError("%s (ssh retornou %d)" % (err or "falha no ssh", p.returncode))
        return parse_banned(p.stdout)

    def _run(self, cmd, what):
        try:
            p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               universal_newlines=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise SourceError("nao foi possivel %s: %s" % (what, e))
        if p.returncode != 0:
            raise SourceError("nao foi possivel %s: %s" % (what, _short(p.stderr or p.stdout)))
