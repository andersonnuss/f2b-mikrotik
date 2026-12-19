#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
f2b-mikrotik honeypot - uma porta TCP (padrao 8888) que nenhum servico legitimo usa. Toda conexao
que chega e registrada (IP, porta e o que o visitante mandou: requisicao HTTP, site pedido no TLS,
banner SSH ou os primeiros bytes) e entregue ao agente, que bloqueia o IP nos MikroTiks.

O honeypot so ouve: le no maximo HONEYPOT_READ bytes por ate HONEYPOT_TIMEOUT segundos, responde
um 404 generico a HTTP e fecha. Conexoes simultaneas sao limitadas para nao virar alvo de esgotamento.
"""

import re
import socket
import threading
import time

HONEYPOT_READ = 4096
HONEYPOT_TIMEOUT = 3.0
HONEYPOT_MAX_CONN = 64
HTTP_RE = re.compile(rb"^([A-Z]{3,10}) (\S{1,2048}) HTTP/\d(?:\.\d)?\r?\n")
HTTP_404 = (b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: 0\r\n"
            b"Connection: close\r\n\r\n")


def _printable(data, limit=200):
    """Primeiros bytes legiveis: texto como esta, o resto como \\xNN."""
    out = []
    for b in data[:limit]:
        out.append(chr(b) if 32 <= b < 127 else "\\x%02x" % b)
    return "".join(out) + ("..." if len(data) > limit else "")


def tls_sni(data):
    """Nome do site (SNI) de um ClientHello TLS, ou '' se nao houver."""
    try:
        if len(data) < 43 or data[0] != 0x16 or data[5] != 0x01:
            return ""
        pos = 43  # cabecalho do registro (5) + do handshake (4) + versao (2) + random (32)
        pos += 1 + data[pos]  # session id
        pos += 2 + int.from_bytes(data[pos:pos + 2], "big")  # cipher suites
        pos += 1 + data[pos]  # compressao
        end = pos + 2 + int.from_bytes(data[pos:pos + 2], "big")
        pos += 2
        while pos + 4 <= min(end, len(data)):
            ext, size = int.from_bytes(data[pos:pos + 2], "big"), int.from_bytes(data[pos + 2:pos + 4], "big")
            if ext == 0:  # server_name
                name_len = int.from_bytes(data[pos + 7:pos + 9], "big")
                return data[pos + 9:pos + 9 + name_len].decode("ascii", "replace")[:255]
            pos += 4 + size
    except (IndexError, ValueError):
        pass
    return ""


def classify(data):
    """Bytes recebidos -> {protocol, method, path, host, ua, detail}."""
    info = {"protocol": "tcp", "method": "", "path": "", "host": "", "ua": "", "detail": ""}
    if not data:
        info.update(protocol="tcp", detail="conexão sem dados")
        return info
    m = HTTP_RE.match(data)
    if m:
        info.update(protocol="http", method=m.group(1).decode(), path=m.group(2).decode("latin-1")[:300])
        for raw in data.split(b"\n")[1:40]:
            name, _, value = raw.decode("latin-1").partition(":")
            if name.strip().lower() == "host":
                info["host"] = value.strip()[:255]
            elif name.strip().lower() == "user-agent":
                info["ua"] = value.strip()[:200]
        return info
    if data[:1] == b"\x16" and data[1:2] == b"\x03":
        sni = tls_sni(data)
        info.update(protocol="tls", host=sni, detail="TLS ClientHello" + (" para %s" % sni if sni else " sem SNI"))
        return info
    if data.startswith(b"SSH-"):
        info.update(protocol="ssh", detail=data.split(b"\n")[0].decode("latin-1").strip()[:200])
        return info
    info["detail"] = _printable(data)
    return info


class Honeypot(threading.Thread):
    """Ouve na porta e chama on_hit(info) a cada conexao. on_state(erro_ou_None) informa a saude."""

    def __init__(self, bind, port, on_hit, on_state):
        super().__init__(daemon=True, name="honeypot-%d" % port)
        self.bind, self.port = bind, port
        self.on_hit, self.on_state = on_hit, on_state
        self.stopped = threading.Event()
        self.slots = threading.BoundedSemaphore(HONEYPOT_MAX_CONN)
        self.sock = None

    def stop(self):
        self.stopped.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass

    def run(self):
        while not self.stopped.is_set():
            try:
                family = socket.AF_INET6 if ":" in self.bind else socket.AF_INET
                self.sock = socket.socket(family, socket.SOCK_STREAM)
                if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):  # Windows: REUSEADDR deixaria tomar a porta de outro
                    self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                else:  # Linux: so permite reabrir logo depois de fechar (TIME_WAIT)
                    self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6:
                    try:
                        self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)  # IPv4 e IPv6
                    except (OSError, AttributeError):
                        pass
                self.sock.bind((self.bind, self.port))
                self.sock.listen(128)
                self.sock.settimeout(1.0)
            except OSError as e:
                self.on_state("nao foi possivel abrir %s:%d: %s" % (self.bind, self.port, e))
                if self.sock is not None:
                    self.sock.close()
                self.stopped.wait(30)
                continue
            self.on_state(None)
            while not self.stopped.is_set():
                try:
                    conn, addr = self.sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not self.slots.acquire(blocking=False):
                    conn.close()  # muitas conexoes ao mesmo tempo: fecha sem ler (o IP ainda e registrado)
                    self._deliver(addr, b"", "limite de conexoes simultaneas")
                    continue
                threading.Thread(target=self._serve, args=(conn, addr), daemon=True).start()
            try:
                self.sock.close()
            except OSError:
                pass

    def _serve(self, conn, addr):
        data = b""
        try:
            conn.settimeout(HONEYPOT_TIMEOUT)
            deadline = time.monotonic() + HONEYPOT_TIMEOUT
            while len(data) < HONEYPOT_READ and time.monotonic() < deadline:
                try:
                    chunk = conn.recv(HONEYPOT_READ - len(data))
                except socket.timeout:
                    break
                if not chunk:
                    break
                data += chunk
                if HTTP_RE.match(data) and b"\r\n\r\n" in data or data[:1] in (b"\x16", b"S") and len(data) > 5:
                    break  # ja da para classificar
            if HTTP_RE.match(data):
                try:
                    conn.sendall(HTTP_404)
                except OSError:
                    pass
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self.slots.release()
        self._deliver(addr, data)

    def _deliver(self, addr, data, note=""):
        info = classify(data)
        ip = addr[0]
        if ip.startswith("::ffff:"):
            ip = ip[7:]  # IPv4 recebido no socket IPv6
        info.update(ip=ip, src_port=addr[1], port=self.port, bytes=len(data))
        if note:
            info["detail"] = note
        try:
            self.on_hit(info)
        except Exception:  # noqa: BLE001 - um erro no registro nao derruba o honeypot
            pass
