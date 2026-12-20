#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
f2b-mikrotik honeypot - uma porta TCP (padrao 8888) que nenhum servico legitimo usa. Toda conexao
que chega e registrada (IP, porta e o que o visitante mandou: requisicao HTTP, site pedido no TLS,
banner SSH ou os primeiros bytes) e entregue ao agente, que bloqueia o IP nos MikroTiks.

O honeypot so ouve: le no maximo HONEYPOT_READ bytes por ate HONEYPOT_TIMEOUT segundos, responde
um 404 generico a HTTP e fecha. Conexoes simultaneas sao limitadas para nao virar alvo de esgotamento.

Modo sensor (outro servidor, ex.: um VPS em outra regiao): o mesmo honeypot roda sozinho, sem banco
e sem falar com os MikroTiks, e so grava cada conexao como uma linha JSON. O agente central le esse
arquivo por SSH (fonte "honeypot remoto") e decide ali o que bloquear:

    python3 f2b_honeypot.py --sensor --port 8888,2323,3389 --log /var/log/f2b-honeypot/hits.jsonl

Uma ou mais portas (separadas por virgula, ate MAX_PORTS): cada uma tem a sua thread, e uma porta
que nao abre (ja usada por outro servico) nao derruba as outras. O estado de cada porta tambem vai
para o arquivo, como linha {"type": "status", "port": ..., "ok": ..., "error": ...}: ao abrir, ao
falhar e a cada STATUS_EVERY segundos. A instalacao confere por ela quais portas abriram, e o agente
central mostra na saude da fonte a porta que nao esta ouvindo.
"""

import argparse
import json
import os
import re
import socket
import sys
import threading
import time

HONEYPOT_READ = 4096
HONEYPOT_TIMEOUT = 3.0
HONEYPOT_MAX_CONN = 64
HTTP_RE = re.compile(rb"^([A-Z]{3,10}) (\S{1,2048}) HTTP/\d(?:\.\d)?\r?\n")
MAX_PORTS = 20
STATUS_EVERY = 600  # o sensor repete o estado das portas no arquivo (o agente rele so as ultimas linhas)
PORTS_SPLIT = re.compile(r"[,;\s]+")


def parse_ports(value):
    """'8888, 2323' / 8888 / [8888, 2323] -> [2323, 8888] (sem repeticao). ValueError se invalido."""
    items = value if isinstance(value, (list, tuple)) else PORTS_SPLIT.split(str(value if value is not None else ""))
    ports = set()
    for item in items:
        item = str(item).strip()
        if not item:
            continue
        if not item.isdigit():
            raise ValueError("porta invalida: %s" % item[:20])
        port = int(item)
        if not 1 <= port <= 65535:
            raise ValueError("porta fora do intervalo (1-65535): %d" % port)
        ports.add(port)
    if not ports:
        raise ValueError("informe ao menos uma porta")
    if len(ports) > MAX_PORTS:
        raise ValueError("no maximo %d portas" % MAX_PORTS)
    return sorted(ports)


def format_ports(ports):
    return ",".join(str(p) for p in parse_ports(ports))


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


# -- modo sensor ----------------------------------------------------------------------
SENSOR_FIELDS = ("ip", "src_port", "port", "protocol", "method", "path", "host", "ua", "detail", "bytes")
SENSOR_RATE = 60  # linhas por IP por minuto (o resto do minuto e descartado: protege o disco)
SENSOR_MAX_BYTES = 20 * 1024 * 1024  # acima disto o arquivo vira .1 (o tail -F do agente acompanha)


class SensorLog:
    """Grava cada conexao como uma linha JSON (uma por linha, sem quebra no meio)."""

    def __init__(self, path, max_bytes=SENSOR_MAX_BYTES):
        self.path, self.max_bytes = path, max_bytes
        self.lock = threading.Lock()
        self.rate = {}

    def write(self, info):
        now = int(time.time())
        line = json.dumps(dict({k: info.get(k) for k in SENSOR_FIELDS}, ts=now), ensure_ascii=True,
                          separators=(",", ":"), sort_keys=True)
        with self.lock:  # varias portas (e conexoes) gravam ao mesmo tempo
            minute, count = self.rate.get(info["ip"], (0, 0))
            count = count + 1 if minute == now // 60 else 1
            self.rate[info["ip"]] = (now // 60, count)
            if len(self.rate) > 10000:
                self.rate = {k: v for k, v in self.rate.items() if v[0] == now // 60}
            if count > SENSOR_RATE:
                return False
            self._append(line)
        return True

    def _append(self, line):
        try:
            if os.path.getsize(self.path) > self.max_bytes:
                os.replace(self.path, self.path + ".1")
        except OSError:
            pass
        with open(self.path, "a", encoding="ascii") as fh:
            fh.write(line + "\n")

    def status(self, port, error):
        """Estado de uma porta (sem limite de taxa: so muda raramente)."""
        line = json.dumps({"type": "status", "ts": int(time.time()), "port": port, "ok": not error,
                           "error": (error or "")[:300]}, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
        with self.lock:
            self._append(line)


def sensor_main(argv=None):
    ap = argparse.ArgumentParser(description="f2b-mikrotik: honeypot em modo sensor (grava as conexoes em JSON)")
    ap.add_argument("--sensor", action="store_true", help="roda o honeypot sozinho, gravando em --log")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", default="8888", help="uma ou mais portas, separadas por virgula")
    ap.add_argument("--log", default="/var/log/f2b-honeypot/hits.jsonl")
    args = ap.parse_args(argv)
    if not args.sensor:
        ap.error("use --sensor (no servidor central o honeypot roda dentro do agente)")
    try:
        ports = parse_ports(args.port)
    except ValueError as e:
        ap.error(str(e))
    out = SensorLog(args.log)

    def on_hit(info):
        if out.write(info):
            print("%s %s:%s %s %s" % (info["ip"], info["port"], info["protocol"], info.get("method") or "",
                                      (info.get("path") or info.get("detail") or "")[:100]), flush=True)

    states = {}  # porta -> erro ("" = ouvindo)

    def state_for(port):
        def on_state(error):
            print(("ERRO: %s" % error) if error else "ouvindo em %s:%d, gravando em %s" % (args.bind, port, args.log),
                  file=sys.stderr, flush=True)
            if states.get(port) != (error or ""):  # a porta que falha tenta de novo a cada 30 s: grava so a mudanca
                states[port] = error or ""
                try:
                    out.status(port, error)
                except OSError as e:
                    print("ERRO: nao foi possivel gravar em %s: %s" % (args.log, e), file=sys.stderr, flush=True)
        return on_state

    pots = [Honeypot(args.bind, port, on_hit, state_for(port)) for port in ports]
    for hp in pots:
        hp.start()
    last = time.time()
    try:
        while any(hp.is_alive() for hp in pots):
            time.sleep(1)
            if time.time() - last >= STATUS_EVERY:
                last = time.time()
                for port, error in sorted(states.items()):
                    try:
                        out.status(port, error)
                    except OSError:
                        pass
    except KeyboardInterrupt:
        for hp in pots:
            hp.stop()
    return 0


if __name__ == "__main__":
    sys.exit(sensor_main())
