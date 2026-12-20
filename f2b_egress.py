# -*- coding: utf-8 -*-
"""
Trafego de saida para IPs bloqueados (2.15).

Uma maquina da rede que tenta falar com um IP que nos atacou pode estar comprometida (ou o IP
e compartilhado, como uma CDN). Para descobrir quem foi, o agente:

  * cria em cada MikroTik regras `action=log` (so registram, nao bloqueiam nada):
        /ip firewall filter chain=forward dst-address-list=<lista> connection-state=new
        /ip firewall filter chain=output  dst-address-list=<lista> connection-state=new
    No forward o endereco de origem ainda e o interno (o masquerade vem depois), entao o log
    mostra qual maquina abriu a conexao. connection-state=new: uma linha por conexao.
  * le o log do roteador pela mesma API (/log print), sem syslog e sem abrir porta nenhuma.
    As linhas de firewall vao para a memoria do roteador na configuracao padrao (topico info).

Sem dependencias externas.
"""

import ipaddress
import re
import time

PREFIX = "f2b-out"  # log-prefix das regras (o que o agente procura no log)
CHAINS = ("forward", "output")
FILTER_PATHS = {4: "/ip/firewall/filter", 6: "/ipv6/firewall/filter"}

LINE_RE = re.compile(
    r"^" + re.escape(PREFIX) + r"\s*(?P<chain>[\w-]+):\s+in:(?P<in>.*?) out:(?P<out>[^,]*),"
    r".*?\bproto (?P<proto>[\w-]+)(?: \((?P<flags>[^)]*)\))?, (?P<src>[^\s,]+?)->(?P<dst>[^\s,]+?),")
MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct",
                                      "nov", "dec"), 1)}


def rule_comment(prefix):
    return "%s saida p/ bloqueados" % prefix


def split_endpoint(text):
    """'1.2.3.4:443', '[2001:db8::1]:443', '1.2.3.4' ou '2001:db8::1' -> (ip, porta ou None)."""
    text = text.strip()
    port = ""
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif text.count(":") == 1:
        host, port = text.split(":")
    elif ":" in text:  # IPv6 sem colchetes: com ou sem porta no fim
        try:
            ipaddress.ip_address(text)
            host = text
        except ValueError:
            host, _, port = text.rpartition(":")
    else:
        host = text
    ip = ipaddress.ip_address(host)
    return str(ip), (int(port) if port.isdigit() and 0 < int(port) < 65536 else None)


def parse_line(message):
    """Mensagem de log do MikroTik (regra com log-prefix PREFIX) -> dict, ou None se nao for nossa."""
    m = LINE_RE.match(message or "")
    if not m:
        return None
    try:
        src, sport = split_endpoint(m.group("src"))
        dst, dport = split_endpoint(m.group("dst"))
    except ValueError:
        return None
    flags = m.group("flags") or ""
    return {"chain": m.group("chain"), "in_if": m.group("in").strip(), "out_if": m.group("out").strip(),
            "proto": m.group("proto").lower(), "flags": flags[:40], "src": src, "src_port": sport,
            "dst": dst, "dst_port": dport}


def parse_time(text, now=None):
    """Hora da linha de log do RouterOS -> epoch (hora local). Formatos: '10:20:30' (hoje),
    'dec/19 10:20:30', 'dec/19/2026 10:20:30', '2026-12-19 10:20:30', '12-19 10:20:30'.
    Formato desconhecido -> now."""
    now = int(now or time.time())
    text = (text or "").strip()
    lt = time.localtime(now)
    try:
        m = re.match(r"^(\d{1,2}):(\d{2}):(\d{2})$", text)
        if m:
            y, mo, d = lt.tm_year, lt.tm_mon, lt.tm_mday
            ts = _mk(y, mo, d, m)
            return ts - 86400 if ts > now + 300 else ts  # passou da meia-noite entre o log e a leitura
        m = re.match(r"^([a-z]{3})/(\d{1,2})(?:/(\d{4}))? (\d{1,2}):(\d{2}):(\d{2})$", text.lower())
        if m:
            mo = MONTHS[m.group(1)]
            y = int(m.group(3)) if m.group(3) else lt.tm_year
            ts = _mk(y, mo, int(m.group(2)), m, 4)
            return _mk(y - 1, mo, int(m.group(2)), m, 4) if not m.group(3) and ts > now + 300 else ts
        m = re.match(r"^(?:(\d{4})-)?(\d{2})-(\d{2}) (\d{1,2}):(\d{2}):(\d{2})$", text)
        if m:
            y = int(m.group(1)) if m.group(1) else lt.tm_year
            ts = _mk(y, int(m.group(2)), int(m.group(3)), m, 4)
            return _mk(y - 1, int(m.group(2)), int(m.group(3)), m, 4) if not m.group(1) and ts > now + 300 else ts
    except (KeyError, ValueError, OverflowError):
        pass
    return now


def _mk(y, mo, d, m, first=1):
    h, mi, s = (int(m.group(i)) for i in (first, first + 1, first + 2))
    return int(time.mktime((y, mo, d, h, mi, s, 0, 0, -1)))


def log_id(text):
    """'.id' do RouterOS ('*1A2B') -> numero (crescente enquanto o roteador nao reinicia)."""
    try:
        return int(str(text).lstrip("*"), 16)
    except ValueError:
        return -1


def new_lines(rows, last_id):
    """Linhas do /log print que ainda nao foram lidas. Retorna (linhas, novo ultimo id).

    Os ids so crescem; se o maior id visto e menor que o ultimo lido, o log foi zerado
    (roteador reiniciado ou log limpo) e tudo o que esta la e novo."""
    ids = [log_id(r.get(".id")) for r in rows]
    top = max(ids) if ids else -1
    if last_id is None or top < last_id:
        last_id = -1
    fresh = [r for r, i in zip(rows, ids) if i > last_id]
    return fresh, max(top, last_id)


def memory_logs_firewall(logging_rows):
    """A configuracao /system logging manda as linhas de firewall para a memoria (o /log print)?"""
    for r in logging_rows:
        if r.get("disabled") == "true" or r.get("action") != "memory":
            continue
        topics = {t.strip() for t in r.get("topics", "").split(",") if t.strip()}
        if "!firewall" in topics or "!info" in topics and "firewall" not in topics:
            continue
        if "firewall" in topics or "info" in topics:
            return True
    return False


def wanted(list_name):
    return {"dst-address-list": list_name, "action": "log", "log-prefix": PREFIX, "connection-state": "new"}


def ensure_rules(talk, families, list_name, comment, enable, trap=Exception):
    """Cria, corrige ou remove as regras de log nos filtros do roteador. `talk` e api.talk.
    Retorna a lista de alteracoes feitas (texto), vazia se ja estava certo."""
    changes = []
    for fam in ((4, 6) if not enable else families):
        path = FILTER_PATHS[fam]
        try:
            rows, _ = talk([path + "/print", "=.proplist=.id,chain,comment,dst-address-list,action,log-prefix,"
                                             "connection-state,disabled,dynamic"])
        except trap:
            if fam == 6:
                continue  # roteador sem IPv6
            raise
        mine = [r for r in rows if r.get("comment", "") == comment]
        if not enable:
            for r in mine:
                talk([path + "/remove", "=.id=" + r[".id"]])
                changes.append("removida IPv%d %s" % (fam, r.get("chain", "")))
            continue
        want = wanted(list_name)
        for chain in CHAINS:
            same = [r for r in mine if r.get("chain") == chain]
            for extra in same[1:]:  # copias da regra: fica uma so
                talk([path + "/remove", "=.id=" + extra[".id"]])
            if same:
                cur = same[0]
                if any(cur.get(k) != v for k, v in want.items()) or cur.get("disabled") == "true":
                    talk([path + "/set", "=.id=" + cur[".id"], "=disabled=no"]
                         + ["=%s=%s" % kv for kv in sorted(want.items())])
                    changes.append("corrigida IPv%d %s" % (fam, chain))
                continue
            words = [path + "/add", "=chain=" + chain, "=comment=" + comment] + ["=%s=%s" % kv for kv in sorted(want.items())]
            first = next((r for r in rows if r.get("chain") == chain and r.get("dynamic") != "true"), None)
            if first is not None:  # no topo da chain: nenhuma regra de accept/drop passa antes
                words.append("=place-before=" + first[".id"])
            talk(words)
            changes.append("criada IPv%d %s" % (fam, chain))
    return changes
