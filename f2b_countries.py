# -*- coding: utf-8 -*-
"""
Bloqueio de paises nos MikroTiks (2.16).

As redes de cada pais saem das tabelas publicas dos cinco RIRs (as mesmas do f2b_geo.py, baixadas uma
vez por semana). Em cada roteador o agente mantem:

  * uma address-list por pais, `f2b-pais-RU`, com entradas dinamicas (validade de 30 dias, renovada):
    ficam so na memoria, sem gastar a flash nem inchar o backup. Depois de um reinicio do roteador o
    agente recarrega tudo;
  * a address-list `f2b-pais-liberados`: whitelist, IPs da propria rede e Cloudflare, que passam sempre;
  * a chain `f2b-paises` no filter: primeiro libera a lista acima, depois descarta uma lista por pais;
  * um jump para ela no topo de input e forward, so para conexoes NOVAS.

Por que filter com connection-state=new, e nao raw: o raw descartaria tambem as respostas dos sites do
pais que a rede acessa. Assim so e barrado quem inicia a conexao de la para ca.

Sem dependencias externas.
"""

import gzip
import ipaddress
import os
import re
import threading
import time

LIST_PREFIX = "f2b-pais-"
ALLOW_LIST = "f2b-pais-liberados"
CHAIN = "f2b-paises"
JUMP_CHAINS = ("input", "forward")
LIST_PATHS = {4: "/ip/firewall/address-list", 6: "/ipv6/firewall/address-list"}
FILTER_PATHS = {4: "/ip/firewall/filter", 6: "/ipv6/firewall/filter"}
CC_RE = re.compile(r"^[A-Z]{2}$")
NOT_COUNTRIES = ("AP", "EU", "ZZ")  # codigos regionais dos RIRs
ENTRY_TIMEOUT = "30d"
RENEW_BELOW = 20 * 86400  # renova a validade quando falta menos que isto
BATCH = 200
MIN_FREE_MEMORY = 16 * 1024 * 1024  # para de carregar se o roteador ficar com menos que isto

# Referencias publicas de risco. So entram posicoes conferidas nas fontes (dez/2026).
#   wci: World Cybercrime Index (Oxford/UNSW, PLOS ONE 2024): onde ficam os criminosos, segundo especialistas.
#        0 = entre os dez primeiros, sem posicao exata conferida.
#   ddos: posicao como ORIGEM de DDoS nos relatorios da Cloudflare (1o semestre de 2026 e 4o tri de 2025).
RISK = {
    "RU": {"wci": 1}, "UA": {"wci": 2}, "CN": {"wci": 3}, "US": {"wci": 4, "ddos": "2º em 2026/1"},
    "NG": {"wci": 5}, "RO": {"wci": 6}, "GB": {"wci": 8}, "KP": {"wci": 0}, "IN": {"wci": 0},
    "BR": {"wci": 0, "ddos": "1º em 2026/1"}, "ID": {"ddos": "3º em 2026/1"},
    "BD": {"ddos": "1º em 2025/4"}, "EC": {"ddos": "2º em 2025/4"},
}
# bloquear estes derruba servicos legitimos que iniciam conexao para a rede: pede confirmacao
HIGH_IMPACT = {"US": "Google, Microsoft, Amazon e outros serviços usam IPs dos EUA: e-mail recebido, webhooks, "
                     "buscadores e a validação de certificados (Let's Encrypt) podem parar"}


def parse_codes(value):
    """'RU, CN' ou lista -> ['CN', 'RU']. Levanta ValueError em codigo invalido."""
    items = value if isinstance(value, (list, tuple)) else re.split(r"[,;\s]+", str(value or ""))
    codes = sorted({str(i).strip().upper() for i in items if str(i).strip()})
    for c in codes:
        if not CC_RE.match(c) or c in NOT_COUNTRIES:
            raise ValueError("pais invalido: %s" % c[:20])
    return codes


def list_name(cc):
    return LIST_PREFIX + cc


# --------------------------------------------------------------------------- #
# Tabelas dos paises
# --------------------------------------------------------------------------- #
def _read(path):
    with gzip.open(path, "rt", encoding="ascii") as fh:
        for line in fh:
            if not line.startswith("#"):
                fam, start, end, cc = line.rstrip("\n").split("\t")
                yield int(fam), start, end, cc


def _cidrs(fam, start, end):
    cls = ipaddress.IPv4Address if fam == 4 else ipaddress.IPv6Address
    return ipaddress.summarize_address_range(cls(start), cls(end))


def networks(path, codes):
    """{(cc, 4|6): {rede em texto}} dos paises pedidos."""
    wanted, out = set(codes), {}
    for fam, start, end, cc in _read(path):
        if cc in wanted:
            out.setdefault((cc, fam), []).extend(_cidrs(fam, int(start, 16), int(end, 16)))
    return {k: {str(n) for n in ipaddress.collapse_addresses(v)} for k, v in out.items()}


class Sizes:
    """{cc: [redes IPv4, redes IPv6]} de todos os paises, em cache ate o arquivo mudar."""

    def __init__(self):
        self.lock = threading.Lock()
        self.key, self.data = None, {}

    def get(self, path):
        with self.lock:
            try:
                key = (path, os.stat(path).st_mtime)
            except OSError:
                return {}
            if key != self.key:
                data = {}
                for fam, start, end, cc in _read(path):
                    if cc not in NOT_COUNTRIES:
                        row = data.setdefault(cc, [0, 0])
                        row[fam == 6] += _count(int(start, 16), int(end, 16))
                self.key, self.data = key, data
            return self.data


def _count(start, end):
    """Quantas redes CIDR cobrem a faixa (sem criar os objetos)."""
    n = 0
    while start <= end:
        size = (end - start + 1).bit_length() - 1
        if start:
            size = min(size, (start & -start).bit_length() - 1)
        start += 1 << size
        n += 1
    return n


# --------------------------------------------------------------------------- #
# MikroTik
# --------------------------------------------------------------------------- #
def norm(text):
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return text


def timeout_seconds(text):
    """Validade restante do RouterOS ('4w2d3h4m5s' ou '4w2d03:04:05') -> segundos (None = sem validade)."""
    if not text:
        return None
    total = sum(int(n) * {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}[u]
                for n, u in re.findall(r"(\d+)([wdhms])", text))
    m = re.search(r"(\d+):(\d+):(\d+)$", text)
    if m:
        total += int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3))
    return total


class Stopped(Exception):
    pass


class RouterSync:
    """Leva um roteador ao estado desejado. `api` e um RouterOSApi conectado."""

    def __init__(self, api, tag, trap, progress=None, stopped=None):
        self.api, self.trap = api, trap
        self.comment = "%s bloqueio de paises" % tag
        self.progress = progress or (lambda text: None)
        self.stopped = stopped or (lambda: False)
        self.added = self.removed = 0

    # -- listas -------------------------------------------------------------------
    def rows(self, fam, name):
        res, _ = self.api.talk([LIST_PATHS[fam] + "/print", "=.proplist=.id,address,timeout", "?list=" + name])
        return res

    def count(self, fam, name):
        _, done = self.api.talk([LIST_PATHS[fam] + "/print", "=count-only=", "?list=" + name])
        try:
            return int(done.get("ret", ""))
        except ValueError:
            return len(self.rows(fam, name))

    def _many(self, commands, ignore, label=""):
        """Comandos em lotes, sem esperar um por um. Erros cujo texto contem `ignore` sao esperados."""
        done = 0
        for i in range(0, len(commands), BATCH):
            if self.stopped():
                raise Stopped()
            if label and i % (BATCH * 5) == 0:
                self._check_memory()
                self.progress("%s: %d de %d" % (label, i, len(commands)))
            for err in self.api.talk_many(commands[i:i + BATCH]):
                if err is None:
                    done += 1
                elif ignore not in err:
                    raise self.trap(err)
        return done

    def _check_memory(self):
        res, _ = self.api.talk(["/system/resource/print"])
        free = (res[0] if res else {}).get("free-memory", "")
        if free.isdigit() and int(free) < MIN_FREE_MEMORY:
            raise self.trap("pouca memoria livre no roteador (%d MB): carga interrompida, selecione menos paises"
                            % (int(free) // 1048576))

    def sync_list(self, fam, name, wanted, dynamic=True):
        path = LIST_PATHS[fam]
        have, renew, extra = set(), [], []
        for r in self.rows(fam, name):
            net = norm(r.get("address", ""))
            if net not in wanted or net in have:
                extra.append(r[".id"])
                continue
            have.add(net)
            left = timeout_seconds(r.get("timeout"))
            if dynamic and left is not None and left < RENEW_BELOW:
                renew.append(r[".id"])
        tail = ["=timeout=" + ENTRY_TIMEOUT] if dynamic else []
        self.added += self._many([[path + "/add", "=list=" + name, "=address=" + n] + tail
                                  for n in sorted(wanted - have)], "already have", "carregando " + name)
        self._many([[path + "/set", "=.id=" + i] + tail for i in renew], "no such item")
        self.removed += self._many([[path + "/remove", "=.id=" + i] for i in extra], "no such item")

    def drop_list(self, fam, name):
        self.removed += self._many([[LIST_PATHS[fam] + "/remove", "=.id=" + r[".id"]]
                                    for r in self.rows(fam, name)], "no such item")

    # -- regras -------------------------------------------------------------------
    def _filter(self, fam):
        res, _ = self.api.talk([FILTER_PATHS[fam] + "/print",
                                "=.proplist=.id,chain,action,comment,src-address-list,jump-target,connection-state,"
                                "disabled,dynamic,bytes,packets"])
        return res

    def ensure_rules(self, fam, codes):
        """Chain f2b-paises (liberados primeiro, depois um drop por pais) e os jumps. Retorna os contadores."""
        path, changes = FILTER_PATHS[fam], []
        rows = self._filter(fam)
        off = lambda r: r.get("disabled") == "true"  # noqa: E731
        chain = [r for r in rows if r.get("chain") == CHAIN]
        ok = bool(chain) and chain[0].get("action") == "return" and not off(chain[0]) \
            and chain[0].get("src-address-list") == ALLOW_LIST
        if chain and not ok:  # fora de ordem: tira os jumps e refaz, para nunca descartar sem os liberados
            self.remove_rules(fam, rows)
            rows, chain = self._filter(fam), []
            changes.append("chain refeita")
        if not chain:
            self.api.talk([path + "/add", "=chain=" + CHAIN, "=action=return", "=src-address-list=" + ALLOW_LIST,
                           "=comment=" + self.comment])
            changes.append("chain criada")
        want, seen = {list_name(c): c for c in codes}, {}
        for r in chain[1:]:
            name = r.get("src-address-list", "")
            if name in want and name not in seen and r.get("action") == "drop" and not off(r):
                seen[name] = r
            else:
                self.api.talk([path + "/remove", "=.id=" + r[".id"]])
                changes.append("removida " + (name or "regra estranha"))
        for name in sorted(want):
            if name not in seen:
                self.api.talk([path + "/add", "=chain=" + CHAIN, "=action=drop", "=src-address-list=" + name,
                               "=comment=" + self.comment])
                changes.append("drop " + name)
        for target in JUMP_CHAINS:
            mine = [r for r in rows if r.get("chain") == target and r.get("jump-target") == CHAIN]
            good = [r for r in mine if not off(r) and r.get("connection-state") == "new"
                    and r.get("action") == "jump"]
            for r in mine:
                if r not in good[:1]:
                    self.api.talk([path + "/remove", "=.id=" + r[".id"]])
            if good:
                continue
            words = [path + "/add", "=chain=" + target, "=action=jump", "=jump-target=" + CHAIN,
                     "=connection-state=new", "=comment=" + self.comment]
            first = next((r for r in rows if r.get("chain") == target and r.get("dynamic") != "true"
                          and r not in mine), None)
            if first is not None:
                words.append("=place-before=" + first[".id"])
            self.api.talk(words)
            changes.append("jump " + target)
        num = lambda r, k: int(r[k]) if str(r.get(k, "")).isdigit() else 0  # noqa: E731
        return changes, {want[n]: {"packets": num(r, "packets"), "bytes": num(r, "bytes")} for n, r in seen.items()}

    def remove_rules(self, fam, rows=None):
        """Jumps primeiro: a chain deixa de ser usada antes de ser desmontada."""
        rows = self._filter(fam) if rows is None else rows
        mine = [r for r in rows if r.get("jump-target") == CHAIN] + [r for r in rows if r.get("chain") == CHAIN]
        for r in mine:
            self.api.talk([FILTER_PATHS[fam] + "/remove", "=.id=" + r[".id"]])
        return len(mine)

    # -- tudo ---------------------------------------------------------------------
    def apply(self, fam, wanted, allow, stale, full):
        """wanted {cc: redes}; allow: redes liberadas; stale: paises a retirar. full = compara entrada por entrada.
        Retorna (alteracoes nas regras, {cc: {entries, packets, bytes}})."""
        self.sync_list(fam, ALLOW_LIST, allow, dynamic=False)  # os liberados sempre antes de qualquer descarte
        changes, counters = self.ensure_rules(fam, wanted)
        for cc in sorted(stale):
            self.drop_list(fam, list_name(cc))
        out = {}
        for cc, nets in sorted(wanted.items()):
            name = list_name(cc)
            if full or self.count(fam, name) != len(nets):
                self.sync_list(fam, name, nets)
            out[cc] = dict({"packets": 0, "bytes": 0}, **counters.get(cc, {}), entries=len(nets))
        return changes, out

    def cleanup(self, fam, codes):
        """Regras primeiro, depois as listas. No IPv6, uma parte que o roteador nao tem e ignorada."""
        steps = [lambda: self.remove_rules(fam)]
        steps += [lambda name=n: self.drop_list(fam, name) for n in [list_name(c) for c in sorted(codes)] + [ALLOW_LIST]]
        for step in steps:
            try:
                step()
            except self.trap:
                if fam == 4:
                    raise
