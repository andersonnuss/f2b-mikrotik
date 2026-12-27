"use strict";

// ---------------------------------------------------------------------------
// utilitarios
// ---------------------------------------------------------------------------
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: {}, credentials: "same-origin" };
  if (init.method !== "GET") {
    init.headers["Content-Type"] = "application/json";
    init.headers["X-Requested-With"] = "f2b-web";
    init.body = JSON.stringify(opts.body || {});
  }
  // location.origin nao inclui usuario:senha (fetch recusa URLs com credenciais embutidas)
  const res = await fetch(new URL(path, location.origin), init);
  if (res.status === 401) {  // sessao expirada ou encerrada
    location.replace("/login");
    throw new Error("sessão expirada");
  }
  let data = null;
  try { data = await res.json(); } catch (_) { /* resposta sem JSON */ }
  if (!res.ok) {
    const err = new Error((data && data.error) || `${res.status} ${res.statusText}`);
    err.data = data;
    err.status = res.status;
    throw err;
  }
  return data;
}

const STATE_VIEW = {
  "agente": ["st-ok", "✓"],
  "manual": ["st-info", "manual"],
  "faltando": ["st-bad", "faltando"],
  "a remover": ["st-warn", "a remover"],
  "desativado": ["st-warn", "entrada desativada"],
  "?": ["st-muted", "?"],
  "": ["st-muted", "—"],
};
const STATE_TITLE = { agente: "bloqueado pelo agente", manual: "entrada criada fora do agente",
  faltando: "deveria estar bloqueado e não está", "a remover": "já liberado, aguardando o agente",
  desativado: "entrada desativada no roteador", "?": "roteador fora do ar ou desabilitado", "": "não está no roteador" };
const stateBadge = (s) => {
  const [cls, label] = STATE_VIEW[s] || ["st-muted", s];
  return `<span class="st ${cls}" title="${esc(STATE_TITLE[s] || s)}">${esc(label)}</span>`;
};

const STATUS_VIEW = { online: "ok", offline: "bad", desabilitado: "warn" };
const statusPill = (s) => `<span class="pill ${STATUS_VIEW[s] || ""}">${esc(s)}</span>`;

const REL_TEXT = { igual: "", dentro: "consultado está dentro de", contem: "rede consultada contém" };
const relText = (m) => (m.relation === "igual" ? esc(m.entry) : `${REL_TEXT[m.relation]} <span class="mono">${esc(m.entry)}</span>`);

let overview = null;
let routersCache = [];
let healthAlerts = [];
let agentService = null;
let chipFilter = null;  // filtro rapido: {type: "country" | "provider", value}
let lastRows = [];      // linhas filtradas da tabela (exportacao)

// usuario logado e papeis: a tela esconde o que o papel nao permite (o servidor tambem bloqueia)
let me = null;
const RANK = { leitura: 0, operador: 1, admin: 2 };
const can = (role) => !!me && RANK[me.role] >= RANK[role];
function applyRole() {
  $$("[data-role]").forEach((el) => { el.hidden = !can(el.dataset.role); });
  $("#user-name").textContent = me.name ? `${me.name} (${me.username})` : me.username;
  $("#user-role").textContent = me.role_label;
  $("#user-role").className = `pill ${me.role === "admin" ? "info" : ""}`;
}

// pais: codigo ISO -> bandeira + nome em portugues; sem codigo -> "desconhecido"
let regionNames = null;
try { regionNames = new Intl.DisplayNames(["pt-BR"], { type: "region" }); } catch (_) { /* navegador antigo */ }
function countryName(cc) {
  if (!cc) return "desconhecido";
  try { return (regionNames && regionNames.of(cc)) || cc; } catch (_) { return cc; }
}
function flag(cc) {
  return cc && /^[A-Z]{2}$/.test(cc) ? String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0))) : "";
}
function countryLabel(cc) {
  return cc ? `<span title="${esc(cc)}">${flag(cc)} ${esc(countryName(cc))}</span>` : '<span class="muted">desconhecido</span>';
}
const pad = (n) => String(n).padStart(2, "0");
function fmtTs(ts, withDate = true) {
  if (!ts) return "—";
  const d = new Date(ts * 1000);
  const hm = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  return withDate ? `${pad(d.getDate())}/${pad(d.getMonth() + 1)} ${hm}` : hm;
}

// data completa (com ano): bloqueios antigos, como os da blacklist permanente, podem ser de outro ano
function fmtDateTime(ts) {
  const d = new Date(ts * 1000);
  return `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
const KIND_LABEL = { ban: "bloqueio (fail2ban)", unban: "desbloqueio (fail2ban)", restore: "restaurado",
  "bl-add": "incluído na blacklist", "bl-del": "removido da blacklist" };
const KIND_CLASS = { ban: "st-bad", "bl-add": "st-bad", unban: "st-ok", "bl-del": "st-ok", restore: "st-muted" };
const kindBadge = (k) => `<span class="st ${KIND_CLASS[k] || ""}">${esc(KIND_LABEL[k] || k)}</span>`;

// ---------------------------------------------------------------------------
// abas
// ---------------------------------------------------------------------------
let currentTab = "overview";
function showTab(name) {
  currentTab = name;
  $$(".tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  $$(".tab").forEach((t) => t.classList.toggle("active", t.id === `tab-${name}`));
  applyAuto();
  if (name === "log") loadLog();
  if (name === "stats") loadStats();
  if (name === "sources") loadSources();
  if (name === "http") loadHttp();
  if (name === "countries") loadCountries();
  if (name === "settings") loadSettings();
  if (name === "users") loadUsers();
  if (name === "audit") loadAudit();
  try { localStorage.setItem("f2b-tab", name); } catch (_) { /* sem storage */ }
}
$$(".tabs button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));

// ---------------------------------------------------------------------------
// visao geral
// ---------------------------------------------------------------------------
async function loadOverview() {
  const btn = $("#refresh");
  btn.disabled = true;
  btn.textContent = "Atualizando…";
  try {
    overview = await api("/api/overview");
    $("#overview-error").innerHTML = "";
    renderOverview();
    renderEntries();
    if (can("admin")) renderRouters();
  } catch (e) {
    $("#overview-error").innerHTML = `<div class="alert">Falha ao carregar: ${esc(e.message)}</div>`;
  } finally {
    btn.disabled = false;
    btn.textContent = "Atualizar";
  }
}

function renderOverview() {
  const o = overview;
  $("#version").textContent = `v${o.version}`;
  $("#updated").textContent = `atualizado ${o.generated_at}`;
  const svc = o.agent_service;
  const svcCls = svc === "active" ? "ok" : (svc === "desconhecido" ? "" : "bad");
  $("#agent-status").className = `pill ${svcCls}`;
  $("#agent-status").textContent = `agente: ${svc === "active" ? "rodando" : svc}`;

  const online = o.routers.filter((r) => r.status === "online").length;
  const enabled = o.routers.filter((r) => r.enabled).length;
  const banned = new Set();
  o.fail2ban.jails.forEach((j) => j.ips.forEach((ip) => banned.add(ip)));
  const remoteSources = [...new Set(o.fail2ban.jails.filter((j) => j.source).map((j) => j.source))].sort();
  // o que esta de fato na address-list (ativo) de pelo menos um roteador online, sem repetir
  const onRouter = o.entries.filter((e) => Object.values(e.routers)
    .some((s) => s === "agente" || s === "a remover" || s === "manual")).length;
  $("#stats").innerHTML = [
    [online ? onRouter : "—", "bloqueados no MikroTik"],
    [o.fail2ban.ok || remoteSources.length ? banned.size : "erro",
      remoteSources.length ? `IPs banidos no fail2ban (este servidor + ${remoteSources.length} fonte(s))` : "IPs banidos no fail2ban"],
    [o.blacklist.ok ? o.blacklist.entries.length : "erro", "entradas na blacklist"],
    [`${online}/${enabled}`, "roteadores online"],
    ...(o.router_hold ? [[o.holds_count, `retidos no MikroTik (+${o.router_hold} após o fail2ban)`]] : []),
  ].map(([v, l]) => `<div class="stat"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join("");

  $("#router-cards").innerHTML = o.routers.map((r) => {
    const info = r.status === "online"
      ? `<dl>
           <dt>modelo</dt><dd>${esc(r.board)} · RouterOS ${esc(r.version)}</dd>
           <dt>identity</dt><dd>${esc(r.identity)}</dd>
           <dt>uptime</dt><dd>${r.uptime ? `${esc(r.uptime)} · ` : ""}resposta em ${esc(r.latency_ms)} ms</dd>
           <dt>na lista</dt><dd>${r.managed_count} do agente · ${r.other_count} manual</dd>
           <dt>sincronia</dt><dd>${r.missing.length || r.extra.length
              ? [r.missing.length ? `<span class="st st-bad">${r.missing.length} faltando</span>` : "",
                 r.extra.length ? `<span class="st st-warn">${r.extra.length} a remover</span>` : ""].join(" ")
              : '<span class="st st-ok">em dia</span>'}</dd>
         </dl>`
      : (r.error ? `<div class="alert">${esc(r.error)}</div>` : "");
    return `<div class="router-card ${r.status === "offline" ? "offline" : ""}">
      <header><strong>${esc(r.name)}</strong>${statusPill(r.status)}</header>
      <div class="muted mono small">${esc(r.host)}:${esc(r.port)}${r.use_ssl ? " · SSL" : ""}</div>
      ${info}
    </div>`;
  }).join("");

  const f = o.fail2ban;
  $("#f2b-box").innerHTML = !f.ok
    ? `<div class="alert">${esc(f.error)}</div>`
    : (f.jails.length ? `<div class="jail-list">${f.jails.map((j) => `
        <div class="jail-head"><strong>${esc(j.name)}</strong>
          <span class="count">${j.ips.length} banido(s)</span>
          ${j.replicated ? "" : '<span class="pill warn">não replicada</span>'}</div>`).join("")}</div>`
      : '<span class="muted">nenhuma jail ativa</span>');

  const b = o.blacklist;
  $("#bl-box").innerHTML = !b.ok ? `<div class="alert">${esc(b.error)}</div>`
    : (b.items.length ? `<div class="bl-list">${b.items.map((it) => `
        <div class="bl-item">
          <button type="button" class="link mono" data-check="${esc(it.entry)}">${esc(it.entry)}</button>
          <span class="muted small bl-comment" title="${esc(it.comment)}">${esc(it.comment)}
            <span class="nowrap">· ${esc(it.created_by || "?")} em ${fmtTs(it.created_at)}</span>
            ${it.expires_at ? `<span class="nowrap">· <strong>expira ${fmtTs(it.expires_at)}</strong></span>` : ""}</span>
          ${it.ignored ? `<span class="pill warn" title="o agente ignora esta entrada">ignorado: ${esc(it.ignored)}</span>` : ""}
          ${can("operador") ? `<button type="button" class="btn small" data-act="bl-del" data-entry="${esc(it.entry)}">Remover</button>` : ""}
        </div>`).join("")}</div>` : '<p class="muted small">vazia</p>');
  $("#wl-box").innerHTML = wlList(o.whitelist_items || [])
    + (Object.keys(o.own_ips || {}).length ? `<p class="muted small mt">Também protegidos automaticamente (IPs de saída da rede):
      ${Object.entries(o.own_ips).map(([ip, origins]) => `<span class="mono" title="${esc(origins.join(", "))}">${esc(ip)}</span>`).join(", ")}</p>` : "");

  // filtro de origem: uma opcao por fonte externa
  const sel = $("#entries-source");
  const current = sel.value;
  sel.querySelectorAll("option[data-src]").forEach((x) => x.remove());
  remoteSources.forEach((n) => {
    const opt = document.createElement("option");
    opt.value = `src:${n}`;
    opt.dataset.src = "1";
    opt.textContent = `fonte: ${n}`;
    sel.appendChild(opt);
  });
  sel.value = current;
  if (sel.value !== current) sel.value = "";
  agentService = o.agent_service;
  $("#count-http").textContent = o.http_detections_24h || "";
  renderAlerts(o.alerts);
  renderChips();
}

// ---------------------------------------------------------------------------
// saude: alertas de roteadores, fontes e fail2ban, e o titulo da aba do navegador
// ---------------------------------------------------------------------------
function alertText(a) {
  const what = { roteador: `MikroTik ${a.name}`, fonte: `Fonte ${a.name}`, http: `Log HTTP ${a.name}`,
    ia: "Triagem por IA", honeypot: "Honeypot", saida: `Registro de saída no MikroTik ${a.name}`,
    paises: `Bloqueio de países no MikroTik ${a.name}` }[a.kind]
    || "fail2ban deste servidor";
  if (a.kind === "saida-hits") {
    return ["Tráfego de saída para IP bloqueado", `${a.hits} conexão(ões) de ${a.sources} origem(ns) para ${a.targets} IP(s) bloqueado(s) nas últimas 24 h · última ${fmtTs(a.last)} · clique para ver os detalhes`];
  }
  if (a.stale) return [`${what}: lista expirada`, `sem resposta desde ${fmtTs(a.last_ok)}; os IPs dela deixaram de valer`];
  if (a.level === "bad") {
    return [`${what} com falha`, `${a.fails} tentativa(s) seguida(s) sem sucesso${a.last_ok ? ` · último sucesso ${fmtTs(a.last_ok)}` : ""}`];
  }
  return [`${what} instável`, `${a.fails_6h} falha(s) nas últimas 6 h · última ${fmtTs(a.last_fail)}`];
}

function renderAlerts(alerts) {
  healthAlerts = alerts || [];
  $("#health-alerts").innerHTML = healthAlerts.map((a) => {
    const [title, detail] = alertText(a);
    const go = a.kind === "saida-hits" || a.kind === "saida"; // leva ao quadro de trafego de saida
    return `<div class="alert ${a.level === "warn" ? "warn" : ""} health-alert${go ? " clickable" : ""}"${go
      ? ' data-goto="egress" role="link" tabindex="0" title="abrir os detalhes em Ataques web → Tráfego de saída"' : ""}><strong>${esc(title)}</strong>
      <span>${esc(detail)}</span>${a.last_error && !a.stale ? `<span class="err">${esc(a.last_error)}</span>` : ""}</div>`;
  }).join("");
  updateTitle();
}

// clique no alerta de trafego de saida: abre Ataques web (pelo menos 24 h) e rola ate o quadro
let egressFocus = false;
function goToEgress() {
  if (["1"].includes($("#http-hours").value)) $("#http-hours").value = "24";
  egressFocus = true;
  showTab("http");
}
$("#health-alerts").addEventListener("click", (ev) => { if (ev.target.closest("[data-goto=egress]")) goToEgress(); });
$("#health-alerts").addEventListener("keydown", (ev) => {
  if ((ev.key === "Enter" || ev.key === " ") && ev.target.closest("[data-goto=egress]")) { ev.preventDefault(); goToEgress(); }
});

// alerta mesmo com a aba em segundo plano: roteador fora, falha atual ou agente parado
function updateTitle() {
  const offline = !!overview && overview.routers.some((r) => r.enabled && r.status === "offline");
  const agentDown = agentService && !["active", "desconhecido"].includes(agentService);
  const bad = offline || agentDown || healthAlerts.some((a) => a.level === "bad");
  document.title = bad ? "⚠️ f2b-mikrotik" : (healthAlerts.length ? "• f2b-mikrotik" : "f2b-mikrotik");
}

async function loadHealth() {
  try {
    const h = await api("/api/health");
    agentService = h.agent_service;
    $("#agent-status").className = `pill ${agentService === "active" ? "ok" : (agentService === "desconhecido" ? "" : "bad")}`;
    $("#agent-status").textContent = `agente: ${agentService === "active" ? "rodando" : agentService}`;
    renderAlerts(h.alerts);
  } catch (_) { /* tenta de novo no proximo ciclo */ }
}

// ---------------------------------------------------------------------------
// chips de filtro rapido: paises e provedores mais frequentes na tabela
// ---------------------------------------------------------------------------
function renderChips() {
  const count = (fn) => {
    const m = new Map();
    overview.entries.forEach((e) => { const k = fn(e); if (k) m.set(k, (m.get(k) || 0) + 1); });
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  };
  const pick = (list, type, n) => {
    const top = list.slice(0, n);
    // o filtro ativo continua visivel mesmo fora do top
    if (chipFilter && chipFilter.type === type && !top.some(([k]) => k === chipFilter.value)) {
      top.push(list.find(([k]) => k === chipFilter.value) || [chipFilter.value, 0]);
    }
    return top;
  };
  const countries = pick(count((e) => e.country || "??"), "country", 8);
  const providers = pick(count((e) => e.as_name), "provider", 6);
  const btn = (type, value, label, n) => {
    const on = chipFilter && chipFilter.type === type && chipFilter.value === value;
    return `<button type="button" class="chip ${on ? "active" : ""}" data-chip-type="${type}" data-chip-value="${esc(value)}"
      title="${on ? "clique para tirar o filtro" : "filtrar a tabela"}">${label}: ${n}</button>`;
  };
  $("#entries-chips").innerHTML = (countries.length ? '<span class="chip-label">países</span>'
      + countries.map(([cc, n]) => btn("country", cc, cc === "??" ? "desconhecido" : `${flag(cc)} ${esc(countryName(cc))}`, n)).join("") : "")
    + (providers.length ? '<span class="chip-label">provedores</span>'
      + providers.map(([pv, n]) => btn("provider", pv, esc(pv), n)).join("") : "");
}

$("#entries-chips").addEventListener("click", (ev) => {
  const c = ev.target.closest("[data-chip-type]");
  if (!c) return;
  const { chipType: type, chipValue: value } = c.dataset;
  chipFilter = chipFilter && chipFilter.type === type && chipFilter.value === value ? null : { type, value };
  renderChips();
  renderEntries();
});

const chip = (v) => `<button type="button" class="chip" data-check="${esc(v)}">${esc(v)}</button>`;

// clique em qualquer IP/rede -> consulta
document.addEventListener("click", (ev) => {
  const el = ev.target.closest("[data-check]");
  if (!el) return;
  $("#check-ip").value = el.dataset.check;
  runCheck();
  window.scrollTo({ top: 0, behavior: "smooth" });
});

function wlList(items) {
  return items.length ? `<div class="bl-list">${items.map((w) => `
    <div class="bl-item">
      <button type="button" class="link mono" data-check="${esc(w.entry)}">${esc(w.entry)}</button>
      <span class="muted small bl-comment" title="${esc(w.comment)}">${esc(w.comment)}
        <span class="nowrap">· ${esc(w.created_by || "?")} em ${fmtTs(w.created_at)}</span></span>
      ${can("admin") ? `<button type="button" class="btn small" data-wl-del="${esc(w.entry)}">Remover</button>` : ""}
    </div>`).join("")}</div>` : '<p class="muted small">vazia: o agente pode bloquear qualquer IP</p>';
}

// ---------------------------------------------------------------------------
// tabela de bloqueios
// ---------------------------------------------------------------------------
// ordenacao pelos cabecalhos (clique alterna crescente/decrescente); padrao: bloqueio mais recente primeiro
const ENTRY_SORTS = {
  ip: { label: "IP / rede", dir: 1, cmp: (a, b) => a._i - b._i },
  country: { label: "país", dir: 1, cmp: (a, b) => countryName(a.country).localeCompare(countryName(b.country), "pt-BR") },
  provider: { label: "provedor", dir: 1, cmp: (a, b) => (!a.as_name - !b.as_name) || (a.as_name || "").localeCompare(b.as_name || "", "pt-BR") },
  blocks: { label: "bloqueios", dir: -1, cmp: (a, b) => (a.blocks || 0) - (b.blocks || 0) },
  recent: { label: "bloqueado em", dir: -1, cmp: (a, b) => (a.last_block || 0) - (b.last_block || 0) },
  origin: { label: "origem", dir: 1, cmp: (a, b) => a.sources.join(" ").localeCompare(b.sources.join(" "), "pt-BR") },
  blacklist: { label: "blacklist", dir: -1, cmp: (a, b) => a.blacklist - b.blacklist },
};
let entrySort = (() => {
  try {
    const s = JSON.parse(localStorage.getItem("f2b.entrySort"));
    if (s && ENTRY_SORTS[s.key] && (s.dir === 1 || s.dir === -1)) return s;
  } catch (e) { /* padrao */ }
  return { key: "recent", dir: -1 };
})();
function sortTh(key, cls = "", title = "") {
  const on = entrySort.key === key;
  return `<th class="sortable${on ? " sorted" : ""}${cls ? ` ${cls}` : ""}" data-sort="${key}"${title ? ` title="${esc(title)}"` : ""}
    aria-sort="${on ? (entrySort.dir > 0 ? "ascending" : "descending") : "none"}">${ENTRY_SORTS[key].label}${on ? (entrySort.dir > 0 ? " ▲" : " ▼") : ""}</th>`;
}
$("#entries-table").addEventListener("click", (ev) => {
  const th = ev.target.closest("th[data-sort]");
  if (!th) return;
  const key = th.dataset.sort;
  entrySort = entrySort.key === key ? { key, dir: -entrySort.dir } : { key, dir: ENTRY_SORTS[key].dir };
  localStorage.setItem("f2b.entrySort", JSON.stringify(entrySort));
  renderEntries();
});

function renderEntries() {
  if (!overview) return;
  const routers = overview.routers;
  const filter = $("#entries-filter").value.trim().toLowerCase();
  const source = $("#entries-source").value;
  const onlyDiff = $("#entries-diff").checked;

  const rows = overview.entries.filter((e) => {
    if (source === "fail2ban" && !e.jails.length) return false;
    if (source === "local" && !e.jails.some((j) => !j.includes("@"))) return false;
    if (source.startsWith("src:") && !e.jails.some((j) => j.endsWith(`@${source.slice(4)}`))) return false;
    if (chipFilter && chipFilter.type === "country" && (e.country || "??") !== chipFilter.value) return false;
    if (chipFilter && chipFilter.type === "provider" && e.as_name !== chipFilter.value) return false;
    if (source === "blacklist" && !e.blacklist) return false;
    if (source === "router" && e.sources.length) return false;
    if (source === "hold" && !e.hold) return false;
    if (source === "http" && !e.http) return false;
    if (onlyDiff && !Object.values(e.routers).some((s) => s === "faltando" || s === "a remover")) return false;
    if (filter && !(e.key.toLowerCase().includes(filter) || e.sources.join(" ").toLowerCase().includes(filter)
      || `${e.asn} ${e.as_name}`.toLowerCase().includes(filter))) return false;
    return true;
  });

  lastRows = rows;
  overview.entries.forEach((e, i) => { e._i = i; }); // ordem do servidor = ordem natural dos IPs
  const { cmp } = ENTRY_SORTS[entrySort.key];
  // empate: o bloqueio mais recente primeiro, depois o IP
  rows.sort((a, b) => entrySort.dir * cmp(a, b) || (b.last_block || 0) - (a.last_block || 0) || a._i - b._i);
  // a coluna so aparece com o ipinfo ligado (ou com dados dele ainda no cache)
  const showProvider = overview.meta.geo_provider === "ipinfo" || overview.entries.some((e) => e.as_name || e.asn);

  $("#count-entries").textContent = overview.entries.length;
  $("#entries-info").textContent = `${rows.length} de ${overview.entries.length}`;
  const head = `<thead><tr>${sortTh("ip")}${sortTh("country")}${showProvider ? sortTh("provider") : ""}${sortTh("blocks", "num", "quantas vezes foi bloqueado (histórico)")}${sortTh("recent", "", "data e hora do último bloqueio (fail2ban, blacklist ou ataque web)")}${sortTh("origin", "", "jail do fail2ban, retenção ou regra de ataque web (http:)")}${sortTh("blacklist")}
    ${routers.map((r) => `<th class="center router" title="${esc(r.name)}">${esc(r.name)}</th>`).join("")}<th></th></tr></thead>`;
  const body = rows.length ? rows.slice(0, 3000).map((e) => `<tr>
      <td class="ipcell"><button type="button" class="link mono" data-check="${esc(e.key)}">${esc(e.key)}</button>
        ${e.note ? `<div class="muted" title="${esc(e.note)}">${esc(e.note)}</div>` : ""}
        ${!e.sources.length ? '<div class="muted">só no roteador</div>' : ""}</td>
      <td class="country" title="${esc(countryName(e.country) || "")}">${countryLabel(e.country)}</td>
      ${showProvider ? `<td class="provider" title="${esc([e.asn, e.as_name].filter(Boolean).join(" "))}">${e.as_name
        ? esc(e.as_name) : (e.asn ? esc(e.asn) : '<span class="muted">—</span>')}</td>` : ""}
      <td class="num" title="${e.last_block ? `último bloqueio: ${fmtDateTime(e.last_block)}` : "sem registro no histórico"}">${e.blocks || '<span class="muted">0</span>'}</td>
      <td title="${e.last_block ? fmtDateTime(e.last_block) : "sem registro no histórico"}">${e.last_block ? fmtTs(e.last_block) : '<span class="muted">—</span>'}</td>
      <td class="origin">${e.jails.map((j) => `<span class="pill">${esc(j)}</span>`).join(" ")}
        ${e.hold ? `<span class="pill warn" title="o fail2ban já liberou; o MikroTik mantém o bloqueio até ${fmtDateTime(e.hold.release_at)} (reincidência ${e.hold.cycles}, jail ${esc(e.hold.jails)})">retido</span>` : ""}
        ${e.http ? `<span class="pill bad" title="ataque web detectado em ${esc(e.http.server)}; bloqueado até ${fmtDateTime(e.http.release_at)} (reincidência ${e.http.cycles})">${e.http.rule === "honeypot" ? "honeypot" : `http:${esc(e.http.rule)}`}</span>` : ""}</td>
      <td class="center">${e.blacklist ? '<span class="st st-info" title="está na blacklist">✓</span>' : ""}</td>
      ${routers.map((r) => `<td class="center">${stateBadge(e.routers[r.id])}</td>`).join("")}
      <td><div class="actions">${rowActions(e)}</div></td>
    </tr>`).join("")
    : `<tr><td colspan="${routers.length + 7 + (showProvider ? 1 : 0)}" class="empty">nada encontrado</td></tr>`;
  $("#entries-table").innerHTML = head + `<tbody>${body}</tbody>`;
}

function rowActions(e) {
  if (!can("operador")) return "";
  const out = [];
  if (e.jails.length) out.push(`<button type="button" class="btn small" data-act="unban" data-ip="${esc(e.key)}" title="desbanir no fail2ban">Desbanir</button>`);
  else if (e.hold) out.push(`<button type="button" class="btn small" data-act="release" data-ip="${esc(e.key)}" title="liberar a retenção no MikroTik">Liberar</button>`);
  if (e.http) out.push(`<button type="button" class="btn small" data-act="http-release" data-ip="${esc(e.key)}" title="liberar o bloqueio por ataque web / honeypot">Liberar${e.jails.length || e.hold ? " web" : ""}</button>`);
  if (e.blacklist) out.push(`<button type="button" class="btn small" data-act="bl-del" data-entry="${esc(e.key)}" title="tirar da blacklist">− BL</button>`);
  else if (!e.whitelisted) out.push(`<button type="button" class="btn small" data-act="bl-add" data-entry="${esc(e.key)}" title="incluir na blacklist">+ BL</button>`);
  return out.join("");
}

// ---------------------------------------------------------------------------
// acoes: desbanir e blacklist
// ---------------------------------------------------------------------------
let toastTimer = null;
function toast(msg, kind = "ok") {
  const el = $("#toast");
  el.textContent = msg;
  el.className = `toast show ${kind}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = "toast"; }, 6000);
}

// o agente replica em ~2 s: recarrega ja (blacklist/fail2ban) e de novo depois (roteadores)
function refreshSoon() {
  loadOverview();
  setTimeout(() => {
    loadOverview();
    if ($("#check-result").innerHTML.trim()) runCheck();
  }, 3500);
}

async function doUnban(ip) {
  const e = overview && overview.entries.find((x) => x.key === ip);
  let msg = `Desbanir ${ip} no fail2ban${e && e.jails.length ? ` (jail: ${e.jails.join(", ")})` : ""}?\n\n`
    + "O agente libera o IP nos MikroTiks em cerca de 2 segundos (desbanir pelo painel não aplica a retenção).";
  if (e && e.jails.some((j) => j.includes("@"))) {
    msg += "\n\nNas fontes externas o IP continua banido no servidor remoto: ele passa a ser ignorado aqui até o servidor remoto liberá-lo.";
  }
  if (e && e.blacklist) msg += `\n\nAtenção: ${ip} também está na blacklist e continuará bloqueado nos roteadores.`;
  if (!confirm(msg)) return;
  const r = await api("/api/unban", { method: "POST", body: { ip } });
  toast(r.in_blacklist
    ? `${r.ip} desbanido de ${r.jails.join(", ")}, mas continua bloqueado pela blacklist.`
    : r.remote.length ? `${r.ip} desbanido de ${r.jails.join(", ")} (nas fontes externas fica ignorado até o servidor remoto liberar).`
    : `${r.ip} desbanido de ${r.jails.join(", ")}. O agente está liberando nos MikroTiks…`, r.in_blacklist ? "warn" : "ok");
  refreshSoon();
}

async function doRelease(ip) {
  const e = overview && overview.entries.find((x) => x.key === ip);
  const until = e && e.hold ? ` (retido até ${fmtTs(e.hold.release_at)})` : "";
  if (!confirm(`Liberar ${ip} nos MikroTiks agora${until}?

O fail2ban já tinha liberado este IP; o agente o remove dos roteadores em cerca de 2 segundos.`)) return;
  const r = await api("/api/release", { method: "POST", body: { ip } });
  if (r.in_blacklist) toast(`Retenção de ${r.ip} liberada, mas ele continua bloqueado pela blacklist.`, "warn");
  else if (r.still_banned.length) toast(`Retenção de ${r.ip} liberada, mas ele voltou a ser banido no fail2ban (${r.still_banned.join(", ")}).`, "warn");
  else toast(`${r.ip} liberado. O agente está removendo dos MikroTiks…`);
  refreshSoon();
}

async function doHttpRelease(ip) {
  if (!confirm(`Liberar ${ip}, bloqueado por ataque web?\n\nO agente o remove dos MikroTiks em cerca de 2 segundos. Se ele atacar de novo, volta a ser bloqueado.`)) return;
  const r = await api("/api/http/release", { method: "POST", body: { ip } });
  toast(`${r.ip} liberado. O agente está removendo dos MikroTiks…`);
  refreshSoon();
  if (currentTab === "http") loadHttp();
}

async function doBlacklistAdd(entry, comment, expires = 0) {
  if (comment === undefined) {
    comment = prompt(`Incluir ${entry} na blacklist (permanente)?\nEle será bloqueado em todos os MikroTiks.\n\nMotivo (opcional):`, "");
    if (comment === null) return;
  }
  const r = await api("/api/blacklist", { method: "POST", body: { entry, comment, expires } });
  toast(`${r.entry} incluído na blacklist${expires ? " (com validade)" : ""}. O agente está bloqueando nos MikroTiks…`);
  refreshSoon();
  return r;
}

async function doBlacklistRemove(entry) {
  const e = overview && overview.entries.find((x) => x.key === entry);
  let msg = `Remover ${entry} da blacklist?\n\nO agente libera nos MikroTiks em cerca de 2 segundos.`;
  if (e && e.jails.length) msg += `\n\nAtenção: ${entry} também está banido no fail2ban (${e.jails.join(", ")}) e continuará bloqueado até o ban expirar ou ser desfeito.`;
  if (!confirm(msg)) return;
  const r = await api("/api/blacklist", { method: "DELETE", body: { entry } });
  toast(`${r.entry} removido da blacklist.`);
  refreshSoon();
}

document.addEventListener("click", async (ev) => {
  const btn = ev.target.closest("[data-act]");
  if (!btn || !["unban", "release", "bl-add", "bl-del", "http-release"].includes(btn.dataset.act)) return;
  btn.disabled = true;
  try {
    if (btn.dataset.act === "unban") await doUnban(btn.dataset.ip);
    if (btn.dataset.act === "release") await doRelease(btn.dataset.ip);
    if (btn.dataset.act === "bl-add") await doBlacklistAdd(btn.dataset.entry);
    if (btn.dataset.act === "bl-del") await doBlacklistRemove(btn.dataset.entry);
    if (btn.dataset.act === "http-release") await doHttpRelease(btn.dataset.ip);
  } catch (e) {
    toast(e.message, "bad");
  } finally {
    btn.disabled = false;
  }
});

$("#bl-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const fe = ev.target.elements;
  try {
    await doBlacklistAdd(fe.namedItem("entry").value.trim(), fe.namedItem("comment").value.trim(),
      Number(fe.namedItem("expires").value));
    ev.target.reset();
  } catch (e) {
    toast(e.message, "bad");
  }
});
["#entries-filter", "#entries-source", "#entries-diff"].forEach((s) => $(s).addEventListener("input", renderEntries));

// ---------------------------------------------------------------------------
// exportacao da tabela de bloqueios (o que esta filtrado na tela)
// ---------------------------------------------------------------------------
function entriesFilterText() {
  return [$("#entries-filter").value.trim() && `texto "${$("#entries-filter").value.trim()}"`,
    $("#entries-source").value && `origem ${$("#entries-source").value}`,
    $("#entries-diff").checked && "só divergências",
    chipFilter && `${chipFilter.type === "country" ? "país" : "provedor"} ${chipFilter.value}`].filter(Boolean).join(", ");
}

function exportEntries(format) {
  if (!overview) return;
  const routers = overview.routers;
  const rows = lastRows.map((e) => {
    const row = {
      ip: e.key, pais: e.country || "", provedor: [e.asn, e.as_name].filter(Boolean).join(" "),
      bloqueios: e.blocks, ultimo_bloqueio: e.last_block ? fmtDateTime(e.last_block) : "",
      fail2ban: e.jails.join(","), blacklist: e.blacklist ? "sim" : "",
      retido_ate: e.hold ? fmtDateTime(e.hold.release_at) : "", observacao: e.note || "",
    };
    routers.forEach((r) => { row[`mikrotik_${r.name}`] = e.routers[r.id] || ""; });
    return row;
  });
  let body;
  if (format === "json") {
    body = new Blob([JSON.stringify(rows, null, 2)], { type: "application/json" });
  } else {
    // ; e BOM para o Excel; celulas que comecam com = + - @ viram texto (nao formula)
    const cell = (v) => {
      let t = String(v ?? "");
      if (/^[=+\-@]/.test(t)) t = `'${t}`;
      return /[";\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
    };
    const head = rows.length ? Object.keys(rows[0]) : ["ip"];
    body = new Blob(["\ufeff" + [head.join(";"), ...rows.map((r) => head.map((k) => cell(r[k])).join(";"))].join("\r\n")],
      { type: "text/csv;charset=utf-8" });
  }
  const d = new Date();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(body);
  a.download = `bloqueios-${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}.${format}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  api("/api/entries/exported", { method: "POST", body: { format, count: rows.length, filter: entriesFilterText() } }).catch(() => {});
  toast(`${rows.length} bloqueio(s) exportado(s) em ${format.toUpperCase()}.`);
}
$("#entries-csv").addEventListener("click", () => exportEntries("csv"));
$("#entries-json").addEventListener("click", () => exportEntries("json"));

// ---------------------------------------------------------------------------
// reincidentes: IPs que o fail2ban bloqueou muitas vezes -> blacklist com validade
// ---------------------------------------------------------------------------
const rdlg = $("#repeat-dialog");
const rform = $("#repeat-form");
const R = (n) => rform.elements.namedItem(n);
let repeatItems = [];

async function previewRepeat() {
  const min = R("min").value || 5;
  const days = R("days").value || 30;
  R("comment").value = `reincidente: ${min}+ bloqueios em ${days} dias`;
  const box = $("#repeat-result");
  const save = $("#repeat-save");
  save.disabled = true;
  box.innerHTML = '<p class="muted">Consultando o histórico…</p>';
  try {
    const d = await api(`/api/repeat-offenders?min=${encodeURIComponent(min)}&days=${encodeURIComponent(days)}`);
    repeatItems = d.items;
    const skipped = Object.entries(d.skipped).map(([k, n]) => `${n} ${k}`).join(" · ");
    box.innerHTML = (d.items.length
      ? `<p class="small">${d.items.length} IP(s) bloqueados pelo menos ${d.min} vezes em ${d.days} dias:</p>
         <div class="table-wrap"><table class="table"><thead><tr><th>IP</th><th>país</th><th class="num">bloqueios</th><th>jail</th><th>último</th></tr></thead><tbody>`
        + d.items.map((i) => `<tr><td class="mono">${esc(i.ip)}</td><td class="nowrap">${countryLabel(i.country)}</td>
            <td class="num">${i.blocks}</td><td>${i.jails.map((j) => `<span class="pill">${esc(j)}</span>`).join(" ")}</td>
            <td class="nowrap">${fmtTs(i.last)}</td></tr>`).join("") + "</tbody></table></div>"
      : `<p class="muted">Nenhum IP novo bloqueado pelo menos ${d.min} vezes em ${d.days} dias.</p>`)
      + (skipped ? `<p class="muted small">Fora da lista: ${esc(skipped)}.</p>` : "");
    save.disabled = !d.items.length;
    save.textContent = d.items.length ? `Incluir ${d.items.length} IP(s) na blacklist` : "Incluir na blacklist";
  } catch (e) {
    box.innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  }
}

$("#repeat-open").addEventListener("click", () => {
  rform.reset();
  repeatItems = [];
  rdlg.showModal();
  previewRepeat();
});
$("#repeat-cancel").addEventListener("click", () => rdlg.close());
$("#repeat-preview").addEventListener("click", previewRepeat);
["min", "days"].forEach((n) => R(n).addEventListener("input", () => { $("#repeat-save").disabled = true; }));
rform.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (!repeatItems.length) return;
  const expires = Number(R("expires").value);
  const label = R("expires").selectedOptions[0].textContent;
  if (!confirm(`Incluir ${repeatItems.length} IP(s) na blacklist (${label})?\n\nEles serão bloqueados em todos os MikroTiks.`)) return;
  try {
    const r = await api("/api/blacklist/bulk", { method: "POST",
      body: { entries: repeatItems.map((i) => i.ip), expires, comment: R("comment").value.trim(), origin: "reincidentes" } });
    rdlg.close();
    toast(`${r.added} IP(s) incluído(s) na blacklist${r.existing ? ` (${r.existing} já estavam)` : ""}${r.refused.length ? `; ${r.refused.length} recusado(s)` : ""}.`);
    refreshSoon();
  } catch (e) {
    $("#repeat-result").insertAdjacentHTML("afterbegin", `<div class="alert">${esc(e.message)}</div>`);
  }
});

// ---------------------------------------------------------------------------
// consulta de IP
// ---------------------------------------------------------------------------
async function runCheck() {
  const ip = $("#check-ip").value.trim();
  const box = $("#check-result");
  if (!ip) { box.innerHTML = ""; return; }
  box.innerHTML = '<p class="muted">Consultando fail2ban e roteadores…</p>';
  try {
    renderCheck(await api(`/api/check?ip=${encodeURIComponent(ip)}`));
  } catch (e) {
    box.innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  }
}

function renderCheck(c) {
  const online = c.routers.filter((r) => r.status === "online");
  const blocked = online.filter((r) => r.blocked);
  const expected = c.desired.some((d) => d.relation !== "contem");
  let cls = "free";
  let title = `${esc(c.query)} não está bloqueado em nenhum MikroTik`;
  if (blocked.length && blocked.length === online.length) {
    cls = "blocked";
    title = `${esc(c.query)} está BLOQUEADO em ${online.length === 1 ? "o roteador" : `todos os ${online.length} roteadores`} online`;
  } else if (blocked.length) {
    cls = "partial";
    title = `${esc(c.query)} está bloqueado em ${blocked.length} de ${online.length} roteadores online`;
  } else if (expected && online.length) {
    cls = "partial";
    title = `${esc(c.query)} deveria estar bloqueado, mas ainda não está em nenhum MikroTik`;
  }

  const facts = [];
  const ci = c.country_info;
  const geoSource = { ipinfo: "ipinfo", rir: "registro RIR" }[ci.source];
  facts.push(`País: ${c.is_network ? "da rede: " : ""}${countryLabel(ci.cc)}`
    + (geoSource ? ` <span class="muted small">(${geoSource})</span>` : "")
    + (ci.asn || ci.as_name ? ` · provedor: ${esc([ci.asn, ci.as_name].filter(Boolean).join(" "))}` : ""));
  if (c.country_block) {
    facts.push(`<strong>Bloqueio de países:</strong> conexões novas vindas ${c.is_network ? "desta rede" : "deste IP"} são barradas nos MikroTiks (${countryLabel(c.country_block)}).`);
    if (cls === "free") {
      cls = "blocked";
      title = `${esc(c.query)} é barrado pelo bloqueio de países`;
    }
  }
  if (c.honeypot && c.honeypot.length) {
    facts.push(`<strong>Conectou no honeypot</strong> ${c.honeypot.length === 5 ? "5 ou mais vezes" : `${c.honeypot.length} vez(es)`}, a última em ${fmtTs(c.honeypot[0].ts)} (porta ${c.honeypot[0].port}, ${esc(c.honeypot[0].protocol)}${c.honeypot[0].host ? `, ${esc(c.honeypot[0].host)}` : ""}).`);
  }
  if (c.http && c.http.block) {
    facts.push(`<strong>Bloqueado por ataque web</strong> (${esc(c.http.block.rule)}, em ${esc(c.http.block.server)}) até ${fmtTs(c.http.block.release_at)}`
      + (c.http.block.cycles > 1 ? `, ${c.http.block.cycles}ª reincidência` : "") + ".");
  }
  if (c.http && c.http.detections.length) {
    facts.push(`Ataques web: ${c.http.detections.length === 10 ? "10 ou mais" : c.http.detections.length} detecção(ões), a última em ${fmtTs(c.http.detections[0].ts)}: `
      + c.http.detections.slice(0, 3).map((d) => `<span class="pill">${esc(d.rule)}</span> <span class="mono small">${d.host ? `${esc(d.host)} ` : ""}${esc(d.method)} ${esc(d.path.slice(0, 60))} → ${d.status}</span>`).join(" · "));
  }
  if (c.hold) {
    facts.push(`<strong>Retido no MikroTik</strong> até ${fmtTs(c.hold.release_at)}: o fail2ban liberou em ${fmtTs(c.hold.last_unban)}`
      + ` (jail ${esc(c.hold.jails)}${c.hold.cycles > 1 ? `, ${c.hold.cycles}ª reincidência` : ""}).`);
  }
  const h = c.history;
  if (!c.meta.events) facts.push('<span class="muted">Histórico desativado no config.ini ([agent] events_db).</span>');
  else if (h.blocks || h.unblocks) {
    facts.push(`Histórico: <strong>bloqueado ${h.blocks} ${h.blocks === 1 ? "vez" : "vezes"}</strong>`
      + (h.blocks ? ` (primeira em ${fmtTs(h.first)}, última em ${fmtTs(h.last)})` : "")
      + ` · ${h.unblocks} desbloqueio(s)`
      + `<details class="history"><summary class="muted small">últimos eventos</summary><ul>${h.recent.map((ev) =>
        `<li>${fmtTs(ev.ts)} ${kindBadge(ev.kind)} <span class="muted small">${esc(ev.jail)}${c.is_network ? ` · ${esc(ev.ip)}` : ""}</span></li>`).join("")}</ul></details>`);
  } else facts.push("Histórico: nunca foi bloqueado.");
  if (c.own_ip) {
    facts.push(`<strong>IP de saída da própria rede</strong> (${esc(c.own_ip.join(", "))}): nunca é bloqueado pelo honeypot, pelas regras de ataque web nem pelas regras combinadas.`);
  }
  if (c.whitelist.length) {
    facts.push(`Na <strong>whitelist</strong> (${c.whitelist.map(relText).join(", ")}): o agente nunca bloqueia este endereço.`);
  }
  if (!c.fail2ban.ok) facts.push(`fail2ban: <span class="st st-bad">erro</span> ${esc(c.fail2ban.error)}`);
  else if (c.fail2ban.matches.length) {
    facts.push("Banido no <strong>fail2ban</strong>: " + c.fail2ban.matches.map((m) =>
      `jail <strong>${esc(m.jail)}</strong> (${relText(m)})${m.replicated ? "" : ' <span class="pill warn">jail não replicada</span>'}`).join("; "));
  } else facts.push("Não está banido no fail2ban.");
  if (!c.blacklist.ok) facts.push(`blacklist: <span class="st st-bad">erro</span> ${esc(c.blacklist.error)}`);
  else if (c.blacklist.matches.length) {
    facts.push("Na <strong>blacklist</strong>: " + c.blacklist.matches.map((m) => relText(m)
      + (m.expires_at ? ` <span class="muted small">(expira ${fmtTs(m.expires_at)})</span>` : "")).join(", "));
  }
  else facts.push("Não está na blacklist.");

  const notBlockedButShould = online.filter((r) => !r.blocked && expected);
  if (notBlockedButShould.length) {
    facts.push(`<span class="st st-bad">atenção</span> deveria estar bloqueado em ${notBlockedButShould.map((r) => esc(r.name)).join(", ")}: o agente ainda não sincronizou ou houve erro (veja o log).`);
  }

  const rows = c.routers.map((r) => {
    let result;
    if (r.status !== "online") result = r.error ? `<span class="muted small">${esc(r.error)}</span>` : "";
    else if (!r.matches.length) result = '<span class="st st-ok">livre</span>';
    else {
      result = r.matches.map((m) => `
        <div>${m.disabled ? '<span class="st st-warn">entrada desativada</span>'
          : (m.relation === "contem" ? '<span class="st st-warn">parte da rede</span>' : '<span class="st st-bad">bloqueado</span>')}
          ${relText(m)} <span class="muted small">${esc(m.comment)}${m.timeout ? ` · expira em ${esc(m.timeout)}` : ""}${m.managed ? "" : " · manual"}</span></div>`).join("");
    }
    return `<tr><td><strong>${esc(r.name)}</strong><div class="muted small mono">${esc(r.host)}</div></td><td>${statusPill(r.status)}</td><td>${result}</td></tr>`;
  }).join("");

  const actions = [];
  if (can("operador") && c.hold && !c.fail2ban.matches.some((m) => m.relation === "igual")) {
    actions.push(`<button type="button" class="btn" data-act="release" data-ip="${esc(c.query)}">Liberar no MikroTik</button>`);
  }
  if (!can("operador")) { /* leitura: sem acoes */ } else if (c.fail2ban.matches.some((m) => m.relation === "igual")) {
    actions.push(`<button type="button" class="btn" data-act="unban" data-ip="${esc(c.query)}">Desbanir no fail2ban</button>`);
  }
  const blExact = c.blacklist.matches.filter((m) => m.relation === "igual");
  if (can("operador")) {
    c.blacklist.matches.forEach((m) => {
      actions.push(`<button type="button" class="btn" data-act="bl-del" data-entry="${esc(m.entry)}">Tirar ${esc(m.entry)} da blacklist</button>`);
    });
  }
  if (can("operador") && !blExact.length && !c.whitelist.length && c.blacklist.ok) {
    actions.push(`<button type="button" class="btn" data-act="bl-add" data-entry="${esc(c.query)}">Incluir na blacklist</button>`);
  }

  $("#check-result").innerHTML = `
    <div class="verdict ${cls}">
      <div class="verdict-title">${title}</div>
      <ul>${facts.map((f) => `<li>${f}</li>`).join("")}</ul>
      ${actions.length ? `<div class="verdict-actions">${actions.join("")}</div>` : ""}
      <div class="table-wrap"><table class="table"><thead><tr><th>roteador</th><th>status</th><th>resultado</th></tr></thead><tbody>${rows}</tbody></table></div>
    </div>`;
}
$("#check-form").addEventListener("submit", (ev) => { ev.preventDefault(); runCheck(); });

// ---------------------------------------------------------------------------
// roteadores
// ---------------------------------------------------------------------------
function renderRouters() {
  const status = {};
  (overview ? overview.routers : []).forEach((r) => { status[r.id] = r; });
  api("/api/routers").then((d) => {
    routersCache = d.routers;
    $("#count-routers").textContent = d.routers.length;
    $("#routers-table").innerHTML = `<thead><tr><th>nome</th><th>endereço</th><th>usuário</th><th>status</th><th class="center">recebe bloqueios</th><th>última alteração</th><th></th></tr></thead><tbody>` +
      (d.routers.length ? d.routers.map((r) => {
        const st = status[r.id];
        return `<tr>
          <td><strong>${esc(r.name)}</strong></td>
          <td class="mono">${esc(r.host)}:${esc(r.port)}${r.use_ssl ? " (SSL)" : ""}</td>
          <td class="mono">${esc(r.username)}</td>
          <td>${st ? statusPill(st.status) : ""}${st && st.error ? `<div class="muted small">${esc(st.error)}</div>` : ""}</td>
          <td class="center">${r.enabled ? '<span class="st st-ok">sim</span>' : '<span class="st st-warn">não</span>'}</td>
          <td class="small muted nowrap">${esc(r.updated_by || "")} ${fmtTs(r.updated_at)}</td>
          <td><div class="actions">
            <button class="btn small" data-act="test" data-id="${esc(r.id)}">Testar</button>
            <button class="btn small" data-act="edit" data-id="${esc(r.id)}">Editar</button>
            <button class="btn small" data-act="delete" data-id="${esc(r.id)}">Excluir</button>
          </div></td></tr>`;
      }).join("") : '<tr><td colspan="7" class="empty">nenhum roteador cadastrado: o agente não tem para onde replicar os bloqueios</td></tr>')
      + "</tbody>";
  }).catch((e) => {
    $("#routers-table").innerHTML = `<tbody><tr><td class="empty">${esc(e.message)}</td></tr></tbody>`;
  });
}

$("#routers-table").addEventListener("click", async (ev) => {
  const btn = ev.target.closest("[data-act]");
  if (!btn) return;
  const r = routersCache.find((x) => x.id === btn.dataset.id);
  if (!r) return;
  if (btn.dataset.act === "edit") openRouterDialog(r);
  if (btn.dataset.act === "delete") openDeleteDialog(r);
  if (btn.dataset.act === "test") {
    btn.disabled = true;
    btn.textContent = "Testando…";
    try {
      const t = await api("/api/routers/test", { method: "POST", body: { id: r.id } });
      alert(testSummary(t, r.name));
    } catch (e) {
      alert(`${r.name}: ${e.message}`);
    } finally {
      btn.disabled = false;
      btn.textContent = "Testar";
    }
  }
});

function testSummary(t, name) {
  return t.status === "online"
    ? `${name}: conexão OK\n${t.board} · RouterOS ${t.version} · identity ${t.identity}\n${t.entries} entrada(s) na lista · ${t.latency_ms} ms`
    : `${name}: FALHOU\n${t.error}`;
}

// formulario
const dlg = $("#router-dialog");
const form = $("#router-form");
const F = (n) => form.elements.namedItem(n);
let editing = null;

function openRouterDialog(r) {
  editing = r || null;
  form.reset();
  $("#router-dialog-title").textContent = r ? `Editar ${r.name}` : "Cadastrar MikroTik";
  $("#router-test-result").innerHTML = "";
  F("password").placeholder = r ? "em branco = manter a senha atual" : "";
  F("password").required = !r;
  if (r) {
    ["name", "host", "port", "username", "timeout"].forEach((k) => { F(k).value = r[k]; });
    F("use_ssl").checked = r.use_ssl;
    F("enabled").checked = r.enabled;
  } else {
    F("username").value = "f2b-agent";
    F("enabled").checked = true;
  }
  dlg.showModal();
}

function formData() {
  return {
    id: editing ? editing.id : undefined,
    name: F("name").value.trim(),
    host: F("host").value.trim(),
    port: F("port").value ? Number(F("port").value) : undefined,
    timeout: F("timeout").value ? Number(F("timeout").value) : undefined,
    username: F("username").value.trim(),
    password: F("password").value,
    use_ssl: F("use_ssl").checked,
    enabled: F("enabled").checked,
  };
}

$("#router-add").addEventListener("click", () => openRouterDialog(null));
$("#router-cancel").addEventListener("click", () => dlg.close());
F("use_ssl").addEventListener("change", () => {
  if (!F("port").value || ["8728", "8729"].includes(F("port").value)) F("port").value = F("use_ssl").checked ? 8729 : 8728;
});

$("#router-test").addEventListener("click", async () => {
  const box = $("#router-test-result");
  box.innerHTML = '<p class="muted">Testando conexão…</p>';
  try {
    const t = await api("/api/routers/test", { method: "POST", body: formData() });
    box.innerHTML = t.status === "online"
      ? `<div class="alert ok">Conexão OK: ${esc(t.board)} · RouterOS ${esc(t.version)} · identity ${esc(t.identity)} · ${t.entries} entrada(s) na lista</div>`
      : `<div class="alert">Falhou: ${esc(t.error)}</div>`;
  } catch (e) {
    box.innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  }
});

form.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const save = $("#router-save");
  save.disabled = true;
  try {
    if (editing) await api(`/api/routers/${editing.id}`, { method: "PUT", body: formData() });
    else await api("/api/routers", { method: "POST", body: formData() });
    dlg.close();
    loadOverview();
  } catch (e) {
    $("#router-test-result").innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  } finally {
    save.disabled = false;
  }
});

// exclusao
const delDlg = $("#delete-dialog");
let deleting = null;
function openDeleteDialog(r) {
  deleting = r;
  $("#delete-name").textContent = r.name;
  $("#delete-error").innerHTML = "";
  $("#delete-flush").checked = true;
  delDlg.showModal();
}
$("#delete-cancel").addEventListener("click", () => delDlg.close());
$("#delete-confirm").addEventListener("click", async () => {
  const btn = $("#delete-confirm");
  btn.disabled = true;
  try {
    const flush = $("#delete-flush").checked ? 1 : 0;
    await api(`/api/routers/${deleting.id}?flush=${flush}`, { method: "DELETE" });
    delDlg.close();
    loadOverview();
  } catch (e) {
    $("#delete-error").innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
});

// ---------------------------------------------------------------------------
// ataques web: deteccoes nos logs do nginx, regras e bloqueios automaticos
// ---------------------------------------------------------------------------
let httpData = null;
const ACTION_VIEW = { desligada: ["st-muted", "desligada"], alertar: ["st-warn", "alertar"], bloquear: ["st-bad", "bloquear"] };

async function loadHttp() {
  const params = new URLSearchParams({ hours: $("#http-hours").value });
  ["rule", "server", "text"].forEach((k) => { const v = $(`#http-${k}`).value.trim(); if (v) params.set(k, v); });
  try {
    httpData = await api(`/api/http?${params}`);
    $("#http-error").innerHTML = "";
    renderHttp();
  } catch (e) {
    $("#http-error").innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  }
}

function keepOptions(sel, first, items) {
  const el = $(sel);
  const cur = el.value;
  el.innerHTML = `<option value="">${first}</option>` + items.map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join("");
  el.value = cur;
}

const ipCell = (ip, proxy) => `<button type="button" class="link mono" data-check="${esc(ip)}">${esc(ip)}</button>`
  + (proxy ? ` <span class="pill warn" title="nunca bloqueado automaticamente">${esc(proxy)}</span>` : "");

function renderHttp() {
  const d = httpData;
  const period = { 1: "na última hora", 24: "em 24 h", 168: "em 7 dias", 720: "em 30 dias" }[d.hours] || `em ${d.hours} h`;
  keepOptions("#http-rule", "todas as regras", d.rules.map((r) => [r.name, r.label]));
  keepOptions("#http-server", "todos os servidores", d.server_names.map((n) => [n, n]));
  $("#http-info").textContent = `${d.detections.length} detecção(ões) listada(s)`;
  $("#http-proxy").innerHTML = d.proxy_suspects.length
    ? `<div class="alert warn"><strong>IP de proxy no log:</strong> ${d.proxy_suspects.slice(0, 5).map(esc).join(", ")}${d.proxy_suspects.length > 5 ? "…" : ""}.
       Se o nginx está atrás da Cloudflare ou de outro proxy, o log mostra o IP do proxy, e não o do visitante. Configure o <span class="mono">real_ip</span> no nginx (veja o README).
       Esses IPs nunca são bloqueados automaticamente.</div>` : "";
  $("#http-kpis").innerHTML = [
    [d.totals.detections, `detecções ${period}`], [d.totals.ips, `IPs distintos ${period}`],
    [d.totals.blocked, "bloqueados agora por ataque web"],
    [`${d.servers.filter((x) => x.enabled && x.health && !x.health.fails).length}/${d.servers.filter((x) => x.enabled).length}`, "logs acompanhados em dia"],
  ].map(([v, l]) => `<div class="stat"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join("");

  $("#http-rules").innerHTML = "<thead><tr><th>regra</th><th>o que detecta</th><th>ação</th><th class=\"num\">detecções</th><th class=\"num\">IPs</th></tr></thead><tbody>"
    + d.rules.map((r) => {
      const [cls, label] = ACTION_VIEW[r.action] || ["", r.action];
      return `<tr><td><strong>${esc(r.label)}</strong></td><td class="small muted">${esc(r.description)}</td>
        <td><span class="st ${cls}">${esc(label)}</span></td><td class="num">${r.count}</td><td class="num">${r.ips}</td></tr>`;
    }).join("") + "</tbody>";
  renderAi(d.ai);
  renderHoneypot(d.honeypot);
  renderEgress(d.egress);
  $("#combo-hits").innerHTML = d.combo_hits.length
    ? "<thead><tr><th>quando</th><th>IP</th><th>país</th><th>regra combinada</th><th>resultado</th><th>detecções na janela</th><th>site (Host)</th><th>servidor</th></tr></thead><tbody>"
      + d.combo_hits.map((h) => {
        const [cls, label] = OUTCOME_VIEW[h.outcome] || ["", h.outcome];
        return `<tr><td class="nowrap small">${fmtTs(h.ts)}</td><td>${ipCell(h.ip, null)}</td><td class="nowrap">${countryLabel(h.country)}</td>
          <td><strong>${esc(h.combo_name)}</strong></td>
          <td class="nowrap"><span class="st ${cls}">${esc(label)}</span>${h.outcome === "protegido" ? ` <span class="muted small">${esc(h.reason)}</span>` : ""}</td>
          <td class="small">${h.rules.map((r) => `<span class="pill">${esc(r)}</span>`).join(" ")}</td>
          <td class="mono small">${h.host ? esc(h.host) : '<span class="muted">—</span>'}</td><td class="small">${esc(h.server)}</td></tr>`;
      }).join("") + "</tbody>"
    : '<tbody><tr><td class="empty">nenhuma regra combinada atuou no período</td></tr></tbody>';

  $("#http-servers").innerHTML = d.servers.length ? `<div class="table-wrap"><table class="table"><tbody>${d.servers.map((x) => {
    const h = x.health;
    const st = !x.enabled ? '<span class="pill warn">desativado</span>'
      : h && h.fails ? `<span class="pill bad">falhando</span><div class="muted small">${esc(h.last_error)}</div>`
        : h ? '<span class="pill ok">em dia</span>' : '<span class="pill">aguardando</span>';
    return `<tr><td><strong>${esc(x.name)}</strong></td><td class="mono small">${x.host ? `${esc(x.host)}:` : ""}${esc(x.path)}</td><td>${st}</td></tr>`;
  }).join("")}</tbody></table></div>` : '<p class="muted small">Nenhum log configurado ainda.</p>';

  $("#http-blocks").innerHTML = d.blocks.length
    ? "<thead><tr><th>IP</th><th>país</th><th>regra</th><th>servidor</th><th>até</th><th></th></tr></thead><tbody>"
      + d.blocks.map((b) => `<tr><td>${ipCell(b.ip, b.proxy)}</td><td class="nowrap">${countryLabel(b.country)}</td>
        <td><span class="pill bad">${esc(b.rule)}</span>${b.cycles > 1 ? ` <span class="muted small">${b.cycles}ª vez</span>` : ""}</td>
        <td class="small">${esc(b.server)}</td><td class="nowrap small">${fmtTs(b.release_at)}</td>
        <td>${can("operador") ? `<button type="button" class="btn small" data-act="http-release" data-ip="${esc(b.ip)}">Liberar</button>` : ""}</td></tr>`).join("") + "</tbody>"
    : '<tbody><tr><td class="empty">nenhum IP bloqueado por ataque web</td></tr></tbody>';

  $("#http-top").innerHTML = d.top_ips.length
    ? "<thead><tr><th>IP</th><th>país</th><th class=\"num\">detecções</th><th>regras</th><th>servidor / site</th><th>última</th><th></th></tr></thead><tbody>"
      + d.top_ips.map((t) => `<tr><td>${ipCell(t.ip, t.proxy)}</td><td class="nowrap">${countryLabel(t.country)}</td><td class="num">${t.n}</td>
        <td>${(t.rules || "").split(",").map((x) => `<span class="pill">${esc(x)}</span>`).join(" ")}</td>
        <td class="small">${esc((t.servers || "").split(",").join(", "))}${t.hosts ? `<div class="mono muted">${esc(t.hosts.split(",").join(", "))}</div>` : ""}</td><td class="nowrap small">${fmtTs(t.last)}</td>
        <td><div class="actions">${t.blocked ? '<span class="st st-bad">bloqueado</span>'
          : (can("operador") && !t.proxy ? `<button type="button" class="btn small" data-act="bl-add" data-entry="${esc(t.ip)}">+ Blacklist</button>` : "")}</div></td></tr>`).join("") + "</tbody>"
    : '<tbody><tr><td class="empty">nenhuma detecção no período</td></tr></tbody>';

  $("#http-detections").innerHTML = d.detections.length
    ? "<thead><tr><th>quando</th><th>IP</th><th>país</th><th>regra</th><th>servidor</th><th title=\"Host pedido (só quando o log_format do nginx inclui $host)\">site (Host)</th><th>requisição</th><th>User-Agent</th><th>ação</th></tr></thead><tbody>"
      + d.detections.map((x) => `<tr><td class="nowrap small">${fmtTs(x.ts)}</td><td>${ipCell(x.ip, x.proxy)}</td>
        <td class="nowrap">${countryLabel(x.country)}</td><td><span class="pill">${esc(x.rule)}</span><div class="muted small">${esc(x.reason)}</div></td>
        <td class="small">${esc(x.server)}</td>
        <td class="mono small">${x.host ? esc(x.host) : '<span class="muted" title="o log não traz o Host">—</span>'}</td>
        <td class="mono small req" title="${esc(`${x.method} ${x.path}`)}">${esc(x.method)} ${esc(x.path.slice(0, 90))} <span class="muted">→ ${x.status}</span></td>
        <td class="small muted ua" title="${esc(x.ua)}">${esc(x.ua.slice(0, 60))}</td>
        <td><span class="st ${x.action === "bloquear" ? "st-bad" : "st-warn"}">${x.action === "bloquear" ? "bloqueado" : "alertado"}</span></td></tr>`).join("") + "</tbody>"
    : '<tbody><tr><td class="empty">nenhuma detecção no período</td></tr></tbody>';
}

["#http-hours", "#http-rule", "#http-server"].forEach((sel) => $(sel).addEventListener("change", loadHttp));
let httpTextTimer = null;
$("#http-text").addEventListener("input", () => { clearTimeout(httpTextTimer); httpTextTimer = setTimeout(loadHttp, 400); });

// honeypot: conexoes recebidas na porta isca
const HP_OUTCOME = { bloqueado: ["st-bad", "bloqueado"], "ja bloqueado": ["st-muted", "já bloqueado"],
  observado: ["st-warn", "teria bloqueado"], protegido: ["st-info", "protegido"] };
// "8888,2323" -> "portas 2323, 8888" (a lista ja vem ordenada do servidor)
const portsLabel = (v) => {
  const list = String(v || "").split(",").filter(Boolean);
  return `${list.length > 1 ? "portas" : "porta"} <span class="mono">${esc(list.join(", "))}</span>`;
};
function renderHoneypot(hp) {
  const h = hp.health;
  $("#hp-status").innerHTML = !hp.enabled ? "· desligado (Configurações → Honeypot)"
    : `· ${portsLabel(hp.port)} em <span class="mono">${esc(hp.bind)}</span>, ${hp.mode === "bloquear" ? `bloqueia por ${esc(hp.block_time)}` : "só registra"} · `
      + (h && h.fails ? `<span class="st st-bad">falhando</span> ${esc(h.last_error)}` : (h ? '<span class="st st-ok">ouvindo</span>' : "iniciando…"))
      + ` · ${hp.totals.n} conexão(ões) de ${hp.totals.ips} IP(s), ${hp.totals.blocked} bloqueado(s) no período`;
  const sensors = (hp.sensors || []).filter((x) => x.enabled);
  if (sensors.length) {
    $("#hp-status").innerHTML += ` · sensores: ${sensors.map((x) => `<span class="mono">${esc(x.name)}</span> `
      + (x.health && x.health.fails ? `<span class="st st-bad" title="${esc(x.health.last_error)}">falhando</span>`
        : x.health ? '<span class="st st-ok">conectado</span>' : "conectando…")).join(", ")}`;
  }
  const shown = new Set(); // um botao por IP (na linha mais recente)
  $("#hp-hits").innerHTML = hp.hits.length
    ? "<thead><tr><th>quando</th><th>IP</th><th>país</th><th>onde</th><th>protocolo</th><th>site (Host / SNI)</th><th>o que mandou</th><th>resultado</th><th></th></tr></thead><tbody>"
      + hp.hits.map((x) => {
        const [cls, label] = HP_OUTCOME[x.outcome] || ["", x.outcome];
        const what = x.protocol === "http" ? `${x.method} ${x.path}` : x.detail;
        return `<tr><td class="nowrap small">${fmtTs(x.ts)}</td><td>${ipCell(x.ip, null)}</td><td class="nowrap">${countryLabel(x.country)}</td>
          <td class="mono small nowrap" title="porta ${x.port}">${x.sensor ? esc(x.sensor) : "este servidor"}<span class="muted">:${x.port}</span></td>
          <td><span class="pill">${esc(x.protocol)}</span></td><td class="mono small">${x.host ? esc(x.host) : '<span class="muted">—</span>'}</td>
          <td class="mono small req" title="${esc(what)}${x.ua ? ` · ${esc(x.ua)}` : ""}">${esc(what.slice(0, 90))}${x.ua ? `<div class="muted">${esc(x.ua.slice(0, 60))}</div>` : ""}</td>
          <td class="nowrap"><span class="st ${cls}">${esc(label)}</span>${x.reason ? ` <span class="muted small">${esc(x.reason)}</span>` : ""}</td>
          <td>${x.active && can("operador") && !shown.has(x.ip) && shown.add(x.ip) ? `<button type="button" class="btn small" data-act="http-release" data-ip="${esc(x.ip)}">Liberar</button>` : ""}</td></tr>`;
      }).join("") + "</tbody>"
    : `<tbody><tr><td class="empty">${hp.enabled || sensors.length ? "nenhuma conexão no período" : "honeypot desligado"}</td></tr></tbody>`;
}

// trafego de saida para IPs bloqueados: lido do log dos MikroTiks
const endpoint = (ip, port) => `${ip.includes(":") && port ? `[${esc(ip)}]` : esc(ip)}${port ? `<span class="muted">:${port}</span>` : ""}`;
function renderEgress(eg) {
  if (!eg) return;
  const t = eg.totals;
  $("#eg-status").innerHTML = !eg.enabled ? "· desligado (Configurações → Tráfego de saída)"
    : `· lista <span class="mono">${esc(eg.list_name)}</span> · ` + eg.routers.map((r) => `<span class="mono">${esc(r.name)}</span> `
      + (r.health && r.health.fails ? `<span class="st st-bad" title="${esc(r.health.last_error)}">falhando</span>`
        : r.health ? '<span class="st st-ok">registrando</span>' : "aguardando…")).join(", ")
      + ` · ${t.n} conexão(ões) de ${t.srcs} origem(ns) para ${t.dsts} IP(s) no período`;
  const failing = eg.enabled ? eg.routers.filter((r) => r.health && r.health.fails) : [];
  const errors = failing.map((r) => `<div class="alert"><strong>${esc(r.name)}:</strong> ${esc(r.health.last_error)}</div>`).join("");
  $("#eg-hits").innerHTML = eg.hits.length
    ? "<thead><tr><th>quando</th><th>origem</th><th>destino</th><th>caminho</th><th>motivo do bloqueio</th><th class=\"num\">conexões</th></tr></thead><tbody>"
      + eg.hits.map((x) => `<tr><td class="nowrap small">${fmtTs(x.ts)}${x.last_ts && x.last_ts !== x.ts ? `<div class="muted">até ${fmtTs(x.last_ts)}</div>` : ""}</td>
          <td class="mono small nowrap">${endpoint(x.src, x.src_port)}${x.chain === "output" ? '<div class="muted">o próprio roteador</div>' : ""}</td>
          <td class="nowrap"><button type="button" class="link mono" data-check="${esc(x.dst)}">${esc(x.dst)}</button>${x.dst_port ? `<span class="muted mono small">:${x.dst_port}</span>` : ""}
            <div class="small"><span class="pill">${esc(x.proto)}</span> ${countryLabel(x.country)}</div></td>
          <td class="mono small">${esc(x.router)}<div class="muted">${esc(x.in_if || "—")} → ${esc(x.out_if || "—")}</div></td>
          <td class="small">${esc(x.reason)}</td><td class="num">${x.hits}</td></tr>`).join("") + "</tbody>"
    : `<tbody><tr><td class="empty">${eg.enabled ? "nenhuma conexão de saída para IP bloqueado no período" : "registro desligado"}</td></tr></tbody>`;
  $("#eg-hits").closest(".card").querySelectorAll(".alert").forEach((x) => x.remove());
  if (errors) $("#eg-hits").closest(".table-wrap").insertAdjacentHTML("beforebegin", errors);
  if (egressFocus) {
    egressFocus = false;
    const card = $("#eg-hits").closest(".card");
    card.classList.remove("flash");
    void card.offsetWidth; // reinicia a animacao
    card.classList.add("flash");
    card.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

// triagem por IA: sugestoes que o operador bloqueia ou descarta
const VERDICT_VIEW = { malicioso: "st-bad", suspeito: "st-warn", legitimo: "st-ok" };
const RISK_VIEW = { alto: "st-bad", medio: "st-warn", baixo: "st-ok" };
const riskBadge = (r) => (r ? `<span class="st ${RISK_VIEW[r] || ""}">risco ${esc(r === "medio" ? "médio" : r)}</span>` : "");
function renderAi(ai) {
  const last = ai.last;
  $("#ai-run").hidden = !can("admin") || !ai.enabled;
  $("#ai-status").innerHTML = !ai.enabled
    ? '<span class="muted">Desligada. Ligue em Configurações → Triagem por IA.</span>'
    : `Ligada: <span class="mono">${esc(ai.model)}</span> a cada ${ai.interval} min.`
      + (ai.pending ? " <strong>Rodada pedida: começa em alguns segundos.</strong>" : "")
      + (last ? ` Última rodada ${fmtTs(last.ts)}: ${last.error ? `<span class="st st-bad">falhou</span> ${esc(last.error)}`
        : `${last.sent} IP(s) enviados, ${last.results} classificados${typeof last.cost === "number" ? ` (US$ ${last.cost.toFixed(4)})` : ""}`}.` : " Nenhuma rodada ainda.")
      + (ai.last_test ? ` Último teste ${fmtTs(ai.last_test.ts)}: ${ai.last_test.ok ? '<span class="st st-ok">claude funcionando</span>'
        : '<span class="st st-bad">falhou</span>'}.` : (can("admin") ? " Use <strong>Testar a IA</strong> para validar o claude." : ""));
  $("#ai-runs").innerHTML = ai.runs.length
    ? "<thead><tr><th>quando</th><th>origem</th><th>resultado</th><th>risco e resumo do Claude</th><th class=\"num\">IPs</th><th>duração</th><th>custo</th></tr></thead><tbody>"
      + ai.runs.map((r) => `<tr><td class="nowrap small">${fmtTs(r.ts)}</td>
        <td class="small">${esc(r.trigger)}<div class="muted mono">${esc(r.model)}</div></td>
        <td class="nowrap">${r.ok ? '<span class="st st-ok">ok</span>' : '<span class="st st-bad">erro</span>'}
          ${r.malicious ? `<div class="small">${r.malicious} malicioso(s)</div>` : ""}${r.suspicious ? `<div class="small">${r.suspicious} suspeito(s)</div>` : ""}</td>
        <td class="small">${riskBadge(r.risk)} ${esc(r.summary)}${r.error ? `<div class="alert">${esc(r.error)}</div>` : ""}
          ${r.raw ? `<details><summary class="muted">resposta do claude</summary><pre class="code">${esc(r.raw)}</pre></details>` : ""}</td>
        <td class="num" title="${esc(r.ips.join(", "))}">${r.sent}</td>
        <td class="nowrap small">${r.duration_ms != null ? `${(r.duration_ms / 1000).toFixed(1)} s` : "—"}</td>
        <td class="nowrap small">${typeof r.cost === "number" ? `US$ ${r.cost.toFixed(4)}` : "—"}</td></tr>`).join("") + "</tbody>"
    : '<tbody><tr><td class="empty">nenhuma rodada no período</td></tr></tbody>';
  $("#ai-verdicts").innerHTML = ai.verdicts.length
    ? "<thead><tr><th>quando</th><th>IP</th><th>país</th><th>veredito</th><th>motivo</th><th>requisições</th><th></th></tr></thead><tbody>"
      + ai.verdicts.map((v) => `<tr><td class="nowrap small">${fmtTs(v.ts)}</td><td>${ipCell(v.ip, null)}<div class="muted small">${esc(v.server)}</div></td>
        <td class="nowrap">${countryLabel(v.country)}</td>
        <td class="nowrap"><span class="st ${VERDICT_VIEW[v.verdict] || ""}">${esc(v.verdict)}</span> <span class="muted small">${v.confidence}%</span></td>
        <td class="small">${esc(v.reason)}</td>
        <td class="small"><details><summary>${v.requests} estranha(s)</summary>${v.sample.map((x) => `<div class="mono small req">${x.host ? `<span class="muted">${esc(x.host)}</span> ` : ""}${esc(x.method)} ${esc(x.path.slice(0, 100))} → ${x.status}</div>`).join("")}</details></td>
        <td><div class="actions">${v.status !== "sugestao" ? `<span class="st ${v.status === "bloqueado" ? "st-bad" : "st-muted"}">${esc(v.status)}</span>`
          : (can("operador") && v.verdict !== "legitimo" ? `<button type="button" class="btn small" data-ai-act="bloquear" data-id="${v.id}">Bloquear</button>
            <button type="button" class="btn small" data-ai-act="descartar" data-id="${v.id}">Descartar</button>` : "")}</div></td></tr>`).join("") + "</tbody>"
    : '<tbody><tr><td class="empty">nenhuma sugestão no período</td></tr></tbody>';
}

$("#ai-verdicts").addEventListener("click", async (ev) => {
  const btn = ev.target.closest("[data-ai-act]");
  if (!btn) return;
  const v = httpData.ai.verdicts.find((x) => String(x.id) === btn.dataset.id);
  if (btn.dataset.aiAct === "bloquear" && !confirm(`Bloquear ${v.ip} nos MikroTiks (sugestão da IA: ${v.verdict}, ${v.confidence}%)?\n\nO bloqueio segue o tempo das regras de ataque web e pode ser liberado depois.`)) return;
  btn.disabled = true;
  try {
    await api("/api/ai/decide", { method: "POST", body: { id: v.id, action: btn.dataset.aiAct } });
    toast(btn.dataset.aiAct === "bloquear" ? `${v.ip} bloqueado. O agente está aplicando nos MikroTiks…` : "Sugestão descartada.");
    loadHttp();
    if (btn.dataset.aiAct === "bloquear") refreshSoon();
  } catch (e) {
    toast(e.message, "bad");
    btn.disabled = false;
  }
});

$("#ai-test").addEventListener("click", async (ev) => {
  const btn = ev.target;
  const box = $("#ai-test-result");
  btn.disabled = true;
  box.innerHTML = '<p class="muted small">Enviando a amostra de teste ao claude (pode levar até 1 minuto)…</p>';
  try {
    const t = await api("/api/ai/test", { method: "POST" });
    box.innerHTML = `<div class="alert ${t.ok ? "ok" : ""}"><strong>${t.ok ? "Claude funcionando" : "O teste falhou"}</strong>
      <ul class="checks">${t.checks.map((c) => `<li>${c.ok ? "✔" : "✘"} ${esc(c.name)}${c.detail ? `: <span class="small">${esc(c.detail)}</span>` : ""}</li>`).join("")}</ul>
      ${!t.ok && t.raw ? `<details><summary>resposta do claude</summary><pre class="code">${esc(t.raw)}</pre></details>` : ""}</div>`;
    loadHttp();
  } catch (e) {
    box.innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
});

$("#ai-run").addEventListener("click", async () => {
  try {
    await api("/api/ai/run", { method: "POST" });
    toast("Rodada da triagem pedida. O agente roda em alguns segundos.");
    setTimeout(loadHttp, 1500);
  } catch (e) {
    toast(e.message, "bad");
  }
});

// ---------------------------------------------------------------------------
// fontes externas (outros servidores com fail2ban, lidos por SSH)
// ---------------------------------------------------------------------------
let sourcesData = null;
const srcDlg = $("#source-dialog");
const srcForm = $("#source-form");
const S = (n) => srcForm.elements.namedItem(n);
let editingSource = null;

async function loadSources() {
  try {
    sourcesData = await api("/api/sources");
    $("#sources-error").innerHTML = "";
    renderSources();
  } catch (e) {
    $("#sources-error").innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  }
}

function sourceStatus(src) {
  const h = src.health;
  if (!src.enabled) return '<span class="pill warn">desativada</span>';
  if (src.kind === "http" || src.kind === "honeypot") {
    if (h && h.fails) return `<span class="pill bad">falhando</span><div class="muted small">${esc(h.last_error)}</div>`;
    return h ? `<span class="pill ok">conectado</span><div class="muted small">desde ${fmtTs(h.last_ok)}</div>` : '<span class="pill">conectando…</span>';
  }
  if (h && h.fails) {
    return `<span class="pill bad">falhando</span><div class="muted small">${esc(h.last_error)}</div>`
      + (src.fetched_at ? `<div class="muted small">última lista boa: ${fmtTs(src.fetched_at)}${src.stale ? " (expirada)" : ""}</div>` : "");
  }
  if (src.stale) return `<span class="pill bad">lista expirada</span><div class="muted small">lida pela última vez ${fmtTs(src.fetched_at)}</div>`;
  if (src.fetched_at) return `<span class="pill ok">em dia</span><div class="muted small">lida ${fmtTs(src.fetched_at)}</div>`;
  return '<span class="pill">aguardando a 1ª leitura</span>';
}

function renderSources() {
  const d = sourcesData;
  $("#count-sources").textContent = d.sources.length || "";
  $("#source-authkeys").textContent = d.authorized_keys || `não foi possível gerar a chave do agente: ${d.key_error || "?"}`;
  $("#source-authkeys-root").textContent = d.authorized_keys_root || "—";
  $("#source-authkeys-http").textContent = d.authorized_keys_http || "—";
  $("#source-authkeys-sensor").textContent = d.authorized_keys_sensor || "—";
  $("#source-stale").textContent = d.source_stale || "tempo indeterminado";
  $("#sources-table").innerHTML = `<thead><tr><th>nome</th><th>servidor</th><th>jails / log</th><th>situação</th><th class="num">IPs</th><th>chave do servidor</th><th>última alteração</th><th></th></tr></thead><tbody>`
    + (d.sources.length ? d.sources.map((src) => `<tr>
        <td><strong>${esc(src.name)}</strong></td>
        <td class="mono small">${esc(src.username)}@${esc(src.host)}${src.port !== 22 ? `:${src.port}` : ""}<div class="muted">${src.kind === "ssh" ? `a cada ${src.interval} s` : "tempo real"}</div></td>
        <td class="small">${src.kind === "http" ? `<span class="pill info">log do nginx</span><div class="mono muted">${esc(src.path)}</div>`
          : src.kind === "honeypot" ? `<span class="pill info">honeypot remoto</span> ${portsLabel(src.listen_port)}<div class="mono muted">${esc(src.path)}</div>`
          : (src.jails ? esc(src.jails) : '<span class="muted">todas</span>')}</td>
        <td>${sourceStatus(src)}${src.kind === "honeypot" ? `<div class="muted small">${src.hits_24h ? `${src.hits_24h} conexão(ões) em 24 h, última ${fmtTs(src.last_hit)}` : "nenhuma conexão em 24 h"}</div>` : ""}</td>
        <td class="num" title="${src.kind === "honeypot" ? "IPs distintos em 24 h" : esc(Object.entries(src.jail_counts).map(([j, n]) => `${j}: ${n}`).join(", "))}">${src.kind === "ssh" && src.fetched_at ? src.ip_count : src.kind === "honeypot" ? src.ip_count : "—"}</td>
        <td class="mono small">${src.host_keys.length ? src.host_keys.map(([fp, type]) => `<div title="${esc(type)}">${esc(fp.slice(0, 22))}…</div>`).join("") : '<span class="muted">ainda não conectou</span>'}</td>
        <td class="small muted nowrap">${esc(src.updated_by || "")} ${fmtTs(src.updated_at)}</td>
        <td><div class="actions">
          ${src.kind === "honeypot" ? `<button class="btn small" data-src-act="install" data-id="${esc(src.id)}" title="instala ou atualiza o sensor com usuário e senha de uso único">Instalar</button>` : ""}
          <button class="btn small" data-src-act="test" data-id="${esc(src.id)}">Testar</button>
          <button class="btn small" data-src-act="edit" data-id="${esc(src.id)}">Editar</button>
          ${src.host_keys.length ? `<button class="btn small" data-src-act="forget" data-id="${esc(src.id)}" title="use se o servidor foi reinstalado e a chave dele mudou">Esquecer chave</button>` : ""}
          <button class="btn small" data-src-act="delete" data-id="${esc(src.id)}">Excluir</button>
        </div></td></tr>`).join("")
      : '<tr><td colspan="8" class="empty">nenhuma fonte cadastrada: só o fail2ban deste servidor alimenta os bloqueios</td></tr>')
    + "</tbody>";
}

function sourceTestText(t) {
  const keys = t.host_keys && t.host_keys.length ? ` Chave do servidor: ${t.host_keys.map(([fp]) => fp).join(", ")}.` : "";
  if (!t.ok) return [false, `Falhou: ${t.error}.${keys}`];
  if (t.kind === "honeypot") {
    return [true, `Conexão OK: ${t.lines} linha(s) no arquivo do sensor, ${t.parsed} válida(s)`
      + `${t.last_ts ? `, a mais recente de ${fmtTs(t.last_ts)}` : " (nenhuma conexão registrada ainda)"}.`
      + `${t.warning ? ` Aviso: ${t.warning}.` : ""}${keys}`];
  }
  if (t.kind === "http") {
    const fmt = t.lines ? ` ${t.parsed} de ${t.lines} no formato esperado (combined)${t.parsed < t.lines ? ": confira o log_format do nginx" : ""}.` : "";
    return [true, `Conexão OK: ${t.lines} linha(s) do log em 5 s${t.lines ? "" : " (sem tráfego nesse tempo?)"}.${fmt}`
      + `${t.warning ? ` Aviso: ${t.warning}.` : ""}${keys}`];
  }
  const jails = Object.entries(t.jails).map(([j, n]) => `${j} (${n})`).join(", ") || "nenhuma jail ativa";
  return [true, `Conexão OK: ${t.total} IP(s) banido(s). Jails: ${jails}. Replicadas: ${t.replicated.join(", ") || "nenhuma"}.${keys}`];
}

$("#sources-table").addEventListener("click", async (ev) => {
  const btn = ev.target.closest("[data-src-act]");
  if (!btn) return;
  const src = sourcesData.sources.find((x) => x.id === btn.dataset.id);
  if (!src) return;
  const act = btn.dataset.srcAct;
  if (act === "edit") return openSourceDialog(src);
  if (act === "install") return openSensorDialog(src);
  btn.disabled = true;
  try {
    if (act === "test") {
      btn.textContent = "Testando…";
      alert(`${src.name}: ${sourceTestText(await api("/api/sources/test", { method: "POST", body: { id: src.id } }))[1]}`);
    }
    if (act === "forget" && confirm(`Esquecer a chave gravada do servidor ${src.host}?\n\nUse só se ele foi reinstalado. Na próxima leitura a chave nova é aceita e gravada.`)) {
      await api(`/api/sources/${src.id}/forget-host`, { method: "POST" });
      toast(`Chave de ${src.host} esquecida.`);
    }
    if (act === "delete" && confirm(`Excluir a fonte ${src.name}?\n\nOs IPs que só ela banía saem dos MikroTiks (sem retenção).`)) {
      await api(`/api/sources/${src.id}`, { method: "DELETE" });
      toast(`Fonte ${src.name} excluída.`);
      refreshSoon();
    }
  } catch (e) {
    toast(e.message, "bad");
  } finally {
    btn.disabled = false;
    if (act === "test") btn.textContent = "Testar";
    loadSources();
  }
});

function syncSourceKind() {
  const kind = S("kind").value;
  $$("#source-form [data-kind]").forEach((el) => { el.hidden = !el.dataset.kind.split(" ").includes(kind); });
  if (!editingSource && Object.values(SRC_USER).includes(S("username").value)) S("username").value = SRC_USER[kind];
  if (!editingSource && Object.values(SRC_PATH).includes(S("path").value)) S("path").value = SRC_PATH[kind] || "";
  S("path").placeholder = SRC_PATH[kind] || "";
}
const SRC_USER = { ssh: "f2b", http: "f2blog", honeypot: "f2bhp" };
const SRC_PATH = { http: "/var/log/nginx/access.log", honeypot: "/var/log/f2b-honeypot/hits.jsonl" };
S("kind").addEventListener("change", syncSourceKind);

function openSourceDialog(src) {
  editingSource = src || null;
  srcForm.reset();
  $("#source-dialog-title").textContent = src ? `Editar ${src.name}` : "Cadastrar fonte";
  $("#source-test-result").innerHTML = "";
  if (src) {
    ["kind", "name", "host", "username", "port", "jails", "interval", "path", "listen_port"].forEach((k) => { S(k).value = src[k] || ""; });
    S("enabled").checked = src.enabled;
  } else {
    S("username").value = "f2b";
    S("enabled").checked = true;
  }
  S("kind").disabled = !!src;  // o tipo nao muda depois de cadastrada
  syncSourceKind();
  srcDlg.showModal();
}

function sourceFormData() {
  return {
    id: editingSource ? editingSource.id : undefined,
    kind: S("kind").value, path: S("path").value.trim() || SRC_PATH[S("kind").value] || "",
    listen_port: S("listen_port").value.trim() || "8888",
    name: S("name").value.trim(), host: S("host").value.trim(), username: S("username").value.trim(),
    port: S("port").value ? Number(S("port").value) : 22, jails: S("jails").value.trim(),
    interval: S("interval").value ? Number(S("interval").value) : 300, enabled: S("enabled").checked,
  };
}

// honeypot remoto: instalacao com usuario e senha de uso unico (a senha so vai neste pedido)
const sensorDlg = $("#sensor-dialog");
const sensorForm = $("#sensor-form");
let sensorSource = null;
function openSensorDialog(src) {
  sensorSource = src;
  sensorForm.reset();
  $("#sensor-host").textContent = src.host;
  $("#sensor-port").textContent = String(src.listen_port).split(",").join(", ");
  sensorForm.elements.admin_port.value = src.port !== 22 ? src.port : "";
  $("#sensor-result").innerHTML = "";
  $("#sensor-install").disabled = false;
  sensorDlg.showModal();
}
$("#sensor-cancel").addEventListener("click", () => { sensorForm.elements.password.value = ""; sensorDlg.close(); });
sensorForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const btn = $("#sensor-install");
  const f = sensorForm.elements;
  const body = { admin_user: f.admin_user.value.trim(), admin_port: f.admin_port.value ? Number(f.admin_port.value) : undefined,
    password: f.password.value };
  f.password.value = "";
  btn.disabled = true;
  $("#sensor-result").innerHTML = '<p class="muted">Instalando por SSH (pode levar até um minuto)…</p>';
  try {
    const r = await api(`/api/sources/${sensorSource.id}/install`, { method: "POST", body });
    const keys = r.host_keys && r.host_keys.length ? ` Chave do servidor gravada: ${r.host_keys.map(([fp]) => fp).join(", ")}.` : "";
    const failed = r.ports_failed || [];
    const okPorts = (r.ports_ok || []).length ? ` Ouvindo na(s) porta(s) ${r.ports_ok.join(", ")}.` : "";
    $("#sensor-result").innerHTML = !r.ok ? `<div class="alert">Falhou: ${esc(r.error)}</div>`
      : `<div class="alert ok">Sensor instalado e rodando${r.ufw ? " (portas liberadas no ufw)" : ""}.${esc(okPorts)} A senha foi descartada; o agente passa a ler o sensor pela chave em alguns segundos.${esc(keys)}</div>`
        + (failed.length ? `<div class="alert warn">Não abriram no servidor: ${failed.map((x) => `<strong>porta ${x.port}</strong> (${esc(x.error)})`).join("; ")}. As outras portas funcionam. Normalmente a porta já é usada por outro serviço do servidor: troque-a em Editar e use Instalar de novo.</div>` : "");
    if (r.ok) { btn.textContent = "Instalado"; loadSources(); } else btn.disabled = false;
  } catch (e) {
    $("#sensor-result").innerHTML = `<div class="alert">${esc(e.message)}</div>`;
    btn.disabled = false;
  }
});
sensorDlg.addEventListener("close", () => { sensorForm.elements.password.value = ""; $("#sensor-install").textContent = "Instalar"; });

$("#source-add").addEventListener("click", () => openSourceDialog(null));
$("#source-cancel").addEventListener("click", () => srcDlg.close());
$("#source-test").addEventListener("click", async () => {
  const box = $("#source-test-result");
  box.innerHTML = '<p class="muted">Conectando por SSH…</p>';
  try {
    const [ok, text] = sourceTestText(await api("/api/sources/test", { method: "POST", body: sourceFormData() }));
    box.innerHTML = `<div class="alert ${ok ? "ok" : ""}">${esc(text)}</div>`;
  } catch (e) {
    box.innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  }
});
srcForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const save = $("#source-save");
  save.disabled = true;
  try {
    const body = sourceFormData();
    const saved = editingSource ? await api(`/api/sources/${editingSource.id}`, { method: "PUT", body })
      : await api("/api/sources", { method: "POST", body });
    const isNew = !editingSource;
    srcDlg.close();
    toast("Fonte salva. O agente lê o servidor em alguns segundos.");
    loadSources();
    refreshSoon();
    if (saved.kind === "honeypot" && (isNew || saved.listen_port !== editingSource.listen_port || saved.path !== editingSource.path)) openSensorDialog(saved);
  } catch (e) {
    $("#source-test-result").innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  } finally {
    save.disabled = false;
  }
});

// ---------------------------------------------------------------------------
// estatisticas
// ---------------------------------------------------------------------------
let statsHours = 24;
let statsData = null;

const PERIOD_LABEL = { 24: "24 h", 168: "7 dias", 720: "30 dias", 2160: "90 dias", 8760: "1 ano" };

async function loadStats() {
  const params = new URLSearchParams({ hours: statsHours });
  if ($("#stats-country").value) params.set("country", $("#stats-country").value);
  if ($("#stats-jail").value) params.set("jail", $("#stats-jail").value);
  try {
    statsData = await api(`/api/stats?${params}`);
    $("#stats-error").innerHTML = "";
    renderStats();
  } catch (e) {
    $("#stats-error").innerHTML = `<div class="alert">Falha ao carregar: ${esc(e.message)}</div>`;
  }
}

$$(".segmented button").forEach((b) => b.addEventListener("click", () => {
  statsHours = Number(b.dataset.hours);
  $$(".segmented button").forEach((x) => x.classList.toggle("active", x === b));
  loadStats();
}));
["#stats-country", "#stats-jail"].forEach((sel) => $(sel).addEventListener("change", loadStats));

// opcoes dos filtros: os paises/jails do periodo (mantem a escolha atual mesmo fora da lista)
function fillFilter(sel, first, items) {
  const el = $(sel);
  const cur = el.value;
  const opts = items.slice();
  if (cur && !opts.some(([v]) => v === cur)) opts.unshift([cur, cur]);
  el.innerHTML = `<option value="">${first}</option>` + opts.map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join("");
  el.value = cur;
}

function renderStats() {
  const s = statsData;
  const t = s.totals;
  const m = s.meta;
  const period = PERIOD_LABEL[s.hours] || `${s.hours / 24} dias`;
  const daily = s.bucket === "day";
  fillFilter("#stats-country", "todos os países",
    s.top_countries.map((c) => [c.country || "??", c.country ? `${flag(c.country)} ${countryName(c.country)}` : "desconhecido"]));
  fillFilter("#stats-jail", "todas as jails", s.top_jails.map((j) => [j.jail, j.jail]));
  $("#stats-meta").innerHTML = [
    m.events ? (m.events_since ? `histórico desde ${fmtTs(m.events_since)}` : "histórico vazio") : "histórico desativado",
    m.ipinfo ? `países: ipinfo (${m.ipinfo.cached} IP(s) em cache${m.ipinfo.queued ? `, ${m.ipinfo.queued} na fila` : ""})`
      + (m.ipinfo.error ? ` <span class="st st-warn">${esc(m.ipinfo.error)}</span>` : "") : "",
    !m.geo ? (m.ipinfo ? "" : "países desativados")
      : m.geo_ready ? `${m.ipinfo ? "reserva: " : "países: "}tabela dos RIRs de ${esc(m.geo_updated)}`
        : (m.geo_error ? `tabela dos RIRs indisponível (${esc(m.geo_error)})` : "baixando tabela dos RIRs…"),
  ].filter(Boolean).join(" · ");
  $("#stats-kpis").innerHTML = [
    [t.blocks_1h, "bloqueios na última hora"],
    [t.unblocks_1h, "desbloqueios na última hora"],
    [t.blocks, `bloqueios em ${period}`],
    [t.unblocks, `desbloqueios em ${period}`],
    daily ? [t.avg_per_day.toLocaleString("pt-BR"), "bloqueios por dia (média)"]
      : [t.avg_per_hour.toLocaleString("pt-BR"), "bloqueios por hora (média)"],
    [s.unique_ips, `IPs distintos bloqueados em ${period}`],
  ].map(([v, l]) => `<div class="stat"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join("");
  const filt = [s.filter.country && `país ${s.filter.country === "??" ? "desconhecido" : countryName(s.filter.country)}`,
    s.filter.jail && `jail ${s.filter.jail}`].filter(Boolean).join(", ");
  $("#chart-title").textContent = `Bloqueios por motivo e desbloqueios por ${daily ? "dia" : "hora"} · ${period}`
    + (filt ? ` · ${filt}` : "")
    + (t.peak_ts ? ` · pico de ${t.peak_blocks} ${daily ? `em ${fmtDay(t.peak_ts)}` : `às ${fmtTs(t.peak_ts)}`}` : "");

  drawHourly(s.series, daily);
  $("#hourly-table").innerHTML = `<thead><tr><th>${daily ? "dia" : "hora"}</th>${REASONS.map(([k, l]) => `<th class="num"><span class="swatch r-${k}"></span>${esc(l)}</th>`).join("")}<th class="num">bloqueios</th><th class="num">desbloqueios</th></tr></thead><tbody>`
    + s.series.slice().reverse().map((p) => `<tr><td>${daily ? fmtDay(p.ts) : fmtTs(p.ts)}</td>${REASONS.map(([k]) => `<td class="num">${(p.reasons || {})[k] || 0}</td>`).join("")}<td class="num">${p.blocks}</td><td class="num">${p.unblocks}</td></tr>`).join("")
    + "</tbody>";

  $("#top-ips-period").textContent = `(${period})`;
  $("#top-ips").innerHTML = s.top_ips.length
    ? `<thead><tr><th>IP</th><th>país</th><th class="num">no período</th><th class="num">total</th><th>jail</th><th>último</th></tr></thead><tbody>`
      + s.top_ips.map((r) => `<tr>
          <td><button type="button" class="link mono" data-check="${esc(r.ip)}">${esc(r.ip)}</button></td>
          <td class="nowrap">${countryLabel(r.country)}</td>
          <td class="num">${r.blocks}</td><td class="num">${r.total}</td>
          <td>${r.jails.map((j) => `<span class="pill">${esc(j)}</span>`).join(" ")}</td>
          <td class="nowrap">${fmtTs(r.last)}</td></tr>`).join("") + "</tbody>"
    : '<tbody><tr><td class="empty">nenhum bloqueio no período</td></tr></tbody>';

  hbars("#top-countries", s.top_countries.map((c) => ({ label: countryLabel(c.country), value: c.blocks, extra: `${c.ips} IP(s)` })));
  hbars("#top-jails", s.top_jails.map((j) => ({ label: esc(j.jail), value: j.blocks })));

  $("#recent-events").innerHTML = s.recent.length
    ? "<thead><tr><th>quando</th><th>evento</th><th>IP</th><th>país</th><th>jail / origem</th></tr></thead><tbody>"
      + s.recent.map((ev) => `<tr><td class="nowrap">${fmtTs(ev.ts)}</td><td>${kindBadge(ev.kind)}</td>
          <td><button type="button" class="link mono" data-check="${esc(ev.ip)}">${esc(ev.ip)}</button></td>
          <td class="nowrap">${countryLabel(ev.country)}</td><td>${esc(ev.jail)}</td></tr>`).join("") + "</tbody>"
    : '<tbody><tr><td class="empty">nenhum evento registrado ainda</td></tr></tbody>';
}

// barras horizontais de uma serie so (o titulo nomeia a serie; sem legenda)
function hbars(sel, items) {
  const max = Math.max(1, ...items.map((i) => i.value));
  $(sel).innerHTML = items.length ? items.map((i) => `
    <div class="hbar-row">
      <div class="hbar-label">${i.label}</div>
      <div class="hbar-track"><div class="hbar-fill" data-w="${(i.value / max) * 100}"></div></div>
      <div class="hbar-value">${i.value}${i.extra ? ` <span class="muted small">· ${esc(i.extra)}</span>` : ""}</div>
    </div>`).join("") : '<p class="muted small">nenhum bloqueio no período</p>';
  // largura via CSSOM: a CSP do painel nao permite style="" inline
  $$(`${sel} .hbar-fill`).forEach((el) => { el.style.width = `${el.dataset.w}%`; });
}

const fmtDay = (ts) => { const d = new Date(ts * 1000); return `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()}`; };
const MONTHS = ["jan", "fev", "mar", "abr", "mai", "jun", "jul", "ago", "set", "out", "nov", "dez"];

// motivo do bloqueio: ordem e cor fixas (a cor segue o motivo, nunca a posicao no ranking)
const REASONS = [
  ["fail2ban", "fail2ban (SSH e outros)"],
  ["http", "ataques web"],
  ["combo", "regras combinadas"],
  ["honeypot", "honeypot"],
  ["blacklist", "blacklist"],
];

function renderLegend(series) {
  const tot = Object.fromEntries(REASONS.map(([k]) => [k, 0]));
  let unblocks = 0;
  series.forEach((p) => { REASONS.forEach(([k]) => { tot[k] += (p.reasons || {})[k] || 0; }); unblocks += p.unblocks; });
  $("#chart-legend").innerHTML = REASONS.map(([k, label]) =>
    `<span class="legend-item${tot[k] ? "" : " off"}" title="bloqueios por ${esc(label)} no período"><span class="swatch r-${k}"></span>${esc(label)} <strong>${tot[k]}</strong></span>`).join("")
    + `<span class="legend-item" title="desbloqueios no período"><span class="swatch r-unblock"></span>desbloqueios <strong>${unblocks}</strong></span>`;
}

// por hora (ou dia): bloqueios empilhados por motivo + desbloqueios em cinza ao lado, um eixo so
function drawHourly(series, daily = false) {
  renderLegend(series);
  const box = $("#hourly-chart");
  const W = Math.max(320, box.clientWidth || 900);
  const H = 240;
  const M = { top: 12, right: 8, bottom: 26, left: 36 };
  const iw = W - M.left - M.right;
  const ih = H - M.top - M.bottom;
  const n = series.length;
  const maxV = Math.max(1, ...series.map((p) => Math.max(p.blocks, p.unblocks)));
  const step = niceStep(maxV);
  const top = Math.ceil(maxV / step) * step;
  const y = (v) => M.top + ih - (v / top) * ih;
  const slot = iw / n;
  const gap = 2;
  const bw = Math.max(1, Math.min(14, (slot - gap * 2) / 2));
  const base = M.top + ih;
  const reasonsOf = (p) => REASONS.map(([k]) => [k, (p.reasons || {})[k] || 0]);

  // retangulo de baixo para cima; so o pedaco de cima da pilha tem os cantos arredondados
  const rect = (x, y0, h, cls, round) => {
    if (h <= 0) return "";
    const r = round ? Math.min(4, bw / 2, h) : 0;
    const t = y0 - h;
    return r ? `<path class="${cls}" d="M${x},${y0} V${t + r} Q${x},${t} ${x + r},${t} H${x + bw - r} Q${x + bw},${t} ${x + bw},${t + r} V${y0} Z"/>`
      : `<rect class="${cls}" x="${x}" y="${t}" width="${bw}" height="${h}"/>`;
  };

  let grid = "";
  for (let v = 0; v <= top; v += step) {
    grid += `<line class="grid" x1="${M.left}" x2="${W - M.right}" y1="${y(v)}" y2="${y(v)}"/>`
      + `<text class="axis" x="${M.left - 6}" y="${y(v) + 4}" text-anchor="end">${v}</text>`;
  }
  const every = daily ? (n <= 31 ? 5 : 14) : (n <= 24 ? 3 : 24);
  // ate 48 h: barras; acima disso as barras ficariam com 1 px, entao vira area empilhada
  const asLines = n > 48;
  let labels = "";
  let bars = "";
  if (asLines) {
    const xs = series.map((_p, i) => (M.left + slot * i + slot / 2).toFixed(1));
    const acc = series.map(() => 0);
    REASONS.forEach(([k]) => {
      const lower = acc.slice();
      series.forEach((p, i) => { acc[i] += (p.reasons || {})[k] || 0; });
      if (acc.every((v, i) => v === lower[i])) return;
      const upPts = xs.map((x, i) => `${x},${y(acc[i]).toFixed(1)}`);
      const downPts = xs.map((x, i) => `${x},${y(lower[i]).toFixed(1)}`).reverse();
      bars += `<polygon class="area r-${k}" points="${upPts.concat(downPts).join(" ")}"/>`;
    });
    const ub = xs.map((x, i) => `${x},${y(series[i].unblocks).toFixed(1)}`).join(" ");
    bars += `<polyline class="l-halo" points="${ub}"/><polyline class="l-unblock" points="${ub}"/>`;  // contorno: aparece sobre as areas
  }
  series.forEach((p, i) => {
    const cx = M.left + slot * i + slot / 2;
    if (!asLines) {
      const x = cx - bw - gap / 2;
      const parts = reasonsOf(p).filter(([, v]) => v);
      let y0 = base;
      parts.forEach(([k, v], j) => {
        const h = ih * (v / top);
        bars += rect(x, y0, h, `seg r-${k}`, j === parts.length - 1);
        y0 -= h;
      });
      bars += rect(cx + gap / 2, base, ih * (p.unblocks / top), "r-unblock", true);
    }
    const d = new Date(p.ts * 1000);
    let txt = null;
    if (daily && n > 92) txt = d.getDate() === 1 ? MONTHS[d.getMonth()] : null;  // 1 ano: um rotulo por mes
    else if (daily) txt = (n - 1 - i) % every === 0 ? `${pad(d.getDate())}/${pad(d.getMonth() + 1)}` : null;
    else if (d.getHours() % every === 0) txt = n <= 24 ? `${pad(d.getHours())}h` : `${pad(d.getDate())}/${pad(d.getMonth() + 1)}`;
    if (txt) labels += `<text class="axis" x="${cx}" y="${H - 8}" text-anchor="middle">${txt}</text>`;
  });

  box.innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img"
      aria-label="Bloqueios por motivo e desbloqueios por ${daily ? "dia" : "hora"}">${grid}<g>${bars}</g>${labels}
      <line class="hover-line" x1="0" x2="0" y1="${M.top}" y2="${M.top + ih}" visibility="hidden"/></svg>
    <div class="chart-tip" hidden></div>`;

  const svg = box.querySelector("svg");
  const tip = box.querySelector(".chart-tip");
  const line = box.querySelector(".hover-line");
  svg.addEventListener("mousemove", (ev) => {
    const rect = svg.getBoundingClientRect();
    const x = (ev.clientX - rect.left) * (W / rect.width);
    const i = Math.floor((x - M.left) / slot);
    if (i < 0 || i >= n) { tip.hidden = true; line.setAttribute("visibility", "hidden"); return; }
    const p = series[i];
    const cx = M.left + slot * i + slot / 2;
    line.setAttribute("x1", cx); line.setAttribute("x2", cx); line.setAttribute("visibility", "visible");
    const end = new Date((p.ts + 3600) * 1000);
    const when = daily ? `${fmtDay(p.ts)} (${new Date(p.ts * 1000).toLocaleDateString("pt-BR", { weekday: "short" })})`
      : `${fmtTs(p.ts)}–${pad(end.getHours())}:00`;
    const rows = reasonsOf(p).filter(([, v]) => v).reverse()  // mesma ordem da pilha, de cima para baixo
      .map(([k, v]) => `<div><span class="swatch r-${k}"></span>${esc(REASONS.find((r) => r[0] === k)[1])} <strong>${v}</strong></div>`).join("");
    tip.innerHTML = `<div class="tip-title">${when}</div>${rows}
      <div class="${rows ? "tip-total" : ""}">bloqueios <strong>${p.blocks}</strong></div>
      <div><span class="swatch r-unblock"></span>desbloqueios <strong>${p.unblocks}</strong></div>`;
    tip.hidden = false;
    const px = (cx / W) * rect.width;
    tip.style.left = `${Math.min(Math.max(px + 12, 0), rect.width - 190)}px`;
    tip.style.top = "8px";
  });
  svg.addEventListener("mouseleave", () => { tip.hidden = true; line.setAttribute("visibility", "hidden"); });
}

function niceStep(max) {
  const raw = max / 4;
  const pow = 10 ** Math.floor(Math.log10(raw));
  const f = raw / pow;
  return Math.max(1, (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * pow);
}

window.addEventListener("resize", () => {
  if (statsData && $("#tab-stats").classList.contains("active")) drawHourly(statsData.series, statsData.bucket === "day");
});

// ---------------------------------------------------------------------------
// configuracoes e whitelist (admin)
// ---------------------------------------------------------------------------
const sform = $("#settings-form");
let settingsData = null;

async function loadSettings() {
  try {
    settingsData = await api("/api/settings");
    $("#settings-error").innerHTML = "";
    renderSettings();
    loadHttpLogs();
    loadCombos();
  } catch (e) {
    $("#settings-error").innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  }
}

function renderSettings() {
  const v = settingsData.values;
  Object.entries(v).forEach(([k, val]) => {
    const el = sform.elements.namedItem(k);
    if (!el) return;
    if (el.type === "checkbox") el.checked = !!val;
    else if (k === "ipinfo_token") { el.value = ""; el.placeholder = val ? "token configurado (em branco = manter)" : "sem token"; }
    else el.value = val;
  });
  $("#settings-info").textContent = "";
  const ro = settingsData.readonly;
  $("#settings-readonly").innerHTML = [
    ["address-list no MikroTik", ro.address_list], ["prefixo dos comentários", ro.comment_prefix],
    ["log do fail2ban", ro.fail2ban_log], ["banco de configuração", ro.config_db], ["histórico de eventos", ro.events_db],
    ["comando do nginx", ro.nginx], ["claude CLI", ro.claude], ["IA roda como", ro.ai_run_as], ["chave da IA", ro.ai_key],
  ].map(([k, val]) => `<dt>${esc(k)}</dt><dd class="mono small">${esc(val || "—")}</dd>`).join("");
  $("#wl-admin").innerHTML = wlList(settingsData.whitelist);
  const own = (settingsData.own_ips || {}).ips || {};
  $("#own-ips").innerHTML = Object.keys(own).length
    ? `<div class="bl-list">${Object.entries(own).map(([ip, origins]) => `<div class="bl-item"><span class="mono">${esc(ip)}</span>
        <span class="muted small bl-comment">${esc(origins.join(", "))}</span></div>`).join("")}</div>
      <p class="muted small">Atualizado ${fmtTs(settingsData.own_ips.ts)}; o agente confere a cada 10 minutos.</p>`
    : '<p class="muted small">Nenhum ainda. O agente consulta os MikroTiks e este servidor a cada 10 minutos.</p>';
}

sform.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const values = {};
  Object.keys(settingsData.values).forEach((k) => {
    const el = sform.elements.namedItem(k);
    if (!el) return;
    if (el.type === "checkbox") values[k] = el.checked;
    else if (k === "ipinfo_token") { if (el.value) values[k] = el.value; }
    else values[k] = el.value;
  });
  try {
    const r = await api("/api/settings", { method: "PUT", body: { values } });
    toast(r.changed.length ? `Configurações salvas: ${r.changed.join(", ")}. O agente aplica em ~2 s.`
      + (r.holds_released.length ? ` Retenção desligada: ${r.holds_released.length} IP(s) liberado(s) nos MikroTiks.` : "")
      : "Nada mudou.");
    loadSettings();
  } catch (e) {
    toast(e.message, "bad");
  }
});

// regras combinadas: bloqueio quando o mesmo IP junta deteccoes de regras diferentes na janela
let combosData = null;
let editingCombo = null;
let comboState = {};  // regra -> "all" (obrigatoria) | "any" (pelo menos uma destas)
const cdlg = $("#combo-dialog");
const cform = $("#combo-form");
const CF = (n) => cform.elements.namedItem(n);
const WINDOW_LABEL = { 3600: "1 hora", 21600: "6 horas", 86400: "24 horas" };
const BLOCK_LABEL = { "": "tempo padrão", "24h": "24 horas", "7d": "7 dias", "30d": "30 dias" };
const MODE_LABEL = { desligada: "desligada", observar: "observação", bloquear: "bloqueio" };
const OUTCOME_VIEW = { bloqueado: ["st-bad", "bloqueado"], observado: ["st-warn", "teria bloqueado"], protegido: ["st-info", "protegido"] };

function termLabel(t) {
  const x = combosData && combosData.terms.find((y) => y.name === t);
  return x ? x.label.split(" (")[0] : t;
}

function comboSentence(all, any) {
  const parts = all.map(termLabel);
  if (any.length) parts.push(any.length > 1 ? `(${any.map(termLabel).join(" OU ")})` : termLabel(any[0]));
  return parts.join(" E ");
}

async function loadCombos() {
  try {
    combosData = await api("/api/http/combos");
    renderCombos();
  } catch (e) {
    $("#combos-table").innerHTML = `<tbody><tr><td class="empty">${esc(e.message)}</td></tr></tbody>`;
  }
}

function renderCombos() {
  const list = combosData.combos;
  $("#combos-table").innerHTML = list.length
    ? "<thead><tr><th>nome</th><th>condição</th><th>janela</th><th>bloqueio</th><th>modo</th><th>últimas 24 h</th><th></th></tr></thead><tbody>"
      + list.map((c) => `<tr><td><strong>${esc(c.name)}</strong>${c.created_by === "sugestao" && c.updated_by === "sugestao" ? ' <span class="pill">sugestão</span>' : ""}</td>
        <td class="small">${esc(comboSentence(c.all_rules, c.any_rules))}</td>
        <td class="nowrap small">${WINDOW_LABEL[c.window] || `${c.window} s`}</td>
        <td class="nowrap small">${esc(BLOCK_LABEL[c.block] || c.block)}</td>
        <td><select data-combo-mode="${esc(c.id)}" class="mode-${c.mode}">${combosData.modes.map((m) => `<option value="${m}" ${m === c.mode ? "selected" : ""}>${MODE_LABEL[m]}</option>`).join("")}</select></td>
        <td class="small">${hitsSummary(combosData.hits_24h[c.id])}</td>
        <td><button type="button" class="btn small" data-combo-edit="${esc(c.id)}">Editar</button></td></tr>`).join("") + "</tbody>"
    : '<tbody><tr><td class="empty">nenhuma regra combinada: use + Nova regra</td></tr></tbody>';
}

function hitsSummary(h) {
  if (!h) return '<span class="muted">nenhuma atuação</span>';
  return ["bloqueado", "observado", "protegido"].filter((k) => h[k])
    .map((k) => `<span class="st ${OUTCOME_VIEW[k][0]}">${h[k]} ${esc(OUTCOME_VIEW[k][1])}</span>`).join(" ");
}

function renderComboGrid() {
  $("#combo-grid").innerHTML = "<thead><tr><th>regra</th><th class=\"center\">obrigatória (E)</th><th class=\"center\">pelo menos uma destas (OU)</th></tr></thead><tbody>"
    + combosData.terms.map((t) => {
      const note = t.name === "ia" ? (combosData.ai_enabled ? "só junto de outra regra" : "triagem por IA desligada")
        : (t.action === "desligada" ? "regra desligada: não gera detecções" : "");
      return `<tr><td>${esc(t.label)}${note ? ` <span class="muted small">${esc(note)}</span>` : ""}</td>
        <td class="center"><input type="checkbox" data-term="${t.name}" data-mode="all" ${comboState[t.name] === "all" ? "checked" : ""}></td>
        <td class="center"><input type="checkbox" data-term="${t.name}" data-mode="any" ${comboState[t.name] === "any" ? "checked" : ""}></td></tr>`;
    }).join("") + "</tbody>";
}

function comboSel() {
  const order = combosData.terms.map((t) => t.name);
  const all = order.filter((t) => comboState[t] === "all");
  const any = order.filter((t) => comboState[t] === "any");
  return { all, any };
}

function comboProblem(all, any) {
  if (!all.length && !any.length) return "Marque as regras da combinação.";
  if (all.length + (any.length ? 1 : 0) < 2) return "A combinação precisa de pelo menos duas condições. Para uma só, use a ação da própria regra.";
  if (![...all, ...any].some((t) => t !== "ia") || (all.length === 1 && all[0] === "ia" && !any.some((t) => t !== "ia"))) {
    return "A IA não pode bloquear sozinha: combine com pelo menos uma regra.";
  }
  return "";
}

function syncCombo() {
  const { all, any } = comboSel();
  const win = WINDOW_LABEL[CF("window").value];
  const mode = CF("mode").value;
  const verb = mode === "bloquear" ? "Bloqueia" : (mode === "observar" ? "Registra (sem bloquear)" : "Desligada: não avalia");
  $("#combo-sentence").innerHTML = all.length || any.length
    ? `${verb} o IP que, em ${esc(win)}, tiver: <strong>${esc(comboSentence(all, any))}</strong>` : "";
  $("#combo-warn").textContent = comboProblem(all, any);
  $("#combo-sim").innerHTML = "";
}

function openComboDialog(c) {
  editingCombo = c || null;
  cform.reset();
  comboState = {};
  if (c) {
    c.all_rules.forEach((t) => { comboState[t] = "all"; });
    c.any_rules.forEach((t) => { comboState[t] = "any"; });
    CF("name").value = c.name;
    CF("window").value = String(c.window);
    CF("block").value = c.block;
    CF("mode").value = c.mode;
  } else {
    CF("window").value = "3600";
    CF("mode").value = "observar";  // regra nova comeca so observando
  }
  $("#combo-dialog-title").textContent = c ? `Editar ${c.name}` : "Nova regra combinada";
  $("#combo-delete").hidden = !c;
  renderComboGrid();
  syncCombo();
  cdlg.showModal();
}

function comboBody() {
  const { all, any } = comboSel();
  return { name: CF("name").value.trim(), all_rules: all, any_rules: any, window: Number(CF("window").value),
    block: CF("block").value, mode: CF("mode").value };
}

$("#combo-add").addEventListener("click", () => openComboDialog(null));
$("#combo-cancel").addEventListener("click", () => cdlg.close());
CF("window").addEventListener("change", syncCombo);
CF("mode").addEventListener("change", syncCombo);
$("#combo-grid").addEventListener("change", (ev) => {
  const cb = ev.target.closest("[data-term]");
  if (!cb) return;
  if (cb.checked) comboState[cb.dataset.term] = cb.dataset.mode; else delete comboState[cb.dataset.term];
  renderComboGrid();
  syncCombo();
});
$("#combos-table").addEventListener("click", (ev) => {
  const b = ev.target.closest("[data-combo-edit]");
  if (b) openComboDialog(combosData.combos.find((c) => c.id === b.dataset.comboEdit));
});
$("#combos-table").addEventListener("change", async (ev) => {
  const sel = ev.target.closest("[data-combo-mode]");
  if (!sel) return;
  const c = combosData.combos.find((x) => x.id === sel.dataset.comboMode);
  if (sel.value === "bloquear" && !confirm(`Passar ${c.name} para bloqueio?\n\nA partir de agora, os IPs que atenderem a regra são bloqueados nos MikroTiks. Confira antes, nas atuações em observação, se não há falso positivo.`)) {
    sel.value = c.mode;
    return;
  }
  try {
    await api(`/api/http/combos/${c.id}`, { method: "PUT", body: { mode: sel.value } });
    toast(`Regra ${c.name}: ${MODE_LABEL[sel.value]}.`);
  } catch (e) {
    toast(e.message, "bad");
  }
  loadCombos();
});

$("#combo-simulate").addEventListener("click", async () => {
  const box = $("#combo-sim");
  const body = comboBody();
  const problem = comboProblem(body.all_rules, body.any_rules);
  if (problem) { $("#combo-warn").textContent = problem; return; }
  if (editingCombo) body.id = editingCombo.id;
  box.innerHTML = '<p class="muted small">Aplicando a regra ao histórico dos últimos 7 dias…</p>';
  try {
    const d = await api("/api/http/combos/simulate", { method: "POST", body });
    box.innerHTML = (d.total
      ? `<p class="small"><strong>${d.would_block}</strong> IP(s) teriam sido bloqueados nos últimos ${d.days} dias${d.protected ? ` (mais ${d.protected} protegido(s): whitelist, rede privada ou Cloudflare)` : ""}:</p>
        <div class="table-wrap"><table class="table"><thead><tr><th>IP</th><th>país</th><th>site (Host)</th><th>detecções na janela</th><th>quando</th></tr></thead><tbody>`
        + d.matches.map((m) => `<tr><td class="mono">${esc(m.ip)}${m.protected ? ` <span class="pill warn">${esc(m.protected)}</span>` : ""}${m.blocked_now ? ' <span class="st st-bad">bloqueado agora</span>' : ""}</td>
          <td class="nowrap">${countryLabel(m.country)}</td><td class="mono small">${esc(m.hosts.join(", ")) || '<span class="muted">—</span>'}</td>
          <td class="small">${Object.entries(m.counts).map(([k, n]) => `${esc(termLabel(k))} ${n}×`).join(", ")}</td>
          <td class="nowrap small">${fmtTs(m.ts)}</td></tr>`).join("") + "</tbody></table></div>"
      : `<p class="small">Nenhum IP teria sido bloqueado nos últimos ${d.days} dias.</p>`);
  } catch (e) {
    box.innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  }
});

cform.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const body = comboBody();
  const problem = comboProblem(body.all_rules, body.any_rules);
  if (problem) { $("#combo-warn").textContent = problem; return; }
  try {
    if (editingCombo) await api(`/api/http/combos/${editingCombo.id}`, { method: "PUT", body });
    else await api("/api/http/combos", { method: "POST", body });
    cdlg.close();
    toast(`Regra combinada ${body.name} salva (${MODE_LABEL[body.mode]}).`);
    loadCombos();
  } catch (e) {
    $("#combo-warn").textContent = e.message;
  }
});

$("#combo-delete").addEventListener("click", async () => {
  if (!editingCombo || !confirm(`Excluir a regra combinada ${editingCombo.name}?\n\nBloqueios que ela já fez continuam até vencer.`)) return;
  try {
    await api(`/api/http/combos/${editingCombo.id}`, { method: "DELETE" });
    cdlg.close();
    toast(`Regra ${editingCombo.name} excluída.`);
    loadCombos();
  } catch (e) {
    toast(e.message, "bad");
  }
});

// logs HTTP desta maquina: descobertos na configuracao do nginx, extras e ignorados
let httpLogs = null;
async function loadHttpLogs() {
  try {
    httpLogs = await api("/api/http/logs");
    renderHttpLogs();
  } catch (e) {
    $("#httplogs-box").innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  }
}

function renderHttpLogs() {
  const d = httpLogs;
  const disc = d.discovery || {};
  const reading = new Set(d.effective);
  $("#httplogs-discover").checked = d.discover;
  const rows = [];
  (disc.logs || []).forEach((x) => rows.push(`<tr><td class="mono small">${esc(x.path)}<div class="muted">${esc(x.file || "")}</div></td>
    <td class="small">${esc(x.format)}${x.host ? '<div class="muted">com site (Host)</div>' : ""}</td>
    <td class="small">${!x.compatible ? `<span class="st st-muted">incompatível</span> <span class="muted">${esc(x.reason)}</span>`
      : !x.exists ? '<span class="st st-warn">arquivo não existe</span>'
        : reading.has(x.path) ? '<span class="st st-ok">lendo</span>' : '<span class="st st-muted">ignorado</span>'}</td>
    <td>${x.compatible && x.exists && d.discover ? `<label class="check-inline small"><input type="checkbox" data-skip="${esc(x.path)}" ${d.skip.includes(x.path) ? "" : "checked"}> ler</label>` : ""}</td></tr>`));
  d.config_logs.forEach((x) => rows.push(`<tr><td class="mono small">${esc(x)}</td><td class="small">config.ini</td>
    <td class="small">${reading.has(x) ? '<span class="st st-ok">lendo</span>' : '<span class="st st-muted">ignorado</span>'}</td><td></td></tr>`));
  d.extras.forEach((x) => rows.push(`<tr><td class="mono small">${esc(x)}</td><td class="small">extra</td>
    <td class="small">${reading.has(x) ? '<span class="st st-ok">lendo</span>' : '<span class="st st-muted">ignorado</span>'}</td>
    <td><button type="button" class="btn small" data-extra-del="${esc(x)}">Remover</button></td></tr>`));
  $("#httplogs-box").innerHTML = (disc.ts ? `<p class="muted small">Configuração do nginx lida ${fmtTs(disc.ts)}${disc.ok ? `: ${(disc.logs || []).length} log(s) de acesso.` : `: <span class="st st-bad">falhou</span> ${esc(disc.error)}`}</p>`
    : '<p class="muted small">A configuração do nginx ainda não foi lida.</p>')
    + (rows.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>log</th><th>formato / origem</th><th>situação</th><th></th></tr></thead><tbody>${rows.join("")}</tbody></table></div>`
      : '<p class="muted small">Nenhum log HTTP nesta máquina.</p>');
}

async function saveHttpLogs(body, msg) {
  try {
    httpLogs = await api("/api/http/logs", { method: "PUT", body });
    renderHttpLogs();
    toast(msg);
  } catch (e) {
    toast(e.message, "bad");
    loadHttpLogs();
  }
}

$("#httplogs-discover").addEventListener("change", (ev) => saveHttpLogs({ discover: ev.target.checked },
  ev.target.checked ? "O agente passa a ler os logs encontrados no nginx." : "Os logs do nginx deixam de ser lidos automaticamente."));
$("#httplogs-box").addEventListener("change", (ev) => {
  const cb = ev.target.closest("[data-skip]");
  if (!cb) return;
  const skip = new Set(httpLogs.skip);
  if (cb.checked) skip.delete(cb.dataset.skip); else skip.add(cb.dataset.skip);
  saveHttpLogs({ skip: [...skip] }, cb.checked ? `${cb.dataset.skip} volta a ser lido.` : `${cb.dataset.skip} deixa de ser lido.`);
});
$("#httplogs-box").addEventListener("click", (ev) => {
  const btn = ev.target.closest("[data-extra-del]");
  if (btn) saveHttpLogs({ extras: httpLogs.extras.filter((x) => x !== btn.dataset.extraDel) }, `${btn.dataset.extraDel} removido.`);
});
$("#httplogs-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const path = ev.target.elements.namedItem("path").value.trim();
  saveHttpLogs({ extras: [...new Set([...httpLogs.extras, path])] }, `${path} incluído. O agente começa a ler em alguns segundos.`)
    .then(() => ev.target.reset());
});
$("#httplogs-run").addEventListener("click", async (ev) => {
  ev.target.disabled = true;
  try {
    httpLogs = await api("/api/http/logs/discover", { method: "POST" });
    renderHttpLogs();
    const disc = httpLogs.discovery;
    toast(disc.ok ? `Configuração do nginx lida: ${disc.logs.length} log(s) de acesso.` : `Falhou: ${disc.error}`, disc.ok ? "ok" : "bad");
  } catch (e) {
    toast(e.message, "bad");
  } finally {
    ev.target.disabled = false;
  }
});

$$(".wl-form").forEach((form) => form.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const fe = ev.target.elements;
  try {
    const r = await api("/api/whitelist", { method: "POST",
      body: { entry: fe.namedItem("entry").value.trim(), comment: fe.namedItem("comment").value.trim() } });
    ev.target.reset();
    toast(r.blacklist_ignored.length
      ? `${r.entry} incluído na whitelist. Deixam de ser bloqueados: ${r.blacklist_ignored.join(", ")}.`
      : `${r.entry} incluído na whitelist. O agente o libera nos MikroTiks se estiver bloqueado.`,
    r.blacklist_ignored.length ? "warn" : "ok");
    if (settingsData) loadSettings();
    refreshSoon();
  } catch (e) {
    toast(e.message, "bad");
  }
}));

document.addEventListener("click", async (ev) => {
  const btn = ev.target.closest("[data-wl-del]");
  if (!btn) return;
  const entry = btn.dataset.wlDel;
  if (!confirm(`Remover ${entry} da whitelist?\n\nSe o fail2ban banir um IP dessa faixa, ele passa a ser bloqueado nos MikroTiks.`)) return;
  try {
    await api("/api/whitelist", { method: "DELETE", body: { entry } });
  } catch (e) {
    if (!(e.data && e.data.needs_confirm) || !confirm(`${e.message}`)) {
      if (!(e.data && e.data.needs_confirm)) toast(e.message, "bad");
      return;
    }
    try {
      await api("/api/whitelist", { method: "DELETE", body: { entry, confirm: true } });
    } catch (e2) {
      toast(e2.message, "bad");
      return;
    }
  }
  toast(`${entry} removido da whitelist.`);
  if (settingsData) loadSettings();
  refreshSoon();
});

// ---------------------------------------------------------------------------
// usuarios (admin)
// ---------------------------------------------------------------------------
const udlg = $("#user-dialog");
const uform = $("#user-form");
const U = (n) => uform.elements.namedItem(n);
let usersCache = [];
let editingUser = null;
let googleConfigured = false;

async function loadUsers() {
  try {
    const d = await api("/api/users");
    usersCache = d.users;
    googleConfigured = !!d.google;
    $("#users-google-off").hidden = googleConfigured || !d.users.some((u) => u.access === "google");
    $("#users-table").innerHTML = `<thead><tr><th>usuário</th><th>nome</th><th>acesso</th><th>papel</th><th>situação</th><th>último acesso</th><th>criado</th><th></th></tr></thead><tbody>`
      + d.users.map((u) => `<tr>
        <td class="mono">${esc(u.username)}${u.username.toLowerCase() === me.username.toLowerCase() ? ' <span class="pill">você</span>' : ""}</td>
        <td>${esc(u.name)}</td>
        <td class="nowrap">${u.access === "google" ? '<span class="pill google">Google</span>' : '<span class="pill">senha</span>'}${
          u.email && u.email !== u.username ? ` <span class="small muted">${esc(u.email)}</span>` : ""}</td>
        <td><span class="pill ${u.role === "admin" ? "info" : ""}">${esc(d.roles[u.role] || u.role)}</span></td>
        <td>${u.enabled ? '<span class="st st-ok">ativo</span>' : '<span class="st st-warn">desativado</span>'}</td>
        <td class="nowrap small">${fmtTs(u.last_login)}</td>
        <td class="nowrap small muted">${esc(u.created_by || "")} ${fmtTs(u.created_at)}</td>
        <td><div class="actions">
          <button class="btn small" data-user-edit="${esc(u.username)}">Editar</button>
          ${u.username.toLowerCase() === me.username.toLowerCase() ? "" : `<button class="btn small" data-user-del="${esc(u.username)}">Excluir</button>`}
        </div></td></tr>`).join("") + "</tbody>";
  } catch (e) {
    $("#users-table").innerHTML = `<tbody><tr><td class="empty">${esc(e.message)}</td></tr></tbody>`;
  }
}

// forma de acesso: "google" (entra com a conta Google do e-mail, sem senha) ou "senha"
function syncUserAccess() {
  const google = U("access").value === "google";
  $$("#user-form [data-access]").forEach((el) => { el.hidden = el.dataset.access !== (google ? "google" : "senha"); });
  $("#user-google-off").hidden = !google || googleConfigured;
  U("email").required = google;
  U("username").required = !google && !editingUser;
  // senha: obrigatoria ao cadastrar, ou ao trocar um usuario do Google para usuario e senha
  const needsPassword = !google && (!editingUser || editingUser.access === "google");
  U("password").required = needsPassword;
  U("password").placeholder = needsPassword ? "mínimo 8 caracteres" : "em branco = manter a senha";
}

function openUserDialog(u) {
  editingUser = u || null;
  uform.reset();
  $("#user-error").innerHTML = "";
  $("#user-dialog-title").textContent = u ? `Editar ${u.username}` : "Cadastrar usuário";
  U("username").readOnly = !!u;
  U("access").value = u ? u.access : "google";
  if (u) {
    U("username").value = u.username;
    U("name").value = u.name;
    U("email").value = u.email || "";
    U("role").value = u.role;
    U("enabled").checked = !!u.enabled;
  }
  syncUserAccess();
  udlg.showModal();
}
U("access").addEventListener("change", syncUserAccess);

$("#user-add").addEventListener("click", () => openUserDialog(null));
$("#user-cancel").addEventListener("click", () => udlg.close());
$("#users-table").addEventListener("click", async (ev) => {
  const ed = ev.target.closest("[data-user-edit]");
  const del = ev.target.closest("[data-user-del]");
  if (ed) openUserDialog(usersCache.find((u) => u.username === ed.dataset.userEdit));
  if (del) {
    const name = del.dataset.userDel;
    if (!confirm(`Excluir o usuário ${name}?\n\nAs sessões abertas dele são encerradas. O histórico de auditoria é mantido.`)) return;
    try {
      await api(`/api/users/${encodeURIComponent(name)}`, { method: "DELETE" });
      toast(`Usuário ${name} excluído.`);
      loadUsers();
    } catch (e) {
      toast(e.message, "bad");
    }
  }
});

uform.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const body = { name: U("name").value.trim(), role: U("role").value, enabled: U("enabled").checked,
    access: U("access").value, email: U("email").value.trim().toLowerCase() };
  if (body.access === "senha" && U("password").value) body.password = U("password").value;
  try {
    if (editingUser) {
      await api(`/api/users/${encodeURIComponent(editingUser.username)}`, { method: "PUT", body });
    } else {
      await api("/api/users", { method: "POST", body: Object.assign(body, { username: U("username").value.trim() }) });
    }
    udlg.close();
    toast(editingUser ? `Usuário ${editingUser.username} atualizado.` : "Usuário cadastrado.");
    loadUsers();
  } catch (e) {
    $("#user-error").innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  }
});

// ---------------------------------------------------------------------------
// auditoria (admin)
// ---------------------------------------------------------------------------
const aform = $("#audit-form");
let auditRows = [];

function auditQuery() {
  const fe = aform.elements;
  const params = new URLSearchParams();
  ["actor", "action", "text"].forEach((k) => { if (fe.namedItem(k).value.trim()) params.set(k, fe.namedItem(k).value.trim()); });
  const day = (v, plus) => (v ? String(Math.floor(new Date(`${v}T00:00:00`).getTime() / 1000) + plus) : "");
  if (fe.namedItem("since").value) params.set("since", day(fe.namedItem("since").value, 0));
  if (fe.namedItem("until").value) params.set("until", day(fe.namedItem("until").value, 86400));
  return params;
}

async function loadAudit(more = false) {
  const params = auditQuery();
  if (more && auditRows.length) params.set("before", auditRows[auditRows.length - 1].id);
  try {
    const d = await api(`/api/audit?${params}`);
    auditRows = more ? auditRows.concat(d.rows) : d.rows;
    const sel = aform.elements.namedItem("actor");
    const current = sel.value;
    sel.innerHTML = '<option value="">todos os usuários</option>'
      + d.actors.map((a) => `<option value="${esc(a)}">${esc(a)}</option>`).join("");
    sel.value = current;
    renderAudit();
    $("#audit-more").hidden = !d.more;
  } catch (e) {
    $("#audit-table").innerHTML = `<tbody><tr><td class="empty">${esc(e.message)}</td></tr></tbody>`;
  }
}

function auditDetails(d) {
  if (!d) return "";
  if (typeof d !== "object") return esc(d);
  return Object.entries(d).map(([k, v]) => {
    const val = Array.isArray(v) && v.length === 2 ? `${JSON.stringify(v[0])} → ${JSON.stringify(v[1])}`
      : (typeof v === "object" ? JSON.stringify(v) : String(v));
    return `<span class="nowrap"><span class="muted">${esc(k)}:</span> ${esc(val)}</span>`;
  }).join(" · ");
}

function renderAudit() {
  $("#audit-table").innerHTML = "<thead><tr><th>quando</th><th>usuário</th><th>IP</th><th>ação</th><th>alvo</th><th>detalhes</th></tr></thead><tbody>"
    + (auditRows.length ? auditRows.map((r) => `<tr>
      <td class="nowrap small">${fmtTs(r.ts)}:${pad(new Date(r.ts * 1000).getSeconds())}</td>
      <td class="mono small">${esc(r.actor)}</td>
      <td class="mono small">${esc(r.ip)}</td>
      <td><span class="st ${/falha|negado|bloqueado|erro/.test(r.action) ? "st-bad" : "st-muted"}">${esc(r.action)}</span></td>
      <td class="mono small">${esc(r.target)}</td>
      <td class="small">${auditDetails(r.details)}</td></tr>`).join("")
      : '<tr><td colspan="6" class="empty">nenhum registro com esses filtros</td></tr>')
    + "</tbody>";
}

aform.addEventListener("submit", (ev) => { ev.preventDefault(); loadAudit(); });
$("#audit-more").addEventListener("click", () => loadAudit(true));
$("#audit-csv").addEventListener("click", () => {
  window.location.href = new URL(`/api/audit.csv?${auditQuery()}`, location.origin).href;
});

// ---------------------------------------------------------------------------
// minha senha e sair
// ---------------------------------------------------------------------------
const pdlg = $("#password-dialog");
const pform = $("#password-form");
$("#change-pass").addEventListener("click", () => { pform.reset(); $("#password-error").innerHTML = ""; pdlg.showModal(); });
$("#password-cancel").addEventListener("click", () => pdlg.close());
pform.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const fe = pform.elements;
  if (fe.namedItem("new").value !== fe.namedItem("again").value) {
    $("#password-error").innerHTML = '<div class="alert">as senhas novas não conferem</div>';
    return;
  }
  try {
    await api("/api/me/password", { method: "POST",
      body: { current: fe.namedItem("current").value, new: fe.namedItem("new").value } });
    pdlg.close();
    toast("Senha alterada. Suas outras sessões abertas foram encerradas.");
  } catch (e) {
    $("#password-error").innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  }
});
$("#logout").addEventListener("click", async () => {
  try { await api("/api/logout", { method: "POST" }); } catch (_) { /* ja saiu */ }
  location.replace("/login");
});

// ---------------------------------------------------------------------------
// bloqueio de paises
// ---------------------------------------------------------------------------
let cbData = null;
let cbSel = new Set();   // marcados na tela (podem ainda nao estar salvos)
let cbDirty = false;
let cbTimer = null;
const CB_LARGE = 20000;  // acima disto roteadores pequenos (hEX, RB750) podem sofrer

async function loadCountries() {
  clearTimeout(cbTimer);
  try {
    cbData = await api("/api/countries");
    $("#cb-error").innerHTML = "";
    if (!cbDirty) {
      cbSel = new Set(cbData.selected);
      $("#cb-enabled").checked = cbData.enabled;
    }
    renderCountries();
    $("#cb-pick").disabled = !(cbData.ready && cbData.own_ready); // antes disso o pais da rede e desconhecido
    renderCountryStatus();
  } catch (e) {
    $("#cb-error").innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  }
  // acompanha a carga nos roteadores (e o download das tabelas na primeira vez)
  if (currentTab === "countries") cbTimer = setTimeout(() => { if (currentTab === "countries") loadCountries(); }, 10000);
}

const nf = (n) => Number(n).toLocaleString("pt-BR");
function renderCountryStatus() {
  const d = cbData;
  $("#count-countries").textContent = d.enabled ? d.selected.length : "";
  $("#cb-state").innerHTML = d.enabled ? '<span class="st st-ok">ligado</span>' : '<span class="st">desligado</span>';
  const notes = [];
  if (!d.ready) {
    notes.push(`<div class="alert warn">${d.geo_error ? `Não foi possível baixar as tabelas de países: ${esc(d.geo_error)}` : "Baixando as tabelas de países (cerca de 1 minuto)…"}</div>`);
  }
  $("#cb-routers").innerHTML = notes.join("") + d.routers.map((r) => {
    const s = r.status;
    let text = d.enabled ? "aguardando o agente…" : "sem bloqueio de países";
    if (s && s.error) text = `<span class="st st-bad">falha</span> ${esc(s.error)}`;
    else if (s && s.progress) text = `<span class="st st-info">carregando</span> <span class="mono">${esc(s.progress)}</span>`;
    else if (s && s.lists) {
      const rows = Object.values(s.lists);
      text = `<span class="st st-ok">aplicado</span> ${rows.length} país(es), ${nf(rows.reduce((a, x) => a + x.entries, 0))} redes, ${nf(rows.reduce((a, x) => a + x.packets, 0))} pacotes barrados · conferido ${fmtTs(s.ts)}`;
    }
    return `<div class="small"><strong>${esc(r.name)}:</strong> ${text}</div>`;
  }).join("");
}

function countryRisk(r) {
  const out = [];
  if (r.risk && r.risk.wci !== undefined) out.push(`<span class="pill bad">crime cibernético: ${r.risk.wci ? `${r.risk.wci}º` : "entre os 10"}</span>`);
  if (r.risk && r.risk.ddos) out.push(`<span class="pill warn">origem de DDoS: ${esc(r.risk.ddos)}</span>`);
  if (r.own.length) out.push(`<span class="pill info" title="${esc(r.own.join("\n"))}">sua rede está aqui</span>`);
  if (r.impact) out.push(`<span class="pill info" title="${esc(r.impact)}">grande impacto</span>`);
  return out.join(" ");
}

function renderCountries() {
  if (!cbData) return;
  const view = $("#cb-view").value;
  const text = $("#cb-filter").value.trim().toLowerCase();
  const dropped = {};
  cbData.routers.forEach((r) => Object.entries((r.status && r.status.lists) || {}).forEach(([cc, x]) => { dropped[cc] = (dropped[cc] || 0) + x.packets; }));
  const rows = cbData.countries.filter((r) => {
    if (text) return r.cc.toLowerCase() === text || countryName(r.cc).toLowerCase().includes(text);
    if (view === "selected") return cbSel.has(r.cc);
    return view === "all" || r.risk || r.ips || cbSel.has(r.cc);
  });
  const rank = (r) => (r.risk ? (r.risk.wci || 50) : 99);
  rows.sort((a, b) => (view === "all" ? 0 : (b.ips - a.ips) || (rank(a) - rank(b))) || countryName(a.cc).localeCompare(countryName(b.cc), "pt-BR"));
  $("#cb-table").innerHTML = '<thead><tr><th>bloquear</th><th>país</th><th class="num" title="IPs distintos bloqueados pelo f2b-mikrotik nos últimos 30 dias">atacou você (30 dias)</th><th>risco</th><th class="num" title="entradas criadas no MikroTik">redes</th><th class="num">pacotes barrados</th></tr></thead><tbody>'
    + (rows.map((r) => `<tr class="${cbSel.has(r.cc) ? "on" : ""}"><td><input type="checkbox" id="cb-${r.cc}" data-cc="${r.cc}" ${cbSel.has(r.cc) ? "checked" : ""}></td>
      <td class="nowrap"><label for="cb-${r.cc}">${countryLabel(r.cc)} <span class="muted small mono">${r.cc}</span></label></td>
      <td class="num">${r.ips ? `${nf(r.ips)} IP(s)` : '<span class="muted">—</span>'}</td><td>${countryRisk(r)}</td>
      <td class="num">${nf(r.v4 + (cbData.ipv6 ? r.v6 : 0))}</td>
      <td class="num">${dropped[r.cc] !== undefined ? nf(dropped[r.cc]) : '<span class="muted">—</span>'}</td></tr>`).join("")
      || '<tr><td colspan="6" class="empty">nenhum país</td></tr>') + "</tbody>";
  renderCountrySummary();
}

function renderCountrySummary() {
  const total = cbData.countries.filter((r) => cbSel.has(r.cc)).reduce((a, r) => a + r.v4 + (cbData.ipv6 ? r.v6 : 0), 0);
  $("#cb-summary").innerHTML = `${cbSel.size} país(es) marcado(s), ${nf(total)} redes em cada MikroTik`
    + (total > CB_LARGE ? ` <span class="st st-warn">lista grande para roteador pequeno</span>` : "")
    + (cbDirty ? ' · <strong>alterações não salvas</strong>' : "");
}

$("#cb-table").addEventListener("change", (ev) => {
  const cc = ev.target.dataset.cc;
  if (!cc) return;
  if (ev.target.checked) cbSel.add(cc); else cbSel.delete(cc);
  ev.target.closest("tr").classList.toggle("on", ev.target.checked);
  cbDirty = true;
  renderCountrySummary();
});
$("#cb-enabled").addEventListener("change", () => { cbDirty = true; if (cbData) renderCountrySummary(); });
$("#cb-view").addEventListener("change", renderCountries);
$("#cb-filter").addEventListener("input", renderCountries);
$("#cb-pick").addEventListener("click", () => {
  if (!cbData) return;
  cbData.countries.filter((r) => r.risk && !r.own.length && !r.impact).forEach((r) => cbSel.add(r.cc));
  cbDirty = true;
  renderCountries();
});
$("#cb-none").addEventListener("click", () => { if (!cbData) return; cbSel.clear(); cbDirty = true; renderCountries(); });
$("#cb-save").addEventListener("click", async () => {
  if (!cbData) return;
  const btn = $("#cb-save");
  const body = { enabled: $("#cb-enabled").checked, countries: [...cbSel] };
  if (!body.enabled && cbSel.size && !cbData.enabled
      && confirm("O bloqueio está desligado. Ligar agora com os países marcados?\n\nCancelar = só guardar a seleção.")) body.enabled = true;
  btn.disabled = true;
  try {
    let res = await api("/api/countries", { method: "PUT", body });
    if (res.confirm) {
      const why = res.confirm.map((r) => `${countryName(r.cc)}:\n${[r.impact, r.own.length ? `é o país de ${r.own.join("; ")}. Esses IPs continuam liberados, mas clientes, colegas e serviços de lá deixam de conectar` : ""].filter(Boolean).join("\n")}`).join("\n\n");
      if (!confirm(`Atenção antes de bloquear:\n\n${why}\n\nBloquear mesmo assim?`)) return;
      res = await api("/api/countries", { method: "PUT", body: { ...body, confirm: true } });
    }
    cbDirty = false;
    toast(!body.enabled ? "Seleção salva. O bloqueio de países está desligado." : "Salvo. O agente aplica nos MikroTiks em segundos (listas grandes levam mais).");
    await loadCountries();
  } catch (e) {
    $("#cb-error").innerHTML = `<div class="alert">${esc(e.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
});

// ---------------------------------------------------------------------------
// log do agente
// ---------------------------------------------------------------------------
let logLines = [];
async function loadLog() {
  try {
    const d = await api(`/api/log?lines=${$("#log-lines").value}`);
    logLines = d.lines;
    $("#log-file").textContent = d.file + (d.error ? ` — ${d.error}` : "");
    renderLog(true);
  } catch (e) {
    $("#log-box").innerHTML = `<span class="l-error">${esc(e.message)}</span>`;
  }
}
function renderLog(toBottom = false) {
  const f = $("#log-filter").value.trim().toLowerCase();
  const box = $("#log-box");
  const atBottom = toBottom || box.scrollTop + box.clientHeight >= box.scrollHeight - 20;
  box.innerHTML = logLines.filter((l) => !f || l.toLowerCase().includes(f)).map((l) => {
    let cls = "";
    if (l.includes("[ERROR]")) cls = "l-error";
    else if (l.includes("[WARNING]")) cls = "l-warn";
    else if (/BLOQUEADO|BLOQUEARIA/.test(l)) cls = "l-ban";
    else if (/LIBERADO|LIBERARIA|REMOVIDO/.test(l)) cls = "l-unban";
    return `<span class="${cls}">${esc(l)}</span>`;
  }).join("\n") || '<span class="muted">sem linhas</span>';
  if (atBottom) box.scrollTop = box.scrollHeight;
}
$("#log-filter").addEventListener("input", () => renderLog(true));
$("#log-lines").addEventListener("change", loadLog);
$("#log-refresh").addEventListener("click", loadLog);

// ---------------------------------------------------------------------------
// inicio e atualizacao automatica
// ---------------------------------------------------------------------------
// cada aba tem o seu intervalo (ex.: log a cada 5 s, estatisticas a cada 5 min), lembrado no navegador
const AUTO_TABS = { overview: () => loadOverview(), stats: () => loadStats(), log: () => loadLog(), sources: () => loadSources(),
  http: () => loadHttp() };
let timer = null;
function applyAuto() {
  clearInterval(timer);
  timer = null;
  const fn = AUTO_TABS[currentTab];
  let secs = 0;
  try { secs = Number(localStorage.getItem(`f2b-auto-${currentTab}`) || 0); } catch (_) { /* sem storage */ }
  const sel = $("#auto");
  sel.disabled = !fn;
  sel.value = fn ? String(secs) : "0";
  if (sel.value !== String(secs)) sel.value = "0";
  if (fn && Number(sel.value)) timer = setInterval(fn, Number(sel.value) * 1000);
}
$("#auto").addEventListener("change", (ev) => {
  try { localStorage.setItem(`f2b-auto-${currentTab}`, ev.target.value); } catch (_) { /* sem storage */ }
  applyAuto();
});
$("#refresh").addEventListener("click", loadOverview);
setInterval(loadHealth, 60000);  // alertas e titulo da aba, mesmo com outra aba aberta

(async function init() {
  try {
    me = await api("/api/me");
  } catch (_) {
    return;  // sem sessao: api() ja levou para /login
  }
  applyRole();
  $("#change-pass").hidden = me.access === "google";  // a senha e a da conta Google
  let tab = "overview";
  try {
    tab = localStorage.getItem("f2b-tab") || tab;
    // versao anterior: um "atualizar a cada 30 s" so, para todas as abas
    if (localStorage.getItem("f2b-auto") === "1" && localStorage.getItem("f2b-auto-overview") === null) {
      localStorage.setItem("f2b-auto-overview", "30");
    }
    localStorage.removeItem("f2b-auto");
  } catch (_) { /* sem storage */ }
  const btn = $(`.tabs [data-tab="${tab}"]`);
  if (!btn || btn.hidden) tab = "overview";
  showTab(tab);
  loadOverview();
})();
