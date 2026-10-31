"use strict";

const form = document.getElementById("login-form");
const box = document.getElementById("login-error");

// volta do login com Google recusado: o servidor manda so um codigo, e a mensagem e fixa aqui
const GOOGLE_ERRORS = {
  cancelado: "Login com Google cancelado.",
  expirado: "O login com Google expirou ou não foi iniciado neste endereço. Tente de novo.",
  nao_cadastrado: "Esta conta Google não está cadastrada no painel. Peça a um administrador para incluir o seu e-mail.",
  desativado: "Este usuário está desativado.",
  nao_verificado: "A conta Google não tem e-mail verificado.",
  indisponivel: "Não foi possível falar com o Google. Tente de novo.",
  recusado: "O Google recusou o login. Tente de novo.",
};
function showAlert(target, msg) {
  target.innerHTML = "";
  const div = document.createElement("div");
  div.className = "alert";
  div.textContent = msg;
  target.appendChild(div);
}
const googleCode = new URLSearchParams(location.search).get("google");
if (googleCode) {
  showAlert(document.getElementById("google-error"), GOOGLE_ERRORS[googleCode] || GOOGLE_ERRORS.recusado);
  history.replaceState(null, "", "/login");
}
fetch(new URL("/api/login/options", location.origin), { credentials: "same-origin" })
  .then((res) => (res.ok ? res.json() : {}))
  .then((opts) => {
    if (!opts.google) return;
    document.getElementById("google-box").hidden = false;
    form.querySelector("button").classList.remove("primary");
    form.elements.namedItem("username").autofocus = false;
  })
  .catch(() => { /* sem o botao do Google */ });

form.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const btn = form.querySelector("button");
  btn.disabled = true;
  box.textContent = "";
  try {
    const res = await fetch(new URL("/api/login", location.origin), {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Requested-With": "f2b-web" },
      body: JSON.stringify({
        username: form.elements.namedItem("username").value.trim(),
        password: form.elements.namedItem("password").value,
      }),
    });
    if (res.ok) {
      location.replace("/");
      return;
    }
    let msg = `${res.status} ${res.statusText}`;
    try { msg = (await res.json()).error || msg; } catch (_) { /* sem JSON */ }
    showAlert(box, msg);
    form.elements.namedItem("password").value = "";
    form.elements.namedItem("password").focus();
  } catch (e) {
    box.textContent = e.message;
  } finally {
    btn.disabled = false;
  }
});
