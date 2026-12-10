"use strict";
const $ = id => document.getElementById(id);
fetch("/api/public/brand").then(r => r.json()).then(b => { if (b.app_name) { $("appName").textContent = b.app_name; document.title = b.app_name + " · Sign in"; } }).catch(() => {});
$("loginForm").onsubmit = async ev => {
  ev.preventDefault();
  $("go").disabled = true; $("err").classList.add("hidden");
  try {
    const r = await fetch("/api/auth/login", {method: "POST", headers: {"Content-Type": "application/json", "X-Requested-With": "didban"},
      body: JSON.stringify({username: $("u").value, password: $("p").value, totp: $("t").value})});
    const d = await r.json().catch(() => ({}));
    if (r.ok) { location.href = "/"; return; }
    if (d.totp_required) { $("totpRow").classList.remove("hidden"); $("t").focus(); }
    else { $("err").textContent = d.detail || "Login failed"; $("err").classList.remove("hidden"); }
  } catch (e) { $("err").textContent = "Network error"; $("err").classList.remove("hidden"); }
  $("go").disabled = false;
};
