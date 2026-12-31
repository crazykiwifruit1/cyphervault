"use strict";
const api = window.vault;
const root = document.getElementById("root");
const session = document.getElementById("session");
const notice = document.getElementById("notice");
let user = null, page = "", noticeTimer, checkTimer, revision = 0;
function el(tag, text, cls) {
  const n = document.createElement(tag);
  if (text !== undefined && text !== null) n.textContent = text;
  if (cls) n.className = cls;
  return n;
}
function add(parent, ...nodes) { parent.append(...nodes); return parent; }
function button(label, fn, cls) {
  const b = el("button", label, cls);
  b.type = "button";
  b.addEventListener("click", () => run(fn, b));
  return b;
}
function notify(message, error = false) {
  notice.textContent = message;
  notice.className = error ? "error" : "";
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { notice.textContent = ""; }, 4500);
}
async function run(fn, b) {
  if (b) b.disabled = true;
  try { await fn(); } catch (e) { notify(e.message || "Something went wrong.", true); }
  finally { if (b) b.disabled = false; }
}
function field(label, type = "text", value = "", autocomplete = "off") {
  const wrap = el("div", null, "field");
  const l = el("label", label);
  const input = el("input");
  input.type = type;
  input.value = value;
  input.autocomplete = autocomplete;
  input.required = true;
  l.append(input);
  wrap.append(l);
  return { wrap, input };
}
function card(title, description) {
  const c = el("section", null, "card");
  c.append(el("h2", title));
  if (description) c.append(el("p", description, "muted"));
  return c;
}
function confirmAction(title, message) {
  const d = document.getElementById("confirm");
  document.getElementById("confirm-title").textContent = title;
  document.getElementById("confirm-text").textContent = message;
  d.returnValue = "";
  return new Promise(resolve => {
    d.addEventListener("close", () => resolve(d.returnValue === "confirm"), { once: true });
    d.showModal();
  });
}
function auth() {
  document.querySelector("dialog[open]")?.close("cancel");
  user = null; revision++;
  clearTimeout(checkTimer);
  page = "auth"; session.textContent = "Vault locked";
  root.replaceChildren();
  const c = el("section", null, "card auth");
  const heading = el("h1", "CypherVault Login");
  const desc = el("p", "Sign in to access your saved profiles.", "sub");
  const form = el("form");
  const u = field("Username", "text", "", "username");
  const p = field("Password", "password", "", "current-password");
  let registering = false;
  const actions = el("div", null, "actions");
  const submit = el("button", "Login"); submit.type = "submit";
  const switcher = button("Register", () => {
    registering = !registering;
    heading.textContent = registering ? "Create an account" : "CypherVault Login";
    desc.textContent = registering ? "Choose a username and a password of at least 8 characters. A forgotten password cannot be recovered." : "Sign in to access your saved profiles.";
    submit.textContent = registering ? "Register and sign in" : "Login";
    switcher.textContent = registering ? "Back to sign in" : "Register";
    p.input.autocomplete = registering ? "new-password" : "current-password";
  }, "secondary");
  add(actions, submit, switcher);
  add(form, u.wrap, p.wrap, actions);
  form.addEventListener("submit", e => {
    e.preventDefault();
    run(async () => {
      const username = u.input.value.trim(), password = p.input.value;
      if (!username || !password) return;
      if (registering) await api.register(username, password);
      await api.login(username, password);
      user = username; p.input.value = "";
      navigate("home");
    }, submit);
  });
  add(c, heading, desc, form);
  root.append(c);
}
const pages = [["home","Home"],["profiles","View Profiles"],["settings","Settings"]];
function navigate(next) {
  if (!user) return auth();
  page = next; revision++; clearTimeout(checkTimer);
  session.textContent = "Signed in as " + user;
  root.replaceChildren();
  const nav = el("nav", null, "nav"); nav.setAttribute("aria-label", "Main navigation");
  for (const [id, name] of pages) {
    if (page === id) continue;
    const b = button(name, () => navigate(id));
    nav.append(b);
  }
  nav.append(button("Logout", async () => { await api.logout(); auth(); }));
  root.append(nav);
  const content = el("div"); root.append(content);
  if (page === "home") home(content);
  if (page === "profiles") list(content);
  if (page === "settings") settings(content);
}
function meterBox(parent) {
  const result = el("div", null, "result");
  const label = el("div", "Enter a password to check its strength.");
  result.setAttribute("role", "status");
  const detail = el("p", "", "muted");
  add(result, label, detail); parent.append(result);
  return { result, label, detail };
}
function watchStrength(input, box) {
  const update = () => {
    clearTimeout(checkTimer);
    const password = input.value, token = ++revision;
    box.label.textContent = password ? "Checking strength…" : "Enter a password to check its strength.";
    box.detail.textContent = "";
    box.result.className = "result";
    if (!password) return;
    checkTimer = setTimeout(async () => {
      try {
        const r = await api.check(password);
        if (token !== revision || !input.isConnected) return;
        const names = ["Very weak","Weak","Fair","Strong","Very strong"];
        box.label.textContent = "Strength Score: " + r.score + " / 4 · " + names[r.score] + " · Estimated Crack Time: " + r.time;
        box.result.className = "result score" + r.score;
        box.detail.textContent = [r.warning, ...(r.suggestions || [])].filter(Boolean).join(" ");
      } catch (e) { if (token === revision) box.label.textContent = e.message || "Check failed."; }
    }, 300);
  };
  input.addEventListener("input", update);
  update();
}
function home(content) {
  content.append(el("h1", "Password Strength Checker"));
  const grid = el("div", null, "grid");
  const c = el("section", null, "checker");
  const form = el("form");
  const p = field("Profile name", "text", "");
  const u = field("Username", "text", "");
  const pw = field("Password", "password", "", "new-password");
  const fields = add(el("div", null, "fields"), p.wrap, u.wrap, pw.wrap);
  form.append(fields);
  const box = meterBox(form); watchStrength(pw.input, box);
  const actions = el("div", null, "actions");
  const save = el("button", "Store Account"); save.type = "submit";
  actions.append(button("Show", () => {
    const visible = pw.input.type === "text";
    pw.input.type = visible ? "password" : "text";
    actions.firstChild.textContent = visible ? "Show" : "Hide";
  }, "secondary"), save);
  fields.append(actions);
  form.addEventListener("submit", e => {
    e.preventDefault();
    run(async () => {
      const record = { profile: p.input.value.trim(), username: u.input.value.trim(), password: pw.input.value };
      if (!record.profile || !record.username || !record.password) throw new Error("Complete all fields.");
      const existing = await api.profiles();
      if (existing.some(x => x.profile === record.profile) && !await confirmAction("Replace profile?", "A profile with this name already exists. Replace its credentials?")) return;
      await api.store(record);
      if (content.isConnected) { navigate("home"); notify("Account stored securely."); }
    }, save);
  });
  c.append(form);
  const gen = generator(value => { pw.input.value = value; pw.input.dispatchEvent(new Event("input")); });
  add(grid, c, gen); content.append(grid);
}
function generator(use) {
  const c = el("form", null, "generator");
  const count = field("Number of syllables, ideally 6+", "number", "6");
  count.input.min = 4;
  count.input.max = 32;
  const generate = el("button", "Generate Password");
  generate.type = "submit";
  c.addEventListener("submit", event => {
    event.preventDefault();
    run(async () => {
      const password = await api.generate({syllables: count.input.valueAsNumber});
      if (c.isConnected) use(password);
    }, generate);
  });
  return add(c, count.wrap, generate);
}
async function list(content) {
  content.append(el("h1", "Stored Credentials"));
  const c = el("section");
  const area = el("div", "Loading profiles…");
  c.append(area); content.append(c);
  try {
    const records = await api.profiles();
    if (!content.isConnected) return;
    area.replaceChildren();
    if (!records.length) area.append(el("p", "No profiles saved yet.", "muted"));
    for (const r of records) {
      const item = el("article", null, "profile");
      add(item, el("h3", r.profile), el("p", "Username: " + r.username));
      const secret = el("div", "••••••••", "secret");
      let visible = false;
      const actions = el("div", null, "actions");
      const show = button("Show Password", () => { visible = !visible; secret.textContent = visible ? r.password : "••••••••"; show.textContent = visible ? "Hide Password" : "Show Password"; }, "secondary");
      add(actions, show,
        button("Delete", async () => {
          if (!await confirmAction("Delete profile?", "Delete " + r.profile + " from your vault? This cannot be undone.")) return;
          await api.remove(r.profile); notify("Profile deleted."); navigate("profiles");
        }, "danger"));
      add(item, secret, actions); area.append(item);
    }
  } catch (e) { area.textContent = e.message || "Could not load profiles."; }
}
function settings(content) {
  content.append(el("h1", "Settings"));
  const c = card("Quick access shortcut", "Set the keyboard accelerator used to open quick access.");
  const f = field("Keyboard shortcut");
  const form = el("form");
  const save = el("button", "Save shortcut"); save.type = "submit";
  add(form, f.wrap, save); c.append(form);
  run(async () => { f.input.value = await api.shortcut(); });
  form.addEventListener("submit", e => {
    e.preventDefault();
    run(async () => { f.input.value = await api.setShortcut(f.input.value.trim()); notify("Shortcut updated."); }, save);
  });
  const account = card("Account", "Manage your current vault account.");
  const actions = el("div", null, "actions");
  add(actions, button("Sign out", async () => { await api.logout(); auth(); }, "secondary"),
    button("Delete account", async () => { deletion.hidden = false; password.input.focus(); }, "danger"));
  const deletion = el("form"); deletion.hidden = true;
  const password = field("Confirm password", "password", "", "current-password");
  const del = el("button", "Permanently delete account", "danger"); del.type = "submit";
  add(deletion, password.wrap, del);
  deletion.addEventListener("submit", e => {
    e.preventDefault();
    run(async () => {
      if (!await confirmAction("Delete account?", "All profiles in this account will be permanently deleted.")) return;
      await api.deleteAccount(password.input.value); auth(); notify("Account deleted.");
    }, del);
  });
  add(account, actions, deletion); add(content, c, account);
}
api.onLock(() => { auth(); notify("Vault locked. Sign in again."); });
run(async () => {
  const current = await api.session();
  if (current) { user = current; navigate("home"); } else auth();
});
