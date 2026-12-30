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
  const heading = el("h1", "Unlock your vault");
  const desc = el("p", "Sign in to access your saved profiles.", "sub");
  const form = el("form");
  const u = field("Username", "text", "", "username");
  const p = field("Master password", "password", "", "current-password");
  let registering = false;
  const actions = el("div", null, "actions");
  const submit = el("button", "Sign in"); submit.type = "submit";
  const switcher = button("Create account", () => {
    registering = !registering;
    heading.textContent = registering ? "Create an account" : "Unlock your vault";
    desc.textContent = registering ? "Choose a username and a master password of at least 8 characters. A forgotten password cannot be recovered." : "Sign in to access your saved profiles.";
    submit.textContent = registering ? "Register and sign in" : "Sign in";
    switcher.textContent = registering ? "Back to sign in" : "Create account";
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
  add(c, el("p", "CypherVault access", "eyebrow"), heading, desc, form);
  root.append(c);
}
const pages = [["home","Dashboard"],["profiles","Profiles"],["settings","Settings"]];
function navigate(next) {
  if (!user) return auth();
  page = next; revision++; clearTimeout(checkTimer);
  session.textContent = "Signed in as " + user;
  root.replaceChildren();
  const nav = el("nav", null, "nav"); nav.setAttribute("aria-label", "Main navigation");
  for (const [id, name] of pages) {
    const b = button(name, () => navigate(id));
    if (page === id) b.setAttribute("aria-current", "page");
    nav.append(b);
  }
  root.append(nav);
  const content = el("div"); root.append(content);
  if (page === "home") home(content);
  if (page === "profiles") list(content);
  if (page === "settings") settings(content);
}
function meterBox(parent) {
  const result = el("div", null, "result");
  const label = el("div", "Enter a password to check its strength.");
  const meter = el("div", null, "meter");
  const bars = Array.from({length: 4}, () => el("span"));
  meter.append(...bars);
  const detail = el("p", "", "muted");
  add(result, label, meter, detail); parent.append(result);
  return { result, label, bars, detail };
}
function watchStrength(input, box) {
  const update = () => {
    clearTimeout(checkTimer);
    const password = input.value, token = ++revision;
    box.label.textContent = password ? "Checking strength…" : "Enter a password to check its strength.";
    box.detail.textContent = "";
    box.bars.forEach(b => b.className = "");
    if (!password) return;
    checkTimer = setTimeout(async () => {
      try {
        const r = await api.check(password);
        if (token !== revision || !input.isConnected) return;
        const names = ["Very weak","Weak","Fair","Strong","Very strong"];
        box.label.textContent = names[r.score] + " · Estimated crack time: " + r.time;
        box.bars.forEach((b, i) => b.className = i < Math.max(1, r.score) ? (r.score < 2 ? "low" : r.score < 3 ? "mid" : "high") : "");
        box.detail.textContent = [r.warning, ...(r.suggestions || [])].filter(Boolean).join(" ");
      } catch (e) { if (token === revision) box.label.textContent = e.message || "Check failed."; }
    }, 300);
  };
  input.addEventListener("input", update);
  update();
}
function home(content) {
  content.append(el("h1", "Password dashboard"));
  const grid = el("div", null, "grid");
  const c = card("Password strength checker");
  const form = el("form");
  const p = field("Profile name", "text", "");
  const u = field("Username", "text", "");
  const pw = field("Password", "password", "", "new-password");
  add(form, p.wrap, u.wrap, pw.wrap);
  const box = meterBox(form); watchStrength(pw.input, box);
  const actions = el("div", null, "actions");
  const save = el("button", "Store profile"); save.type = "submit";
  actions.append(save);
  form.append(actions);
  form.addEventListener("submit", e => {
    e.preventDefault();
    run(async () => {
      const record = { profile: p.input.value.trim(), username: u.input.value.trim(), password: pw.input.value };
      if (!record.profile || !record.username || !record.password) throw new Error("Complete all fields.");
      const existing = await api.profiles();
      if (existing.some(x => x.profile === record.profile) && !await confirmAction("Replace profile?", "A profile with this name already exists. Replace its credentials?")) return;
      await api.store(record);
      pw.input.value = ""; notify("Profile saved."); navigate("profiles");
    }, save);
  });
  c.append(form);
  const gen = generator(value => { pw.input.value = value; pw.input.dispatchEvent(new Event("input")); });
  add(grid, c, gen); content.append(grid);
}
function generator(use) {
  const c = card("Generate memorable password");
  function slider(title, min, max, value) {
    const label = el("label", title + " · " + value);
    const range = el("input");
    Object.assign(range, { type: "range", min, max, value });
    range.addEventListener("input", () => { label.firstChild.textContent = title + " · " + range.value; });
    label.append(range);
    c.append(label);
    return range;
  }
  const strength = slider("Strength level", 1, 10, 5);
  const length = slider("Length", 4, 64, 16);
  const output = el("div", "", "result secret");
  output.hidden = true;
  const generate = button("Generate", async () => {
    const password = await api.generate({length: Number(length.value), strength: Number(strength.value)});
    output.textContent = password;
    output.hidden = false;
    use(password);
  });
  add(c, generate, output);
  return c;
}
async function list(content) {
  content.append(el("h1", "Profiles"));
  const c = card("Your profiles");
  const area = el("div", "Loading profiles…");
  c.append(area); content.append(c);
  try {
    const records = await api.profiles();
    if (!content.isConnected) return;
    area.replaceChildren();
    if (!records.length) area.append(el("p", "No profiles saved yet.", "muted"));
    for (const r of records) {
      const item = el("article", null, "profile");
      add(item, el("h3", r.profile), el("p", r.username, "muted"));
      const secret = el("div", "••••••••", "secret");
      let visible = false;
      const actions = el("div", null, "actions");
      const show = button("Show", () => { visible = !visible; secret.textContent = visible ? r.password : "••••••••"; show.textContent = visible ? "Hide" : "Show"; }, "secondary");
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
  const password = field("Confirm master password", "password", "", "current-password");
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
