"use strict";
const api = window.vault;
const root = document.getElementById("root");
const session = document.getElementById("session");
const notice = document.getElementById("notice");
let user = null, page = "", profiles = [], draft = null, noticeTimer, checkTimer, revision = 0;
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
function intro(kicker, title, description) {
  const h = el("section", null, "hero");
  add(h, el("p", kicker, "eyebrow"), el("h1", title), el("p", description, "sub"));
  return h;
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
  user = null; profiles = []; draft = null; revision++;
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
const pages = [["home","Dashboard"],["profiles","Profiles"],["tools","Password tools"],["settings","Settings"],["help","Help"]];
function navigate(next) {
  if (!user) return auth();
  if (next !== "home") draft = null;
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
  if (page === "tools") tools(content);
  if (page === "settings") settings(content);
  if (page === "help") help(content);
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
  content.append(intro("Vault workspace", "Password dashboard", "Save a profile or generate a password for your next account."));
  const grid = el("div", null, "grid");
  const c = card(draft ? "Edit profile" : "Store a profile", "Keep your account details together in your vault.");
  const form = el("form");
  const p = field("Profile name", "text", draft?.profile || "");
  const u = field("Username", "text", draft?.username || "");
  const pw = field("Password", "password", draft?.password || "", "new-password");
  if (draft) p.input.readOnly = true;
  add(form, p.wrap, u.wrap, pw.wrap);
  const box = meterBox(form); watchStrength(pw.input, box);
  const actions = el("div", null, "actions");
  const save = el("button", draft ? "Save changes" : "Store profile"); save.type = "submit";
  actions.append(save);
  if (draft) actions.append(button("Cancel edit", () => { draft = null; navigate("profiles"); }, "secondary"));
  form.append(actions);
  form.addEventListener("submit", e => {
    e.preventDefault();
    run(async () => {
      const record = { profile: p.input.value.trim(), username: u.input.value.trim(), password: pw.input.value };
      if (!record.profile || !record.username || !record.password) throw new Error("Complete all fields.");
      if (!draft) {
        const existing = await api.profiles();
        if (existing.some(x => x.profile === record.profile) && !await confirmAction("Replace profile?", "A profile with this name already exists. Replace its credentials?")) return;
      }
      await api.store(record);
      draft = null; pw.input.value = ""; notify("Profile saved."); navigate("profiles");
    }, save);
  });
  c.append(form);
  const gen = generator(value => { pw.input.value = value; pw.input.dispatchEvent(new Event("input")); notify("Password added to the form."); });
  add(grid, c, gen); content.append(grid);
}
function generator(use) {
  const c = card("Generate a password", "Choose the length and character options.");
  const l = el("label", "Length · 16");
  const range = el("input"); range.type = "range"; range.min = "4"; range.max = "64"; range.value = "16";
  l.append(range);
  range.addEventListener("input", () => { l.firstChild.textContent = "Length · " + range.value; });
  c.append(l);
  const options = {};
  for (const [key, title, checked] of [["numbers","Include numbers",true],["symbols","Include symbols",true],["capitals","Include capitals",true],["memorable","Use memorable syllables",false]]) {
    const row = el("label", null, "checkrow"), i = el("input"); i.type = "checkbox"; i.checked = checked;
    options[key] = i; add(row, i, el("span", title)); c.append(row);
  }
  const output = el("div", "Generate a password to see it here.", "result secret");
  const actions = el("div", null, "actions");
  let generated = "";
  const copy = button("Copy", async () => { await api.copy(generated); notify("Password copied."); }, "secondary");
  const apply = button("Use in form", () => use(generated), "secondary");
  copy.hidden = true; apply.hidden = true;
  const generate = button("Generate", async () => {
    const opts = { length: Number(range.value) };
    for (const key of Object.keys(options)) opts[key] = options[key].checked;
    generated = await api.generate(opts);
    output.textContent = generated; copy.hidden = false; apply.hidden = false;
  });
  add(actions, generate, copy, apply); add(c, output, actions);
  return c;
}
function tools(content) {
  content.append(intro("Security tools", "Password tools", "Generate a new password or check an existing one."));
  const grid = el("div", null, "grid");
  const c = card("Strength checker", "Your input is checked as you type.");
  const p = field("Password to check", "password", "", "off"); c.append(p.wrap);
  watchStrength(p.input, meterBox(c));
  add(grid, c, generator(value => { p.input.value = value; p.input.dispatchEvent(new Event("input")); notify("Password added to the checker."); }));
  content.append(grid);
}
async function list(content) {
  content.append(intro("Saved credentials", "Profiles", "View and manage the accounts in your vault."));
  const c = card("Your profiles");
  const search = field("Search profiles");
  search.input.required = false; search.input.type = "search";
  const area = el("div", "Loading profiles…"); add(c, search.wrap, area); content.append(c);
  try {
    const records = await api.profiles();
    if (!content.isConnected) return;
    profiles = records;
    const draw = () => {
      area.replaceChildren();
      const q = search.input.value.toLowerCase();
      const filtered = records.filter(r => (r.profile + " " + r.username).toLowerCase().includes(q));
      if (!filtered.length) area.append(el("p", q ? "No matching profiles." : "No profiles saved yet.", "muted"));
      for (const r of filtered) {
        const item = el("article", null, "profile");
        add(item, el("h3", r.profile), el("p", r.username, "muted"));
        const secret = el("div", "••••••••", "secret");
        let visible = false;
        const actions = el("div", null, "actions");
        const show = button("Show", () => { visible = !visible; secret.textContent = visible ? r.password : "••••••••"; show.textContent = visible ? "Hide" : "Show"; }, "secondary");
        add(actions, show,
          button("Copy", async () => { await api.copy(r.password); notify("Password copied."); }, "secondary"),
          button("Edit", () => { draft = r; navigate("home"); }, "secondary"),
          button("Delete", async () => {
            if (!await confirmAction("Delete profile?", "Delete " + r.profile + " from your vault? This cannot be undone.")) return;
            await api.remove(r.profile); notify("Profile deleted."); navigate("profiles");
          }, "danger"));
        add(item, secret, actions); area.append(item);
      }
    };
    search.input.addEventListener("input", draw); draw();
  } catch (e) { area.textContent = e.message || "Could not load profiles."; }
}
function settings(content) {
  content.append(intro("Preferences", "Settings", "Manage your shortcut and account session."));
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
function help(content) {
  content.append(intro("CypherVault guide", "Help", "A quick guide to using your vault."));
  const c = card("Getting started");
  for (const [title, description] of [
    ["Store credentials","Use the dashboard to save a profile name, username and password. Existing names can be updated after confirmation."],
    ["Manage profiles","Open Profiles to search, reveal, copy, edit or delete saved credentials."],
    ["Generate and check","Password tools lets you choose a length and character options. The strength checker provides an estimate and suggestions."],
    ["Quick access","Focus the password field in a trusted application, then press Control+Shift+P (or your configured shortcut). Complete Windows Hello and select a profile to insert its password. Never use quick access in untrusted fields. Change the shortcut in Settings and sign out when finished."]
  ]) add(c, el("h3", title), el("p", description, "muted"));
  content.append(c);
}
api.onLock(() => { auth(); notify("Vault locked. Sign in again."); });
run(async () => {
  const current = await api.session();
  if (current) { user = current; navigate("home"); } else auth();
});
