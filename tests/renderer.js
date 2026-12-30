"use strict";
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");

// Run with an isolated vault database and a loaded main BrowserWindow.
module.exports = async function rendererSmoke(window, testPicker) {
  const contents = window.webContents;
  const js = (fn, ...args) => contents.executeJavaScript(
    "(" + fn.toString() + ")(..." + JSON.stringify(args) + ")", true
  );
  const wait = async (fn, ...args) => {
    const deadline = Date.now() + 12000;
    while (Date.now() < deadline) {
      if (await js(fn, ...args)) return;
      await new Promise(resolve => setTimeout(resolve, 80));
    }
    const state = await js(() => document.body.innerText.slice(0, 1000));
    throw new Error("Renderer timed out. Current page: " + state);
  };
  const click = async label => js(name => {
    const button = Array.from(document.querySelectorAll("button"))
      .find(b => b.textContent.trim() === name && !b.hidden && !b.disabled);
    if (!button) throw new Error("Missing button: " + name);
    button.click();
  }, label);
  const fill = async (label, value) => js((name, text) => {
    const element = Array.from(document.querySelectorAll("label"))
      .find(l => l.firstChild && l.firstChild.textContent.trim() === name);
    const input = element && element.querySelector("input");
    if (!input) throw new Error("Missing input: " + name);
    input.value = text;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }, label, value);
  const heading = title => wait(name => Array.from(document.querySelectorAll("h1"))
    .some(h => h.textContent === name), title);
  const username = "smoke-" + randomUUID();
  const master = "Synthetic master 47! violet";
  const profile = "Smoke profile";
  await heading("Unlock your vault");
  await click("Create account");
  await fill("Username", username);
  await fill("Master password", master);
  await click("Register and sign in");
  await heading("Password dashboard");

  await click("Generate");
  await wait(() => {
    const out = document.querySelector(".secret");
    return out && out.textContent !== "Generate a password to see it here.";
  });
  await click("Use in form");
  await wait(() => {
    const l = document.querySelector(".result");
    return l && /Very weak|Weak|Fair|Strong|Very strong/.test(l.textContent);
  });
  await fill("Profile name", profile);
  await fill("Username", "synthetic@example.invalid");
  await click("Store profile");
  await heading("Profiles");
  await wait(name => Array.from(document.querySelectorAll("h3")).some(h => h.textContent === name), profile);
  await testPicker();
  await click("Show");
  await wait(() => {
    const secret = document.querySelector(".profile .secret");
    return secret && secret.textContent !== "••••••••";
  });
  await click("Hide");
  await click("Edit");
  await heading("Password dashboard");
  await fill("Username", "updated@example.invalid");
  await click("Save changes");
  await heading("Profiles");
  await wait(() => document.body.innerText.includes("updated@example.invalid"));

  await click("Settings");
  await heading("Settings");
  await click("Sign out");
  await heading("Unlock your vault");
  await fill("Username", username);
  await fill("Master password", master);
  await click("Sign in");
  await heading("Password dashboard");
  await click("Profiles");
  await heading("Profiles");
  await wait(() => document.body.innerText.includes("updated@example.invalid"));
  await click("Delete");
  await wait(() => document.querySelector("dialog").open);
  await click("Confirm");
  await wait(() => document.body.innerText.includes("No profiles saved yet."));
  await click("Settings");
  await heading("Settings");
  await click("Delete account");
  await fill("Confirm master password", master);
  await click("Permanently delete account");
  await wait(() => document.querySelector("dialog").open);
  await click("Confirm");
  await heading("Unlock your vault");
  assert.equal(await js(() => document.querySelector(".auth") !== null), true);
};
