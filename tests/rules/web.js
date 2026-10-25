// Semgrep rule tests for rules/web.yml. "ruleid: X" means the next line must be flagged by X; "ok: X" means it must not be.
import OpenAI from "openai";

function render(el, name) {
  // ruleid: web-innerhtml-assignment
  el.innerHTML = "Hello " + name;
  // ok: web-innerhtml-assignment
  el.innerHTML = "<b>static</b>";
  // ruleid: web-document-write
  document.write(name);
  // ruleid: web-eval
  eval(name);
}

function storeLogin(data) {
  // ruleid: web-token-in-localstorage
  localStorage.setItem("auth_token", data.token);
  // ruleid: web-sensitive-console-log
  console.log("logged in", data.token);
}

// ruleid: web-postmessage-no-origin-check
window.addEventListener("message", (event) => { show(event.data); });
// ok: web-postmessage-no-origin-check
window.addEventListener("message", (event) => { if (event.origin !== "https://app.example") return; show(event.data); });
// ruleid: web-postmessage-wildcard
window.parent.postMessage({ state: 1 }, "*");

async function login() {
  // ruleid: web-insecure-http-request
  await fetch("http://api.example.com/login");
  // ok: web-insecure-http-request
  await fetch("https://api.example.com/login");
}

// ruleid: web-insecure-random
const resetToken = Math.random().toString(36).slice(2);
// ok: web-insecure-random
const wobble = Math.random() * 10;
// ok: web-insecure-random
const sessionId = crypto.randomUUID();

function makeInviteCode() {
  // ruleid: web-insecure-random
  return Math.floor(Math.random() * 1e6).toString();
}

function goNext() {
  const next = new URLSearchParams(location.search).get("next");
  // ruleid: web-open-redirect
  window.location.href = next;
}

function goNextChecked() {
  const next = new URLSearchParams(location.search).get("next");
  if (!next || !next.startsWith("/") || next.startsWith("//")) return;
  // ok: web-open-redirect
  window.location.href = next;
}

function goAllowed() {
  const next = new URLSearchParams(location.search).get("next");
  const allowed = ["/home", "/settings"];
  if (allowed.includes(next)) {
    // ok: web-open-redirect
    window.location.href = next;
  }
}

function goHome() {
  // ok: web-open-redirect
  window.location.href = "/dashboard";
}

// ruleid: web-ai-key-in-browser
const ai = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_KEY, dangerouslyAllowBrowser: true });
// ok: web-ai-key-in-browser
const server = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

function showAdmin() {
  // ruleid: web-client-side-authorization
  if (localStorage.getItem("role") === "admin") showPanel();
  const plan = localStorage.getItem("plan");
  // ruleid: web-client-side-authorization
  if (plan === "premium") { unlockExports(); }
  // ok: web-client-side-authorization
  if (localStorage.getItem("theme") === "dark") setDark();
}
