/* The waitlist for admins. With Supabase sign-in the list is read straight from the Supabase table, using the
 * signed-in admin's own session (its access rules let only waitlist_admins read and delete, see
 * docs/supabase-waitlist.sql). Without Supabase it comes from this server's /admin/waitlist.json. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const SUPABASE_JS = { src: "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2.45.4/dist/umd/supabase.min.js",
                        integrity: "sha384-GFr3yTh5lJznCbZfpTtXnwboFsxqtTQoeTZCRHhE0579KrRmlCzen5AA8ohaB5ug" };
  const PACKAGES = { report: "Quick-Scan & Report", fix: "Secure & Auto-Fix", improve: "Deep Architecture Audit" };
  let entries = [], sb = null;

  const status = (text, bad) => { $("status").textContent = text; $("status").className = bad ? "err" : "muted"; };
  const when = (v) => (v ? new Date(typeof v === "number" ? v * 1000 : v).toLocaleString() : "");
  function loadScript({ src, integrity }) {
    return new Promise((resolve, reject) => {
      const tag = document.createElement("script");
      Object.assign(tag, { src, integrity, crossOrigin: "anonymous", onload: resolve, onerror: () => reject(new Error("Could not load the sign-in library")) });
      document.head.append(tag);
    });
  }

  async function load() {
    status("Loading…");
    const cfg = await fetch("/auth/config").then((r) => r.json());
    if (cfg.mode === "supabase") {
      if (!sb) {
        await loadScript(SUPABASE_JS);
        sb = window.supabase.createClient(cfg.supabase_url, cfg.supabase_anon_key, { auth: { persistSession: true } });
      }
      const { data: { session } } = await sb.auth.getSession();
      if (!session) { status("Sign in with Google on the VibeGuard page first, then come back here.", true); return; }
      const { data: admin } = await sb.rpc("is_waitlist_admin");
      if (!admin) { status(`${session.user.email} is not a waitlist admin. Add the email to waitlist_admins in Supabase.`, true); return; }
      const { data, error } = await sb.from("waitlist").select("*").order("created_at", { ascending: false }).limit(5000);
      if (error) { status(`Supabase: ${error.message}. Did you run docs/supabase-waitlist.sql?`, true); return; }
      entries = data;
    } else {
      const res = await fetch("/admin/waitlist.json");
      const body = await res.json().catch(() => ({}));
      if (!res.ok) { status(body.detail || `Error ${res.status}`, true); return; }
      entries = body.entries;
    }
    render();
  }

  function render() {
    status(`${entries.length} sign-up${entries.length === 1 ? "" : "s"}`);
    $("csv").disabled = !entries.length;
    $("rows").replaceChildren(...entries.map((e) => {
      const tr = document.createElement("tr");
      for (const value of [when(e.created_at), e.name, e.email, PACKAGES[e.package] || "", e.link || ""]) {
        const td = document.createElement("td");
        td.textContent = value || "";
        tr.append(td);
      }
      const del = document.createElement("button");
      del.textContent = "Delete";
      del.addEventListener("click", () => remove(e));
      const td = document.createElement("td");
      td.append(del);
      tr.append(td);
      return tr;
    }));
  }

  async function remove(entry) {
    if (!confirm(`Delete ${entry.email} from the waitlist?`)) return;
    if (sb) {
      const { error } = await sb.from("waitlist").delete().eq("id", entry.id);
      if (error) { status(error.message, true); return; }
    } else {
      const res = await fetch(`/admin/waitlist/${encodeURIComponent(entry.id)}/delete`, { method: "POST" });
      if (!res.ok) { status(`Error ${res.status}`, true); return; }
    }
    entries = entries.filter((e) => e !== entry);
    render();
  }

  $("csv").addEventListener("click", () => {
    const cell = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    // A leading = + - @ would be run as a formula by spreadsheet apps; prefix it so it stays text.
    const safe = (v) => cell(/^[=+\-@]/.test(String(v ?? "")) ? `'${v}` : v);
    const lines = [["created_at", "name", "email", "package", "link"].join(",")]
      .concat(entries.map((e) => [when(e.created_at), e.name, e.email, e.package, e.link].map(safe).join(",")));
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([lines.join("\n")], { type: "text/csv" }));
    a.download = `vibeguard-waitlist-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
  });
  $("reload").addEventListener("click", () => load().catch((e) => status(String(e.message || e), true)));
  load().catch((e) => status(String(e.message || e), true));
})();
