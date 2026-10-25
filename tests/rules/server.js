// Semgrep rule tests for rules/server.yml (Node). "ruleid: X" = next line must be flagged; "ok: X" = must not be.
const { exec, execFile } = require("child_process");
const cp = require("child_process");
const cors = require("cors");
const jwt = require("jsonwebtoken");

app.get("/tasks", async (req, res) => {
  // ruleid: server-sql-injection
  const rows = await db.query(`SELECT * FROM tasks WHERE owner = '${req.query.user}'`);
  // ok: server-sql-injection
  const safe = await db.query("SELECT * FROM tasks WHERE owner = $1", [req.query.user]);
  // ruleid: server-sql-injection
  await db.query("DELETE FROM tasks WHERE id = " + req.params.id);
  res.json(rows);
});

app.post("/convert", (req, res) => {
  // ruleid: server-command-injection
  exec(`convert ${req.body.file} out.png`);
  // ruleid: server-command-injection
  cp.execSync("ls " + req.body.dir);
  // ok: server-command-injection
  exec("ls -la");
  // ok: server-command-injection
  execFile("convert", [req.body.file, "out.png"]);
  // ok: server-command-injection
  const m = /a(b)/.exec(req.body.text);
});

app.get("/preview", async (req, res) => {
  // ruleid: server-ssrf
  const page = await fetch(req.query.url);
  // ok: server-ssrf
  const fixed = await fetch("https://api.example.com/data");
  res.send(await page.text());
});

// ruleid: server-cors-any-origin-credentials
app.use(cors({ origin: true, credentials: true }));
// ok: server-cors-any-origin-credentials
app.use(cors({ origin: "https://app.example.com", credentials: true }));

function auth(req) {
  // ruleid: server-jwt-weak-verify
  const user = jwt.decode(req.headers.authorization);
  // ruleid: server-jwt-weak-verify
  jwt.verify(req.headers.authorization, KEY, { algorithms: ["HS256", "none"] });
  // ok: server-jwt-weak-verify
  return jwt.verify(req.headers.authorization, KEY, { algorithms: ["HS256"] });
}

app.use((err, req, res, next) => {
  // ruleid: server-error-details-exposed
  res.status(500).send(err.stack);
  // ok: server-error-details-exposed
  res.status(500).json({ error: "Something went wrong" });
});
