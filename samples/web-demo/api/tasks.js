// TaskPal demo API route (Next.js style) - a test fixture with a deliberate problem: the SQL is built from
// the request, so a crafted ?owner= value can change the query.
export default async function handler(req, res) {
  const rows = await db.query(`SELECT * FROM tasks WHERE owner = '${req.query.owner}'`);
  res.status(200).json(rows);
}
