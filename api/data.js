import { db, getUserId } from "./_lib.js";

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  const uid = getUserId(req);
  if (!uid) return res.status(401).json({ error: "Login pannunga" });

  if (req.method === "GET") {
    const r = await db.execute({
      sql: "SELECT data, version FROM progress WHERE user_id = ?",
      args: [uid],
    });
    const row = r.rows[0];
    return res.status(200).json(
      row
        ? { data: JSON.parse(row.data), version: Number(row.version) }
        : { data: null, version: 0 }
    );
  }

  if (req.method === "PUT") {
    const { data, version } = req.body || {};
    if (!data || typeof data !== "object" || !Number.isInteger(version))
      return res.status(400).json({ error: "Invalid data" });
    const text = JSON.stringify(data);
    if (text.length > 1000000)
      return res.status(413).json({ error: "Data romba perusu" });

    // Vera device munnadiye save pannirundha version match aagadhu
    const r =
      version === 0
        ? await db.execute({
            sql: "INSERT INTO progress (user_id, data, version) VALUES (?, ?, 1) ON CONFLICT DO NOTHING",
            args: [uid, text],
          })
        : await db.execute({
            sql: "UPDATE progress SET data = ?, version = version + 1, updated_at = CURRENT_TIMESTAMP WHERE user_id = ? AND version = ?",
            args: [text, uid, version],
          });
    if (!r.rowsAffected) return res.status(409).json({ error: "Conflict" });
    return res.status(200).json({ version: version + 1 });
  }

  return res.status(405).json({ error: "GET or PUT only" });
}
