import { randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
import { db, setSession, clearSession } from "./_lib.js";

const hash = promisify(scrypt);

// Tables illana create pannum, irundha edhuvum pannaadhu
let ready;
function ensureTables() {
  ready ??= db
    .batch(
      [
        `CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY,
          username TEXT NOT NULL UNIQUE,
          pass TEXT NOT NULL
        )`,
        `CREATE TABLE IF NOT EXISTS progress (
          user_id INTEGER PRIMARY KEY REFERENCES users(id),
          data TEXT NOT NULL,
          version INTEGER NOT NULL,
          updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )`,
      ],
      "write"
    )
    .catch((e) => {
      ready = undefined;
      throw e;
    });
  return ready;
}

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "POST only" });
  const { action, username, password, code } = req.body || {};

  if (action === "logout") {
    clearSession(res);
    return res.status(200).json({ ok: true });
  }

  if (typeof username !== "string" || typeof password !== "string")
    return res.status(400).json({ error: "Username, password venum" });
  const name = username.trim().toLowerCase();
  if (!name || name.length > 50 || password.length > 200)
    return res.status(400).json({ error: "Username / password sari illa" });

  await ensureTables();

  if (action === "signup") {
    if (!process.env.SIGNUP_CODE || code !== process.env.SIGNUP_CODE)
      return res.status(403).json({ error: "Signup code thappu" });
    if (password.length < 10)
      return res.status(400).json({ error: "Password minimum 10 characters" });

    const salt = randomBytes(16).toString("hex");
    const key = (await hash(password, salt, 64)).toString("hex");
    const r = await db.execute({
      sql: "INSERT INTO users (username, pass) VALUES (?, ?) ON CONFLICT DO NOTHING RETURNING id",
      args: [name, `${salt}:${key}`],
    });
    if (!r.rows.length)
      return res.status(409).json({ error: "Indha username already iruku" });
    setSession(res, r.rows[0].id);
    return res.status(201).json({ ok: true });
  }

  if (action === "login") {
    const r = await db.execute({
      sql: "SELECT id, pass FROM users WHERE username = ?",
      args: [name],
    });
    const user = r.rows[0];
    if (user) {
      const [salt, key] = user.pass.split(":");
      const given = await hash(password, salt, 64);
      if (timingSafeEqual(given, Buffer.from(key, "hex"))) {
        setSession(res, user.id);
        return res.status(200).json({ ok: true });
      }
    }
    return res.status(401).json({ error: "Username illa password thappu" });
  }

  return res.status(400).json({ error: "Unknown action" });
}
