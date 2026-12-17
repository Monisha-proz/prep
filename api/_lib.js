import { createClient } from "@libsql/client/web";
import jwt from "jsonwebtoken";

export const db = createClient({
  url: process.env.TURSO_DATABASE_URL,
  authToken: process.env.TURSO_AUTH_TOKEN,
});

const NAME = "prep_session";
const MAX_AGE = 60 * 60 * 24 * 30;

function cookie(value, age) {
  return `${NAME}=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${age}`;
}

export function setSession(res, userId) {
  const token = jwt.sign({ sub: String(userId) }, process.env.JWT_SECRET, {
    expiresIn: MAX_AGE,
  });
  res.setHeader("Set-Cookie", cookie(token, MAX_AGE));
}

export function clearSession(res) {
  res.setHeader("Set-Cookie", cookie("", 0));
}

export function getUserId(req) {
  try {
    const p = jwt.verify(req.cookies[NAME], process.env.JWT_SECRET, {
      algorithms: ["HS256"],
    });
    return Number(p.sub);
  } catch {
    return null;
  }
}
