import { DatabaseSync } from 'node:sqlite';
import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const derive = promisify(scrypt);
const options = { N: 2 ** 17, r: 8, p: 1, maxmem: 192 * 1024 * 1024 };
const dummySalt = randomBytes(16);
const dummyHash = Buffer.alloc(64);

export function openStore(path) {
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY, login TEXT NOT NULL UNIQUE, salt BLOB NOT NULL, hash BLOB NOT NULL
    );
    CREATE TABLE IF NOT EXISTS notes (
      id INTEGER PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id), text TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS notes_by_owner ON notes(owner, id);
  `);
  return db;
}

export async function createUser(db, login, password) {
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(login) || password.length < 12 || password.length > 256) {
    throw new Error('Логин: 1–64 символа (латиница, цифры, _ и -), пароль: 12–256 символов.');
  }
  const salt = randomBytes(16);
  const hash = await derive(password, salt, 64, options);
  db.prepare('INSERT INTO users(login, salt, hash) VALUES (?, ?, ?)').run(login, salt, hash);
}

export async function authenticate(db, login, password) {
  const row = db.prepare('SELECT id, salt, hash FROM users WHERE login = ?').get(login);
  const hash = await derive(password, row?.salt ?? dummySalt, 64, options);
  return timingSafeEqual(hash, row?.hash ?? dummyHash) && row ? String(row.id) : null;
}
