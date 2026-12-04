import { createUser, openStore } from './store.js';

const login = process.argv[2];
if (!login) throw new Error('Usage: npm run user -- LOGIN (password on stdin)');
let password = '';
process.stdin.setEncoding('utf8');
for await (const chunk of process.stdin) password += chunk;
const db = openStore(process.env.DB_PATH || 'notes.sqlite');
try {
  await createUser(db, login, password.replace(/\r?\n$/, ''));
  console.log('User created');
} finally {
  db.close();
}
