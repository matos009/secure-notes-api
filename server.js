import { createApp } from './app.js';
import { openStore } from './store.js';

const secret = process.env.JWT_SECRET ?? '';
if (!/^[a-fA-F0-9]{64}$/.test(secret)) throw new Error('JWT_SECRET должен содержать 64 шестнадцатеричных символа.');
const app = createApp(openStore(process.env.DB_PATH || 'notes.sqlite'), Buffer.from(secret, 'hex'));
const port = Number(process.env.PORT || 3000);
app.listen(port, '127.0.0.1', () => console.log('Listening on 127.0.0.1:%d', port));
