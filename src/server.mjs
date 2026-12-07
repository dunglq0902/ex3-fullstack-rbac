import { createReadStream, mkdirSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { dirname, extname, resolve, sep } from 'node:path';
import { Readable } from 'node:stream';
import { DatabaseSync } from 'node:sqlite';
import { Iam } from './worker-core.js';

const database = resolve(process.env.DATABASE_PATH || './.wrangler/node/iam.sqlite');
mkdirSync(dirname(database), { recursive: true });
const db = new DatabaseSync(database);
db.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;');
const storage = {
  sql: {
    exec(statement, ...values) {
      if (statement.includes('CREATE TABLE IF NOT EXISTS')) {
        db.exec(statement);
        return null;
      }
      const prepared = db.prepare(statement);
      if (prepared.columns().length) return { toArray: () => prepared.all(...values) };
      return { rowsWritten: Number(prepared.run(...values).changes) };
    },
  },
  transactionSync(work) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = work();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  },
};
const iam = new Iam(storage, process.env);
await iam.ready;
const root = resolve('./public');
const mime = new Map([['.html', 'text/html'], ['.css', 'text/css'], ['.js', 'text/javascript']]);
function staticAsset(path, response) {
  const file = resolve(root, '.' + (path === '/' ? '/index.html' : path));
  if (!file.startsWith(root + sep) || !mime.has(extname(file)) || !statSync(file, { throwIfNoEntry: false })?.isFile()) {
    response.writeHead(404).end();
    return;
  }
  response.writeHead(200, {
    'Content-Type': mime.get(extname(file)) + '; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'",
  });
  createReadStream(file).pipe(response);
}

const port = Number(process.env.PORT || 8794);
const publicOrigin = process.env.PUBLIC_ORIGIN;
const host = process.env.BIND_HOST || '127.0.0.1';
createServer(async (incoming, outgoing) => {
  try {
    const origin = publicOrigin || 'http://' + incoming.headers.host;
    const url = new URL(incoming.url, origin);
    if (url.origin !== new URL(origin).origin) {
      outgoing.writeHead(400).end();
      return;
    }
    if (!url.pathname.startsWith('/api/')) {
      staticAsset(url.pathname, outgoing);
      return;
    }
    const headers = new Headers(incoming.headers);
    headers.set('CF-Connecting-IP', incoming.socket.remoteAddress || 'local');
    const init = { method: incoming.method, headers };
    if (!['GET', 'HEAD'].includes(incoming.method)) {
      init.body = Readable.toWeb(incoming);
      init.duplex = 'half';
    }
    const result = await iam.fetch(new Request(url, init));
    outgoing.writeHead(result.status, Object.fromEntries(result.headers));
    if (result.body) Readable.fromWeb(result.body).pipe(outgoing);
    else outgoing.end();
  } catch (error) {
    console.error(error);
    if (outgoing.headersSent) outgoing.destroy();
    else outgoing.writeHead(500).end();
  }
}).listen(port, host, () => console.log('IAM Portal at ' + (publicOrigin || 'http://' + host + ':' + port)));
