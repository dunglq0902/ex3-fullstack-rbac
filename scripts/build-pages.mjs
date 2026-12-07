import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const api = new URL(process.argv[2]);
if (api.protocol !== 'https:' || api.pathname !== '/api/v1' || api.search || api.hash || api.username || api.password) {
  throw new Error('Pass the HTTPS backend URL ending in /api/v1.');
}
const output = resolve(process.argv[3] || 'test-results/pages');
mkdirSync(output, { recursive: true });
const fallback = 'https://dunglq0902.github.io/ex3-fullstack-rbac/';
for (const name of ['api.js', 'app.js', 'ui.js', 'styles.css']) {
  writeFileSync(resolve(output, name), readFileSync(resolve('public', name)));
}
const headers = `<meta name="iam-api" content="${api.href}">
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; connect-src 'self' ${api.origin}; object-src 'none'; base-uri 'none'; form-action 'none'">`;
const html = readFileSync('public/index.html', 'utf8')
  .replace('<script type="module" src="./app.js"></script>', headers + '\n  <script type="module" src="./pages.js"></script>')
  .replace('id="login-form" method="post"', 'id="login-form" method="post" hidden')
  .replace('</form>', `</form>\n      <p id="https-required" hidden>Đăng nhập cần kết nối HTTPS. <a href="${fallback}">Mở IAM Portal trên GitHub Pages qua HTTPS</a>.</p>`);
writeFileSync(resolve(output, 'index.html'), html);
writeFileSync(resolve(output, 'pages.js'), `if (location.protocol === 'https:') {
  await import('./app.js');
  document.getElementById('login-form').hidden = false;
} else {
  document.getElementById('https-required').hidden = false;
}
`);
writeFileSync(resolve(output, '.nojekyll'), '');
