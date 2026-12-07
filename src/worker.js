import { DurableObject } from 'cloudflare:workers';
import { Iam as Core } from './worker-core.js';

export class Iam extends DurableObject {
  constructor(state, env) {
    super(state, env);
    this.core = new Core(state.storage, env);
    state.blockConcurrencyWhile(() => this.core.ready);
  }

  fetch(request) {
    return this.core.fetch(request);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(request);
    if (url.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) {
      return Response.redirect(url.href.replace(/^http:/, 'https:'), 308);
    }
    try {
      return await env.IAM.getByName('iam-primary').fetch(request);
    } catch (error) {
      console.error('IAM storage unavailable', error);
      const requestId = crypto.randomUUID();
      return Response.json({ error: { code: 'SERVICE_UNAVAILABLE', message: 'Dịch vụ tạm thời không khả dụng.',
        details: [], requestId } }, { status: 503, headers: { 'Cache-Control': 'no-store', 'X-Request-Id': requestId } });
    }
  },
};
