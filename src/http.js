export class ApiError extends Error {
  constructor(status, code, message = code, headers = {}) {
    super(message);
    Object.assign(this, { status, code, headers });
  }
}

export function reject(status, code, message, headers) {
  throw new ApiError(status, code, message, headers);
}

export function json(data, status = 200, headers) {
  return Response.json({ data }, { status, headers });
}

export function empty(status = 204, headers) {
  return new Response(null, { status, headers });
}

export function errorResponse(error, requestId) {
  const { status, code, message, headers } = error instanceof ApiError
    ? error
    : new ApiError(500, 'INTERNAL_ERROR', 'Có lỗi khi xử lý yêu cầu.');
  if (status >= 500) console.error(requestId, error);
  const response = Response.json({ error: { code, message, details: [], requestId } }, { status, headers });
  if (status === 401) response.headers.set('WWW-Authenticate', 'Bearer realm="iam"');
  return response;
}

export async function readBody(request, required, optional = []) {
  if (!/^application\/json(?:\s*;|$)/i.test(request.headers.get('Content-Type') || '')) {
    reject(415, 'UNSUPPORTED_MEDIA_TYPE', 'Yêu cầu nội dung JSON.');
  }
  const reader = request.body?.getReader();
  if (!reader) reject(400, 'MALFORMED_JSON', 'Nội dung JSON trống.');
  let bytes = 0;
  let text = '';
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let body;
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      bytes += chunk.value.length;
      if (bytes > 16384) {
        await reader.cancel();
        reject(413, 'PAYLOAD_TOO_LARGE', 'Nội dung vượt quá 16 KiB.');
      }
      text += decoder.decode(chunk.value, { stream: true });
    }
    body = JSON.parse(text + decoder.decode());
  } catch (error) {
    if (error instanceof ApiError) throw error;
    reject(400, 'MALFORMED_JSON', 'Nội dung JSON không hợp lệ.');
  }
  if (!body || Array.isArray(body) || typeof body !== 'object') reject(400, 'INVALID_INPUT', 'Cần một đối tượng JSON.');
  if (Object.keys(body).some(key => !required.includes(key) && !optional.includes(key))) {
    reject(400, 'FIELD_NOT_ALLOWED', 'Có trường không được phép.');
  }
  if (required.some(key => !Object.hasOwn(body, key))) reject(400, 'INVALID_INPUT', 'Thiếu trường bắt buộc.');
  return body;
}

export function string(value, label, max, min = 1) {
  const trimmed = typeof value === 'string' && value.trim();
  if (typeof trimmed !== 'string' || trimmed.length < min || trimmed.length > max) {
    reject(400, 'INVALID_INPUT', label + ' không hợp lệ.');
  }
  return trimmed;
}

export function email(value) {
  const normalized = string(value, 'Email', 254).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized)) reject(400, 'INVALID_INPUT', 'Email không hợp lệ.');
  return normalized;
}

export function password(value) {
  if (typeof value !== 'string' || value.length < 12 || value.length > 128 ||
      !/[A-Z]/.test(value) || !/[a-z]/.test(value) || !/\d/.test(value) || !/[^\p{L}\p{N}\s]/u.test(value)) {
    reject(400, 'WEAK_PASSWORD', 'Mật khẩu cần 12–128 ký tự, gồm chữ hoa, chữ thường, số và ký tự đặc biệt.');
  }
  return value;
}

export function uuid(value) {
  if (typeof value !== 'string' || !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(value)) reject(400, 'INVALID_ID', 'ID không hợp lệ.');
  return value.toLowerCase();
}

export function query(url, keys) {
  const values = Object.create(null);
  for (const [key, value] of url.searchParams) {
    if (!keys.includes(key) || Object.hasOwn(values, key) || !value || value.length > 254) {
      reject(400, 'INVALID_QUERY_PARAMETER', 'Tham số truy vấn không hợp lệ.');
    }
    values[key] = value;
  }
  return values;
}

export function pageOptions(values, fallback = 25) {
  const page = values.page === undefined ? 1 : Number(values.page);
  const limit = values.limit === undefined ? fallback : Number(values.limit);
  if ((values.page !== undefined && !/^\d+$/.test(values.page)) ||
      (values.limit !== undefined && !/^\d+$/.test(values.limit)) ||
      !Number.isSafeInteger(page) || page < 1 || page > 1000000 || !Number.isInteger(limit) || limit < 1 || limit > 100) {
    reject(400, 'INVALID_QUERY_PARAMETER', 'page hoặc limit không hợp lệ.');
  }
  return { page, limit, offset: (page - 1) * limit };
}

export function dateFilter(value) {
  const timestamp = Date.parse(value);
  if (!/^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2}))?$/.test(value) ||
      !Number.isFinite(timestamp)) reject(400, 'INVALID_QUERY_PARAMETER', 'Ngày không đúng ISO 8601.');
  return new Date(timestamp).toISOString();
}
