export const byId = id => document.getElementById(id);

export function node(name, attrs = {}, ...children) {
  const element = document.createElement(name);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === false || value == null) continue;
    if (key.startsWith('on')) element.addEventListener(key.slice(2), value);
    else if (value === true) element.setAttribute(key, '');
    else element.setAttribute(key, value);
  }
  for (const child of children.flat(Infinity)) if (child != null) element.append(child);
  return element;
}

export const action = (label, onclick, attrs = {}) => node('button', { type: 'button', onclick, ...attrs }, label);
export const tag = (label, style = '') => node('span', { class: 'tag ' + style }, label);
export const date = value => value ? new Intl.DateTimeFormat('vi-VN', { dateStyle: 'short', timeStyle: 'short' }).format(new Date(value)) : '—';
export const field = (label, input) => node('label', {}, label, input, node('span', { class: 'field-error', 'data-error': input.name }));

export function select(name, options, value = '') {
  const control = node('select', { name });
  options.forEach(([key, text]) => control.append(node('option', { value: key, selected: key === value }, text)));
  return control;
}

export function table(headings, rows) {
  if (!rows.length) return node('div', { class: 'empty' }, 'Không tìm thấy dữ liệu phù hợp.');
  return node('div', { class: 'table-scroll', tabindex: 0, 'aria-label': 'Bảng dữ liệu' },
    node('table', {}, node('thead', {}, node('tr', {}, headings.map(text => node('th', { scope: 'col' }, text)))),
      node('tbody', {}, rows.map(row => node('tr', {}, row.map(value => node('td', {}, value)))))));
}

export function pager(meta, changePage) {
  const label = meta.total ? ((meta.page - 1) * meta.limit + 1) + '–' + Math.min(meta.page * meta.limit, meta.total)
    + ' trên ' + meta.total + ' kết quả' : '0 kết quả';
  return node('div', { class: 'pager' }, node('span', { class: 'muted' }, label),
    node('div', {}, action('←', () => changePage(meta.page - 1), { disabled: meta.page <= 1, 'aria-label': 'Trang trước' }),
      action('→', () => changePage(meta.page + 1), { disabled: !meta.hasMore, 'aria-label': 'Trang sau' })));
}

let noticeTimer;
export function notice(message, bad = false) {
  const box = byId('notice');
  box.textContent = message;
  box.className = bad ? 'notice bad' : 'notice';
  box.hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { box.hidden = true; }, 5500);
}

export function dialog(title, controls, submit, saveLabel = 'Lưu') {
  const modal = byId('dialog');
  const error = node('p', { class: 'error', role: 'alert', hidden: true });
  const save = node('button', { type: 'submit', class: 'primary' }, saveLabel);
  const form = node('form', { class: 'dialog-form', novalidate: true },
    node('header', {}, node('h2', { id: 'dialog-title' }, title),
      action('×', () => modal.close(), { class: 'icon-button', 'aria-label': 'Đóng' })),
    node('div', { class: 'dialog-body' }, controls, error),
    node('footer', {}, action('Hủy', () => modal.close()), save));
  form.addEventListener('submit', async event => {
    event.preventDefault();
    error.hidden = true;
    form.querySelectorAll('[data-error]').forEach(element => { element.textContent = ''; });
    const invalid = [...form.elements].filter(control => control.validity && !control.validity.valid);
    if (invalid.length) {
      for (const control of invalid) {
        const hint = form.querySelector('[data-error="' + control.name + '"]');
        if (hint) hint.textContent = control.validity.valueMissing ? 'Vui lòng điền trường này.' : 'Giá trị chưa đúng định dạng.';
      }
      invalid[0].focus();
      return;
    }
    save.disabled = true;
    try {
      await submit(new FormData(form));
      modal.close();
    } catch (problem) {
      const field = { EMAIL_ALREADY_EXISTS: 'email', WEAK_PASSWORD: 'password', ROLE_CODE_EXISTS: 'code' }[problem.code];
      const hint = field && form.querySelector('[data-error="' + field + '"]');
      if (hint) hint.textContent = problem.message;
      else { error.textContent = problem.message; error.hidden = false; }
    } finally {
      save.disabled = false;
    }
  });
  modal.replaceChildren(form);
  if (!modal.open) modal.showModal();
}

export function heading(title, subtitle, button) {
  return node('div', { class: 'page-heading' }, node('div', {}, node('h1', {}, title), node('p', { class: 'muted' }, subtitle)), button);
}
