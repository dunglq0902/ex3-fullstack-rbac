import { api, expired, refresh, signIn, signOut } from './api.js';
import { action, byId, date, dialog, field, heading, node, notice, pager, select, table, tag } from './ui.js';

const content = byId('content');
const views = [
  ['users', 'Người dùng', 'users.read', '◉'],
  ['roles', 'Vai trò', 'roles.read', '◇'],
  ['audit', 'Nhật ký', 'audit_logs.read', '≡'],
  ['profile', 'Hồ sơ của tôi', null, '○'],
];
const state = { me: null, view: '', users: { page: '1', limit: '10' }, roles: { page: '1', limit: '10' },
  audit: { page: '1', limit: '10' }, loading: 0 };
const can = permission => permission === null || state.me?.effectivePermissions.includes(permission);
const input = (name, attrs = {}) => node('input', { name, ...attrs });
const suffix = values => '?' + new URLSearchParams(Object.entries(values).filter(([, value]) => value)).toString();

function showLogin(message) {
  state.me = null;
  state.view = '';
  state.loading++;
  byId('login').hidden = false;
  byId('workspace').hidden = true;
  if (byId('dialog').open) byId('dialog').close();
  const error = byId('login-error');
  error.textContent = message || '';
  error.hidden = !message;
}

function nav() {
  byId('navigation').replaceChildren(...views.filter(([, , right]) => can(right)).map(([key, title, , symbol]) =>
    action(node('span', {}, node('span', { 'aria-hidden': 'true', class: 'nav-symbol' }, symbol), title), () => render(key), {
      'aria-current': state.view === key ? 'page' : null,
    })));
}

function identity() {
  const { fullName, email, roles } = state.me;
  byId('identity').replaceChildren(node('span', { class: 'avatar', 'aria-hidden': 'true' }, fullName.trim().slice(0, 1).toUpperCase()),
    node('span', {}, node('strong', {}, fullName), node('small', {}, email)),
    tag(roles[0]?.name || 'Thành viên', 'identity-role'));
}

async function openWorkspace() {
  state.me = (await api('/me')).data;
  byId('login').hidden = true;
  byId('workspace').hidden = false;
  identity();
  const target = views.find(([, , right]) => can(right));
  await render(target[0]);
}

const renderers = { users: usersView, roles: rolesView, audit: auditView, profile: profileView };

async function render(view = state.view, syncPermissions = false) {
  if (!state.me) return;
  const serial = ++state.loading;
  if (syncPermissions) {
    try {
      const data = (await api('/me')).data;
      if (serial !== state.loading) return;
      state.me = data;
      identity();
    } catch (error) {
      if (state.me) notice(error.message, true);
      return;
    }
  }
  const permitted = views.find(([key, , right]) => key === view && can(right));
  const next = permitted ? view : 'profile';
  state.view = next;
  nav();
  content.setAttribute('aria-busy', 'true');
  try {
    const panel = await renderers[next]();
    if (serial !== state.loading) return;
    content.replaceChildren(panel);
  } catch (error) {
    if (serial !== state.loading) return;
    if (error.status === 403 && !syncPermissions) {
      notice(error.message, true);
      return render(next, true);
    }
    content.replaceChildren(node('p', { role: 'alert', class: 'error' }, error.message),
      action('Thử lại', () => render(next)));
  } finally {
    if (serial === state.loading) content.removeAttribute('aria-busy');
  }
}

function filters(view, controls) {
  return node('form', {
    class: 'filters',
    onsubmit: event => {
      event.preventDefault();
      state[view] = { ...Object.fromEntries(new FormData(event.currentTarget)), page: '1' };
      void render(view);
    },
  }, controls, node('button', { type: 'submit' }, 'Áp dụng'),
  action('Đặt lại', () => { state[view] = { page: '1', limit: '10' }; void render(view); }, { class: 'quiet' }));
}

function page(view, meta) {
  return pager(meta, value => { state[view].page = String(value); void render(view); });
}

function refreshed(message) {
  notice(message);
  void render(state.view, true);
}

async function openRoles() {
  const choices = [];
  let page = 1;
  while (true) {
    const response = await api('/roles?sort=code&limit=100&page=' + page);
    choices.push(...response.data);
    if (!response.meta.hasMore) return choices;
    page++;
  }
}

function rolesBadges(roles = []) {
  return roles.length ? roles.map(role => tag(role.name, role.code === 'SUPER_ADMIN' ? 'violet' : '')) : '—';
}

async function usersView() {
  const [result, roleList] = await Promise.all([api('/users' + suffix(state.users)), can('roles.read') ? openRoles() : []]);
  const values = state.users;
  const bar = filters('users', [
    field('Tên hoặc email', input('q', { type: 'search', value: values.q || '', placeholder: 'Tìm người dùng…' })),
    field('Trạng thái', select('status', [['', 'Tất cả'], ['active', 'Hoạt động'], ['locked', 'Đã khóa']], values.status)),
    field('Vai trò', select('roleId', [['', 'Tất cả'], ...roleList.map(role => [role.id, role.name])], values.roleId)),
    field('Tạo từ', input('createdFrom', { type: 'date', value: values.createdFrom })),
    field('Tạo trước', input('createdTo', { type: 'date', value: values.createdTo })),
    field('Sắp xếp', select('sort', [['-createdAt', 'Mới nhất'], ['createdAt', 'Cũ nhất'], ['fullName', 'Tên A–Z'],
      ['-fullName', 'Tên Z–A'], ['email', 'Email A–Z'], ['-email', 'Email Z–A']], values.sort || '-createdAt')),
    field('Mỗi trang', select('limit', [['10', '10'], ['25', '25'], ['50', '50'], ['100', '100']], values.limit)),
  ]);
  const rows = result.data.map(user => {
    const own = user.id === state.me.id;
    const buttons = [action('Chi tiết', () => userDetails(user.id), { class: 'text-button' })];
    if (can('users.update')) buttons.push(action('Sửa', () => userForm(user), { class: 'text-button' }));
    if (can('user_roles.assign') || can('user_roles.revoke')) buttons.push(action('Vai trò', () => roleAssignment(user, roleList), { class: 'text-button' }));
    if (can('users.lock')) buttons.push(action(user.status === 'active' ? 'Khóa' : 'Mở khóa', () => confirmStatus(user),
      { class: 'text-button', disabled: own, title: own ? 'Không thể khóa tài khoản của mình' : null }));
    if (can('users.delete')) buttons.push(action('Xóa', () => confirmDelete(user.fullName, '/users/' + user.id),
      { class: 'text-button danger', disabled: own }));
    return [node('div', { class: 'person' }, node('strong', {}, user.fullName), node('small', {}, user.email)),
      node('div', { class: 'tags' }, rolesBadges(user.roles)), tag(user.status === 'active' ? 'Hoạt động' : 'Đã khóa',
        user.status === 'active' ? 'green' : 'amber'), date(user.createdAt), node('div', { class: 'actions' }, buttons)];
  });
  return node('section', {}, heading('Người dùng', 'Quản lý tài khoản, trạng thái và vai trò.',
    can('users.create') ? action('+ Thêm người dùng', () => userForm(), { class: 'primary' }) : null),
  node('div', { class: 'panel' }, bar, table(['Người dùng', 'Vai trò', 'Trạng thái', 'Ngày tạo', 'Thao tác'], rows), page('users', result.meta)));
}

function userForm(user) {
  const controls = [
    field('Họ và tên', input('fullName', { required: true, minlength: 2, maxlength: 100, value: user?.fullName || '' })),
    field('Email', input('email', { type: 'email', required: true, value: user?.email || '' })),
    field('Số điện thoại', input('phone', { type: 'tel', maxlength: 20, value: user?.phone || '' })),
  ];
  if (!user) controls.push(field('Mật khẩu', input('password', { type: 'password', required: true, minlength: 12,
    maxlength: 128, autocomplete: 'new-password', placeholder: 'Tối thiểu 12 ký tự' })));
  dialog(user ? 'Sửa người dùng' : 'Thêm người dùng', controls, async data => {
    const values = Object.fromEntries(data);
    values.phone ||= null;
    await api(user ? '/users/' + user.id : '/users', user ? 'PATCH' : 'POST', values);
    refreshed(user ? 'Đã cập nhật người dùng.' : 'Đã tạo người dùng.');
  }, user ? 'Lưu' : 'Tạo người dùng');
}

async function userDetails(id) {
  try {
    const { data } = await api('/users/' + id);
    dialog(data.fullName, [node('dl', { class: 'details' }, node('dt', {}, 'Email'), node('dd', {}, data.email),
      node('dt', {}, 'Số điện thoại'), node('dd', {}, data.phone || '—'),
      node('dt', {}, 'Vai trò'), node('dd', { class: 'tags' }, rolesBadges(data.roles)),
      node('dt', {}, 'Quyền hiệu lực'), node('dd', { class: 'tags' }, data.effectivePermissions.length ?
        data.effectivePermissions.map(code => tag(code)) : 'Chưa có quyền quản trị'))], async () => {}, 'Đóng');
  } catch (error) {
    notice(error.message, true);
  }
}

function confirmDelete(label, path) {
  dialog('Xác nhận xóa', [node('p', {}, 'Bạn muốn xóa “' + label + '”?')], async () => {
    await api(path, 'DELETE');
    refreshed('Đã xóa.');
  }, 'Xóa');
}

function confirmStatus(user) {
  const status = user.status === 'active' ? 'locked' : 'active';
  const label = status === 'locked' ? 'Khóa tài khoản' : 'Mở khóa tài khoản';
  dialog(label, [node('p', {}, label + ' của ' + user.fullName + '?')], async () => {
    await api('/users/' + user.id + '/status', 'PATCH', { status });
    refreshed('Đã cập nhật trạng thái.');
  });
}

async function roleAssignment(user, roles) {
  try {
    const original = new Set(user.roles.map(role => role.id));
    const allowed = new Set(state.me.effectivePermissions);
    const choices = [];
    // Read one role at a time to avoid bursts across the entire catalog.
    for (const role of roles) {
      const { data } = await api('/roles/' + role.id + '/permissions');
      const overreach = data.some(code => !allowed.has(code));
      const assigned = original.has(role.id);
      const disabled = overreach || (assigned ? user.id === state.me.id || !can('user_roles.revoke') : !can('user_roles.assign'));
      choices.push(node('label', { class: 'checkbox' },
        input('role', { type: 'checkbox', value: role.id, checked: assigned, disabled }),
        node('span', {}, role.name, overreach ? node('small', {}, 'Vượt phạm vi quyền của bạn') : null)));
    }
    dialog('Vai trò của ' + user.fullName, choices, async data => {
      const selected = new Set(data.getAll('role'));
      for (const label of choices) {
        const control = label.querySelector('input');
        if (control.disabled || selected.has(control.value) === original.has(control.value)) continue;
        await api('/users/' + user.id + '/roles/' + control.value, selected.has(control.value) ? 'PUT' : 'DELETE');
        if (selected.has(control.value)) original.add(control.value);
        else original.delete(control.value);
      }
      refreshed('Đã cập nhật vai trò.');
    });
  } catch (error) {
    notice(error.message, true);
  }
}

async function rolesView() {
  const values = state.roles;
  const result = await api('/roles' + suffix(values));
  const bar = filters('roles', [field('Tên hoặc mã', input('q', { type: 'search', value: values.q || '' })),
    field('Sắp xếp', select('sort', [['name', 'Tên A–Z'], ['-name', 'Tên Z–A'], ['code', 'Mã A–Z']], values.sort || 'name'))]);
  const rows = result.data.map(role => [
    node('div', { class: 'person' }, node('strong', {}, role.name), node('small', {}, role.code)),
    tag(role.isSystem ? 'Hệ thống' : 'Tùy chỉnh', role.isSystem ? 'violet' : ''),
    String(role.permissionCount), String(role.userCount),
    node('div', { class: 'actions' },
      can('role_permissions.read') ? action('Quyền', () => roleRights(role), { class: 'text-button' }) : null,
      can('role_users.read') ? action('Người dùng', () => roleUsers(role), { class: 'text-button' }) : null,
      can('roles.update') ? action('Sửa', () => roleForm(role), { class: 'text-button' }) : null,
      can('roles.delete') && !role.isSystem ? action('Xóa', () => confirmDelete(role.name, '/roles/' + role.id),
        { class: 'text-button danger' }) : null),
  ]);
  return node('section', {}, heading('Vai trò', 'Quản lý các nhóm quyền của cổng IAM.',
    can('roles.create') ? action('+ Tạo vai trò', () => roleForm(), { class: 'primary' }) : null),
  node('div', { class: 'panel' }, bar, table(['Vai trò', 'Loại', 'Số quyền', 'Người dùng', 'Thao tác'], rows), page('roles', result.meta)));
}

function roleForm(role) {
  const controls = [
    role ? null : field('Mã vai trò', input('code', { required: true, minlength: 3, maxlength: 50, pattern: '[A-Za-z][A-Za-z0-9_]+', placeholder: 'VD: EDITOR' })),
    field('Tên vai trò', input('name', { required: true, maxlength: 100, value: role?.name || '' })),
    field('Mô tả', node('textarea', { name: 'description', maxlength: 500 }, role?.description || '')),
  ];
  dialog(role ? 'Sửa vai trò' : 'Tạo vai trò', controls, async data => {
    const body = Object.fromEntries(data);
    body.description ||= null;
    await api(role ? '/roles/' + role.id : '/roles', role ? 'PATCH' : 'POST', body);
    refreshed(role ? 'Đã cập nhật vai trò.' : 'Đã tạo vai trò.');
  });
}

async function roleRights(role) {
  try {
    const [current, catalog] = await Promise.all([api('/roles/' + role.id + '/permissions'), api('/permissions')]);
    const editable = can('role_permissions.update') && !role.isSystem &&
      current.data.every(code => state.me.effectivePermissions.includes(code));
    const groups = new Map();
    for (const code of catalog.data) {
      const group = code.split('.')[0];
      if (!groups.has(group)) groups.set(group, []);
      groups.get(group).push(code);
    }
    const controls = [...groups].map(([group, codes]) => node('fieldset', {},
      node('legend', {}, group), codes.map(code => node('label', { class: 'checkbox' },
        input('permission', { type: 'checkbox', value: code, checked: current.data.includes(code),
          disabled: !editable || !state.me.effectivePermissions.includes(code) }), code))));
    dialog('Quyền của ' + role.name, controls, async data => {
      if (!editable) return;
      await api('/roles/' + role.id + '/permissions', 'PUT', { permissionCodes: data.getAll('permission') });
      refreshed('Đã cập nhật tập quyền.');
    }, editable ? 'Lưu tập quyền' : 'Đóng');
  } catch (error) {
    notice(error.message, true);
  }
}

async function roleUsers(role, index = 1) {
  try {
    const { data, meta } = await api('/roles/' + role.id + '/users?limit=10&page=' + index);
    dialog('Người dùng có vai trò ' + role.name,
      [table(['Họ tên', 'Email'], data.map(user => [user.fullName, user.email])), pager(meta, index => roleUsers(role, index))],
      async () => {}, 'Đóng');
  } catch (error) {
    notice(error.message, true);
  }
}

async function auditView() {
  const values = state.audit;
  const result = await api('/audit-logs' + suffix(values));
  const bar = filters('audit', [field('ID người thực hiện', input('actorId', { value: values.actorId || '' })),
    field('Hành động', input('action', { value: values.action || '', placeholder: 'VD: user.create' })),
    field('Từ ngày', input('from', { type: 'date', value: values.from })),
    field('Trước ngày', input('to', { type: 'date', value: values.to }))]);
  const rows = result.data.map(log => [date(log.occurredAt), tag(log.action), log.actorId || '—',
    log.targetType + (log.targetId ? ' / ' + log.targetId : ''), tag(log.outcome, log.outcome === 'success' ? 'green' : 'amber')]);
  return node('section', {}, heading('Nhật ký kiểm toán', 'Theo dõi các thao tác và lần đăng nhập.'),
    node('div', { class: 'panel' }, bar, table(['Thời gian', 'Hành động', 'Người thực hiện', 'Đối tượng', 'Kết quả'], rows), page('audit', result.meta)));
}

function profileView() {
  const me = state.me;
  return node('section', {}, heading('Hồ sơ của tôi', 'Xem và cập nhật thông tin cá nhân.',
    action('Sửa hồ sơ', () => dialog('Sửa hồ sơ', [
      field('Họ và tên', input('fullName', { required: true, minlength: 2, value: me.fullName })),
      field('Số điện thoại', input('phone', { type: 'tel', value: me.phone || '' })),
    ], async data => {
      await api('/me', 'PATCH', { fullName: data.get('fullName'), phone: data.get('phone') || null });
      refreshed('Đã cập nhật hồ sơ.');
    }), { class: 'primary' })),
  node('div', { class: 'panel profile' }, node('dl', { class: 'details' },
    node('dt', {}, 'Họ và tên'), node('dd', {}, me.fullName),
    node('dt', {}, 'Email'), node('dd', {}, me.email),
    node('dt', {}, 'Số điện thoại'), node('dd', {}, me.phone || '—'),
    node('dt', {}, 'Vai trò'), node('dd', { class: 'tags' }, rolesBadges(me.roles)),
    node('dt', {}, 'Quyền hiệu lực'), node('dd', { class: 'tags' }, me.effectivePermissions.length ?
      me.effectivePermissions.map(code => tag(code)) : 'Chưa có quyền quản trị')),
  action('Đổi mật khẩu', passwordDialog)));
}

function passwordDialog() {
  dialog('Đổi mật khẩu', [
    field('Mật khẩu hiện tại', input('currentPassword', { type: 'password', autocomplete: 'current-password', required: true })),
    field('Mật khẩu mới', input('newPassword', { type: 'password', autocomplete: 'new-password', required: true, minlength: 12 })),
  ], async data => {
    await api('/me/password-changes', 'POST', Object.fromEntries(data));
    await signOut();
    showLogin();
    notice('Đã đổi mật khẩu. Hãy đăng nhập lại.');
  });
}

expired(() => showLogin('Phiên đã hết hạn. Vui lòng đăng nhập lại.'));
byId('login-form').addEventListener('submit', async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector('button');
  button.disabled = true;
  byId('login-error').hidden = true;
  try {
    await signIn(Object.fromEntries(new FormData(form)));
    form.reset();
    await openWorkspace();
  } catch (error) {
    showLogin(error.message);
  } finally {
    button.disabled = false;
  }
});
byId('logout').addEventListener('click', async () => {
  try { await signOut(); showLogin(); }
  catch (error) { notice(error.message, true); }
});
if (await refresh()) await openWorkspace().catch(error => showLogin(error.message));
