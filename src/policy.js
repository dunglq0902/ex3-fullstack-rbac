export const ADMIN = 'SUPER_ADMIN';
export const MANAGER = 'USER_MANAGER';
export const AUDITOR = 'AUDITOR';
export const MEMBER = 'MEMBER';

const view = [
  'users.read', 'user_roles.read', 'user_permissions.read', 'roles.read',
  'role_permissions.read', 'role_users.read', 'permissions.read',
];
const modifyUsers = ['users.create', 'users.update', 'users.lock', 'user_roles.assign', 'user_roles.revoke'];

export const permissions = [
  ...view, ...modifyUsers, 'users.delete', 'roles.create', 'roles.update',
  'roles.delete', 'role_permissions.update', 'audit_logs.read',
].sort();

export const systemRoles = [
  [ADMIN, 'Quản trị tối cao', permissions],
  [MANAGER, 'Quản lý người dùng', [...view, ...modifyUsers]],
  [AUDITOR, 'Kiểm toán viên', [...view, 'audit_logs.read']],
  [MEMBER, 'Thành viên', []],
];

export const seedAccounts = [
  [ADMIN, 'gv.admin@iam.example', 'Lưu Quốc Dũng · 20235302', 'ADMIN_PASSWORD'],
  [MANAGER, 'gv.manager@iam.example', 'Giảng viên · Quản lý', 'MANAGER_PASSWORD'],
  [AUDITOR, 'gv.auditor@iam.example', 'Giảng viên · Kiểm toán', 'AUDITOR_PASSWORD'],
  [MEMBER, 'gv.member@iam.example', 'Giảng viên · Thành viên', 'MEMBER_PASSWORD'],
];
