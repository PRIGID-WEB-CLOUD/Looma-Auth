export const APP_ROLES = ['user', 'developer', 'admin', 'super_admin'] as const;

export type AppRole = (typeof APP_ROLES)[number];

export const DEVELOPER_CONSOLE_CLIENT_ID = 'looma_developer_console';

export function isAdminRole(role: string | null | undefined): boolean {
  return role === 'admin' || role === 'super_admin';
}

export function canAccessUserApp(role: string | null | undefined): boolean {
  return role === 'user' || isAdminRole(role);
}

export function canAccessDeveloperApp(role: string | null | undefined): boolean {
  return role === 'developer' || isAdminRole(role);
}

export function canAccessAdminApp(role: string | null | undefined): boolean {
  return isAdminRole(role);
}

export function formatRoleLabel(role: string | null | undefined): string {
  switch (role) {
    case 'super_admin':
      return 'Super Administrator';
    case 'admin':
      return 'Administrator';
    case 'developer':
      return 'Developer';
    case 'user':
    default:
      return 'User';
  }
}

export function getRoleAccessSummary(role: string | null | undefined): string {
  if (isAdminRole(role)) return 'All Looma applications';
  if (role === 'developer') return 'Developer Platform only';
  return 'User Dashboard only';
}
