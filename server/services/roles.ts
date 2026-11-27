export const APP_ROLES = ['user', 'developer', 'admin', 'super_admin'] as const;

export type AppRole = (typeof APP_ROLES)[number];

export const DEVELOPER_CONSOLE_CLIENT_ID = 'looma_developer_console';

/**
 * Only administrators (admin / super_admin) can override access across all 3 applications.
 */
export function isAdminRole(role: string | null | undefined): boolean {
  return role === 'admin' || role === 'super_admin';
}

/**
 * Account Center (User App): requires the `user` role, or an administrator override.
 */
export function canAccessUserApp(role: string | null | undefined): boolean {
  return role === 'user' || isAdminRole(role);
}

/**
 * Developer Platform (Developer App): requires the `developer` role, or an administrator override.
 * Access also requires an explicit OAuth 2.0 + PKCE Bearer token obtained through the Consent Page.
 */
export function canAccessDeveloperApp(role: string | null | undefined): boolean {
  return role === 'developer' || isAdminRole(role);
}

/**
 * Administration Console (Admin App): strictly restricted to administrators only.
 */
export function canAccessAdminApp(role: string | null | undefined): boolean {
  return isAdminRole(role);
}

export function getRoleDisplayLabel(role: string | null | undefined): string {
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

export function getAllowedAppsForRole(role: AppRole): Array<'user' | 'developer' | 'admin'> {
  if (isAdminRole(role)) return ['user', 'developer', 'admin'];
  if (role === 'developer') return ['developer'];
  return ['user'];
}
