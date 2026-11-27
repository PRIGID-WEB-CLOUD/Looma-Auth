import React, { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, KeyRound, Search, ShieldAlert, ShieldCheck } from 'lucide-react';
import { apiRequest, formatEventLabel, formatTimestamp, type ApiError } from '../lib/api';
import { APP_ROLES, formatRoleLabel, getRoleAccessSummary, type AppRole } from '../lib/roles';
import { UserAvatar } from './LoomaBrand';
import { WorkspaceShell, type NavItem } from './WorkspaceShell';

const ADMIN_NAV: NavItem[] = [
  { id: 'overview', label: 'Platform Overview', group: 'Governance' },
  { id: 'users', label: 'Accounts Directory', group: 'Governance' },
  { id: 'events', label: 'Security Events', group: 'Security Operations' },
  { id: 'clients', label: 'Registered Applications', group: 'Ecosystem & OAuth' },
  { id: 'grants', label: 'Access Grants', group: 'Ecosystem & OAuth' },
  { id: 'policies', label: 'Policies & Signing Keys', group: 'System Configuration' },
  { id: 'audit', label: 'Immutable Audit Logs', group: 'Compliance' },
  { id: 'migration', label: 'Legacy Account Migration', group: 'Compliance' },
];

interface AdminConsoleProps {
  navigate: (path: string) => void;
}

export const AdminConsole: React.FC<AdminConsoleProps> = ({ navigate }) => {
  const [activeTab, setActiveTab] = useState<string>('overview');
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [overview, setOverview] = useState<{
    metrics: Record<string, number>;
    auditChain: { valid: boolean; totalRecords: number; brokenAtId: string | null };
  } | null>(null);

  const [userSearch, setUserSearch] = useState('');
  const [userStatusFilter, setUserStatusFilter] = useState('');
  const [userRoleFilter, setUserRoleFilter] = useState('');
  const [roleEditValue, setRoleEditValue] = useState<AppRole>('user');
  const [users, setUsers] = useState<
    Array<{
      id: string;
      looma_uid: string;
      display_name: string;
      avatar_url: string | null;
      primary_email: string;
      current_username: string;
      status: string;
      role: AppRole;
      active_sessions: number;
      mfa_count: number;
      legacy_firebase_uid: string | null;
      last_auth_at: string | null;
      created_at: string;
    }>
  >([]);
  const [selectedUserDetail, setSelectedUserDetail] = useState<Record<string, unknown> | null>(null);

  const [events, setEvents] = useState<
    Array<{
      id: string;
      event_type: string;
      severity: string;
      ip_address: string;
      is_suspicious: boolean;
      display_name: string | null;
      looma_uid: string | null;
      client_name: string | null;
      created_at: string;
    }>
  >([]);
  const [onlySuspicious, setOnlySuspicious] = useState(false);

  const [clients, setClients] = useState<
    Array<{
      id: string;
      client_id: string;
      name: string;
      client_type: string;
      approval_status: string;
      active_grants: number;
      owner_name: string | null;
      created_at: string;
    }>
  >([]);

  const [grants, setGrants] = useState<
    Array<{
      id: string;
      looma_uid: string;
      display_name: string;
      client_name: string;
      client_id: string;
      scopes: string[];
      revoked_at: string | null;
      last_used_at: string;
    }>
  >([]);

  const [policies, setPolicies] = useState({
    max_login_attempts: 5,
    lockout_minutes: 15,
    min_password_length: 8,
    access_token_ttl_sec: 900,
    refresh_token_ttl_sec: 2592000,
    session_ttl_hours: 168,
    require_email_verification: false,
    mfa_enforcement: 'optional' as 'optional' | 'admins_only' | 'all_users',
  });
  const [signingKeys, setSigningKeys] = useState<
    Array<{ kid: string; algorithm: string; status: string; created_at: string; rotated_at: string | null }>
  >([]);

  const [auditLogs, setAuditLogs] = useState<
    Array<{
      id: string;
      actor_name: string | null;
      actor_role: string;
      action: string;
      target_type: string;
      target_id: string;
      reason: string;
      ip_address: string;
      record_hash: string;
      created_at: string;
    }>
  >([]);
  const [auditChain, setAuditChain] = useState<{ valid: boolean; totalRecords: number }>({
    valid: true,
    totalRecords: 0,
  });

  // Legacy Firebase migration form
  const [migUid, setMigUid] = useState('');
  const [migEmail, setMigEmail] = useState('');
  const [migFirst, setMigFirst] = useState('');
  const [migLast, setMigLast] = useState('');
  const [migUsername, setMigUsername] = useState('');

  const loadOverview = useCallback(async () => {
    try {
      const res = await apiRequest<NonNullable<typeof overview>>('/api/v1/admin/overview');
      setOverview(res);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }, []);

  const loadUsers = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (userSearch.trim()) params.set('q', userSearch.trim());
      if (userStatusFilter) params.set('status', userStatusFilter);
      if (userRoleFilter) params.set('role', userRoleFilter);
      const res = await apiRequest<{ users: typeof users }>(`/api/v1/admin/users?${params.toString()}`);
      setUsers(res.users);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }, [userSearch, userStatusFilter, userRoleFilter]);

  const loadEvents = useCallback(async () => {
    try {
      const res = await apiRequest<{ events: typeof events }>(
        `/api/v1/admin/security-events?suspicious=${onlySuspicious}`
      );
      setEvents(res.events);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }, [onlySuspicious]);

  const loadClients = useCallback(async () => {
    try {
      const res = await apiRequest<{ clients: typeof clients }>('/api/v1/admin/clients');
      setClients(res.clients);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }, []);

  const loadGrants = useCallback(async () => {
    try {
      const res = await apiRequest<{ grants: typeof grants }>('/api/v1/admin/grants');
      setGrants(res.grants);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }, []);

  const loadPoliciesAndKeys = useCallback(async () => {
    try {
      const [polRes, keyRes] = await Promise.all([
        apiRequest<{ effective: typeof policies }>('/api/v1/admin/policies'),
        apiRequest<{ keys: typeof signingKeys }>('/api/v1/admin/signing-keys'),
      ]);
      setPolicies(polRes.effective);
      setSigningKeys(keyRes.keys);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }, []);

  const loadAuditLogs = useCallback(async () => {
    try {
      const res = await apiRequest<{ logs: typeof auditLogs; chain: typeof auditChain }>(
        '/api/v1/admin/audit-logs'
      );
      setAuditLogs(res.logs);
      setAuditChain(res.chain);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }, []);

  useEffect(() => {
    setError(null);
    setNotice(null);
    if (activeTab === 'overview') {
      loadOverview();
      loadEvents();
      loadClients();
    }
    if (activeTab === 'users') loadUsers();
    if (activeTab === 'events') loadEvents();
    if (activeTab === 'clients') loadClients();
    if (activeTab === 'grants') loadGrants();
    if (activeTab === 'policies') loadPoliciesAndKeys();
    if (activeTab === 'audit') loadAuditLogs();
  }, [
    activeTab,
    loadOverview,
    loadUsers,
    loadEvents,
    loadClients,
    loadGrants,
    loadPoliciesAndKeys,
    loadAuditLogs,
  ]);

  async function inspectUser(id: string) {
    try {
      const res = await apiRequest<Record<string, unknown>>(`/api/v1/admin/users/${id}`);
      setSelectedUserDetail(res);
      const inspectedRole = (res.user as { role?: AppRole } | undefined)?.role;
      if (inspectedRole) setRoleEditValue(inspectedRole);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }

  async function updateUserRole(id: string, role: AppRole) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiRequest(`/api/v1/admin/users/${id}/role`, {
        method: 'PATCH',
        body: { role, reason: `Role assigned to ${role} via Administration Console` },
      });
      setNotice(`Account role updated to ${formatRoleLabel(role)}.`);
      await Promise.all([loadUsers(), loadOverview()]);
      if ((selectedUserDetail?.user as { id?: string } | undefined)?.id === id) {
        await inspectUser(id);
      }
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function suspendUser(id: string) {
    setBusy(true);
    setError(null);
    try {
      await apiRequest(`/api/v1/admin/users/${id}/suspend`, {
        method: 'POST',
        body: { reason: 'Suspended via Administration Console' },
      });
      setNotice('Account suspended and all sessions/tokens revoked.');
      await Promise.all([loadUsers(), loadOverview()]);
      if ((selectedUserDetail?.user as { id?: string } | undefined)?.id === id) {
        await inspectUser(id);
      }
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function restoreUser(id: string) {
    setBusy(true);
    setError(null);
    try {
      await apiRequest(`/api/v1/admin/users/${id}/restore`, {
        method: 'POST',
        body: { reason: 'Restored via Administration Console' },
      });
      setNotice('Account restored to active status.');
      await Promise.all([loadUsers(), loadOverview()]);
      if ((selectedUserDetail?.user as { id?: string } | undefined)?.id === id) {
        await inspectUser(id);
      }
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function revokeUserSessions(id: string) {
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ revokedCount: number }>(
        `/api/v1/admin/users/${id}/revoke-sessions`,
        { method: 'POST', body: { reason: 'Administrative session revocation' } }
      );
      setNotice(`Revoked ${res.revokedCount} active session(s).`);
      await loadUsers();
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function updateClientStatus(
    id: string,
    status: 'approved' | 'suspended' | 'revoked'
  ) {
    setBusy(true);
    setError(null);
    try {
      await apiRequest(`/api/v1/admin/clients/${id}/status`, {
        method: 'POST',
        body: { status, reason: `Status set to ${status} by administrator` },
      });
      setNotice(`Application status updated to ${status}.`);
      await Promise.all([loadClients(), loadOverview()]);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function revokeGrant(id: string) {
    setBusy(true);
    setError(null);
    try {
      await apiRequest(`/api/v1/admin/grants/${id}`, { method: 'DELETE' });
      setNotice('Application grant and associated tokens revoked.');
      await loadGrants();
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function savePolicies(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ effective: typeof policies }>('/api/v1/admin/policies', {
        method: 'PATCH',
        body: policies,
      });
      setPolicies(res.effective);
      setNotice('Global identity policies updated and recorded in immutable audit log.');
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function rotateSigningKeys() {
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ newKid: string }>('/api/v1/admin/signing-keys/rotate', {
        method: 'POST',
      });
      setNotice(`Rotated RS256 signing key. Active KID is now ${res.newKid}. Prior key retained in JWKS for seamless transition.`);
      await loadPoliciesAndKeys();
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function importLegacyUser(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{
        imported: Array<{ loomaUid: string; email: string }>;
        skipped: Array<{ legacyUid: string; reason: string }>;
      }>('/api/v1/admin/migration/import', {
        method: 'POST',
        body: {
          records: [
            {
              legacyUid: migUid,
              email: migEmail,
              firstName: migFirst,
              lastName: migLast,
              username: migUsername,
              emailVerified: true,
            },
          ],
        },
      });
      if (res.imported.length > 0) {
        setNotice(
          `Imported legacy account with permanent Looma UID ${res.imported[0].loomaUid}. Migration activation link issued via SMTP.`
        );
        setMigUid('');
        setMigEmail('');
        setMigFirst('');
        setMigLast('');
        setMigUsername('');
      } else if (res.skipped.length > 0) {
        setError(`Skipped: ${res.skipped[0].reason}`);
      }
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  const activeMeta = ADMIN_NAV.find((n) => n.id === activeTab) || ADMIN_NAV[0];

  return (
    <WorkspaceShell
      workspace="admin"
      sectionTitle={activeMeta.label}
      navItems={ADMIN_NAV}
      activeNav={activeTab}
      onSelectNav={setActiveTab}
      navigate={navigate}
      primaryAction={
        <button
          type="button"
          onClick={() => setActiveTab('audit')}
          className="px-3.5 py-2 text-xs font-medium text-[#0F172A] bg-white border border-slate-300 hover:bg-slate-50 rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
        >
          Audit Log
        </button>
      }
    >
      <div className="space-y-6">
        {error && (
          <div role="alert" className="p-3.5 rounded-lg bg-red-50 border border-red-200 text-sm text-red-800 flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-red-700" />
            <span>{error}</span>
          </div>
        )}
        {notice && (
          <div role="status" className="p-3.5 rounded-lg bg-emerald-50 border border-emerald-200 text-sm text-emerald-900 flex items-start gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-700" />
            <span>{notice}</span>
          </div>
        )}

        {activeTab === 'overview' && (
          <>
            <div>
              <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                Looma Auth Administration Console
              </h1>
              <p className="text-sm text-slate-600 mt-1">
                Role-based identity governance, security event investigation, application approvals, and cryptographic audit integrity.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="bg-white border border-slate-200 rounded-xl p-5">
                <p className="text-xs text-slate-500">Total Accounts</p>
                <p className="text-2xl font-semibold text-[#0F172A] mt-1 tabular-nums">
                  {overview?.metrics.totalUsers ?? 0}
                </p>
                <p className="text-xs text-slate-500 mt-1 tabular-nums">
                  {overview?.metrics.activeUsers ?? 0} active · {overview?.metrics.suspendedUsers ?? 0} suspended
                </p>
              </div>
              <div className="bg-white border border-slate-200 rounded-xl p-5">
                <p className="text-xs text-slate-500">Active Sessions</p>
                <p className="text-2xl font-semibold text-[#0F172A] mt-1 tabular-nums">
                  {overview?.metrics.activeSessions ?? 0}
                </p>
                <p className="text-xs text-slate-500 mt-1">Valid browser &amp; device sessions</p>
              </div>
              <div className="bg-white border border-slate-200 rounded-xl p-5">
                <p className="text-xs text-slate-500">Registered OAuth Clients</p>
                <p className="text-2xl font-semibold text-[#0F172A] mt-1 tabular-nums">
                  {overview?.metrics.totalClients ?? 0}
                </p>
                <p className="text-xs text-amber-700 mt-1 tabular-nums">
                  {overview?.metrics.pendingClientReviews ?? 0} pending security review
                </p>
              </div>
              <div className="bg-white border border-slate-200 rounded-xl p-5">
                <p className="text-xs text-slate-500">Audit Chain Integrity</p>
                <p className={`text-lg font-semibold mt-1 ${overview?.auditChain.valid ? 'text-emerald-700' : 'text-red-700'}`}>
                  {overview?.auditChain.valid ? 'Verified Intact' : 'Integrity Warning'}
                </p>
                <p className="text-xs text-slate-500 mt-1 tabular-nums">
                  {overview?.auditChain.totalRecords ?? 0} hash-chained records
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-2">
                  <div>
                    <h2 className="text-sm font-semibold text-[#0F172A]">Registered OAuth Applications</h2>
                    <p className="text-xs text-slate-500 mt-0.5">First-party Looma apps and third-party SSO clients</p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setActiveTab('clients')}
                    className="text-xs font-medium text-[#1D4ED8] hover:underline whitespace-nowrap cursor-pointer"
                  >
                    Manage all
                  </button>
                </div>
                <div className="divide-y divide-slate-200">
                  {clients.slice(0, 5).map((c) => (
                    <div key={c.id} className="px-5 py-3 flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-[#0F172A] truncate">{c.name}</p>
                        <p className="text-xs font-mono text-slate-500 truncate">{c.client_id}</p>
                      </div>
                      <span
                        className={`text-xs font-medium whitespace-nowrap ${
                          c.approval_status === 'approved'
                            ? 'text-emerald-700'
                            : c.approval_status === 'pending_review'
                            ? 'text-amber-700'
                            : 'text-red-700'
                        }`}
                      >
                        {c.approval_status.replace('_', ' ')}
                      </span>
                    </div>
                  ))}
                  {clients.length === 0 && (
                    <p className="px-5 py-6 text-sm text-slate-500">No applications registered yet.</p>
                  )}
                </div>
              </div>

              <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-2">
                  <div>
                    <h2 className="text-sm font-semibold text-[#0F172A]">Recent Security Activity</h2>
                    <p className="text-xs text-slate-500 mt-0.5">Latest authentication and governance telemetry</p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setActiveTab('events')}
                    className="text-xs font-medium text-[#1D4ED8] hover:underline whitespace-nowrap cursor-pointer"
                  >
                    Investigate
                  </button>
                </div>
                <div className="divide-y divide-slate-200">
                  {events.slice(0, 5).map((ev) => (
                    <div key={ev.id} className="px-4 sm:px-5 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-3">
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-[#0F172A] truncate">
                          {formatEventLabel(ev.event_type)}
                        </p>
                        <p className="text-xs text-slate-500 truncate">
                          {ev.display_name || ev.looma_uid || 'System'} · <span className="font-mono">{ev.ip_address}</span>
                        </p>
                      </div>
                      <span className="text-xs text-slate-500 tabular-nums whitespace-nowrap">
                        {formatTimestamp(ev.created_at)}
                      </span>
                    </div>
                  ))}
                  {events.length === 0 && (
                    <p className="px-5 py-6 text-sm text-slate-500">No security events recorded yet.</p>
                  )}
                </div>
              </div>
            </div>
          </>
        )}

        {activeTab === 'users' && (
          <>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">Accounts Directory</h1>
                <p className="text-sm text-slate-600 mt-1">
                  Search identities, review status, suspend or restore accounts, and revoke active sessions. Passwords and hashes are never accessible.
                </p>
              </div>
              <div className="grid grid-cols-1 sm:flex sm:flex-wrap items-stretch sm:items-center gap-2 w-full sm:w-auto">
                <div className="relative">
                  <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="search"
                    aria-label="Search accounts"
                    value={userSearch}
                    onChange={(e) => setUserSearch(e.target.value)}
                    placeholder="Search UID, email, username..."
                    className="pl-9 pr-3 py-2 text-xs border border-slate-300 rounded-lg bg-white w-full sm:w-56"
                  />
                </div>
                <select
                  aria-label="Filter account status"
                  value={userStatusFilter}
                  onChange={(e) => setUserStatusFilter(e.target.value)}
                  className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white w-full sm:w-auto"
                >
                  <option value="">All Statuses</option>
                  <option value="active">Active</option>
                  <option value="suspended">Suspended</option>
                  <option value="migration_pending">Migration Pending</option>
                </select>
                <select
                  aria-label="Filter account role"
                  value={userRoleFilter}
                  onChange={(e) => setUserRoleFilter(e.target.value)}
                  className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white w-full sm:w-auto"
                >
                  <option value="">All Roles</option>
                  <option value="user">User</option>
                  <option value="developer">Developer</option>
                  <option value="admin">Administrator</option>
                  <option value="super_admin">Super Administrator</option>
                </select>
                <button
                  type="button"
                  onClick={loadUsers}
                  className="px-3 py-2 text-xs font-medium text-white bg-[#0F172A] rounded-lg whitespace-nowrap cursor-pointer"
                >
                  Filter
                </button>
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-xl overflow-x-auto">
              <table className="w-full min-w-[680px] text-left border-collapse text-sm">
                <thead className="bg-[#F4F6F8] border-b border-slate-200 text-xs text-slate-600">
                  <tr>
                    <th className="py-3 px-4 font-medium">Identity</th>
                    <th className="py-3 px-4 font-medium">Looma UID</th>
                    <th className="py-3 px-4 font-medium">Status &amp; Role</th>
                    <th className="py-3 px-4 font-medium">Sessions / MFA</th>
                    <th className="py-3 px-4 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {users.map((u) => (
                    <tr key={u.id} className="hover:bg-slate-50/70">
                      <td className="py-3 px-4">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <UserAvatar name={u.display_name} avatarUrl={u.avatar_url} size="sm" />
                          <div className="min-w-0">
                            <p className="font-medium text-[#0F172A] truncate">{u.display_name}</p>
                            <p className="text-xs text-slate-500 font-mono truncate">
                              {u.primary_email} · @{u.current_username}
                            </p>
                          </div>
                        </div>
                      </td>
                      <td className="py-3 px-4 font-mono text-xs text-slate-700">{u.looma_uid}</td>
                      <td className="py-3 px-4 text-xs">
                        <span
                          className={`font-medium ${
                            u.status === 'active'
                              ? 'text-emerald-700'
                              : u.status === 'suspended'
                              ? 'text-red-700'
                              : 'text-amber-700'
                          }`}
                        >
                          {u.status}
                        </span>{' '}
                        · <span className="font-medium text-slate-700">{formatRoleLabel(u.role)}</span>
                      </td>
                      <td className="py-3 px-4 text-xs text-slate-600 tabular-nums">
                        {u.active_sessions} active · {u.mfa_count > 0 ? 'MFA On' : 'No MFA'}
                      </td>
                      <td className="py-3 px-4 text-right space-x-2 whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => inspectUser(u.id)}
                          className="text-xs font-medium text-[#1D4ED8] hover:underline cursor-pointer"
                        >
                          Inspect
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => revokeUserSessions(u.id)}
                          className="text-xs font-medium text-slate-700 hover:underline cursor-pointer"
                        >
                          Revoke Sessions
                        </button>
                        {u.status === 'suspended' ? (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => restoreUser(u.id)}
                            className="text-xs font-medium text-emerald-700 hover:underline cursor-pointer"
                          >
                            Restore
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => suspendUser(u.id)}
                            className="text-xs font-medium text-red-700 hover:underline cursor-pointer"
                          >
                            Suspend
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {selectedUserDetail && (() => {
              const inspectedUser = selectedUserDetail.user as
                | { id: string; display_name: string; looma_uid: string; role: AppRole }
                | undefined;
              return (
                <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6 space-y-4 min-w-0">
                  <div className="flex items-start justify-between gap-3">
                    <h2 className="text-sm font-semibold text-[#0F172A]">
                      Account Inspection (Credential Hashes Redacted by Architecture)
                    </h2>
                    <button
                      type="button"
                      onClick={() => setSelectedUserDetail(null)}
                      className="text-xs text-slate-500 hover:text-slate-900 shrink-0 cursor-pointer"
                    >
                      Close
                    </button>
                  </div>

                  {inspectedUser && (
                    <div className="p-4 rounded-lg bg-[#F4F6F8] border border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                      <div>
                        <p className="text-xs font-semibold text-[#0F172A]">Application Role Assignment</p>
                        <p className="text-xs text-slate-600 mt-0.5">
                          Current access: {getRoleAccessSummary(inspectedUser.role)}
                        </p>
                      </div>
                      <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 w-full sm:w-auto shrink-0">
                        <select
                          aria-label="Assign account role"
                          value={roleEditValue}
                          onChange={(e) => setRoleEditValue(e.target.value as AppRole)}
                          className="px-3 py-2 sm:py-1.5 text-xs border border-slate-300 rounded-lg bg-white"
                        >
                          {APP_ROLES.map((r) => (
                            <option key={r} value={r}>
                              {formatRoleLabel(r)} ({r})
                            </option>
                          ))}
                        </select>
                        <button
                          type="button"
                          disabled={busy || roleEditValue === inspectedUser.role}
                          onClick={() => updateUserRole(inspectedUser.id, roleEditValue)}
                          className="px-3.5 py-2 sm:py-1.5 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-45 rounded-lg whitespace-nowrap cursor-pointer"
                        >
                          Update Role
                        </button>
                      </div>
                    </div>
                  )}

                  <pre className="p-4 bg-[#F4F6F8] border border-slate-200 rounded-lg text-xs font-mono overflow-x-auto max-h-80">
                    {JSON.stringify(selectedUserDetail, null, 2)}
                  </pre>
                </div>
              );
            })()}
          </>
        )}

        {activeTab === 'events' && (
          <>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 sm:gap-4">
              <div>
                <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">Security Events</h1>
                <p className="text-sm text-slate-600 mt-1">
                  Investigate login failures, account lockouts, refresh token reuse alerts, and OAuth authorizations.
                </p>
              </div>
              <label className="flex items-center gap-2 text-xs font-medium text-slate-700 shrink-0 cursor-pointer">
                <input
                  type="checkbox"
                  checked={onlySuspicious}
                  onChange={(e) => setOnlySuspicious(e.target.checked)}
                />
                <span>Suspicious events only</span>
              </label>
            </div>

            <div className="bg-white border border-slate-200 rounded-xl overflow-x-auto">
              <table className="w-full min-w-[640px] text-left border-collapse text-sm">
                <thead className="bg-[#F4F6F8] border-b border-slate-200 text-xs text-slate-600">
                  <tr>
                    <th className="py-3 px-4 font-medium">Event</th>
                    <th className="py-3 px-4 font-medium">Severity</th>
                    <th className="py-3 px-4 font-medium">Account / Client</th>
                    <th className="py-3 px-4 font-medium">IP</th>
                    <th className="py-3 px-4 font-medium">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {events.map((ev) => (
                    <tr key={ev.id} className="hover:bg-slate-50/70">
                      <td className="py-3 px-4 font-medium text-[#0F172A]">
                        {formatEventLabel(ev.event_type)}
                      </td>
                      <td className="py-3 px-4 text-xs">
                        <span
                          className={
                            ev.severity === 'critical' || ev.severity === 'high'
                              ? 'text-red-700 font-medium'
                              : ev.severity === 'warning'
                              ? 'text-amber-700 font-medium'
                              : 'text-slate-600'
                          }
                        >
                          {ev.severity}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-xs text-slate-600">
                        {ev.display_name || 'Unauthenticated'}{' '}
                        {ev.client_name ? `· ${ev.client_name}` : ''}
                      </td>
                      <td className="py-3 px-4 font-mono text-xs text-slate-600">{ev.ip_address}</td>
                      <td className="py-3 px-4 text-xs text-slate-500 tabular-nums">
                        {formatTimestamp(ev.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        {activeTab === 'clients' && (
          <>
            <div>
              <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                Registered Applications &amp; Security Review Queue
              </h1>
              <p className="text-sm text-slate-600 mt-1">
                Approve third-party applications after security review or suspend compromised clients immediately.
              </p>
            </div>

            <div className="bg-white border border-slate-200 rounded-xl overflow-x-auto">
              <table className="w-full min-w-[680px] text-left border-collapse text-sm">
                <thead className="bg-[#F4F6F8] border-b border-slate-200 text-xs text-slate-600">
                  <tr>
                    <th className="py-3 px-4 font-medium">Application</th>
                    <th className="py-3 px-4 font-medium">Type</th>
                    <th className="py-3 px-4 font-medium">Approval Status</th>
                    <th className="py-3 px-4 font-medium">Grants</th>
                    <th className="py-3 px-4 font-medium text-right">Governance</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {clients.map((c) => (
                    <tr key={c.id} className="hover:bg-slate-50/70">
                      <td className="py-3 px-4">
                        <p className="font-medium text-[#0F172A]">{c.name}</p>
                        <p className="text-xs font-mono text-slate-500">{c.client_id}</p>
                      </td>
                      <td className="py-3 px-4 text-xs text-slate-600">
                        {c.client_type === 'first_party' ? 'First-Party' : `Third-Party (${c.owner_name || 'Dev'})`}
                      </td>
                      <td className="py-3 px-4 text-xs font-medium">
                        <span
                          className={
                            c.approval_status === 'approved'
                              ? 'text-emerald-700'
                              : c.approval_status === 'pending_review'
                              ? 'text-amber-700'
                              : 'text-red-700'
                          }
                        >
                          {c.approval_status}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-xs tabular-nums">{c.active_grants}</td>
                      <td className="py-3 px-4 text-right space-x-2 whitespace-nowrap">
                        {c.approval_status !== 'approved' && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => updateClientStatus(c.id, 'approved')}
                            className="text-xs font-medium text-emerald-700 hover:underline cursor-pointer"
                          >
                            Approve
                          </button>
                        )}
                        {c.approval_status !== 'suspended' && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => updateClientStatus(c.id, 'suspended')}
                            className="text-xs font-medium text-amber-700 hover:underline cursor-pointer"
                          >
                            Suspend
                          </button>
                        )}
                        {c.approval_status !== 'revoked' && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => updateClientStatus(c.id, 'revoked')}
                            className="text-xs font-medium text-red-700 hover:underline cursor-pointer"
                          >
                            Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        {activeTab === 'grants' && (
          <>
            <div>
              <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">Application Access Grants</h1>
              <p className="text-sm text-slate-600 mt-1">
                Review active OAuth 2.0 user-to-application consent grants and revoke access platform-wide.
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl overflow-x-auto">
              {grants.length === 0 ? (
                <div className="p-8 text-center text-sm text-slate-500">No application grants recorded yet.</div>
              ) : (
                <table className="w-full min-w-[640px] text-left border-collapse text-sm">
                  <thead className="bg-[#F4F6F8] border-b border-slate-200 text-xs text-slate-600">
                    <tr>
                      <th className="py-3 px-4 font-medium">User</th>
                      <th className="py-3 px-4 font-medium">Application</th>
                      <th className="py-3 px-4 font-medium">Scopes</th>
                      <th className="py-3 px-4 font-medium">Status</th>
                      <th className="py-3 px-4 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {grants.map((g) => (
                      <tr key={g.id}>
                        <td className="py-3 px-4">
                          <p className="font-medium text-[#0F172A]">{g.display_name}</p>
                          <p className="text-xs font-mono text-slate-500">{g.looma_uid}</p>
                        </td>
                        <td className="py-3 px-4 text-xs">
                          <p className="font-medium text-[#0F172A]">{g.client_name}</p>
                          <p className="font-mono text-slate-500">{g.client_id}</p>
                        </td>
                        <td className="py-3 px-4 font-mono text-xs text-slate-600">
                          {Array.isArray(g.scopes) ? g.scopes.join(', ') : ''}
                        </td>
                        <td className="py-3 px-4 text-xs">
                          {g.revoked_at ? (
                            <span className="text-red-700">Revoked</span>
                          ) : (
                            <span className="text-emerald-700">Active</span>
                          )}
                        </td>
                        <td className="py-3 px-4 text-right">
                          {!g.revoked_at && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => revokeGrant(g.id)}
                              className="text-xs font-medium text-red-700 hover:underline cursor-pointer"
                            >
                              Revoke
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </>
        )}

        {activeTab === 'policies' && (
          <div className="space-y-6">
            <div>
              <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                Identity Policies &amp; Cryptographic Signing Keys
              </h1>
              <p className="text-sm text-slate-600 mt-1">
                Configure authentication lockout thresholds, token TTLs, password strength, and rotate RS256 OIDC keys.
              </p>
            </div>

            <form onSubmit={savePolicies} className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
                <div>
                  <label htmlFor="pol-attempts" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Max Failed Login Attempts
                  </label>
                  <input
                    id="pol-attempts"
                    type="number"
                    min={3}
                    max={20}
                    value={policies.max_login_attempts}
                    onChange={(e) => setPolicies({ ...policies, max_login_attempts: Number(e.target.value) })}
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg"
                  />
                </div>
                <div>
                  <label htmlFor="pol-lockout" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Lockout Duration (minutes)
                  </label>
                  <input
                    id="pol-lockout"
                    type="number"
                    min={1}
                    max={1440}
                    value={policies.lockout_minutes}
                    onChange={(e) => setPolicies({ ...policies, lockout_minutes: Number(e.target.value) })}
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg"
                  />
                </div>
                <div>
                  <label htmlFor="pol-pwlen" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Min Password Length
                  </label>
                  <input
                    id="pol-pwlen"
                    type="number"
                    min={8}
                    max={64}
                    value={policies.min_password_length}
                    onChange={(e) => setPolicies({ ...policies, min_password_length: Number(e.target.value) })}
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg"
                  />
                </div>
                <div>
                  <label htmlFor="pol-attl" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Access Token TTL (seconds)
                  </label>
                  <input
                    id="pol-attl"
                    type="number"
                    min={60}
                    max={3600}
                    value={policies.access_token_ttl_sec}
                    onChange={(e) => setPolicies({ ...policies, access_token_ttl_sec: Number(e.target.value) })}
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg"
                  />
                </div>
                <div>
                  <label htmlFor="pol-rttl" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Refresh Token TTL (seconds)
                  </label>
                  <input
                    id="pol-rttl"
                    type="number"
                    min={3600}
                    max={7776000}
                    value={policies.refresh_token_ttl_sec}
                    onChange={(e) => setPolicies({ ...policies, refresh_token_ttl_sec: Number(e.target.value) })}
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg"
                  />
                </div>
                <div>
                  <label htmlFor="pol-mfa" className="block text-xs font-medium text-slate-700 mb-1.5">
                    MFA Enforcement Policy
                  </label>
                  <select
                    id="pol-mfa"
                    value={policies.mfa_enforcement}
                    onChange={(e) =>
                      setPolicies({
                        ...policies,
                        mfa_enforcement: e.target.value as 'optional' | 'admins_only' | 'all_users',
                      })
                    }
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
                  >
                    <option value="optional">Optional</option>
                    <option value="admins_only">Administrators Only</option>
                    <option value="all_users">All Users</option>
                  </select>
                </div>
              </div>

              <label className="flex items-center gap-2 text-sm text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={policies.require_email_verification}
                  onChange={(e) =>
                    setPolicies({ ...policies, require_email_verification: e.target.checked })
                  }
                />
                <span>Require verified primary email before OAuth SSO authorizations</span>
              </label>

              <button
                type="submit"
                disabled={busy}
                className="px-4 py-2 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
              >
                Save Identity Policies
              </button>
            </form>

            <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 sm:gap-4">
                <div>
                  <h2 className="text-base font-semibold text-[#0F172A]">OIDC RS256 Signing Keys (JWKS)</h2>
                  <p className="text-xs text-slate-600 mt-0.5">
                    Private keys are encrypted at rest with AES-256-GCM. Rotating promotes a new RSA-2048 key while retaining prior keys for zero-downtime token validation.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={rotateSigningKeys}
                  className="px-3.5 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 self-start sm:self-center cursor-pointer"
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  <span>Rotate RS256 Key</span>
                </button>
              </div>
              <div className="divide-y divide-slate-200 text-xs">
                {signingKeys.map((k) => (
                  <div key={k.kid} className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-3">
                    <span className="font-mono text-[#0F172A] break-all">{k.kid}</span>
                    <span className="text-slate-600 tabular-nums">
                      {k.algorithm} · <strong className={k.status === 'active' ? 'text-emerald-700' : 'text-slate-500'}>{k.status}</strong> · Created {formatTimestamp(k.created_at)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {activeTab === 'audit' && (
          <>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 sm:gap-4">
              <div>
                <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                  Immutable Administrative Audit Logs
                </h1>
                <p className="text-sm text-slate-600 mt-1">
                  Every administrative mutation is SHA-256 hash-chained to its predecessor for tamper-evident compliance.
                </p>
              </div>
              <div className="flex items-center gap-2 text-xs font-medium text-emerald-700 shrink-0">
                <ShieldCheck className="w-4 h-4 shrink-0" />
                <span>
                  {auditChain.valid
                    ? `Chain Verified (${auditChain.totalRecords} records)`
                    : 'Hash Chain Mismatch Detected'}
                </span>
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-xl overflow-x-auto">
              <table className="w-full min-w-[680px] text-left border-collapse text-sm">
                <thead className="bg-[#F4F6F8] border-b border-slate-200 text-xs text-slate-600">
                  <tr>
                    <th className="py-3 px-4 font-medium">Action</th>
                    <th className="py-3 px-4 font-medium">Actor</th>
                    <th className="py-3 px-4 font-medium">Target</th>
                    <th className="py-3 px-4 font-medium">Chain Hash</th>
                    <th className="py-3 px-4 font-medium">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {auditLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-50/70">
                      <td className="py-3 px-4">
                        <p className="font-mono text-xs font-medium text-[#0F172A]">{log.action}</p>
                        {log.reason && <p className="text-xs text-slate-500 mt-0.5">{log.reason}</p>}
                      </td>
                      <td className="py-3 px-4 text-xs text-slate-700">
                        {log.actor_name || 'System'} · <span className="font-mono">{log.actor_role}</span>
                      </td>
                      <td className="py-3 px-4 text-xs font-mono text-slate-600">
                        {log.target_type}:{log.target_id.slice(0, 14)}
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-slate-500">
                        {log.record_hash.slice(0, 16)}...
                      </td>
                      <td className="py-3 px-4 text-xs text-slate-500 tabular-nums">
                        {formatTimestamp(log.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        {activeTab === 'migration' && (
          <>
            <div>
              <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                Legacy Firebase Account Migration
              </h1>
              <p className="text-sm text-slate-600 mt-1">
                Import legacy Firebase Auth accounts non-destructively while preserving legacy UID references and issuing secure credential activation tokens.
              </p>
            </div>

            <form onSubmit={importLegacyUser} className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6 space-y-4 max-w-2xl">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label htmlFor="mig-uid" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Legacy Firebase UID
                  </label>
                  <input
                    id="mig-uid"
                    type="text"
                    required
                    value={migUid}
                    onChange={(e) => setMigUid(e.target.value)}
                    placeholder="fb_9xK2mLpQ8vR..."
                    className="w-full px-3.5 py-2 text-sm font-mono border border-slate-300 rounded-lg"
                  />
                </div>
                <div>
                  <label htmlFor="mig-email" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Verified Email
                  </label>
                  <input
                    id="mig-email"
                    type="email"
                    required
                    value={migEmail}
                    onChange={(e) => setMigEmail(e.target.value)}
                    placeholder="legacy.member@domain.com"
                    className="w-full px-3.5 py-2 text-sm border border-slate-300 rounded-lg"
                  />
                </div>
                <div>
                  <label htmlFor="mig-first" className="block text-xs font-medium text-slate-700 mb-1.5">
                    First Name
                  </label>
                  <input
                    id="mig-first"
                    type="text"
                    required
                    value={migFirst}
                    onChange={(e) => setMigFirst(e.target.value)}
                    className="w-full px-3.5 py-2 text-sm border border-slate-300 rounded-lg"
                  />
                </div>
                <div>
                  <label htmlFor="mig-last" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Last Name
                  </label>
                  <input
                    id="mig-last"
                    type="text"
                    required
                    value={migLast}
                    onChange={(e) => setMigLast(e.target.value)}
                    className="w-full px-3.5 py-2 text-sm border border-slate-300 rounded-lg"
                  />
                </div>
                <div className="sm:col-span-2">
                  <label htmlFor="mig-user" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Preferred Username
                  </label>
                  <input
                    id="mig-user"
                    type="text"
                    required
                    value={migUsername}
                    onChange={(e) => setMigUsername(e.target.value)}
                    placeholder="legacy.member"
                    className="w-full px-3.5 py-2 text-sm font-mono border border-slate-300 rounded-lg"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={busy}
                className="px-4 py-2.5 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
              >
                {busy ? 'Importing...' : 'Import Account & Issue Activation Token'}
              </button>
            </form>
          </>
        )}
      </div>
    </WorkspaceShell>
  );
};
