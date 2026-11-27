import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Check, CheckCircle2, Copy, Mail, ShieldAlert, Trash2, Upload } from 'lucide-react';
import { apiRequest, formatTimestamp, type ApiError } from '../lib/api';
import { processLocalImageFile } from '../lib/avatarUpload';
import { useAuth } from '../context/AuthContext';
import { UserAvatar } from './LoomaBrand';
import { WorkspaceShell, type NavItem } from './WorkspaceShell';
import { SecurityCenterSections, type SecuritySectionId } from './SecurityCenterSections';
import {
  PasswordInput,
  PasswordRequirements,
  evaluateClientPassword,
  MIN_PASSWORD_LENGTH,
} from './PasswordInput';

const DEFAULT_AVATAR = '/src/assets/images/looma_default_avatar_1795771958267.jpg';

const ACCOUNT_NAV: NavItem[] = [
  { id: 'personal', label: 'Personal Information', group: 'Identity' },
  { id: 'profile', label: 'Profile & Username', group: 'Identity' },
  { id: 'emails', label: 'Email Addresses', group: 'Identity' },
  { id: 'password', label: 'Password', group: 'Identity' },
  { id: 'security', label: 'Security Overview', group: 'Security' },
  { id: 'mfa', label: 'Two-Step Verification', group: 'Security' },
  { id: 'passkeys', label: 'Passkeys', group: 'Security' },
  { id: 'recovery-methods', label: 'Recovery Methods', group: 'Security' },
  { id: 'sessions', label: 'Your Devices & Sessions', group: 'Security' },
  { id: 'applications', label: 'Connected Applications', group: 'Access & Data' },
  { id: 'privacy', label: 'Privacy & Data', group: 'Access & Data' },
  { id: 'activity', label: 'Account Activity', group: 'Access & Data' },
  { id: 'delete', label: 'Account Deletion', group: 'Access & Data' },
];

interface AccountCenterProps {
  navigate: (path: string) => void;
}

export const AccountCenter: React.FC<AccountCenterProps> = ({ navigate }) => {
  const { user, refreshSession } = useAuth();
  const [activeSection, setActiveSection] = useState<string>('personal');
  const [copiedUid, setCopiedUid] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const avatarFileInputRef = useRef<HTMLInputElement | null>(null);

  const [overviewMetrics, setOverviewMetrics] = useState<{
    totalEmails: number;
    verifiedEmails: number;
    activeSessions: number;
    connectedApps: number;
    passkeyCount: number;
    mfaEnabled: boolean;
    remainingRecoveryCodes: number;
    recoveryMethodCount: number;
    unacknowledgedAlerts: number;
    passwordChangedAt: string | null;
  } | null>(null);

  // Personal form
  const [firstName, setFirstName] = useState(user?.firstName || '');
  const [lastName, setLastName] = useState(user?.lastName || '');
  const [dob, setDob] = useState(user?.dateOfBirth || '');
  const [accountType, setAccountType] = useState<'personal' | 'business'>(
    user?.accountType || 'personal'
  );
  const [businessName, setBusinessName] = useState(user?.businessName || '');

  // Profile form
  const [displayName, setDisplayName] = useState(user?.displayName || '');
  const [username, setUsername] = useState(user?.username || '');
  const [bio, setBio] = useState(user?.bio || '');
  const [avatarUrl, setAvatarUrl] = useState(user?.avatarUrl || '');
  const [usernameHistory, setUsernameHistory] = useState<
    Array<{ id: string; username: string; is_current: boolean; created_at: string; released_at: string | null }>
  >([]);

  // Emails
  const [emails, setEmails] = useState<
    Array<{ id: string; email: string; is_primary: boolean; is_verified: boolean; verified_at: string | null; created_at: string }>
  >([]);
  const [newEmail, setNewEmail] = useState('');
  const [devTokens, setDevTokens] = useState<Record<string, string>>({});

  // Password
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [revokeOtherSessions, setRevokeOtherSessions] = useState(true);

  const loadOverview = useCallback(async () => {
    try {
      const res = await apiRequest<{ metrics: typeof overviewMetrics }>('/api/v1/account/overview');
      setOverviewMetrics(res.metrics);
    } catch {
      // ignore
    }
  }, []);

  const loadEmails = useCallback(async () => {
    try {
      const res = await apiRequest<{ emails: typeof emails }>('/api/v1/account/emails');
      setEmails(res.emails);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }, []);

  const loadUsernames = useCallback(async () => {
    try {
      const res = await apiRequest<{ usernames: typeof usernameHistory }>('/api/v1/account/usernames');
      setUsernameHistory(res.usernames);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  useEffect(() => {
    if (!user) return;
    setFirstName(user.firstName);
    setLastName(user.lastName);
    setDob(user.dateOfBirth || '');
    setAccountType(user.accountType);
    setBusinessName(user.businessName || '');
    setDisplayName(user.displayName);
    setUsername(user.username);
    setBio(user.bio || '');
    setAvatarUrl(user.avatarUrl || '');
  }, [user]);

  useEffect(() => {
    setError(null);
    setNotice(null);
    if (activeSection === 'emails') loadEmails();
    if (activeSection === 'profile') loadUsernames();
  }, [activeSection, loadEmails, loadUsernames]);

  async function savePersonalInfo(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiRequest('/api/v1/account/personal', {
        method: 'PATCH',
        body: {
          firstName,
          lastName,
          dateOfBirth: dob || null,
          accountType,
          businessName: accountType === 'business' ? businessName : null,
        },
      });
      await refreshSession();
      setNotice('Personal information updated.');
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function saveProfile(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiRequest('/api/v1/account/profile', {
        method: 'PATCH',
        body: {
          displayName,
          username,
          bio,
          avatarUrl: avatarUrl.trim() || null,
        },
      });
      await Promise.all([refreshSession(), loadUsernames()]);
      setNotice('Profile and username settings saved.');
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function addEmail(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ id: string; devVerificationToken?: string }>(
        '/api/v1/account/emails',
        { method: 'POST', body: { email: newEmail } }
      );
      setNewEmail('');
      if (res.devVerificationToken) {
        setDevTokens((prev) => ({ ...prev, [res.id]: res.devVerificationToken! }));
      }
      setNotice('Email address added. A verification link has been issued.');
      await Promise.all([loadEmails(), loadOverview()]);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function resendEmailVerification(id: string) {
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ devVerificationToken?: string }>(
        `/api/v1/account/emails/${id}/resend`,
        { method: 'POST' }
      );
      if (res.devVerificationToken) {
        setDevTokens((prev) => ({ ...prev, [id]: res.devVerificationToken! }));
      }
      setNotice('Verification email resent.');
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function verifyEmailDirectly(token: string) {
    setBusy(true);
    setError(null);
    try {
      await apiRequest('/api/v1/auth/verify-email', { method: 'POST', body: { token } });
      setNotice('Email address verified.');
      await Promise.all([loadEmails(), loadOverview(), refreshSession()]);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function makeEmailPrimary(id: string) {
    setBusy(true);
    setError(null);
    try {
      await apiRequest(`/api/v1/account/emails/${id}/primary`, { method: 'POST' });
      setNotice('Primary email updated.');
      await Promise.all([loadEmails(), refreshSession()]);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function removeEmail(id: string) {
    setBusy(true);
    setError(null);
    try {
      await apiRequest(`/api/v1/account/emails/${id}`, { method: 'DELETE' });
      setNotice('Secondary email removed.');
      await Promise.all([loadEmails(), loadOverview()]);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function updatePassword(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    const pwCheck = evaluateClientPassword(newPassword);
    if (!pwCheck.valid) {
      setError(pwCheck.errorMessage || 'Password must be at least 8 characters.');
      return;
    }
    setBusy(true);
    try {
      await apiRequest('/api/v1/account/password', {
        method: 'POST',
        body: { currentPassword, newPassword, revokeOtherSessions },
      });
      setCurrentPassword('');
      setNewPassword('');
      setNotice('Password updated with Argon2id hashing.');
      await loadOverview();
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  const copyLoomaUid = async () => {
    if (!user) return;
    try {
      await navigator.clipboard.writeText(user.loomaUid);
      setCopiedUid(true);
      setTimeout(() => setCopiedUid(false), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  const activeNavMeta = ACCOUNT_NAV.find((n) => n.id === activeSection) || ACCOUNT_NAV[0];
  const isSecuritySub = [
    'security',
    'mfa',
    'passkeys',
    'recovery-methods',
    'sessions',
    'applications',
    'privacy',
    'activity',
    'delete',
  ].includes(activeSection);

  if (!user) return null;

  return (
    <WorkspaceShell
      workspace="account"
      sectionTitle={activeNavMeta.label}
      navItems={ACCOUNT_NAV}
      activeNav={activeSection}
      onSelectNav={setActiveSection}
      navigate={navigate}
    >
      {isSecuritySub ? (
        <SecurityCenterSections
          section={activeSection as SecuritySectionId}
          overviewMetrics={overviewMetrics}
          onRefreshOverview={loadOverview}
          onSelectSection={setActiveSection}
          navigate={navigate}
        />
      ) : (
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

          {activeSection === 'personal' && (
            <>
              <div>
                <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">Personal Information</h1>
                <p className="text-sm text-slate-600 mt-1">
                  Core identity attributes and permanent Looma UID shared across Looma ecosystem applications.
                </p>
              </div>

              {/* Permanent Identity Metadata Strip */}
              <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6 grid grid-cols-1 md:grid-cols-3 gap-4 sm:gap-6">
                <div className="min-w-0">
                  <p className="text-xs text-slate-500">Permanent Looma UID</p>
                  <div className="mt-1 flex items-center gap-2 min-w-0">
                    <code className="text-sm font-mono font-medium text-[#0F172A] break-all">
                      {user.loomaUid}
                    </code>
                    <button
                      type="button"
                      aria-label="Copy Looma UID"
                      onClick={copyLoomaUid}
                      className="p-2 -m-1 text-slate-500 hover:text-[#0F172A] rounded shrink-0 cursor-pointer"
                    >
                      {copiedUid ? <Check className="w-3.5 h-3.5 text-emerald-700" /> : <Copy className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>
                <div className="min-w-0">
                  <p className="text-xs text-slate-500">Account Status &amp; Role</p>
                  <p className="text-sm font-medium text-[#0F172A] mt-1">
                    <span className="text-emerald-700 capitalize">{user.status}</span> ·{' '}
                    <span className="font-mono text-xs">{user.role}</span>
                  </p>
                </div>
                <div className="min-w-0">
                  <p className="text-xs text-slate-500">Timestamps</p>
                  <p className="text-xs text-slate-700 mt-1 tabular-nums leading-relaxed">
                    Created {formatTimestamp(user.createdAt)} · Last sign-in {formatTimestamp(user.lastAuthAt)}
                  </p>
                </div>
              </div>

              <form onSubmit={savePersonalInfo} className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6 space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label htmlFor="pi-first" className="block text-xs font-medium text-slate-700 mb-1.5">
                      First name
                    </label>
                    <input
                      id="pi-first"
                      type="text"
                      required
                      value={firstName}
                      onChange={(e) => setFirstName(e.target.value)}
                      className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                    />
                  </div>
                  <div>
                    <label htmlFor="pi-last" className="block text-xs font-medium text-slate-700 mb-1.5">
                      Last name
                    </label>
                    <input
                      id="pi-last"
                      type="text"
                      required
                      value={lastName}
                      onChange={(e) => setLastName(e.target.value)}
                      className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label htmlFor="pi-dob" className="block text-xs font-medium text-slate-700 mb-1.5">
                      Date of birth
                    </label>
                    <input
                      id="pi-dob"
                      type="date"
                      value={dob}
                      onChange={(e) => setDob(e.target.value)}
                      className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                    />
                  </div>
                  <div>
                    <label htmlFor="pi-type" className="block text-xs font-medium text-slate-700 mb-1.5">
                      Identity classification
                    </label>
                    <select
                      id="pi-type"
                      value={accountType}
                      onChange={(e) => setAccountType(e.target.value as 'personal' | 'business')}
                      className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg bg-white"
                    >
                      <option value="personal">Personal Identity</option>
                      <option value="business">Business Identity</option>
                    </select>
                  </div>
                </div>

                {accountType === 'business' && (
                  <div>
                    <label htmlFor="pi-biz" className="block text-xs font-medium text-slate-700 mb-1.5">
                      Business / Organization Name (shared with Looma Ads &amp; Commerce)
                    </label>
                    <input
                      id="pi-biz"
                      type="text"
                      value={businessName}
                      onChange={(e) => setBusinessName(e.target.value)}
                      placeholder="Your organization name"
                      className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg"
                    />
                  </div>
                )}

                <div className="pt-2">
                  <button
                    type="submit"
                    disabled={busy}
                    className="px-4 py-2.5 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
                  >
                    {busy ? 'Saving...' : 'Save Personal Information'}
                  </button>
                </div>
              </form>
            </>
          )}

          {activeSection === 'profile' && (
            <>
              <div>
                <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">Profile &amp; Username</h1>
                <p className="text-sm text-slate-600 mt-1">
                  Manage your public Looma handle, display name, bio, and profile photograph.
                </p>
              </div>

              <form onSubmit={saveProfile} className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6 space-y-5">
                <div className="flex flex-col sm:flex-row sm:items-center gap-4 sm:gap-5">
                  <UserAvatar
                    name={displayName || user.displayName}
                    avatarUrl={avatarUrl || null}
                    size="lg"
                  />
                  <div className="flex-1 min-w-0 space-y-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        ref={avatarFileInputRef}
                        type="file"
                        accept="image/png,image/jpeg,image/webp,image/gif"
                        aria-label="Upload local profile image"
                        className="sr-only"
                        onChange={async (e) => {
                          const file = e.target.files?.[0];
                          e.target.value = '';
                          if (!file) return;
                          setError(null);
                          try {
                            const encoded = await processLocalImageFile(file);
                            setAvatarUrl(encoded);
                            setNotice('Photo ready. Click Save Profile to apply it across all Looma apps.');
                          } catch (err) {
                            setError(err instanceof Error ? err.message : 'Unable to process image.');
                          }
                        }}
                      />
                      <button
                        type="button"
                        onClick={() => avatarFileInputRef.current?.click()}
                        className="min-h-[40px] px-3.5 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                      >
                        <Upload className="w-3.5 h-3.5" />
                        <span>Upload Photo</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setAvatarUrl(DEFAULT_AVATAR)}
                        className="min-h-[40px] px-3 py-2 text-xs font-medium text-slate-700 border border-slate-300 hover:bg-slate-50 rounded-lg whitespace-nowrap cursor-pointer"
                      >
                        Use Studio Portrait
                      </button>
                      {avatarUrl && (
                        <button
                          type="button"
                          onClick={() => setAvatarUrl('')}
                          className="min-h-[40px] px-3 py-2 text-xs font-medium text-red-700 border border-red-200 hover:bg-red-50 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          <span>Remove</span>
                        </button>
                      )}
                    </div>
                    <div>
                      <label htmlFor="prof-avatar" className="block text-[11px] font-medium text-slate-500 mb-1">
                        Or paste an HTTPS image URL (PNG, JPEG, WebP, or GIF — used across every Looma app)
                      </label>
                      <input
                        id="prof-avatar"
                        type="text"
                        value={avatarUrl.startsWith('data:image/') ? '' : avatarUrl}
                        onChange={(e) => setAvatarUrl(e.target.value)}
                        placeholder={
                          avatarUrl.startsWith('data:image/')
                            ? 'Local image uploaded (click Save Profile to persist)'
                            : 'https://example.com/photo.jpg'
                        }
                        className="w-full px-3.5 py-2 text-xs border border-slate-300 rounded-lg"
                      />
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label htmlFor="prof-display" className="block text-xs font-medium text-slate-700 mb-1.5">
                      Display name
                    </label>
                    <input
                      id="prof-display"
                      type="text"
                      required
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg"
                    />
                  </div>
                  <div>
                    <label htmlFor="prof-username" className="block text-xs font-medium text-slate-700 mb-1.5">
                      Username
                    </label>
                    <input
                      id="prof-username"
                      type="text"
                      required
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      className="w-full px-3.5 py-2.5 text-sm font-mono border border-slate-300 rounded-lg"
                    />
                  </div>
                </div>

                <div>
                  <label htmlFor="prof-bio" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Bio
                  </label>
                  <textarea
                    id="prof-bio"
                    rows={3}
                    value={bio}
                    onChange={(e) => setBio(e.target.value)}
                    placeholder="Short bio visible across connected Looma profiles"
                    className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg"
                  />
                </div>

                <button
                  type="submit"
                  disabled={busy}
                  className="px-4 py-2.5 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
                >
                  {busy ? 'Saving...' : 'Save Profile'}
                </button>
              </form>

              {usernameHistory.length > 0 && (
                <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6">
                  <h2 className="text-sm font-semibold text-[#0F172A] mb-3">Username History</h2>
                  <div className="divide-y divide-slate-200 text-sm">
                    {usernameHistory.map((h) => (
                      <div key={h.id} className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                        <span className="font-mono text-[#0F172A] break-all">@{h.username}</span>
                        <span className="text-xs text-slate-500 tabular-nums">
                          {h.is_current ? 'Current' : `Released ${formatTimestamp(h.released_at)}`} · Claimed {formatTimestamp(h.created_at)}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}

          {activeSection === 'emails' && (
            <>
              <div>
                <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">Email Addresses</h1>
                <p className="text-sm text-slate-600 mt-1">
                  Manage verified email addresses used for sign-in, security alerts, and OpenID Connect claims.
                </p>
              </div>

              <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
                {emails.map((em) => (
                  <div key={em.id} className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 sm:gap-4">
                    <div className="min-w-0">
                      <p className="text-sm font-medium text-[#0F172A] font-mono break-all">{em.email}</p>
                      <p className="text-xs text-slate-500 mt-0.5">
                        {em.is_primary ? 'Primary' : 'Secondary'} ·{' '}
                        <span className={em.is_verified ? 'text-emerald-700 font-medium' : 'text-amber-700 font-medium'}>
                          {em.is_verified ? 'Verified' : 'Unverified'}
                        </span>
                        {em.verified_at ? ` · Verified ${formatTimestamp(em.verified_at)}` : ''}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {!em.is_verified && (
                        <>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => resendEmailVerification(em.id)}
                            className="px-3 py-1.5 text-xs font-medium text-[#0F172A] border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer"
                          >
                            Resend Verification
                          </button>
                          {devTokens[em.id] && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => verifyEmailDirectly(devTokens[em.id])}
                              className="px-3 py-1.5 text-xs font-medium text-white bg-emerald-700 hover:bg-emerald-800 rounded-lg cursor-pointer"
                            >
                              Verify Now (Dev SMTP)
                            </button>
                          )}
                        </>
                      )}
                      {em.is_verified && !em.is_primary && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => makeEmailPrimary(em.id)}
                          className="px-3 py-1.5 text-xs font-medium text-[#1D4ED8] border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer"
                        >
                          Make Primary
                        </button>
                      )}
                      {!em.is_primary && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => removeEmail(em.id)}
                          className="px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 rounded-lg cursor-pointer"
                        >
                          Remove
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              <form onSubmit={addEmail} className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6 flex flex-col sm:flex-row gap-3 sm:items-end">
                <div className="flex-1 min-w-0">
                  <label htmlFor="add-email" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Add another email address
                  </label>
                  <input
                    id="add-email"
                    type="email"
                    required
                    value={newEmail}
                    onChange={(e) => setNewEmail(e.target.value)}
                    placeholder="work@company.com"
                    className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg"
                  />
                </div>
                <button
                  type="submit"
                  disabled={busy}
                  className="px-4 py-2.5 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg inline-flex items-center justify-center gap-2 whitespace-nowrap cursor-pointer"
                >
                  <Mail className="w-4 h-4" />
                  <span>Add Email</span>
                </button>
              </form>
            </>
          )}

          {activeSection === 'password' && (
            <>
              <div>
                <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">Password</h1>
                <p className="text-sm text-slate-600 mt-1">
                  All credentials are hashed independently using Argon2id with unique per-user salts.
                </p>
              </div>

              <form onSubmit={updatePassword} className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6 space-y-4 max-w-xl">
                <div>
                  <label htmlFor="pw-current" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Current password
                  </label>
                  <PasswordInput
                    id="pw-current"
                    required
                    minLength={MIN_PASSWORD_LENGTH}
                    autoComplete="current-password"
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                  />
                </div>

                <div>
                  <label htmlFor="pw-new" className="block text-xs font-medium text-slate-700 mb-1.5">
                    New password
                  </label>
                  <PasswordInput
                    id="pw-new"
                    required
                    minLength={MIN_PASSWORD_LENGTH}
                    autoComplete="new-password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="Minimum 8 characters with mixed case, number, symbol"
                    className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                  />
                  <PasswordRequirements password={newPassword} />
                </div>

                <label className="flex items-center gap-2.5 text-sm text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={revokeOtherSessions}
                    onChange={(e) => setRevokeOtherSessions(e.target.checked)}
                    className="rounded border-slate-300 text-[#1D4ED8] focus:ring-[#1D4ED8]"
                  />
                  <span>Sign out all other active devices when changing password</span>
                </label>

                <button
                  type="submit"
                  disabled={busy}
                  className="px-4 py-2.5 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
                >
                  {busy ? 'Updating...' : 'Update Password'}
                </button>
              </form>
            </>
          )}
        </div>
      )}
    </WorkspaceShell>
  );
};
