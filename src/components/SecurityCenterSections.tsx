import React, { useEffect, useState } from 'react';
import { startRegistration } from '@simplewebauthn/browser';
import {
  CheckCircle2,
  Download,
  KeyRound,
  Laptop,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { apiRequest, formatEventLabel, formatTimestamp, type ApiError } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { PasswordInput, MIN_PASSWORD_LENGTH } from './PasswordInput';

export type SecuritySectionId =
  | 'security'
  | 'mfa'
  | 'passkeys'
  | 'recovery-methods'
  | 'sessions'
  | 'applications'
  | 'privacy'
  | 'activity'
  | 'delete';

interface SecurityCenterSectionsProps {
  section: SecuritySectionId;
  overviewMetrics: {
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
  } | null;
  onRefreshOverview: () => Promise<void>;
  onSelectSection: (id: string) => void;
  navigate: (path: string) => void;
}

export const SecurityCenterSections: React.FC<SecurityCenterSectionsProps> = ({
  section,
  overviewMetrics,
  onRefreshOverview,
  onSelectSection,
  navigate,
}) => {
  const { user, refreshSession, signOut } = useAuth();
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // MFA state
  const [mfaMethods, setMfaMethods] = useState<
    Array<{ id: string; label: string; is_verified: boolean; created_at: string; last_used_at: string | null }>
  >([]);
  const [rcStats, setRcStats] = useState({ total: 0, remaining: 0 });
  const [pendingTotp, setPendingTotp] = useState<{
    methodId: string;
    secret: string;
    qrDataUrl: string;
  } | null>(null);
  const [totpConfirmCode, setTotpConfirmCode] = useState('');
  const [freshRecoveryCodes, setFreshRecoveryCodes] = useState<string[] | null>(null);
  const [mfaActionPassword, setMfaActionPassword] = useState('');

  // Passkeys state
  const [passkeys, setPasskeys] = useState<
    Array<{ id: string; name: string; device_type: string; backed_up: boolean; created_at: string; last_used_at: string | null }>
  >([]);
  const [passkeyName, setPasskeyName] = useState('');

  // Recovery Methods state
  const [recoveryMethods, setRecoveryMethods] = useState<
    Array<{ id: string; type: string; masked_target: string; is_verified: boolean; created_at: string }>
  >([]);
  const [newRecType, setNewRecType] = useState<'backup_email' | 'recovery_phone'>('backup_email');
  const [newRecTarget, setNewRecTarget] = useState('');
  const [verifyRecCodes, setVerifyRecCodes] = useState<Record<string, string>>({});
  const [devRecCodeHint, setDevRecCodeHint] = useState<Record<string, string>>({});

  // Sessions state
  const [sessions, setSessions] = useState<
    Array<{
      id: string;
      ip_address: string;
      device_name: string | null;
      browser: string | null;
      os: string | null;
      location_hint: string | null;
      mfa_verified: boolean;
      is_suspicious: boolean;
      last_active_at: string;
      created_at: string;
      isCurrent: boolean;
    }>
  >([]);

  // Applications state
  const [apps, setApps] = useState<
    Array<{
      grant_id: string;
      client_row_id: string;
      client_id: string;
      name: string;
      description: string;
      homepage_url: string;
      client_type: string;
      scopes: string[];
      membership_role: string;
      business_context: string | null;
      granted_at: string;
      last_used_at: string;
    }>
  >([]);

  // Activity state
  const [activityFilter, setActivityFilter] = useState<'all' | 'suspicious'>('all');
  const [events, setEvents] = useState<
    Array<{
      id: string;
      event_type: string;
      severity: string;
      ip_address: string;
      user_agent: string;
      is_suspicious: boolean;
      acknowledged_at: string | null;
      created_at: string;
    }>
  >([]);

  // Delete state
  const [deletePassword, setDeletePassword] = useState('');
  const [deletePhrase, setDeletePhrase] = useState('');

  useEffect(() => {
    setError(null);
    setNotice(null);
    if (section === 'mfa') loadMfa();
    if (section === 'passkeys') loadPasskeys();
    if (section === 'recovery-methods') loadRecoveryMethods();
    if (section === 'sessions') loadSessions();
    if (section === 'applications') loadApps();
    if (section === 'activity') loadActivity(activityFilter);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [section, activityFilter]);

  async function loadMfa() {
    try {
      const res = await apiRequest<{
        methods: typeof mfaMethods;
        recoveryCodes: { total: number; remaining: number };
      }>('/api/v1/account/mfa');
      setMfaMethods(res.methods);
      setRcStats(res.recoveryCodes);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }

  async function loadPasskeys() {
    try {
      const res = await apiRequest<{ passkeys: typeof passkeys }>('/api/v1/account/passkeys');
      setPasskeys(res.passkeys);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }

  async function loadRecoveryMethods() {
    try {
      const res = await apiRequest<{ recoveryMethods: typeof recoveryMethods }>(
        '/api/v1/account/recovery-methods'
      );
      setRecoveryMethods(res.recoveryMethods);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }

  async function loadSessions() {
    try {
      const res = await apiRequest<{ sessions: typeof sessions }>('/api/v1/account/sessions');
      setSessions(res.sessions);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }

  async function loadApps() {
    try {
      const res = await apiRequest<{ applications: typeof apps }>('/api/v1/account/applications');
      setApps(res.applications);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }

  async function loadActivity(filter: 'all' | 'suspicious') {
    try {
      const res = await apiRequest<{ events: typeof events }>(
        `/api/v1/account/activity?filter=${filter}`
      );
      setEvents(res.events);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }

  async function startTotpEnrollment() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ methodId: string; secret: string; qrDataUrl: string }>(
        '/api/v1/account/mfa/totp/setup',
        { method: 'POST', body: { label: 'Authenticator App' } }
      );
      setPendingTotp(res);
      setTotpConfirmCode('');
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function confirmTotpEnrollment(e: React.FormEvent) {
    e.preventDefault();
    if (!pendingTotp) return;
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ enabled: boolean; recoveryCodes: string[] }>(
        '/api/v1/account/mfa/totp/confirm',
        {
          method: 'POST',
          body: { methodId: pendingTotp.methodId, code: totpConfirmCode },
        }
      );
      setPendingTotp(null);
      setFreshRecoveryCodes(res.recoveryCodes);
      setNotice('Two-step verification is now active. Store your single-use recovery codes securely.');
      await Promise.all([loadMfa(), onRefreshOverview(), refreshSession()]);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function regenerateRecoveryCodes() {
    if (!mfaActionPassword) {
      setError('Enter your current password to regenerate recovery codes.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ recoveryCodes: string[] }>(
        '/api/v1/account/recovery-codes/regenerate',
        { method: 'POST', body: { password: mfaActionPassword } }
      );
      setFreshRecoveryCodes(res.recoveryCodes);
      setMfaActionPassword('');
      setNotice('Generated 10 new single-use recovery codes. Previous codes are invalidated.');
      await loadMfa();
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function disableTotp() {
    if (!mfaActionPassword) {
      setError('Enter your current password to disable two-step verification.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await apiRequest('/api/v1/account/mfa/totp', {
        method: 'DELETE',
        body: { password: mfaActionPassword },
      });
      setMfaActionPassword('');
      setFreshRecoveryCodes(null);
      setNotice('Two-step verification has been disabled.');
      await Promise.all([loadMfa(), onRefreshOverview(), refreshSession()]);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function registerPasskey(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const { options } = await apiRequest<{
        options: Parameters<typeof startRegistration>[0]['optionsJSON'];
      }>('/api/v1/account/passkeys/register/options', { method: 'POST' });
      const attestation = await startRegistration({ optionsJSON: options });
      await apiRequest('/api/v1/account/passkeys/register/verify', {
        method: 'POST',
        body: { name: passkeyName.trim() || 'Primary Passkey', response: attestation },
      });
      setPasskeyName('');
      setNotice('Passkey registered and verified via WebAuthn.');
      await Promise.all([loadPasskeys(), onRefreshOverview(), refreshSession()]);
    } catch (err) {
      setError(
        (err as Error).message ||
          'Passkey registration requires a WebAuthn-compatible authenticator on this browser.'
      );
    } finally {
      setBusy(false);
    }
  }

  async function removePasskey(id: string) {
    setBusy(true);
    setError(null);
    try {
      await apiRequest(`/api/v1/account/passkeys/${id}`, { method: 'DELETE' });
      setNotice('Passkey removed from your account.');
      await Promise.all([loadPasskeys(), onRefreshOverview()]);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function addRecoveryMethod(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ id: string; devVerificationCode?: string }>(
        '/api/v1/account/recovery-methods',
        {
          method: 'POST',
          body: { type: newRecType, target: newRecTarget },
        }
      );
      setNewRecTarget('');
      if (res.devVerificationCode) {
        setDevRecCodeHint((prev) => ({ ...prev, [res.id]: res.devVerificationCode! }));
      }
      setNotice('Recovery method added. Enter the 6-digit code to verify.');
      await Promise.all([loadRecoveryMethods(), onRefreshOverview()]);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function verifyRecoveryMethod(id: string) {
    const code = verifyRecCodes[id];
    if (!code) return;
    setBusy(true);
    setError(null);
    try {
      await apiRequest(`/api/v1/account/recovery-methods/${id}/verify`, {
        method: 'POST',
        body: { code },
      });
      setNotice('Recovery method verified.');
      await loadRecoveryMethods();
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function deleteRecoveryMethod(id: string) {
    setBusy(true);
    setError(null);
    try {
      await apiRequest(`/api/v1/account/recovery-methods/${id}`, { method: 'DELETE' });
      await Promise.all([loadRecoveryMethods(), onRefreshOverview()]);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function revokeSession(id: string) {
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ signedOutCurrent: boolean }>(`/api/v1/account/sessions/${id}`, {
        method: 'DELETE',
      });
      if (res.signedOutCurrent) {
        await signOut();
        navigate('/login');
        return;
      }
      setNotice('Device session signed out remotely.');
      await Promise.all([loadSessions(), onRefreshOverview()]);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function revokeAllSessions(includeCurrent: boolean) {
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ revokedCount: number; signedOutCurrent: boolean }>(
        '/api/v1/account/sessions/revoke-others',
        { method: 'POST', body: { includeCurrent } }
      );
      if (res.signedOutCurrent) {
        await signOut();
        navigate('/login');
        return;
      }
      setNotice(`Signed out ${res.revokedCount} other session(s).`);
      await Promise.all([loadSessions(), onRefreshOverview()]);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function revokeApplication(clientRowId: string, name: string) {
    setBusy(true);
    setError(null);
    try {
      await apiRequest(`/api/v1/account/applications/${clientRowId}`, { method: 'DELETE' });
      setNotice(`Revoked all access and active tokens for ${name}.`);
      await Promise.all([loadApps(), onRefreshOverview()]);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function acknowledgeEvent(id: string) {
    try {
      await apiRequest(`/api/v1/account/activity/${id}/acknowledge`, { method: 'POST' });
      await Promise.all([loadActivity(activityFilter), onRefreshOverview(), refreshSession()]);
    } catch (err) {
      setError((err as ApiError).message);
    }
  }

  async function downloadDataExport() {
    setBusy(true);
    setError(null);
    try {
      const data = await apiRequest('/api/v1/account/export');
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `looma-identity-${user?.loomaUid || 'export'}.json`;
      link.click();
      URL.revokeObjectURL(url);
      setNotice('Personal identity archive exported as JSON.');
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleAccountDelete(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await apiRequest('/api/v1/account/delete', {
        method: 'POST',
        body: { password: deletePassword, confirmation: deletePhrase },
      });
      await signOut();
      navigate('/login');
    } catch (err) {
      setError((err as ApiError).message);
      setBusy(false);
    }
  }

  const alertBanner = (
    <>
      {error && (
        <div role="alert" className="mb-5 p-3.5 rounded-lg bg-red-50 border border-red-200 text-sm text-red-800 flex items-start gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-red-700" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div role="status" className="mb-5 p-3.5 rounded-lg bg-emerald-50 border border-emerald-200 text-sm text-emerald-900 flex items-start gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-700" />
          <span>{notice}</span>
        </div>
      )}
    </>
  );

  if (section === 'security') {
    const m = overviewMetrics;
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">Security Overview</h1>
          <p className="text-sm text-slate-600 mt-1">
            Review authentication safeguards, active devices, and suspicious event alerts across your Looma account.
          </p>
        </div>
        {alertBanner}

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-5">
            <p className="text-xs text-slate-500">Two-Step Verification</p>
            <p className={`text-lg font-semibold mt-1 ${m?.mfaEnabled ? 'text-emerald-700' : 'text-amber-700'}`}>
              {m?.mfaEnabled ? 'Enabled' : 'Not Configured'}
            </p>
            <p className="text-xs text-slate-500 mt-1 tabular-nums">
              {m?.remainingRecoveryCodes ?? 0} recovery codes remaining
            </p>
          </div>
          <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-5">
            <p className="text-xs text-slate-500">Registered Passkeys</p>
            <p className="text-lg font-semibold text-[#0F172A] mt-1 tabular-nums">
              {m?.passkeyCount ?? 0}
            </p>
            <p className="text-xs text-slate-500 mt-1">FIDO2 / WebAuthn credentials</p>
          </div>
          <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-5">
            <p className="text-xs text-slate-500">Active Sessions</p>
            <p className="text-lg font-semibold text-[#0F172A] mt-1 tabular-nums">
              {m?.activeSessions ?? 0}
            </p>
            <p className="text-xs text-slate-500 mt-1">Signed-in browsers &amp; devices</p>
          </div>
          <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-5">
            <p className="text-xs text-slate-500">Suspicious Alerts</p>
            <p className={`text-lg font-semibold mt-1 tabular-nums ${(m?.unacknowledgedAlerts ?? 0) > 0 ? 'text-red-700' : 'text-emerald-700'}`}>
              {m?.unacknowledgedAlerts ?? 0}
            </p>
            <p className="text-xs text-slate-500 mt-1">Unreviewed security notices</p>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
          <div className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 sm:gap-4">
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-[#0F172A]">Password Protection (Argon2id)</h2>
              <p className="text-xs text-slate-600 mt-0.5 tabular-nums">
                Last updated: {formatTimestamp(m?.passwordChangedAt)}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onSelectSection('password')}
              className="px-3.5 py-2 text-xs font-medium text-[#0F172A] bg-white border border-slate-300 hover:bg-slate-50 rounded-lg whitespace-nowrap self-start sm:self-center shrink-0 cursor-pointer"
            >
              Change Password
            </button>
          </div>

          <div className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 sm:gap-4">
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-[#0F172A]">Two-Step Verification &amp; Recovery Codes</h2>
              <p className="text-xs text-slate-600 mt-0.5">
                {m?.mfaEnabled
                  ? 'TOTP authenticator app is active on sign-in.'
                  : 'Protect your account with an authenticator app and 10 single-use recovery codes.'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onSelectSection('mfa')}
              className="px-3.5 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg whitespace-nowrap self-start sm:self-center shrink-0 cursor-pointer"
            >
              Manage 2-Step
            </button>
          </div>

          <div className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 sm:gap-4">
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-[#0F172A]">Devices &amp; Active Sessions</h2>
              <p className="text-xs text-slate-600 mt-0.5">
                Inspect all active device sessions and remotely sign out unrecognized browsers.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onSelectSection('sessions')}
              className="px-3.5 py-2 text-xs font-medium text-[#0F172A] bg-white border border-slate-300 hover:bg-slate-50 rounded-lg whitespace-nowrap self-start sm:self-center shrink-0 cursor-pointer"
            >
              Review Devices
            </button>
          </div>

          <div className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 sm:gap-4">
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-[#0F172A]">Security Activity &amp; Audit Events</h2>
              <p className="text-xs text-slate-600 mt-0.5">
                View login history, OAuth authorizations, and suspicious access alerts.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onSelectSection('activity')}
              className="px-3.5 py-2 text-xs font-medium text-[#0F172A] bg-white border border-slate-300 hover:bg-slate-50 rounded-lg whitespace-nowrap self-start sm:self-center shrink-0 cursor-pointer"
            >
              View Activity
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (section === 'mfa') {
    const activeTotp = mfaMethods.find((m) => m.is_verified);
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">Two-Step Verification</h1>
          <p className="text-sm text-slate-600 mt-1">
            Add an RFC 6238 TOTP authenticator app and single-use recovery codes to your Looma sign-in.
          </p>
        </div>
        {alertBanner}

        <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 sm:gap-4">
            <div className="min-w-0">
              <h2 className="text-base font-semibold text-[#0F172A]">Authenticator App (TOTP)</h2>
              <p className="text-sm text-slate-600 mt-1">
                {activeTotp
                  ? `Active (${activeTotp.label}) · Enrolled ${formatTimestamp(activeTotp.created_at)}`
                  : 'No authenticator app enrolled yet.'}
              </p>
            </div>
            {!activeTotp && !pendingTotp && (
              <button
                type="button"
                disabled={busy}
                onClick={startTotpEnrollment}
                className="px-4 py-2 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg whitespace-nowrap self-start shrink-0 cursor-pointer"
              >
                Set Up Authenticator
              </button>
            )}
          </div>

          {pendingTotp && (
            <form onSubmit={confirmTotpEnrollment} className="pt-4 border-t border-slate-200 grid grid-cols-1 md:grid-cols-2 gap-6 items-start">
              <div className="space-y-3">
                <p className="text-xs font-semibold text-slate-700">1. Scan QR code or enter manual key</p>
                <img
                  src={pendingTotp.qrDataUrl}
                  alt="TOTP Authenticator QR Code"
                  className="w-48 h-48 border border-slate-200 rounded-lg p-2 bg-white"
                />
                <div>
                  <p className="text-xs text-slate-500">Manual Base32 Secret</p>
                  <p className="text-xs font-mono text-[#0F172A] bg-slate-50 border border-slate-200 rounded p-2 mt-1 break-all select-all">
                    {pendingTotp.secret}
                  </p>
                </div>
              </div>
              <div className="space-y-4">
                <p className="text-xs font-semibold text-slate-700">2. Confirm 6-digit verification code</p>
                <div>
                  <label htmlFor="totp-confirm" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Authenticator code
                  </label>
                  <input
                    id="totp-confirm"
                    type="text"
                    required
                    value={totpConfirmCode}
                    onChange={(e) => setTotpConfirmCode(e.target.value)}
                    placeholder="123456"
                    className="w-full px-3.5 py-2.5 text-base font-mono tracking-widest border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                  />
                </div>
                <div className="flex gap-3">
                  <button
                    type="submit"
                    disabled={busy}
                    className="px-4 py-2 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
                  >
                    Verify &amp; Activate
                  </button>
                  <button
                    type="button"
                    onClick={() => setPendingTotp(null)}
                    className="px-4 py-2 text-sm font-medium text-slate-700 border border-slate-300 rounded-lg cursor-pointer"
                  >
                    Cancel
                  </button>
                </div>
              </div>
            </form>
          )}

          {activeTotp && (
            <div className="pt-5 border-t border-slate-200 space-y-4">
              <div className="flex items-center justify-between text-sm">
                <span className="text-slate-600">Unused single-use recovery codes</span>
                <span className="font-mono font-semibold text-[#0F172A] tabular-nums">
                  {rcStats.remaining} / {rcStats.total}
                </span>
              </div>

              <div>
                <label htmlFor="mfa-pw-confirm" className="block text-xs font-medium text-slate-700 mb-1.5">
                  Confirm current password to regenerate recovery codes or disable MFA
                </label>
                <PasswordInput
                  id="mfa-pw-confirm"
                  minLength={MIN_PASSWORD_LENGTH}
                  autoComplete="current-password"
                  value={mfaActionPassword}
                  onChange={(e) => setMfaActionPassword(e.target.value)}
                  placeholder="Enter current password"
                  wrapperClassName="max-w-sm"
                  className="w-full px-3.5 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                />
              </div>

              <div className="flex flex-wrap gap-3">
                <button
                  type="button"
                  disabled={busy}
                  onClick={regenerateRecoveryCodes}
                  className="px-4 py-2 text-xs font-medium text-[#0F172A] bg-white border border-slate-300 hover:bg-slate-50 rounded-lg inline-flex items-center gap-2 cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>Regenerate 10 Recovery Codes</span>
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={disableTotp}
                  className="px-4 py-2 text-xs font-medium text-red-700 bg-white border border-red-200 hover:bg-red-50 rounded-lg cursor-pointer"
                >
                  Disable Two-Step Verification
                </button>
              </div>
            </div>
          )}
        </div>

        {freshRecoveryCodes && (
          <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-3">
            <h2 className="text-base font-semibold text-[#0F172A]">Save Your Single-Use Recovery Codes</h2>
            <p className="text-xs text-slate-600">
              These codes are shown once and stored as salted hashes on Looma servers. Keep them offline.
            </p>
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 pt-2">
              {freshRecoveryCodes.map((code) => (
                <div
                  key={code}
                  className="px-3 py-2 bg-[#F4F6F8] border border-slate-200 rounded text-center font-mono text-xs text-[#0F172A]"
                >
                  {code}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    );
  }

  if (section === 'passkeys') {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">Passkeys (WebAuthn)</h1>
          <p className="text-sm text-slate-600 mt-1">
            Register FIDO2 hardware security keys or platform biometrics for phishing-resistant sign-in.
          </p>
        </div>
        {alertBanner}

        <form onSubmit={registerPasskey} className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6 flex flex-col sm:flex-row gap-3 sm:items-end">
          <div className="flex-1 min-w-0">
            <label htmlFor="passkey-name" className="block text-xs font-medium text-slate-700 mb-1.5">
              Passkey label
            </label>
            <input
              id="passkey-name"
              type="text"
              value={passkeyName}
              onChange={(e) => setPasskeyName(e.target.value)}
              placeholder="MacBook Touch ID or YubiKey 5"
              className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
            />
          </div>
          <button
            type="submit"
            disabled={busy}
            className="px-4 py-2.5 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg inline-flex items-center justify-center gap-2 whitespace-nowrap cursor-pointer"
          >
            <KeyRound className="w-4 h-4" />
            <span>Register Passkey</span>
          </button>
        </form>

        <div className="bg-white border border-slate-200 rounded-xl overflow-x-auto">
          {passkeys.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-500">
              No passkeys registered yet. Register a platform biometric key or hardware FIDO2 key above.
            </div>
          ) : (
            <table className="w-full min-w-[540px] text-left border-collapse text-sm">
              <thead className="bg-[#F4F6F8] border-b border-slate-200 text-xs text-slate-600">
                <tr>
                  <th className="py-3 px-4 font-medium">Passkey</th>
                  <th className="py-3 px-4 font-medium">Type</th>
                  <th className="py-3 px-4 font-medium">Created</th>
                  <th className="py-3 px-4 font-medium">Last Used</th>
                  <th className="py-3 px-4 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {passkeys.map((pk) => (
                  <tr key={pk.id} className="hover:bg-slate-50/70">
                    <td className="py-3 px-4 font-medium text-[#0F172A]">{pk.name}</td>
                    <td className="py-3 px-4 text-slate-600 whitespace-nowrap">
                      {pk.device_type} {pk.backed_up ? '· Synced' : ''}
                    </td>
                    <td className="py-3 px-4 text-slate-600 tabular-nums whitespace-nowrap">{formatTimestamp(pk.created_at)}</td>
                    <td className="py-3 px-4 text-slate-600 tabular-nums whitespace-nowrap">{formatTimestamp(pk.last_used_at)}</td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => removePasskey(pk.id)}
                        className="text-xs font-medium text-red-700 hover:underline cursor-pointer"
                      >
                        Remove
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    );
  }

  if (section === 'recovery-methods') {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">Recovery Methods</h1>
          <p className="text-sm text-slate-600 mt-1">
            Backup recovery channels encrypted at rest using AES-256-GCM to help you regain access safely.
          </p>
        </div>
        {alertBanner}

        <form onSubmit={addRecoveryMethod} className="bg-white border border-slate-200 rounded-xl p-6 grid grid-cols-1 sm:grid-cols-12 gap-3 items-end">
          <div className="sm:col-span-4">
            <label htmlFor="rec-type" className="block text-xs font-medium text-slate-700 mb-1.5">
              Channel type
            </label>
            <select
              id="rec-type"
              value={newRecType}
              onChange={(e) => setNewRecType(e.target.value as 'backup_email' | 'recovery_phone')}
              className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg bg-white"
            >
              <option value="backup_email">Backup Email Address</option>
              <option value="recovery_phone">Recovery Phone Number</option>
            </select>
          </div>
          <div className="sm:col-span-5">
            <label htmlFor="rec-target" className="block text-xs font-medium text-slate-700 mb-1.5">
              {newRecType === 'backup_email' ? 'Backup email' : 'Phone number'}
            </label>
            <input
              id="rec-target"
              type={newRecType === 'backup_email' ? 'email' : 'tel'}
              required
              value={newRecTarget}
              onChange={(e) => setNewRecTarget(e.target.value)}
              placeholder={newRecType === 'backup_email' ? 'backup@domain.com' : '+1 555 234 5678'}
              className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg"
            />
          </div>
          <div className="sm:col-span-3">
            <button
              type="submit"
              disabled={busy}
              className="w-full py-2.5 px-4 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
            >
              Add Method
            </button>
          </div>
        </form>

        <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
          {recoveryMethods.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-500">
              No backup recovery methods configured yet.
            </div>
          ) : (
            recoveryMethods.map((rm) => (
              <div key={rm.id} className="p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <p className="text-sm font-medium text-[#0F172A]">
                    {rm.type === 'backup_email' ? 'Backup Email' : 'Recovery Phone'} ·{' '}
                    <span className="font-mono">{rm.masked_target}</span>
                  </p>
                  <p className="text-xs text-slate-500 mt-0.5">
                    {rm.is_verified ? 'Verified' : 'Pending Verification'} · Added {formatTimestamp(rm.created_at)}
                  </p>
                  {devRecCodeHint[rm.id] && !rm.is_verified && (
                    <p className="text-xs font-mono text-slate-600 mt-1">
                      Dev code: {devRecCodeHint[rm.id]}
                    </p>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {!rm.is_verified && (
                    <>
                      <input
                        type="text"
                        aria-label={`Verification code for ${rm.masked_target}`}
                        value={verifyRecCodes[rm.id] || ''}
                        onChange={(e) =>
                          setVerifyRecCodes((prev) => ({ ...prev, [rm.id]: e.target.value }))
                        }
                        placeholder="6-digit code"
                        className="w-28 px-2.5 py-1.5 text-xs font-mono border border-slate-300 rounded-lg"
                      />
                      <button
                        type="button"
                        onClick={() => verifyRecoveryMethod(rm.id)}
                        className="px-3 py-1.5 text-xs font-medium text-white bg-[#0F172A] rounded-lg cursor-pointer"
                      >
                        Verify
                      </button>
                    </>
                  )}
                  <button
                    type="button"
                    onClick={() => deleteRecoveryMethod(rm.id)}
                    className="px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 rounded-lg cursor-pointer"
                  >
                    Remove
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    );
  }

  if (section === 'sessions') {
    return (
      <div className="space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
              Your Devices &amp; Active Sessions
            </h1>
            <p className="text-sm text-slate-600 mt-1">
              Manage signed-in browsers and remotely revoke access on any device.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => revokeAllSessions(false)}
              className="px-3.5 py-2 text-xs font-medium text-[#0F172A] bg-white border border-slate-300 hover:bg-slate-50 rounded-lg whitespace-nowrap cursor-pointer"
            >
              Sign Out Other Devices
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => revokeAllSessions(true)}
              className="px-3.5 py-2 text-xs font-medium text-red-700 bg-white border border-red-200 hover:bg-red-50 rounded-lg whitespace-nowrap cursor-pointer"
            >
              Sign Out All Devices
            </button>
          </div>
        </div>
        {alertBanner}

        <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
          {sessions.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-500">No active sessions found.</div>
          ) : (
            sessions.map((s) => (
              <div key={s.id} className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 sm:gap-4">
                <div className="flex items-start gap-3 min-w-0">
                  <Laptop className="w-5 h-5 text-slate-500 shrink-0 mt-0.5" />
                  <div className="min-w-0">
                    <p className="text-sm font-semibold text-[#0F172A] break-words">
                      {s.device_name || 'Web Session'}
                      {s.isCurrent && (
                        <span className="ml-2 text-xs font-medium text-[#1D4ED8] whitespace-nowrap">· Current Session</span>
                      )}
                      {s.is_suspicious && (
                        <span className="ml-2 text-xs font-medium text-red-700 whitespace-nowrap">· Flagged Unrecognized</span>
                      )}
                    </p>
                    <p className="text-xs text-slate-600 mt-0.5 tabular-nums break-words">
                      <span className="font-mono">{s.ip_address}</span> · {s.location_hint || 'Network'} · Last active{' '}
                      {formatTimestamp(s.last_active_at)}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => revokeSession(s.id)}
                  className="px-3 py-1.5 text-xs font-medium text-red-700 border border-red-200 hover:bg-red-50 rounded-lg whitespace-nowrap self-start sm:self-center shrink-0 cursor-pointer"
                >
                  {s.isCurrent ? 'Sign Out' : 'Remote Sign-Out'}
                </button>
              </div>
            ))
          )}
        </div>
      </div>
    );
  }

  if (section === 'applications') {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">Connected Applications</h1>
          <p className="text-sm text-slate-600 mt-1">
            Looma ecosystem apps and third-party services currently authorized via OAuth 2.0 / OIDC.
          </p>
        </div>
        {alertBanner}

        <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
          {apps.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-500">
              No applications are currently connected to your Looma identity. When you authorize an application with Looma Auth, active access grants will appear here.
            </div>
          ) : (
            apps.map((app) => (
              <div key={app.grant_id} className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 sm:gap-4">
                <div className="min-w-0">
                  <p className="text-sm font-semibold text-[#0F172A]">
                    {app.name}{' '}
                    <span className="text-xs font-normal text-slate-500">
                      · {app.client_type === 'first_party' ? 'Official Looma App' : 'Third-Party App'}
                    </span>
                  </p>
                  <p className="text-xs text-slate-600 mt-1 font-mono break-words">
                    Scopes: {Array.isArray(app.scopes) ? app.scopes.join(', ') : ''}
                  </p>
                  <p className="text-xs text-slate-500 mt-1 tabular-nums">
                    Granted {formatTimestamp(app.granted_at)} · Last used {formatTimestamp(app.last_used_at)}
                    {app.business_context ? ` · Business: ${app.business_context}` : ''}
                  </p>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => revokeApplication(app.client_row_id, app.name)}
                  className="px-3.5 py-1.5 text-xs font-medium text-red-700 border border-red-200 hover:bg-red-50 rounded-lg whitespace-nowrap self-start sm:self-center shrink-0 cursor-pointer"
                >
                  Revoke Access
                </button>
              </div>
            ))
          )}
        </div>
      </div>
    );
  }

  if (section === 'privacy') {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">Privacy &amp; Data</h1>
          <p className="text-sm text-slate-600 mt-1">
            Inspect data retention policies and download a portable copy of your Looma identity archive.
          </p>
        </div>
        {alertBanner}

        <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-[#0F172A]">Export Personal Identity Archive</h2>
              <p className="text-sm text-slate-600 mt-1">
                Downloads your permanent Looma UID, emails, username history, passkey metadata, application consent grants, and security event history in JSON format.
              </p>
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={downloadDataExport}
              className="px-4 py-2.5 text-sm font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-lg inline-flex items-center gap-2 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-4 h-4" />
              <span>Export JSON Archive</span>
            </button>
          </div>

          <div className="pt-5 border-t border-slate-200 grid grid-cols-1 md:grid-cols-3 gap-4 text-xs text-slate-600">
            <div>
              <p className="font-semibold text-[#0F172A]">Identity Stability</p>
              <p className="mt-1">Your Looma UID never changes and serves as the stable subject claim across Looma applications.</p>
            </div>
            <div>
              <p className="font-semibold text-[#0F172A]">Security Event Retention</p>
              <p className="mt-1">Authentication and consent records are retained for 365 days for security review.</p>
            </div>
            <div>
              <p className="font-semibold text-[#0F172A]">Credential Isolation</p>
              <p className="mt-1">Argon2id hashes and encrypted MFA secrets are never exported or exposed to administrators.</p>
            </div>
          </div>
        </div>
      </div>
    );
  }

  if (section === 'activity') {
    const getSeverityClass = (severity: string) =>
      severity === 'critical' || severity === 'high'
        ? 'text-red-700'
        : severity === 'warning'
        ? 'text-amber-700'
        : 'text-slate-600';

    return (
      <div className="space-y-5 sm:space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 sm:gap-4">
          <div className="min-w-0">
            <h1 className="text-xl sm:text-2xl font-semibold tracking-tight text-[#0F172A]">Account Activity</h1>
            <p className="text-sm text-slate-600 mt-1">
              Complete login history, security alerts, and authentication audit trail for your identity.
            </p>
          </div>
          <div className="grid grid-cols-2 sm:inline-flex p-1 bg-slate-100 rounded-lg w-full sm:w-auto shrink-0">
            <button
              type="button"
              onClick={() => setActivityFilter('all')}
              className={`px-3 py-2 sm:py-1.5 text-xs font-medium rounded-md text-center whitespace-nowrap cursor-pointer transition-colors ${
                activityFilter === 'all' ? 'bg-white text-[#0F172A] shadow-xs' : 'text-slate-600'
              }`}
            >
              All Events
            </button>
            <button
              type="button"
              onClick={() => setActivityFilter('suspicious')}
              className={`px-3 py-2 sm:py-1.5 text-xs font-medium rounded-md text-center whitespace-nowrap cursor-pointer transition-colors ${
                activityFilter === 'suspicious' ? 'bg-white text-[#0F172A] shadow-xs' : 'text-slate-600'
              }`}
            >
              Suspicious Alerts
            </button>
          </div>
        </div>
        {alertBanner}

        <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          {events.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-500">
              No matching security events recorded.
            </div>
          ) : (
            <>
              {/* Mobile stacked card list (< md) */}
              <div className="md:hidden divide-y divide-slate-200">
                {events.map((ev) => (
                  <div key={ev.id} className="p-4 space-y-2.5">
                    <div className="flex items-start justify-between gap-3">
                      <p className="text-sm font-medium text-[#0F172A] leading-snug break-words min-w-0">
                        {formatEventLabel(ev.event_type)}
                      </p>
                      <span className={`text-xs font-medium whitespace-nowrap shrink-0 ${getSeverityClass(ev.severity)}`}>
                        {ev.severity.charAt(0).toUpperCase() + ev.severity.slice(1)}
                      </span>
                    </div>

                    <div className="grid grid-cols-1 gap-1 text-xs text-slate-600">
                      <div className="flex items-center justify-between gap-2 min-w-0">
                        <span className="text-slate-400 shrink-0">IP Address</span>
                        <span className="font-mono text-slate-700 truncate">{ev.ip_address}</span>
                      </div>
                      <div className="flex items-center justify-between gap-2 min-w-0">
                        <span className="text-slate-400 shrink-0">Timestamp</span>
                        <span className="tabular-nums text-slate-700 text-right">{formatTimestamp(ev.created_at)}</span>
                      </div>
                    </div>

                    <div className="pt-1 flex items-center justify-between gap-2">
                      <span className="text-xs text-slate-400">Status</span>
                      {ev.is_suspicious && !ev.acknowledged_at ? (
                        <button
                          type="button"
                          onClick={() => acknowledgeEvent(ev.id)}
                          className="px-3 py-1.5 min-h-[36px] text-xs font-medium text-[#1D4ED8] bg-[#1D4ED8]/10 hover:bg-[#1D4ED8]/15 rounded-lg cursor-pointer"
                        >
                          Acknowledge Alert
                        </button>
                      ) : (
                        <span className="text-xs font-medium text-slate-500">
                          {ev.acknowledged_at ? 'Reviewed' : 'Recorded'}
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              {/* Desktop table (>= md) */}
              <div className="hidden md:block overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead className="bg-[#F4F6F8] border-b border-slate-200 text-xs text-slate-600">
                    <tr>
                      <th className="py-3 px-4 font-medium">Event</th>
                      <th className="py-3 px-4 font-medium">Severity</th>
                      <th className="py-3 px-4 font-medium">IP Address</th>
                      <th className="py-3 px-4 font-medium">Timestamp</th>
                      <th className="py-3 px-4 font-medium text-right">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {events.map((ev) => (
                      <tr key={ev.id} className="hover:bg-slate-50/70">
                        <td className="py-3 px-4 font-medium text-[#0F172A]">
                          {formatEventLabel(ev.event_type)}
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <span className={`text-xs font-medium ${getSeverityClass(ev.severity)}`}>
                            {ev.severity.charAt(0).toUpperCase() + ev.severity.slice(1)}
                          </span>
                        </td>
                        <td className="py-3 px-4 font-mono text-xs text-slate-600 whitespace-nowrap">{ev.ip_address}</td>
                        <td className="py-3 px-4 text-xs text-slate-600 tabular-nums whitespace-nowrap">
                          {formatTimestamp(ev.created_at)}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          {ev.is_suspicious && !ev.acknowledged_at ? (
                            <button
                              type="button"
                              onClick={() => acknowledgeEvent(ev.id)}
                              className="text-xs font-medium text-[#1D4ED8] hover:underline cursor-pointer"
                            >
                              Acknowledge Alert
                            </button>
                          ) : (
                            <span className="text-xs text-slate-500">
                              {ev.acknowledged_at ? 'Reviewed' : 'Recorded'}
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      </div>
    );
  }

  // Account Deletion section
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-red-800">Account Deletion</h1>
        <p className="text-sm text-slate-600 mt-1">
          Permanently deactivate your Looma identity and revoke all active sessions, OAuth grants, and tokens.
        </p>
      </div>
      {alertBanner}

      <form onSubmit={handleAccountDelete} className="bg-white border border-red-200 rounded-xl p-6 space-y-4 max-w-xl">
        <div className="flex items-start gap-3 text-sm text-red-900">
          <ShieldCheck className="w-5 h-5 text-red-700 shrink-0 mt-0.5" />
          <p>
            Deleting your account immediately revokes sign-in access to Looma Social, Looma Messenger, Looma Ads, Looma Commerce, and all connected OAuth applications.
          </p>
        </div>

        <div>
          <label htmlFor="del-password" className="block text-xs font-medium text-slate-700 mb-1.5">
            Confirm your current password
          </label>
          <PasswordInput
            id="del-password"
            required
            minLength={MIN_PASSWORD_LENGTH}
            autoComplete="current-password"
            value={deletePassword}
            onChange={(e) => setDeletePassword(e.target.value)}
            className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
          />
        </div>

        <div>
          <label htmlFor="del-phrase" className="block text-xs font-medium text-slate-700 mb-1.5">
            Type <span className="font-mono font-semibold">DELETE</span> to confirm
          </label>
          <input
            id="del-phrase"
            type="text"
            required
            value={deletePhrase}
            onChange={(e) => setDeletePhrase(e.target.value)}
            placeholder="DELETE"
            className="w-full px-3.5 py-2.5 text-sm font-mono border border-slate-300 rounded-lg"
          />
        </div>

        <button
          type="submit"
          disabled={busy || deletePhrase !== 'DELETE'}
          className="px-4 py-2.5 text-sm font-medium text-white bg-red-700 hover:bg-red-800 disabled:opacity-50 rounded-lg inline-flex items-center gap-2 cursor-pointer"
        >
          <Trash2 className="w-4 h-4" />
          <span>Permanently Delete Account</span>
        </button>
      </form>
    </div>
  );
};
