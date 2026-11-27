import React, { useEffect, useState } from 'react';
import { startAuthentication } from '@simplewebauthn/browser';
import { ArrowRight, CheckCircle2, KeyRound, Mail, Menu, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import { apiRequest, type ApiError } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { LoomaWordmark } from './LoomaBrand';
import {
  PasswordInput,
  PasswordRequirements,
  evaluateClientPassword,
  MIN_PASSWORD_LENGTH,
} from './PasswordInput';

const ARCHITECTURAL_IMAGE = '/src/assets/images/looma_auth_architecture_1795771957228.jpg';

interface AuthPagesProps {
  mode: 'login' | 'register' | 'developer-register' | 'recovery' | 'verify-email' | 'admin-login';
  navigate: (path: string) => void;
  searchParams: URLSearchParams;
}

export const AuthPages: React.FC<AuthPagesProps> = ({ mode, navigate, searchParams }) => {
  const {
    refreshSession,
    refreshBootstrap,
    bootstrapInitialized,
    requiresBootstrapSecret,
  } = useAuth();

  const isAdminPortal = mode === 'admin-login';
  const isDeveloperRegister = mode === 'developer-register';
  const [showAdminSetup, setShowAdminSetup] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Login & MFA state
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [mfaTicket, setMfaTicket] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [useRecoveryCode, setUseRecoveryCode] = useState(false);

  // Register state
  const [firstName, setFirstName] = useState('');
  const [lastName, setLastName] = useState('');
  const [username, setUsername] = useState('');
  const [usernameStatus, setUsernameStatus] = useState<'idle' | 'checking' | 'available' | 'taken'>('idle');
  const [email, setEmail] = useState('');
  const [dateOfBirth, setDateOfBirth] = useState('');
  const [accountType, setAccountType] = useState<'personal' | 'business'>('personal');
  const [businessName, setBusinessName] = useState('');
  const [regPassword, setRegPassword] = useState('');
  const [bootstrapSecret, setBootstrapSecret] = useState('');

  // Recovery & Verification state
  const [recoveryEmail, setRecoveryEmail] = useState('');
  const [resetToken, setResetToken] = useState(searchParams.get('token') || '');
  const [newPassword, setNewPassword] = useState('');
  const [devResetToken, setDevResetToken] = useState<string | null>(null);
  const [verifyToken, setVerifyToken] = useState(searchParams.get('token') || '');
  const [verifySuccessEmail, setVerifySuccessEmail] = useState<string | null>(null);

  const currentPath = window.location.pathname;
  const fallbackReturnTo =
    currentPath.startsWith('/admin') || currentPath.startsWith('/developer')
      ? currentPath
      : '/account';
  const returnTo = searchParams.get('returnTo') || fallbackReturnTo;

  useEffect(() => {
    setError(null);
    setNotice(null);
    setMfaTicket(null);
    setMobileNavOpen(false);
    if (!isAdminPortal) {
      setShowAdminSetup(false);
    }
    const tokenParam = searchParams.get('token') || '';
    if (mode === 'recovery' && tokenParam) setResetToken(tokenParam);
    if (mode === 'verify-email' && tokenParam) {
      setVerifyToken(tokenParam);
      handleVerifyEmailToken(tokenParam);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode, isAdminPortal, searchParams.toString()]);

  useEffect(() => {
    if (!mobileNavOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setMobileNavOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileNavOpen]);

  useEffect(() => {
    if (isAdminPortal) {
      refreshBootstrap();
    }
  }, [isAdminPortal, refreshBootstrap]);

  useEffect(() => {
    if (mode !== 'register' && mode !== 'developer-register' && !showAdminSetup) return;
    const clean = username.trim();
    if (clean.length < 3 || !/^[a-zA-Z0-9._-]+$/.test(clean)) {
      setUsernameStatus('idle');
      return;
    }
    setUsernameStatus('checking');
    const timer = setTimeout(async () => {
      try {
        const res = await apiRequest<{ available: boolean }>(
          `/api/v1/auth/username-available?username=${encodeURIComponent(clean)}`
        );
        setUsernameStatus(res.available ? 'available' : 'taken');
      } catch {
        setUsernameStatus('idle');
      }
    }, 250);
    return () => clearTimeout(timer);
  }, [username, mode, showAdminSetup]);

  async function handleVerifyEmailToken(tokenToUse: string) {
    if (!tokenToUse.trim()) return;
    setSubmitting(true);
    setError(null);
    try {
      const res = await apiRequest<{ verified: boolean; email: string }>('/api/v1/auth/verify-email', {
        method: 'POST',
        body: { token: tokenToUse.trim() },
      });
      setVerifySuccessEmail(res.email);
      await refreshSession();
    } catch (err) {
      setError((err as ApiError).message || 'Verification failed.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleLoginSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setSubmitting(true);
    try {
      const res = await apiRequest<{
        mfaRequired: boolean;
        mfaTicket?: string;
      }>('/api/v1/auth/login', {
        method: 'POST',
        body: { identifier, password },
      });
      if (res.mfaRequired && res.mfaTicket) {
        setMfaTicket(res.mfaTicket);
        setMfaCode('');
      } else {
        await refreshSession();
        navigate(returnTo.startsWith('/') ? returnTo : '/account');
      }
    } catch (err) {
      setError((err as ApiError).message || 'Unable to sign in.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleMfaSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!mfaTicket) return;
    setError(null);
    setSubmitting(true);
    try {
      await apiRequest('/api/v1/auth/mfa/verify', {
        method: 'POST',
        body: { mfaTicket, code: mfaCode, useRecoveryCode },
      });
      await refreshSession();
      navigate(returnTo.startsWith('/') ? returnTo : '/account');
    } catch (err) {
      setError((err as ApiError).message || 'Verification failed.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handlePasskeySignIn() {
    setError(null);
    setSubmitting(true);
    try {
      const { challengeId, options } = await apiRequest<{
        challengeId: string;
        options: Parameters<typeof startAuthentication>[0]['optionsJSON'];
      }>('/api/v1/auth/passkeys/login/options', {
        method: 'POST',
        body: { identifier: identifier.trim() || undefined },
      });
      const assertion = await startAuthentication({ optionsJSON: options });
      await apiRequest('/api/v1/auth/passkeys/login/verify', {
        method: 'POST',
        body: { challengeId, response: assertion },
      });
      await refreshSession();
      navigate(returnTo.startsWith('/') ? returnTo : '/account');
    } catch (err) {
      setError((err as Error).message || 'Passkey sign-in was cancelled or unavailable on this device.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleRegisterSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const pwCheck = evaluateClientPassword(regPassword);
    if (!pwCheck.valid) {
      setError(pwCheck.errorMessage || 'Password must be at least 8 characters.');
      return;
    }
    setSubmitting(true);
    try {
      await apiRequest('/api/v1/auth/register', {
        method: 'POST',
        body: {
          firstName,
          lastName,
          username,
          email,
          password: regPassword,
          dateOfBirth: dateOfBirth || undefined,
          accountType,
          businessName: accountType === 'business' ? businessName : undefined,
          role: isDeveloperRegister ? 'developer' : 'user',
        },
      });
      await refreshSession();
      if (searchParams.get('returnTo')?.startsWith('/')) {
        navigate(searchParams.get('returnTo')!);
      } else if (isDeveloperRegister) {
        navigate('/developer');
      } else {
        navigate('/account');
      }
    } catch (err) {
      setError((err as ApiError).message || 'Unable to create account.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleBootstrapAdmin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const pwCheck = evaluateClientPassword(regPassword);
    if (!pwCheck.valid) {
      setError(pwCheck.errorMessage || 'Password must be at least 8 characters.');
      return;
    }
    setSubmitting(true);
    try {
      await apiRequest('/api/v1/bootstrap/admin', {
        method: 'POST',
        body: {
          firstName,
          lastName,
          username,
          email,
          password: regPassword,
          bootstrapSecret: bootstrapSecret || undefined,
        },
      });
      await Promise.all([refreshSession(), refreshBootstrap()]);
      navigate('/admin');
    } catch (err) {
      setError((err as ApiError).message || 'Unable to initialize administrator account.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleForgotPassword(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setSubmitting(true);
    try {
      const res = await apiRequest<{ message: string; devResetToken?: string }>(
        '/api/v1/auth/forgot-password',
        {
          method: 'POST',
          body: { email: recoveryEmail },
        }
      );
      setNotice(res.message);
      if (res.devResetToken) {
        setDevResetToken(res.devResetToken);
        setResetToken(res.devResetToken);
      }
    } catch (err) {
      setError((err as ApiError).message || 'Failed to initiate recovery.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleResetPassword(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    const pwCheck = evaluateClientPassword(newPassword);
    if (!pwCheck.valid) {
      setError(pwCheck.errorMessage || 'Password must be at least 8 characters.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await apiRequest<{ message: string }>('/api/v1/auth/reset-password', {
        method: 'POST',
        body: { token: resetToken, newPassword },
      });
      setNotice(res.message);
      setNewPassword('');
      setResetToken('');
      setDevResetToken(null);
    } catch (err) {
      setError((err as ApiError).message || 'Failed to reset password.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen flex flex-col bg-[#FAFAFB] text-[#0F172A] overflow-x-clip w-full">
      {isAdminPortal ? (
        <header className="h-14 sm:h-16 bg-white border-b border-slate-200 px-4 sm:px-6 lg:px-10 flex items-center justify-between gap-3 sm:gap-6">
          <LoomaWordmark label="Admin" onClick={() => navigate('/admin')} />
          <span className="text-xs font-medium text-slate-500 truncate">Administration Console</span>
        </header>
      ) : (
        /* Top Bar with Responsive Mobile Navigation */
        <header className="bg-white border-b border-slate-200 relative">
          <div className="h-14 sm:h-16 px-4 sm:px-6 lg:px-10 flex items-center justify-between gap-3 sm:gap-8">
            <LoomaWordmark onClick={() => navigate('/login')} />

            <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-600" aria-label="Identity navigation">
              <button
                type="button"
                onClick={() => navigate('/login')}
                className={`hover:text-[#0F172A] transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  mode === 'login' ? 'text-[#0F172A] underline underline-offset-8 decoration-[#1D4ED8] decoration-2' : ''
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => navigate('/register')}
                className={`hover:text-[#0F172A] transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  mode === 'register' ? 'text-[#0F172A] underline underline-offset-8 decoration-[#1D4ED8] decoration-2' : ''
                }`}
              >
                Create Account
              </button>
              <button
                type="button"
                onClick={() => navigate('/recovery')}
                className={`hover:text-[#0F172A] transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  mode === 'recovery' ? 'text-[#0F172A] underline underline-offset-8 decoration-[#1D4ED8] decoration-2' : ''
                }`}
              >
                Recovery
              </button>
              <button
                type="button"
                onClick={() => navigate('/verify-email')}
                className={`hover:text-[#0F172A] transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  mode === 'verify-email' ? 'text-[#0F172A] underline underline-offset-8 decoration-[#1D4ED8] decoration-2' : ''
                }`}
              >
                Verify Email
              </button>
            </nav>

            <div className="flex items-center gap-2 shrink-0">
              {mode === 'login' ? (
                <button
                  type="button"
                  onClick={() => navigate('/register')}
                  className="px-3 py-1.5 sm:px-4 sm:py-2 text-xs sm:text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Create Account
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => navigate('/login')}
                  className="px-3 py-1.5 sm:px-4 sm:py-2 text-xs sm:text-sm font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Sign In
                </button>
              )}

              <button
                type="button"
                onClick={() => setMobileNavOpen((prev) => !prev)}
                aria-label={mobileNavOpen ? 'Close navigation menu' : 'Open navigation menu'}
                aria-expanded={mobileNavOpen}
                className="md:hidden min-w-[44px] min-h-[44px] -mr-2 inline-flex items-center justify-center text-slate-600 hover:text-slate-900 rounded-lg hover:bg-slate-100 cursor-pointer"
              >
                {mobileNavOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
              </button>
            </div>
          </div>

          {mobileNavOpen && (
            <nav
              aria-label="Mobile identity navigation"
              className="md:hidden border-t border-slate-200 bg-white px-4 py-3 space-y-1"
            >
              {[
                { id: 'login', label: 'Sign In', path: '/login' },
                { id: 'register', label: 'Create Account', path: '/register' },
                { id: 'recovery', label: 'Account Recovery', path: '/recovery' },
                { id: 'verify-email', label: 'Verify Email', path: '/verify-email' },
              ].map((item) => {
                const active = mode === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setMobileNavOpen(false);
                      navigate(item.path);
                    }}
                    className={`w-full text-left px-3 py-2.5 min-h-[44px] rounded-lg text-sm font-medium transition-colors cursor-pointer ${
                      active
                        ? 'bg-[#1D4ED8]/10 text-[#1D4ED8]'
                        : 'text-slate-700 hover:bg-slate-100 hover:text-[#0F172A]'
                    }`}
                  >
                    {item.label}
                  </button>
                );
              })}
            </nav>
          )}
        </header>
      )}

      <main className={isAdminPortal ? 'flex-1 flex items-center justify-center p-4 sm:p-8 lg:p-10' : 'flex-1 grid grid-cols-1 lg:grid-cols-12 items-stretch'}>
        {/* Left Architectural Visual Column (Consumer & Developer Identity Portal) */}
        {!isAdminPortal && (
          <section className="hidden lg:flex lg:col-span-5 relative overflow-hidden bg-slate-900">
            <img
              src={ARCHITECTURAL_IMAGE}
              alt="Frosted structural glass architecture representing Looma Identity infrastructure"
              referrerPolicy="no-referrer"
              className="absolute inset-0 w-full h-full object-cover"
            />
            <div className="absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/40 to-slate-950/20" />
            <div className="relative z-10 mt-auto p-10 text-white max-w-lg">
              <p className="text-xs font-medium tracking-wide text-slate-200 mb-3">
                Looma Identity
              </p>
              <h1 className="text-3xl font-semibold tracking-tight leading-tight mb-4">
                One Looma account across every connected application.
              </h1>
              <p className="text-sm text-slate-200 leading-relaxed mb-6">
                Sign in seamlessly with passkeys, two-step verification, and clear permission controls you can review or revoke anytime.
              </p>
              <div className="flex items-center gap-3 text-xs text-slate-300 border-t border-white/15 pt-4">
                <span>Private by design</span>
                <span aria-hidden="true">·</span>
                <span>Passkey ready</span>
                <span aria-hidden="true">·</span>
                <span>Revocable access</span>
              </div>
            </div>
          </section>
        )}

        {/* Form Column */}
        <section className={isAdminPortal ? 'w-full max-w-[460px]' : 'lg:col-span-7 flex items-center justify-center p-4 sm:p-8 lg:p-14'}>
          <div className="w-full max-w-[480px]">
            {isAdminPortal && !bootstrapInitialized && !showAdminSetup && (
              <div className="mb-6 p-4 bg-white border border-slate-200 rounded-xl flex flex-col sm:flex-row sm:items-center justify-between gap-3 sm:gap-4">
                <div>
                  <p className="text-sm font-semibold text-[#0F172A]">
                    Platform Administrator Setup Available
                  </p>
                  <p className="text-xs text-slate-600 mt-1">
                    No super administrator exists yet. Claim the initial platform administrator account to unlock the Administration Console.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    setShowAdminSetup(true);
                  }}
                  className="px-3 py-2 text-xs font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-lg whitespace-nowrap shrink-0 self-start sm:self-center cursor-pointer"
                >
                  Initialize Admin
                </button>
              </div>
            )}

            <div className="bg-white border border-slate-200 rounded-xl p-5 sm:p-8">
              {error && (
                <div
                  role="alert"
                  className="mb-5 p-3.5 rounded-lg bg-red-50 border border-red-200 text-sm text-red-800 flex items-start gap-2.5"
                >
                  <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-red-700" />
                  <span>{error}</span>
                </div>
              )}

              {notice && (
                <div
                  role="status"
                  className="mb-5 p-3.5 rounded-lg bg-emerald-50 border border-emerald-200 text-sm text-emerald-900 flex items-start gap-2.5"
                >
                  <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-700" />
                  <span>{notice}</span>
                </div>
              )}

              {/* One-Time Initial Admin Bootstrap Form (Admin Console Portal only) */}
              {isAdminPortal && showAdminSetup && !bootstrapInitialized ? (
                <form onSubmit={handleBootstrapAdmin} className="space-y-4">
                  <div className="mb-2">
                    <h2 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                      Initialize Platform Administrator
                    </h2>
                    <p className="text-sm text-slate-600 mt-1">
                      This one-time setup creates the primary <span className="font-mono text-xs">super_admin</span> account and permanently locks once completed.
                    </p>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                      <label htmlFor="admin-first" className="block text-xs font-medium text-slate-700 mb-1.5">
                        First name
                      </label>
                      <input
                        id="admin-first"
                        type="text"
                        required
                        value={firstName}
                        onChange={(e) => setFirstName(e.target.value)}
                        className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                      />
                    </div>
                    <div>
                      <label htmlFor="admin-last" className="block text-xs font-medium text-slate-700 mb-1.5">
                        Last name
                      </label>
                      <input
                        id="admin-last"
                        type="text"
                        required
                        value={lastName}
                        onChange={(e) => setLastName(e.target.value)}
                        className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                      />
                    </div>
                  </div>

                  <div>
                    <label htmlFor="admin-username" className="block text-xs font-medium text-slate-700 mb-1.5">
                      Administrator username
                    </label>
                    <input
                      id="admin-username"
                      type="text"
                      required
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      placeholder="admin.looma"
                      className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                    />
                  </div>

                  <div>
                    <label htmlFor="admin-email" className="block text-xs font-medium text-slate-700 mb-1.5">
                      Administrator email
                    </label>
                    <input
                      id="admin-email"
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="admin@looma.app"
                      className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                    />
                  </div>

                  <div>
                    <label htmlFor="admin-password" className="block text-xs font-medium text-slate-700 mb-1.5">
                      Password
                    </label>
                    <PasswordInput
                      id="admin-password"
                      required
                      minLength={MIN_PASSWORD_LENGTH}
                      autoComplete="new-password"
                      value={regPassword}
                      onChange={(e) => setRegPassword(e.target.value)}
                      placeholder="Minimum 8 characters"
                      className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                    />
                    <PasswordRequirements password={regPassword} />
                  </div>

                  {requiresBootstrapSecret && (
                    <div>
                      <label htmlFor="bootstrap-secret" className="block text-xs font-medium text-slate-700 mb-1.5">
                        Bootstrap secret
                      </label>
                      <PasswordInput
                        id="bootstrap-secret"
                        required
                        value={bootstrapSecret}
                        onChange={(e) => setBootstrapSecret(e.target.value)}
                        className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                      />
                    </div>
                  )}

                  <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3 pt-2">
                    <button
                      type="submit"
                      disabled={submitting}
                      className="flex-1 py-2.5 px-4 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg transition-colors cursor-pointer"
                    >
                      {submitting ? 'Initializing...' : 'Create Administrator Account'}
                    </button>
                    <button
                      type="button"
                      onClick={() => setShowAdminSetup(false)}
                      className="py-2.5 px-4 text-sm font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors cursor-pointer"
                    >
                      Cancel
                    </button>
                  </div>
                </form>
              ) : mode === 'login' || isAdminPortal ? (
                mfaTicket ? (
                  <form onSubmit={handleMfaSubmit} className="space-y-4">
                    <div>
                      <h2 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                        Two-Step Verification
                      </h2>
                      <p className="text-sm text-slate-600 mt-1">
                        {useRecoveryCode
                          ? 'Enter one of your single-use recovery codes to complete sign-in.'
                          : 'Enter the 6-digit code from your authenticator app.'}
                      </p>
                    </div>

                    <div>
                      <label htmlFor="mfa-code" className="block text-xs font-medium text-slate-700 mb-1.5">
                        {useRecoveryCode ? 'Recovery code' : '6-digit verification code'}
                      </label>
                      <input
                        id="mfa-code"
                        type="text"
                        required
                        autoComplete="one-time-code"
                        value={mfaCode}
                        onChange={(e) => setMfaCode(e.target.value)}
                        placeholder={useRecoveryCode ? 'XXXXX-XXXXX' : '000000'}
                        className="w-full px-3.5 py-2.5 text-base font-mono tracking-widest border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                      />
                    </div>

                    <button
                      type="submit"
                      disabled={submitting}
                      className="w-full py-2.5 px-4 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg transition-colors cursor-pointer"
                    >
                      {submitting ? 'Verifying...' : 'Verify and Sign In'}
                    </button>

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-2 text-xs text-slate-600">
                      <button
                        type="button"
                        onClick={() => {
                          setUseRecoveryCode((v) => !v);
                          setMfaCode('');
                        }}
                        className="text-[#1D4ED8] hover:underline cursor-pointer"
                      >
                        {useRecoveryCode ? 'Use authenticator code instead' : 'Use a recovery code'}
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setMfaTicket(null);
                          setError(null);
                        }}
                        className="text-slate-600 hover:text-slate-900 cursor-pointer"
                      >
                        Back to password
                      </button>
                    </div>
                  </form>
                ) : (
                  <form onSubmit={handleLoginSubmit} className="space-y-4">
                    <div className="mb-2">
                      <h2 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                        {isAdminPortal ? 'Administration Console Sign In' : 'Sign in to Looma'}
                      </h2>
                      <p className="text-sm text-slate-600 mt-1">
                        {isAdminPortal
                          ? 'Authorized Looma identity and security administrators only.'
                          : 'Sign in to manage your Looma account and connected applications.'}
                      </p>
                    </div>

                    <div>
                      <label htmlFor="login-identifier" className="block text-xs font-medium text-slate-700 mb-1.5">
                        Email address or username
                      </label>
                      <input
                        id="login-identifier"
                        type="text"
                        required
                        autoComplete="username"
                        value={identifier}
                        onChange={(e) => setIdentifier(e.target.value)}
                        placeholder="name@domain.com or username"
                        className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                      />
                    </div>

                    <div>
                      <div className="flex items-center justify-between mb-1.5">
                        <label htmlFor="login-password" className="text-xs font-medium text-slate-700">
                          Password
                        </label>
                        <button
                          type="button"
                          onClick={() => navigate('/recovery')}
                          className="text-xs font-medium text-[#1D4ED8] hover:underline cursor-pointer"
                        >
                          Forgot password?
                        </button>
                      </div>
                      <PasswordInput
                        id="login-password"
                        required
                        minLength={MIN_PASSWORD_LENGTH}
                        autoComplete="current-password"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                      />
                    </div>

                    <button
                      type="submit"
                      disabled={submitting}
                      className="w-full py-2.5 px-4 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg transition-colors inline-flex items-center justify-center gap-2 cursor-pointer"
                    >
                      <span>{submitting ? 'Signing in...' : 'Sign In'}</span>
                      <ArrowRight className="w-4 h-4" />
                    </button>

                    <div className="relative py-2">
                      <div className="absolute inset-0 flex items-center">
                        <div className="w-full border-t border-slate-200" />
                      </div>
                      <div className="relative flex justify-center text-xs">
                        <span className="bg-white px-3 text-slate-500">or sign in without a password</span>
                      </div>
                    </div>

                    <button
                      type="button"
                      disabled={submitting}
                      onClick={handlePasskeySignIn}
                      className="w-full py-2.5 px-4 text-sm font-medium text-[#0F172A] bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors inline-flex items-center justify-center gap-2 cursor-pointer"
                    >
                      <KeyRound className="w-4 h-4 text-slate-600" />
                      <span>Sign in with a Passkey</span>
                    </button>

                    {!isAdminPortal && (
                      <p className="text-xs text-slate-600 text-center pt-2">
                        New to Looma?{' '}
                        <button
                          type="button"
                          onClick={() => navigate('/register')}
                          className="font-medium text-[#1D4ED8] hover:underline cursor-pointer"
                        >
                          Create your Looma identity
                        </button>
                      </p>
                    )}
                  </form>
                )
              ) : mode === 'register' || mode === 'developer-register' ? (
                <form onSubmit={handleRegisterSubmit} className="space-y-4">
                  <div className="mb-2">
                    <h2 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                      {isDeveloperRegister
                        ? 'Create a Looma Developer account'
                        : 'Create your Looma identity'}
                    </h2>
                    <p className="text-sm text-slate-600 mt-1">
                      {isDeveloperRegister
                        ? 'Create your Looma Developer account to register and manage apps.'
                        : 'Create your Looma account to sign in across connected apps.'}
                    </p>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                      <label htmlFor="reg-first" className="block text-xs font-medium text-slate-700 mb-1.5">
                        First name
                      </label>
                      <input
                        id="reg-first"
                        type="text"
                        required
                        value={firstName}
                        onChange={(e) => setFirstName(e.target.value)}
                        className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                      />
                    </div>
                    <div>
                      <label htmlFor="reg-last" className="block text-xs font-medium text-slate-700 mb-1.5">
                        Last name
                      </label>
                      <input
                        id="reg-last"
                        type="text"
                        required
                        value={lastName}
                        onChange={(e) => setLastName(e.target.value)}
                        className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                      />
                    </div>
                  </div>

                  <div>
                    <div className="flex items-center justify-between mb-1.5">
                      <label htmlFor="reg-username" className="text-xs font-medium text-slate-700">
                        Username
                      </label>
                      {usernameStatus === 'available' && (
                        <span className="text-xs text-emerald-700 font-medium">Available</span>
                      )}
                      {usernameStatus === 'taken' && (
                        <span className="text-xs text-red-700 font-medium">Already taken</span>
                      )}
                    </div>
                    <input
                      id="reg-username"
                      type="text"
                      required
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      placeholder="alex.rivera"
                      className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                    />
                  </div>

                  <div>
                    <label htmlFor="reg-email" className="block text-xs font-medium text-slate-700 mb-1.5">
                      Primary email address
                    </label>
                    <input
                      id="reg-email"
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="alex@example.com"
                      className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                    />
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                      <label htmlFor="reg-dob" className="block text-xs font-medium text-slate-700 mb-1.5">
                        Date of birth
                      </label>
                      <input
                        id="reg-dob"
                        type="date"
                        value={dateOfBirth}
                        onChange={(e) => setDateOfBirth(e.target.value)}
                        className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                      />
                    </div>
                    <div>
                      <label htmlFor="reg-type" className="block text-xs font-medium text-slate-700 mb-1.5">
                        Identity type
                      </label>
                      <select
                        id="reg-type"
                        value={accountType}
                        onChange={(e) => setAccountType(e.target.value as 'personal' | 'business')}
                        className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                      >
                        <option value="personal">Personal Identity</option>
                        <option value="business">Business Identity</option>
                      </select>
                    </div>
                  </div>

                  {accountType === 'business' && (
                    <div>
                      <label htmlFor="reg-biz" className="block text-xs font-medium text-slate-700 mb-1.5">
                        Organization / business name
                      </label>
                      <input
                        id="reg-biz"
                        type="text"
                        required
                        value={businessName}
                        onChange={(e) => setBusinessName(e.target.value)}
                        placeholder="Acme Studio LLC"
                        className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                      />
                    </div>
                  )}

                  <div>
                    <label htmlFor="reg-password" className="block text-xs font-medium text-slate-700 mb-1.5">
                      Password
                    </label>
                    <PasswordInput
                      id="reg-password"
                      required
                      minLength={MIN_PASSWORD_LENGTH}
                      autoComplete="new-password"
                      value={regPassword}
                      onChange={(e) => setRegPassword(e.target.value)}
                      placeholder="Minimum 8 characters"
                      className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                    />
                    <PasswordRequirements password={regPassword} />
                  </div>

                  <button
                    type="submit"
                    disabled={submitting || usernameStatus === 'taken'}
                    className="w-full py-2.5 px-4 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg transition-colors cursor-pointer"
                  >
                    {submitting
                      ? 'Creating account...'
                      : isDeveloperRegister
                      ? 'Create Developer Account'
                      : 'Create Looma Account'}
                  </button>

                  <p className="text-xs text-slate-600 text-center pt-1">
                    {isDeveloperRegister ? 'Already have a Developer account? ' : 'Already have an account? '}
                    <button
                      type="button"
                      onClick={() => navigate(isDeveloperRegister ? '/developer' : '/login')}
                      className="font-medium text-[#1D4ED8] hover:underline cursor-pointer"
                    >
                      {isDeveloperRegister ? 'Return to Developer Platform' : 'Sign in'}
                    </button>
                  </p>
                </form>
              ) : mode === 'recovery' ? (
                <div className="space-y-6">
                  <div>
                    <h2 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                      Account Recovery
                    </h2>
                    <p className="text-sm text-slate-600 mt-1">
                      Request a secure password reset link or complete an active recovery token.
                    </p>
                  </div>

                  <form onSubmit={handleForgotPassword} className="space-y-3 pb-5 border-b border-slate-200">
                    <label htmlFor="rec-email" className="block text-xs font-medium text-slate-700">
                      Request reset link via email
                    </label>
                    <div className="flex flex-col sm:flex-row gap-2">
                      <input
                        id="rec-email"
                        type="email"
                        required
                        value={recoveryEmail}
                        onChange={(e) => setRecoveryEmail(e.target.value)}
                        placeholder="you@domain.com"
                        className="flex-1 min-w-0 px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                      />
                      <button
                        type="submit"
                        disabled={submitting}
                        className="px-4 py-2.5 text-sm font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        Send Link
                      </button>
                    </div>
                    {devResetToken && (
                      <p className="text-xs text-slate-600 font-mono bg-slate-50 border border-slate-200 rounded p-2.5 break-all">
                        Dev SMTP token populated below: {devResetToken}
                      </p>
                    )}
                  </form>

                  <form onSubmit={handleResetPassword} className="space-y-4">
                    <div>
                      <label htmlFor="rec-token" className="block text-xs font-medium text-slate-700 mb-1.5">
                        Recovery token
                      </label>
                      <input
                        id="rec-token"
                        type="text"
                        required
                        value={resetToken}
                        onChange={(e) => setResetToken(e.target.value)}
                        placeholder="Paste token from recovery email"
                        className="w-full px-3.5 py-2.5 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                      />
                    </div>
                    <div>
                      <label htmlFor="rec-newpass" className="block text-xs font-medium text-slate-700 mb-1.5">
                        New password
                      </label>
                      <PasswordInput
                        id="rec-newpass"
                        required
                        minLength={MIN_PASSWORD_LENGTH}
                        autoComplete="new-password"
                        value={newPassword}
                        onChange={(e) => setNewPassword(e.target.value)}
                        placeholder="Minimum 8 characters with letters, number, symbol"
                        className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                      />
                      <PasswordRequirements password={newPassword} />
                    </div>
                    <button
                      type="submit"
                      disabled={submitting}
                      className="w-full py-2.5 px-4 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg transition-colors cursor-pointer"
                    >
                      {submitting ? 'Updating...' : 'Reset Password & Revoke Old Sessions'}
                    </button>
                  </form>
                </div>
              ) : (
                <div className="space-y-5">
                  <div>
                    <h2 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                      Email Verification
                    </h2>
                    <p className="text-sm text-slate-600 mt-1">
                      Confirm ownership of your email address to secure account recovery and SSO grants.
                    </p>
                  </div>

                  {verifySuccessEmail ? (
                    <div className="p-4 rounded-lg bg-emerald-50 border border-emerald-200 space-y-3">
                      <div className="flex items-center gap-2 text-emerald-800 font-medium text-sm">
                        <ShieldCheck className="w-4 h-4" />
                        <span>Email address verified</span>
                      </div>
                      <p className="text-sm text-emerald-900">
                        <span className="font-mono">{verifySuccessEmail}</span> is now verified on your Looma identity.
                      </p>
                      <button
                        type="button"
                        onClick={() => navigate('/account')}
                        className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
                      >
                        Continue to Dashboard
                      </button>
                    </div>
                  ) : (
                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        handleVerifyEmailToken(verifyToken);
                      }}
                      className="space-y-4"
                    >
                      <div>
                        <label htmlFor="verify-token" className="block text-xs font-medium text-slate-700 mb-1.5">
                          Verification token
                        </label>
                        <input
                          id="verify-token"
                          type="text"
                          required
                          value={verifyToken}
                          onChange={(e) => setVerifyToken(e.target.value)}
                          placeholder="Paste token from verification email"
                          className="w-full px-3.5 py-2.5 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                        />
                      </div>
                      <button
                        type="submit"
                        disabled={submitting}
                        className="w-full py-2.5 px-4 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg inline-flex items-center justify-center gap-2 cursor-pointer"
                      >
                        <Mail className="w-4 h-4" />
                        <span>{submitting ? 'Verifying...' : 'Verify Email Address'}</span>
                      </button>
                    </form>
                  )}
                </div>
              )}
            </div>
          </div>
        </section>
      </main>
    </div>
  );
};
