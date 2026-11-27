import React, { useEffect, useState } from 'react';
import {
  Check,
  ChevronLeft,
  ChevronRight,
  Lock,
  ShieldAlert,
  UserPlus,
} from 'lucide-react';
import { apiRequest, type ApiError } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { LoomaAuthButton, LoomaLogoMark, UserAvatar } from './LoomaBrand';

interface OAuthConsentPageProps {
  searchParams: URLSearchParams;
  navigate: (path: string) => void;
}

interface ConsentScopeItem {
  scope: string;
  title: string;
  description: string;
  required: boolean;
}

interface ConsentContext {
  client: {
    clientId: string;
    name: string;
    description: string;
    homepageUrl: string;
    logoUrl: string | null;
    clientType: 'first_party' | 'third_party';
    isDeveloperPortal: boolean;
  };
  redirectUri: string;
  redirectHost: string;
  scopes: ConsentScopeItem[];
  rolePolicy: {
    requiresDeveloperRole: boolean;
    eligible: boolean;
    denialReason: string | null;
  };
  existingGrant: {
    grantedAt: string;
  } | null;
  prompt: string | null;
  state: string;
  codeChallenge: string;
  nonce: string | null;
}

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'LA';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

const AppBrandIcon: React.FC<{ name: string; logoUrl: string | null; size?: 'sm' | 'md' }> = ({
  name,
  logoUrl,
  size = 'md',
}) => {
  const [imgFailed, setImgFailed] = useState(false);
  const dim = size === 'sm' ? 'w-9 h-9 text-xs' : 'w-12 h-12 text-sm';

  if (logoUrl && !imgFailed && logoUrl.startsWith('https://')) {
    return (
      <img
        src={logoUrl}
        alt={`${name} icon`}
        referrerPolicy="no-referrer"
        onError={() => setImgFailed(true)}
        className={`${dim} rounded-xl object-cover border border-slate-200 bg-white shrink-0`}
      />
    );
  }

  return (
    <div
      aria-hidden="true"
      className={`${dim} rounded-xl bg-slate-900 text-white font-semibold flex items-center justify-center shrink-0`}
    >
      {getInitials(name)}
    </div>
  );
};

export const OAuthConsentPage: React.FC<OAuthConsentPageProps> = ({ searchParams, navigate }) => {
  const { user, loading: authLoading, signOut } = useAuth();
  const [context, setContext] = useState<ConsentContext | null>(null);
  const [selectedScopes, setSelectedScopes] = useState<string[]>([]);
  const [step, setStep] = useState<'chooser' | 'consent'>(() =>
    searchParams.get('step') === 'consent' ? 'consent' : 'chooser'
  );
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const queryString = searchParams.toString();

  useEffect(() => {
    let active = true;
    setError(null);
    apiRequest<ConsentContext>(`/api/v1/oauth/authorize/context?${queryString}`)
      .then((res) => {
        if (!active) return;
        setContext(res);
        setSelectedScopes(res.scopes.map((s) => s.scope));
      })
      .catch((err) => {
        if (active) setError((err as ApiError).message || 'Invalid authorization request.');
      });
    return () => {
      active = false;
    };
  }, [queryString, user?.id]);

  const toggleOptionalScope = (item: ConsentScopeItem) => {
    if (item.required) return;
    setSelectedScopes((prev) =>
      prev.includes(item.scope) ? prev.filter((s) => s !== item.scope) : [...prev, item.scope]
    );
  };

  function buildReturnToConsentUrl(): string {
    const nextParams = new URLSearchParams(queryString);
    nextParams.set('step', 'consent');
    return `/oauth/consent?${nextParams.toString()}`;
  }

  async function handleSwitchAccount() {
    setSubmitting(true);
    await signOut();
    setSubmitting(false);
    navigate(`/login?returnTo=${encodeURIComponent(buildReturnToConsentUrl())}`);
  }

  async function submitDecision(decision: 'approve' | 'deny') {
    if (!context) return;
    setSubmitting(true);
    setError(null);
    try {
      const res = await apiRequest<{ redirectUrl: string }>('/api/v1/oauth/authorize/decision', {
        method: 'POST',
        body: {
          decision,
          client_id: context.client.clientId,
          redirect_uri: context.redirectUri,
          response_type: 'code',
          scope: context.scopes.map((s) => s.scope).join(' '),
          approved_scopes: decision === 'approve' ? selectedScopes : undefined,
          state: context.state,
          code_challenge: context.codeChallenge,
          code_challenge_method: 'S256',
          nonce: context.nonce,
        },
      });

      const target = new URL(res.redirectUrl);
      if (target.origin === window.location.origin) {
        navigate(`${target.pathname}${target.search}`);
      } else {
        window.location.assign(res.redirectUrl);
      }
    } catch (err) {
      setError((err as ApiError).message || 'Unable to process authorization decision.');
      setSubmitting(false);
    }
  }

  const roleEligible = context ? context.rolePolicy.eligible : false;

  return (
    <div className="min-h-screen bg-[#FAFAFB] text-[#0F172A] flex flex-col items-center justify-center p-4 sm:p-6 overflow-x-clip w-full">
      <div className="w-full max-w-[460px] bg-white border border-slate-200 rounded-xl overflow-hidden">
        {/* Google-style minimalist Auth Provider Top Strip */}
        <div className="px-5 sm:px-6 py-3.5 border-b border-slate-200 flex items-center justify-between gap-3">
          <div className="inline-flex items-center gap-2.5 min-w-0">
            <LoomaLogoMark className="w-5 h-5 shrink-0" />
            <span className="text-xs font-medium text-slate-700 truncate">
              Sign in with Looma
            </span>
          </div>
          {step === 'consent' && user && context && (
            <button
              type="button"
              onClick={() => setStep('chooser')}
              className="inline-flex items-center gap-1 text-xs font-medium text-slate-500 hover:text-[#0F172A] cursor-pointer shrink-0"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
              <span>Accounts</span>
            </button>
          )}
        </div>

        {error && !context ? (
          <div className="p-6 sm:p-8 space-y-5">
            <div className="flex items-start gap-3 p-4 rounded-lg bg-red-50 border border-red-200 text-red-900">
              <ShieldAlert className="w-5 h-5 shrink-0 mt-0.5 text-red-700" />
              <div>
                <h1 className="text-base font-semibold">Unable to continue</h1>
                <p className="text-sm mt-1">{error}</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => navigate('/login')}
              className="w-full py-2.5 px-4 text-sm font-medium text-white bg-[#0F172A] hover:bg-slate-800 rounded-lg cursor-pointer"
            >
              Return to Sign In
            </button>
          </div>
        ) : !context || authLoading ? (
          <div className="p-10 text-center text-sm text-slate-500">
            Preparing sign-in request...
          </div>
        ) : !user ? (
          /* Step 1 (Unauthenticated): Google-style Sign-In Button Entry Card */
          <div className="p-6 sm:p-8 space-y-6">
            <div className="flex flex-col items-center text-center space-y-3">
              <AppBrandIcon name={context.client.name} logoUrl={context.client.logoUrl} />
              <div className="space-y-1">
                <h1 className="text-xl font-semibold tracking-tight text-[#0F172A] text-balance">
                  Sign in to {context.client.name}
                </h1>
                <p className="text-sm text-slate-600">
                  Continue with your Looma Account
                </p>
              </div>
              {context.client.description && (
                <p className="text-xs text-slate-500 leading-relaxed max-w-sm">
                  {context.client.description}
                </p>
              )}
            </div>

            <div className="space-y-3">
              <LoomaAuthButton
                label="Continue with Looma"
                variant="light"
                onClick={() =>
                  navigate(`/login?returnTo=${encodeURIComponent(buildReturnToConsentUrl())}`)
                }
              />
            </div>

            <p className="text-xs text-slate-500 text-center leading-relaxed pt-2 border-t border-slate-100">
              You&apos;ll review what {context.client.name} can access before anything is shared.
            </p>
          </div>
        ) : step === 'chooser' ? (
          /* Step 1 (Authenticated): Google-style Account Chooser -> click opens Full Consent Page */
          <div className="p-6 sm:p-8 space-y-6">
            <div className="flex flex-col items-center text-center space-y-3">
              <AppBrandIcon name={context.client.name} logoUrl={context.client.logoUrl} />
              <div className="space-y-1">
                <h1 className="text-xl font-semibold tracking-tight text-[#0F172A] text-balance">
                  Choose an account
                </h1>
                <p className="text-sm text-slate-600">
                  to continue to <span className="font-medium text-[#0F172A]">{context.client.name}</span>
                </p>
              </div>
            </div>

            <div className="border border-slate-200 rounded-xl divide-y divide-slate-200 overflow-hidden">
              <button
                type="button"
                onClick={() => setStep('consent')}
                className="w-full px-4 py-3.5 min-h-[60px] flex items-center justify-between gap-3 text-left hover:bg-slate-50 transition-colors cursor-pointer"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <UserAvatar name={user.displayName} avatarUrl={user.avatarUrl} size="sm" />
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-[#0F172A] truncate">
                      {user.displayName}
                    </p>
                    <p className="text-xs text-slate-500 truncate">{user.email}</p>
                  </div>
                </div>
                <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
              </button>

              <button
                type="button"
                disabled={submitting}
                onClick={handleSwitchAccount}
                className="w-full px-4 py-3 min-h-[48px] flex items-center gap-3 text-left text-sm font-medium text-slate-700 hover:bg-slate-50 transition-colors cursor-pointer"
              >
                <div className="w-9 h-9 rounded-full bg-slate-100 text-slate-600 flex items-center justify-center shrink-0">
                  <UserPlus className="w-4 h-4" />
                </div>
                <span>Use another account</span>
              </button>
            </div>

            <p className="text-xs text-slate-500 leading-relaxed text-center">
              Selecting your account opens the permission review screen for{' '}
              <span className="font-medium text-slate-700">{context.client.name}</span>.
            </p>
          </div>
        ) : (
          /* Step 2: Clean Full Consent Page (Google-style) */
          <div className="p-6 sm:p-7 space-y-5">
            <div className="flex flex-col items-center text-center space-y-2.5">
              <AppBrandIcon name={context.client.name} logoUrl={context.client.logoUrl} />
              <h1 className="text-xl font-semibold tracking-tight text-[#0F172A] text-balance">
                {context.client.name} wants to access your Looma Account
              </h1>
              <button
                type="button"
                disabled={submitting}
                onClick={() => setStep('chooser')}
                className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full border border-slate-200 bg-[#FAFAFB] hover:bg-slate-100 text-xs text-slate-700 max-w-full cursor-pointer"
              >
                <UserAvatar name={user.displayName} avatarUrl={user.avatarUrl} size="xs" />
                <span className="truncate">{user.email}</span>
              </button>
            </div>

            {error && (
              <div
                role="alert"
                className="p-3.5 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800 flex items-start gap-2.5"
              >
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-red-700" />
                <span>{error}</span>
              </div>
            )}

            {!roleEligible && (
              <div
                role="alert"
                className="p-3.5 rounded-lg bg-red-50 border border-red-200 text-xs text-red-900 flex items-start gap-2.5"
              >
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-red-700" />
                <div className="space-y-1">
                  <p className="font-semibold">Account cannot access {context.client.name}</p>
                  <p className="leading-relaxed text-red-800">
                    {context.rolePolicy.denialReason ||
                      `This account does not have permission to sign in to ${context.client.name}.`}
                  </p>
                </div>
              </div>
            )}

            <div className="space-y-2.5">
              <p className="text-xs font-medium text-slate-700">
                This will allow {context.client.name} to:
              </p>
              <ul className="divide-y divide-slate-200 border border-slate-200 rounded-lg">
                {context.scopes.map((item) => {
                  const checked = selectedScopes.includes(item.scope);
                  return (
                    <li key={item.scope} className="px-3.5 py-3">
                      <label
                        className={`flex items-start gap-3 ${
                          item.required ? 'cursor-default' : 'cursor-pointer'
                        }`}
                      >
                        {item.required ? (
                          <span
                            aria-hidden="true"
                            className="mt-0.5 w-4 h-4 rounded bg-slate-100 border border-slate-300 text-slate-700 flex items-center justify-center shrink-0"
                          >
                            <Check className="w-3 h-3" />
                          </span>
                        ) : (
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={!roleEligible || submitting}
                            onChange={() => toggleOptionalScope(item)}
                            className="mt-0.5 h-4 w-4 rounded border-slate-300 text-[#1D4ED8] focus:ring-[#1D4ED8] shrink-0"
                          />
                        )}
                        <div className="min-w-0">
                          <p className="text-sm font-medium text-[#0F172A] leading-snug">
                            {item.title}
                          </p>
                          <p className="text-xs text-slate-600 mt-0.5 leading-relaxed">
                            {item.description}
                          </p>
                        </div>
                      </label>
                    </li>
                  );
                })}
              </ul>
            </div>

            <div className="space-y-3 pt-1">
              <p className="text-xs text-slate-500 leading-relaxed flex items-start gap-2">
                <Lock className="w-3.5 h-3.5 shrink-0 mt-0.5 text-slate-400" />
                <span>
                  Make sure you trust {context.client.name}. Your Looma password is never shared, and you can revoke access anytime in your Looma account.
                </span>
              </p>

              <div className="flex flex-col-reverse sm:flex-row items-stretch sm:items-center gap-2.5 pt-1">
                <button
                  type="button"
                  disabled={submitting}
                  onClick={() => submitDecision('deny')}
                  className="sm:flex-1 min-h-[44px] px-4 py-2.5 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={submitting || !roleEligible || selectedScopes.length === 0}
                  onClick={() => submitDecision('approve')}
                  className="sm:flex-1 min-h-[44px] py-2.5 px-4 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-45 disabled:cursor-not-allowed rounded-lg cursor-pointer"
                >
                  {submitting ? 'Continuing...' : 'Continue'}
                </button>
              </div>
            </div>
          </div>
        )}
      </div>

      {context && (
        <p className="mt-4 text-xs text-slate-500 text-center">
          Protected by Looma Auth · Redirects to {context.redirectHost}
        </p>
      )}
    </div>
  );
};
