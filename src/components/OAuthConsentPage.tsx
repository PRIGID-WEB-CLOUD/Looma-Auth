import React, { useEffect, useState } from 'react';
import { Check, ExternalLink, ShieldAlert, ShieldCheck } from 'lucide-react';
import { apiRequest, type ApiError } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import { LoomaWordmark } from './LoomaBrand';

interface OAuthConsentPageProps {
  searchParams: URLSearchParams;
  navigate: (path: string) => void;
}

interface ConsentContext {
  client: {
    id: string;
    clientId: string;
    name: string;
    description: string;
    homepageUrl: string;
    clientType: 'first_party' | 'third_party';
    ecosystemAppKey: string | null;
  };
  redirectUri: string;
  scopes: Array<{ scope: string; description: string }>;
  state: string;
  codeChallenge: string;
  nonce: string | null;
}

export const OAuthConsentPage: React.FC<OAuthConsentPageProps> = ({ searchParams, navigate }) => {
  const { user, loading: authLoading } = useAuth();
  const [context, setContext] = useState<ConsentContext | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const queryString = searchParams.toString();

  useEffect(() => {
    let active = true;
    setError(null);
    apiRequest<ConsentContext>(`/api/v1/oauth/authorize/context?${queryString}`)
      .then((res) => {
        if (active) setContext(res);
      })
      .catch((err) => {
        if (active) setError((err as ApiError).message || 'Invalid authorization request.');
      });
    return () => {
      active = false;
    };
  }, [queryString]);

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

  return (
    <div className="min-h-screen bg-[#FAFAFB] flex flex-col">
      <header className="h-16 bg-white border-b border-slate-200 px-6 flex items-center justify-between">
        <LoomaWordmark onClick={() => navigate('/account')} />
        <span className="text-xs text-slate-500">Looma Single Sign-On</span>
      </header>

      <main className="flex-1 flex items-center justify-center p-6">
        <div className="w-full max-w-[520px] bg-white border border-slate-200 rounded-xl p-6 sm:p-8">
          {error ? (
            <div className="space-y-4">
              <div className="flex items-start gap-3 p-4 rounded-lg bg-red-50 border border-red-200 text-red-900">
                <ShieldAlert className="w-5 h-5 shrink-0 mt-0.5 text-red-700" />
                <div>
                  <h1 className="text-base font-semibold">Authorization Request Rejected</h1>
                  <p className="text-sm mt-1">{error}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => navigate('/account')}
                className="px-4 py-2 text-sm font-medium text-white bg-[#0F172A] rounded-lg cursor-pointer"
              >
                Return to Account Center
              </button>
            </div>
          ) : !context || authLoading ? (
            <div className="py-8 text-center text-sm text-slate-500">
              Validating OAuth 2.0 client and PKCE challenge...
            </div>
          ) : !user ? (
            <div className="space-y-5">
              <div>
                <p className="text-xs text-slate-500">
                  {context.client.clientType === 'first_party'
                    ? 'Official Looma Application'
                    : 'Verified Third-Party Application'}
                </p>
                <h1 className="text-2xl font-semibold text-[#0F172A] mt-1">
                  Sign in to continue to {context.client.name}
                </h1>
                <p className="text-sm text-slate-600 mt-1.5">{context.client.description}</p>
              </div>
              <button
                type="button"
                onClick={() =>
                  navigate(
                    `/login?returnTo=${encodeURIComponent(`/oauth/consent?${queryString}`)}`
                  )
                }
                className="w-full py-2.5 px-4 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
              >
                Sign in with Looma Auth
              </button>
            </div>
          ) : (
            <div className="space-y-6">
              <div>
                <div className="flex items-center gap-2 text-xs text-slate-500">
                  <ShieldCheck className="w-4 h-4 text-emerald-700" />
                  <span>
                    {context.client.clientType === 'first_party'
                      ? 'Official Looma Ecosystem Application'
                      : 'Approved Third-Party Application'}
                  </span>
                </div>
                <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A] mt-2">
                  Authorize {context.client.name}
                </h1>
                {context.client.description && (
                  <p className="text-sm text-slate-600 mt-1">{context.client.description}</p>
                )}
              </div>

              <div className="p-4 rounded-lg bg-[#F4F6F8] border border-slate-200 flex items-center justify-between gap-4">
                <div>
                  <p className="text-xs text-slate-500">Signing in as</p>
                  <p className="text-sm font-semibold text-[#0F172A] mt-0.5">{user.displayName}</p>
                  <p className="text-xs text-slate-600 font-mono">
                    {user.email} · {user.loomaUid}
                  </p>
                </div>
                <div className="text-right text-xs text-slate-500">
                  <p>{user.accountType === 'business' ? 'Business Identity' : 'Personal Identity'}</p>
                  {user.businessName && (
                    <p className="font-medium text-slate-800 mt-0.5">{user.businessName}</p>
                  )}
                </div>
              </div>

              <div>
                <h2 className="text-xs font-semibold text-slate-700 mb-3">
                  Requested permissions ({context.scopes.length})
                </h2>
                <ul className="divide-y divide-slate-200 border border-slate-200 rounded-lg">
                  {context.scopes.map((item) => (
                    <li key={item.scope} className="p-3 flex items-start gap-3">
                      <Check className="w-4 h-4 text-[#1D4ED8] shrink-0 mt-0.5" />
                      <div>
                        <p className="text-sm text-[#0F172A]">{item.description}</p>
                        <p className="text-xs font-mono text-slate-500 mt-0.5">{item.scope}</p>
                      </div>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="text-xs text-slate-500 space-y-1">
                <p className="flex items-center gap-1.5">
                  <ExternalLink className="w-3.5 h-3.5" />
                  <span>Redirects to:</span>
                  <span className="font-mono text-slate-700 break-all">{context.redirectUri}</span>
                </p>
                <p>You can revoke this application&apos;s access at any time in Connected Applications.</p>
              </div>

              <div className="flex items-center gap-3 pt-2">
                <button
                  type="button"
                  disabled={submitting}
                  onClick={() => submitDecision('deny')}
                  className="flex-1 py-2.5 px-4 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer"
                >
                  Deny
                </button>
                <button
                  type="button"
                  disabled={submitting}
                  onClick={() => submitDecision('approve')}
                  className="flex-1 py-2.5 px-4 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg cursor-pointer"
                >
                  {submitting ? 'Authorizing...' : 'Allow Access'}
                </button>
              </div>
            </div>
          )}
        </div>
      </main>
    </div>
  );
};
