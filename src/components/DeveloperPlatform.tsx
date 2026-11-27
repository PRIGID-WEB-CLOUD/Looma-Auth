import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldOff,
} from 'lucide-react';
import { apiRequest, formatEventLabel, formatTimestamp, type ApiError } from '../lib/api';
import { createPkcePair, createRandomState } from '../lib/pkce';
import { WorkspaceShell, type NavItem } from './WorkspaceShell';

const DEV_NAV: NavItem[] = [
  { id: 'clients', label: 'Registered Applications', group: 'OAuth 2.0 & OIDC' },
  { id: 'register', label: 'Register Application', group: 'OAuth 2.0 & OIDC' },
  { id: 'tester', label: 'SSO Flow Tester (PKCE)', group: 'Verification' },
  { id: 'docs', label: 'OIDC Discovery & API Docs', group: 'Reference' },
];

interface DevClient {
  id: string;
  client_id: string;
  name: string;
  description: string;
  homepage_url: string;
  client_type: 'first_party' | 'third_party';
  is_confidential: boolean;
  allowed_scopes: string[];
  approval_status: 'approved' | 'pending_review' | 'suspended' | 'revoked';
  ecosystem_app_key: string | null;
  redirectUris: string[];
  activeGrants: number;
  canManage: boolean;
  created_at: string;
}

interface DeveloperPlatformProps {
  navigate: (path: string) => void;
  isOAuthCallback?: boolean;
  searchParams: URLSearchParams;
}

// In-memory PKCE handoff for same-SPA redirect callback testing (never persisted to localStorage)
let pendingPkceFlow: {
  clientId: string;
  redirectUri: string;
  codeVerifier: string;
  state: string;
} | null = null;

// Guard single-use authorization codes against React StrictMode double-effect invocation
const exchangedAuthCodes = new Set<string>();

function decodeJwtPayload(jwt: string): Record<string, unknown> | null {
  try {
    const parts = jwt.split('.');
    if (parts.length !== 3) return null;
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const json = atob(base64);
    return JSON.parse(json) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export const DeveloperPlatform: React.FC<DeveloperPlatformProps> = ({
  navigate,
  isOAuthCallback = false,
  searchParams,
}) => {
  const [activeTab, setActiveTab] = useState<string>(isOAuthCallback ? 'tester' : 'clients');
  const [clients, setClients] = useState<DevClient[]>([]);
  const [supportedScopes, setSupportedScopes] = useState<string[]>([]);
  const [selectedClientId, setSelectedClientId] = useState<string | null>(null);
  const [clientEvents, setClientEvents] = useState<
    Array<{ id: string; event_type: string; severity: string; ip_address: string; created_at: string }>
  >([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Register app form
  const [appName, setAppName] = useState('');
  const [appDesc, setAppDesc] = useState('');
  const [appHomepage, setAppHomepage] = useState('https://app.example.com');
  const [appConfidential, setAppConfidential] = useState(true);
  const [appRedirectsText, setAppRedirectsText] = useState(
    `${window.location.origin}/developer/oauth-callback`
  );
  const [appScopes, setAppScopes] = useState<string[]>(['openid', 'profile', 'email', 'offline_access']);
  const [freshCredential, setFreshCredential] = useState<{
    clientId: string;
    clientSecret: string | null;
    approvalStatus: string;
  } | null>(null);

  // Edit selected app form
  const [editRedirects, setEditRedirects] = useState('');
  const [editScopes, setEditScopes] = useState<string[]>([]);

  // Interactive PKCE SSO Tester state
  const [testerClientId, setTesterClientId] = useState('looma_social_web');
  const [testerScopes, setTesterScopes] = useState('openid profile email offline_access');
  const [callbackCode, setCallbackCode] = useState<string | null>(null);
  const [callbackError, setCallbackError] = useState<string | null>(null);
  const [tokenResult, setTokenResult] = useState<{
    access_token: string;
    id_token?: string;
    refresh_token?: string;
    expires_in: number;
    scope: string;
  } | null>(null);
  const [previousRefreshToken, setPreviousRefreshToken] = useState<string | null>(null);
  const [userInfoResult, setUserInfoResult] = useState<Record<string, unknown> | null>(null);

  // OIDC Docs live state
  const [discoveryDoc, setDiscoveryDoc] = useState<Record<string, unknown> | null>(null);
  const [jwksDoc, setJwksDoc] = useState<Record<string, unknown> | null>(null);

  const loadClients = useCallback(async () => {
    try {
      const res = await apiRequest<{ clients: DevClient[]; supportedScopes: string[] }>(
        '/api/v1/developer/clients'
      );
      setClients(res.clients);
      setSupportedScopes(res.supportedScopes);
      if (!selectedClientId && res.clients.length > 0) {
        setSelectedClientId(res.clients[0].id);
      }
    } catch (err) {
      setError((err as ApiError).message);
    }
  }, [selectedClientId]);

  useEffect(() => {
    loadClients();
  }, [loadClients]);

  const selectedClient = clients.find((c) => c.id === selectedClientId) || null;

  useEffect(() => {
    if (!selectedClient) return;
    setEditRedirects(selectedClient.redirectUris.join('\n'));
    setEditScopes(selectedClient.allowed_scopes || []);
    apiRequest<{ events: typeof clientEvents }>(`/api/v1/developer/clients/${selectedClient.id}/events`)
      .then((res) => setClientEvents(res.events))
      .catch(() => setClientEvents([]));
  }, [selectedClient]);

  useEffect(() => {
    if (activeTab !== 'docs') return;
    Promise.all([
      apiRequest<Record<string, unknown>>('/.well-known/openid-configuration'),
      apiRequest<Record<string, unknown>>('/.well-known/jwks.json'),
    ])
      .then(([disc, jwks]) => {
        setDiscoveryDoc(disc);
        setJwksDoc(jwks);
      })
      .catch(() => {});
  }, [activeTab]);

  // Handle OAuth redirect callback inside SPA
  useEffect(() => {
    if (!isOAuthCallback) return;
    setActiveTab('tester');
    const errParam = searchParams.get('error');
    const codeParam = searchParams.get('code');
    const stateParam = searchParams.get('state');

    if (errParam) {
      setCallbackError(searchParams.get('error_description') || errParam);
      return;
    }

    if (codeParam && pendingPkceFlow) {
      if (exchangedAuthCodes.has(codeParam)) {
        return;
      }
      if (stateParam && pendingPkceFlow.state !== stateParam) {
        setCallbackError('State parameter mismatch — possible CSRF attempt.');
        return;
      }
      exchangedAuthCodes.add(codeParam);
      const flow = pendingPkceFlow;
      pendingPkceFlow = null;
      window.history.replaceState({}, '', '/developer');
      setCallbackError(null);
      setCallbackCode(codeParam);
      setTesterClientId(flow.clientId);
      setBusy(true);
      apiRequest<{
        access_token: string;
        id_token?: string;
        refresh_token?: string;
        expires_in: number;
        scope: string;
      }>('/oauth/token', {
        method: 'POST',
        body: {
          grant_type: 'authorization_code',
          client_id: flow.clientId,
          code: codeParam,
          redirect_uri: flow.redirectUri,
          code_verifier: flow.codeVerifier,
        },
      })
        .then(async (tokens) => {
          setTokenResult(tokens);
          setPreviousRefreshToken(null);
          setNotice('Authorization code exchanged via PKCE S256. RS256 tokens issued.');
          const uiRes = await fetch('/oauth/userinfo', {
            headers: { Authorization: `Bearer ${tokens.access_token}` },
          });
          if (uiRes.ok) {
            setUserInfoResult((await uiRes.json()) as Record<string, unknown>);
          }
        })
        .catch((err) => {
          setCallbackError((err as ApiError).message || 'Token exchange failed.');
        })
        .finally(() => setBusy(false));
    }
  }, [isOAuthCallback, searchParams]);

  async function handleRegisterClient(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const redirectUris = appRedirectsText
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await apiRequest<{
        id: string;
        clientId: string;
        clientSecret: string | null;
        approvalStatus: string;
        message: string;
      }>('/api/v1/developer/clients', {
        method: 'POST',
        body: {
          name: appName,
          description: appDesc,
          homepageUrl: appHomepage,
          isConfidential: appConfidential,
          redirectUris,
          allowedScopes: appScopes,
        },
      });
      setFreshCredential({
        clientId: res.clientId,
        clientSecret: res.clientSecret,
        approvalStatus: res.approvalStatus,
      });
      setNotice(res.message);
      setAppName('');
      setAppDesc('');
      await loadClients();
      setSelectedClientId(res.id);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleUpdateSelectedClient(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedClient) return;
    setBusy(true);
    setError(null);
    try {
      const redirectUris = editRedirects
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      await apiRequest(`/api/v1/developer/clients/${selectedClient.id}`, {
        method: 'PATCH',
        body: { redirectUris, allowedScopes: editScopes },
      });
      setNotice('Application redirect URIs and scopes updated.');
      await loadClients();
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRotateSecret() {
    if (!selectedClient) return;
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ clientSecret: string }>(
        `/api/v1/developer/clients/${selectedClient.id}/rotate-secret`,
        { method: 'POST' }
      );
      setFreshCredential({
        clientId: selectedClient.client_id,
        clientSecret: res.clientSecret,
        approvalStatus: selectedClient.approval_status,
      });
      setNotice('Client secret rotated. Copy the new secret immediately; it will not be shown again.');
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeClientAccess() {
    if (!selectedClient) return;
    setBusy(true);
    setError(null);
    try {
      await apiRequest(`/api/v1/developer/clients/${selectedClient.id}/revoke-access`, {
        method: 'POST',
      });
      setNotice(`Revoked all active tokens and user grants for ${selectedClient.name}.`);
      await loadClients();
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function launchInteractiveSsoFlow() {
    setError(null);
    setCallbackError(null);
    setTokenResult(null);
    setUserInfoResult(null);
    const { codeVerifier, codeChallenge } = await createPkcePair();
    const state = createRandomState();
    const nonce = createRandomState();
    const redirectUri = `${window.location.origin}/developer/oauth-callback`;

    pendingPkceFlow = {
      clientId: testerClientId,
      redirectUri,
      codeVerifier,
      state,
    };

    const params = new URLSearchParams({
      client_id: testerClientId,
      redirect_uri: redirectUri,
      response_type: 'code',
      scope: testerScopes,
      state,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      nonce,
    });
    navigate(`/oauth/consent?${params.toString()}`);
  }

  async function testRefreshRotation() {
    if (!tokenResult?.refresh_token) return;
    setBusy(true);
    setError(null);
    try {
      const oldRt = tokenResult.refresh_token;
      const res = await apiRequest<typeof tokenResult>('/oauth/token', {
        method: 'POST',
        body: {
          grant_type: 'refresh_token',
          client_id: testerClientId,
          refresh_token: oldRt,
        },
      });
      setPreviousRefreshToken(oldRt);
      setTokenResult(res);
      setNotice('Refresh token rotated. A new refresh token and short-lived access token were issued.');
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function testReuseDetection() {
    if (!previousRefreshToken) return;
    setBusy(true);
    setError(null);
    try {
      await apiRequest('/oauth/token', {
        method: 'POST',
        body: {
          grant_type: 'refresh_token',
          client_id: testerClientId,
          refresh_token: previousRefreshToken,
        },
      });
    } catch (err) {
      setNotice(`Reuse protection verified: ${(err as ApiError).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function testRevokeAccessToken() {
    if (!tokenResult?.access_token) return;
    setBusy(true);
    setError(null);
    try {
      await apiRequest('/oauth/revoke', {
        method: 'POST',
        body: { token: tokenResult.access_token },
      });
      setNotice('Access token revoked via POST /oauth/revoke.');
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  const toggleScope = (scope: string, list: string[], setter: (v: string[]) => void) => {
    if (list.includes(scope)) setter(list.filter((s) => s !== scope));
    else setter([...list, scope]);
  };

  const approvedClients = clients.filter((c) => c.approval_status === 'approved');
  const activeMeta = DEV_NAV.find((n) => n.id === activeTab) || DEV_NAV[0];

  return (
    <WorkspaceShell
      workspace="developer"
      sectionTitle={activeMeta.label}
      navItems={DEV_NAV}
      activeNav={activeTab}
      onSelectNav={setActiveTab}
      navigate={navigate}
      primaryAction={
        <button
          type="button"
          onClick={() => setActiveTab('register')}
          className="px-3.5 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>Register App</span>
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

        {freshCredential && (
          <div className="bg-white border border-slate-300 rounded-xl p-5 space-y-2">
            <p className="text-sm font-semibold text-[#0F172A]">One-Time Application Credentials</p>
            <p className="text-xs text-slate-600">
              Store the client secret securely on your backend server. Looma stores only an Argon2id hash.
            </p>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1 text-xs font-mono">
              <div className="p-3 bg-[#F4F6F8] border border-slate-200 rounded-lg break-all">
                <span className="text-slate-500 block mb-1">client_id</span>
                {freshCredential.clientId}
              </div>
              {freshCredential.clientSecret && (
                <div className="p-3 bg-[#F4F6F8] border border-slate-200 rounded-lg break-all">
                  <span className="text-slate-500 block mb-1">client_secret (shown once)</span>
                  {freshCredential.clientSecret}
                </div>
              )}
            </div>
          </div>
        )}

        {activeTab === 'clients' && (
          <>
            <div>
              <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                OAuth 2.0 &amp; OpenID Connect Applications
              </h1>
              <p className="text-sm text-slate-600 mt-1">
                Manage Looma ecosystem clients and registered third-party integrations. Third-party apps require Looma security review before authorizing users.
              </p>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
              <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
                {clients.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => setSelectedClientId(c.id)}
                    className={`w-full text-left p-4 transition-colors cursor-pointer ${
                      c.id === selectedClientId ? 'bg-[#1D4ED8]/5' : 'hover:bg-slate-50'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-semibold text-[#0F172A]">{c.name}</span>
                      <span
                        className={`text-xs font-medium ${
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
                    <p className="text-xs font-mono text-slate-500 mt-1 truncate">{c.client_id}</p>
                    <p className="text-xs text-slate-500 mt-1 tabular-nums">
                      {c.client_type === 'first_party' ? 'First-Party Ecosystem' : 'Third-Party'} ·{' '}
                      {c.activeGrants} active grants
                    </p>
                  </button>
                ))}
              </div>

              <div className="lg:col-span-7 space-y-5">
                {selectedClient ? (
                  <>
                    <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
                      <div className="flex items-start justify-between gap-4">
                        <div>
                          <h2 className="text-lg font-semibold text-[#0F172A]">{selectedClient.name}</h2>
                          <p className="text-sm text-slate-600 mt-0.5">{selectedClient.description}</p>
                        </div>
                        <span className="text-xs font-mono text-slate-500 shrink-0">
                          {selectedClient.is_confidential ? 'Confidential' : 'Public PKCE'}
                        </span>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs pt-2 border-t border-slate-200">
                        <div>
                          <span className="text-slate-500 block">Client ID</span>
                          <code className="font-mono text-[#0F172A]">{selectedClient.client_id}</code>
                        </div>
                        <div>
                          <span className="text-slate-500 block">Homepage</span>
                          <span className="font-mono text-slate-700">{selectedClient.homepage_url}</span>
                        </div>
                      </div>

                      {selectedClient.canManage ? (
                        <form onSubmit={handleUpdateSelectedClient} className="space-y-4 pt-3 border-t border-slate-200">
                          <div>
                            <label htmlFor="edit-uris" className="block text-xs font-medium text-slate-700 mb-1.5">
                              Permitted Redirect URIs (exact match, one per line)
                            </label>
                            <textarea
                              id="edit-uris"
                              rows={3}
                              value={editRedirects}
                              onChange={(e) => setEditRedirects(e.target.value)}
                              className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg"
                            />
                          </div>

                          <div>
                            <p className="text-xs font-medium text-slate-700 mb-2">Allowed Scopes</p>
                            <div className="flex flex-wrap gap-2">
                              {supportedScopes.map((sc) => {
                                const checked = editScopes.includes(sc);
                                return (
                                  <button
                                    key={sc}
                                    type="button"
                                    onClick={() => toggleScope(sc, editScopes, setEditScopes)}
                                    className={`px-2.5 py-1 text-xs font-mono rounded-md border transition-colors cursor-pointer ${
                                      checked
                                        ? 'bg-[#1D4ED8] text-white border-[#1D4ED8]'
                                        : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
                                    }`}
                                  >
                                    {sc}
                                  </button>
                                );
                              })}
                            </div>
                          </div>

                          <div className="flex flex-wrap items-center gap-2 pt-2">
                            <button
                              type="submit"
                              disabled={busy}
                              className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
                            >
                              Save Configuration
                            </button>
                            {selectedClient.is_confidential && (
                              <button
                                type="button"
                                disabled={busy}
                                onClick={handleRotateSecret}
                                className="px-3.5 py-2 text-xs font-medium text-[#0F172A] border border-slate-300 hover:bg-slate-50 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                              >
                                <RefreshCw className="w-3.5 h-3.5" />
                                <span>Rotate Secret</span>
                              </button>
                            )}
                            <button
                              type="button"
                              disabled={busy}
                              onClick={handleRevokeClientAccess}
                              className="px-3.5 py-2 text-xs font-medium text-red-700 border border-red-200 hover:bg-red-50 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                            >
                              <ShieldOff className="w-3.5 h-3.5" />
                              <span>Revoke All Grants</span>
                            </button>
                          </div>
                        </form>
                      ) : (
                        <div className="pt-3 border-t border-slate-200 space-y-2 text-xs">
                          <p className="font-medium text-slate-700">Registered Redirect URIs</p>
                          <ul className="font-mono text-slate-600 space-y-1">
                            {selectedClient.redirectUris.map((u) => (
                              <li key={u}>{u}</li>
                            ))}
                          </ul>
                          <p className="font-medium text-slate-700 pt-2">Permitted Scopes</p>
                          <p className="font-mono text-slate-600">
                            {selectedClient.allowed_scopes.join(' · ')}
                          </p>
                        </div>
                      )}
                    </div>

                    <div className="bg-white border border-slate-200 rounded-xl p-6">
                      <h3 className="text-sm font-semibold text-[#0F172A] mb-3">
                        Recent Application Authentication Events
                      </h3>
                      {clientEvents.length === 0 ? (
                        <p className="text-xs text-slate-500">No authentication events recorded for this client yet.</p>
                      ) : (
                        <div className="divide-y divide-slate-200 text-xs">
                          {clientEvents.map((ev) => (
                            <div key={ev.id} className="py-2.5 flex items-center justify-between gap-4">
                              <span className="font-medium text-[#0F172A]">{formatEventLabel(ev.event_type)}</span>
                              <span className="text-slate-500 font-mono tabular-nums">
                                {ev.ip_address} · {formatTimestamp(ev.created_at)}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </>
                ) : (
                  <div className="bg-white border border-slate-200 rounded-xl p-8 text-sm text-slate-500">
                    Select an application to inspect its OAuth 2.0 configuration.
                  </div>
                )}
              </div>
            </div>
          </>
        )}

        {activeTab === 'register' && (
          <>
            <div>
              <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">Register OAuth 2.0 Application</h1>
              <p className="text-sm text-slate-600 mt-1">
                Provision a dedicated Client ID and strict Redirect URI allowlist. Third-party applications enter security review before user sign-in is enabled.
              </p>
            </div>

            <form onSubmit={handleRegisterClient} className="bg-white border border-slate-200 rounded-xl p-6 space-y-4 max-w-2xl">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label htmlFor="dev-name" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Application name
                  </label>
                  <input
                    id="dev-name"
                    type="text"
                    required
                    value={appName}
                    onChange={(e) => setAppName(e.target.value)}
                    placeholder="Acme Analytics"
                    className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg"
                  />
                </div>
                <div>
                  <label htmlFor="dev-home" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Homepage URL
                  </label>
                  <input
                    id="dev-home"
                    type="url"
                    required
                    value={appHomepage}
                    onChange={(e) => setAppHomepage(e.target.value)}
                    className="w-full px-3.5 py-2.5 text-sm font-mono border border-slate-300 rounded-lg"
                  />
                </div>
              </div>

              <div>
                <label htmlFor="dev-desc" className="block text-xs font-medium text-slate-700 mb-1.5">
                  Description shown on user consent screen
                </label>
                <input
                  id="dev-desc"
                  type="text"
                  value={appDesc}
                  onChange={(e) => setAppDesc(e.target.value)}
                  placeholder="Briefly explain why your application requests Looma Sign-In"
                  className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg"
                />
              </div>

              <div>
                <label htmlFor="dev-uris" className="block text-xs font-medium text-slate-700 mb-1.5">
                  Authorized Redirect URIs (one per line, HTTPS or http://localhost)
                </label>
                <textarea
                  id="dev-uris"
                  rows={3}
                  required
                  value={appRedirectsText}
                  onChange={(e) => setAppRedirectsText(e.target.value)}
                  className="w-full px-3.5 py-2 text-xs font-mono border border-slate-300 rounded-lg"
                />
              </div>

              <div>
                <p className="text-xs font-medium text-slate-700 mb-2">Permitted Scopes</p>
                <div className="flex flex-wrap gap-2">
                  {supportedScopes.map((sc) => {
                    const checked = appScopes.includes(sc);
                    return (
                      <button
                        key={sc}
                        type="button"
                        onClick={() => toggleScope(sc, appScopes, setAppScopes)}
                        className={`px-2.5 py-1 text-xs font-mono rounded-md border cursor-pointer ${
                          checked
                            ? 'bg-[#1D4ED8] text-white border-[#1D4ED8]'
                            : 'bg-white text-slate-700 border-slate-300'
                        }`}
                      >
                        {sc}
                      </button>
                    );
                  })}
                </div>
              </div>

              <label className="flex items-center gap-2.5 text-sm text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={appConfidential}
                  onChange={(e) => setAppConfidential(e.target.checked)}
                />
                <span>Confidential client (issue server-side client secret alongside PKCE)</span>
              </label>

              <button
                type="submit"
                disabled={busy}
                className="px-5 py-2.5 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
              >
                {busy ? 'Registering...' : 'Create OAuth 2.0 Client'}
              </button>
            </form>
          </>
        )}

        {activeTab === 'tester' && (
          <>
            <div>
              <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                Interactive OAuth 2.0 + PKCE SSO Tester
              </h1>
              <p className="text-sm text-slate-600 mt-1">
                Execute a real end-to-end Authorization Code Flow with S256 PKCE, Consent Screen approval, RS256 ID/Access token issuance, UserInfo retrieval, Refresh Token rotation, and reuse detection.
              </p>
            </div>

            {callbackError && (
              <div role="alert" className="p-4 rounded-lg bg-red-50 border border-red-200 text-sm text-red-800">
                Callback Error: {callbackError}
              </div>
            )}

            <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label htmlFor="test-client" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Approved OAuth Client
                  </label>
                  <select
                    id="test-client"
                    value={testerClientId}
                    onChange={(e) => setTesterClientId(e.target.value)}
                    className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg bg-white"
                  >
                    {approvedClients.map((c) => (
                      <option key={c.client_id} value={c.client_id}>
                        {c.name} ({c.client_id})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label htmlFor="test-scopes" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Requested Scopes
                  </label>
                  <input
                    id="test-scopes"
                    type="text"
                    value={testerScopes}
                    onChange={(e) => setTesterScopes(e.target.value)}
                    className="w-full px-3.5 py-2.5 text-sm font-mono border border-slate-300 rounded-lg"
                  />
                </div>
              </div>

              <button
                type="button"
                disabled={busy}
                onClick={launchInteractiveSsoFlow}
                className="px-4 py-2.5 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg inline-flex items-center gap-2 cursor-pointer"
              >
                <Play className="w-4 h-4" />
                <span>Launch Authorization Code + PKCE Flow</span>
              </button>
            </div>

            {tokenResult && (
              <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-base font-semibold text-[#0F172A]">Issued RS256 Token Set</h2>
                    <p className="text-xs text-slate-500 font-mono mt-0.5">
                      Auth Code Exchanged: {callbackCode?.slice(0, 12)}... · Expires in {tokenResult.expires_in}s
                    </p>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {tokenResult.refresh_token && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={testRefreshRotation}
                        className="px-3 py-1.5 text-xs font-medium text-[#0F172A] border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer"
                      >
                        Rotate Refresh Token
                      </button>
                    )}
                    {previousRefreshToken && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={testReuseDetection}
                        className="px-3 py-1.5 text-xs font-medium text-amber-800 border border-amber-300 hover:bg-amber-50 rounded-lg cursor-pointer"
                      >
                        Simulate Stolen Token Replay
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={busy}
                      onClick={testRevokeAccessToken}
                      className="px-3 py-1.5 text-xs font-medium text-red-700 border border-red-200 hover:bg-red-50 rounded-lg cursor-pointer"
                    >
                      Revoke Access Token
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div>
                    <p className="text-xs font-semibold text-slate-700 mb-1.5">Decoded ID Token Claims (RS256)</p>
                    <pre className="p-3.5 bg-[#F4F6F8] border border-slate-200 rounded-lg text-xs font-mono overflow-x-auto">
                      {JSON.stringify(
                        tokenResult.id_token ? decodeJwtPayload(tokenResult.id_token) : {},
                        null,
                        2
                      )}
                    </pre>
                  </div>
                  <div>
                    <p className="text-xs font-semibold text-slate-700 mb-1.5">Live GET /oauth/userinfo Response</p>
                    <pre className="p-3.5 bg-[#F4F6F8] border border-slate-200 rounded-lg text-xs font-mono overflow-x-auto">
                      {JSON.stringify(userInfoResult || {}, null, 2)}
                    </pre>
                  </div>
                </div>
              </div>
            )}
          </>
        )}

        {activeTab === 'docs' && (
          <>
            <div>
              <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                OpenID Connect Discovery &amp; Public JWKS
              </h1>
              <p className="text-sm text-slate-600 mt-1">
                Standard OIDC endpoints served directly by Looma Auth. Private signing keys never leave encrypted server storage.
              </p>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="bg-white border border-slate-200 rounded-xl p-5">
                <h2 className="text-sm font-semibold text-[#0F172A] mb-2 font-mono">
                  GET /.well-known/openid-configuration
                </h2>
                <pre className="p-3.5 bg-[#F4F6F8] border border-slate-200 rounded-lg text-xs font-mono overflow-x-auto max-h-96">
                  {JSON.stringify(discoveryDoc || {}, null, 2)}
                </pre>
              </div>
              <div className="bg-white border border-slate-200 rounded-xl p-5">
                <h2 className="text-sm font-semibold text-[#0F172A] mb-2 font-mono">
                  GET /.well-known/jwks.json
                </h2>
                <pre className="p-3.5 bg-[#F4F6F8] border border-slate-200 rounded-lg text-xs font-mono overflow-x-auto max-h-96">
                  {JSON.stringify(jwksDoc || {}, null, 2)}
                </pre>
              </div>
            </div>
          </>
        )}
      </div>
    </WorkspaceShell>
  );
};
