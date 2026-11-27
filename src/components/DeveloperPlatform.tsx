import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Trash2,
} from 'lucide-react';
import { apiRequest, formatEventLabel, formatTimestamp, type ApiError } from '../lib/api';
import { createPkcePair, createRandomState } from '../lib/pkce';
import {
  DEVELOPER_CONSOLE_CLIENT_ID,
  formatRoleLabel,
  type AppRole,
} from '../lib/roles';
import { useAuth } from '../context/AuthContext';
import { LoomaAuthButton, LoomaWordmark } from './LoomaBrand';
import {
  DeveloperAccountTab,
  DeveloperActivityLogsTab,
  DeveloperOverviewTab,
  DeveloperSignInWidgetTab,
  type DeveloperClientItem,
  type DeveloperEventItem,
} from './DeveloperSubPages';
import { WorkspaceShell, type NavItem } from './WorkspaceShell';

const DEV_NAV: NavItem[] = [
  { id: 'overview', label: 'Overview', group: 'Workspace' },
  { id: 'clients', label: 'Applications', group: 'Workspace' },
  { id: 'register', label: 'Register Application', group: 'Workspace' },
  { id: 'widget', label: 'Sign-In Button & SDK', group: 'Integration' },
  { id: 'tester', label: 'SSO Flow Tester', group: 'Integration' },
  { id: 'docs', label: 'OIDC & API Reference', group: 'Integration' },
  { id: 'logs', label: 'Activity Logs', group: 'Monitoring & Account' },
  { id: 'account', label: 'Developer Account', group: 'Monitoring & Account' },
];

interface DeveloperSessionState {
  accessToken: string;
  refreshToken?: string;
  idToken?: string;
  scopes: string[];
  expiresAt: string;
  isAdminOverride: boolean;
  user: {
    id: string;
    loomaUid: string;
    firstName: string;
    lastName: string;
    displayName: string;
    bio: string;
    avatarUrl: string | null;
    username: string;
    email: string;
    emailVerified: boolean;
    role: AppRole;
    status: string;
  };
}

interface DeveloperPlatformProps {
  navigate: (path: string) => void;
  isDevAuthCallback?: boolean;
  isOAuthCallback?: boolean;
  searchParams: URLSearchParams;
}

// In-memory Developer App OAuth 2.0 session (isolated from User/Admin cookies; never stored in localStorage/sessionStorage)
let activeDeveloperSession: DeveloperSessionState | null = null;

// In-memory PKCE handoff for Developer Platform OAuth 2.0 login via dynamic Consent Page
let pendingDevLoginPkce: {
  redirectUri: string;
  codeVerifier: string;
  state: string;
} | null = null;

// In-memory PKCE handoff for the interactive SSO Flow Tester inside Developer Platform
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
  isDevAuthCallback = false,
  isOAuthCallback = false,
  searchParams,
}) => {
  const { refreshSession } = useAuth();
  const [devSession, setDevSession] = useState<DeveloperSessionState | null>(() => activeDeveloperSession);
  const [authExchanging, setAuthExchanging] = useState(false);
  const [gateError, setGateError] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<string>(isOAuthCallback ? 'tester' : 'overview');
  const [clients, setClients] = useState<DeveloperClientItem[]>([]);
  const [allEvents, setAllEvents] = useState<DeveloperEventItem[]>([]);
  const [supportedScopes, setSupportedScopes] = useState<string[]>([]);
  const [selectedClientId, setSelectedClientId] = useState<string | null>(null);
  const [clientEvents, setClientEvents] = useState<
    Array<{ id: string; event_type: string; severity: string; ip_address: string; created_at: string }>
  >([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Client list filter & search
  const [clientFilter, setClientFilter] = useState<'all' | 'third_party' | 'first_party'>('all');
  const [clientSearch, setClientSearch] = useState('');
  const [copiedClientId, setCopiedClientId] = useState(false);

  // Register app form
  const [appName, setAppName] = useState('');
  const [appDesc, setAppDesc] = useState('');
  const [appHomepage, setAppHomepage] = useState('https://app.example.com');
  const [appLogoUrl, setAppLogoUrl] = useState('');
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

  // Edit selected app form (Full CRUD)
  const [editName, setEditName] = useState('');
  const [editDescription, setEditDescription] = useState('');
  const [editHomepage, setEditHomepage] = useState('');
  const [editLogoUrl, setEditLogoUrl] = useState('');
  const [editConfidential, setEditConfidential] = useState(true);
  const [editRedirects, setEditRedirects] = useState('');
  const [editScopes, setEditScopes] = useState<string[]>([]);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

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

  const devAuthHeaders = useCallback(
    (token?: string): Record<string, string> => {
      const active = token || devSession?.accessToken;
      return active ? { Authorization: `Bearer ${active}` } : {};
    },
    [devSession?.accessToken]
  );

  const clearDeveloperSession = useCallback(async () => {
    const current = activeDeveloperSession;
    activeDeveloperSession = null;
    setDevSession(null);
    setClients([]);
    setAllEvents([]);
    setSelectedClientId(null);
    setTokenResult(null);
    setUserInfoResult(null);
    setConfirmDeleteId(null);
    if (current?.refreshToken) {
      await apiRequest('/oauth/revoke', {
        method: 'POST',
        body: { token: current.refreshToken },
      }).catch(() => {});
    }
    if (current?.accessToken) {
      await apiRequest('/oauth/revoke', {
        method: 'POST',
        body: { token: current.accessToken },
      }).catch(() => {});
    }
    navigate('/developer');
  }, [navigate]);

  // Launch independent OAuth 2.0 + PKCE Consent flow for Looma Developer Platform
  const startDeveloperOAuthLogin = useCallback(async () => {
    setGateError(null);
    const { codeVerifier, codeChallenge } = await createPkcePair();
    const state = createRandomState();
    const nonce = createRandomState();
    const redirectUri = `${window.location.origin}/developer/auth/callback`;

    pendingDevLoginPkce = {
      redirectUri,
      codeVerifier,
      state,
    };

    const params = new URLSearchParams({
      client_id: DEVELOPER_CONSOLE_CLIENT_ID,
      redirect_uri: redirectUri,
      response_type: 'code',
      scope: 'openid profile email offline_access developer:read developer:write',
      state,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      nonce,
      prompt: 'consent',
    });
    navigate(`/oauth/consent?${params.toString()}`);
  }, [navigate]);

  // Handle Developer Platform OAuth 2.0 login callback (/developer/auth/callback)
  useEffect(() => {
    if (!isDevAuthCallback) return;

    const errParam = searchParams.get('error');
    const codeParam = searchParams.get('code');
    const stateParam = searchParams.get('state');

    if (errParam) {
      pendingDevLoginPkce = null;
      window.history.replaceState({}, '', '/developer');
      setGateError(searchParams.get('error_description') || `Authorization failed (${errParam}).`);
      return;
    }

    if (!codeParam || !pendingDevLoginPkce) {
      window.history.replaceState({}, '', '/developer');
      setGateError('Sign-in session expired. Please continue with Looma again.');
      return;
    }

    if (exchangedAuthCodes.has(codeParam)) {
      return;
    }

    if (stateParam && pendingDevLoginPkce.state !== stateParam) {
      pendingDevLoginPkce = null;
      window.history.replaceState({}, '', '/developer');
      setGateError('Authorization state mismatch. Please try signing in again.');
      return;
    }

    exchangedAuthCodes.add(codeParam);
    const flow = pendingDevLoginPkce;
    pendingDevLoginPkce = null;
    window.history.replaceState({}, '', '/developer');
    setAuthExchanging(true);
    setGateError(null);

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
        client_id: DEVELOPER_CONSOLE_CLIENT_ID,
        code: codeParam,
        redirect_uri: flow.redirectUri,
        code_verifier: flow.codeVerifier,
      },
    })
      .then(async (tokens) => {
        const sessionInfo = await apiRequest<{
          authenticated: boolean;
          scopes: string[];
          expiresAt: string;
          isAdminOverride: boolean;
          user: DeveloperSessionState['user'];
        }>('/api/v1/developer/session', {
          headers: { Authorization: `Bearer ${tokens.access_token}` },
        });
        const nextSession: DeveloperSessionState = {
          accessToken: tokens.access_token,
          refreshToken: tokens.refresh_token,
          idToken: tokens.id_token,
          scopes: sessionInfo.scopes,
          expiresAt: sessionInfo.expiresAt,
          isAdminOverride: sessionInfo.isAdminOverride,
          user: sessionInfo.user,
        };
        activeDeveloperSession = nextSession;
        setDevSession(nextSession);
        setNotice('Signed in to Looma Developer Platform.');
      })
      .catch((err) => {
        activeDeveloperSession = null;
        setDevSession(null);
        setGateError((err as ApiError).message || 'Unable to complete Developer Platform sign-in.');
      })
      .finally(() => {
        setAuthExchanging(false);
      });
  }, [isDevAuthCallback, searchParams]);

  const loadDeveloperWorkspace = useCallback(async () => {
    if (!devSession?.accessToken) return;
    try {
      const [clientsRes, eventsRes] = await Promise.all([
        apiRequest<{ clients: DeveloperClientItem[]; supportedScopes: string[] }>(
          '/api/v1/developer/clients',
          { headers: devAuthHeaders() }
        ),
        apiRequest<{ events: DeveloperEventItem[] }>('/api/v1/developer/events', {
          headers: devAuthHeaders(),
        }).catch(() => ({ events: [] as DeveloperEventItem[] })),
      ]);

      setClients(clientsRes.clients);
      setSupportedScopes(clientsRes.supportedScopes);
      setAllEvents(eventsRes.events);

      setSelectedClientId((prev) => {
        if (prev && clientsRes.clients.some((c) => c.id === prev)) {
          return prev;
        }
        return clientsRes.clients[0]?.id ?? null;
      });
    } catch (err) {
      const apiErr = err as ApiError;
      if (apiErr.status === 401 || apiErr.code === 'role_forbidden') {
        activeDeveloperSession = null;
        setDevSession(null);
        setGateError(apiErr.message);
      } else {
        setError(apiErr.message);
      }
    }
  }, [devSession?.accessToken, devAuthHeaders]);

  useEffect(() => {
    if (devSession?.accessToken) {
      loadDeveloperWorkspace();
    }
  }, [devSession?.accessToken, loadDeveloperWorkspace]);

  const selectedClient = clients.find((c) => c.id === selectedClientId) || null;

  useEffect(() => {
    if (!selectedClient || !devSession?.accessToken) {
      setClientEvents([]);
      return;
    }
    setEditName(selectedClient.name);
    setEditDescription(selectedClient.description || '');
    setEditHomepage(selectedClient.homepage_url);
    setEditLogoUrl(selectedClient.logo_url || '');
    setEditConfidential(selectedClient.is_confidential);
    setEditRedirects(selectedClient.redirectUris.join('\n'));
    setEditScopes(selectedClient.allowed_scopes || []);
    setConfirmDeleteId(null);

    apiRequest<{ events: typeof clientEvents }>(
      `/api/v1/developer/clients/${selectedClient.id}/events`,
      { headers: devAuthHeaders() }
    )
      .then((res) => setClientEvents(res.events))
      .catch(() => setClientEvents([]));
  }, [selectedClient, devSession?.accessToken, devAuthHeaders]);

  useEffect(() => {
    if (!devSession || activeTab !== 'docs') return;
    Promise.all([
      apiRequest<Record<string, unknown>>('/.well-known/openid-configuration'),
      apiRequest<Record<string, unknown>>('/.well-known/jwks.json'),
    ])
      .then(([disc, jwks]) => {
        setDiscoveryDoc(disc);
        setJwksDoc(jwks);
      })
      .catch(() => {});
  }, [activeTab, devSession]);

  // Handle interactive SSO Flow Tester callback (/developer/oauth-callback)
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

  const filteredClients = useMemo(() => {
    const q = clientSearch.trim().toLowerCase();
    return clients.filter((c) => {
      if (clientFilter !== 'all' && c.client_type !== clientFilter) return false;
      if (q) {
        const hay = `${c.name} ${c.client_id} ${c.description}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [clients, clientFilter, clientSearch]);

  // Standalone Developer Platform Sign-In Gate (clean public surface, Google-style Looma Auth button)
  if (!devSession) {
    return (
      <div className="min-h-screen bg-[#FAFAFB] text-[#0F172A] flex flex-col overflow-x-clip w-full">
        <header className="h-14 sm:h-16 bg-white border-b border-slate-200 px-4 sm:px-8 flex items-center justify-between gap-3 sm:gap-4">
          <LoomaWordmark label="Developer" onClick={() => navigate('/developer')} />
          <span className="text-xs font-medium text-slate-500 whitespace-nowrap">Developer Platform</span>
        </header>

        <main className="flex-1 flex items-center justify-center p-4 sm:p-8 lg:p-10">
          <div className="w-full max-w-[920px] grid grid-cols-1 lg:grid-cols-12 gap-5 sm:gap-6 items-stretch">
            <div className="lg:col-span-7 bg-white border border-slate-200 rounded-xl p-5 sm:p-8 flex flex-col justify-between space-y-6">
              <div className="space-y-4">
                <p className="text-xs font-medium text-[#1D4ED8]">
                  Looma for Developers
                </p>
                <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[#0F172A] text-balance">
                  Build with Looma Sign-In
                </h1>
                <p className="text-sm text-slate-600 leading-relaxed max-w-xl">
                  Create and manage OAuth 2.0 applications, configure redirect URIs and scopes, embed a &ldquo;Continue with Looma&rdquo; button, and inspect authentication logs from one developer workspace.
                </p>
              </div>

              <div className="space-y-3.5 border-t border-slate-200 pt-5">
                <div className="flex items-start gap-3">
                  <ShieldCheck className="w-4 h-4 text-emerald-700 shrink-0 mt-0.5" />
                  <p className="text-xs text-slate-600 leading-relaxed">
                    <span className="font-semibold text-[#0F172A]">OAuth 2.0 &amp; OpenID Connect:</span>{' '}
                    Standard authorization code flow with explicit user permission approval.
                  </p>
                </div>
                <div className="flex items-start gap-3">
                  <KeyRound className="w-4 h-4 text-[#1D4ED8] shrink-0 mt-0.5" />
                  <p className="text-xs text-slate-600 leading-relaxed">
                    <span className="font-semibold text-[#0F172A]">Dedicated Developer Access:</span>{' '}
                    Manage your application credentials, Sign-In buttons, and testing tools securely.
                  </p>
                </div>
              </div>
            </div>

            <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-5 sm:p-8 flex flex-col justify-center space-y-5">
              <div>
                <h2 className="text-lg font-semibold text-[#0F172A]">Sign in to Developer Console</h2>
                <p className="text-xs text-slate-600 mt-1 leading-relaxed">
                  Continue with your Looma Developer account to manage your applications.
                </p>
              </div>

              {gateError && (
                <div
                  role="alert"
                  className="p-3.5 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800 flex items-start gap-2"
                >
                  <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-red-700" />
                  <span>{gateError}</span>
                </div>
              )}

              {authExchanging ? (
                <div className="py-6 text-center text-sm text-slate-600">
                  Completing Looma sign-in...
                </div>
              ) : (
                <div className="space-y-3">
                  <LoomaAuthButton
                    label="Continue with Looma"
                    variant="light"
                    onClick={startDeveloperOAuthLogin}
                  />
                </div>
              )}
            </div>
          </div>
        </main>
      </div>
    );
  }

  const canWrite = devSession.scopes.includes('developer:write');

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
        headers: devAuthHeaders(),
        body: {
          name: appName,
          description: appDesc,
          homepageUrl: appHomepage,
          logoUrl: appLogoUrl.trim() || undefined,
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
      setAppLogoUrl('');
      await loadDeveloperWorkspace();
      setSelectedClientId(res.id);
      setActiveTab('clients');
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
    setNotice(null);
    try {
      const redirectUris = editRedirects
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await apiRequest<{
        updated: boolean;
        clientSecret: string | null;
      }>(`/api/v1/developer/clients/${selectedClient.id}`, {
        method: 'PATCH',
        headers: devAuthHeaders(),
        body: {
          name: editName.trim(),
          description: editDescription.trim(),
          homepageUrl: editHomepage.trim(),
          logoUrl: editLogoUrl.trim(),
          isConfidential: editConfidential,
          redirectUris,
          allowedScopes: editScopes,
        },
      });
      if (res.clientSecret) {
        setFreshCredential({
          clientId: selectedClient.client_id,
          clientSecret: res.clientSecret,
          approvalStatus: selectedClient.approval_status,
        });
        setNotice('Application updated and a new confidential client secret was issued.');
      } else {
        setNotice(`Application "${editName.trim()}" updated.`);
      }
      await loadDeveloperWorkspace();
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteSelectedClient() {
    if (!selectedClient) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const deletedName = selectedClient.name;
      await apiRequest(`/api/v1/developer/clients/${selectedClient.id}`, {
        method: 'DELETE',
        headers: devAuthHeaders(),
      });
      setConfirmDeleteId(null);
      setFreshCredential(null);
      setSelectedClientId(null);
      setNotice(`Application "${deletedName}" permanently deleted.`);
      await loadDeveloperWorkspace();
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
        { method: 'POST', headers: devAuthHeaders() }
      );
      setFreshCredential({
        clientId: selectedClient.client_id,
        clientSecret: res.clientSecret,
        approvalStatus: selectedClient.approval_status,
      });
      setNotice('Client secret rotated. Copy the new secret immediately; it will not be shown again.');
      await loadDeveloperWorkspace();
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
        headers: devAuthHeaders(),
      });
      setNotice(`Revoked all active tokens and user grants for ${selectedClient.name}.`);
      await loadDeveloperWorkspace();
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleUpdateDeveloperProfile(payload: {
    displayName: string;
    username: string;
    bio: string;
    avatarUrl: string | null;
  }) {
    setError(null);
    setNotice(null);
    const res = await apiRequest<{
      updated: boolean;
      user: DeveloperSessionState['user'];
    }>('/api/v1/developer/profile', {
      method: 'PATCH',
      headers: devAuthHeaders(),
      body: payload,
    });
    setDevSession((prev) => {
      if (!prev) return prev;
      const next = { ...prev, user: res.user };
      activeDeveloperSession = next;
      return next;
    });
    await refreshSession().catch(() => {});
    setNotice('Profile updated across all Looma applications.');
  }

  async function launchConsentForClient(clientId: string, scopes: string) {
    setError(null);
    setCallbackError(null);
    setTokenResult(null);
    setUserInfoResult(null);
    const { codeVerifier, codeChallenge } = await createPkcePair();
    const state = createRandomState();
    const nonce = createRandomState();
    const redirectUri = `${window.location.origin}/developer/oauth-callback`;

    pendingPkceFlow = {
      clientId,
      redirectUri,
      codeVerifier,
      state,
    };

    const params = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: 'code',
      scope: scopes,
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

  const approvedClients = clients.filter(
    (c) => c.approval_status === 'approved' && c.client_id !== DEVELOPER_CONSOLE_CLIENT_ID
  );
  const activeMeta = DEV_NAV.find((n) => n.id === activeTab) || DEV_NAV[0];

  return (
    <WorkspaceShell
      workspace="developer"
      sectionTitle={activeMeta.label}
      navItems={DEV_NAV}
      activeNav={activeTab}
      onSelectNav={(tab) => {
        setActiveTab(tab);
        setError(null);
        setNotice(null);
      }}
      navigate={navigate}
      identityOverride={{
        displayName: devSession.user.displayName,
        loomaUid: devSession.user.loomaUid,
        roleLabel: formatRoleLabel(devSession.user.role),
        avatarUrl: devSession.user.avatarUrl,
        subtitle: `${clients.filter((c) => c.client_type === 'third_party').length} registered apps`,
      }}
      onSignOutOverride={clearDeveloperSession}
      signOutLabel="Sign Out"
      primaryAction={
        canWrite ? (
          <button
            type="button"
            onClick={() => setActiveTab('register')}
            className="px-3.5 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Register App</span>
          </button>
        ) : undefined
      }
    >
      <div className="space-y-6">
        {!canWrite && (
          <div className="p-3.5 rounded-lg bg-amber-50 border border-amber-200 text-xs text-amber-900">
            Read-only Developer session: write permission was not granted during sign-in. Sign out and authorize again to create, edit, or delete applications.
          </div>
        )}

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
            <div className="flex items-start justify-between gap-3">
              <div>
                <p className="text-sm font-semibold text-[#0F172A]">One-Time Application Credentials</p>
                <p className="text-xs text-slate-600 mt-0.5">
                  Store the client secret securely on your backend server. It will not be displayed again.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setFreshCredential(null)}
                className="text-xs text-slate-500 hover:text-slate-800 cursor-pointer"
              >
                Dismiss
              </button>
            </div>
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

        {activeTab === 'overview' && (
          <DeveloperOverviewTab
            clients={clients}
            events={allEvents}
            canWrite={canWrite}
            onNavigateTab={setActiveTab}
            onSelectClient={(id) => {
              setSelectedClientId(id);
              setActiveTab('clients');
            }}
          />
        )}

        {activeTab === 'clients' && (
          <>
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
              <div>
                <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                  Registered Applications
                </h1>
                <p className="text-sm text-slate-600 mt-1">
                  Create, inspect, edit, rotate credentials, or delete your OAuth 2.0 applications.
                </p>
              </div>

              <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
                <div className="relative">
                  <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="search"
                    aria-label="Search applications"
                    value={clientSearch}
                    onChange={(e) => setClientSearch(e.target.value)}
                    placeholder="Filter apps..."
                    className="pl-9 pr-3 py-2 text-xs border border-slate-300 rounded-lg bg-white w-full sm:w-44"
                  />
                </div>
                <div className="inline-flex rounded-lg border border-slate-300 bg-white p-0.5 text-xs">
                  {(
                    [
                      ['all', 'All'],
                      ['third_party', 'My Apps'],
                      ['first_party', 'Ecosystem'],
                    ] as const
                  ).map(([val, lbl]) => (
                    <button
                      key={val}
                      type="button"
                      onClick={() => setClientFilter(val)}
                      className={`px-2.5 py-1.5 rounded-md font-medium cursor-pointer ${
                        clientFilter === val
                          ? 'bg-[#0F172A] text-white'
                          : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
              <div className="lg:col-span-5 min-w-0 bg-white border border-slate-200 rounded-xl divide-y divide-slate-200 overflow-hidden">
                {filteredClients.length === 0 ? (
                  <div className="p-6 text-center space-y-3">
                    <p className="text-xs text-slate-500">No applications match this filter.</p>
                    {canWrite && (
                      <button
                        type="button"
                        onClick={() => setActiveTab('register')}
                        className="px-3.5 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
                      >
                        Register Application
                      </button>
                    )}
                  </div>
                ) : (
                  filteredClients.map((c) => (
                    <button
                      key={c.id}
                      type="button"
                      onClick={() => setSelectedClientId(c.id)}
                      className={`w-full text-left p-4 transition-colors cursor-pointer ${
                        c.id === selectedClientId ? 'bg-[#1D4ED8]/5' : 'hover:bg-slate-50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-sm font-semibold text-[#0F172A] truncate">{c.name}</span>
                        <span
                          className={`text-xs font-medium shrink-0 ${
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
                        {c.client_type === 'first_party' ? 'Ecosystem' : 'Third-Party'} ·{' '}
                        {c.activeGrants} active grants
                      </p>
                    </button>
                  ))
                )}
              </div>

              <div className="lg:col-span-7 min-w-0 space-y-5">
                {selectedClient ? (
                  <>
                    <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6 space-y-4">
                      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2 sm:gap-4">
                        <div className="min-w-0">
                          <h2 className="text-lg font-semibold text-[#0F172A]">{selectedClient.name}</h2>
                          <p className="text-sm text-slate-600 mt-0.5">
                            {selectedClient.description || 'No description set.'}
                          </p>
                        </div>
                        <span className="text-xs font-mono text-slate-500 shrink-0">
                          {selectedClient.is_confidential ? 'Confidential' : 'Public PKCE'}
                        </span>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs pt-2 border-t border-slate-200">
                        <div className="min-w-0">
                          <span className="text-slate-500 block">Client ID</span>
                          <div className="flex items-center gap-2 mt-0.5">
                            <code className="font-mono text-[#0F172A] break-all">{selectedClient.client_id}</code>
                            <button
                              type="button"
                              aria-label="Copy client ID"
                              onClick={() => {
                                navigator.clipboard?.writeText(selectedClient.client_id).catch(() => {});
                                setCopiedClientId(true);
                                setTimeout(() => setCopiedClientId(false), 1600);
                              }}
                              className="p-1 text-slate-500 hover:text-slate-900 rounded cursor-pointer shrink-0"
                            >
                              {copiedClientId ? (
                                <Check className="w-3.5 h-3.5 text-emerald-700" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                            </button>
                          </div>
                        </div>
                        <div className="min-w-0">
                          <span className="text-slate-500 block">Homepage</span>
                          <span className="font-mono text-slate-700 break-all">{selectedClient.homepage_url}</span>
                        </div>
                      </div>

                      {selectedClient.canManage && canWrite ? (
                        <form onSubmit={handleUpdateSelectedClient} className="space-y-4 pt-3 border-t border-slate-200">
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                            <div>
                              <label htmlFor="edit-name" className="block text-xs font-medium text-slate-700 mb-1.5">
                                Application Name
                              </label>
                              <input
                                id="edit-name"
                                type="text"
                                required
                                value={editName}
                                onChange={(e) => setEditName(e.target.value)}
                                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
                              />
                            </div>
                            <div>
                              <label htmlFor="edit-home" className="block text-xs font-medium text-slate-700 mb-1.5">
                                Homepage URL
                              </label>
                              <input
                                id="edit-home"
                                type="url"
                                required
                                value={editHomepage}
                                onChange={(e) => setEditHomepage(e.target.value)}
                                className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg"
                              />
                            </div>
                          </div>

                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                            <div>
                              <label htmlFor="edit-desc" className="block text-xs font-medium text-slate-700 mb-1.5">
                                Consent Description
                              </label>
                              <input
                                id="edit-desc"
                                type="text"
                                value={editDescription}
                                onChange={(e) => setEditDescription(e.target.value)}
                                placeholder="Shown on the Looma Sign-In screen"
                                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
                              />
                            </div>
                            <div>
                              <label htmlFor="edit-logo" className="block text-xs font-medium text-slate-700 mb-1.5">
                                App Icon URL (HTTPS, optional)
                              </label>
                              <input
                                id="edit-logo"
                                type="url"
                                value={editLogoUrl}
                                onChange={(e) => setEditLogoUrl(e.target.value)}
                                placeholder="https://example.com/icon.png"
                                className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg"
                              />
                            </div>
                          </div>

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

                          <label className="flex items-center gap-2.5 text-xs text-slate-700 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={editConfidential}
                              onChange={(e) => setEditConfidential(e.target.checked)}
                            />
                            <span>Confidential client (require server-side client secret alongside PKCE)</span>
                          </label>

                          <div className="flex flex-wrap items-center gap-2 pt-2">
                            <button
                              type="submit"
                              disabled={busy}
                              className="min-h-[40px] px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg cursor-pointer"
                            >
                              {busy ? 'Saving...' : 'Save Changes'}
                            </button>
                            {selectedClient.is_confidential && (
                              <button
                                type="button"
                                disabled={busy}
                                onClick={handleRotateSecret}
                                className="min-h-[40px] px-3.5 py-2 text-xs font-medium text-[#0F172A] border border-slate-300 hover:bg-slate-50 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                              >
                                <RefreshCw className="w-3.5 h-3.5" />
                                <span>Rotate Secret</span>
                              </button>
                            )}
                            <button
                              type="button"
                              disabled={busy}
                              onClick={handleRevokeClientAccess}
                              className="min-h-[40px] px-3.5 py-2 text-xs font-medium text-amber-800 border border-amber-300 hover:bg-amber-50 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                            >
                              <ShieldOff className="w-3.5 h-3.5" />
                              <span>Revoke Grants</span>
                            </button>
                            {selectedClient.canDelete && (
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => setConfirmDeleteId(selectedClient.id)}
                                className="min-h-[40px] px-3.5 py-2 text-xs font-medium text-red-700 border border-red-200 hover:bg-red-50 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                                <span>Delete App</span>
                              </button>
                            )}
                          </div>

                          {confirmDeleteId === selectedClient.id && (
                            <div className="p-4 rounded-lg bg-red-50 border border-red-200 space-y-3">
                              <p className="text-xs font-medium text-red-900">
                                Permanently delete &ldquo;{selectedClient.name}&rdquo;? This immediately revokes all active tokens, consent grants, and redirect URIs for this application.
                              </p>
                              <div className="flex flex-wrap items-center gap-2">
                                <button
                                  type="button"
                                  disabled={busy}
                                  onClick={handleDeleteSelectedClient}
                                  className="px-3.5 py-2 text-xs font-medium text-white bg-red-700 hover:bg-red-800 disabled:opacity-50 rounded-lg cursor-pointer"
                                >
                                  {busy ? 'Deleting...' : 'Confirm Permanent Delete'}
                                </button>
                                <button
                                  type="button"
                                  disabled={busy}
                                  onClick={() => setConfirmDeleteId(null)}
                                  className="px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer"
                                >
                                  Cancel
                                </button>
                              </div>
                            </div>
                          )}
                        </form>
                      ) : (
                        <div className="pt-3 border-t border-slate-200 space-y-2 text-xs">
                          <p className="font-medium text-slate-700">Registered Redirect URIs</p>
                          <ul className="font-mono text-slate-600 space-y-1">
                            {selectedClient.redirectUris.map((u) => (
                              <li key={u} className="break-all">{u}</li>
                            ))}
                          </ul>
                          <p className="font-medium text-slate-700 pt-2">Permitted Scopes</p>
                          <p className="font-mono text-slate-600 break-words">
                            {selectedClient.allowed_scopes.join(' · ')}
                          </p>
                        </div>
                      )}
                    </div>

                    <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6">
                      <h3 className="text-sm font-semibold text-[#0F172A] mb-3">
                        Recent Application Events
                      </h3>
                      {clientEvents.length === 0 ? (
                        <p className="text-xs text-slate-500">No authentication events recorded for this client yet.</p>
                      ) : (
                        <div className="divide-y divide-slate-200 text-xs">
                          {clientEvents.map((ev) => (
                            <div key={ev.id} className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-1 sm:gap-4">
                              <span className="font-medium text-[#0F172A]">{formatEventLabel(ev.event_type)}</span>
                              <span className="text-slate-500 font-mono tabular-nums break-all">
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
                    Select an application to inspect or edit its OAuth 2.0 configuration.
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
                Provision a dedicated Client ID and strict Redirect URI allowlist. Third-party applications enter review before production user sign-in is enabled.
              </p>
            </div>

            <form onSubmit={handleRegisterClient} className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6 space-y-4 max-w-2xl">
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

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label htmlFor="dev-desc" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Description shown on consent screen
                  </label>
                  <input
                    id="dev-desc"
                    type="text"
                    value={appDesc}
                    onChange={(e) => setAppDesc(e.target.value)}
                    placeholder="Briefly explain why your app uses Looma Sign-In"
                    className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg"
                  />
                </div>
                <div>
                  <label htmlFor="dev-logo" className="block text-xs font-medium text-slate-700 mb-1.5">
                    App Icon URL (HTTPS, optional)
                  </label>
                  <input
                    id="dev-logo"
                    type="url"
                    value={appLogoUrl}
                    onChange={(e) => setAppLogoUrl(e.target.value)}
                    placeholder="https://example.com/icon.png"
                    className="w-full px-3.5 py-2.5 text-sm font-mono border border-slate-300 rounded-lg"
                  />
                </div>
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
                disabled={busy || !canWrite}
                className="min-h-[44px] px-5 py-2.5 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg cursor-pointer"
              >
                {busy ? 'Registering...' : 'Create OAuth 2.0 Client'}
              </button>
            </form>
          </>
        )}

        {activeTab === 'widget' && (
          <DeveloperSignInWidgetTab
            clients={clients}
            onLaunchLiveConsent={launchConsentForClient}
          />
        )}

        {activeTab === 'tester' && (
          <>
            <div>
              <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
                Interactive OAuth 2.0 + PKCE SSO Tester
              </h1>
              <p className="text-sm text-slate-600 mt-1">
                Test the Google-style Looma Sign-In button, full consent screen approval, ID/Access token issuance, UserInfo retrieval, and refresh token rotation.
              </p>
            </div>

            {callbackError && (
              <div role="alert" className="p-4 rounded-lg bg-red-50 border border-red-200 text-sm text-red-800">
                Callback Error: {callbackError}
              </div>
            )}

            <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6 space-y-4">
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

              <div className="max-w-xs">
                <LoomaAuthButton
                  label="Continue with Looma (Test Flow)"
                  variant="light"
                  disabled={busy}
                  onClick={() => launchConsentForClient(testerClientId, testerScopes)}
                />
              </div>
            </div>

            {tokenResult && (
              <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6 space-y-5 min-w-0">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0">
                    <h2 className="text-base font-semibold text-[#0F172A]">Issued RS256 Token Set</h2>
                    <p className="text-xs text-slate-500 font-mono mt-0.5 break-all">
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
                  <div className="min-w-0">
                    <p className="text-xs font-semibold text-slate-700 mb-1.5">Decoded ID Token Claims (RS256)</p>
                    <pre className="p-3.5 bg-[#F4F6F8] border border-slate-200 rounded-lg text-xs font-mono overflow-x-auto">
                      {JSON.stringify(
                        tokenResult.id_token ? decodeJwtPayload(tokenResult.id_token) : {},
                        null,
                        2
                      )}
                    </pre>
                  </div>
                  <div className="min-w-0">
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
              <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-5 min-w-0">
                <h2 className="text-sm font-semibold text-[#0F172A] mb-2 font-mono break-all">
                  GET /.well-known/openid-configuration
                </h2>
                <pre className="p-3.5 bg-[#F4F6F8] border border-slate-200 rounded-lg text-xs font-mono overflow-x-auto max-h-96">
                  {JSON.stringify(discoveryDoc || {}, null, 2)}
                </pre>
              </div>
              <div className="bg-white border border-slate-200 rounded-xl p-4 sm:p-5 min-w-0">
                <h2 className="text-sm font-semibold text-[#0F172A] mb-2 font-mono break-all">
                  GET /.well-known/jwks.json
                </h2>
                <pre className="p-3.5 bg-[#F4F6F8] border border-slate-200 rounded-lg text-xs font-mono overflow-x-auto max-h-96">
                  {JSON.stringify(jwksDoc || {}, null, 2)}
                </pre>
              </div>
            </div>
          </>
        )}

        {activeTab === 'logs' && (
          <DeveloperActivityLogsTab events={allEvents} clients={clients} />
        )}

        {activeTab === 'account' && (
          <DeveloperAccountTab
            session={{
              scopes: devSession.scopes,
              expiresAt: devSession.expiresAt,
              user: devSession.user,
            }}
            canWrite={canWrite}
            onUpdateProfile={handleUpdateDeveloperProfile}
            onSignOut={clearDeveloperSession}
          />
        )}
      </div>
    </WorkspaceShell>
  );
};
