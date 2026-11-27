import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  Check,
  ChevronRight,
  Copy,
  KeyRound,
  LogOut,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { formatEventLabel, formatTimestamp } from '../lib/api';
import { processLocalImageFile } from '../lib/avatarUpload';
import { formatRoleLabel, type AppRole } from '../lib/roles';
import { LoomaAuthButton, LoomaLogoMark, UserAvatar } from './LoomaBrand';

export interface DeveloperClientItem {
  id: string;
  client_id: string;
  name: string;
  description: string;
  homepage_url: string;
  logo_url: string | null;
  client_type: 'first_party' | 'third_party';
  is_confidential: boolean;
  allowed_scopes: string[];
  approval_status: 'approved' | 'pending_review' | 'suspended' | 'revoked';
  ecosystem_app_key: string | null;
  redirectUris: string[];
  activeGrants: number;
  canManage: boolean;
  canDelete: boolean;
  created_at: string;
}

export interface DeveloperEventItem {
  id: string;
  event_type: string;
  severity: string;
  ip_address: string;
  is_suspicious: boolean;
  client_id: string | null;
  client_name: string | null;
  client_key: string | null;
  created_at: string;
}

export interface DeveloperAccountInfo {
  scopes: string[];
  expiresAt: string;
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

/* 1. Developer Overview Tab */
export const DeveloperOverviewTab: React.FC<{
  clients: DeveloperClientItem[];
  events: DeveloperEventItem[];
  canWrite: boolean;
  onNavigateTab: (tab: string) => void;
  onSelectClient: (id: string) => void;
}> = ({ clients, events, canWrite, onNavigateTab, onSelectClient }) => {
  const myApps = clients.filter((c) => c.client_type === 'third_party');
  const approvedCount = clients.filter((c) => c.approval_status === 'approved').length;
  const pendingCount = myApps.filter((c) => c.approval_status === 'pending_review').length;
  const totalGrants = clients.reduce((sum, c) => sum + (c.activeGrants || 0), 0);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
            Developer Overview
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Monitor your registered applications, active user grants, and recent OAuth authentication activity.
          </p>
        </div>
        {canWrite && (
          <button
            type="button"
            onClick={() => onNavigateTab('register')}
            className="px-4 py-2.5 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg inline-flex items-center gap-2 self-start sm:self-center whitespace-nowrap cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            <span>Create Application</span>
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <p className="text-xs text-slate-500">My Applications</p>
          <p className="text-2xl font-semibold text-[#0F172A] mt-1 tabular-nums">{myApps.length}</p>
          <p className="text-xs text-slate-500 mt-1">Registered third-party clients</p>
        </div>
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <p className="text-xs text-slate-500">Approved &amp; Live</p>
          <p className="text-2xl font-semibold text-emerald-700 mt-1 tabular-nums">{approvedCount}</p>
          <p className="text-xs text-slate-500 mt-1">Ready for Looma Sign-In</p>
        </div>
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <p className="text-xs text-slate-500">Pending Review</p>
          <p className="text-2xl font-semibold text-amber-700 mt-1 tabular-nums">{pendingCount}</p>
          <p className="text-xs text-slate-500 mt-1">Awaiting production approval</p>
        </div>
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <p className="text-xs text-slate-500">Active User Grants</p>
          <p className="text-2xl font-semibold text-[#0F172A] mt-1 tabular-nums">{totalGrants}</p>
          <p className="text-xs text-slate-500 mt-1">Authorized Looma accounts</p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-7 min-w-0 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-4 sm:px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-[#0F172A]">Your Applications</h2>
              <p className="text-xs text-slate-500 mt-0.5">Select an application to edit credentials, redirect URIs, or delete it</p>
            </div>
            <button
              type="button"
              onClick={() => onNavigateTab('clients')}
              className="text-xs font-medium text-[#1D4ED8] hover:underline whitespace-nowrap cursor-pointer"
            >
              Manage all
            </button>
          </div>
          {clients.length === 0 ? (
            <div className="p-8 text-center space-y-3">
              <p className="text-sm text-slate-600">No applications registered yet.</p>
              {canWrite && (
                <button
                  type="button"
                  onClick={() => onNavigateTab('register')}
                  className="px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
                >
                  Create your first application
                </button>
              )}
            </div>
          ) : (
            <div className="divide-y divide-slate-200">
              {clients.slice(0, 6).map((c) => (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => {
                    onSelectClient(c.id);
                    onNavigateTab('clients');
                  }}
                  className="w-full px-4 sm:px-5 py-3.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 transition-colors cursor-pointer"
                >
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-[#0F172A] truncate">{c.name}</p>
                    <p className="text-xs font-mono text-slate-500 truncate mt-0.5">{c.client_id}</p>
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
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
                    <ChevronRight className="w-4 h-4 text-slate-400" />
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-5 min-w-0 space-y-5">
          <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
            <h2 className="text-sm font-semibold text-[#0F172A]">Quick Integration</h2>
            <p className="text-xs text-slate-600 leading-relaxed">
              Add a Google-style &ldquo;Continue with Looma&rdquo; button to your website or test an end-to-end PKCE authorization flow.
            </p>
            <div className="space-y-2 pt-1">
              <button
                type="button"
                onClick={() => onNavigateTab('widget')}
                className="w-full px-3.5 py-2.5 text-xs font-medium text-[#0F172A] bg-[#FAFAFB] border border-slate-200 hover:bg-slate-100 rounded-lg flex items-center justify-between cursor-pointer"
              >
                <span>Configure Sign-In Button &amp; Consent</span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-500" />
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('tester')}
                className="w-full px-3.5 py-2.5 text-xs font-medium text-[#0F172A] bg-[#FAFAFB] border border-slate-200 hover:bg-slate-100 rounded-lg flex items-center justify-between cursor-pointer"
              >
                <span>Open Interactive PKCE Flow Tester</span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-500" />
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('docs')}
                className="w-full px-3.5 py-2.5 text-xs font-medium text-[#0F172A] bg-[#FAFAFB] border border-slate-200 hover:bg-slate-100 rounded-lg flex items-center justify-between cursor-pointer"
              >
                <span>View OIDC Discovery &amp; Public JWKS</span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-500" />
              </button>
            </div>
          </div>

          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="px-4 sm:px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-[#0F172A]">Recent Activity</h2>
              <button
                type="button"
                onClick={() => onNavigateTab('logs')}
                className="text-xs font-medium text-[#1D4ED8] hover:underline cursor-pointer"
              >
                View logs
              </button>
            </div>
            {events.length === 0 ? (
              <p className="px-5 py-6 text-xs text-slate-500">No application events recorded yet.</p>
            ) : (
              <div className="divide-y divide-slate-200 text-xs">
                {events.slice(0, 5).map((ev) => (
                  <div key={ev.id} className="px-4 sm:px-5 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                    <div className="min-w-0">
                      <p className="font-medium text-[#0F172A] truncate">{formatEventLabel(ev.event_type)}</p>
                      <p className="text-slate-500 truncate">{ev.client_name || 'Application'}</p>
                    </div>
                    <span className="text-slate-500 tabular-nums shrink-0">{formatTimestamp(ev.created_at)}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

/* 2. Google-style Sign-In Button & Consent Preview Tab */
export const DeveloperSignInWidgetTab: React.FC<{
  clients: DeveloperClientItem[];
  onLaunchLiveConsent: (clientId: string, scopes: string) => void;
}> = ({ clients, onLaunchLiveConsent }) => {
  const usableClients = useMemo(
    () => clients.filter((c) => c.client_id !== 'looma_developer_console'),
    [clients]
  );
  const [selectedId, setSelectedId] = useState<string>(usableClients[0]?.id || '');
  const [buttonLabel, setButtonLabel] = useState<'Continue with Looma' | 'Sign in with Looma' | 'Sign up with Looma'>('Continue with Looma');
  const [buttonTheme, setButtonTheme] = useState<'light' | 'dark' | 'blue'>('light');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewStep, setPreviewStep] = useState<'chooser' | 'consent'>('chooser');

  const activeClient = usableClients.find((c) => c.id === selectedId) || usableClients[0] || null;
  const origin = window.location.origin;
  const defaultRedirect = activeClient?.redirectUris[0] || `${origin}/callback`;
  const scopeList = activeClient?.allowed_scopes.slice(0, 3).join(' ') || 'openid profile email';

  const htmlSnippet = activeClient
    ? `<button id="looma-signin-btn" style="display:inline-flex;align-items:center;gap:12px;padding:10px 18px;border-radius:8px;border:1px solid #cbd5e1;background:${
        buttonTheme === 'dark' ? '#0f172a;color:#ffffff' : buttonTheme === 'blue' ? '#1d4ed8;color:#ffffff' : '#ffffff;color:#0f172a'
      };font:500 14px/1 system-ui,sans-serif;cursor:pointer;">
  <svg width="20" height="20" viewBox="0 0 28 28" fill="none"><rect x="2" y="2" width="24" height="24" rx="6" fill="#0F172A"/><path d="M9.5 8.5V19.5H18.5" stroke="#FFF" stroke-width="2.5" stroke-linecap="square"/><rect x="15.5" y="8.5" width="3.5" height="3.5" fill="#1D4ED8"/></svg>
  <span>${buttonLabel}</span>
</button>
<script>
document.getElementById('looma-signin-btn').addEventListener('click', async () => {
  // Generate PKCE S256 verifier + challenge, then open Looma Auth Consent
  const params = new URLSearchParams({
    client_id: '${activeClient.client_id}',
    redirect_uri: '${defaultRedirect}',
    response_type: 'code',
    scope: '${scopeList}',
    state: crypto.randomUUID(),
    code_challenge: '<PKCE_S256_CHALLENGE>',
    code_challenge_method: 'S256'
  });
  window.location.href = '${origin}/oauth/authorize?' + params.toString();
});
</script>`
    : '';

  const copySnippet = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  const canLaunchRealConsent = Boolean(
    activeClient &&
      activeClient.approval_status === 'approved' &&
      activeClient.redirectUris.includes(`${origin}/developer/oauth-callback`)
  );

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
          Sign-In Button &amp; Consent Integration
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          Embed a Google-style &ldquo;Continue with Looma&rdquo; button in your third-party app. Clicking it opens the Looma Auth account chooser and full permission consent screen.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-5 min-w-0 bg-white border border-slate-200 rounded-xl p-4 sm:p-6 space-y-5">
          <div>
            <label htmlFor="widget-app" className="block text-xs font-medium text-slate-700 mb-1.5">
              Target Application
            </label>
            <select
              id="widget-app"
              value={activeClient?.id || ''}
              onChange={(e) => setSelectedId(e.target.value)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
            >
              {usableClients.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.approval_status.replace('_', ' ')})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="widget-label" className="block text-xs font-medium text-slate-700 mb-1.5">
              Button Label
            </label>
            <select
              id="widget-label"
              value={buttonLabel}
              onChange={(e) => setButtonLabel(e.target.value as typeof buttonLabel)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
            >
              <option value="Continue with Looma">Continue with Looma</option>
              <option value="Sign in with Looma">Sign in with Looma</option>
              <option value="Sign up with Looma">Sign up with Looma</option>
            </select>
          </div>

          <div>
            <p className="text-xs font-medium text-slate-700 mb-2">Button Style</p>
            <div className="grid grid-cols-3 gap-2">
              {(['light', 'dark', 'blue'] as const).map((theme) => (
                <button
                  key={theme}
                  type="button"
                  onClick={() => setButtonTheme(theme)}
                  className={`py-2 text-xs font-medium rounded-lg border capitalize cursor-pointer ${
                    buttonTheme === theme
                      ? 'border-[#1D4ED8] bg-[#1D4ED8]/10 text-[#1D4ED8]'
                      : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                  }`}
                >
                  {theme}
                </button>
              ))}
            </div>
          </div>

          <div className="p-5 rounded-xl bg-[#FAFAFB] border border-slate-200 space-y-3">
            <p className="text-xs font-medium text-slate-500 text-center">
              Live Interactive Button (click to test)
            </p>
            <LoomaAuthButton
              label={buttonLabel}
              variant={buttonTheme}
              disabled={!activeClient}
              onClick={() => {
                if (!activeClient) return;
                if (canLaunchRealConsent) {
                  onLaunchLiveConsent(activeClient.client_id, scopeList);
                } else {
                  setPreviewStep('chooser');
                  setPreviewOpen(true);
                }
              }}
            />
            <p className="text-[11px] text-slate-500 text-center leading-relaxed">
              {canLaunchRealConsent
                ? 'Clicking opens the live Looma Auth Consent page for this app.'
                : 'Opens an interactive preview of the two-step Looma Consent experience.'}
            </p>
          </div>
        </div>

        <div className="lg:col-span-7 min-w-0 bg-white border border-slate-200 rounded-xl p-4 sm:p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-[#0F172A]">Embeddable HTML + OAuth 2.0 Snippet</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Drop this button into your login page to launch Looma Auth Consent with PKCE S256.
              </p>
            </div>
            <button
              type="button"
              onClick={() => copySnippet('html', htmlSnippet)}
              className="px-3 py-1.5 text-xs font-medium text-[#0F172A] border border-slate-300 hover:bg-slate-50 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
            >
              {copiedKey === 'html' ? <Check className="w-3.5 h-3.5 text-emerald-700" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedKey === 'html' ? 'Copied' : 'Copy Snippet'}</span>
            </button>
          </div>

          <pre className="p-3.5 bg-[#F4F6F8] border border-slate-200 rounded-lg text-xs font-mono overflow-x-auto max-h-[360px]">
            {htmlSnippet || '// Register an application first to generate your Sign-In snippet.'}
          </pre>
        </div>
      </div>

      {/* Interactive Consent Flow Preview Modal */}
      {previewOpen && activeClient && (
        <div className="fixed inset-0 z-50 bg-slate-950/40 flex items-center justify-center p-4">
          <div className="w-full max-w-[440px] bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
              <div className="inline-flex items-center gap-2">
                <LoomaLogoMark className="w-5 h-5" />
                <span className="text-xs font-medium text-slate-700">Sign in with Looma (Preview)</span>
              </div>
              <button
                type="button"
                aria-label="Close preview"
                onClick={() => setPreviewOpen(false)}
                className="min-w-[36px] min-h-[36px] inline-flex items-center justify-center text-slate-500 hover:text-slate-900 rounded-lg cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {previewStep === 'chooser' ? (
              <div className="p-6 space-y-5">
                <div className="text-center space-y-1.5">
                  <h3 className="text-lg font-semibold text-[#0F172A]">Choose an account</h3>
                  <p className="text-sm text-slate-600">
                    to continue to <span className="font-medium text-[#0F172A]">{activeClient.name}</span>
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setPreviewStep('consent')}
                  className="w-full px-4 py-3 border border-slate-200 rounded-xl flex items-center justify-between hover:bg-slate-50 cursor-pointer"
                >
                  <div className="flex items-center gap-3">
                    <span className="w-9 h-9 rounded-full bg-[#1D4ED8] text-white text-xs font-semibold flex items-center justify-center">
                      JD
                    </span>
                    <div className="text-left">
                      <p className="text-sm font-medium text-[#0F172A]">Jordan Doe</p>
                      <p className="text-xs text-slate-500">jordan@example.com</p>
                    </div>
                  </div>
                  <ChevronRight className="w-4 h-4 text-slate-400" />
                </button>
              </div>
            ) : (
              <div className="p-6 space-y-4">
                <div className="text-center space-y-1">
                  <h3 className="text-lg font-semibold text-[#0F172A]">
                    {activeClient.name} wants to access your Looma Account
                  </h3>
                  <p className="text-xs text-slate-500">jordan@example.com</p>
                </div>
                <ul className="divide-y divide-slate-200 border border-slate-200 rounded-lg text-xs">
                  {activeClient.allowed_scopes.slice(0, 3).map((s) => (
                    <li key={s} className="px-3.5 py-2.5 flex items-center gap-2 text-slate-700">
                      <ShieldCheck className="w-4 h-4 text-emerald-700 shrink-0" />
                      <span>
                        {s === 'openid'
                          ? 'Verify your Looma identity'
                          : s === 'profile'
                          ? 'See your name and profile picture'
                          : s === 'email'
                          ? 'See your primary email address'
                          : `Access ${s}`}
                      </span>
                    </li>
                  ))}
                </ul>
                <div className="flex items-center gap-2.5 pt-1">
                  <button
                    type="button"
                    onClick={() => setPreviewOpen(false)}
                    className="flex-1 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    onClick={() => setPreviewOpen(false)}
                    className="flex-1 py-2 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
                  >
                    Continue
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

/* 3. Unified Developer Activity Logs Tab */
export const DeveloperActivityLogsTab: React.FC<{
  events: DeveloperEventItem[];
  clients: DeveloperClientItem[];
}> = ({ events, clients }) => {
  const [filterClientId, setFilterClientId] = useState('');
  const [search, setSearch] = useState('');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events.filter((ev) => {
      if (filterClientId && ev.client_id !== filterClientId) return false;
      if (q) {
        const hay = `${ev.event_type} ${ev.client_name || ''} ${ev.ip_address}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [events, filterClientId, search]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
            Application Activity Logs
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Audit OAuth client creations, updates, credential rotations, consent approvals, and token events.
          </p>
        </div>

        <div className="grid grid-cols-1 sm:flex items-stretch sm:items-center gap-2 w-full sm:w-auto">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="search"
              aria-label="Filter developer events"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search event or IP..."
              className="pl-9 pr-3 py-2 text-xs border border-slate-300 rounded-lg bg-white w-full sm:w-48"
            />
          </div>
          <select
            aria-label="Filter by application"
            value={filterClientId}
            onChange={(e) => setFilterClientId(e.target.value)}
            className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white w-full sm:w-auto"
          >
            <option value="">All Applications</option>
            {clients.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl overflow-x-auto">
        {filtered.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500">
            No matching application activity events found.
          </div>
        ) : (
          <table className="w-full min-w-[600px] text-left border-collapse text-sm">
            <thead className="bg-[#F4F6F8] border-b border-slate-200 text-xs text-slate-600">
              <tr>
                <th className="py-3 px-4 font-medium">Event</th>
                <th className="py-3 px-4 font-medium">Application</th>
                <th className="py-3 px-4 font-medium">Severity</th>
                <th className="py-3 px-4 font-medium">IP Address</th>
                <th className="py-3 px-4 font-medium">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filtered.map((ev) => (
                <tr key={ev.id} className="hover:bg-slate-50/70">
                  <td className="py-3 px-4 font-medium text-[#0F172A]">
                    {formatEventLabel(ev.event_type)}
                  </td>
                  <td className="py-3 px-4 text-xs text-slate-600">
                    {ev.client_name || 'Deleted / System'}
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
                  <td className="py-3 px-4 font-mono text-xs text-slate-600 whitespace-nowrap">
                    {ev.ip_address}
                  </td>
                  <td className="py-3 px-4 text-xs text-slate-500 tabular-nums whitespace-nowrap">
                    {formatTimestamp(ev.created_at)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};

/* 4. Developer Account, Shared Profile & Session Tab */
export const DeveloperAccountTab: React.FC<{
  session: DeveloperAccountInfo;
  canWrite: boolean;
  onUpdateProfile: (payload: {
    displayName: string;
    username: string;
    bio: string;
    avatarUrl: string | null;
  }) => Promise<void>;
  onSignOut: () => void;
}> = ({ session, canWrite, onUpdateProfile, onSignOut }) => {
  const [displayName, setDisplayName] = useState(session.user.displayName);
  const [username, setUsername] = useState(session.user.username);
  const [bio, setBio] = useState(session.user.bio || '');
  const [avatarUrl, setAvatarUrl] = useState<string>(session.user.avatarUrl || '');
  const [saving, setSaving] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [localReadyNote, setLocalReadyNote] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    setDisplayName(session.user.displayName);
    setUsername(session.user.username);
    setBio(session.user.bio || '');
    setAvatarUrl(session.user.avatarUrl || '');
  }, [
    session.user.displayName,
    session.user.username,
    session.user.bio,
    session.user.avatarUrl,
  ]);

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setLocalError(null);
    setLocalReadyNote(null);
    try {
      await onUpdateProfile({
        displayName: displayName.trim(),
        username: username.trim(),
        bio: bio.trim(),
        avatarUrl: avatarUrl.trim() || null,
      });
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : 'Unable to save profile.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-6 max-w-2xl">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-[#0F172A]">
          Developer Account &amp; Profile
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          Your profile photo, display name, username, and bio are synced across Looma Auth, the Consent screen, User Dashboard, and every connected application.
        </p>
      </div>

      <form
        onSubmit={handleSave}
        className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-5"
      >
        <div className="flex flex-col sm:flex-row sm:items-center gap-4">
          <UserAvatar
            name={displayName || session.user.displayName}
            avatarUrl={avatarUrl || null}
            size="lg"
          />
          <div className="flex-1 min-w-0 space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <input
                ref={fileInputRef}
                type="file"
                accept="image/png,image/jpeg,image/webp,image/gif"
                aria-label="Upload developer profile photo"
                className="sr-only"
                onChange={async (e) => {
                  const file = e.target.files?.[0];
                  e.target.value = '';
                  if (!file) return;
                  setLocalError(null);
                  try {
                    const encoded = await processLocalImageFile(file);
                    setAvatarUrl(encoded);
                    setLocalReadyNote('Photo selected. Click Save Profile to apply everywhere.');
                  } catch (err) {
                    setLocalError(err instanceof Error ? err.message : 'Could not read image.');
                  }
                }}
              />
              <button
                type="button"
                disabled={!canWrite || saving}
                onClick={() => fileInputRef.current?.click()}
                className="min-h-[40px] px-3.5 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
              >
                <Upload className="w-3.5 h-3.5" />
                <span>Upload Photo</span>
              </button>
              {avatarUrl && (
                <button
                  type="button"
                  disabled={!canWrite || saving}
                  onClick={() => {
                    setAvatarUrl('');
                    setLocalReadyNote('Photo removed. Click Save Profile to apply.');
                  }}
                  className="min-h-[40px] px-3 py-2 text-xs font-medium text-red-700 border border-red-200 hover:bg-red-50 disabled:opacity-50 rounded-lg inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Remove</span>
                </button>
              )}
            </div>
            <p className="text-[11px] text-slate-500">
              Upload a local PNG, JPEG, WebP, or GIF image. Your photo appears in the sidebar, Consent screen, and OIDC profile claims.
            </p>
          </div>
        </div>

        {localError && (
          <div role="alert" className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-800">
            {localError}
          </div>
        )}
        {localReadyNote && (
          <div role="status" className="p-3 rounded-lg bg-slate-50 border border-slate-200 text-xs text-slate-700">
            {localReadyNote}
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label htmlFor="dev-prof-name" className="block text-xs font-medium text-slate-700 mb-1.5">
              Display Name
            </label>
            <input
              id="dev-prof-name"
              type="text"
              required
              disabled={!canWrite || saving}
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              className="w-full px-3.5 py-2 text-sm border border-slate-300 rounded-lg"
            />
          </div>
          <div>
            <label htmlFor="dev-prof-user" className="block text-xs font-medium text-slate-700 mb-1.5">
              Username
            </label>
            <input
              id="dev-prof-user"
              type="text"
              required
              disabled={!canWrite || saving}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full px-3.5 py-2 text-sm font-mono border border-slate-300 rounded-lg"
            />
          </div>
        </div>

        <div>
          <label htmlFor="dev-prof-bio" className="block text-xs font-medium text-slate-700 mb-1.5">
            Bio
          </label>
          <textarea
            id="dev-prof-bio"
            rows={2}
            disabled={!canWrite || saving}
            value={bio}
            onChange={(e) => setBio(e.target.value)}
            placeholder="Short developer bio shared across your Looma profile"
            className="w-full px-3.5 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>

        <dl className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-3 border-t border-slate-200 text-sm">
          <div>
            <dt className="text-xs text-slate-500">Account Role</dt>
            <dd className="font-medium text-[#0F172A] mt-0.5">{formatRoleLabel(session.user.role)}</dd>
          </div>
          <div className="min-w-0">
            <dt className="text-xs text-slate-500">Email Address</dt>
            <dd className="font-mono text-xs text-slate-700 mt-0.5 break-all">{session.user.email}</dd>
          </div>
          <div className="sm:col-span-2 min-w-0">
            <dt className="text-xs text-slate-500">Permanent Looma UID</dt>
            <dd className="font-mono text-xs text-[#0F172A] mt-0.5 break-all">{session.user.loomaUid}</dd>
          </div>
        </dl>

        {canWrite && (
          <div className="pt-1">
            <button
              type="submit"
              disabled={saving}
              className="min-h-[42px] px-4 py-2 text-xs font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 rounded-lg cursor-pointer"
            >
              {saving ? 'Saving Profile...' : 'Save Profile'}
            </button>
          </div>
        )}
      </form>

      <div className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-4">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[#0F172A]">Active OAuth Session</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Expires {formatTimestamp(session.expiresAt)}
            </p>
          </div>
          <KeyRound className="w-4 h-4 text-slate-400 shrink-0 mt-0.5" />
        </div>

        <div>
          <p className="text-xs text-slate-500 mb-1.5">Granted Permissions</p>
          <p className="text-xs font-mono text-slate-700 break-words">
            {session.scopes.join(' · ')}
          </p>
        </div>

        <div className="pt-3 border-t border-slate-200">
          <button
            type="button"
            onClick={onSignOut}
            className="px-4 py-2 text-xs font-medium text-red-700 bg-white border border-red-200 hover:bg-red-50 rounded-lg inline-flex items-center gap-2 cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Revoke Developer Session &amp; Sign Out</span>
          </button>
        </div>
      </div>
    </div>
  );
};
