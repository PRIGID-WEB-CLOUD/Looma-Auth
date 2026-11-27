import React, { useCallback, useEffect, useState } from 'react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { AuthPages } from './components/AuthPages';
import { OAuthConsentPage } from './components/OAuthConsentPage';
import { AccountCenter } from './components/AccountCenter';
import { DeveloperPlatform } from './components/DeveloperPlatform';
import { AdminConsole } from './components/AdminConsole';
import {
  canAccessAdminApp,
  canAccessUserApp,
  formatRoleLabel,
} from './lib/roles';

function RouterView() {
  const { loading, user, signOut } = useAuth();
  const [locationState, setLocationState] = useState(() => ({
    pathname: window.location.pathname,
    search: window.location.search,
  }));

  const navigate = useCallback((path: string) => {
    window.history.pushState({}, '', path);
    const parsed = new URL(path, window.location.origin);
    setLocationState({ pathname: parsed.pathname, search: parsed.search });
    window.scrollTo({ top: 0 });
  }, []);

  useEffect(() => {
    const onPop = () => {
      setLocationState({
        pathname: window.location.pathname,
        search: window.location.search,
      });
    };
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const searchParams = new URLSearchParams(locationState.search);
  const path = locationState.pathname;

  // OAuth 2.0 Dynamic Consent Screen
  if (path === '/oauth/consent') {
    return <OAuthConsentPage searchParams={searchParams} navigate={navigate} />;
  }

  // Standalone Developer Platform Application (authenticates exclusively via Looma Consent Auth)
  if (path === '/developer/register') {
    return <DeveloperPlatform navigate={navigate} searchParams={searchParams} />;
  }
  if (path === '/developer/auth/callback') {
    return (
      <DeveloperPlatform
        navigate={navigate}
        isDevAuthCallback
        searchParams={searchParams}
      />
    );
  }
  if (path === '/developer/oauth-callback') {
    return (
      <DeveloperPlatform
        navigate={navigate}
        isOAuthCallback
        searchParams={searchParams}
      />
    );
  }
  if (path.startsWith('/developer')) {
    return <DeveloperPlatform navigate={navigate} searchParams={searchParams} />;
  }

  if (loading) {
    return (
      <div className="min-h-screen bg-[#FAFAFB] flex items-center justify-center">
        <p className="text-sm text-slate-500">Loading Looma Auth...</p>
      </div>
    );
  }

  // Public verification & recovery screens work whether signed in or out
  if (path === '/verify-email') {
    return <AuthPages mode="verify-email" navigate={navigate} searchParams={searchParams} />;
  }
  if (path === '/recovery') {
    return <AuthPages mode="recovery" navigate={navigate} searchParams={searchParams} />;
  }

  // Dedicated Administration Console Portal (requires admin / super_admin ONLY)
  if (path.startsWith('/admin')) {
    if (!user) {
      return <AuthPages mode="admin-login" navigate={navigate} searchParams={searchParams} />;
    }
    if (!canAccessAdminApp(user.role)) {
      return (
        <div className="min-h-screen bg-[#FAFAFB] flex items-center justify-center p-6">
          <div className="max-w-md w-full bg-white border border-slate-200 rounded-xl p-8 text-center space-y-4">
            <h1 className="text-xl font-semibold text-[#0F172A]">Administrator Access Required</h1>
            <p className="text-sm text-slate-600">
              Your signed-in account has the <span className="font-medium text-[#0F172A]">{formatRoleLabel(user.role)}</span> role and does not have administrative permissions for the Looma Administration Console.
            </p>
            <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
              {canAccessUserApp(user.role) && (
                <button
                  type="button"
                  onClick={() => navigate('/account')}
                  className="px-4 py-2 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
                >
                  Return to User Dashboard
                </button>
              )}
              <button
                type="button"
                onClick={async () => {
                  await signOut();
                  navigate('/admin');
                }}
                className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer"
              >
                Sign Out
              </button>
            </div>
          </div>
        </div>
      );
    }
    return <AdminConsole navigate={navigate} />;
  }

  // Public User App Auth pages
  if (!user) {
    if (path === '/register') {
      return <AuthPages mode="register" navigate={navigate} searchParams={searchParams} />;
    }
    return <AuthPages mode="login" navigate={navigate} searchParams={searchParams} />;
  }

  // Account Center (User App): requires `user` role or Administrator override ONLY
  if (!canAccessUserApp(user.role)) {
    return (
      <div className="min-h-screen bg-[#FAFAFB] flex items-center justify-center p-6">
        <div className="max-w-md w-full bg-white border border-slate-200 rounded-xl p-8 text-center space-y-4">
          <h1 className="text-xl font-semibold text-[#0F172A]">User Role Required</h1>
          <p className="text-sm text-slate-600">
            Your signed-in account has the <span className="font-medium text-[#0F172A]">{formatRoleLabel(user.role)}</span> role. Please sign in to the Developer Platform or switch to a standard User account.
          </p>
          <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
            <button
              type="button"
              onClick={() => navigate('/developer')}
              className="px-4 py-2 text-sm font-medium text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-lg cursor-pointer"
            >
              Open Developer Platform
            </button>
            <button
              type="button"
              onClick={async () => {
                await signOut();
                navigate('/login');
              }}
              className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer"
            >
              Sign Out
            </button>
          </div>
        </div>
      </div>
    );
  }

  return <AccountCenter navigate={navigate} />;
}

export default function App() {
  return (
    <AuthProvider>
      <RouterView />
    </AuthProvider>
  );
}
