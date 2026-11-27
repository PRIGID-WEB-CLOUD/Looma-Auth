import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { apiRequest, setCsrfToken } from '../lib/api';

export interface AuthUser {
  id: string;
  loomaUid: string;
  firstName: string;
  lastName: string;
  displayName: string;
  username: string;
  email: string;
  emailVerified: boolean;
  role: 'member' | 'developer' | 'security_admin' | 'super_admin';
  status: string;
  accountType: 'personal' | 'business';
  businessName: string | null;
  avatarUrl: string | null;
  dateOfBirth: string | null;
  bio: string;
  createdAt: string;
  lastAuthAt: string | null;
}

export interface SecuritySummary {
  mfaEnabled: boolean;
  passkeyCount: number;
  unacknowledgedAlerts: number;
}

interface AuthContextValue {
  loading: boolean;
  user: AuthUser | null;
  sessionId: string | null;
  securitySummary: SecuritySummary | null;
  bootstrapInitialized: boolean;
  requiresBootstrapSecret: boolean;
  refreshSession: () => Promise<AuthUser | null>;
  refreshBootstrap: () => Promise<void>;
  signOut: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [loading, setLoading] = useState(true);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [securitySummary, setSecuritySummary] = useState<SecuritySummary | null>(null);
  const [bootstrapInitialized, setBootstrapInitialized] = useState(true);
  const [requiresBootstrapSecret, setRequiresBootstrapSecret] = useState(false);

  const refreshBootstrap = useCallback(async () => {
    try {
      const status = await apiRequest<{ initialized: boolean; requiresBootstrapSecret: boolean }>(
        '/api/v1/bootstrap/status'
      );
      setBootstrapInitialized(status.initialized);
      setRequiresBootstrapSecret(status.requiresBootstrapSecret);
    } catch {
      // Ignore transient status fetch failure
    }
  }, []);

  const refreshSession = useCallback(async (): Promise<AuthUser | null> => {
    try {
      const data = await apiRequest<{
        authenticated: boolean;
        sessionId: string | null;
        csrfToken: string | null;
        user: AuthUser | null;
        securitySummary: SecuritySummary | null;
      }>('/api/v1/auth/session');
      if (!data.authenticated || !data.user) {
        setCsrfToken(null);
        setUser(null);
        setSessionId(null);
        setSecuritySummary(null);
        return null;
      }
      setCsrfToken(data.csrfToken);
      setUser(data.user);
      setSessionId(data.sessionId);
      setSecuritySummary(data.securitySummary);
      return data.user;
    } catch {
      setCsrfToken(null);
      setUser(null);
      setSessionId(null);
      setSecuritySummary(null);
      return null;
    }
  }, []);

  const signOut = useCallback(async () => {
    try {
      await apiRequest('/api/v1/auth/logout', { method: 'POST' });
    } catch {
      // Clear local state regardless
    } finally {
      setCsrfToken(null);
      setUser(null);
      setSessionId(null);
      setSecuritySummary(null);
    }
  }, []);

  useEffect(() => {
    let active = true;
    refreshSession().finally(() => {
      if (active) setLoading(false);
    });
    return () => {
      active = false;
    };
  }, [refreshSession]);

  return (
    <AuthContext.Provider
      value={{
        loading,
        user,
        sessionId,
        securitySummary,
        bootstrapInitialized,
        requiresBootstrapSecret,
        refreshSession,
        refreshBootstrap,
        signOut,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
