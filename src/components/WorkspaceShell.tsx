import React, { useEffect, useState } from 'react';
import { LogOut, Menu, X } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { formatRoleLabel } from '../lib/roles';
import { LoomaWordmark, UserAvatar } from './LoomaBrand';

export interface NavItem {
  id: string;
  label: string;
  group?: string;
}

export interface WorkspaceIdentitySummary {
  displayName: string;
  loomaUid: string;
  roleLabel: string;
  avatarUrl?: string | null;
  subtitle?: string;
}

interface WorkspaceShellProps {
  workspace: 'account' | 'developer' | 'admin';
  sectionTitle: string;
  navItems: NavItem[];
  activeNav: string;
  onSelectNav: (id: string) => void;
  navigate: (path: string) => void;
  primaryAction?: React.ReactNode;
  identityOverride?: WorkspaceIdentitySummary | null;
  onSignOutOverride?: () => Promise<void> | void;
  signOutLabel?: string;
  children: React.ReactNode;
}

export const WorkspaceShell: React.FC<WorkspaceShellProps> = ({
  workspace,
  sectionTitle,
  navItems,
  activeNav,
  onSelectNav,
  navigate,
  primaryAction,
  identityOverride,
  onSignOutOverride,
  signOutLabel = 'Sign Out',
  children,
}) => {
  const { user, signOut } = useAuth();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  useEffect(() => {
    if (!mobileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileMenuOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileMenuOpen]);

  const workspaceLabel =
    workspace === 'developer'
      ? 'Developer Platform'
      : workspace === 'admin'
      ? 'Administration'
      : '';

  const groups = Array.from(new Set(navItems.map((i) => i.group || 'General')));
  const brandTarget =
    workspace === 'admin' ? '/admin' : workspace === 'developer' ? '/developer' : '/account';
  const brandLabel =
    workspace === 'admin' ? 'Admin' : workspace === 'developer' ? 'Developer' : 'Looma Auth';

  const identity: WorkspaceIdentitySummary | null =
    identityOverride !== undefined
      ? identityOverride
      : user
      ? {
          displayName: user.displayName,
          loomaUid: user.loomaUid,
          roleLabel: formatRoleLabel(user.role),
          avatarUrl: user.avatarUrl,
        }
      : null;

  const handleLogout = async () => {
    if (onSignOutOverride) {
      await onSignOutOverride();
      return;
    }
    await signOut();
    navigate(workspace === 'admin' ? '/admin' : '/login');
  };

  return (
    <div className="min-h-screen w-full overflow-x-clip flex bg-[#FAFAFB] text-[#0F172A]">
      {/* Desktop Sidebar (256px) — each app is completely standalone */}
      <aside className="hidden lg:flex lg:flex-col lg:sticky lg:top-0 lg:h-screen w-64 shrink-0 bg-white border-r border-slate-200">
        <div className="h-16 px-5 border-b border-slate-200 flex items-center shrink-0">
          <LoomaWordmark label={brandLabel} onClick={() => navigate(brandTarget)} />
        </div>

        {/* Section Navigation */}
        <nav
          className="flex-1 min-h-0 overflow-y-auto p-2.5 space-y-4"
          aria-label={`${workspaceLabel || 'User Dashboard'} sections`}
        >
          {groups.map((group) => {
            const items = navItems.filter((i) => (i.group || 'General') === group);
            return (
              <div key={group}>
                {groups.length > 1 && (
                  <p className="px-3 mb-1 text-[11px] font-semibold text-slate-400">
                    {group}
                  </p>
                )}
                <div className="space-y-0.5">
                  {items.map((item) => {
                    const active = item.id === activeNav;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => onSelectNav(item.id)}
                        className={`w-full text-left px-3 py-2 text-sm rounded-lg transition-colors whitespace-nowrap truncate cursor-pointer ${
                          active
                            ? 'bg-[#1D4ED8]/10 text-[#1D4ED8] font-medium'
                            : 'text-slate-700 hover:bg-slate-100/70 hover:text-[#0F172A]'
                        }`}
                      >
                        {item.label}
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </nav>

        {/* Signed-in identity footer */}
        {identity && (
          <div className="p-3.5 border-t border-slate-200 bg-[#FAFAFB] shrink-0">
            <div className="flex items-center gap-2.5 min-w-0">
              <UserAvatar name={identity.displayName} avatarUrl={identity.avatarUrl} size="sm" />
              <div className="min-w-0">
                <p className="text-sm font-medium text-[#0F172A] truncate">{identity.displayName}</p>
                <p className="text-xs text-slate-500 truncate">{identity.roleLabel}</p>
              </div>
            </div>
            <p className="text-[11px] text-slate-500 font-mono truncate mt-2">{identity.loomaUid}</p>
            {identity.subtitle && (
              <p className="text-[11px] text-slate-500 truncate mt-0.5">{identity.subtitle}</p>
            )}
            <button
              type="button"
              onClick={handleLogout}
              className="mt-2.5 w-full py-2 px-3 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg inline-flex items-center justify-center gap-2 cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>{signOutLabel}</span>
            </button>
          </div>
        )}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/40"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <div className="relative z-10 w-72 max-w-[85vw] bg-white h-full flex flex-col border-r border-slate-200">
            <div className="h-14 px-4 border-b border-slate-200 flex items-center justify-between shrink-0">
              <LoomaWordmark
                label={brandLabel}
                onClick={() => {
                  setMobileMenuOpen(false);
                  navigate(brandTarget);
                }}
              />
              <button
                type="button"
                aria-label="Close navigation menu"
                onClick={() => setMobileMenuOpen(false)}
                className="min-w-[44px] min-h-[44px] -mr-2 flex items-center justify-center text-slate-600 hover:text-[#0F172A] rounded-lg cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 min-h-0 overflow-y-auto p-3 space-y-4">
              {groups.map((group) => {
                const items = navItems.filter((i) => (i.group || 'General') === group);
                return (
                  <div key={group}>
                    {groups.length > 1 && (
                      <p className="px-3 mb-1 text-[11px] font-semibold text-slate-400">
                        {group}
                      </p>
                    )}
                    <div className="space-y-0.5">
                      {items.map((item) => (
                        <button
                          key={item.id}
                          type="button"
                          onClick={() => {
                            onSelectNav(item.id);
                            setMobileMenuOpen(false);
                          }}
                          className={`w-full text-left px-3 py-2.5 min-h-[44px] text-sm rounded-lg cursor-pointer ${
                            item.id === activeNav
                              ? 'bg-[#1D4ED8]/10 text-[#1D4ED8] font-medium'
                              : 'text-slate-700 hover:bg-slate-100'
                          }`}
                        >
                          {item.label}
                        </button>
                      ))}
                    </div>
                  </div>
                );
              })}
            </nav>
            <div className="p-3 border-t border-slate-200 bg-[#FAFAFB] space-y-2 shrink-0">
              {identity && (
                <div className="px-1 flex items-center gap-2.5 min-w-0">
                  <UserAvatar name={identity.displayName} avatarUrl={identity.avatarUrl} size="sm" />
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-[#0F172A] truncate">{identity.displayName}</p>
                    <p className="text-[11px] text-slate-500 truncate">{identity.roleLabel}</p>
                    <p className="text-[11px] text-slate-500 font-mono truncate">{identity.loomaUid}</p>
                  </div>
                </div>
              )}
              <button
                type="button"
                onClick={handleLogout}
                className="w-full py-2.5 px-3 min-h-[44px] text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg inline-flex items-center justify-center gap-2 cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>{signOutLabel}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Contextual Top Bar */}
        <header className="h-14 sm:h-16 bg-white border-b border-slate-200 px-4 sm:px-8 flex items-center justify-between gap-3 sticky top-0 z-20">
          <div className="flex items-center gap-2 sm:gap-2.5 min-w-0">
            <button
              type="button"
              aria-label="Open navigation menu"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden min-w-[44px] min-h-[44px] -ml-2 flex items-center justify-center text-slate-600 hover:text-[#0F172A] rounded-lg cursor-pointer shrink-0"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0 truncate">
              {workspaceLabel && (
                <>
                  <span className="hidden sm:inline text-slate-500 whitespace-nowrap">
                    {workspaceLabel}
                  </span>
                  <span className="hidden sm:inline text-slate-300" aria-hidden="true">
                    /
                  </span>
                </>
              )}
              <span className="font-semibold text-[#0F172A] truncate">{sectionTitle}</span>
            </div>
          </div>

          {primaryAction && (
            <div className="flex items-center gap-2 sm:gap-3 shrink-0">{primaryAction}</div>
          )}
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1160px] w-full mx-auto min-w-0">
          {children}
        </main>
      </div>
    </div>
  );
};
