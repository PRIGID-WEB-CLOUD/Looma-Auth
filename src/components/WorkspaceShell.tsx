import React, { useState } from 'react';
import { LogOut, Menu, X } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { LoomaWordmark } from './LoomaBrand';

export interface NavItem {
  id: string;
  label: string;
  group?: string;
}

interface WorkspaceShellProps {
  workspace: 'account' | 'developer' | 'admin';
  sectionTitle: string;
  navItems: NavItem[];
  activeNav: string;
  onSelectNav: (id: string) => void;
  navigate: (path: string) => void;
  primaryAction?: React.ReactNode;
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
  children,
}) => {
  const { user, signOut } = useAuth();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const workspaceLabel =
    workspace === 'account'
      ? 'Account Center'
      : workspace === 'developer'
      ? 'Developer Platform'
      : 'Administration';

  const groups = Array.from(new Set(navItems.map((i) => i.group || 'General')));
  const brandTarget = workspace === 'admin' ? '/admin' : '/account';

  const handleLogout = async () => {
    await signOut();
    navigate(workspace === 'admin' ? '/admin' : '/login');
  };

  return (
    <div className="min-h-screen flex bg-[#FAFAFB] text-[#0F172A]">
      {/* Desktop Sidebar (256px) */}
      <aside className="hidden lg:flex lg:flex-col lg:sticky lg:top-0 lg:h-screen w-64 shrink-0 bg-white border-r border-slate-200">
        <div className="h-16 px-5 border-b border-slate-200 flex items-center shrink-0">
          <LoomaWordmark onClick={() => navigate(brandTarget)} />
        </div>

        {/* Workspace Switcher (User & Developer dashboards only — Admin Console is strictly separate) */}
        {workspace !== 'admin' && (
          <div className="p-2.5 border-b border-slate-200 shrink-0">
            <div className="grid grid-cols-1 gap-0.5" role="navigation" aria-label="Workspaces">
              <button
                type="button"
                onClick={() => navigate('/account')}
                className={`w-full text-left px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                  workspace === 'account'
                    ? 'bg-[#F4F6F8] text-[#0F172A] font-semibold'
                    : 'text-slate-600 hover:bg-slate-50 hover:text-[#0F172A]'
                }`}
              >
                Account &amp; Security Center
              </button>
              <button
                type="button"
                onClick={() => navigate('/developer')}
                className={`w-full text-left px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                  workspace === 'developer'
                    ? 'bg-[#F4F6F8] text-[#0F172A] font-semibold'
                    : 'text-slate-600 hover:bg-slate-50 hover:text-[#0F172A]'
                }`}
              >
                Developer Platform
              </button>
            </div>
          </div>
        )}

        {/* Section Navigation */}
        <nav className="flex-1 min-h-0 overflow-y-auto p-2.5 space-y-4" aria-label={`${workspaceLabel} sections`}>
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
                        className={`w-full text-left px-3 py-1.5 text-sm rounded-lg transition-colors whitespace-nowrap truncate cursor-pointer ${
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
        {user && (
          <div className="p-3.5 border-t border-slate-200 bg-[#FAFAFB] shrink-0">
            <p className="text-sm font-medium text-[#0F172A] truncate">{user.displayName}</p>
            <p className="text-xs text-slate-500 font-mono truncate mt-0.5">{user.loomaUid}</p>
            <button
              type="button"
              onClick={handleLogout}
              className="mt-2.5 w-full py-2 px-3 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg inline-flex items-center justify-center gap-2 cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Sign Out</span>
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
            <div className="h-14 px-4 border-b border-slate-200 flex items-center justify-between">
              <LoomaWordmark onClick={() => { setMobileMenuOpen(false); navigate(brandTarget); }} />
              <button
                type="button"
                aria-label="Close navigation menu"
                onClick={() => setMobileMenuOpen(false)}
                className="p-2 text-slate-600 hover:text-[#0F172A] rounded-lg cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            {workspace !== 'admin' && (
              <div className="p-3 border-b border-slate-200 space-y-1">
                <button
                  type="button"
                  onClick={() => { setMobileMenuOpen(false); navigate('/account'); }}
                  className="w-full text-left px-3 py-2 text-xs font-medium rounded-lg hover:bg-slate-100 cursor-pointer"
                >
                  Account &amp; Security Center
                </button>
                <button
                  type="button"
                  onClick={() => { setMobileMenuOpen(false); navigate('/developer'); }}
                  className="w-full text-left px-3 py-2 text-xs font-medium rounded-lg hover:bg-slate-100 cursor-pointer"
                >
                  Developer Platform
                </button>
              </div>
            )}
            <nav className="flex-1 min-h-0 overflow-y-auto p-3 space-y-1">
              {navItems.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    onSelectNav(item.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`w-full text-left px-3 py-2.5 text-sm rounded-lg cursor-pointer ${
                    item.id === activeNav
                      ? 'bg-[#1D4ED8]/10 text-[#1D4ED8] font-medium'
                      : 'text-slate-700 hover:bg-slate-100'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </nav>
            <div className="p-3 border-t border-slate-200">
              <button
                type="button"
                onClick={handleLogout}
                className="w-full py-2.5 px-3 text-xs font-medium text-slate-700 border border-slate-200 rounded-lg inline-flex items-center justify-center gap-2 cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Sign Out</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Contextual Top Bar */}
        <header className="h-16 bg-white border-b border-slate-200 px-4 sm:px-8 flex items-center justify-between gap-3 sticky top-0 z-20">
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              type="button"
              aria-label="Open navigation menu"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 -ml-2 text-slate-600 hover:text-[#0F172A] rounded-lg cursor-pointer shrink-0"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0 truncate">
              <span className="hidden sm:inline text-slate-500 whitespace-nowrap">{workspaceLabel}</span>
              <span className="hidden sm:inline text-slate-300" aria-hidden="true">/</span>
              <span className="font-semibold text-[#0F172A] truncate">{sectionTitle}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {primaryAction}
          </div>
        </header>

        <main className="flex-1 p-5 sm:p-8 max-w-[1160px] w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
};
