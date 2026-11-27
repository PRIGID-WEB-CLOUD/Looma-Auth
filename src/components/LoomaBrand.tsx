import React, { useEffect, useState } from 'react';
import { isRenderableAvatar } from '../lib/avatarUpload';

export const LoomaLogoMark: React.FC<{ className?: string }> = ({ className = 'w-6 h-6' }) => (
  <svg
    viewBox="0 0 28 28"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-hidden="true"
  >
    <rect x="2" y="2" width="24" height="24" rx="6" fill="#0F172A" />
    <path
      d="M9.5 8.5V19.5H18.5"
      stroke="#FFFFFF"
      strokeWidth="2.5"
      strokeLinecap="square"
    />
    <rect x="15.5" y="8.5" width="3.5" height="3.5" fill="#1D4ED8" />
  </svg>
);

export const LoomaWordmark: React.FC<{ onClick?: () => void; label?: string }> = ({
  onClick,
  label = 'Looma Auth',
}) => {
  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        className="inline-flex items-center gap-2.5 text-left focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] rounded whitespace-nowrap shrink-0 cursor-pointer"
      >
        <LoomaLogoMark className="w-6 h-6 shrink-0" />
        <span className="font-semibold text-[16px] tracking-tight text-[#0F172A] whitespace-nowrap shrink-0">
          {label}
        </span>
      </button>
    );
  }
  return (
    <span className="inline-flex items-center gap-2.5 whitespace-nowrap shrink-0">
      <LoomaLogoMark className="w-6 h-6 shrink-0" />
      <span className="font-semibold text-[16px] tracking-tight text-[#0F172A] whitespace-nowrap shrink-0">
        {label}
      </span>
    </span>
  );
};

export interface LoomaAuthButtonProps {
  label?: string;
  variant?: 'light' | 'dark' | 'blue';
  fullWidth?: boolean;
  disabled?: boolean;
  onClick?: () => void;
  className?: string;
}

export const LoomaAuthButton: React.FC<LoomaAuthButtonProps> = ({
  label = 'Continue with Looma',
  variant = 'light',
  fullWidth = true,
  disabled = false,
  onClick,
  className = '',
}) => {
  const variantClasses =
    variant === 'dark'
      ? 'bg-[#0F172A] text-white border border-[#0F172A] hover:bg-slate-800'
      : variant === 'blue'
      ? 'bg-[#1D4ED8] text-white border border-[#1D4ED8] hover:bg-[#1E40AF]'
      : 'bg-white text-[#0F172A] border border-slate-300 hover:bg-slate-50';

  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onClick}
      className={`${fullWidth ? 'w-full' : 'inline-flex'} min-h-[44px] px-4 py-2.5 rounded-lg text-sm font-medium inline-flex items-center justify-center gap-3 transition-colors disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] focus-visible:ring-offset-1 ${variantClasses} ${className}`}
    >
      <span className="w-6 h-6 rounded-md bg-white flex items-center justify-center shrink-0">
        <LoomaLogoMark className="w-5 h-5" />
      </span>
      <span className="whitespace-nowrap">{label}</span>
    </button>
  );
};

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'LA';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

export const UserAvatar: React.FC<{
  name: string;
  avatarUrl?: string | null;
  size?: 'xs' | 'sm' | 'md' | 'lg';
}> = ({ name, avatarUrl, size = 'sm' }) => {
  const [imgFailed, setImgFailed] = useState(false);

  useEffect(() => {
    setImgFailed(false);
  }, [avatarUrl]);

  const sizeClasses =
    size === 'xs'
      ? 'w-5 h-5 text-[10px]'
      : size === 'md'
      ? 'w-11 h-11 text-xs'
      : size === 'lg'
      ? 'w-16 h-16 text-base'
      : 'w-9 h-9 text-xs';

  if (isRenderableAvatar(avatarUrl) && !imgFailed) {
    return (
      <img
        src={avatarUrl}
        alt={name}
        referrerPolicy="no-referrer"
        onError={() => setImgFailed(true)}
        className={`${sizeClasses} rounded-full object-cover border border-slate-200 bg-slate-100 shrink-0`}
      />
    );
  }

  return (
    <span
      aria-hidden="true"
      className={`${sizeClasses} rounded-full bg-[#1D4ED8] text-white font-semibold inline-flex items-center justify-center shrink-0`}
    >
      {getInitials(name)}
    </span>
  );
};
