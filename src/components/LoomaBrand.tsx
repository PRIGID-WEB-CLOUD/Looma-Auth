import React from 'react';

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

export const LoomaWordmark: React.FC<{ onClick?: () => void }> = ({ onClick }) => {
  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        className="inline-flex items-center gap-2.5 text-left focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] rounded whitespace-nowrap shrink-0 cursor-pointer"
      >
        <LoomaLogoMark className="w-6 h-6 shrink-0" />
        <span className="font-semibold text-[16px] tracking-tight text-[#0F172A] whitespace-nowrap shrink-0">
          Looma Auth
        </span>
      </button>
    );
  }
  return (
    <span className="inline-flex items-center gap-2.5 whitespace-nowrap shrink-0">
      <LoomaLogoMark className="w-6 h-6 shrink-0" />
      <span className="font-semibold text-[16px] tracking-tight text-[#0F172A] whitespace-nowrap shrink-0">
        Looma Auth
      </span>
    </span>
  );
};
