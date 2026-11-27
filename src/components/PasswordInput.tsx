import React, { useState } from 'react';
import { Eye, EyeOff } from 'lucide-react';

export const MIN_PASSWORD_LENGTH = 8;

const COMMON_WEAK_PATTERNS = [
  'password123',
  'qwerty12345',
  'letmein1234',
  'admin123456',
  'looma123456',
];

export function evaluateClientPassword(password: string, minLength = MIN_PASSWORD_LENGTH): {
  valid: boolean;
  checks: Array<{ label: string; ok: boolean }>;
  errorMessage: string | null;
} {
  const hasMinLength = password.length >= minLength;
  const hasMixedCase = /[a-z]/.test(password) && /[A-Z]/.test(password);
  const hasNumber = /\d/.test(password);
  const hasSymbol = /[^a-zA-Z0-9]/.test(password);
  const isCommonWeak = COMMON_WEAK_PATTERNS.some((w) => password.toLowerCase().includes(w));

  let score = 0;
  if (hasMinLength) score += 2;
  if (password.length >= 14) score += 1;
  if (hasMixedCase) score += 1;
  if (hasNumber) score += 1;
  if (hasSymbol) score += 1;
  if (isCommonWeak) score = Math.max(0, score - 3);

  const valid = hasMinLength && score >= 4;
  let errorMessage: string | null = null;
  if (!hasMinLength) {
    errorMessage = `Password must be at least ${minLength} characters.`;
  } else if (isCommonWeak) {
    errorMessage = 'Avoid common or predictable password patterns.';
  } else if (!valid) {
    errorMessage = 'Password must be at least 8 characters and include mixed-case letters with a number or symbol.';
  }

  return {
    valid,
    checks: [
      { label: `At least ${minLength} characters`, ok: hasMinLength },
      { label: 'Upper & lowercase letters', ok: hasMixedCase },
      { label: 'Number & symbol', ok: hasNumber && hasSymbol },
    ],
    errorMessage,
  };
}

interface PasswordInputProps extends Omit<React.InputHTMLAttributes<HTMLInputElement>, 'type'> {
  wrapperClassName?: string;
}

export const PasswordInput: React.FC<PasswordInputProps> = ({
  className = '',
  wrapperClassName = '',
  ...props
}) => {
  const [visible, setVisible] = useState(false);

  return (
    <div className={`relative ${wrapperClassName}`}>
      <input
        {...props}
        type={visible ? 'text' : 'password'}
        className={`${className} pr-10`}
      />
      <button
        type="button"
        onClick={() => setVisible((v) => !v)}
        aria-label={visible ? 'Hide password' : 'Show password'}
        aria-pressed={visible}
        className="absolute inset-y-0 right-0 px-3 flex items-center text-slate-400 hover:text-slate-700 focus:outline-none focus-visible:text-[#1D4ED8] cursor-pointer"
      >
        {visible ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
      </button>
    </div>
  );
};

export const PasswordRequirements: React.FC<{ password: string; minLength?: number }> = ({
  password,
  minLength = MIN_PASSWORD_LENGTH,
}) => {
  const { checks } = evaluateClientPassword(password, minLength);

  return (
    <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-xs text-slate-500">
      {checks.map((c) => (
        <span key={c.label} className={c.ok ? 'text-emerald-700 font-medium' : ''}>
          {c.ok ? '✓' : '·'} {c.label}
        </span>
      ))}
    </div>
  );
};
