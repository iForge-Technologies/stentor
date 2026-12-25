/**
 * `@stentor/ui` — Layer 1 Primitives (2027 Spatial Messenger Design System).
 *
 * Accessible, zero-dependency React primitives built on semantic `--st-*` tokens.
 */
import { useEffect, useId, useRef, useState } from "react";
import type {
  ButtonHTMLAttributes,
  InputHTMLAttributes,
  ReactNode,
} from "react";
import { IconClose, IconDelete, IconSearch } from "../icons";
import { useFocusTrap } from "../hooks";

/* ── Button ─────────────────────────────────────────────────────────────── */

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger" | "icon";
export type ButtonSize = "sm" | "md" | "lg";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  active?: boolean;
  fullWidth?: boolean;
}

export function Button({
  variant = "secondary",
  size = "md",
  active = false,
  fullWidth = false,
  className = "",
  type = "button",
  ...rest
}: ButtonProps) {
  return (
    <button
      type={type}
      className={`stp-btn stp-btn--${variant} stp-btn--${size}${active ? " is-active" : ""}${fullWidth ? " stp-btn--full" : ""}${className ? ` ${className}` : ""}`}
      {...rest}
    />
  );
}

/* ── ToggleSwitch (replaces ALL raw HTML checkboxes) ────────────────────── */

export interface ToggleSwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: string;
  description?: string;
  disabled?: boolean;
  id?: string;
}

export function ToggleSwitch({
  checked,
  onChange,
  label,
  description,
  disabled = false,
  id,
}: ToggleSwitchProps) {
  const autoId = useId();
  const controlId = id ?? autoId;
  const descId = description ? `${controlId}-desc` : undefined;

  return (
    <div className={`stp-toggle-row${disabled ? " is-disabled" : ""}`}>
      <div className="stp-toggle-copy">
        <label htmlFor={controlId} className="stp-toggle-label">
          {label}
        </label>
        {description && (
          <p id={descId} className="stp-toggle-desc">
            {description}
          </p>
        )}
      </div>
      <button
        id={controlId}
        type="button"
        role="switch"
        aria-checked={checked}
        aria-describedby={descId}
        disabled={disabled}
        className={`stp-switch${checked ? " is-on" : ""}`}
        onClick={() => onChange(!checked)}
      >
        <span className="stp-switch-thumb" aria-hidden="true" />
      </button>
    </div>
  );
}

/* ── Input ──────────────────────────────────────────────────────────────── */

export interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  label?: string;
  helper?: string;
  error?: string | null;
  trailing?: ReactNode;
  leading?: ReactNode;
}

export function Input({
  label,
  helper,
  error,
  trailing,
  leading,
  className = "",
  id,
  ...rest
}: InputProps) {
  const autoId = useId();
  const inputId = id ?? autoId;
  const errId = error ? `${inputId}-err` : undefined;
  const helpId = !error && helper ? `${inputId}-help` : undefined;

  return (
    <div className={`stp-field${className ? ` ${className}` : ""}`}>
      {label && (
        <label htmlFor={inputId} className="stp-field-label">
          {label}
        </label>
      )}
      <div className={`stp-input-wrap${error ? " is-error" : ""}`}>
        {leading && <span className="stp-input-slot">{leading}</span>}
        <input
          id={inputId}
          className="stp-input"
          aria-invalid={error ? true : undefined}
          aria-describedby={errId ?? helpId}
          {...rest}
        />
        {trailing && <span className="stp-input-slot">{trailing}</span>}
      </div>
      {error ? (
        <p id={errId} className="stp-field-error" role="alert">
          {error}
        </p>
      ) : helper ? (
        <p id={helpId} className="stp-field-helper">
          {helper}
        </p>
      ) : null}
    </div>
  );
}

/* ── OtpInput (6-digit segmented + optional tactile keypad) ─────────────── */

export interface OtpInputProps {
  value: string;
  onChange: (next: string) => void;
  length?: number;
  label?: string;
  showKeypad?: boolean;
  disabled?: boolean;
}

export function OtpInput({
  value,
  onChange,
  length = 6,
  label = "Verification code",
  showKeypad = false,
  disabled = false,
}: OtpInputProps) {
  const inputsRef = useRef<(HTMLInputElement | null)[]>([]);
  const digits = value.replace(/\D/g, "").slice(0, length);

  const setDigitAt = (index: number, ch: string) => {
    const clean = ch.replace(/\D/g, "");
    const arr = Array.from({ length }, (_, i) => digits[i] ?? "");
    if (!clean) {
      arr[index] = "";
      onChange(arr.join(""));
      return;
    }
    let cursor = index;
    for (const c of clean) {
      if (cursor >= length) break;
      arr[cursor] = c;
      cursor += 1;
    }
    onChange(arr.join(""));
    const nextIdx = Math.min(cursor, length - 1);
    inputsRef.current[nextIdx]?.focus();
  };

  const pushKey = (digit: string) => {
    if (disabled || digits.length >= length) return;
    onChange(digits + digit);
  };

  const popKey = () => {
    if (disabled || digits.length === 0) return;
    onChange(digits.slice(0, -1));
  };

  const keypadRows: { d: string; sub: string }[][] = [
    [
      { d: "1", sub: "" },
      { d: "2", sub: "ABC" },
      { d: "3", sub: "DEF" },
    ],
    [
      { d: "4", sub: "GHI" },
      { d: "5", sub: "JKL" },
      { d: "6", sub: "MNO" },
    ],
    [
      { d: "7", sub: "PQRS" },
      { d: "8", sub: "TUV" },
      { d: "9", sub: "WXYZ" },
    ],
  ];

  return (
    <div className="stp-otp">
      <div className="stp-otp-boxes" role="group" aria-label={label}>
        {Array.from({ length }, (_, i) => (
          <input
            key={i}
            ref={(el) => {
              inputsRef.current[i] = el;
            }}
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={length}
            disabled={disabled}
            aria-label={`${label} digit ${i + 1}`}
            className={`stp-otp-box st-tabular${digits[i] ? " is-filled" : ""}`}
            value={digits[i] ?? ""}
            onChange={(e) => setDigitAt(i, e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Backspace" && !digits[i] && i > 0) {
                inputsRef.current[i - 1]?.focus();
              } else if (e.key === "ArrowLeft" && i > 0) {
                inputsRef.current[i - 1]?.focus();
              } else if (e.key === "ArrowRight" && i < length - 1) {
                inputsRef.current[i + 1]?.focus();
              }
            }}
          />
        ))}
      </div>

      {showKeypad && (
        <div className="stp-keypad" aria-label="Numeric keypad">
          {keypadRows.flat().map((key) => (
            <button
              key={key.d}
              type="button"
              disabled={disabled}
              className="stp-key st-tabular"
              onClick={() => pushKey(key.d)}
            >
              <span className="stp-key-digit">{key.d}</span>
              {key.sub && <span className="stp-key-sub">{key.sub}</span>}
            </button>
          ))}
          <div aria-hidden="true" />
          <button
            type="button"
            disabled={disabled}
            className="stp-key st-tabular"
            onClick={() => pushKey("0")}
          >
            <span className="stp-key-digit">0</span>
          </button>
          <button
            type="button"
            disabled={disabled}
            aria-label="Backspace"
            className="stp-key stp-key--ghost"
            onClick={popKey}
          >
            <IconDelete size={18} />
          </button>
        </div>
      )}
    </div>
  );
}

/* ── SearchPill ─────────────────────────────────────────────────────────── */

export interface SearchPillProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  shortcutHint?: string;
  ariaLabel?: string;
  onShortcutClick?: () => void;
}

export function SearchPill({
  value,
  onChange,
  placeholder = "Search commands & chats…",
  shortcutHint,
  ariaLabel = "Search",
  onShortcutClick,
}: SearchPillProps) {
  return (
    <div className="stp-search-pill">
      <IconSearch size={14} className="stp-search-icon" />
      <input
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={ariaLabel}
        className="stp-search-input"
      />
      {value ? (
        <button
          type="button"
          className="stp-search-clear"
          aria-label="Clear search"
          onClick={() => onChange("")}
        >
          <IconClose size={12} />
        </button>
      ) : shortcutHint ? (
        <button
          type="button"
          className="stp-kbd"
          onClick={onShortcutClick}
          aria-label={`Open quick switcher (${shortcutHint})`}
        >
          {shortcutHint}
        </button>
      ) : null}
    </div>
  );
}

/* ── Avatar (presence dot, emerald story ring) ──────────────────────────── */

export interface AvatarProps {
  name: string;
  src?: string;
  size?: "xs" | "sm" | "md" | "lg" | "xl";
  online?: boolean;
  storyRing?: "none" | "unviewed" | "viewed";
  group?: boolean;
  icon?: ReactNode;
}

function initialsOf(name: string): string {
  const clean = name.replace(/^@/, "").trim();
  if (!clean) return "?";
  const parts = clean.split(/[\s._-]+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return clean.slice(0, 2).toUpperCase();
}

const AVATAR_TONES = [
  "linear-gradient(135deg, #2b7a5e 0%, #154534 100%)",
  "linear-gradient(135deg, #266b73 0%, #133e44 100%)",
  "linear-gradient(135deg, #3c6e85 0%, #1f4152 100%)",
  "linear-gradient(135deg, #4b7352 0%, #244029 100%)",
  "linear-gradient(135deg, #8a6a38 0%, #4d391c 100%)",
  "linear-gradient(135deg, #2d7369 0%, #163e39 100%)",
];

function avatarToneOf(name: string): string {
  const clean = name.replace(/^@/, "").trim().toLowerCase();
  let hash = 0;
  for (let i = 0; i < clean.length; i += 1) {
    hash = (hash * 31 + clean.charCodeAt(i)) | 0;
  }
  return AVATAR_TONES[Math.abs(hash) % AVATAR_TONES.length];
}

export function Avatar({
  name,
  src,
  size = "md",
  online = false,
  storyRing = "none",
  icon,
}: AvatarProps) {
  const useTint = !src && !icon;
  return (
    <span
      className={`stp-avatar stp-avatar--${size}${storyRing !== "none" ? ` stp-avatar--ring-${storyRing}` : ""}`}
      aria-hidden="true"
    >
      <span
        className={`stp-avatar-core${useTint ? " has-tint" : ""}`}
        style={useTint ? { background: avatarToneOf(name), color: "#ecfaf3" } : undefined}
      >
        {src ? (
          <img src={src} alt="" className="stp-avatar-img" />
        ) : icon ? (
          icon
        ) : (
          <span className="stp-avatar-initials">{initialsOf(name)}</span>
        )}
      </span>
      {online && <span className="stp-avatar-dot" />}
    </span>
  );
}

/* ── FilterChip ─────────────────────────────────────────────────────────── */

export interface FilterChipProps {
  active: boolean;
  onClick: () => void;
  children: ReactNode;
  count?: number;
}

export function FilterChip({ active, onClick, children, count }: FilterChipProps) {
  return (
    <button
      type="button"
      aria-pressed={active}
      className={`stp-chip${active ? " is-active" : ""}`}
      onClick={onClick}
    >
      <span>{children}</span>
      {count !== undefined && count > 0 && (
        <span className="stp-chip-count st-tabular">{count}</span>
      )}
    </button>
  );
}

/* ── SegmentedCard (Material 3 Expressive grouped settings card) ────────── */

export interface SegmentedCardProps {
  title?: string;
  description?: string;
  children: ReactNode;
  className?: string;
}

export function SegmentedCard({
  title,
  description,
  children,
  className = "",
}: SegmentedCardProps) {
  return (
    <section className={`stp-seg-card${className ? ` ${className}` : ""}`}>
      {(title || description) && (
        <header className="stp-seg-header">
          {title && <h3 className="stp-seg-title">{title}</h3>}
          {description && <p className="stp-seg-desc">{description}</p>}
        </header>
      )}
      <div className="stp-seg-body">{children}</div>
    </section>
  );
}

/* ── Modal ──────────────────────────────────────────────────────────────── */

export interface ModalProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  size?: "sm" | "md" | "lg";
  children: ReactNode;
  footer?: ReactNode;
}

export function Modal({
  open,
  onClose,
  title,
  subtitle,
  size = "md",
  children,
  footer,
}: ModalProps) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useFocusTrap(ref, open, onClose);

  if (!open) return null;

  return (
    <div
      className="stp-modal-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        className={`stp-modal stp-modal--${size}`}
      >
        <header className="stp-modal-header">
          <div className="stp-modal-heading">
            <h2 id={titleId} className="stp-modal-title">
              {title}
            </h2>
            {subtitle && <p className="stp-modal-subtitle">{subtitle}</p>}
          </div>
          <Button
            variant="icon"
            size="sm"
            aria-label={`Close ${title}`}
            onClick={onClose}
          >
            <IconClose size={16} />
          </Button>
        </header>
        <div className="stp-modal-body">{children}</div>
        {footer && <footer className="stp-modal-footer">{footer}</footer>}
      </div>
    </div>
  );
}

/* ── SideDrawer ─────────────────────────────────────────────────────────── */

export interface SideDrawerProps {
  title: string;
  onClose: () => void;
  children: ReactNode;
  ariaLabel?: string;
}

export function SideDrawer({ title, onClose, children, ariaLabel }: SideDrawerProps) {
  return (
    <aside className="stp-drawer" aria-label={ariaLabel ?? title}>
      <header className="stp-drawer-header">
        <h2 className="stp-drawer-title">{title}</h2>
        <Button variant="icon" size="sm" aria-label={`Close ${title}`} onClick={onClose}>
          <IconClose size={16} />
        </Button>
      </header>
      <div className="stp-drawer-body">{children}</div>
    </aside>
  );
}

/* ── GlassPopover ───────────────────────────────────────────────────────── */

export interface GlassPopoverProps {
  open: boolean;
  onClose?: () => void;
  className?: string;
  children: ReactNode;
  role?: "menu" | "dialog" | "region";
  ariaLabel?: string;
}

export function GlassPopover({
  open,
  onClose,
  className = "",
  children,
  role = "menu",
  ariaLabel,
}: GlassPopoverProps) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open || !onClose) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    window.addEventListener("mousedown", onDown);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("mousedown", onDown);
    };
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      ref={ref}
      role={role}
      aria-label={ariaLabel}
      className={`stp-glass-popover${className ? ` ${className}` : ""}`}
    >
      {children}
    </div>
  );
}

/* ── Tooltip ────────────────────────────────────────────────────────────── */

export interface TooltipProps {
  content: string;
  children: ReactNode;
  side?: "top" | "right" | "bottom" | "left";
}

export function Tooltip({ content, children, side = "right" }: TooltipProps) {
  const [visible, setVisible] = useState(false);
  return (
    <span
      className="stp-tooltip-anchor"
      onMouseEnter={() => setVisible(true)}
      onMouseLeave={() => setVisible(false)}
      onPointerDown={() => setVisible(false)}
      onClick={() => setVisible(false)}
      onBlur={() => setVisible(false)}
    >
      {children}
      {visible && (
        <span role="tooltip" className={`stp-tooltip stp-tooltip--${side}`}>
          {content}
        </span>
      )}
    </span>
  );
}

/* ── Toast ──────────────────────────────────────────────────────────────── */

export interface ToastItem {
  id: string;
  message: string;
  tone?: "info" | "success" | "danger";
}

export function ToastStack({
  items,
  onDismiss,
}: {
  items: ToastItem[];
  onDismiss: (id: string) => void;
}) {
  return (
    <div className="stp-toast-stack" aria-live="polite">
      {items.map((item) => (
        <div
          key={item.id}
          role={item.tone === "danger" ? "alert" : "status"}
          className={`stp-toast stp-toast--${item.tone ?? "info"}`}
        >
          <span>{item.message}</span>
          <button
            type="button"
            className="stp-toast-close"
            aria-label="Dismiss notification"
            onClick={() => onDismiss(item.id)}
          >
            <IconClose size={12} />
          </button>
        </div>
      ))}
    </div>
  );
}

/* ── Skeleton ───────────────────────────────────────────────────────────── */

export function Skeleton({
  width = "100%",
  height = 14,
  radius = "sm",
}: {
  width?: number | string;
  height?: number | string;
  radius?: "sm" | "md" | "lg" | "full";
}) {
  return (
    <span
      aria-hidden="true"
      className={`stp-skeleton stp-skeleton--${radius}`}
      style={{ width, height }}
    />
  );
}

/* ── EmptyState ─────────────────────────────────────────────────────────── */

export interface EmptyStateProps {
  icon?: ReactNode;
  title: string;
  description?: string;
  action?: ReactNode;
}

export function EmptyState({ icon, title, description, action }: EmptyStateProps) {
  return (
    <div className="stp-empty">
      {icon && (
        <span className="stp-empty-icon" aria-hidden="true">
          {icon}
        </span>
      )}
      <h3 className="stp-empty-title">{title}</h3>
      {description && <p className="stp-empty-desc">{description}</p>}
      {action && <div className="stp-empty-action">{action}</div>}
    </div>
  );
}
