/**
 * `<AuthGate>` — Consumer-grade, brandable authentication gateway.
 *
 * Designed for `@stentor/ui` adopters: displays a real-app split-pane Sign In /
 * Create Account experience with zero internal URLs or self-hosted dev chrome by
 * default. Optional `allowServerOverride` exposes a collapsed server setting
 * when an app wants end-users to choose their own backend node.
 */
import { useMemo, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import {
  IconArrowLeft,
  IconCheck,
  IconEye,
  IconEyeOff,
  IconFaceId,
  IconFingerprint,
  IconGlobe,
  IconLock,
  IconMail,
  IconPalette,
  IconPhone,
  IconShieldCheck,
  IconUsbKey,
  StentorBrandMark,
} from "../icons";
import { Button, Input, OtpInput, ToggleSwitch } from "../primitives";
import { useOptionalStentor } from "../StentorProvider";

export type AuthMode = "signin" | "register";
export type AuthMethod = "account" | "phone" | "email" | "passkey";

export interface AuthSubmitPayload {
  mode: AuthMode;
  method?: AuthMethod;
  serverUrl: string;
  username: string;
  displayName?: string;
  password: string;
  inviteCode?: string;
}

export interface AuthGateProps {
  defaultServerUrl: string;
  loading?: boolean;
  error?: string | null;
  inviteRequired?: boolean;
  brandName?: string;
  tagline?: string;
  logo?: ReactNode;
  allowServerOverride?: boolean;
  enabledMethods?: AuthMethod[];
  defaultMode?: AuthMode;
  onAuthenticated: (payload: AuthSubmitPayload) => void | Promise<void>;
  onOpenRecovery?: () => void;
}

const COUNTRY_CODES = [
  { code: "+1", label: "US +1" },
  { code: "+44", label: "UK +44" },
  { code: "+49", label: "DE +49" },
  { code: "+81", label: "JP +81" },
  { code: "+91", label: "IN +91" },
];

function passwordScore(pw: string): { level: number; label: string } {
  if (!pw) return { level: 0, label: "" };
  let score = 0;
  if (pw.length >= 8) score += 1;
  if (pw.length >= 12) score += 1;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score += 1;
  if (/[\d\W]/.test(pw)) score += 1;
  const labels = ["Too short", "Fair", "Good", "Strong", "Very strong"];
  return { level: Math.max(1, score), label: labels[score] };
}

export function AuthGate({
  defaultServerUrl,
  loading = false,
  error = null,
  inviteRequired = false,
  brandName = "Stentor",
  tagline = "Private messaging, simplified.",
  logo,
  allowServerOverride = false,
  enabledMethods = ["account", "phone", "email", "passkey"],
  defaultMode = "signin",
  onAuthenticated,
  onOpenRecovery,
}: AuthGateProps) {
  const ctx = useOptionalStentor();

  const [method, setMethod] = useState<AuthMethod>("account");
  const [mode, setMode] = useState<AuthMode>(defaultMode);
  const [serverUrl, setServerUrl] = useState(defaultServerUrl);
  const [showServer, setShowServer] = useState(false);

  const [displayName, setDisplayName] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [inviteCode, setInviteCode] = useState("");
  const [showInviteField, setShowInviteField] = useState(inviteRequired);

  // Phone OTP state
  const [country, setCountry] = useState("+1");
  const [phone, setPhone] = useState("");
  const [phoneStep, setPhoneStep] = useState<"entry" | "otp">("entry");
  const [otp, setOtp] = useState("");

  // Email magic link state
  const [email, setEmail] = useState("");
  const [emailSent, setEmailSent] = useState(false);
  const [emailCode, setEmailCode] = useState("");

  const [localError, setLocalError] = useState<string | null>(null);
  const [methodNotice, setMethodNotice] = useState<string | null>(null);

  const displayError = localError ?? error;
  const strength = useMemo(() => passwordScore(password), [password]);
  const secondaryMethods = enabledMethods.filter((m) => m !== "account");

  const resetMethod = (next: AuthMethod) => {
    setMethod(next);
    setLocalError(null);
    setMethodNotice(null);
  };

  const submitAccount = async (e: FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    const cleanUser = username.trim().replace(/^@/, "");
    if (!cleanUser) {
      setLocalError("Enter your username.");
      return;
    }
    if (password.length < (mode === "register" ? 8 : 1)) {
      setLocalError(
        mode === "register"
          ? "Password must be at least 8 characters."
          : "Enter your password."
      );
      return;
    }
    if (mode === "register" && inviteRequired && !inviteCode.trim()) {
      setLocalError("An invite code is required to join.");
      return;
    }
    await onAuthenticated({
      mode,
      method: "account",
      serverUrl: serverUrl.trim() || defaultServerUrl,
      username: cleanUser,
      displayName: mode === "register" && displayName.trim() ? displayName.trim() : undefined,
      password,
      inviteCode: mode === "register" && inviteCode.trim() ? inviteCode.trim() : undefined,
    });
  };

  return (
    <div className="sta-backdrop">
      {ctx && (
        <button
          type="button"
          className="sta-theme-toggle"
          aria-label="Cycle theme"
          title="Switch color theme"
          onClick={ctx.cycleTheme}
        >
          <IconPalette size={16} />
        </button>
      )}

      <div className="sta-split">
        {/* Left editorial brand panel (desktop) */}
        <aside className="sta-aside sta-aside--hero" aria-hidden="false">
          <div className="sta-hero-center">
            {logo ?? <StentorBrandMark size={56} />}
            <span className="sta-hero-brand">{brandName}</span>
            <h1 className="sta-hero-tagline">{tagline}</h1>
            <p className="sta-hero-meta">End-to-end encrypted</p>
          </div>
        </aside>

        {/* Right authentication card */}
        <main className="sta-card-wrap">
          <div className="sta-mobile-brand">
            {logo ?? <StentorBrandMark size={30} />}
            <span className="sta-brand-word">{brandName}</span>
          </div>

          <div className="sta-card">
            {method === "account" ? (
              <>
                <div className="sta-card-head">
                  <h2 className="sta-card-title">
                    {mode === "signin" ? "Sign in" : "Create your account"}
                  </h2>
                  <p className="sta-card-sub">
                    {mode === "signin"
                      ? `Welcome back to ${brandName}.`
                      : `Get started with ${brandName} in seconds.`}
                  </p>
                </div>

                <div className="sta-mode-tabs" role="tablist" aria-label="Authentication mode">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={mode === "signin"}
                    className={`sta-mode-btn${mode === "signin" ? " is-active" : ""}`}
                    onClick={() => {
                      setMode("signin");
                      setLocalError(null);
                    }}
                  >
                    Sign in
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={mode === "register"}
                    className={`sta-mode-btn${mode === "register" ? " is-active" : ""}`}
                    onClick={() => {
                      setMode("register");
                      setLocalError(null);
                    }}
                  >
                    Create account
                  </button>
                </div>

                <form className="sta-form" onSubmit={(e) => void submitAccount(e)} noValidate>
                  {mode === "register" && (
                    <Input
                      label="Display name"
                      placeholder="Maya Lin"
                      autoComplete="name"
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                    />
                  )}
                  <Input
                    label="Username"
                    placeholder="maya"
                    autoComplete="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                  />
                  <div className="sta-pw-group">
                    <Input
                      label="Password"
                      type={showPassword ? "text" : "password"}
                      placeholder={mode === "register" ? "At least 8 characters" : "Enter your password"}
                      autoComplete={mode === "register" ? "new-password" : "current-password"}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      trailing={
                        <button
                          type="button"
                          className="sta-eye-btn"
                          aria-label={showPassword ? "Hide password" : "Show password"}
                          onClick={() => setShowPassword((v) => !v)}
                        >
                          {showPassword ? <IconEyeOff size={15} /> : <IconEye size={15} />}
                        </button>
                      }
                    />
                    {mode === "register" && password.length > 0 && (
                      <div className="sta-strength">
                        <div className="sta-strength-bars" aria-hidden="true">
                          {[1, 2, 3, 4].map((step) => (
                            <span
                              key={step}
                              className={`sta-strength-bar${strength.level >= step ? ` is-lv-${strength.level}` : ""}`}
                            />
                          ))}
                        </div>
                        <span className="sta-strength-label">{strength.label}</span>
                      </div>
                    )}
                  </div>

                  {mode === "register" && !inviteRequired && (
                    <div className="sta-invite-toggle">
                      <ToggleSwitch
                        label="Invite code"
                        description="Optional"
                        checked={showInviteField}
                        onChange={setShowInviteField}
                      />
                    </div>
                  )}

                  {mode === "register" && (inviteRequired || showInviteField) && (
                    <Input
                      label={inviteRequired ? "Invite code" : undefined}
                      placeholder="Enter invite code"
                      aria-label="Invite code"
                      value={inviteCode}
                      onChange={(e) => setInviteCode(e.target.value)}
                    />
                  )}

                  {allowServerOverride && (
                    showServer ? (
                      <Input
                        label="Custom server"
                        placeholder="https://chat.example.com"
                        leading={<IconGlobe size={14} />}
                        value={serverUrl}
                        onChange={(e) => setServerUrl(e.target.value)}
                      />
                    ) : (
                      <button
                        type="button"
                        className="sta-quiet-link"
                        onClick={() => setShowServer(true)}
                      >
                        Use a different server
                      </button>
                    )
                  )}

                  {displayError && (
                    <p className="stp-field-error" role="alert">
                      {displayError}
                    </p>
                  )}

                  <Button type="submit" variant="primary" size="lg" fullWidth disabled={loading}>
                    {loading
                      ? mode === "signin"
                        ? "Signing in…"
                        : "Creating account…"
                      : mode === "signin"
                        ? "Continue"
                        : "Create account"}
                  </Button>
                </form>

                {secondaryMethods.length > 0 && (
                  <>
                    <div className="sta-or">
                      <span>or continue with</span>
                    </div>
                    <div className="sta-alt-row" role="group" aria-label="Alternative sign-in methods">
                      {secondaryMethods.includes("phone") && (
                        <button
                          type="button"
                          className="sta-alt-btn"
                          onClick={() => resetMethod("phone")}
                        >
                          <IconPhone size={15} />
                          <span>Phone</span>
                        </button>
                      )}
                      {secondaryMethods.includes("email") && (
                        <button
                          type="button"
                          className="sta-alt-btn"
                          onClick={() => resetMethod("email")}
                        >
                          <IconMail size={15} />
                          <span>Email</span>
                        </button>
                      )}
                      {secondaryMethods.includes("passkey") && (
                        <button
                          type="button"
                          className="sta-alt-btn"
                          onClick={() => resetMethod("passkey")}
                        >
                          <IconFingerprint size={15} />
                          <span>Passkey</span>
                        </button>
                      )}
                    </div>
                  </>
                )}

                {onOpenRecovery && mode === "signin" && (
                  <button
                    type="button"
                    className="sta-recovery-link"
                    onClick={onOpenRecovery}
                  >
                    <IconShieldCheck size={13} />
                    <span>Recover with 24-word key</span>
                  </button>
                )}
              </>
            ) : (
              <div className="sta-form">
                <button
                  type="button"
                  className="sta-back-row"
                  onClick={() => resetMethod("account")}
                >
                  <IconArrowLeft size={14} />
                  <span>Back to sign in</span>
                </button>

                {method === "phone" && (
                  <>
                    {phoneStep === "entry" ? (
                      <>
                        <div className="sta-card-head">
                          <h2 className="sta-card-title">Continue with phone</h2>
                          <p className="sta-card-sub">We&apos;ll send a 6-digit verification code.</p>
                        </div>
                        <div className="sta-phone-row">
                          <select
                            aria-label="Country code"
                            className="sta-select st-tabular"
                            value={country}
                            onChange={(e) => setCountry(e.target.value)}
                          >
                            {COUNTRY_CODES.map((c) => (
                              <option key={c.code} value={c.code}>
                                {c.label}
                              </option>
                            ))}
                          </select>
                          <Input
                            placeholder="(555) 019-2834"
                            type="tel"
                            aria-label="Phone number"
                            value={phone}
                            onChange={(e) => setPhone(e.target.value)}
                          />
                        </div>
                        <Button
                          variant="primary"
                          size="lg"
                          fullWidth
                          onClick={() => {
                            if (!phone.trim()) {
                              setLocalError("Enter a phone number.");
                              return;
                            }
                            setLocalError(null);
                            setPhoneStep("otp");
                          }}
                        >
                          Send verification code
                        </Button>
                      </>
                    ) : (
                      <>
                        <div className="sta-otp-head">
                          <h2 className="sta-panel-title">Enter verification code</h2>
                          <p className="sta-helper st-tabular">
                            Sent to {country} {phone}
                          </p>
                        </div>
                        <OtpInput
                          value={otp}
                          onChange={setOtp}
                          showKeypad
                          label="Phone verification code"
                        />
                        <div className="sta-otp-actions">
                          <Button variant="ghost" size="sm" onClick={() => setPhoneStep("entry")}>
                            Change number
                          </Button>
                          <Button
                            variant="primary"
                            size="md"
                            disabled={otp.length < 6}
                            onClick={() =>
                              setMethodNotice(
                                "Phone verification isn't enabled yet. Please sign in with your username and password."
                              )
                            }
                          >
                            Verify code
                          </Button>
                        </div>
                      </>
                    )}
                  </>
                )}

                {method === "email" && (
                  <>
                    <div className="sta-center-icon" aria-hidden="true">
                      <IconMail size={26} />
                    </div>
                    <div className="sta-card-head sta-center">
                      <h2 className="sta-card-title">Continue with email</h2>
                      <p className="sta-card-sub">Sign in with a magic link or 6-digit code.</p>
                    </div>
                    <Input
                      label="Email address"
                      type="email"
                      placeholder="you@example.com"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      trailing={email.includes("@") ? <IconCheck size={14} /> : undefined}
                    />
                    <Button
                      variant="primary"
                      size="lg"
                      fullWidth
                      onClick={() => {
                        if (!email.includes("@")) {
                          setLocalError("Enter a valid email address.");
                          return;
                        }
                        setLocalError(null);
                        setEmailSent(true);
                      }}
                    >
                      {emailSent ? "Link requested" : "Send magic link"}
                    </Button>
                    <div className="sta-divider">or enter 6-digit code</div>
                    <OtpInput value={emailCode} onChange={setEmailCode} label="Email verification code" />
                    {emailSent && (
                      <p className="sta-notice" role="status">
                        Email delivery isn&apos;t enabled yet. Sign in with your username and password to continue.
                      </p>
                    )}
                  </>
                )}

                {method === "passkey" && (
                  <>
                    <div className="sta-card-head sta-center">
                      <h2 className="sta-card-title">Unlock with passkey</h2>
                      <p className="sta-card-sub">Use Touch ID, Face ID, or a security key.</p>
                    </div>
                    <div className="sta-bio-icons" aria-hidden="true">
                      <span className="sta-bio-tile">
                        <IconFingerprint size={32} />
                        <span>Touch ID</span>
                      </span>
                      <span className="sta-bio-tile">
                        <IconFaceId size={32} />
                        <span>Face ID</span>
                      </span>
                    </div>
                    <Button
                      variant="primary"
                      size="lg"
                      fullWidth
                      onClick={() =>
                        setMethodNotice(
                          "Passkeys aren't configured for this app yet. Sign in with your username and password."
                        )
                      }
                    >
                      Unlock with passkey
                    </Button>
                    <button
                      type="button"
                      className="sta-hw-card"
                      onClick={() =>
                        setMethodNotice(
                          "Hardware security key sign-in isn't enabled yet."
                        )
                      }
                    >
                      <IconUsbKey size={18} />
                      <div>
                        <strong>Security key (FIDO2)</strong>
                        <span>Insert or tap your hardware key</span>
                      </div>
                    </button>
                  </>
                )}

                {localError && <p className="stp-field-error" role="alert">{localError}</p>}
                {methodNotice && <p className="sta-notice" role="status">{methodNotice}</p>}
              </div>
            )}
          </div>
        </main>
      </div>
    </div>
  );
}
