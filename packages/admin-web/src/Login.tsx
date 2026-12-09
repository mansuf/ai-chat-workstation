import { useEffect, useState } from "react";
import type { FormEvent, MouseEvent } from "react";
import { ArrowLeft, Eye, EyeOff, LockKeyhole, Moon, ShieldCheck, Sun, Terminal, UserPlus } from "lucide-react";
import { ApiError, api, errorMessage, register, setCsrfToken } from "./api.ts";
import {
  MAX_PASSWORD_BYTES,
  MAX_USERNAME_LENGTH,
  MIN_PASSWORD_LENGTH,
  MIN_USERNAME_LENGTH,
  USERNAME_PATTERN,
  normalizeAuthSession,
} from "./helpers.ts";
import { isModifiedClick } from "./router.ts";
import type { Theme } from "./theme.ts";
import type { ConsoleSession, LoginResponse } from "./types.ts";
import { Button, FOCUS, Field, cx, inputCls } from "./ui.tsx";

export type AuthMode = "signin" | "register";

const BASIC_EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function utf8ByteLength(value: string): number {
  return new TextEncoder().encode(value).length;
}

export function Login({
  onAuthenticated,
  theme,
  onToggleTheme,
  initialMode = "signin",
  registrationEnabled: registrationEnabledProp,
  sessionExpired = false,
  onModeChange,
  onNavigateHome,
}: {
  onAuthenticated: (session: ConsoleSession) => void;
  theme: Theme;
  onToggleTheme: () => void;
  initialMode?: AuthMode;
  registrationEnabled?: boolean;
  sessionExpired?: boolean;
  onModeChange?: (mode: AuthMode) => void;
  onNavigateHome?: () => void;
}) {
  const [registrationEnabled, setRegistrationEnabled] = useState(registrationEnabledProp ?? true);
  const [mode, setMode] = useState<AuthMode>(
    registrationEnabledProp === false ? "signin" : initialMode,
  );

  useEffect(() => {
    if (typeof registrationEnabledProp === "boolean") {
      setRegistrationEnabled(registrationEnabledProp);
      if (!registrationEnabledProp) setMode("signin");
      return;
    }
    let active = true;
    void api
      .get<{ registrationEnabled: boolean }>("/auth/config")
      .then((cfg) => {
        if (!active) return;
        if (typeof cfg?.registrationEnabled === "boolean") {
          setRegistrationEnabled(cfg.registrationEnabled);
          if (!cfg.registrationEnabled) setMode("signin");
        }
      })
      .catch(() => {
        // Default to enabled when endpoint is unreachable; server still enforces ALLOW_REGISTRATION.
      });
    return () => {
      active = false;
    };
  }, [registrationEnabledProp]);

  useEffect(() => {
    const resolved: AuthMode = !registrationEnabled && initialMode === "register" ? "signin" : initialMode;
    setMode(resolved);
  }, [initialMode, registrationEnabled]);

  // Sign-in form state
  const [identifier, setIdentifier] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [showLoginPassword, setShowLoginPassword] = useState(false);

  // Registration form state
  const [regUsername, setRegUsername] = useState("");
  const [regEmail, setRegEmail] = useState("");
  const [regPassword, setRegPassword] = useState("");
  const [regConfirm, setRegConfirm] = useState("");
  const [showRegPassword, setShowRegPassword] = useState(false);
  const [showRegConfirm, setShowRegConfirm] = useState(false);
  const [usernameConflict, setUsernameConflict] = useState<string | null>(null);
  const [emailConflict, setEmailConflict] = useState<string | null>(null);

  const [error, setError] = useState<string | null>(null);
  const [rateLimited, setRateLimited] = useState(false);
  const [busy, setBusy] = useState(false);

  const switchMode = (next: AuthMode) => {
    if (busy || next === mode) return;
    if (next === "register" && !registrationEnabled) return;
    setMode(next);
    setError(null);
    setRateLimited(false);
    setUsernameConflict(null);
    setEmailConflict(null);
    setShowLoginPassword(false);
    setShowRegPassword(false);
    setShowRegConfirm(false);
    onModeChange?.(next);
  };

  const handleHomeClick = (event: MouseEvent<HTMLAnchorElement>) => {
    if (!onNavigateHome || isModifiedClick(event)) return;
    event.preventDefault();
    onNavigateHome();
  };

  const trimmedRegUsername = regUsername.trim();
  const normalizedRegEmail = regEmail.trim().toLowerCase();

  const regUsernameError = (() => {
    if (usernameConflict) return usernameConflict;
    if (regUsername === "") return null;
    if (trimmedRegUsername.length < MIN_USERNAME_LENGTH) {
      return `Use at least ${MIN_USERNAME_LENGTH} characters.`;
    }
    if (trimmedRegUsername.length > MAX_USERNAME_LENGTH) {
      return `Use at most ${MAX_USERNAME_LENGTH} characters.`;
    }
    if (!USERNAME_PATTERN.test(trimmedRegUsername)) {
      return "Use only letters, digits, dots, underscores, and hyphens.";
    }
    return null;
  })();

  const regEmailError = (() => {
    if (emailConflict) return emailConflict;
    if (regEmail === "") return null;
    if (normalizedRegEmail.length > 255 || !BASIC_EMAIL_RE.test(normalizedRegEmail)) {
      return "Enter a valid email address.";
    }
    return null;
  })();

  const regPasswordError = (() => {
    if (regPassword === "") return null;
    if (regPassword.length < MIN_PASSWORD_LENGTH) {
      return `Use at least ${MIN_PASSWORD_LENGTH} characters.`;
    }
    if (utf8ByteLength(regPassword) > MAX_PASSWORD_BYTES) {
      return `Password must be at most ${MAX_PASSWORD_BYTES} bytes.`;
    }
    return null;
  })();

  const regConfirmError =
    regConfirm !== "" && regConfirm !== regPassword ? "Passwords do not match." : null;

  const canSubmitLogin = !busy && identifier.trim().length > 0 && loginPassword.length > 0;
  const canSubmitRegister =
    !busy &&
    trimmedRegUsername.length >= MIN_USERNAME_LENGTH &&
    trimmedRegUsername.length <= MAX_USERNAME_LENGTH &&
    USERNAME_PATTERN.test(trimmedRegUsername) &&
    normalizedRegEmail.length > 0 &&
    normalizedRegEmail.length <= 255 &&
    BASIC_EMAIL_RE.test(normalizedRegEmail) &&
    regPassword.length >= MIN_PASSWORD_LENGTH &&
    utf8ByteLength(regPassword) <= MAX_PASSWORD_BYTES &&
    regConfirm === regPassword;

  const submitSignIn = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!canSubmitLogin) return;
    setBusy(true);
    setError(null);
    setRateLimited(false);
    try {
      const result = await api.post<LoginResponse>("/auth/login", {
        username: identifier.trim(),
        password: loginPassword,
      });
      const normalized = normalizeAuthSession(result);
      setCsrfToken(normalized.csrfToken);
      onAuthenticated(normalized);
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 429) {
        setRateLimited(true);
        setError(caught.message || "Too many attempts. Wait a minute before trying again.");
      } else if (caught instanceof ApiError && caught.status === 401) {
        setError("Invalid username, email, or password.");
      } else if (caught instanceof ApiError && caught.status === 503) {
        setError(caught.message || "Authentication service is busy. Please try again in a moment.");
      } else {
        setError(errorMessage(caught));
      }
    } finally {
      setBusy(false);
    }
  };

  const submitRegister = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (busy) return;
    setError(null);
    setRateLimited(false);
    setUsernameConflict(null);
    setEmailConflict(null);

    if (trimmedRegUsername.length < MIN_USERNAME_LENGTH || trimmedRegUsername.length > MAX_USERNAME_LENGTH) {
      setError(`Username must be between ${MIN_USERNAME_LENGTH} and ${MAX_USERNAME_LENGTH} characters.`);
      return;
    }
    if (!USERNAME_PATTERN.test(trimmedRegUsername)) {
      setError("Username may only contain letters, digits, dots, underscores, and hyphens.");
      return;
    }
    if (!normalizedRegEmail || normalizedRegEmail.length > 255 || !BASIC_EMAIL_RE.test(normalizedRegEmail)) {
      setError("Please enter a valid email address.");
      return;
    }
    if (regPassword.length < MIN_PASSWORD_LENGTH) {
      setError(`Password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
      return;
    }
    if (utf8ByteLength(regPassword) > MAX_PASSWORD_BYTES) {
      setError(`Password must be at most ${MAX_PASSWORD_BYTES} bytes.`);
      return;
    }
    if (regPassword !== regConfirm) {
      setError("Passwords do not match.");
      return;
    }

    setBusy(true);
    try {
      const result = await register({
        username: trimmedRegUsername,
        email: normalizedRegEmail,
        password: regPassword,
      });
      const normalized = normalizeAuthSession(result);
      setCsrfToken(normalized.csrfToken);
      onAuthenticated(normalized);
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 409) {
        const message = caught.message || "An account with that username or email already exists.";
        if (caught.code === "username_exists") {
          setUsernameConflict(message);
        } else if (caught.code === "email_exists") {
          setEmailConflict(message);
        }
        setError(message);
      } else if (caught instanceof ApiError && caught.status === 422) {
        setError(caught.message || "Please check your account details and try again.");
      } else if (caught instanceof ApiError && caught.status === 429) {
        setRateLimited(true);
        setError(caught.message || "Too many registration attempts. Wait before trying again.");
      } else if (caught instanceof ApiError && caught.status === 503) {
        setError(caught.message || "Authentication service is busy. Please try again in a moment.");
      } else {
        setError(errorMessage(caught));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="relative flex min-h-full flex-col bg-bg px-4 py-6 sm:py-10">
      <div className="mx-auto flex w-full max-w-5xl items-center justify-between gap-2">
        <a
          href="/"
          onClick={handleHomeClick}
          className={cx(
            "inline-flex min-h-11 sm:min-h-8 items-center gap-1.5 rounded-md border border-border-strong bg-surface-elevated px-3 py-1.5 text-xs font-medium text-text transition-colors duration-150 hover:bg-surface-subtle",
            FOCUS,
          )}
        >
          <ArrowLeft size={14} aria-hidden="true" />
          <span>Back to overview</span>
        </a>
        <Button
          size="sm"
          variant="secondary"
          onClick={onToggleTheme}
          aria-pressed={theme === "dark"}
          aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
        >
          {theme === "dark" ? (
            <Sun size={14} aria-hidden="true" />
          ) : (
            <Moon size={14} aria-hidden="true" />
          )}
          <span>{theme === "dark" ? "Light theme" : "Dark theme"}</span>
        </Button>
      </div>

      <main id="main-content" className="mx-auto flex w-full max-w-md flex-1 flex-col justify-center py-8">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex size-10 items-center justify-center rounded-md border border-border-strong bg-surface text-accent">
            <Terminal size={18} aria-hidden="true" />
          </div>
          <div>
            <p className="text-sm font-semibold leading-tight text-text">AI Chat Workstation</p>
            <p className="text-xs leading-tight text-muted">Control console</p>
          </div>
        </div>

        <div className="rounded-lg border border-border bg-surface p-5">
          {registrationEnabled ? (
            <div
              role="tablist"
              aria-label="Account access mode"
              className="mb-4 grid grid-cols-2 gap-1 rounded-md border border-border bg-surface-subtle p-1"
            >
              <button
                type="button"
                role="tab"
                id="auth-tab-signin"
                aria-selected={mode === "signin"}
                aria-controls="auth-panel-signin"
                onClick={() => switchMode("signin")}
                disabled={busy}
                className={cx(
                  "min-h-9 rounded px-3 py-1.5 text-xs font-medium transition-colors duration-150",
                  mode === "signin"
                    ? "bg-surface-elevated text-text shadow-xs"
                    : "text-text-secondary hover:text-text",
                  FOCUS,
                )}
              >
                Sign in
              </button>
              <button
                type="button"
                role="tab"
                id="auth-tab-register"
                aria-selected={mode === "register"}
                aria-controls="auth-panel-register"
                onClick={() => switchMode("register")}
                disabled={busy}
                className={cx(
                  "min-h-9 rounded px-3 py-1.5 text-xs font-medium transition-colors duration-150",
                  mode === "register"
                    ? "bg-surface-elevated text-text shadow-xs"
                    : "text-text-secondary hover:text-text",
                  FOCUS,
                )}
              >
                Create account
              </button>
            </div>
          ) : null}

          {mode === "signin" ? (
            <form
              id="auth-panel-signin"
              role="tabpanel"
              aria-labelledby="auth-tab-signin"
              onSubmit={(event) => void submitSignIn(event)}
              className="space-y-4"
              noValidate
            >
              <div className="space-y-1">
                <h1 className="text-[clamp(1.25rem,1.1rem+0.5vw,1.5rem)] font-semibold tracking-[-0.015em] leading-tight text-text">
                  Sign in
                </h1>
                <p className="text-xs leading-relaxed text-muted">
                  Access your isolated workspace for workstations, skills, MCPs, OAuth clients, and settings.
                </p>
              </div>

              {sessionExpired && !error ? (
                <p
                  role="status"
                  className="rounded-md border border-warn-border bg-warn-bg px-3 py-2 text-xs leading-relaxed text-warn"
                >
                  Your session expired. Sign in again to continue.
                </p>
              ) : null}

              {error ? (
                <p
                  role="alert"
                  className="flex items-start gap-2 rounded-md border border-danger-border bg-danger-bg px-3 py-2 text-xs leading-relaxed text-danger"
                >
                  <LockKeyhole size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
                  <span>
                    {error}
                    {rateLimited ? " Sign-in is rate limited; retrying too soon extends the lockout." : ""}
                  </span>
                </p>
              ) : null}

              <Field label="Username or email" htmlFor="login-username">
                <input
                  id="login-username"
                  name="username"
                  autoComplete="username"
                  autoFocus
                  required
                  value={identifier}
                  onChange={(event) => setIdentifier(event.target.value)}
                  className={inputCls}
                  placeholder="alice or alice@example.com"
                  spellCheck={false}
                />
              </Field>

              <Field label="Password" htmlFor="login-password">
                <div className="relative">
                  <input
                    id="login-password"
                    name="password"
                    type={showLoginPassword ? "text" : "password"}
                    autoComplete="current-password"
                    required
                    value={loginPassword}
                    onChange={(event) => setLoginPassword(event.target.value)}
                    className={cx(inputCls, "pr-12")}
                  />
                  <button
                    type="button"
                    onClick={() => setShowLoginPassword((value) => !value)}
                    aria-label={showLoginPassword ? "Hide password" : "Show password"}
                    title={showLoginPassword ? "Hide password" : "Show password"}
                    className={cx(
                      "absolute right-1 top-1/2 inline-flex min-h-9 min-w-9 -translate-y-1/2 items-center justify-center rounded-md text-muted transition-colors duration-150 hover:bg-surface-subtle hover:text-text",
                      FOCUS,
                    )}
                  >
                    {showLoginPassword ? (
                      <EyeOff size={15} aria-hidden="true" />
                    ) : (
                      <Eye size={15} aria-hidden="true" />
                    )}
                  </button>
                </div>
              </Field>

              <Button type="submit" variant="primary" className="w-full" disabled={!canSubmitLogin}>
                {busy ? "Signing in..." : "Sign in"}
              </Button>

              {registrationEnabled ? (
                <p className="pt-1 text-center text-xs text-muted">
                  Need a workspace?{" "}
                  <button
                    type="button"
                    onClick={() => switchMode("register")}
                    disabled={busy}
                    className={cx("rounded font-medium text-accent hover:underline", FOCUS)}
                  >
                    Create an account
                  </button>
                </p>
              ) : null}
            </form>
          ) : (
            <form
              id="auth-panel-register"
              role="tabpanel"
              aria-labelledby="auth-tab-register"
              onSubmit={(event) => void submitRegister(event)}
              className="space-y-4"
              noValidate
            >
              <div className="space-y-1">
                <h1 className="text-[clamp(1.25rem,1.1rem+0.5vw,1.5rem)] font-semibold tracking-[-0.015em] leading-tight text-text">
                  Create account
                </h1>
                <p className="text-xs leading-relaxed text-muted">
                  Each account gets its own isolated personal workspace for workstations, skills, MCPs, OAuth
                  clients, and AI reviewer settings.
                </p>
              </div>

              {sessionExpired && !error ? (
                <p
                  role="status"
                  className="rounded-md border border-warn-border bg-warn-bg px-3 py-2 text-xs leading-relaxed text-warn"
                >
                  Your session expired. Sign in again to continue.
                </p>
              ) : null}

              {error ? (
                <p
                  role="alert"
                  className="flex items-start gap-2 rounded-md border border-danger-border bg-danger-bg px-3 py-2 text-xs leading-relaxed text-danger"
                >
                  <LockKeyhole size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
                  <span>
                    {error}
                    {rateLimited ? " Registration is rate limited; wait before trying again." : ""}
                  </span>
                </p>
              ) : null}

              <Field
                label="Username"
                htmlFor="register-username"
                hint="3-64 characters: letters, digits, dots, underscores, hyphens"
                error={regUsernameError}
              >
                <input
                  id="register-username"
                  name="username"
                  autoComplete="username"
                  autoFocus
                  required
                  minLength={MIN_USERNAME_LENGTH}
                  maxLength={MAX_USERNAME_LENGTH}
                  value={regUsername}
                  onChange={(event) => {
                    setRegUsername(event.target.value);
                    if (usernameConflict) setUsernameConflict(null);
                  }}
                  className={inputCls}
                  placeholder="alice"
                  spellCheck={false}
                />
              </Field>

              <Field label="Email" htmlFor="register-email" error={regEmailError}>
                <input
                  id="register-email"
                  name="email"
                  type="email"
                  autoComplete="email"
                  required
                  maxLength={255}
                  value={regEmail}
                  onChange={(event) => {
                    setRegEmail(event.target.value);
                    if (emailConflict) setEmailConflict(null);
                  }}
                  className={inputCls}
                  placeholder="alice@example.com"
                  spellCheck={false}
                />
              </Field>

              <Field
                label="Password"
                htmlFor="register-password"
                hint={`At least ${MIN_PASSWORD_LENGTH} characters.`}
                error={regPasswordError}
              >
                <div className="relative">
                  <input
                    id="register-password"
                    name="password"
                    type={showRegPassword ? "text" : "password"}
                    autoComplete="new-password"
                    required
                    minLength={MIN_PASSWORD_LENGTH}
                    value={regPassword}
                    onChange={(event) => setRegPassword(event.target.value)}
                    className={cx(inputCls, "pr-12")}
                  />
                  <button
                    type="button"
                    onClick={() => setShowRegPassword((value) => !value)}
                    aria-label={showRegPassword ? "Hide password" : "Show password"}
                    title={showRegPassword ? "Hide password" : "Show password"}
                    className={cx(
                      "absolute right-1 top-1/2 inline-flex min-h-9 min-w-9 -translate-y-1/2 items-center justify-center rounded-md text-muted transition-colors duration-150 hover:bg-surface-subtle hover:text-text",
                      FOCUS,
                    )}
                  >
                    {showRegPassword ? (
                      <EyeOff size={15} aria-hidden="true" />
                    ) : (
                      <Eye size={15} aria-hidden="true" />
                    )}
                  </button>
                </div>
              </Field>

              <Field label="Confirm password" htmlFor="register-confirm" error={regConfirmError}>
                <div className="relative">
                  <input
                    id="register-confirm"
                    name="confirmPassword"
                    type={showRegConfirm ? "text" : "password"}
                    autoComplete="new-password"
                    required
                    value={regConfirm}
                    onChange={(event) => setRegConfirm(event.target.value)}
                    className={cx(inputCls, "pr-12")}
                  />
                  <button
                    type="button"
                    onClick={() => setShowRegConfirm((value) => !value)}
                    aria-label={showRegConfirm ? "Hide confirm password" : "Show confirm password"}
                    title={showRegConfirm ? "Hide confirm password" : "Show confirm password"}
                    className={cx(
                      "absolute right-1 top-1/2 inline-flex min-h-9 min-w-9 -translate-y-1/2 items-center justify-center rounded-md text-muted transition-colors duration-150 hover:bg-surface-subtle hover:text-text",
                      FOCUS,
                    )}
                  >
                    {showRegConfirm ? (
                      <EyeOff size={15} aria-hidden="true" />
                    ) : (
                      <Eye size={15} aria-hidden="true" />
                    )}
                  </button>
                </div>
              </Field>

              <Button type="submit" variant="primary" className="w-full" disabled={!canSubmitRegister}>
                <UserPlus size={15} aria-hidden="true" />
                {busy ? "Creating account..." : "Create account"}
              </Button>

              <p className="pt-1 text-center text-xs text-muted">
                Already have an account?{" "}
                <button
                  type="button"
                  onClick={() => switchMode("signin")}
                  disabled={busy}
                  className={cx("rounded font-medium text-accent hover:underline", FOCUS)}
                >
                  Sign in
                </button>
              </p>
            </form>
          )}
        </div>

        <p className="mt-4 flex items-start gap-2 text-xs leading-relaxed text-muted">
          <ShieldCheck size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
          <span>
            Sessions use HttpOnly cookies with per-session CSRF tokens. Every account is isolated by{" "}
            <span className="font-mono text-text-secondary">owner_user_id</span> across workstations, OAuth
            clients, libraries, and review settings.
          </span>
        </p>
      </main>
    </div>
  );
}
