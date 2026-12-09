import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
} from "react";
import type {
  ButtonHTMLAttributes,
  InputHTMLAttributes,
  ReactNode,
  SelectHTMLAttributes,
  TextareaHTMLAttributes,
} from "react";
import { createPortal } from "react-dom";
import { twMerge } from "tailwind-merge";
import { AlertTriangle, Check, Copy, X } from "lucide-react";
import { createModalStack } from "./helpers.ts";
import type { ExitStatus, PermissionMode, ReviewStatus } from "./types.ts";

/** Tailwind-aware class merger so explicit width/padding overrides never lose to base classes. */
export function cx(...parts: Array<string | false | null | undefined>): string {
  return twMerge(parts.filter(Boolean).join(" "));
}

export const FOCUS =
  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring focus-visible:ring-offset-2 focus-visible:ring-offset-surface";

const controlBase =
  "w-full min-h-11 sm:min-h-9 rounded-md border border-border-strong bg-surface-elevated px-3 py-2 text-base sm:text-sm text-text placeholder:text-muted transition-colors duration-150 hover:border-text-secondary disabled:cursor-not-allowed disabled:opacity-50";

export const inputCls = cx(controlBase, FOCUS);
export const selectCls = cx(controlBase, FOCUS, "pr-8");
export const textareaCls = cx(controlBase, FOCUS, "min-h-20 resize-y font-mono text-xs leading-relaxed");
export const cardCls = "rounded-lg border border-border bg-surface";
export const labelCls = "block text-xs font-medium text-text-secondary";
export const pageTitleCls =
  "text-[clamp(1.25rem,1.05rem+0.9vw,1.625rem)] font-semibold tracking-[-0.015em] leading-tight text-text";
export const sectionTitleCls =
  "text-[clamp(0.95rem,0.9rem+0.25vw,1.0625rem)] font-semibold leading-snug text-text";

/* Toasts */

type ToastKind = "success" | "error" | "info";
interface Toast {
  id: number;
  kind: ToastKind;
  message: string;
}

const ToastContext = createContext<(kind: ToastKind, message: string) => void>(() => {});

export function useToast(): (kind: ToastKind, message: string) => void {
  return useContext(ToastContext);
}

export function ToastProvider({ children }: { children: ReactNode }): ReactNode {
  const [toasts, setToasts] = useState<Toast[]>([]);

  const push = useCallback((kind: ToastKind, message: string) => {
    const id = Date.now() + Math.random();
    setToasts((current) => [...current, { id, kind, message }]);
    window.setTimeout(() => {
      setToasts((current) => current.filter((toast) => toast.id !== id));
    }, 5_000);
  }, []);

  const tone: Record<ToastKind, string> = {
    success: "border-l-ok",
    error: "border-l-danger",
    info: "border-l-accent",
  };

  return (
    <ToastContext.Provider value={push}>
      {children}
      <div
        aria-live="polite"
        className="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-[min(22rem,calc(100vw-2rem))] flex-col gap-2"
      >
        {toasts.map((toast) => (
          <div
            key={toast.id}
            className={cx(
              "pointer-events-auto rounded-md border border-l-2 border-border-strong bg-surface-elevated px-3.5 py-2.5 text-sm text-text shadow-elevated",
              tone[toast.kind],
            )}
          >
            {toast.message}
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

/* Buttons */

type ButtonVariant = "primary" | "secondary" | "ghost" | "danger" | "success";

const buttonVariants: Record<ButtonVariant, string> = {
  primary: "border border-transparent bg-accent text-accent-fg hover:bg-accent-hover",
  secondary: "border border-border-strong bg-surface-elevated text-text hover:bg-surface-subtle",
  ghost: "border border-transparent bg-transparent text-text-secondary hover:bg-surface-subtle hover:text-text",
  danger: "border border-transparent bg-danger-fill text-danger-fg hover:bg-danger-fill-hover",
  success: "border border-transparent bg-ok-fill text-ok-fg hover:bg-ok-fill-hover",
};

export function Button({
  variant = "secondary",
  size = "md",
  className,
  type = "button",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant; size?: "sm" | "md" }): ReactNode {
  return (
    <button
      type={type}
      className={cx(
        "inline-flex items-center justify-center gap-1.5 rounded-md font-medium transition-colors duration-150 disabled:cursor-not-allowed disabled:opacity-50",
        size === "sm"
          ? "min-h-10 sm:min-h-8 px-3 sm:px-2.5 py-1.5 text-xs"
          : "min-h-11 sm:min-h-9 px-3.5 py-2 text-sm",
        buttonVariants[variant],
        FOCUS,
        className,
      )}
      {...props}
    />
  );
}

export function IconButton({
  label,
  className,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { label: string }): ReactNode {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      className={cx(
        "inline-flex min-h-11 min-w-11 sm:min-h-8 sm:min-w-8 items-center justify-center rounded-md p-1.5 text-muted transition-colors duration-150 hover:bg-surface-subtle hover:text-text",
        FOCUS,
        className,
      )}
      {...props}
    />
  );
}

/* Fields */

export function Field({
  label,
  hint,
  error,
  htmlFor,
  children,
  className,
}: {
  label: string;
  hint?: string;
  error?: string | null;
  htmlFor?: string;
  children: ReactNode;
  className?: string;
}): ReactNode {
  return (
    <div className={cx("min-w-0 space-y-1.5", className)}>
      <label htmlFor={htmlFor} className={labelCls}>
        {label}
      </label>
      {children}
      {error ? (
        <p className="text-xs leading-relaxed text-danger">{error}</p>
      ) : hint ? (
        <p className="text-xs leading-relaxed text-muted">{hint}</p>
      ) : null}
    </div>
  );
}

export function Input(props: InputHTMLAttributes<HTMLInputElement>): ReactNode {
  return <input {...props} className={cx(inputCls, props.className)} />;
}

export function Select(props: SelectHTMLAttributes<HTMLSelectElement>): ReactNode {
  return <select {...props} className={cx(selectCls, props.className)} />;
}

export function Textarea(props: TextareaHTMLAttributes<HTMLTextAreaElement>): ReactNode {
  return <textarea {...props} className={cx(textareaCls, props.className)} />;
}

/* Badges */

export type BadgeTone = "neutral" | "accent" | "ok" | "warn" | "danger";

const badgeTones: Record<BadgeTone, string> = {
  neutral: "border-border-strong bg-surface-subtle text-text-secondary",
  accent: "border-accent bg-accent-subtle text-accent",
  ok: "border-ok-border bg-ok-bg text-ok",
  warn: "border-warn-border bg-warn-bg text-warn",
  danger: "border-danger-border bg-danger-bg text-danger",
};

export function Badge({
  tone = "neutral",
  className,
  children,
}: {
  tone?: BadgeTone;
  className?: string;
  children: ReactNode;
}): ReactNode {
  return (
    <span
      className={cx(
        "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-medium leading-4",
        badgeTones[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

export function permissionBadge(mode: PermissionMode): { label: string; tone: BadgeTone } {
  if (mode === "full_access") return { label: "Full Access", tone: "danger" };
  if (mode === "auto") return { label: "Auto (AI Review)", tone: "accent" };
  return { label: "Request Review", tone: "neutral" };
}

export function reviewBadge(status: ReviewStatus): { label: string; tone: BadgeTone } {
  switch (status) {
    case "approved":
      return { label: "Approved", tone: "ok" };
    case "auto_approved":
      return { label: "AI approved", tone: "ok" };
    case "full_access":
      return { label: "Full access", tone: "danger" };
    case "rejected":
      return { label: "Rejected", tone: "danger" };
    case "auto_rejected":
      return { label: "AI rejected", tone: "danger" };
    case "expired":
      return { label: "Expired", tone: "warn" };
    case "blocked":
      return { label: "Blocked", tone: "warn" };
    default:
      return { label: status, tone: "neutral" };
  }
}

export function exitBadge(status: ExitStatus | null): { label: string; tone: BadgeTone } {
  switch (status) {
    case "ok":
      return { label: "ok", tone: "ok" };
    case "error":
      return { label: "error", tone: "danger" };
    case "timeout":
      return { label: "timeout", tone: "warn" };
    case "blocked":
      return { label: "blocked", tone: "warn" };
    default:
      return { label: "-", tone: "neutral" };
  }
}

/* Modal */

let lockedOverflow: string | null = null;
export const modalStack = createModalStack((locked) => {
  if (locked) {
    lockedOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return;
  }
  document.body.style.overflow = lockedOverflow ?? "";
  lockedOverflow = null;
});

const modalWidths = {
  sm: "max-w-sm",
  md: "max-w-lg",
  lg: "max-w-2xl",
  xl: "max-w-4xl",
  full: "max-w-6xl",
} as const;

export function Modal({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  width = "md",
  tone = "default",
  align = "center",
  dismissible = true,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  description?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: keyof typeof modalWidths;
  tone?: "default" | "critical" | "warn";
  align?: "center" | "right";
  dismissible?: boolean;
}): ReactNode {
  const panelRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  const dismissibleRef = useRef(dismissible);
  dismissibleRef.current = dismissible;
  const titleId = useId();

  useEffect(() => {
    if (!open) return;
    const token = Symbol("modal");
    const previousActive = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    modalStack.open(token);
    panelRef.current?.focus();

    const onKeyDown = (event: KeyboardEvent) => {
      if (!modalStack.isTop(token)) return;
      if (event.key === "Escape") {
        event.stopPropagation();
        if (dismissibleRef.current) closeRef.current();
        return;
      }
      if (event.key !== "Tab" || !panelRef.current) return;
      const focusable = panelRef.current.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
      );
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (!first || !last) return;
      const active = document.activeElement;
      if (!event.shiftKey && active === last) {
        event.preventDefault();
        first.focus();
      } else if (event.shiftKey && (active === first || active === panelRef.current)) {
        event.preventDefault();
        last.focus();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      const wasTop = modalStack.isTop(token);
      modalStack.close(token);
      if (wasTop) previousActive?.focus();
    };
  }, [open]);

  if (!open) return null;

  const borderTone =
    tone === "critical"
      ? "border-danger-border"
      : tone === "warn"
        ? "border-warn-border"
        : "border-border-strong";

  return createPortal(
    <div
      className={cx(
        "fixed inset-0 z-50 flex overflow-y-auto bg-scrim",
        align === "right" ? "justify-end" : "items-start justify-center p-4 sm:p-8",
      )}
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && dismissible) onClose();
      }}
    >
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        className={cx(
          "flex w-full flex-col border bg-surface-elevated shadow-elevated outline-none",
          align === "right" ? "h-full max-w-3xl border-l" : cx("rounded-[10px]", modalWidths[width]),
          borderTone,
        )}
      >
        <header className="flex items-start justify-between gap-4 border-b border-border px-5 py-3.5">
          <div className="min-w-0">
            <h2 id={titleId} className="truncate text-sm font-semibold text-text">
              {title}
            </h2>
            {description ? <div className="mt-1 text-xs text-muted">{description}</div> : null}
          </div>
          <IconButton label="Close dialog" onClick={onClose} disabled={!dismissible}>
            <X size={16} aria-hidden="true" />
          </IconButton>
        </header>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
        {footer ? (
          <footer className="flex flex-wrap items-center justify-end gap-2 border-t border-border px-5 py-3">
            {footer}
          </footer>
        ) : null}
      </div>
    </div>,
    document.body,
  );
}

export function ConfirmDialog({
  open,
  title,
  body,
  confirmLabel = "Confirm",
  tone = "danger",
  busy = false,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  body: ReactNode;
  confirmLabel?: string;
  tone?: "danger" | "primary";
  busy?: boolean;
  onConfirm: () => void;
  onClose: () => void;
}): ReactNode {
  const safeClose = () => {
    if (!busy) onClose();
  };
  return (
    <Modal
      open={open}
      onClose={safeClose}
      dismissible={!busy}
      title={title}
      width="sm"
      tone={tone === "danger" ? "critical" : "default"}
      footer={
        <>
          <Button variant="ghost" onClick={safeClose} disabled={busy}>
            Cancel
          </Button>
          <Button variant={tone === "danger" ? "danger" : "primary"} onClick={onConfirm} disabled={busy}>
            {busy ? "Working..." : confirmLabel}
          </Button>
        </>
      }
    >
      <div className="text-sm leading-relaxed text-text-secondary">{body}</div>
    </Modal>
  );
}

/* Utilities */

/** Clipboard API is unavailable on plain-HTTP origins (WireGuard IP), so keep a fallback. */
export async function copyText(value: string): Promise<boolean> {
  try {
    if (window.isSecureContext && navigator.clipboard) {
      await navigator.clipboard.writeText(value);
      return true;
    }
  } catch {
    // Fall through to execCommand.
  }
  try {
    const area = document.createElement("textarea");
    area.value = value;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    const copied = document.execCommand("copy");
    area.remove();
    return copied;
  } catch {
    return false;
  }
}

export function CopyButton({
  value,
  label = "Copy",
  className,
}: {
  value: string;
  label?: string;
  className?: string;
}): ReactNode {
  const toast = useToast();
  const [copied, setCopied] = useState(false);

  const onClick = async () => {
    const ok = await copyText(value);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1_500);
    } else {
      toast("error", "Copy failed. Select the text and copy manually.");
    }
  };

  return (
    <Button
      variant="ghost"
      size="sm"
      onClick={() => void onClick()}
      aria-label={label}
      title={label}
      className={cx("shrink-0", className)}
    >
      {copied ? <Check size={13} className="text-ok" aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
      <span>{copied ? "Copied" : label}</span>
    </Button>
  );
}

export function CodeBlock({
  text,
  label = "Copy",
  maxHeight = "max-h-72",
  empty = "-",
  caption = "code",
}: {
  text: string | null | undefined;
  label?: string;
  maxHeight?: string;
  empty?: string;
  caption?: string;
}): ReactNode {
  if (!text) return <p className="text-xs text-muted">{empty}</p>;
  return (
    <div className="overflow-hidden rounded-lg border border-border bg-code">
      <div className="flex items-center justify-between gap-2 border-b border-border bg-surface-subtle px-2.5 py-1">
        <span className="font-mono text-[11px] text-muted">{caption}</span>
        <CopyButton value={text} label={label} />
      </div>
      <pre className={cx("overflow-auto p-3 font-mono text-xs leading-relaxed text-text", maxHeight)}>
        <code>{text}</code>
      </pre>
    </div>
  );
}

export function Spinner({ label = "Loading" }: { label?: string }): ReactNode {
  return (
    <div className="flex items-center gap-2 text-sm text-muted" role="status">
      <span
        aria-hidden="true"
        className="size-3.5 animate-spin rounded-full border-2 border-border-strong border-t-accent"
      />
      <span>{label}...</span>
    </div>
  );
}

export function ErrorBox({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}): ReactNode {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-danger-border bg-danger-bg px-3.5 py-2.5 text-sm text-danger"
    >
      <span className="flex min-w-0 items-center gap-2">
        <AlertTriangle size={15} className="shrink-0" aria-hidden="true" />
        <span className="break-words">{message}</span>
      </span>
      {onRetry ? (
        <Button variant="secondary" size="sm" onClick={onRetry}>
          Retry
        </Button>
      ) : null}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
}): ReactNode {
  return (
    <div className="flex flex-col items-center justify-center gap-3 rounded-lg border border-dashed border-border-strong bg-surface px-6 py-12 text-center">
      <p className="text-sm font-semibold text-text">{title}</p>
      {description ? <p className="max-w-md text-xs leading-relaxed text-muted">{description}</p> : null}
      {action}
    </div>
  );
}

/* Dates and numeric formatters */

const dateTimeFormat = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "medium",
});

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return "-";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "-" : dateTimeFormat.format(date);
}

export function relativeTime(value: string | null | undefined): string {
  if (!value) return "never";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "never";
  const seconds = Math.round((Date.now() - date.getTime()) / 1000);
  if (seconds < 10) return "just now";
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3_600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86_400) return `${Math.floor(seconds / 3_600)}h ago`;
  return `${Math.floor(seconds / 86_400)}d ago`;
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return "-";
  if (ms < 1_000) return `${ms} ms`;
  if (ms < 60_000) return `${(ms / 1_000).toFixed(1)} s`;
  return `${Math.floor(ms / 60_000)}m ${Math.round((ms % 60_000) / 1_000)}s`;
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined) return "-";
  if (bytes < 1_024) return `${bytes} B`;
  if (bytes < 1_048_576) return `${(bytes / 1_024).toFixed(1)} KB`;
  if (bytes < 1_073_741_824) return `${(bytes / 1_048_576).toFixed(1)} MB`;
  return `${(bytes / 1_073_741_824).toFixed(1)} GB`;
}
