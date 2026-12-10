import { useEffect, useState } from "react";
import type { FormEvent, MouseEvent, ReactNode } from "react";
import { AlertTriangle, Eye, EyeOff, KeySquare, LogOut, ShieldAlert, Trash2, User } from "lucide-react";
import { ApiError, changePassword, deleteAccount, errorMessage } from "./api.ts";
import { DELETE_ACCOUNT_PHRASE, MAX_PASSWORD_BYTES, MIN_PASSWORD_LENGTH } from "./helpers.ts";
import { isModifiedClick } from "./router.ts";
import type { ConsoleSession } from "./types.ts";
import {
  Badge,
  Button,
  FOCUS,
  Field,
  Modal,
  cardCls,
  cx,
  inputCls,
  pageTitleCls,
  sectionTitleCls,
  useToast,
} from "./ui.tsx";

function utf8ByteLength(value: string): number {
  return new TextEncoder().encode(value).length;
}

export function AccountScreen({
  session,
  onSignOut,
  onAccountDeleted,
  onOpenPrivacy,
}: {
  session: ConsoleSession;
  onSignOut: () => Promise<void>;
  onAccountDeleted: () => void;
  onOpenPrivacy?: () => void;
}): ReactNode {
  const toast = useToast();

  // Change password form state
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showCurrent, setShowCurrent] = useState(false);
  const [showNew, setShowNew] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [pwError, setPwError] = useState<string | null>(null);
  const [pwBusy, setPwBusy] = useState(false);

  // Permanent deletion modal state
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deletePassword, setDeletePassword] = useState("");
  const [showDeletePassword, setShowDeletePassword] = useState(false);
  const [confirmPhrase, setConfirmPhrase] = useState("");
  const [acknowledged, setAcknowledged] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  useEffect(() => {
    if (!deleteOpen) return;
    setDeletePassword("");
    setShowDeletePassword(false);
    setConfirmPhrase("");
    setAcknowledged(false);
    setDeleteError(null);
  }, [deleteOpen]);

  const newPasswordError = (() => {
    if (newPassword === "") return null;
    if (newPassword.length < MIN_PASSWORD_LENGTH) {
      return `Use at least ${MIN_PASSWORD_LENGTH} characters.`;
    }
    if (utf8ByteLength(newPassword) > MAX_PASSWORD_BYTES) {
      return `Password must be at most ${MAX_PASSWORD_BYTES} bytes.`;
    }
    return null;
  })();

  const confirmError =
    confirmPassword !== "" && confirmPassword !== newPassword ? "New passwords do not match." : null;

  const canSavePassword =
    !pwBusy &&
    currentPassword.length > 0 &&
    newPassword.length >= MIN_PASSWORD_LENGTH &&
    utf8ByteLength(newPassword) <= MAX_PASSWORD_BYTES &&
    confirmPassword === newPassword;

  const submitPassword = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!canSavePassword) return;
    setPwBusy(true);
    setPwError(null);
    try {
      await changePassword({ currentPassword, newPassword });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setShowCurrent(false);
      setShowNew(false);
      setShowConfirm(false);
      toast("success", "Password updated. Other active sessions were signed out.");
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 403) {
        setPwError("Current password is incorrect.");
      } else {
        setPwError(errorMessage(caught));
      }
    } finally {
      setPwBusy(false);
    }
  };

  const canConfirmDelete =
    !deleteBusy &&
    deletePassword.length > 0 &&
    confirmPhrase.trim() === DELETE_ACCOUNT_PHRASE &&
    acknowledged;

  const submitDeleteAccount = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!canConfirmDelete) return;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await deleteAccount({
        currentPassword: deletePassword,
        confirmPhrase: DELETE_ACCOUNT_PHRASE,
      });
      setDeleteOpen(false);
      onAccountDeleted();
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 403) {
        setDeleteError("Current password is incorrect.");
      } else {
        setDeleteError(errorMessage(caught));
      }
    } finally {
      setDeleteBusy(false);
    }
  };

  return (
    <div className="max-w-3xl space-y-6">
      <div className="space-y-1">
        <h1 className={pageTitleCls}>Account</h1>
        <p className="text-sm leading-relaxed text-text-secondary">
          Manage your sign-in credentials, active session, and permanent account deletion.
        </p>
      </div>

      {/* Account profile summary */}
      <section aria-labelledby="account-profile-heading" className={cx(cardCls, "p-5")}>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex min-w-0 items-start gap-3">
            <span className="flex size-10 shrink-0 items-center justify-center rounded-md border border-border-strong bg-surface-subtle text-accent">
              <User size={18} aria-hidden="true" />
            </span>
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h2 id="account-profile-heading" className={sectionTitleCls}>
                  {session.username}
                </h2>
                <Badge tone="ok">Active</Badge>
              </div>
              <p className="text-xs text-muted">
                {session.email ?? "No email address set on this account"}
              </p>
              <p className="break-all font-mono text-[11px] text-muted">ID: {session.userId}</p>
            </div>
          </div>

          <Button size="sm" variant="secondary" onClick={() => void onSignOut()}>
            <LogOut size={14} aria-hidden="true" />
            Sign out
          </Button>
        </div>

        {onOpenPrivacy ? (
          <div className="mt-4 border-t border-border pt-3 text-xs leading-relaxed text-text-secondary">
            All stored execution history, skills, MCP bundles, and workstation settings belong strictly
            to this account. Review the{" "}
            <a
              href="/privacy"
              onClick={(event: MouseEvent<HTMLAnchorElement>) => {
                if (isModifiedClick(event)) return;
                event.preventDefault();
                onOpenPrivacy();
              }}
              className={cx("rounded font-medium text-accent hover:underline", FOCUS)}
            >
              Privacy Policy
            </a>{" "}
            for details on data storage and removal.
          </div>
        ) : null}
      </section>

      {/* Change password */}
      <section id="change-password" aria-labelledby="change-password-heading" className={cx(cardCls, "p-5")}>
        <div className="mb-4 flex items-start gap-3">
          <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-md border border-border bg-surface-subtle text-text-secondary">
            <KeySquare size={15} aria-hidden="true" />
          </span>
          <div className="min-w-0 space-y-0.5">
            <h2 id="change-password-heading" className={sectionTitleCls}>
              Change password
            </h2>
            <p className="text-xs leading-relaxed text-muted">
              Updating your password keeps this browser session active and signs out every other
              session for your account.
            </p>
          </div>
        </div>

        <form onSubmit={(event) => void submitPassword(event)} className="space-y-4" noValidate>
          {pwError ? (
            <p
              role="alert"
              className="flex items-start gap-2 rounded-md border border-danger-border bg-danger-bg px-3 py-2 text-xs leading-relaxed text-danger"
            >
              <AlertTriangle size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
              <span>{pwError}</span>
            </p>
          ) : null}

          <Field label="Current password" htmlFor="account-pw-current">
            <div className="relative">
              <input
                id="account-pw-current"
                type={showCurrent ? "text" : "password"}
                autoComplete="current-password"
                required
                value={currentPassword}
                onChange={(event) => setCurrentPassword(event.target.value)}
                className={cx(inputCls, "pr-12")}
              />
              <button
                type="button"
                onClick={() => setShowCurrent((value) => !value)}
                aria-label={showCurrent ? "Hide current password" : "Show current password"}
                className={cx(
                  "absolute right-1 top-1/2 inline-flex min-h-9 min-w-9 -translate-y-1/2 items-center justify-center rounded-md text-muted transition-colors duration-150 hover:bg-surface-subtle hover:text-text",
                  FOCUS,
                )}
              >
                {showCurrent ? <EyeOff size={15} aria-hidden="true" /> : <Eye size={15} aria-hidden="true" />}
              </button>
            </div>
          </Field>

          <Field
            label="New password"
            htmlFor="account-pw-new"
            hint={`At least ${MIN_PASSWORD_LENGTH} characters.`}
            error={newPasswordError}
          >
            <div className="relative">
              <input
                id="account-pw-new"
                type={showNew ? "text" : "password"}
                autoComplete="new-password"
                required
                minLength={MIN_PASSWORD_LENGTH}
                value={newPassword}
                onChange={(event) => setNewPassword(event.target.value)}
                className={cx(inputCls, "pr-12")}
              />
              <button
                type="button"
                onClick={() => setShowNew((value) => !value)}
                aria-label={showNew ? "Hide new password" : "Show new password"}
                className={cx(
                  "absolute right-1 top-1/2 inline-flex min-h-9 min-w-9 -translate-y-1/2 items-center justify-center rounded-md text-muted transition-colors duration-150 hover:bg-surface-subtle hover:text-text",
                  FOCUS,
                )}
              >
                {showNew ? <EyeOff size={15} aria-hidden="true" /> : <Eye size={15} aria-hidden="true" />}
              </button>
            </div>
          </Field>

          <Field label="Confirm new password" htmlFor="account-pw-confirm" error={confirmError}>
            <div className="relative">
              <input
                id="account-pw-confirm"
                type={showConfirm ? "text" : "password"}
                autoComplete="new-password"
                required
                value={confirmPassword}
                onChange={(event) => setConfirmPassword(event.target.value)}
                className={cx(inputCls, "pr-12")}
              />
              <button
                type="button"
                onClick={() => setShowConfirm((value) => !value)}
                aria-label={showConfirm ? "Hide confirm password" : "Show confirm password"}
                className={cx(
                  "absolute right-1 top-1/2 inline-flex min-h-9 min-w-9 -translate-y-1/2 items-center justify-center rounded-md text-muted transition-colors duration-150 hover:bg-surface-subtle hover:text-text",
                  FOCUS,
                )}
              >
                {showConfirm ? <EyeOff size={15} aria-hidden="true" /> : <Eye size={15} aria-hidden="true" />}
              </button>
            </div>
          </Field>

          <div className="flex justify-end pt-1">
            <Button type="submit" variant="primary" disabled={!canSavePassword}>
              {pwBusy ? "Updating..." : "Update password"}
            </Button>
          </div>
        </form>
      </section>

      {/* Danger zone: permanent account deletion */}
      <section
        id="delete-account"
        aria-labelledby="delete-account-heading"
        className="rounded-lg border border-danger-border bg-surface p-5"
      >
        <div className="flex items-start gap-3">
          <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-md border border-danger-border bg-danger-bg text-danger">
            <ShieldAlert size={16} aria-hidden="true" />
          </span>
          <div className="min-w-0 flex-1 space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <h2 id="delete-account-heading" className={sectionTitleCls}>
                Delete account
              </h2>
              <Badge tone="danger">Permanent</Badge>
            </div>
            <p className="text-xs leading-relaxed text-text-secondary">
              Permanently remove your account from the database and erase all data linked to{" "}
              <span className="font-mono font-medium text-text">{session.username}</span>. This
              cannot be undone.
            </p>
            <ul className="list-disc space-y-1 pl-4 text-xs leading-relaxed text-muted">
              <li>Immediately signs you out and closes all active console and MCP sessions.</li>
              <li>Disconnects all paired PC agents and deletes every workstation record.</li>
              <li>Deletes all OAuth clients, tokens, authorization codes, and personal settings.</li>
              <li>Deletes all command execution history and approval records from the database.</li>
              <li>Purges your entire global skills and global MCP bundle directories from the relay.</li>
            </ul>
            <div className="pt-2">
              <Button
                id="open-delete-account-modal"
                variant="danger"
                onClick={() => setDeleteOpen(true)}
              >
                <Trash2 size={14} aria-hidden="true" />
                Delete account permanently
              </Button>
            </div>
          </div>
        </div>
      </section>

      {/* Final confirmation modal */}
      <Modal
        open={deleteOpen}
        onClose={() => {
          if (!deleteBusy) setDeleteOpen(false);
        }}
        dismissible={!deleteBusy}
        title="Final confirmation: delete your account?"
        description="This permanently erases your account and all data with no recovery."
        width="md"
        tone="critical"
        footer={
          <>
            <Button
              variant="ghost"
              onClick={() => setDeleteOpen(false)}
              disabled={deleteBusy}
            >
              Cancel
            </Button>
            <Button
              id="confirm-delete-account-btn"
              type="submit"
              form="delete-account-confirm-form"
              variant="danger"
              disabled={!canConfirmDelete}
            >
              <Trash2 size={14} aria-hidden="true" />
              {deleteBusy ? "Deleting account..." : "Yes, permanently delete my account"}
            </Button>
          </>
        }
      >
        <form
          id="delete-account-confirm-form"
          onSubmit={(event) => void submitDeleteAccount(event)}
          className="space-y-4"
          noValidate
        >
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-md border border-danger-border bg-danger-bg px-3.5 py-2.5 text-xs leading-relaxed text-danger"
          >
            <AlertTriangle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
            <p className="min-w-0">
              You are about to permanently delete{" "}
              <strong className="font-semibold">{session.username}</strong>. Your account, sessions,
              workstations, OAuth clients, execution history, approvals, settings, global skills, and
              global MCPs will be completely erased and you will be signed out immediately.
            </p>
          </div>

          {deleteError ? (
            <p
              role="alert"
              className="rounded-md border border-danger-border bg-danger-bg px-3 py-2 text-xs leading-relaxed text-danger"
            >
              {deleteError}
            </p>
          ) : null}

          <Field label="Current password" htmlFor="delete-account-password">
            <div className="relative">
              <input
                id="delete-account-password"
                type={showDeletePassword ? "text" : "password"}
                autoComplete="current-password"
                required
                value={deletePassword}
                onChange={(event) => setDeletePassword(event.target.value)}
                className={cx(inputCls, "pr-12")}
                placeholder="Enter your current password"
              />
              <button
                type="button"
                onClick={() => setShowDeletePassword((value) => !value)}
                aria-label={showDeletePassword ? "Hide password" : "Show password"}
                className={cx(
                  "absolute right-1 top-1/2 inline-flex min-h-9 min-w-9 -translate-y-1/2 items-center justify-center rounded-md text-muted transition-colors duration-150 hover:bg-surface-subtle hover:text-text",
                  FOCUS,
                )}
              >
                {showDeletePassword ? (
                  <EyeOff size={15} aria-hidden="true" />
                ) : (
                  <Eye size={15} aria-hidden="true" />
                )}
              </button>
            </div>
          </Field>

          <Field
            label={`Type "${DELETE_ACCOUNT_PHRASE}" to confirm`}
            htmlFor="delete-account-phrase"
          >
            <input
              id="delete-account-phrase"
              type="text"
              autoComplete="off"
              spellCheck={false}
              value={confirmPhrase}
              onChange={(event) => setConfirmPhrase(event.target.value)}
              className={cx(inputCls, "font-mono")}
              placeholder={DELETE_ACCOUNT_PHRASE}
            />
          </Field>

          <label
            htmlFor="delete-account-ack"
            className="flex cursor-pointer items-start gap-2.5 rounded-md border border-border bg-surface-subtle p-3 text-xs leading-relaxed text-text"
          >
            <input
              id="delete-account-ack"
              type="checkbox"
              checked={acknowledged}
              onChange={(event) => setAcknowledged(event.target.checked)}
              className={cx(
                "mt-0.5 size-4 shrink-0 rounded border-border-strong accent-danger",
                FOCUS,
              )}
            />
            <span>
              I confirm that I want to permanently delete my account and wipe all of my data with no
              possibility of recovery.
            </span>
          </label>
        </form>
      </Modal>
    </div>
  );
}
