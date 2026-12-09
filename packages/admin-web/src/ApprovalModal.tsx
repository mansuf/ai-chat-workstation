import { useEffect, useRef, useState } from "react";
import { BellOff, Clock, Cpu, Folder, ShieldQuestion, Terminal } from "lucide-react";
import { errorMessage } from "./api.ts";
import { notify, playBeep } from "./alerts.ts";
import type { ApprovalRequest } from "./types.ts";
import { Badge, Button, CodeBlock, Field, Modal, Textarea, cx, formatDateTime } from "./ui.tsx";

export function ApprovalModal({
  request,
  queued,
  alertsEnabled,
  onDecide,
  onDismiss,
}: {
  request: ApprovalRequest;
  queued: number;
  alertsEnabled: boolean;
  onDecide: (id: string, decision: "approved" | "rejected", reason?: string) => Promise<void>;
  onDismiss: () => void;
}) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState<"approved" | "rejected" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const dismissRef = useRef(onDismiss);
  dismissRef.current = onDismiss;

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 500);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!alertsEnabled) return;
    playBeep();
    notify(
      "Approval required",
      `${request.toolName} on ${request.workstationName ?? request.workstationId}`,
      request.id,
    );
  }, [request.id, request.toolName, request.workstationName, request.workstationId, alertsEnabled]);

  const createdMs = Date.parse(request.createdAt);
  const expiresMs = Date.parse(request.expiresAt);
  const totalMs =
    Number.isFinite(createdMs) && Number.isFinite(expiresMs) && expiresMs > createdMs
      ? expiresMs - createdMs
      : 120_000;
  const remainingMs = Number.isFinite(expiresMs) ? Math.max(0, expiresMs - now) : 0;
  const expired = remainingMs <= 0;
  const seconds = Math.ceil(remainingMs / 1_000);
  const countdown = `${String(Math.floor(seconds / 60)).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`;
  const percent = Math.max(0, Math.min(100, (remainingMs / totalMs) * 100));

  useEffect(() => {
    if (expired) dismissRef.current();
  }, [expired]);

  const decide = async (decision: "approved" | "rejected") => {
    setBusy(decision);
    setError(null);
    try {
      await onDecide(request.id, decision, reason.trim() || undefined);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(null);
    }
  };

  return (
    <Modal
      open
      onClose={() => dismissRef.current()}
      title={
        <span className="flex items-center gap-2">
          <ShieldQuestion size={16} className="text-warn" aria-hidden="true" />
          Review required
        </span>
      }
      description={
        <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="font-mono text-text">{request.toolName}</span>
          <span className="flex items-center gap-1 text-xs tabular-nums text-muted">
            <Clock size={12} aria-hidden="true" />
            {expired ? "expired" : `expires in ${countdown}`}
          </span>
          {queued > 1 ? <Badge tone="warn">{queued} queued</Badge> : null}
        </span>
      }
      width="lg"
      tone="warn"
      footer={
        <>
          <Button variant="ghost" onClick={() => dismissRef.current()} disabled={busy !== null}>
            Later
          </Button>
          <Button
            variant="danger"
            onClick={() => void decide("rejected")}
            disabled={busy !== null || expired}
          >
            {busy === "rejected" ? "Rejecting..." : "Reject"}
          </Button>
          <Button
            variant="success"
            onClick={() => void decide("approved")}
            disabled={busy !== null || expired}
          >
            {busy === "approved" ? "Approving..." : "Approve"}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="grid gap-3 rounded-lg border border-border bg-surface p-3 sm:grid-cols-2">
          <div className="flex items-start gap-2 text-xs">
            <Cpu size={14} className="mt-0.5 shrink-0 text-muted" aria-hidden="true" />
            <div className="min-w-0">
              <p className="text-muted">Workstation</p>
              <p className="truncate font-medium text-text" title={request.workstationName ?? request.workstationId}>
                {request.workstationName ?? request.workstationId}
              </p>
            </div>
          </div>
          <div className="flex items-start gap-2 text-xs">
            <Terminal size={14} className="mt-0.5 shrink-0 text-muted" aria-hidden="true" />
            <div className="min-w-0">
              <p className="text-muted">Tool</p>
              <p className="truncate font-mono text-text">{request.toolName}</p>
            </div>
          </div>
          <div className="flex items-start gap-2 text-xs sm:col-span-2">
            <Folder size={14} className="mt-0.5 shrink-0 text-muted" aria-hidden="true" />
            <div className="min-w-0">
              <p className="text-muted">Active folder</p>
              <p className="truncate font-mono text-text" title={request.activeFolder}>
                {request.activeFolder}
              </p>
            </div>
          </div>
        </div>

        <div>
          <div className="mb-1.5 flex items-center justify-between text-xs tabular-nums">
            <span className="text-muted">Requested {formatDateTime(request.createdAt)}</span>
            <span
              className={cx(
                "font-mono font-medium",
                expired ? "text-danger" : remainingMs < 20_000 ? "text-warn" : "text-text-secondary",
              )}
            >
              {countdown}
            </span>
          </div>
          <div
            className="h-1.5 w-full overflow-hidden rounded-full bg-surface-subtle"
            role="progressbar"
            aria-label="Time until this request expires"
            aria-valuemin={0}
            aria-valuemax={Math.round(totalMs / 1_000)}
            aria-valuenow={Math.round(remainingMs / 1_000)}
          >
            <div
              className={cx(
                "h-full rounded-full transition-[width] duration-500",
                remainingMs < 20_000 ? "bg-danger-fill" : "bg-accent",
              )}
              style={{ width: `${percent}%` }}
            />
          </div>
        </div>

        {request.description ? (
          <section className="space-y-1.5" aria-labelledby="approval-intent">
            <h3 id="approval-intent" className="text-xs font-medium text-text-secondary">
              Caller&apos;s description
            </h3>
            {/* Rendered strictly as plain text: the description is caller-supplied intent. */}
            <p className="whitespace-pre-wrap break-words rounded-md border border-border bg-code px-3 py-2 text-xs leading-relaxed text-text">
              {request.description}
            </p>
            <p className="text-xs text-muted">
              Written by the requesting model, not by this console. Treat it as a claim and inspect the
              payload below.
            </p>
          </section>
        ) : null}

        <CodeBlock text={request.codeSnippet} label="Copy code" maxHeight="max-h-80" caption="payload" />

        <Field
          label="Reason (optional)"
          htmlFor="approval-reason"
          hint="Sent back to the audit log and the requesting client."
        >
          <Textarea
            id="approval-reason"
            rows={2}
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            placeholder="Example: only reads files inside the active folder"
            maxLength={500}
          />
        </Field>

        {error ? <p role="alert" className="text-xs text-danger">{error}</p> : null}
        {!alertsEnabled ? (
          <p className="flex items-center gap-1.5 text-xs text-muted">
            <BellOff size={13} aria-hidden="true" />
            <span>Sound and desktop alerts are off. Enable them from the bell button in the header.</span>
          </p>
        ) : null}
      </div>
    </Modal>
  );
}
