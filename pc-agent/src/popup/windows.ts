/** Windows review dialog: PowerShell + WinForms, non-blocking, always on top. */
import type { ApprovalPopupPayload } from "@ai-chat-workstation/shared";
import { clampSnippet, formatPopupDescription, plainText, truncationWarning } from "./text.ts";

/**
 * The dialog payload, derived from the shared type so a field cannot silently drop out of the
 * review panel again (AUD-H10: the hand-built object lost the description).
 */
export interface WindowsPopupPayload {
  toolName: ApprovalPopupPayload["toolName"];
  workstationId: ApprovalPopupPayload["workstationId"];
  activeFolder: ApprovalPopupPayload["activeFolder"];
  executionId: ApprovalPopupPayload["executionId"];
  expiresAt: ApprovalPopupPayload["expiresAt"];
  description: ApprovalPopupPayload["description"];
  /** CRLF: WinForms in PowerShell 5.1 draws a bare LF as one long line (AUD-H10). */
  codeSnippet: string;
  /** True when codeSnippet exceeded MAX_POPUP_SNIPPET_CHARS and was truncated (AUD-V15-H01). */
  codeTruncated: boolean;
}

function headerField(value: string): string {
  return plainText(value).replace(/\n+/g, " ");
}

export function windowsPopupPayload(payload: ApprovalPopupPayload): WindowsPopupPayload {
  // Every field goes through the plain-text filter first (AUD-H10, AUD-V15-M14): C0/DEL/C1 and
  // BiDi controls are removed, description newlines are flattened and capped, and CRLF conversion
  // runs last so bare CRs cannot survive into WinForms.
  const cleanedCode = plainText(payload.codeSnippet);
  return {
    toolName: headerField(payload.toolName),
    workstationId: headerField(payload.workstationId),
    activeFolder: headerField(payload.activeFolder),
    executionId: headerField(payload.executionId),
    expiresAt: headerField(payload.expiresAt),
    description: formatPopupDescription(payload.description),
    codeSnippet: clampSnippet(cleanedCode).replace(/\r?\n/g, "\r\n"),
    codeTruncated: truncationWarning(cleanedCode) !== null,
  };
}

/**
 * The payload travels as base64 UTF-8 JSON over stdin and is decoded inside the static script, so
 * no user-controlled text is ever interpolated into PowerShell source and Win32's 32 KiB
 * environment-variable ceiling can never drop the dialog (AUD-V15-M14).
 */
const POWERSHELL_SCRIPT = `$ErrorActionPreference = 'Stop'
try {
  Add-Type -AssemblyName System.Windows.Forms
  Add-Type -AssemblyName System.Drawing
  [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
  $raw = ($input | Out-String).Trim()
  $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($raw))
  $payload = $json | ConvertFrom-Json

  $form = New-Object System.Windows.Forms.Form
  $form.Text = 'Workstation code review'
  $form.TopMost = $true
  $form.StartPosition = 'CenterScreen'
  $form.Width = 780
  $form.Height = 640
  $form.MinimizeBox = $false
  $form.ShowInTaskbar = $true

  $header = New-Object System.Windows.Forms.Label
  $header.AutoSize = $true
  $header.MaximumSize = New-Object System.Drawing.Size(740, 0)
  $header.Location = New-Object System.Drawing.Point(12, 12)
  $header.Text = @(
    'Tool: ' + $payload.toolName,
    'Workstation: ' + $payload.workstationId,
    'Request: ' + $payload.executionId,
    'Active folder: ' + $payload.activeFolder,
    'Expires: ' + $payload.expiresAt
  ) -join [Environment]::NewLine

  $codeLabel = New-Object System.Windows.Forms.Label
  if ($payload.codeTruncated -eq $true) {
    $codeLabel.Text = 'Requested code (WARNING: truncated - review full code in Admin Console)'
    $codeLabel.ForeColor = [System.Drawing.Color]::DarkRed
  } else {
    $codeLabel.Text = 'Requested code'
  }
  $codeLabel.AutoSize = $true
  $codeLabel.Location = New-Object System.Drawing.Point(12, 110)

  $code = New-Object System.Windows.Forms.TextBox
  $code.Multiline = $true
  $code.ReadOnly = $true
  $code.ScrollBars = 'Vertical'
  $code.WordWrap = $false
  $code.Font = New-Object System.Drawing.Font('Consolas', 9)
  $code.Location = New-Object System.Drawing.Point(12, 132)
  $code.Size = New-Object System.Drawing.Size(740, 244)
  $code.Text = [string]$payload.codeSnippet

  # The description is model-written text like the code: a plain TextBox, never markup.
  $descriptionLabel = New-Object System.Windows.Forms.Label
  $descriptionLabel.Text = 'Description (why this code runs)'
  $descriptionLabel.AutoSize = $true
  $descriptionLabel.Location = New-Object System.Drawing.Point(12, 384)

  $description = New-Object System.Windows.Forms.TextBox
  $description.Multiline = $true
  $description.ReadOnly = $true
  $description.ScrollBars = 'Vertical'
  $description.Location = New-Object System.Drawing.Point(12, 406)
  $description.Size = New-Object System.Drawing.Size(740, 56)
  $description.Text = if ($null -eq $payload.description) { '' } else { [string]$payload.description }

  $reasonLabel = New-Object System.Windows.Forms.Label
  $reasonLabel.Text = 'Rejection reason (optional)'
  $reasonLabel.AutoSize = $true
  $reasonLabel.Location = New-Object System.Drawing.Point(12, 470)

  $reason = New-Object System.Windows.Forms.TextBox
  $reason.Location = New-Object System.Drawing.Point(12, 492)
  $reason.Size = New-Object System.Drawing.Size(740, 24)

  $script:decision = ''

  $approve = New-Object System.Windows.Forms.Button
  $approve.Text = 'Approve'
  $approve.Size = New-Object System.Drawing.Size(130, 34)
  $approve.Location = New-Object System.Drawing.Point(482, 524)
  $approve.Add_Click({ $script:decision = 'APPROVE'; $form.Close() })

  $reject = New-Object System.Windows.Forms.Button
  $reject.Text = 'Reject'
  $reject.Size = New-Object System.Drawing.Size(130, 34)
  $reject.Location = New-Object System.Drawing.Point(622, 524)
  $reject.Add_Click({ $script:decision = 'REJECT:' + $reason.Text; $form.Close() })

  # No AcceptButton on purpose: pressing Enter in the rejection-reason box must not approve.
  # Escape cancels, which rejects (fail-closed).
  $form.CancelButton = $reject
  $form.Controls.AddRange(@($header, $codeLabel, $code, $descriptionLabel, $description, $reasonLabel, $reason, $approve, $reject))
  [void]$form.ShowDialog()

  if ([string]::IsNullOrEmpty($script:decision)) {
    Write-Output 'REJECT:popup closed without a decision'
  } else {
    Write-Output $script:decision
  }
} catch {
  Write-Output ('REJECT:popup failed: ' + $_.Exception.Message)
}`;

export function showWindowsPopup(payload: ApprovalPopupPayload): {
  executable: string;
  args: string[];
  env: Record<string, string>;
  stdin: string;
} {
  const encoded = Buffer.from(JSON.stringify(windowsPopupPayload(payload)), "utf8").toString("base64");

  return {
    executable: Bun.which("powershell.exe") ?? Bun.which("powershell") ?? "powershell.exe",
    args: ["-NoProfile", "-NonInteractive", "-STA", "-ExecutionPolicy", "Bypass", "-Command", POWERSHELL_SCRIPT],
    env: {},
    stdin: encoded,
  };
}
