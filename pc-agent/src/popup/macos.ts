/** macOS review dialog via osascript. The text is read from the environment inside AppleScript. */
import { existsSync } from "node:fs";
const APPLESCRIPT = `on run
  set payloadText to system attribute "ACW_POPUP_TEXT"
  try
    -- Default is Reject: a stray Return key must never approve (AUD-H10).
    set answer to display dialog payloadText with title "Workstation code review" buttons {"Reject", "Approve"} default button "Reject" with icon caution
  on error number -128
    return "REJECT:popup closed"
  end try
  if button returned of answer is "Approve" then
    return "APPROVE"
  end if
  try
    set reasonAnswer to display dialog "Reason for rejecting this code (optional):" default answer "" buttons {"Reject"} default button "Reject" with title "Rejection reason"
  on error number -128
    return "REJECT:"
  end try
  return "REJECT:" & (text returned of reasonAnswer)
end run`;

export function showMacosPopup(text: string): {
  executable: string;
  args: string[];
  env: Record<string, string>;
} | null {
  const osascript = Bun.which("osascript") ?? (existsSync("/usr/bin/osascript") ? "/usr/bin/osascript" : null);
  if (!osascript) return null;
  return {
    executable: osascript,
    args: ["-e", APPLESCRIPT],
    env: { ACW_POPUP_TEXT: text },
  };
}
