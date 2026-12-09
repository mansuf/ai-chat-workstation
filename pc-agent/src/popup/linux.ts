/** Linux review dialog via zenity (question + optional reason form). */

/**
 * Escapes the three characters Pango markup interprets (`&`, `<`, `>`). Used only when an older
 * zenity build rejects `--no-markup` so untrusted text can still never inject Pango markup
 * (AUD-V15-L11).
 */
export function escapePangoMarkup(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

const ZENITY_SCRIPT = `set -u
if ! command -v zenity >/dev/null 2>&1; then
  exit 127
fi
text=$(printf '%s' "\${ACW_POPUP_TEXT:-}" | base64 -d 2>/dev/null)
if [ -z "\${text:-}" ]; then
  exit 126
fi
# --no-markup: the dialog body is untrusted code plus a model-written description. Pango would
# read <span> as markup (so the panel could be faked) and <T> or && as broken tags, so --no-markup
# is tried first; if an older zenity build rejects it, retry without --no-markup using the strictly
# Pango-escaped ACW_POPUP_TEXT_ESCAPED copy (AUD-V15-L11).
q_err=$(zenity --question --no-markup --title="Workstation code review" --width=780 --height=600 --text="$text" 2>&1 >/dev/null)
status=$?
if [ "$status" -ne 0 ]; then
  case "$q_err" in
    *--no-markup*|*"not available"*|*"Unknown option"*|*"invalid option"*)
      escaped_text=$(printf '%s' "\${ACW_POPUP_TEXT_ESCAPED:-}" | base64 -d 2>/dev/null)
      if [ -n "\${escaped_text:-}" ]; then
        zenity --question --title="Workstation code review" --width=780 --height=600 --text="$escaped_text" >/dev/null 2>&1
        status=$?
      fi
      ;;
  esac
fi
if [ "$status" -eq 0 ]; then
  printf '%s\\n' APPROVE
  exit 0
fi
if [ "$status" -ne 1 ]; then
  exit "$status"
fi
# Older GTK3 zenity rejects --no-markup specifically on --forms; capture stdout (reason) and
# stderr (option error) separately via an anonymous pipe so no /tmp file is created or leaked even
# if the popup process is killed via SIGKILL (AUD-V15-L11, AUD-V20-L13).
f_status=1
reason=""
f_err=""
{
  IFS= read -r -d '' f_status || true
  IFS= read -r -d '' reason || true
  IFS= read -r -d '' f_err || true
} < <(
  exec 3>&1
  err_cap=$(
    {
      out_cap=$(zenity --forms --no-markup --title="Rejection reason" --text="Optional reason for rejecting this code" --add-entry="Reason")
      rc=$?
      printf '%s\\0%s\\0' "$rc" "$out_cap" >&3
    } 2>&1
  )
  printf '%s\\0' "$err_cap"
)
f_status=\${f_status:-1}
if [ "$f_status" -ne 0 ]; then
  retry_forms=0
  case "$f_err" in
    *--no-markup*|*"not available"*|*"Unknown option"*|*"invalid option"*) retry_forms=1 ;;
  esac
  if [ "$retry_forms" -eq 1 ]; then
    reason=$(zenity --forms --title="Rejection reason" --text="Optional reason for rejecting this code" --add-entry="Reason" 2>/dev/null)
  fi
fi
printf 'REJECT:%s\\n' "\${reason:-}"
`;

export function showLinuxPopup(text: string): {
  executable: string;
  args: string[];
  env: Record<string, string>;
} | null {
  const bash = Bun.which("bash") ?? "/bin/bash";
  if (Bun.which("zenity") === null) return null;
  if (!process.env.DISPLAY && !process.env.WAYLAND_DISPLAY) return null;
  // childEnv only carries the shell essentials, so the dialog's display connection is passed on
  // explicitly — the popup is a GUI, not a sandboxed workload. Without the session bus zenity
  // starts but cannot raise its window (AUD-H10).
  const env: Record<string, string> = {
    ACW_POPUP_TEXT: Buffer.from(text, "utf8").toString("base64"),
    ACW_POPUP_TEXT_ESCAPED: Buffer.from(escapePangoMarkup(text), "utf8").toString("base64"),
  };
  for (const name of ["DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"]) {
    const value = process.env[name];
    if (value !== undefined) env[name] = value;
  }
  return { executable: bash, args: ["-c", ZENITY_SCRIPT], env };
}
