/**
 * The console never hands out a live agent token inside a command (GWA-I6). The server still returns
 * the token once, so the reveal view swaps it for the shell's own variable reference and the operator
 * exports the value in a dedicated field instead of pasting it into shell history.
 */
export function withTokenPlaceholder(
  script: string | null | undefined,
  token: string | null | undefined,
  placeholder: string,
): string {
  if (!script) return "";
  if (!token) return script;
  // The generated command quotes the token; the quotes go too, so the placeholder is a reference
  // and not a literal string passed to the agent.
  return script.split("'" + token + "'").join(placeholder).split(token).join(placeholder);
}
