/**
 * Blocked-command engine. Patterns are user-editable regex sources stored per workstation;
 * matching is case-insensitive and fails closed on an invalid pattern.
 */

export const DEFAULT_BLOCKED_COMMANDS: string[] = [
  // destructive filesystem wipes
  "rm\\s+-[a-z]*r[a-z]*f[a-z]*\\s+(/|~|\\*)(\\s|$)",
  "rm\\s+-rf\\s+/",
  "Remove-Item\\s+[^|;]*-Recurse[^|;]*-Force\\s+(C:\\\\|/)(\\s|$)",
  "\\bdel\\s+(?:/[a-z]+\\s+)+[a-z]:\\\\",
  "\\b(rd|rmdir)\\b\\s+(?:/[a-z]+\\s+)*[a-z]:\\\\",
  "format\\s+[a-z]:",
  "mkfs(\\.|\\s)",
  "dd\\s+[^|;]*of=/dev/(sd|nvme|hd)",
  "cipher\\s+/w",
  "diskpart",
  "bcdedit",
  // privilege / account tampering
  "net\\s+(user|localgroup)\\s+.*/add",
  "net\\s+user\\s+\\S+\\s+\\S+\\s+/add",
  "useradd\\s",
  "passwd\\s+root",
  "chmod\\s+(-R\\s+)?777\\s+/",
  "chown\\s+-R\\s+[^|;]*\\s+/",
  // service / autostart persistence (PC agent must stay manual-only)
  "schtasks\\s+/create",
  "Register-ScheduledTask",
  "New-Service",
  "sc(\\.exe)?\\s+create",
  "systemctl\\s+(enable|start)\\s+",
  "launchctl\\s+(load|bootstrap)",
  "crontab\\s+-[a-z]*\\s",
  "reg(\\.exe)?\\s+(add|delete)",
  "New-ItemProperty[^|;]*CurrentVersion\\\\Run",
  // remote code execution / exfiltration shims
  "(curl|wget)[^|;]*\\|\\s*(ba|z|da)?sh",
  "(iwr|Invoke-WebRequest|curl|wget)[^|;]*\\|\\s*(iex|Invoke-Expression)",
  "nc\\s+(-[a-z]*[el][a-z]*)\\s",
  "ncat\\s+.*-e\\s",
  "bash\\s+-i\\s+>&\\s*/dev/tcp/",
  // host power / session killers. Anchored to command position so prose passes: "grep shutdown src/"
  // and 'git commit -m "graceful shutdown"' are no longer blocked.
  "(^|[;&|]{1,2}\\s*)((sudo|doas|nohup|time|env|exec)\\s+)*(shutdown|reboot|halt|poweroff)(\\s|$)",
  "taskkill[^|;]*/im\\s+explorer\\.exe",
  // history rewriting
  "git\\s+push[^|;]*--force",
  "git\\s+filter-branch",
  // GWA-H2: equivalent spellings the patterns above miss. Appended, never renumbered — the
  // test table and the console preset mirror are index-addressed.
  "rm(\\s+-[a-z-]+)+\\s+(/|~|\\*)",
  "rm\\s+[^|;]*--no-preserve-root",
  "find\\s+(/|~|\\*|[a-z]:[\\\\/])(\\s|$)[^|;]*-delete",
  "xargs[^|;]*\\brm\\b",
  "dd\\s+[^|;]*of=\\s*/dev/",
  "ch(mod|own)\\s+[^|;]*-R\\b[^|;]*\\s+/(\\s|$)",
  ":\\s*\\(\\s*\\)\\s*\\{[^}]*\\|[^}]*\\}",
  "\\b(mkfs|mke2fs|mkswap|mkdosfs|mkntfs)\\b",
  // PowerShell switches. Every accepted abbreviation of -Command and -EncodedCommand is listed
  // explicitly: PowerShell accepts ANY unambiguous prefix, and a [a-z]* wildcard would also swallow
  // -ExecutionPolicy. -ExecutionPolicy therefore still passes; -comm, -en, -enc, -e and -c do not.
  "(powershell|pwsh)[^|;]*(\\s-(c|co|com|comm|comma|comman|command|e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomma|encodedcomman|encodedcommand)\\b|\\biex\\b|invoke-expression)",
  // The bare "py" alternative used to match the tail of "app.py", so "python app.py -c config.yaml"
  // was blocked. Anchor the interpreter to a command position instead.
  "(^|[ \\s;&|])(python|python3|py)\\s+(-c\\b|--command\\b)",
  // -r is a file preload for node/bun/deno, so it leaves that branch; php -r IS inline code, so it
  // stays with perl/ruby/php. The double-dash forms (--eval, --print) have their own entry below.
  "(node|bun|deno)\\s+(-[a-z]*[ep]\\b|eval\\b)|(perl|ruby|php)\\s+(-[a-z]*[ecrp]\\b|eval\\b)",
  "(node|bun|deno|perl|ruby|php)\\s+--(eval|print)\\b",
  "\\b(base64|certutil)\\b[^|;]*(-d\\b|--decode|-decode|frombase64string)",
  // AUD-NEW-L04 / AUD-V20-M09: PowerShell spellings that never name a verb the patterns above match.
  // Rewritten with independent lookaheads so worst-case matching is linear instead of cubic O(n^3).
  "\\bri\\b(?=[^|;\\n]*?\\s-r[a-z]*\\b)(?=[^|;\\n]*?\\s-f[a-z]*\\b)(?=[^|;\\n]*?\\s+(?:C:\\\\|/)(?:\\s|$))",
  "\\bRemove-Item\\b(?=[^|;\\n]*?\\s-r[a-z]*\\b)(?=[^|;\\n]*?\\s-f[a-z]*\\b)(?=[^|;\\n]*?\\s+(?:C:\\\\|/)(?:\\s|$))",
  "\\bStart-Process\\b",
  "\\b(Invoke-Command|icm)\\b",
  "\\[\\s*(System\\.)?Diagnostics\\.Process\\s*\\]\\s*::\\s*Start\\b",
  "\\bNew-Object\\b[^|;]*\\b(System\\.)?Diagnostics\\.Process\\b",
  // AUD-V15-H05 / AUD-V20-M09: PowerShell delete aliases (del/erase/rd/rmdir) and forward-slash /
  // wildcard drive roots (both flag-before-target and target-before-flag, O(n) lookaheads), direct
  // command-position iex/Invoke-Expression, additional PowerShell spawners, and equals-form eval.
  "\\b(?:Remove-Item|ri|del|erase|rd|rmdir)\\b(?=[^|;&\\n]*?\\s-r[a-z]*\\b)(?=[^|;&\\n]*?\\s-f[a-z]*\\b)(?=[^|;&\\n]*?\\s+(?:[a-z]:(?:[\\\\/]\\*?)?|/\\*?)(?:\\s|$))",
  "\\b(?:Remove-Item|ri|del|erase|rd|rmdir)\\b[^|;&\\n]*?\\s+(?:[a-z]:(?:[\\\\/]\\*?)?|/\\*?)(?=\\s)(?=[^|;&\\n]*?\\s-r[a-z]*\\b)(?=[^|;&\\n]*?\\s-f[a-z]*\\b)",
  "(^|[;&|({])\\s*(iex|Invoke-Expression)(\\s|\\(|$)",
  "\\b(Invoke-CimMethod|Invoke-WmiMethod|iwmi)\\b",
  "\\b(Start-Job|sajb)\\b",
  "\\bInvoke-Item\\b|(^|[;&|({])\\s*ii(\\s|\\(|$)",
  "(node|bun|deno|perl|ruby|php)\\s+--(eval|print)=",
  "(^|[\\s;&|])(python|python3|py)\\s+--command=",
  // AUD-V20-H05: persistence and account-tampering spellings missed by earlier narrow patterns
  // (crontab edit/install/stdin, schtasks.exe or remote /s /create, sc \\host create, systemctl
  // with intermediate flags such as --user/--now, and net.exe user|localgroup /add). Appended only.
  "(^|[;&|]{1,2}\\s*)((sudo|doas|nohup|time|env|exec)\\s+)*(?:[^\\s;&|]*/)?crontab(?:$|\\s+(?!-l(?:[\\s;&|]|$))\\S)",
  "\\bschtasks(?:\\.exe)?\\b[^|;&\\n]*/create\\b",
  "\\bsc(?:\\.exe)?\\b[^|;&\\n]*\\s+create\\b",
  "\\bsystemctl\\b[^|;&\\n]*\\s+(?:enable|start|reenable)(?:\\s|$)",
  "\\bnet(?:\\.exe)?\\s+(?:user|localgroup)\\b[^|;&\\n]*/add\\b",
];

export interface BlockedCommandMatch {
  blocked: boolean;
  pattern?: string;
}

export function isCommandBlocked(command: string, patterns: string[] = DEFAULT_BLOCKED_COMMANDS): BlockedCommandMatch {
  if (typeof command !== "string" || command.trim() === "") return { blocked: false };
  // Preserve "\n" as a real command separator (AUD-V20-H05): normalize CRLF/CR to LF and collapse
  // only horizontal whitespace so "rm   -rf  /" and "rm\n-rf\n/" both match while multi-line
  // commands like "echo hi\nshutdown -h now" cannot hide an anchored verb behind a preceding line.
  const normalized = command.replace(/\r\n?/g, "\n").replace(/[^\S\n]+/g, " ");
  const lines = normalized.includes("\n")
    ? normalized
        .split("\n")
        .map((line) => line.trim())
        .filter((line) => line !== "")
    : [];
  for (const pattern of patterns) {
    if (!pattern || pattern.trim() === "") continue;
    let re: RegExp;
    try {
      re = new RegExp(pattern, "i");
    } catch {
      // An unparsable user pattern still blocks: fail closed rather than silently allow.
      return { blocked: true, pattern };
    }
    if (re.test(normalized)) return { blocked: true, pattern };
    for (const line of lines) {
      if (re.test(line)) return { blocked: true, pattern };
    }
  }
  return { blocked: false };
}
