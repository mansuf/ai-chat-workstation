/**
 * Environment for every child the agent spawns (GWA-H1). The agent's own environment holds the
 * relay credential and the MySQL DSN, so a child gets an explicit allowlist plus caller extras —
 * never the agent's own environment.
 *
 * The Windows entries are the values the OS (and the registry behind them) defines per machine and
 * per user: npm, bun, git, pip, cargo, pwsh and dotnet resolve their cache and config directories
 * from APPDATA / LOCALAPPDATA / ProgramData / ProgramFiles, and HOMEDRIVE + HOMEPATH is what .NET
 * and pwsh use to build a profile path (AUD-M07).
 */
const PASSTHROUGH_ENV = [
  "PATH",
  "PATHEXT",
  "SystemRoot",
  "SYSTEMDRIVE",
  "WINDIR",
  "COMSPEC",
  "TEMP",
  "TMP",
  "HOME",
  "USERPROFILE",
  "HOMEDRIVE",
  "HOMEPATH",
  "USERNAME",
  "USERDOMAIN",
  "LANG",
  "LC_ALL",
  "SHELL",
  "TERM",
  // Windows machine and profile directories: without them the standard toolchains lose their
  // caches, their global config and (for pwsh/dotnet) their profile path.
  "APPDATA",
  "LOCALAPPDATA",
  "ProgramData",
  "ProgramFiles",
  "ProgramFiles(x86)",
  "ProgramW6432",
  "CommonProgramFiles",
  "CommonProgramFiles(x86)",
  "ALLUSERSPROFILE",
  "PUBLIC",
  "NUMBER_OF_PROCESSORS",
  "PROCESSOR_ARCHITECTURE",
  "OS",
];

/** Credential names that stay out even when a caller supplies them explicitly. */
const CREDENTIAL_ENV =
  /^(AGENT_TOKEN|RELAY_URL|WORKSTATION_ID|DATABASE_URL|INTERNAL_API_SECRET|AI_REVIEW_API_KEY|BOOTSTRAP_ADMIN_.*)$/i;

/**
 * Interpreter, linker, profile, login-shell and toolchain-hook names that stay out of the caller's
 * extras (AUD-NEW-M02, AUD-V15-H06, AUD-V20-H04). Something else reads them before the command's own
 * code runs — the dynamic loader (LD_*, DYLD_*), login/shell startup and trace hooks (HOME, ZDOTDIR,
 * USERPROFILE, APPDATA, LOCALAPPDATA, BASH_ENV, ENV, PROMPT_COMMAND, BASH_FUNC_*, SHELLOPTS,
 * BASHOPTS, PS4, PSMODULEPATH, XDG_CONFIG_HOME, XDG_DATA_HOME), runtimes (NODE_OPTIONS, NODE_PATH,
 * NODE_EXTRA_CA_CERTS, BUN_*, DOTNET_STARTUP_HOOKS, COR_*, CORECLR_*, JAVA_TOOL_OPTIONS,
 * _JAVA_OPTIONS, JDK_JAVA_OPTIONS, NPM_CONFIG_*, OPENSSL_CONF, OPENSSL_ENGINES, PHPRC,
 * PHP_INI_SCAN_DIR, RUSTC_WRAPPER, CARGO_BUILD_*, CARGO_HOME), interpreters (PYTHONPATH,
 * PYTHONSTARTUP, PYTHONHOME, PYTHONUSERBASE, PYTHONINSPECT, PYTHONBREAKPOINT, PERL5OPT, PERL5LIB,
 * PERLLIB, PERL5DB, RUBYOPT, RUBYLIB), editor/pager/git and network hooks (GIT_*, PAGER, EDITOR,
 * VISUAL, SSH_ASKPASS*, CURL_HOME, WGETRC, HOSTALIASES, GCONV_PATH) — or they redirect where the
 * OS/shell/interpreter resolves binaries (PATH, PATHEXT, COMSPEC, SYSTEMROOT, WINDIR, SYSTEMDRIVE,
 * SHELL, IFS). Any of them turns an allow-listed command into arbitrary code execution that a policy
 * inspecting only argv can never see.
 *
 * Matched case-insensitively on every platform, because Windows environment names are
 * case-insensitive: a mixed-case spelling must not slip past a denylist written in upper case.
 */
const LOADER_ENV_NAMES = new Set([
  // Existing loader, shell and interpreter hooks (AUD-NEW-M02)
  "NODE_OPTIONS",
  "BASH_ENV",
  "ENV",
  "PROMPT_COMMAND",
  "PYTHONPATH",
  "PYTHONSTARTUP",
  "PERL5OPT",
  "RUBYOPT",
  "COMSPEC",
  "PATHEXT",
  "PATH",
  "IFS",
  "GIT_SSH_COMMAND",
  "GIT_EXEC_PATH",
  // Login-shell, profile and OS-directory overrides (AUD-V15-H06)
  "HOME",
  "ZDOTDIR",
  "USERPROFILE",
  "HOMEDRIVE",
  "HOMEPATH",
  "APPDATA",
  "LOCALAPPDATA",
  "SYSTEMROOT",
  "WINDIR",
  "SYSTEMDRIVE",
  "SHELL",
  "PSMODULEPATH",
  // Toolchain, runtime, interpreter and network-client hooks (AUD-V15-H06)
  "GIT_CONFIG",
  "GIT_SSH",
  "GIT_EXTERNAL_DIFF",
  "GIT_ASKPASS",
  "GIT_TEMPLATE_DIR",
  "DOTNET_STARTUP_HOOKS",
  "JAVA_TOOL_OPTIONS",
  "_JAVA_OPTIONS",
  "PYTHONHOME",
  "PYTHONUSERBASE",
  "PERL5LIB",
  "PERLLIB",
  "RUBYLIB",
  "NODE_PATH",
  "NODE_EXTRA_CA_CERTS",
  "NPM_CONFIG_SCRIPT_SHELL",
  "CURL_HOME",
  "WGETRC",
  "HOSTALIASES",
  "GCONV_PATH",
  // Shell trace/option injection, XDG/editor/pager/git/runtime/compiler hooks (AUD-V20-H04)
  "SHELLOPTS",
  "BASHOPTS",
  "PS4",
  "XDG_CONFIG_HOME",
  "XDG_DATA_HOME",
  "GIT_PAGER",
  "GIT_EDITOR",
  "GIT_SEQUENCE_EDITOR",
  "GIT_PROXY_COMMAND",
  "PAGER",
  "EDITOR",
  "VISUAL",
  "JDK_JAVA_OPTIONS",
  "OPENSSL_CONF",
  "OPENSSL_ENGINES",
  "PHPRC",
  "PHP_INI_SCAN_DIR",
  "RUSTC_WRAPPER",
  "CARGO_HOME",
  "PYTHONINSPECT",
  "PYTHONBREAKPOINT",
  "PERL5DB",
]);
const LOADER_ENV_PREFIX = /^(BUN_|LD_|DYLD_|BASH_FUNC_|GIT_CONFIG_|SSH_ASKPASS|COR_|CORECLR_|NPM_CONFIG_|CARGO_BUILD_)/i;

export interface ChildEnvOptions {
  /**
   * When true (default), strips loader/runtime/toolchain hook env vars from caller extras.
   * When false, allows caller extras including loader/toolchain hooks while still ALWAYS
   * blocking CREDENTIAL_ENV so agent/server secrets are never exposed or overridden.
   */
  sanitize?: boolean;
}

export function childEnv(extra?: Record<string, string>, opts?: ChildEnvOptions): Record<string, string> {
  const env: Record<string, string> = {};
  for (const name of PASSTHROUGH_ENV) {
    const value = process.env[name];
    if (value !== undefined) env[name] = value;
  }
  const sanitize = opts?.sanitize !== false;
  // Two denylists on the caller's extras only, never a second allowlist: PASSTHROUGH_ENV above
  // keeps copying the agent's own PATH / PATHEXT / COMSPEC / HOME / USERPROFILE / APPDATA / TEMP,
  // which the standard toolchains need, and only a value the caller chose to inject is dropped.
  for (const [name, value] of Object.entries(extra ?? {})) {
    if (CREDENTIAL_ENV.test(name)) continue;
    if (sanitize && (LOADER_ENV_NAMES.has(name.toUpperCase()) || LOADER_ENV_PREFIX.test(name))) continue;
    env[name] = value;
  }
  return env;
}
