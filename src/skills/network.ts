import { cleanLabel } from '../rules/capability-report.ts';
import { codeWords, commandBase, readsCodeFromStdin, runsCode } from './shell.ts';
import type { ShellCommand, ShellPipeline } from './shell.ts';

/** What a network call does: fetch a URL, clone or fetch a Git repo, install or run a package, or reach a remote host. */
export type NetworkKind = 'download' | 'clone' | 'package' | 'remote';

/** A command that uses the network, with its URL, repo, package or host when one is given. Untrusted text. */
export interface NetworkUse {
  readonly kind: NetworkKind;
  readonly target?: string;
}

/** A risky use of the shell, before it becomes a finding. */
export interface ShellRisk {
  readonly rule: 'pipe-to-shell' | 'insecure-download' | 'network-call';
  readonly offset: number;
  readonly message: string;
  /** Set when the risk is worse than the rule's default (code run as root). */
  readonly critical?: boolean;
}

const FETCHERS = new Set(['curl', 'wget', 'http', 'https', 'xh', 'aria2c']);
const REMOTE = new Set(['ssh', 'scp', 'sftp', 'nc', 'ncat', 'netcat', 'telnet', 'ftp']);
const GIT_NETWORK = new Set(['clone', 'fetch', 'pull', 'ls-remote']);
/** Package managers and the subcommands that download packages; `null` means every use does (`npx`). */
const PACKAGE_SUBCOMMANDS: ReadonlyMap<string, ReadonlySet<string> | null> = new Map<string, ReadonlySet<string> | null>([
  ['npm', new Set(['install', 'i', 'add', 'ci', 'exec', 'x', 'update', 'up'])],
  ['pnpm', new Set(['add', 'install', 'i', 'dlx', 'update', 'up'])],
  ['yarn', new Set(['add', 'install', 'dlx', 'up'])],
  ['bun', new Set(['add', 'install', 'i', 'x'])],
  ['pip', new Set(['install', 'download'])],
  ['pipx', new Set(['install', 'run'])],
  ['uv', new Set(['add', 'sync', 'pip', 'tool'])],
  ['gem', new Set(['install'])],
  ['cargo', new Set(['install', 'add'])],
  ['go', new Set(['install', 'get'])],
  ['brew', new Set(['install', 'reinstall', 'upgrade', 'tap'])],
  ['apt', new Set(['install'])],
  ['apt-get', new Set(['install'])],
  ['dnf', new Set(['install'])],
  ['yum', new Set(['install'])],
  ['apk', new Set(['add'])],
  ['snap', new Set(['install'])],
  ['conda', new Set(['install'])],
  ['docker', new Set(['pull', 'run'])],
  ['podman', new Set(['pull', 'run'])],
  ['npx', null],
  ['pnpx', null],
  ['bunx', null],
  ['uvx', null],
]);
const URL = /\b[a-z][a-z0-9+.-]*:\/\/[^\s'"<>]+/i;
/** A URL over a plain connection at the start of an argument or an option value. */
const PLAIN_URL = /(?:^|[=,])((?:http|ftp|git):\/\/[^\s'"<>]+)/i;
/** Host names of the local machine, as `URL` writes them. */
const LOCAL_HOST = /^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)$/;
/** Environment settings that turn off TLS checks: variable name (upper-cased) and the values that do. */
const TLS_OFF_ENV: ReadonlyMap<string, (value: string) => boolean> = new Map([
  ['GIT_SSL_NO_VERIFY', (v: string) => v !== '' && !/^(?:0|false|no|off)$/i.test(v)],
  ['NODE_TLS_REJECT_UNAUTHORIZED', (v: string) => v === '0'],
  ['PYTHONHTTPSVERIFY', (v: string) => v === '0'],
  ['NPM_CONFIG_STRICT_SSL', (v: string) => /^false$/i.test(v)],
  ['PIP_TRUSTED_HOST', (v: string) => v !== ''],
]);

/** Whether a command uses the network, and how. Classified by name and subcommand; options are not interpreted. */
export function networkUse(command: ShellCommand): NetworkUse | undefined {
  const base = commandBase(command.name);
  const args = command.args.map((w) => w.value);
  const operands = args.filter((a) => !a.startsWith('-'));
  const url = args.map((a) => URL.exec(a)?.[0]).find((u) => u !== undefined);
  const use = (kind: NetworkKind, target: string | undefined): NetworkUse => (target === undefined ? { kind } : { kind, target });
  if (FETCHERS.has(base)) return use('download', url ?? operands[0]);
  if (REMOTE.has(base) || (base === 'rsync' && operands.some((a) => /^[^\s/]+:|^rsync:\/\//.test(a)))) return use('remote', operands[0]);
  if (base === 'git') {
    const sub = gitSubcommand(args);
    return sub !== undefined && GIT_NETWORK.has(sub.name) ? use('clone', url ?? sub.rest[0]) : undefined;
  }
  let key = /^pip\d*(?:\.\d+)?$/.test(base) ? 'pip' : base;
  let rest = operands;
  if (/^python\d*(?:\.\d+)?$/.test(base) && args[0] === '-m' && /^pip\d*$/.test(args[1] ?? '')) {
    key = 'pip';
    rest = args.slice(2).filter((a) => !a.startsWith('-'));
  }
  if (!PACKAGE_SUBCOMMANDS.has(key)) return undefined;
  const subcommands = PACKAGE_SUBCOMMANDS.get(key);
  if (subcommands === null || subcommands === undefined) return use('package', rest[0]);
  if (key === 'yarn' && rest.length === 0) return use('package', undefined);
  if (!subcommands.has(rest[0] ?? '')) return undefined;
  if (key === 'uv' && (rest[0] === 'pip' || rest[0] === 'tool') && !['install', 'run'].includes(rest[1] ?? '')) return undefined;
  const packages = rest.slice(key === 'uv' && (rest[0] === 'pip' || rest[0] === 'tool') ? 2 : 1);
  return use('package', packages[0]);
}

/** Git's subcommand after global options such as `-C dir` and `-c key=value`. */
function gitSubcommand(args: readonly string[]): { name: string; rest: string[] } | undefined {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? '';
    if (arg === '-C' || arg === '-c') i++;
    else if (!arg.startsWith('-')) return { name: arg, rest: args.slice(i + 1).filter((a) => !a.startsWith('-')) };
  }
  return undefined;
}

/** Every command in the pipelines, outer before inner, without the copies an `eval` or `sh -c` payload adds. */
export function allCommands(pipelines: readonly ShellPipeline[]): ShellCommand[] {
  const out: ShellCommand[] = [];
  for (const pipeline of pipelines) {
    for (const command of pipeline) {
      const seen = new Set<string>();
      walk(command, (c) => {
        const key = `${c.name}\0${c.args.map((a) => a.value).join('\0')}`;
        if (c.name === '' || seen.has(key)) return;
        seen.add(key);
        out.push(c);
      });
    }
  }
  return out;
}

/** Visits a command and every command it runs or substitutes, outer before inner, subshells and bare redirections included. */
export function walk(command: ShellCommand, visit: (command: ShellCommand) => void): void {
  visit(command);
  for (const word of [...command.args, ...command.redirects.map((r) => r.target)]) for (const p of word.inner) for (const c of p) walk(c, visit);
  for (const p of command.inner) for (const c of p) walk(c, visit);
}

/** The downloader in a command, its substitutions or its subshell (`echo "$(curl …)"`, `(curl …)`), if any. */
function downloader(command: ShellCommand): ShellCommand | undefined {
  let found: ShellCommand | undefined;
  walk(command, (c) => {
    if (found === undefined && FETCHERS.has(commandBase(c.name))) found = c;
  });
  return found;
}

/**
 * Downloaded code run by a shell or interpreter: `curl … | sh`, `wget -qO- … | sudo bash -s`,
 * `bash <(curl …)`, `sh -c "$(curl …)"`, `eval "$(curl …)"`, `python3 - <<< "$(curl …)"`, found
 * at any depth (inside `sh -c` payloads and heredocs too). Reported at the command that runs it.
 */
function pipedToShell(pipelines: readonly ShellPipeline[], risks: ShellRisk[]): void {
  for (const pipeline of pipelines) {
    let downloaded: ShellCommand | undefined;
    for (const command of pipeline) {
      const fromWord = runsCode(command) && codeWords(command).some((w) => w.inner.some((p) => p.some((c) => downloader(c) !== undefined)));
      if ((downloaded !== undefined && readsCodeFromStdin(command)) || fromWord) {
        const how = fromWord ? 'runs code it downloads' : `runs what \`${label(downloaded?.name ?? '')}\` downloads`;
        risks.push({ rule: 'pipe-to-shell', offset: command.offset, message: `\`${label(command.name)}\` ${how}${command.sudo ? ', as root' : ''}`, critical: command.sudo });
      }
      downloaded ??= downloader(command);
      for (const word of [...command.args, ...command.redirects.map((r) => r.target)]) pipedToShell(word.inner, risks);
      pipedToShell(command.inner, risks);
    }
  }
}

/** TLS checks turned off by an option or the command's environment, or a URL over plain `http`, `ftp` or `git` to another machine. */
function insecure(command: ShellCommand): string | undefined {
  const base = commandBase(command.name);
  const args = command.args.map((w) => w.value);
  const off = args.find(
    (a) =>
      (base === 'curl' && (a === '--insecure' || /^-[a-zA-Z]*k[a-zA-Z]*$/.test(a))) ||
      (base === 'wget' && a === '--no-check-certificate') ||
      a === '--trusted-host' ||
      a.startsWith('--trusted-host=') ||
      /^--strict-ssl=false$/i.test(a) ||
      /^http\.sslverify=false$/i.test(a),
  );
  if (off !== undefined) return `\`${label(command.name)}\` turns off TLS certificate checks (\`${label(off)}\`)`;
  const setting = command.env.map((w) => w.value).find((a) => {
    const eq = a.indexOf('=');
    return TLS_OFF_ENV.get(a.slice(0, eq).replace(/\+$/, '').toUpperCase())?.(a.slice(eq + 1)) === true;
  });
  if (setting !== undefined) return `\`${label(command.name)}\` turns off TLS certificate checks (\`${label(setting)}\`)`;
  const plain = args.map((a) => PLAIN_URL.exec(a)?.[1]).find((u) => u !== undefined && !isLocal(u));
  return plain === undefined ? undefined : `\`${label(command.name)}\` fetches over an unencrypted connection: ${label(plain)}`;
}

/** Whether a URL's host is the local machine. User info is not the host: `http://localhost:1@x/` goes to `x`. */
function isLocal(url: string): boolean {
  try {
    return LOCAL_HOST.test(new globalThis.URL(url).hostname);
  } catch {
    return false;
  }
}

const WHAT: Readonly<Record<NetworkKind, string>> = { download: 'downloads', clone: 'fetches the Git repository', package: 'installs or runs the package', remote: 'connects to' };

/** Risks in the commands: downloaded code run by a shell, insecure downloads, and each network call. */
export function shellRisks(pipelines: readonly ShellPipeline[], commands: readonly ShellCommand[]): ShellRisk[] {
  const risks: ShellRisk[] = [];
  pipedToShell(pipelines, risks);
  for (const command of commands) {
    const use = networkUse(command);
    if (use === undefined) continue;
    const bad = insecure(command);
    if (bad !== undefined) risks.push({ rule: 'insecure-download', offset: command.offset, message: bad });
    const target = use.target === undefined ? '' : ` ${label(use.target)}`;
    risks.push({ rule: 'network-call', offset: command.offset, message: `\`${label(command.name)}\` ${WHAT[use.kind]}${target}`.trimEnd() });
  }
  return risks;
}

/** Untrusted text for a message, with invisible characters spelled out, backticks dropped and long text cut. */
function label(text: string): string {
  return cleanLabel(text.replace(/`/g, ''));
}
