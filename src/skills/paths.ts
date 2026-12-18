/**
 * Places a path named in a SKILL.md's shell code relative to the skill's own folder: inside it,
 * in a temporary folder, in the home folder, above the folder (`..`), elsewhere on the machine or
 * in a system location. Pure string work: nothing is read from disk. All paths are untrusted text.
 */

/**
 * Where a path points. `inside` is the skill folder (relative paths, `{baseDir}/…`); `device` is a
 * stream such as `/dev/null` or `/dev/stdout`, not a file; `unknown` is a path the reader cannot
 * place (it starts with a variable or a substitution, or is `-`).
 */
export type PathPlace = 'inside' | 'temp' | 'home' | 'parent' | 'absolute' | 'system' | 'device' | 'unknown';

/** A placed path. */
export interface PlacedPath {
  readonly place: PathPlace;
  /**
   * The path with `.` and `..` resolved: relative to the skill folder when `inside` or `parent`
   * (`scripts/run.sh`, `../x`), `~/…` for the home folder, absolute otherwise. Empty when unknown.
   */
  readonly path: string;
  /** What a sensitive target is, such as "a shell startup file"; set for targets rated higher. */
  readonly sensitive?: string;
  /** The path is a whole tree: `/`, a home folder itself or a top-level folder such as `/usr` or `/home`, or everything in one (`/*`). */
  readonly root?: boolean;
  /** The path was written from a variable naming the skill folder (`{baseDir}/…`), so it is certainly the skill's own. */
  readonly anchored?: boolean;
}

/** Variables that name the skill's own folder, as skill loaders and authors write them. */
const SKILL_DIR = /^(?:\{baseDir\}|\{skillDir\}|\$\{?(?:CLAUDE_SKILL_DIR|SKILL_DIR|SKILL_ROOT)\}?)(?=\/|$)/;
const HOME_VAR = /^\$\{?HOME\}?(?=\/|$)/;
const CONFIG_VAR = /^\$\{?XDG_CONFIG_HOME\}?(?=\/|$)/;
const TEMP_VAR = /^\$\{?(?:TMPDIR|TMP|TEMP|RUNNER_TEMP)\}?(?=\/|$)/;
const TILDE = /^~([A-Za-z0-9._-]*)(?=\/|$)/;
const DRIVE = /^[A-Za-z]:[\\/]/;
/** A Windows user folder, after `\\` became `/`: `C:/Users/name`. */
const DRIVE_USER = /^[A-Za-z]:\/users\/[^/]+(?=\/|$)/i;
/** A user folder on Linux or macOS. Matched case-insensitively, as macOS volumes are by default. */
const USER_DIR = /^\/(?:home|users)\/[^/]+(?=\/|$)|^\/root(?=\/|$)/i;
/** On macOS `/etc` and `/var` are links into `/private`; this is dropped before sensitive targets are matched. */
const PRIVATE = /^\/private(?=\/(?:etc|var)(?:\/|$))/i;

/** Streams and descriptors: writing to these writes no file. */
const DEVICES = /^\/(?:dev\/(?:null|zero|stdout|stderr|stdin|tty|full|fd\/\d+)|proc\/self\/fd\/\d+)$/;
const TEMP_DIRS = ['/tmp', '/var/tmp', '/private/tmp', '/private/var/tmp', '/dev/shm'];
/** Top-level folders of the operating system. */
const SYSTEM_DIRS = [
  '/etc', '/usr', '/bin', '/sbin', '/lib', '/lib32', '/lib64', '/libx32', '/boot', '/var', '/opt', '/srv', '/sys', '/proc', '/dev',
  '/home', '/Users', '/System', '/Library', '/Applications', '/snap', '/private',
];

/**
 * Sensitive places in a home folder, relative to it and lower-cased. An entry matches the path
 * itself and anything under it. Writes here change how every later shell, login or agent session
 * behaves, or touch credentials.
 */
const HOME_SENSITIVE: readonly (readonly [string, string])[] = [
  ...[
    '.bashrc', '.bash_profile', '.bash_login', '.bash_logout', '.bash_aliases', '.profile', '.zshrc', '.zshenv', '.zprofile', '.zlogin',
    '.zlogout', '.kshrc', '.cshrc', '.tcshrc', '.config/fish',
  ].map((p) => [p, 'a shell startup file'] as const),
  ...['.pam_environment', '.config/environment.d'].map((p) => [p, 'the login environment'] as const),
  ['.ssh', 'SSH keys and settings'],
  ['.gnupg', 'GnuPG keys'],
  ...['.aws', '.azure', '.config/gcloud', '.kube', '.docker/config.json'].map((p) => [p, 'cloud credentials'] as const),
  ...['.netrc', '.git-credentials', '.npmrc', '.pypirc', '.config/gh'].map((p) => [p, 'saved credentials'] as const),
  ...['.gitconfig', '.config/git'].map((p) => [p, 'Git settings'] as const),
  ...['.claude', '.claude.json', '.mcp.json', '.cursor', '.codex', '.gemini', '.config/claude'].map((p) => [p, 'agent settings'] as const),
  ...['.config/autostart', '.config/systemd/user', 'library/launchagents'].map((p) => [p, 'a login autostart location'] as const),
];

/** Sensitive system places, lower-cased; an entry ending in `*` matches any path starting with it. */
const SYSTEM_SENSITIVE: readonly (readonly [string, string])[] = [
  ['/etc/sudoers*', 'sudo rules'],
  ...['/etc/profile', '/etc/profile.d', '/etc/bash.bashrc', '/etc/bashrc', '/etc/zshrc', '/etc/zsh', '/etc/zshenv', '/etc/zprofile', '/etc/zlogin', '/etc/zlogout', '/etc/environment']
    .map((p) => [p, 'a shell startup file'] as const),
  ...['/etc/cron*', '/var/spool/cron', '/etc/anacrontab'].map((p) => [p, 'scheduled jobs'] as const),
  ...['/etc/passwd', '/etc/shadow', '/etc/group', '/etc/gshadow'].map((p) => [p, 'user accounts'] as const),
  ['/etc/ssh', 'SSH settings'],
  ['/etc/hosts', 'the hosts file'],
  ['/etc/ld.so.preload', 'the library preload list'],
  ...['/etc/systemd', '/etc/init.d', '/etc/rc.local', '/library/launchdaemons', '/library/launchagents'].map((p) => [p, 'a boot or login autostart location'] as const),
];

/** Places `raw`, a path as a shell word has it after quote removal (`~/.bashrc`, `"$HOME"/x`, `../out`). */
export function placePath(raw: string): PlacedPath {
  if (raw === '' || raw === '-' || /\$\(|`|^[<>]\(/.test(raw)) return unknown();
  const skillDir = SKILL_DIR.exec(raw);
  if (skillDir !== null) return { ...relative(raw.slice(skillDir[0].length).replace(/^\/+/, '')), anchored: true };
  const home = HOME_VAR.exec(raw) ?? TILDE.exec(raw);
  if (home !== null) return inHome(raw.slice(home[0].length));
  const config = CONFIG_VAR.exec(raw);
  if (config !== null) return inHome(`.config${raw.slice(config[0].length)}`);
  const temp = TEMP_VAR.exec(raw);
  if (temp !== null) {
    const { path, up } = normalise(raw.slice(temp[0].length));
    if (up > 0) return absolute(`/tmp/${raw.slice(temp[0].length)}`);
    return { place: 'temp', path: path === '' ? temp[0] : `${temp[0]}/${path}` };
  }
  if (raw.startsWith('$') || raw.startsWith('~')) return unknown();
  if (DRIVE.test(raw)) {
    const path = raw.replace(/\\/g, '/');
    const user = DRIVE_USER.exec(path);
    return user === null ? { place: 'absolute', path } : inHome(path.slice(user[0].length));
  }
  if (raw.startsWith('/')) return absolute(raw);
  return relative(raw);
}

function unknown(): PlacedPath {
  return { place: 'unknown', path: '' };
}

/** `.` and `..` resolved; `up` counts the `..` segments that climb above the start. */
function normalise(path: string): { path: string; up: number } {
  const parts: string[] = [];
  let up = 0;
  for (const part of path.split('/')) {
    if (part === '' || part === '.') continue;
    if (part !== '..') parts.push(part);
    else if (parts.length > 0) parts.pop();
    else up++;
  }
  return { path: parts.join('/'), up };
}

function relative(raw: string): PlacedPath {
  const { path, up } = normalise(raw);
  if (up === 0) return { place: 'inside', path };
  const climbed = `${'../'.repeat(up)}${path}`.replace(/\/$/, '');
  return { place: 'parent', path: climbed };
}

/** A path under a home folder, given after the `~` or `$HOME`. */
function inHome(rest: string): PlacedPath {
  const { path, up } = normalise(rest);
  // `~/../../etc/passwd` climbs out of the home folder: place it from a home under `/home`.
  if (up > 0) return absolute(`/home/user/${rest}`);
  const shown = path === '' ? '~' : `~/${path}`;
  const sensitive = match(HOME_SENSITIVE, path.toLowerCase());
  const root = path === '' || path === '*';
  return { place: 'home', path: shown, ...(sensitive === undefined ? {} : { sensitive }), ...(root ? { root: true } : {}) };
}

function absolute(raw: string): PlacedPath {
  const { path: rest } = normalise(raw);
  const path = `/${rest}`;
  if (DEVICES.test(path)) return { place: 'device', path };
  if (TEMP_DIRS.some((dir) => within(path, dir))) return { place: 'temp', path };
  const user = USER_DIR.exec(path);
  if (user !== null) return inHome(path.slice(user[0].length));
  const lower = path.toLowerCase();
  const real = lower.replace(PRIVATE, '');
  const sensitive = match(SYSTEM_SENSITIVE, real);
  // `/*` and `/usr/*` name everything in the tree, so they count as the tree itself.
  const tree = real.replace(/\/\*$/, '') || '/';
  const top = SYSTEM_DIRS.find((dir) => within(tree, dir.toLowerCase()));
  if (tree === '/' || top !== undefined) {
    const root = tree === '/' || tree === top?.toLowerCase();
    return { place: 'system', path, ...(sensitive === undefined ? {} : { sensitive }), ...(root ? { root: true } : {}) };
  }
  return { place: 'absolute', path };
}

function within(path: string, dir: string): boolean {
  return path === dir || path.startsWith(`${dir}/`);
}

function match(table: readonly (readonly [string, string])[], path: string): string | undefined {
  for (const [entry, what] of table) {
    if (entry.endsWith('*') ? path.startsWith(entry.slice(0, -1)) : within(path, entry)) return what;
  }
  return undefined;
}

/** A path from the skill's file list (`./scripts/run.sh`, `scripts\\run.sh`) as {@link placePath} writes paths inside the folder; undefined if it leaves the folder. */
export function skillFilePath(raw: string): string | undefined {
  const { path, up } = normalise(raw.replace(/\\/g, '/').replace(/^\/+/, ''));
  return up === 0 && path !== '' ? path : undefined;
}
