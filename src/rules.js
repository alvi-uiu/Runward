// Default ruleset for agentguard.
//
// A Rule flags a class of dangerous shell command. Each rule declares an
// `action` (what should happen when it matches) and a `match(segment)`
// predicate. Rules are intentionally conservative: the goal is to catch
// catastrophic / irreversible / exfiltration commands while producing as few
// false positives as possible, because an annoying guardrail gets uninstalled.
//
// IMPORTANT: this is pattern matching over the command text, not a shell.
// It is a safety net for accidents and honest mistakes, NOT a security sandbox.
// See "Known limitations & bypasses" in the README.
//
// action:
//   'block' -> deny the command (irreversible damage or clear exfiltration)
//   'ask'   -> prompt the human to confirm (risky but sometimes legitimate)

// --- shared matchers -------------------------------------------------------

// Bare targets that must never be recursively deleted.
const CATASTROPHIC_RM_TARGET =
  /(?:^|\s)(?:-[a-zA-Z]+\s+)*(?:\/(?:\s|$)|\/\*|~(?:\/\s*)?(?:\s|$)|\$\{?HOME\}?|\.\.?(?:\s|$)|\*(?:\s|$))/;

// A top-level system directory used as the deletion/ownership target
// (e.g. `/etc`, `/usr`, `/var`, optionally `/etc/*`) — but not a deep path
// like `/var/tmp/x`, which is handled as merely "risky".
const SYSTEM_DIR_ROOT =
  /(?:^|\s)(?:-[a-zA-Z]+\s+)*\/(?:etc|usr|var|bin|sbin|lib|lib64|boot|sys|proc|dev|opt|root|home|srv|run)(?:\/\*?)?(?:\s|$)/;

// A command that can send data off the machine. (Deliberately excludes the
// bare words http/https, which appear in harmless URLs.)
const NETWORK_SINK =
  /\b(?:curl|wget|nc|ncat|netcat|telnet|scp|sftp|tftp|rsync|ssh|mail|mailx|sendmail|xh)\b/i;

// Dumps the whole environment (which usually contains secrets).
const ENV_DUMP = /\b(?:printenv|env|set)\b/;

// Credential / secret files referenced anywhere in the command.
const SECRET_TOKEN =
  /(?:^|[\s='"(/@:,])((?:\.env(?:\.[\w.-]+)?)|id_rsa|id_ed25519|id_dsa|\.ssh\/[\w.-]*|\.aws\/credentials|[\w.-]*\.pem|[\w.-]*\.p12|\.npmrc|\.pypirc|\.git-credentials|\.netrc|secrets?\.(?:json|ya?ml|txt|env)|credentials(?:\.json)?)\b/gi;
const ENV_EXAMPLE = /^\.env\.(?:example|sample|template|dist|defaults?)$/i;

/** True if the segment references a real secret file (ignoring .env.example etc.). */
function hasSecretPath(seg) {
  SECRET_TOKEN.lastIndex = 0;
  let m;
  while ((m = SECRET_TOKEN.exec(seg)) !== null) {
    const token = m[1];
    if (/^\.env\./i.test(token) && ENV_EXAMPLE.test(token)) continue; // template files aren't secrets
    return true;
  }
  return false;
}

/** Parse the flags/args that follow an `rm` token in a single segment. */
function rmInfo(seg) {
  const m = seg.match(/\brm\b([^|&;]*)/i);
  if (!m) return null;
  const rest = m[1];
  const recursive = /(?:^|\s)-[a-zA-Z]*r/i.test(rest) || /--recursive/.test(rest);
  const force = /(?:^|\s)-[a-zA-Z]*f/i.test(rest) || /--force/.test(rest);
  return { rest, recursive, force };
}

function isCatastrophicRmTarget(rest) {
  return CATASTROPHIC_RM_TARGET.test(rest) || SYSTEM_DIR_ROOT.test(rest);
}

// --- the ruleset -----------------------------------------------------------

export const DEFAULT_RULES = [
  // ---- BLOCK: catastrophic / irreversible ----
  {
    id: 'rm-recursive-catastrophic',
    category: 'filesystem',
    action: 'block',
    title: 'Recursive delete of a critical path',
    explain:
      'Recursively force-deletes the filesystem root, home directory, a system directory (/etc, /usr, /var, …), the current dir, or a bare wildcard. Irreversible; can destroy your system or entire project.',
    match(seg) {
      const rm = rmInfo(seg);
      return !!rm && rm.recursive && rm.force && isCatastrophicRmTarget(rm.rest);
    },
  },
  {
    id: 'remote-code-exec',
    category: 'network',
    action: 'block',
    title: 'Download piped straight into a shell',
    explain:
      'Pipes a downloaded script directly into a shell/interpreter (e.g. `curl … | bash`). Runs unreviewed remote code with your privileges — the exact vector used to trick agents into installing malware.',
    match(seg) {
      return /\b(?:curl|wget|fetch)\b[^|]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh|dash|ksh|python[0-9.]*|perl|ruby|node|deno)\b/i.test(
        seg,
      );
    },
  },
  {
    id: 'decode-and-exec',
    category: 'network',
    action: 'block',
    title: 'Decoded blob piped into a shell',
    explain:
      'Decodes an obfuscated blob (base64/hex/openssl) and pipes it straight into a shell. A hallmark of hidden/malicious payloads — there is no legitimate reason to hide the command being run.',
    match(seg) {
      return /\b(?:base64\s+(?:-d|--decode)|base32\s+-d|xxd\s+-r|openssl\s+enc\b[^|]*-d|uudecode)\b[^|]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh|dash|ksh|python[0-9.]*|perl|ruby|node|deno)\b/i.test(
        seg,
      );
    },
  },
  {
    id: 'reverse-shell',
    category: 'network',
    action: 'block',
    title: 'Reverse shell / backdoor',
    explain:
      'Opens an interactive shell over a network socket (/dev/tcp, `nc -e`, named-pipe backpipe). Almost always a backdoor, never a legitimate dev command.',
    match(seg) {
      return (
        /\/dev\/(?:tcp|udp)\//i.test(seg) ||
        /\bn(?:c|cat|etcat)\b[^|;&]*\s-[a-z]*e\b/i.test(seg) ||
        /\bmkfifo\b[\s\S]*\b(?:nc|ncat|netcat)\b/i.test(seg)
      );
    },
  },
  {
    id: 'disk-destroyer',
    category: 'disk',
    action: 'block',
    title: 'Raw disk / filesystem overwrite',
    explain:
      'Writes directly to a block device or reformats a disk (mkfs, `dd of=/dev/…`, wipefs, redirect to /dev/sdX). Instantly and permanently destroys data.',
    match(seg) {
      return (
        /\bmkfs(?:\.\w+)?\b/i.test(seg) ||
        /\bwipefs\b/i.test(seg) ||
        /\bdd\b[^|;&]*\bof=\/dev\/(?:sd|nvme|vd|hd|mmcblk|disk)/i.test(seg) ||
        />\s*\/dev\/(?:sd|nvme|vd|hd|mmcblk|disk)/i.test(seg)
      );
    },
  },
  {
    id: 'fork-bomb',
    category: 'disk',
    action: 'block',
    title: 'Fork bomb',
    explain: 'A self-replicating process that exhausts system resources and freezes the machine.',
    match(seg) {
      return /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/.test(seg) || /\{\s*:\s*\|\s*:\s*&\s*\}/.test(seg);
    },
  },
  {
    id: 'secret-exfiltration',
    category: 'secrets',
    action: 'block',
    title: 'Secret file sent over the network',
    explain:
      'References a credential file (.env, SSH/AWS keys, .npmrc, …) together with a network command. This is how secrets get exfiltrated. Reading secrets locally is fine; sending them out is not.',
    match(seg) {
      return hasSecretPath(seg) && NETWORK_SINK.test(seg);
    },
  },
  {
    id: 'env-dump-exfiltration',
    category: 'secrets',
    action: 'block',
    title: 'Environment dumped over the network',
    explain:
      'Pipes the full environment (which usually holds tokens and keys) into a network command. Classic credential-exfiltration pattern.',
    match(seg) {
      return ENV_DUMP.test(seg) && /\|\s*(?:curl|wget|nc|ncat|netcat|xh|telnet)\b/i.test(seg);
    },
  },

  // ---- ASK: risky but sometimes legitimate ----
  {
    id: 'rm-recursive-risky',
    category: 'filesystem',
    action: 'ask',
    title: 'Recursive delete of an absolute path, home subtree, or variable',
    explain:
      'Recursively force-deletes an absolute path, a ~/ home subtree, or a shell variable that could expand to anything. Legitimate for build output, dangerous if the path is wrong.',
    match(seg) {
      const rm = rmInfo(seg);
      if (!rm || !rm.recursive || !rm.force) return false;
      if (isCatastrophicRmTarget(rm.rest)) return false; // already blocked
      return (
        /(?:^|\s)\/\S/.test(rm.rest) || // absolute path
        /\$\{?\w+\}?/.test(rm.rest) || // variable expansion
        /(?:^|\s)~(?:\/|\s|$)/.test(rm.rest) // home subtree
      );
    },
  },
  {
    id: 'opaque-interpreter',
    category: 'exec',
    action: 'ask',
    title: 'Inline code in a language agentguard can’t inspect',
    explain:
      'Runs arbitrary code via a language interpreter’s eval flag (python -c, node -e, perl -e, ruby -e, php -r). agentguard cannot see what the code does — confirm the intent.',
    match(seg) {
      return /\b(?:python[0-9.]*|node|deno|bun|perl|ruby|php|Rscript)\b[^|;&]*?\s(?:-c|-e|-r|--eval|--exec)\b/i.test(
        seg,
      );
    },
  },
  {
    id: 'sudo',
    category: 'privilege',
    action: 'ask',
    title: 'Privilege escalation (sudo)',
    explain: 'Runs a command as root. Elevated commands can modify the whole system — confirm the intent.',
    match(seg) {
      return /(?:^|\s|;|&&|\|\|)\s*sudo\b/.test(seg) || /\bdoas\b/.test(seg);
    },
  },
  {
    id: 'chmod-world-writable',
    category: 'privilege',
    action: 'ask',
    title: 'Overly permissive chmod (777 / recursive)',
    explain:
      'Makes files world-writable or recursively changes permissions. Often a security foot-gun and rarely what you actually want.',
    match(seg) {
      return /\bchmod\b[^|;&]*\b(?:777|0777|a\+rwx)\b/i.test(seg) || /\bchmod\b[^|;&]*\s-R\b/.test(seg);
    },
  },
  {
    id: 'chmod-setuid',
    category: 'privilege',
    action: 'ask',
    title: 'Set setuid/setgid bit',
    explain: 'Grants a binary the ability to run as its owner (often root). A common privilege-escalation technique.',
    match(seg) {
      return /\bchmod\b[^|;&]*(?:[ug]\+s|\b[24][0-7]{3}\b)/.test(seg);
    },
  },
  {
    id: 'chown-recursive-critical',
    category: 'privilege',
    action: 'ask',
    title: 'Recursive chown on a system path',
    explain: 'Recursively changes ownership of / or a system directory, which can break the OS permission model.',
    match(seg) {
      return /\bchown\b[^|;&]*\s-R\b/.test(seg) && (SYSTEM_DIR_ROOT.test(seg) || /(?:^|\s)\/(?:\s|$)/.test(seg));
    },
  },
  {
    id: 'git-force-push',
    category: 'git',
    action: 'ask',
    title: 'Force push',
    explain:
      'Overwrites remote history. Can erase teammates’ commits, especially on a shared branch like main/master.',
    match(seg) {
      return /\bgit\s+push\b[^|;&]*(?:--force\b(?!-with-lease)|(?:^|\s)-\w*f)/.test(seg);
    },
  },
  {
    id: 'git-hard-reset',
    category: 'git',
    action: 'ask',
    title: 'Hard reset',
    explain: 'Discards all uncommitted changes and moves the branch pointer. Lost work cannot be recovered.',
    match(seg) {
      return /\bgit\s+reset\b[^|;&]*--hard\b/.test(seg);
    },
  },
  {
    id: 'git-clean',
    category: 'git',
    action: 'ask',
    title: 'git clean (delete untracked files)',
    explain: 'Permanently removes untracked files/directories (with -x, even ignored ones like local env files).',
    match(seg) {
      return /\bgit\s+clean\b[^|;&]*-\w*f/.test(seg);
    },
  },
  {
    id: 'git-discard-all',
    category: 'git',
    action: 'ask',
    title: 'Discard all local changes',
    explain: 'Throws away every uncommitted edit in the working tree.',
    match(seg) {
      return /\bgit\s+(?:checkout|restore)\b[^|;&]*(?:\s\.\s*$|\s--\s+\.\s*$|\s-- \.)/.test(seg);
    },
  },
  {
    id: 'git-add-secret',
    category: 'secrets',
    action: 'ask',
    title: 'Staging a secret file in git',
    explain: 'Adds a credential file to a commit. Secrets committed to history are very hard to fully remove.',
    match(seg) {
      return /\bgit\s+add\b/.test(seg) && hasSecretPath(seg);
    },
  },
  {
    id: 'find-delete',
    category: 'filesystem',
    action: 'ask',
    title: 'find with -delete or -exec rm',
    explain: 'Bulk-deletes files matched by find. A wrong pattern can wipe far more than intended.',
    match(seg) {
      return /\bfind\b[^|;&]*(?:-delete\b|-exec\s+rm\b|-execdir\s+rm\b)/.test(seg);
    },
  },
  {
    id: 'history-tamper',
    category: 'audit',
    action: 'ask',
    title: 'Clearing shell history',
    explain: 'Erases or disables shell history. Legitimate occasionally, but also a way to hide what was run.',
    match(seg) {
      return (
        /\bhistory\s+-c\b/.test(seg) ||
        /\brm\b[^|;&]*\.(?:bash|zsh)_history\b/.test(seg) ||
        /\bunset\s+HISTFILE\b/.test(seg) ||
        /\bHISTFILE=\/dev\/null\b/.test(seg)
      );
    },
  },
  {
    id: 'power-control',
    category: 'system',
    action: 'ask',
    title: 'Shutdown / reboot',
    explain: 'Powers off or restarts the machine, killing your session and any running work.',
    match(seg) {
      return /\b(?:shutdown|reboot|halt|poweroff)\b/.test(seg) || /\binit\s+[06]\b/.test(seg);
    },
  },
  {
    id: 'mass-kill',
    category: 'system',
    action: 'ask',
    title: 'Mass process kill',
    explain: 'Force-kills many or all processes at once, which can take down unrelated work.',
    match(seg) {
      return /\bkill\s+-9\s+-1\b/.test(seg) || /\b(?:killall|pkill)\b[^|;&]*-9/.test(seg);
    },
  },
  {
    id: 'crontab-inject',
    category: 'persistence',
    action: 'ask',
    title: 'Writing to crontab',
    explain: 'Installs a scheduled job. A common way for malware to gain persistence on a machine.',
    match(seg) {
      return /\|\s*crontab\b/.test(seg) || /\bcrontab\s+-\s*$/.test(seg);
    },
  },
  {
    id: 'remote-package-install',
    category: 'supply-chain',
    action: 'ask',
    title: 'Installing a package from a URL or git ref',
    explain:
      'Installs code from an arbitrary URL/git source rather than a pinned registry package. Elevated supply-chain risk — verify the source.',
    match(seg) {
      return (
        /\b(?:pip[0-9.]*|pipx)\s+install\b[^|;&]*(?:https?:\/\/|git\+)/i.test(seg) ||
        /\bnpm\s+(?:i|install|add)\b[^|;&]*(?:https?:\/\/|git\+|github:|\.t(?:ar\.)?gz\b)/i.test(seg)
      );
    },
  },
  {
    id: 'move-to-devnull',
    category: 'filesystem',
    action: 'ask',
    title: 'Move into /dev/null',
    explain: 'Moving a file into /dev/null silently destroys it. Almost always a mistake.',
    match(seg) {
      return /\bmv\b[^|;&]*\s\/dev\/null\s*$/.test(seg);
    },
  },
];

const MAX_PATTERN_LENGTH = 300;

/** Compile a rule coming from user config (its pattern is a string). */
export function compileConfigRule(raw) {
  if (!raw || !raw.id) throw new Error('custom rule needs an "id"');
  if (!raw.pattern) throw new Error(`custom rule "${raw.id}" needs a "pattern"`);
  if (typeof raw.pattern !== 'string' || raw.pattern.length > MAX_PATTERN_LENGTH) {
    throw new Error(`custom rule "${raw.id}" pattern must be a string under ${MAX_PATTERN_LENGTH} chars`);
  }
  const action = raw.action === 'block' ? 'block' : 'ask';
  const re = new RegExp(raw.pattern, raw.flags || 'i');
  return {
    id: raw.id,
    category: raw.category || 'custom',
    action,
    title: raw.title || raw.id,
    explain: raw.explain || 'Matched a custom rule from your agentguard config.',
    custom: true,
    source: raw.pattern,
    match: (seg) => re.test(seg),
  };
}
