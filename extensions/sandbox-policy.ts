import { lstatSync, realpathSync, statSync } from "node:fs";
import { isIP } from "node:net";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { basename, dirname, isAbsolute, posix, relative, resolve, sep } from "node:path";
import { linkedPaths } from "./path-globs.ts";

export function domainHost(value: string): string | undefined {
  const bare = value.replace(/^\[(.*)\]$/, "$1");
  if (bare !== value && isIP(bare) !== 6) return;
  if (!bare || bare.length > 255 || (!isIP(bare) && !/^[a-z\d._-]+$/i.test(bare))) return;
  try {
    return new URL(`http://${isIP(bare) === 6 ? `[${bare}]` : bare}/`).hostname.replace(/^\[|\]$|\.$/g, "").toLowerCase() || undefined;
  } catch {
    return;
  }
}

export function domainPattern(value: string): string | undefined {
  const wildcard = value.startsWith("*.");
  const host = domainHost(wildcard ? value.slice(2) : value);
  if (host === undefined || (wildcard && (isIP(host) || !host.includes(".") || host.split(".").some((label) => !label)))) return;
  return wildcard ? `*.${host}` : host;
}

export function matchesDomain(host: string, pattern: string): boolean {
  return host === pattern ||
    (pattern.startsWith("*.") && !isIP(host) && host.endsWith(pattern.slice(1)));
}

export function expandHome(path: string): string {
  return path.replace(/^~(?=\/|$)/, () => homedir());
}

export function filesystemPattern(pattern: string): string | undefined {
  const path = pattern.endsWith("/**") ? pattern.slice(0, -2) : pattern;
  if (!path || /[\x00-\x1f\x7f\\*?\[\]{}()]|\$\{|^~[^/]|(?:^|\/)\.\.(?:\/|$)/.test(path)) return;
  const normalized = posix.normalize(path);
  return normalized === "/" ? normalized : normalized.replace(/\/$/, "");
}

const globMagic = /[*?\[\]]/;

export function isSandboxGlob(pattern: string): boolean {
  return globMagic.test(pattern);
}

// This subset is representable by the runtime's POSIX regex converter.
export function sandboxFilesystemPattern(pattern: string): string | undefined {
  const literal = filesystemPattern(pattern);
  if (literal !== undefined) return literal;
  if (!isSandboxGlob(pattern) || pattern.endsWith("/**") || /[\x00-\x1f\x7f\\{}()]|\$\{|^~[^/]|(?:^|\/)\.\.(?:\/|$)|__GLOBSTAR/.test(pattern)) return;
  for (const component of pattern.split("/")) {
    if (component.includes("**") && component !== "**") return;
    if (/[\[\]]/.test(component.replace(/\[[A-Za-z0-9_][A-Za-z0-9_-]*\]/g, (token) => {
      try { new RegExp(token); return ""; } catch { return token; }
    }))) return;
  }
  const normalized = posix.normalize(pattern).replace(/\/$/, "");
  if (normalized.endsWith("/**")) return;
  return normalized;
}

export function sandboxGlobBase(pattern: string): string {
  const prefix = pattern.split(globMagic)[0];
  return prefix.endsWith("/") && prefix !== "/" ? prefix.slice(0, -1) : dirname(prefix);
}

export function sandboxGlobMatcher(pattern: string): RegExp {
  return new RegExp(`^${pattern.replace(/[.^$+{}()|\\]/g, "\\$&")
    .replace(/\*\*\//g, "__GLOBSTAR_SLASH__").replace(/\*\*/g, "__GLOBSTAR__")
    .replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]")
    .replace(/__GLOBSTAR_SLASH__/g, "(.*/)?").replace(/__GLOBSTAR__/g, ".*")}$`);
}

const sshPublicNames = new Set(["authorized_keys", "known_hosts", "id_rsa.pub", "id_dsa.pub", "id_ecdsa.pub",
  "id_ed25519.pub", "id_ecdsa_sk.pub", "id_ed25519_sk.pub"]);

export function unaliasedPath(path: string): boolean {
  for (let current = path; ; current = dirname(current)) {
    try {
      if (lstatSync(current, { throwIfNoEntry: false })) return realpathSync.native(current) === current;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT" || (error as NodeJS.ErrnoException).code === "ENOTDIR") return false;
      throw error;
    }
    if (dirname(current) === current) return false;
  }
}

export function unaliasedRegularFile(path: string): boolean {
  try {
    const file = lstatSync(path, { throwIfNoEntry: false });
    return file?.isFile() === true && file.nlink === 1 && realpathSync.native(path) === path;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOTDIR" && (error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    return false;
  }
}

export function homeSshPublicFile(path: string): boolean {
  const root = resolve(homedir(), ".ssh");
  if (dirname(path) !== root || !sshPublicNames.has(basename(path))) return false;
  const directory = lstatSync(root, { throwIfNoEntry: false });
  if (!directory?.isDirectory() || filesystemPaths(root, root).at(-1) !== root) return false;
  return unaliasedRegularFile(path);
}

export function ancestorDistance(path: string, root: string): number | undefined {
  const rest = relative(root, path);
  if (!rest) return 0;
  if (rest !== ".." && !rest.startsWith(`..${sep}`) && !isAbsolute(rest)) return rest.split(sep).length;
}

export function isWithin(path: string, root: string): boolean {
  return ancestorDistance(path, root) !== undefined;
}

export function filesystemPaths(cwd: string, input: string): string[] {
  const path = expandHome(input);
  if (!path || path.includes("\0")) throw new Error("Invalid sandbox path");
  return [...new Set([resolve(cwd, path), ...linkedPaths(cwd, path)])];
}

// Pi's native path tools strip @ and normalize Unicode spaces. Reads also try
// filename variants; check the variants conservatively rather than granting a
// path different from the one Pi subsequently opens.
export function nativeAbsolutePath(cwd: string, input: string): string {
  if (input.includes("\0")) throw new Error("Invalid sandbox path");
  let path = input.replace(/^@/, "").replace(/[\u00a0\u2000-\u200a\u202f\u205f\u3000]/g, " ");
  if (process.platform === "win32") {
    const drive = !path.includes("\\") && path.match(/^\/(?:mnt\/|cygdrive\/)?([a-z])(?:\/(.*))?$/i);
    if (drive) path = `${drive[1]}:\\${drive[2] ?? ""}`;
    path = path.replace(/^~\\/, "~/");
  }
  path = expandHome(path);
  return resolve(cwd, /^file:\/\//.test(path) ? fileURLToPath(path) : path);
}

export function nativePathVariants(cwd: string, input: string, read: boolean): string[] {
  const path = nativeAbsolutePath(cwd, input);
  return [...new Set(read ? [path, path.replace(/ (AM|PM)\./gi, "\u202f$1."), path.normalize("NFD"),
    path.replace(/'/g, "\u2019"), path.normalize("NFD").replace(/'/g, "\u2019")] : [path])];
}

export function nativeFilesystemPaths(cwd: string, input: string, read: boolean): string[] {
  return [...new Set(nativePathVariants(cwd, input, read).flatMap((path) => filesystemPaths(cwd, path)))];
}

// Compare actual lookup identity, including an existing parent of a new target.
// Where a suffix does not yet exist, conservatively match equivalent spellings
// for restrictions only; a guessed alias must never confer a grant.
export function nativePathMatcher(subject: string) {
  const identities = new Map<string, string | undefined>();
  function identity(path: string) {
    if (!identities.has(path)) {
      let stat;
      try { stat = statSync(path, { bigint: true, throwIfNoEntry: false }); }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOTDIR") throw error; }
      identities.set(path, stat && `${stat.dev}:${stat.ino}`);
    }
    return identities.get(path);
  }
  function prefix(path: string, count: number): [string, string[]] {
    const tail: string[] = [];
    while (count-- > 0 && dirname(path) !== path) {
      tail.unshift(basename(path));
      path = dirname(path);
    }
    return [path, tail];
  }
  const fold = (name: string) => name.normalize("NFD").toUpperCase().normalize("NFD");
  return (root: string): { distance: number; uncertain?: true } | undefined => {
    const direct = ancestorDistance(subject, root);
    if (direct !== undefined) return { distance: direct };
    const rootID = identity(root);
    let current = subject;
    for (let distance = 0; ; distance++) {
      if (rootID !== undefined && identity(current) === rootID) return { distance };
      if (rootID === undefined && identity(current) === undefined) {
        let base = root;
        let depth = 0;
        while (identity(base) === undefined && dirname(base) !== base) { base = dirname(base); depth++; }
        const [ancestor, spelling] = prefix(current, depth);
        const [, expected] = prefix(root, depth);
        if (spelling.length === depth && identity(base) === identity(ancestor) && identity(base) !== undefined) {
          if (spelling.every((name, i) => name === expected[i])) return { distance };
          if (spelling.every((name, i) => fold(name) === fold(expected[i]) || /[^\x00-\x7f]/.test(name + expected[i]))) return { distance, uncertain: true };
        }
      }
      if (dirname(current) === current) return;
      current = dirname(current);
    }
  };
}
