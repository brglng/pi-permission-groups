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

const posixGlobMagic = /[*?\[\]]/;
const winGlobMagic = /[*?]/;

function globMagicForPlatform(platform: NodeJS.Platform = process.platform): RegExp {
  return platform === "win32" ? winGlobMagic : posixGlobMagic;
}

export function isSandboxGlob(pattern: string, platform: NodeJS.Platform = process.platform): boolean {
  return globMagicForPlatform(platform).test(pattern);
}

export function sandboxFilesystemPattern(pattern: string, platform: NodeJS.Platform = process.platform): string | undefined {
  const literal = filesystemPattern(pattern);
  if (literal !== undefined) return literal;
  if (!pattern || /[\x00-\x1f\x7f\\{}()]|\$\{|^~[^/]|(?:^|\/)\.\.(?:\/|$)/.test(pattern)) return;
  if (!isSandboxGlob(pattern, platform)) {
    const path = pattern.endsWith("/**") ? pattern.slice(0, -2) : pattern;
    if (!path) return;
    const normalized = posix.normalize(path);
    return normalized === "/" ? normalized : normalized.replace(/\/$/, "");
  }
  if (pattern.endsWith("/**")) return;
  const normalized = posix.normalize(pattern).replace(/\/$/, "");
  if (!normalized || normalized.endsWith("/**")) return;
  return normalized;
}

export function sandboxGlobBase(pattern: string, platform: NodeJS.Platform = process.platform): string {
  const prefix = pattern.split(globMagicForPlatform(platform))[0];
  return prefix.endsWith("/") && prefix !== "/" ? prefix.slice(0, -1) : dirname(prefix);
}

type GlobToken =
  | { kind: "text"; text: string }
  | { kind: "separator" | "anyChar" | "star" | "globstar" | "globstarSlash" }
  | { kind: "set"; members: string };

function setRanges(members: string): [number, number][] | undefined {
  if (members === "") return undefined;
  const ranges: [number, number][] = [];
  for (let i = 0; i < members.length; i++) {
    const isRange = members[i + 1] === "-" && i + 2 < members.length;
    const from = members.charCodeAt(i);
    if (isRange) i += 2;
    const to = members.charCodeAt(i);
    if (to < from) return undefined;
    ranges.push([from, to]);
  }
  return ranges;
}

function parseGlobTokens(pattern: string, platform: NodeJS.Platform): GlobToken[] {
  const tokens: GlobToken[] = [];
  let textStart = 0;
  const endText = (at: number) => {
    if (textStart < at) tokens.push({ kind: "text", text: pattern.slice(textStart, at) });
  };
  const addWildcard = (kind: "star" | "globstar" | "globstarSlash") => {
    const kindAt = (fromEnd: number) => tokens[tokens.length - fromEnd]?.kind;
    if (kindAt(1) === "globstar" || kindAt(1) === kind) return;
    const isGlobstar = kind === "globstar" ||
      (kindAt(2) === kind && (kindAt(1) === "star" || kindAt(1) === "globstarSlash"));
    if (!isGlobstar) {
      tokens.push({ kind });
      return;
    }
    while (kindAt(1) === "star" || kindAt(1) === "globstarSlash") tokens.pop();
    tokens.push({ kind: "globstar" });
  };
  let bracketsAreTextUntil = 0;
  let i = 0;
  while (i < pattern.length) {
    switch (pattern[i]) {
      case "/":
        endText(i);
        tokens.push({ kind: "separator" });
        textStart = ++i;
        break;
      case "?":
        endText(i);
        tokens.push({ kind: "anyChar" });
        textStart = ++i;
        break;
      case "*": {
        endText(i);
        const start = i;
        while (pattern[i] === "*") i++;
        const withSeparator = i - start >= 2 && pattern[i] === "/";
        const rest = i - start - (withSeparator ? 2 : 0);
        if (rest >= 2) addWildcard("globstar");
        if (rest === 1) addWildcard("star");
        if (withSeparator) addWildcard("globstarSlash");
        textStart = withSeparator ? ++i : i;
        break;
      }
      case "[": {
        if (platform === "win32" || i < bracketsAreTextUntil) {
          i++;
          break;
        }
        const close = pattern.indexOf("]", i + 1);
        if (close === -1) {
          bracketsAreTextUntil = pattern.length;
          i++;
          break;
        }
        const members = pattern.slice(i + 1, close);
        if (setRanges(members) === undefined) {
          bracketsAreTextUntil = close + 1;
          i++;
          break;
        }
        endText(i);
        tokens.push({ kind: "set", members });
        textStart = i = close + 1;
        break;
      }
      default:
        i++;
    }
  }
  endText(i);
  return tokens;
}

function globTokenToRegex(token: GlobToken): string {
  switch (token.kind) {
    case "text": return token.text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    case "separator": return "/";
    case "anyChar": return "[^/]";
    case "star": return "[^/]*";
    case "globstar": return ".*";
    case "globstarSlash": return "(.*/)?";
    case "set": return `[${token.members.replace(/[.^$+{}()|\\]/g, "\\$&")}]`;
  }
}

export function sandboxGlobMatcher(pattern: string, options?: { denySubtree?: boolean; platform?: NodeJS.Platform }): RegExp {
  const platform = options?.platform ?? process.platform;
  const source = parseGlobTokens(pattern, platform).map(globTokenToRegex).join("");
  return new RegExp(`^${source}${options?.denySubtree ? "(/.*)?" : ""}$`);
}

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
export function nativePathSpelling(input: string): string {
  if (input.includes("\0")) throw new Error("Invalid sandbox path");
  let path = input.replace(/^@/, "").replace(/[\u00a0\u2000-\u200a\u202f\u205f\u3000]/g, " ");
  if (process.platform === "win32") {
    const drive = !path.includes("\\") && path.match(/^\/(?:mnt\/|cygdrive\/)?([a-z])(?:\/(.*))?$/i);
    if (drive) path = `${drive[1]}:\\${drive[2] ?? ""}`;
    path = path.replace(/^~\\/, "~/");
  }
  path = expandHome(path);
  return /^file:\/\//.test(path) ? fileURLToPath(path) : path;
}

export function nativeAbsolutePath(cwd: string, input: string): string {
  return resolve(cwd, nativePathSpelling(input));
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
