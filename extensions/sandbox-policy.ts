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

export function literalFilesystemPath(path: string): string | undefined {
  if (!path || /[\x00-\x1f\x7f\\]|(?:^|\/)\.\.(?:\/|$)/.test(path)) return;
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
  const normalized = posix.normalize(pattern).replace(/\/$/, "");
  return normalized || undefined;
}

export function sandboxGlobBase(pattern: string, platform: NodeJS.Platform = process.platform): string {
  const prefix = pattern.split(globMagicForPlatform(platform))[0];
  return prefix.endsWith("/") && prefix !== "/" ? prefix.slice(0, -1) : dirname(prefix);
}

function pickCharFromClass(classBody: string, variant: 0 | 1): string | undefined {
  if (!classBody) return undefined;
  const negated = classBody[0] === "!" || classBody[0] === "^";
  const body = negated ? classBody.slice(1) : classBody;
  const included = new Set<string>();
  for (let i = 0; i < body.length; i++) {
    if (body[i + 1] === "-" && i + 2 < body.length) {
      const from = body.charCodeAt(i);
      const to = body.charCodeAt(i + 2);
      for (let code = from; code <= Math.min(to, from + 128); code++) {
        const ch = String.fromCharCode(code);
        if (ch !== "/" && ch !== "\0") included.add(ch);
      }
      i += 2;
    } else {
      const ch = body[i]!;
      if (ch !== "/" && ch !== "\0") included.add(ch);
    }
  }
  if (!negated) {
    const list = [...included];
    if (!list.length) return undefined;
    return variant === 0 ? list[0] : list[list.length - 1];
  }
  const candidates = variant === 0 ? ["a", "b", "0", "x", "z", "_"] : ["z", "y", "9", "q", "a", "_"];
  return candidates.find((ch) => !included.has(ch));
}

export function samplesFromGlob(
  pattern: string,
  options?: { isPath?: boolean; matcher?: (candidate: string) => boolean },
): string[] {
  const isPath = options?.isPath === true;
  const matcher = options?.matcher ?? ((candidate: string) => posix.matchesGlob(candidate, pattern));
  const maxSamples = 64;
  const expandVariant = (src: string, variant: 0 | 1, limit: number): string[] => {
    let partials: string[] = [""];
    let i = 0;
    const appendLiteral = (text: string) => {
      for (let k = 0; k < partials.length; k++) partials[k] += text;
    };
    while (i < src.length) {
      const ch = src[i]!;
      if (ch === "\\" && i + 1 < src.length) {
        appendLiteral(src[i + 1]!);
        i += 2;
        continue;
      }
      if (ch === "{") {
        let depth = 1;
        let j = i + 1;
        const parts: string[] = [];
        let start = j;
        while (j < src.length && depth > 0) {
          if (src[j] === "\\" && j + 1 < src.length) {
            j += 2;
            continue;
          }
          if (src[j] === "{") depth++;
          else if (src[j] === "}") {
            depth--;
            if (depth === 0) parts.push(src.slice(start, j));
          } else if (src[j] === "," && depth === 1) {
            parts.push(src.slice(start, j));
            start = j + 1;
          }
          j++;
        }
        if (depth === 0 && parts.length > 0) {
          const expandedParts = parts.map((part) => expandVariant(part, variant, limit));
          const nextPartials: string[] = [];
          for (const prefix of partials) {
            for (const branchList of expandedParts) {
              for (const branch of branchList) {
                nextPartials.push(prefix + branch);
                if (nextPartials.length >= limit) break;
              }
              if (nextPartials.length >= limit) break;
            }
            if (nextPartials.length >= limit) break;
          }
          if (nextPartials.length >= limit && parts.length > 1) {
            const lastBranches = expandedParts[expandedParts.length - 1]!;
            const tail = partials[partials.length - 1]! + lastBranches[lastBranches.length - 1]!;
            if (!nextPartials.includes(tail)) nextPartials[nextPartials.length - 1] = tail;
          }
          partials = nextPartials;
          i = j;
          continue;
        }
      }
      if (ch === "*" && src[i + 1] === "*") {
        while (src[i + 1] === "*") i++;
        appendLiteral(isPath
          ? (variant === 0 ? "pg_probe_a" : "pg_sub/pg_probe_b")
          : (variant === 0 ? "pg_probe_a" : "pg_probe_b"));
        i++;
        continue;
      }
      if (ch === "*") {
        appendLiteral(variant === 0 ? "pg_probe_a" : "pg_probe_b");
        i++;
        continue;
      }
      if (ch === "?") {
        appendLiteral(variant === 0 ? "a" : "z");
        i++;
        continue;
      }
      if (ch === "[") {
        let close = i + 1;
        if (close < src.length && (src[close] === "!" || src[close] === "^")) close++;
        if (close < src.length && src[close] === "]") close++;
        close = src.indexOf("]", close);
        if (close !== -1) {
          const picked = pickCharFromClass(src.slice(i + 1, close), variant);
          if (picked !== undefined) {
            appendLiteral(picked);
            i = close + 1;
            continue;
          }
        }
      }
      appendLiteral(ch);
      i++;
    }
    return partials;
  };
  const results: string[] = [];
  const seen = new Set<string>();
  for (const variant of [0, 1] as const) {
    for (const candidate of expandVariant(pattern, variant, maxSamples)) {
      if (candidate && !seen.has(candidate) && matcher(candidate)) {
        seen.add(candidate);
        results.push(candidate);
        if (results.length >= maxSamples) return results;
      }
    }
  }
  return results;
}

function* candidateDomainLabels(maxLen: number): Generator<string> {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
  for (let len = 1; len <= maxLen; len++) {
    const digits = new Array<number>(len).fill(0);
    for (let hasNext = true; hasNext;) {
      let label = "";
      for (let i = 0; i < len; i++) label += alphabet[digits[i]!];
      yield label;
      let pos = len - 1;
      while (pos >= 0 && ++digits[pos]! === alphabet.length) {
        digits[pos] = 0;
        pos--;
      }
      if (pos < 0) hasNext = false;
    }
  }
}

export function networkProbeHosts(
  patterns: Iterable<string>,
): Array<{ pattern: string; host: string; unprobeable?: false } | { pattern: string; host?: undefined; unprobeable: true }> {
  const uniquePatterns = [...new Set(patterns)];
  const exactHosts = new Set<string>();
  const wildcardPatterns: string[] = [];
  for (const p of uniquePatterns) {
    if (p === "" || p === "*") continue;
    if (p.startsWith("*.")) wildcardPatterns.push(p);
    else exactHosts.add(p);
  }

  const collidesWithNarrower = (candidate: string, currentPattern: string): boolean => {
    if (exactHosts.has(candidate)) return true;
    for (const w of wildcardPatterns) {
      if (w === currentPattern) continue;
      if (currentPattern === "" || currentPattern === "*") {
        if (matchesDomain(candidate, w)) return true;
      } else if (w.length > currentPattern.length && matchesDomain(candidate, w)) {
        return true;
      }
    }
    return false;
  };

  const results: Array<{ pattern: string; host: string; unprobeable?: false } | { pattern: string; host?: undefined; unprobeable: true }> = [];
  const emittedHosts = new Set<string>();
  const emit = (pattern: string, host: string) => {
    if (emittedHosts.has(host)) return;
    emittedHosts.add(host);
    results.push({ pattern, host });
  };

  const maxRootAttempts = exactHosts.size + wildcardPatterns.length + 64;
  const maxSingleAttempts = exactHosts.size + wildcardPatterns.length + 64;
  const maxNestedAttempts = Math.max(256, (exactHosts.size + wildcardPatterns.length + 1) * 4);

  for (const pattern of uniquePatterns) {
    if (pattern === "" || pattern === "*") {
      let emittedRoot = false;
      for (let n = 0; n < maxRootAttempts; n++) {
        const candidate = n === 0 ? "pg-probe-0.invalid" : `pg-probe-${n}.pg-tld-${n}`;
        if (!collidesWithNarrower(candidate, pattern)) {
          emit(pattern, candidate);
          emittedRoot = true;
          break;
        }
      }
      if (!emittedRoot) {
        results.push({ pattern, unprobeable: true });
      }
      continue;
    }
    if (pattern.startsWith("*.")) {
      const suffix = pattern.slice(2);
      const maxHostLen = suffix.length <= 251 ? 253 : 255;
      const maxSingleLabelLen = Math.min(63, maxHostLen - suffix.length - 1);
      if (maxSingleLabelLen < 1) continue;

      let emittedSingle = false;
      let singleAttempts = 0;
      for (const label of candidateDomainLabels(maxSingleLabelLen)) {
        if (++singleAttempts > maxSingleAttempts) break;
        const candidate = `${label}.${suffix}`;
        if (candidate.length > maxHostLen) break;
        if (!collidesWithNarrower(candidate, pattern) && domainHost(candidate) !== undefined) {
          emit(pattern, candidate);
          emittedSingle = true;
          break;
        }
      }

      let emittedNested = false;
      let nestedAttempts = 0;
      const nestedBudget = maxHostLen - suffix.length - 2;
      if (nestedBudget >= 2) {
        const maxInnerLen = Math.min(63, nestedBudget - 1);
        outer: for (const inner of candidateDomainLabels(maxInnerLen)) {
          if (++nestedAttempts > maxNestedAttempts) break;
          const innerSuffix = `${inner}.${suffix}`;
          const innerWildcard = `*.${innerSuffix}`;
          if (wildcardPatterns.some((w) => w.length > pattern.length && (w === innerWildcard || matchesDomain(`a.${innerSuffix}`, w)))) {
            continue;
          }
          const maxOuterLen = Math.min(63, nestedBudget - inner.length);
          for (const outerLabel of candidateDomainLabels(maxOuterLen)) {
            if (++nestedAttempts > maxNestedAttempts) break outer;
            const nested = `${outerLabel}.${innerSuffix}`;
            if (nested.length > maxHostLen) break;
            if (!collidesWithNarrower(nested, pattern) && domainHost(nested) !== undefined) {
              emit(pattern, nested);
              emittedNested = true;
              break outer;
            }
          }
        }
      }

      if (!emittedSingle && !emittedNested) {
        results.push({ pattern, unprobeable: true });
      }
      continue;
    }
    emit(pattern, pattern);
  }

  return results;
}

export function unixSocketSamples(patterns: Iterable<string>, cwd = process.cwd()): string[] {
  const uniquePatterns = [...new Set(patterns)];
  const exactPaths = new Set<string>();
  const subtreeBases = new Set<string>();
  const resolveAll = (raw: string): string[] => {
    try {
      return filesystemPaths(cwd, raw);
    } catch {
      return [resolve(cwd, expandHome(raw))];
    }
  };

  for (const p of uniquePatterns) {
    if (p === "" || p === "*") continue;
    if (p.endsWith("/**")) {
      const base = p.slice(0, -3) || "/";
      for (const resolved of resolveAll(base)) subtreeBases.add(resolved);
    } else {
      for (const resolved of resolveAll(p)) exactPaths.add(resolved);
    }
  }

  const collidesWithNarrower = (candidatePaths: readonly string[], currentBasePaths?: ReadonlySet<string>): boolean => {
    for (const c of candidatePaths) {
      if (exactPaths.has(c)) return true;
    }
    for (const subBase of subtreeBases) {
      if (currentBasePaths === undefined) {
        if (candidatePaths.some((c) => isWithin(c, subBase))) return true;
      } else {
        if (currentBasePaths.has(subBase)) continue;
        let strictlyNarrower = false;
        for (const b of currentBasePaths) {
          if (subBase !== b && isWithin(subBase, b)) {
            strictlyNarrower = true;
            break;
          }
        }
        if (strictlyNarrower && candidatePaths.some((c) => isWithin(c, subBase))) return true;
      }
    }
    return false;
  };

  const results: string[] = [];
  const emitted = new Set<string>();
  const emit = (path: string) => {
    if (emitted.has(path)) return;
    emitted.add(path);
    results.push(path);
  };

  const maxAttempts = exactPaths.size + subtreeBases.size + 64;
  for (const pattern of uniquePatterns) {
    if (pattern === "" || pattern === "*") {
      for (let n = 0; n < maxAttempts; n++) {
        const candidate = `/__pg_sock_root_${n}__`;
        if (!collidesWithNarrower(resolveAll(candidate))) {
          emit(candidate);
          break;
        }
      }
      continue;
    }
    if (pattern.endsWith("/**")) {
      const base = pattern.slice(0, -3) || "/";
      const basePaths = new Set(resolveAll(base));
      emit(base);
      for (let n = 0; n < maxAttempts; n++) {
        const child = posix.join(base, `__pg_sock_${n}__`);
        if (!collidesWithNarrower(resolveAll(child), basePaths)) {
          emit(child);
          break;
        }
      }
      for (let n = 0; n < maxAttempts; n++) {
        const nested = posix.join(base, `__pg_sock_d_${n}__`, `__pg_sock_${n}__`);
        if (!collidesWithNarrower(resolveAll(nested), basePaths)) {
          emit(nested);
          break;
        }
      }
      continue;
    }
    emit(pattern);
  }

  return results;
}

export function globMayMatchPathOrDescendant(globAbs: string, globBase: string, literalPath: string): boolean {
  if (sandboxGlobMatcher(globAbs).test(literalPath)) return true;
  if (globAbs.includes("**")) return true;
  const relGlob = relative(globBase, globAbs);
  const relLit = relative(globBase, literalPath);
  if (!relLit) return true;
  const globSegs = relGlob.split(sep).filter(Boolean);
  const litSegs = relLit.split(sep).filter(Boolean);
  if (globSegs.length <= litSegs.length) return false;
  const prefixGlob = resolve(globBase, ...globSegs.slice(0, litSegs.length));
  return sandboxGlobMatcher(prefixGlob).test(literalPath);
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
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT" || code === "ENOTDIR" || code === "ELOOP") return false;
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
    const code = (error as NodeJS.ErrnoException).code;
    if (code !== "ENOTDIR" && code !== "ENOENT" && code !== "ELOOP") throw error;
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
