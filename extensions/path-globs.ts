import { lstatSync, readdirSync, readlinkSync } from "node:fs";
import { dirname, isAbsolute, parse, posix, resolve, sep } from "node:path";

const magic = /[*?\[\]{}()]/;

function nativePath(path: string): string {
  return path.split(sep).join("/");
}

function splitPath(path: string): [string, string[]] {
  const root = parse(path).root;
  return [nativePath(root), nativePath(path.slice(root.length)).split("/").filter(Boolean)];
}

function append(base: string, part: string): string {
  return base.endsWith("/") ? base + part : `${base}/${part}`;
}

function rulesPath(cwd: string, path: string): string {
  return isAbsolute(path) ? nativePath(path) : append(nativePath(cwd), nativePath(path));
}

function stat(path: string) {
  try {
    return lstatSync(path);
  } catch (error) {
    if (error instanceof Error && "code" in error && (error.code === "ENOENT" || error.code === "ENOTDIR")) return;
    throw error;
  }
}

function traversal() {
  const stats = new Map<string, ReturnType<typeof stat>>();
  const directories = new Map<string, ReturnType<typeof listDirectory>>();
  const targets = new Map<string, string>();
  function listDirectory(path: string) {
    return readdirSync(path, { withFileTypes: true });
  }
  // Share observations only within one permission decision.
  return {
    stat(path: string) {
      if (!stats.has(path)) stats.set(path, stat(path));
      return stats.get(path);
    },
    entries(path: string) {
      let entries = directories.get(path);
      if (!entries) {
        entries = listDirectory(path);
        directories.set(path, entries);
      }
      return entries;
    },
    target(path: string) {
      let target = targets.get(path);
      if (target === undefined) {
        target = readlinkSync(path);
        targets.set(path, target);
      }
      return target;
    },
  };
}

type Part = { text: string; glob: boolean };
type Branch = { prefix: string; tail: Part[] };

function trace(cwd: string, path: string, pattern: boolean, fs: ReturnType<typeof traversal>): Branch[] {
  const absolute = rulesPath(cwd, path);
  const [root, segments] = splitPath(absolute);
  const branches: Branch[] = [];
  const parts = segments.map((text) => ({ text, glob: pattern && magic.test(text) }));
  const cwdParts = isAbsolute(path) ? 0 : splitPath(cwd)[1].length;
  for (const part of parts.slice(0, cwdParts)) part.glob = false;

  const activeLinks = new Set<string>();
  const activeGlobstars = new Map<number, Set<string>>();

  // Resolve each target before resuming the original path. The same link can
  // legitimately appear again in the original path after its target resolves.
  function follow(link: string, tail: Part[], via: Branch[]): string | undefined {
    if (activeLinks.has(link)) return;
    activeLinks.add(link);
    try {
      const [targetRoot, targetParts] = splitPath(fs.target(link));
      let base = targetRoot || nativePath(dirname(link));
      via.push({ prefix: targetParts.reduce(append, base), tail });
      for (const [index, part] of targetParts.entries()) {
        if (part === ".") continue;
        if (part === "..") {
          base = nativePath(dirname(base));
          continue;
        }
        const next = append(base, part);
        const info = fs.stat(next);
        if (info?.isSymbolicLink()) {
          const remaining = targetParts.slice(index + 1).map((text) => ({ text, glob: false }));
          const target = follow(next, remaining.concat(tail), via);
          if (target === undefined) return;
          base = target;
        } else {
          base = next;
          if (!info || !info.isDirectory() && index + 1 < targetParts.length) {
            return targetParts.slice(index + 1).reduce(append, base);
          }
        }
      }
      return base;
    } finally {
      activeLinks.delete(link);
    }
  }

  function walk(base: string, index: number, linked: boolean): void {
    if (index === parts.length) {
      if (linked) branches.push({ prefix: base, tail: [] });
      return;
    }
    const { text, glob } = parts[index];
    if (!glob) {
      if (text === "." || text === "..") {
        walk(text === "." ? base : nativePath(dirname(base)), index + 1, linked);
      } else {
        descend(append(base, text), index + 1, linked);
      }
      return;
    }

    if (text !== "**") {
      expand(base, index, linked);
      return;
    }
    // A directory link can return to the same directory with the same globstar
    // still to match. Skip only that recursive branch.
    let ancestors = activeGlobstars.get(index);
    if (!ancestors) activeGlobstars.set(index, ancestors = new Set());
    if (ancestors.has(base)) return;
    ancestors.add(base);
    try {
      walk(base, index + 1, linked);
      expand(base, index, linked);
    } finally {
      ancestors.delete(base);
    }
  }

  function expand(base: string, index: number, linked: boolean): void {
    if (!fs.stat(base)?.isDirectory()) return;
    const text = parts[index].text;
    const recursive = text === "**";
    const last = index === parts.length - 1;
    for (const entry of fs.entries(base)) {
      if (!entry.isSymbolicLink() && ((!recursive && last) || !entry.isDirectory())) continue;
      if (!posix.matchesGlob(entry.name, recursive ? "*" : text)) continue;
      descend(append(base, entry.name), recursive ? index : index + 1, linked);
    }
  }

  function descend(path: string, next: number, linked: boolean): void {
    const info = fs.stat(path);
    if (info?.isSymbolicLink()) {
      const via: Branch[] = [];
      const target = follow(path, parts.slice(next), via);
      if (target === undefined) {
        if (!pattern) throw new Error("Unresolved permission path link chain");
        return;
      }
      for (const branch of via) branches.push(branch);
      descend(target, next, true);
    } else if (info?.isDirectory()) {
      walk(path, next, linked);
    } else if (linked && (next === parts.length || !info)) {
      branches.push({ prefix: path, tail: parts.slice(next) });
    }
  }

  walk(root, 0, false);
  return branches;
}

function literalBranch(branch: Branch): string {
  return nativePath(resolve(branch.tail.reduce((path, part) => append(path, part.text), branch.prefix)));
}

function matchesBranch(path: string, branch: Branch): boolean {
  const firstGlob = branch.tail.findIndex((part) => part.glob);
  if (firstGlob === -1) return path === literalBranch(branch);
  const prefix = literalBranch({ prefix: branch.prefix, tail: branch.tail.slice(0, firstGlob) });
  const suffix = prefix.endsWith("/") ? prefix : `${prefix}/`;
  const glob = branch.tail.slice(firstGlob).map(({ text }) => text).join("/");
  return (path === prefix && posix.matchesGlob("", glob)) ||
    (path.startsWith(suffix) && posix.matchesGlob(path.slice(suffix.length), glob));
}

export function pathGlobMatcher(cwd: string, path: string) {
  if (!path || path.includes("\0")) throw new Error("Invalid permission path");
  const fs = traversal();
  const subjects = trace(cwd, path, false, fs).map(literalBranch);
  const absolute = nativePath(resolve(cwd, path));
  const cache = new Map<string, { direct: boolean; linked: boolean }>();
  return (glob: string, ruleCwd = cwd) => {
    const key = JSON.stringify([ruleCwd, glob]);
    const cached = cache.get(key);
    if (cached) return cached;
    const links = trace(ruleCwd, glob, true, fs);
    const [root, parts] = splitPath(isAbsolute(glob) ? glob : ruleCwd);
    const original: Branch = isAbsolute(glob)
      ? { prefix: root, tail: parts.map((text) => ({ text, glob: magic.test(text) })) }
      : { prefix: nativePath(ruleCwd), tail: glob.split("/").filter(Boolean).map((text) => ({ text, glob: magic.test(text) })) };
    const direct = ((ruleCwd === cwd || isAbsolute(glob)) && (glob === path || posix.matchesGlob(path, glob))) || matchesBranch(absolute, original);
    const linked = subjects.some((subject) => matchesBranch(subject, original)) ||
      links.some((branch) => [absolute, ...subjects].some((subject) => matchesBranch(subject, branch)));
    const result = { direct, linked };
    cache.set(key, result);
    return result;
  };
}

export function linkedPaths(cwd: string, path: string): string[] {
  return trace(cwd, path, false, traversal()).map(literalBranch);
}
