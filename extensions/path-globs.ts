import { lstatSync, readdirSync, readlinkSync, realpathSync } from "node:fs";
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
type ToolTraversal = { root: string; workspace: string; invalid: boolean; rulePrefix?: boolean };

function contains(root: string, path: string): boolean {
  return path === root || path.startsWith(append(root, ""));
}

function canonicalizeWorkspacePrefix(path: string, { root, workspace }: ToolTraversal): string {
  return contains(workspace, path) ? root + path.slice(workspace.length) : path;
}

function canonicalWorkspace(cwd: string): string {
  // A config may be checked before its workspace or a missing leaf exists.
  for (let parent = cwd; ; parent = dirname(parent)) {
    try { return nativePath(realpathSync.native(parent)) + nativePath(cwd.slice(parent.length)); }
    catch (error) {
      if (typeof error !== "object" || error === null || !("code" in error) || error.code !== "ENOENT" || dirname(parent) === parent) throw error;
    }
  }
}

function trace(cwd: string, path: string, pattern: boolean, fs: ReturnType<typeof traversal>, tool?: ToolTraversal): Branch[] {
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
    if (activeLinks.has(link)) {
      if (!pattern && !tool?.rulePrefix) throw new Error("Unresolved permission path link chain");
      return;
    }
    activeLinks.add(link);
    try {
      const rawTarget = fs.target(link);
      const [targetRoot, targetParts] = splitPath(tool && isAbsolute(rawTarget)
        ? canonicalizeWorkspacePrefix(nativePath(rawTarget), tool) : rawTarget);
      let base = targetRoot || nativePath(dirname(link));
      const spelling = targetParts.reduce(append, base);
      if (!tool || contains(tool.root, nativePath(resolve(spelling)))) via.push({ prefix: spelling, tail });
      for (const [index, part] of targetParts.entries()) {
        if (part === ".") continue;
        if (part === "..") {
          base = nativePath(dirname(base));
          if (tool && !contains(tool.root, base) && !contains(base, tool.root)) return;
          continue;
        }
        const next = append(base, part);
        if (tool && !contains(tool.root, next) && !contains(next, tool.root)) return;
        const info = fs.stat(next);
        if (info?.isSymbolicLink()) {
          const remaining = targetParts.slice(index + 1).map((text) => ({ text, glob: false }));
          const target = follow(next, remaining.concat(tail), via);
          if (target === undefined) return;
          base = target;
        } else {
          base = next;
          if (!info || !info.isDirectory() && index + 1 < targetParts.length) {
            if (tool) return;
            return targetParts.slice(index + 1).reduce(append, base);
          }
        }
      }
      return !tool || contains(tool.root, base) ? base : undefined;
    } finally {
      activeLinks.delete(link);
    }
  }

  function walk(base: string, index: number, linked: boolean): void {
    if (tool && linked && !contains(tool.root, base)) {
      if (!pattern) tool.invalid = true;
      return;
    }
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
    if (tool && !contains(tool.root, base) && !contains(base, tool.root)) return;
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
    if (tool && pattern && !contains(tool.root, path) && !contains(path, tool.root)) return;
    const info = fs.stat(path);
    if (info?.isSymbolicLink()) {
      const via: Branch[] = [];
      const target = !tool || contains(tool.root, path) ? follow(path, parts.slice(next), via) : undefined;
      if (target === undefined) {
        if (tool && !pattern) tool.invalid = true;
        return;
      }
      for (const branch of via) branches.push(branch);
      descend(target, next, true);
    } else if (info?.isDirectory()) {
      walk(path, next, linked);
    } else if (tool && info && linked && next < parts.length) {
      if (!pattern) tool.invalid = true;
    } else if (linked && (next === parts.length || !info)) {
      const branch = { prefix: path, tail: parts.slice(next) };
      if (!tool || contains(tool.root, literalBranch(branch))) branches.push(branch);
      else if (!pattern) tool.invalid = true;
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

export function pathGlobMatcher(cwd: string, path: string, { literalSubtrees = false } = {}) {
  if (!path || path.includes("\0")) throw new Error("Invalid permission path");
  const fs = traversal();
  const workspace = nativePath(resolve(cwd));
  const root = canonicalWorkspace(resolve(cwd));
  const tool = { root, workspace, invalid: false };
  const canonicalize = (absolute: string) => canonicalizeWorkspacePrefix(absolute, tool);
  const absolute = rulesPath(cwd, path);
  // Ignore directory aliases in the workspace prefix, but not in its contents.
  const subject = canonicalize(absolute);
  const normalized = nativePath(resolve(subject));
  const subjects = trace(root, subject, false, fs, tool).map(literalBranch);
  // Native tools can normalize dot segments before lookup. Neither spelling
  // may smuggle an escaping link into an otherwise lexical match.
  if (normalized !== subject && !tool.invalid) subjects.push(...trace(root, normalized, false, fs, tool).map(literalBranch));
  if (tool.invalid) return { valid: false } as const;
  const cache = new Map<string, { direct: boolean; linked: boolean }>();
  function match(glob: string, ruleCwd = cwd) {
    const key = JSON.stringify([ruleCwd, glob]);
    const cached = cache.get(key);
    if (cached) return cached;
    const base = canonicalize(nativePath(ruleCwd));
    const pattern = isAbsolute(glob) ? canonicalize(nativePath(glob)) : glob;
    const [prefix, parts] = splitPath(isAbsolute(pattern) ? pattern : base);
    const original: Branch = isAbsolute(pattern)
      ? { prefix, tail: parts.map((text) => ({ text, glob: magic.test(text) })) }
      : { prefix: base, tail: pattern.split("/").filter(Boolean).map((text) => ({ text, glob: magic.test(text) })) };
    const firstGlob = original.tail.findIndex(({ glob }) => glob);
    const fixed = firstGlob === -1 ? original.tail : original.tail.slice(0, firstGlob);
    if (fixed.some(({ text }) => text === "..")) {
      const rulePrefix = { ...tool, rulePrefix: true };
      trace(base, fixed.reduce((path, { text }) => append(path, text), original.prefix), false, fs, rulePrefix);
      if (rulePrefix.invalid) {
        const noMatch = { direct: false, linked: false };
        cache.set(key, noMatch);
        return noMatch;
      }
    }
    // Shipped literal subtrees include hidden paths, unlike ordinary globs.
    if (literalSubtrees && firstGlob === original.tail.length - 1 && original.tail[firstGlob]?.text === "**") {
      const subtree = literalBranch({ prefix: original.prefix, tail: fixed });
      const result = { direct: contains(subtree, normalized), linked: false };
      cache.set(key, result);
      return result;
    }
    const direct = ((ruleCwd === cwd || isAbsolute(glob)) && (glob === path || posix.matchesGlob(path, glob))) || matchesBranch(normalized, original);
    // A direct match is never ranked as an alias. Do not traverse a whole
    // rule subtree to look for aliases when the requested path already fits.
    const inProject = [normalized, ...subjects].filter((path) => contains(root, path));
    const linked = !direct && inProject.length > 0 && (subjects.some((path) => contains(root, path) && matchesBranch(path, original)) ||
      trace(base, pattern, true, fs, tool).some((branch) => inProject.some((path) => matchesBranch(path, branch))));
    const result = { direct, linked };
    cache.set(key, result);
    return result;
  }
  return { valid: true, match } as const;
}

export function linkedPaths(cwd: string, path: string): string[] {
  return trace(cwd, path, false, traversal()).map(literalBranch);
}
