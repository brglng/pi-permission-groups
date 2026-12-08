import { lstatSync, readdirSync, readlinkSync } from "node:fs";
import { dirname, isAbsolute, parse, posix, resolve, sep } from "node:path";

const magic = /[*?\[\]{}()]/;
const maxSteps = 25_000;
const maxLinks = 40;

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

type Part = { text: string; glob: boolean };
type Branch = { prefix: string; tail: Part[] };

function trace(cwd: string, path: string, pattern: boolean, step: () => void): Branch[] {
  const absolute = rulesPath(cwd, path);
  const [root, segments] = splitPath(absolute);
  const branches: Branch[] = [];
  const parts = segments.map((text) => ({ text, glob: pattern && magic.test(text) }));
  const cwdParts = isAbsolute(path) ? 0 : splitPath(cwd)[1].length;
  for (const part of parts.slice(0, cwdParts)) part.glob = false;

  function walk(base: string, index: number, rest: Part[], links: ReadonlySet<string>): void {
    step();
    if (index === rest.length) {
      if (links.size) branches.push({ prefix: base, tail: [] });
      return;
    }
    const part = rest[index];
    const text = part.text;
    if (!part.glob) {
      if (text === "." || text === "..") {
        walk(text === "." ? base : nativePath(dirname(base)), index + 1, rest, links);
        return;
      }
      descend(append(base, text), index + 1, rest, links);
      return;
    }

    if (text === "**") walk(base, index + 1, rest, links);
    if (!stat(base)?.isDirectory()) return;
    const last = index === rest.length - 1;
    for (const entry of readdirSync(base, { withFileTypes: true })) {
      step();
      if (!posix.matchesGlob(entry.name, text === "**" ? "*" : text)) continue;
      if (entry.isSymbolicLink() || (!last || text === "**") && entry.isDirectory()) {
        descend(append(base, entry.name), text === "**" ? index : index + 1, rest, links);
      }
    }
  }

  function descend(path: string, next: number, rest: Part[], links: ReadonlySet<string>): void {
    const info = stat(path);
    if (info?.isSymbolicLink()) {
      const state = JSON.stringify([path, rest.slice(next)]);
      if (links.has(state) || links.size >= maxLinks) throw new Error("Unresolved permission path link chain");
      const target = readlinkSync(path);
      const [targetRoot, targetParts] = splitPath(target);
      const base = targetRoot || nativePath(dirname(path));
      const remaining = rest.slice(next);
      const targetPath = targetParts.reduce(append, base);
      branches.push({ prefix: targetPath, tail: remaining });
      const redirected = targetParts.map((text) => ({ text, glob: false }));
      walk(base, 0, redirected.concat(remaining), new Set([...links, state]));
    } else if (info?.isDirectory()) {
      walk(path, next, rest, links);
    } else if (links.size && (next === rest.length || !info)) {
      branches.push({ prefix: path, tail: rest.slice(next) });
    }
  }

  walk(root, 0, parts, new Set());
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
  let steps = 0;
  function step() {
    if (++steps > maxSteps) throw new Error("Permission path traversal limit exceeded");
  }
  const subjects = trace(cwd, path, false, step).map(literalBranch);
  const absolute = nativePath(resolve(cwd, path));
  const cache = new Map<string, { direct: boolean; linked: boolean }>();
  return (glob: string) => {
    const cached = cache.get(glob);
    if (cached) return cached;
    const links = trace(cwd, glob, true, step);
    const [root, parts] = splitPath(isAbsolute(glob) ? glob : cwd);
    const original: Branch = isAbsolute(glob)
      ? { prefix: root, tail: parts.map((text) => ({ text, glob: magic.test(text) })) }
      : { prefix: nativePath(cwd), tail: glob.split("/").filter(Boolean).map((text) => ({ text, glob: magic.test(text) })) };
    const direct = glob === path || posix.matchesGlob(path, glob) || matchesBranch(absolute, original);
    const linked = subjects.some((subject) => matchesBranch(subject, original)) ||
      links.some((branch) => [absolute, ...subjects].some((subject) => matchesBranch(subject, branch)));
    const result = { direct, linked };
    cache.set(glob, result);
    return result;
  };
}

export function linkedPaths(cwd: string, path: string): string[] {
  let steps = 0;
  return trace(cwd, path, false, () => {
    if (++steps > maxSteps) throw new Error("Permission path traversal limit exceeded");
  }).map(literalBranch);
}
