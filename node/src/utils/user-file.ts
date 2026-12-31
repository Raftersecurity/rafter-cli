/**
 * Every change to a file that is not rafter's alone. Twin of python/rafter_cli/utils/user_file.py.
 *
 * A copy of what was there goes to ~/.rafter/backups first, and the new content
 * is renamed into place, so the file holds the old bytes or the new ones.
 */
import { createHash, randomBytes } from "crypto";
import fs from "fs";
import os from "os";
import path from "path";

const KEEP = 10;
/** The names rafter gives its copies; nothing else in the directory is deleted. */
const COPY_NAME = /^\d{8}T\d{6}\.\d{6}Z-[0-9a-f]{6}$/;
let quiet = false;

/** The file was not changed; the message names it and says why. */
export class LeftAlone extends Error {
  constructor(message: string, public code?: string) {
    super(message);
    this.name = "LeftAlone";
  }
}

export function setQuiet(value: boolean): void {
  quiet = value;
}

/** To stderr: a hook's stdout is read by the agent. */
export function note(line: string): void {
  if (!quiet) console.error(line);
}

export function backupsRoot(): string {
  return path.join(os.homedir(), ".rafter", "backups");
}

/** Where the copies of the file at `original` (a resolved path) are. */
export function copiesDir(original: string): string {
  const flat = original.replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^_+|_+$/g, "").slice(-120);
  const digest = createHash("sha256").update(original).digest("hex").slice(0, 12);
  return path.join(backupsRoot(), `${flat}-${digest}`);
}

/** Like Python's realpath: links are followed as far as the path exists. */
function resolveLinks(file: string, depth = 0): string {
  const absolute = path.resolve(file);
  try {
    return fs.realpathSync(absolute);
  } catch {
    const parent = path.dirname(absolute);
    if (parent === absolute || depth > 40) return absolute;
    const here = path.join(resolveLinks(parent, depth + 1), path.basename(absolute));
    let link: string;
    try {
      link = fs.readlinkSync(here);
    } catch {
      return here;
    }
    return resolveLinks(path.resolve(path.dirname(here), link), depth + 1);
  }
}

const asRoot = () => process.geteuid?.() === 0;

/**
 * Under sudo, what rafter keeps in the home directory stays its owner's, so
 * that a later run without sudo can still keep copies.
 */
function giveToHomeOwner(file: string): void {
  if (!asRoot()) return;
  const owner = fs.statSync(os.homedir());
  fs.lchownSync(file, owner.uid, owner.gid);
}

function privateDir(dir: string): void {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (fs.lstatSync(dir).isSymbolicLink()) throw new Error(`${dir} is a symbolic link`);
  fs.chmodSync(dir, 0o700);
  giveToHomeOwner(dir);
}

let lastStamp = 0;

/** The time in microseconds, later for each call: the names sort by age. */
function timestamp(): string {
  lastStamp = Math.max(Date.now() * 1000, lastStamp + 1);
  const seconds = new Date(Math.floor(lastStamp / 1000)).toISOString().slice(0, 19).replace(/[-:]/g, "");
  return `${seconds}.${String(lastStamp % 1_000_000).padStart(6, "0")}Z`;
}

/** Copy `content`, as it is at `file`. */
export function keepCopy(file: string, content: Buffer): string {
  try {
    return copyToBackups(file, content);
  } catch (e) {
    throw new LeftAlone(`Left ${file} unchanged: no copy of it could be kept in ${backupsRoot()} (${why(e)}).`);
  }
}

function copyToBackups(file: string, content: Buffer): string {
  const original = resolveLinks(file);
  const dir = copiesDir(original);
  privateDir(path.dirname(backupsRoot()));
  privateDir(backupsRoot());
  privateDir(dir);
  const index = path.join(dir, "original-path");
  if (!fs.existsSync(index) || !fs.lstatSync(index).isSymbolicLink()) {
    fs.writeFileSync(index, `${original}\n`, { mode: 0o600 });
    fs.chmodSync(index, 0o600);
    giveToHomeOwner(index);
  }
  const copy = path.join(dir, `${timestamp()}-${randomBytes(3).toString("hex")}`);
  try {
    fs.writeFileSync(copy, content, { flag: "wx", mode: 0o600 });
    giveToHomeOwner(copy);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EEXIST") fs.rmSync(copy, { force: true });
    throw e;
  }
  // The copy just made stays even when a clock set back makes it look the oldest.
  const others = fs
    .readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && COPY_NAME.test(entry.name) && entry.name !== path.basename(copy))
    .map((entry) => entry.name)
    .sort();
  for (const old of others.slice(0, -(KEEP - 1))) {
    fs.rmSync(path.join(dir, old), { force: true });
  }
  return copy;
}

/**
 * The project a link at `file` must not lead out of: a repository can hold a
 * link that aims a write at ~/.bashrc. Links under the home directory that are
 * in no project are the user's own and are followed.
 */
function boundaryOf(file: string): string | null {
  const home = resolveLinks(os.homedir());
  for (let dir = path.dirname(file); dir !== path.dirname(dir); dir = path.dirname(dir)) {
    if (fs.existsSync(path.join(dir, ".git"))) return resolveLinks(dir) === home ? null : dir;
  }
  const cwd = process.cwd();
  return resolveLinks(cwd) !== home && file.startsWith(cwd + path.sep) ? cwd : null;
}

/** The file to write: what a link at `file` leads to, so the link stays. */
function targetOf(file: string): string {
  const lexical = path.resolve(file);
  const real = resolveLinks(lexical);
  if (real !== lexical) {
    const boundary = boundaryOf(lexical);
    const inside = boundary === null ? "" : path.relative(resolveLinks(boundary), real);
    if (boundary !== null && (inside === ".." || inside.startsWith(`..${path.sep}`) || path.isAbsolute(inside))) {
      throw new LeftAlone(`Left ${file} unchanged: it is a link to ${real}, outside ${boundary}.`);
    }
  }
  return real;
}

const why = (e: unknown) => (e as NodeJS.ErrnoException).code ?? (e as Error).message;

function readOld(file: string, target: string): Buffer | null {
  try {
    return fs.readFileSync(target);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw new LeftAlone(`Left ${file} unchanged: it cannot be read (${why(e)}).`);
  }
}

/**
 * Put `content` at `file`. False when it already holds it.
 *
 * `copy: false` is for content rafter wrote itself. A new file gets the usual
 * mode and an existing one keeps its own, unless `mode` says otherwise; the mode
 * is set before any content is written.
 */
export function writeUserFile(file: string, content: string | Buffer, opts: { copy?: boolean; mode?: number } = {}): boolean {
  const data = typeof content === "string" ? Buffer.from(content, "utf-8") : content;
  const target = targetOf(file);
  const old = readOld(file, target);
  if (old !== null && old.equals(data)) {
    if (opts.mode !== undefined && (fs.statSync(target).mode & 0o7777) !== opts.mode) fs.chmodSync(target, opts.mode);
    return false;
  }
  let mode = opts.mode;
  const before = old === null ? null : fs.statSync(target);
  if (before) {
    if (!(before.mode & 0o222)) throw new LeftAlone(`Left ${file} unchanged: it is read-only.`, "EACCES");
    mode ??= before.mode & 0o7777;
  }
  const saved = old !== null && opts.copy !== false ? keepCopy(file, old) : null;
  const tmp = path.join(path.dirname(target), `.${path.basename(target)}.${randomBytes(6).toString("hex")}.tmp`);
  try {
    fs.mkdirSync(path.dirname(target), { recursive: true });
    const fd = fs.openSync(tmp, "wx");
    try {
      if (before && asRoot()) fs.fchownSync(fd, before.uid, before.gid);
      if (mode !== undefined) fs.fchmodSync(fd, mode);
      fs.writeFileSync(fd, data);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, target);
  } catch (e) {
    throw new LeftAlone(`Left ${file} unchanged: it could not be written (${why(e)}).`, why(e));
  } finally {
    fs.rmSync(tmp, { force: true });
  }
  if (saved) note(`Changed ${file}; the previous copy is ${saved}`);
  return true;
}

/** Delete `file`. A link is removed, not what it leads to. */
export function removeUserFile(file: string, opts: { copy?: boolean } = {}): void {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(file);
  } catch {
    return;
  }
  const isFile = stat.isFile() || (stat.isSymbolicLink() && fs.existsSync(file));
  if (isFile && !(fs.statSync(file).mode & 0o222)) throw new LeftAlone(`Left ${file} in place: it is read-only.`, "EACCES");
  let saved: string | null = null;
  if (opts.copy !== false && isFile) {
    saved = keepCopy(file, readOld(file, targetOf(file)) ?? Buffer.alloc(0));
  }
  try {
    fs.unlinkSync(file);
  } catch (e) {
    throw new LeftAlone(`Left ${file} in place: it could not be removed (${why(e)}).`);
  }
  if (saved) note(`Removed ${file}; the previous copy is ${saved}`);
}
