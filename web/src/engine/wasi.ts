/**
 * The WASI preview1 host the engine runs on, in the browser's worker and in Bun alike.
 *
 * dcg's evaluator is written against a real operating system: it reads the clock, the environment, its working
 * directory and HOME, and some rules look at the file system (is this redirect target a new file under HOME? does
 * this path exist?). `dcg scan` walks a directory. So beyond the clock, randomness and stdout this host serves a
 * small read-only file system held in memory, with the directories the recorded verdicts were made in: an empty
 * HOME, an empty working directory, and the repository a scan reads. Anything that would write gets EROFS, which
 * the evaluator treats as it would a read-only disk.
 *
 * Calls the engine never makes in practice answer ENOSYS rather than being left out, so that the module always
 * instantiates; `unsupported` counts them so a test can notice one being reached.
 */

/** A file or directory in the in-memory tree. */
export type Node = { kind: "dir"; entries: Map<string, Node> } | { kind: "file"; data: Uint8Array };

const enum Errno {
  Success = 0,
  Badf = 8,
  Exist = 20,
  Inval = 28,
  Isdir = 31,
  Noent = 44,
  Nosys = 52,
  Notdir = 54,
  Rofs = 69,
  Spipe = 70,
}

const enum FileType {
  CharacterDevice = 2,
  Directory = 3,
  RegularFile = 4,
}

const OFLAGS_CREAT = 1;
const OFLAGS_DIRECTORY = 2;
const OFLAGS_EXCL = 4;
const OFLAGS_TRUNC = 8;
/** The fd_write right, which wasi-libc asks for exactly when a file is opened for writing. */
const RIGHT_FD_WRITE = 1n << 6n;
const ALL_RIGHTS = 0xffff_ffff_ffff_ffffn;
const PREOPEN_FD = 3;

/** Thrown by proc_exit; the engine never exits on its own, so seeing it means something went badly wrong. */
export class ProcExit extends Error {
  constructor(readonly code: number) {
    super(`The engine exited with status ${code}`);
  }
}

interface Open {
  node: Node;
  /** Byte offset in a file, or the next entry index in a directory listing. */
  pos: number;
}

export function dir(entries: Record<string, Node> = {}): Node {
  return { kind: "dir", entries: new Map(Object.entries(entries)) };
}

export class Wasi {
  /** The engine's memory, set once the instance exists. */
  memory?: WebAssembly.Memory;
  /** How often the engine called something this host does not implement, by name. */
  readonly unsupported = new Map<string, number>();
  /** How often the engine tried to write to the file system. */
  writes = 0;
  private readonly fds = new Map<number, Open>();
  private nextFd = PREOPEN_FD + 1;
  private readonly env: Uint8Array[];
  private readonly out = { 1: "", 2: "" } as Record<1 | 2, string>;
  private readonly decoder = new TextDecoder();
  private readonly encoder = new TextEncoder();

  constructor(
    readonly root: Node,
    env: Record<string, string>,
    /** Receives each complete line the engine prints; stderr carries its panic messages. */
    private readonly print: (stream: "stdout" | "stderr", line: string) => void = () => {},
  ) {
    this.env = Object.entries(env).map(([k, v]) => this.encoder.encode(`${k}=${v}\0`));
    this.fds.set(PREOPEN_FD, { node: root, pos: 0 });
  }

  /** The import object for `wasi_snapshot_preview1`, with ENOSYS for any function the module imports but this host lacks. */
  imports(module: WebAssembly.Module): WebAssembly.ModuleImports {
    const own: Record<string, Function> = {};
    for (const name of Object.getOwnPropertyNames(Wasi.prototype)) {
      const fn = (this as unknown as Record<string, unknown>)[name];
      if (/^[a-z]+_[a-z_]+$/.test(name) && typeof fn === "function") own[name] = fn.bind(this);
    }
    for (const imp of WebAssembly.Module.imports(module)) {
      if (imp.module !== "wasi_snapshot_preview1" || imp.kind !== "function" || own[imp.name]) continue;
      own[imp.name] = () => {
        this.unsupported.set(imp.name, (this.unsupported.get(imp.name) ?? 0) + 1);
        return Errno.Nosys;
      };
    }
    return own as WebAssembly.ModuleImports;
  }

  /** Text the engine printed without a final newline yet, as a panic message usually is when it aborts. */
  takeUnfinished(stream: 1 | 2) {
    const rest = this.out[stream];
    this.out[stream] = "";
    return rest;
  }

  /* ---------- Memory helpers ---------- */

  private view() {
    return new DataView(this.memory!.buffer);
  }
  private bytes(ptr: number, len: number) {
    return new Uint8Array(this.memory!.buffer, ptr, len);
  }
  private string(ptr: number, len: number) {
    return this.decoder.decode(this.bytes(ptr, len));
  }

  /* ---------- Path resolution ---------- */

  /** The node at `path` relative to the directory open as `fd`. Paths never climb above the root. */
  private lookup(fd: number, path: string): { node?: Node; parent?: Node; name: string; errno: Errno } {
    const base = this.fds.get(fd);
    if (!base) return { errno: Errno.Badf, name: "" };
    if (base.node.kind !== "dir") return { errno: Errno.Notdir, name: "" };
    // wasi-libc resolves every absolute path against the "/" preopen, so the path arriving here is relative to
    // `fd`; the stack of directories walked keeps ".." correct.
    const stack: Node[] = [path.startsWith("/") ? this.root : base.node];
    const parts = path.split("/").filter((p) => p !== "" && p !== ".");
    let name = "";
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i]!;
      const here = stack[stack.length - 1]!;
      if (here.kind !== "dir") return { errno: Errno.Notdir, name: part };
      if (part === "..") {
        if (stack.length > 1) stack.pop();
        continue;
      }
      name = part;
      const next = here.entries.get(part);
      if (!next) return { errno: Errno.Noent, parent: i === parts.length - 1 ? here : undefined, name: part };
      stack.push(next);
    }
    return { node: stack[stack.length - 1], parent: stack[stack.length - 2], name, errno: Errno.Success };
  }

  private writeFilestat(ptr: number, node: Node) {
    const v = this.view();
    for (let i = 0; i < 64; i += 8) v.setBigUint64(ptr + i, 0n, true);
    v.setBigUint64(ptr + 8, BigInt(inode(node)), true);
    v.setUint8(ptr + 16, node.kind === "dir" ? FileType.Directory : FileType.RegularFile);
    v.setBigUint64(ptr + 24, 1n, true);
    v.setBigUint64(ptr + 32, BigInt(node.kind === "file" ? node.data.length : 0), true);
  }

  /* ---------- Arguments, environment, clocks, randomness ---------- */

  args_sizes_get(argc: number, bufSize: number) {
    const v = this.view();
    v.setUint32(argc, 0, true);
    v.setUint32(bufSize, 0, true);
    return Errno.Success;
  }
  args_get() {
    return Errno.Success;
  }
  environ_sizes_get(count: number, bufSize: number) {
    const v = this.view();
    v.setUint32(count, this.env.length, true);
    v.setUint32(bufSize, this.env.reduce((n, e) => n + e.length, 0), true);
    return Errno.Success;
  }
  environ_get(environ: number, buf: number) {
    const v = this.view();
    let at = buf;
    this.env.forEach((e, i) => {
      v.setUint32(environ + i * 4, at, true);
      this.bytes(at, e.length).set(e);
      at += e.length;
    });
    return Errno.Success;
  }
  clock_res_get(_id: number, res: number) {
    this.view().setBigUint64(res, 1000n, true);
    return Errno.Success;
  }
  clock_time_get(id: number, _precision: bigint, time: number) {
    // Realtime is wall-clock nanoseconds; every other clock is monotonic, which performance.now() is.
    this.view().setBigUint64(time, BigInt(Math.round(now(id) * 1e6)), true);
    return Errno.Success;
  }
  random_get(buf: number, len: number) {
    // getRandomValues fills at most 64 KiB per call.
    for (let at = 0; at < len; at += 65536) crypto.getRandomValues(this.bytes(buf + at, Math.min(65536, len - at)));
    return Errno.Success;
  }
  sched_yield() {
    return Errno.Success;
  }
  proc_exit(code: number): never {
    throw new ProcExit(code);
  }
  poll_oneoff(inPtr: number, outPtr: number, n: number, nevents: number) {
    // Only clock subscriptions (std::thread::sleep) are expected. A worker has nothing else to run meanwhile, so
    // waiting in place is what a sleep means here.
    const v = this.view();
    let wait = 0;
    for (let i = 0; i < n; i++) {
      const sub = inPtr + i * 48;
      if (v.getUint8(sub + 8) !== 0) return Errno.Nosys;
      const timeout = Number(v.getBigUint64(sub + 24, true)) / 1e6;
      const absolute = (v.getUint16(sub + 40, true) & 1) === 1;
      wait = Math.max(wait, absolute ? timeout - now(v.getUint32(sub + 16, true)) : timeout);
    }
    const until = performance.now() + Math.min(wait, 1000);
    while (performance.now() < until) {
      /* sleep */
    }
    for (let i = 0; i < n; i++) {
      const ev = outPtr + i * 32;
      for (let b = 0; b < 32; b += 8) v.setBigUint64(ev + b, 0n, true);
      v.setBigUint64(ev, v.getBigUint64(inPtr + i * 48, true), true);
    }
    v.setUint32(nevents, n, true);
    return Errno.Success;
  }

  /* ---------- File descriptors ---------- */

  fd_prestat_get(fd: number, ptr: number) {
    if (fd !== PREOPEN_FD) return Errno.Badf;
    const v = this.view();
    v.setUint8(ptr, 0);
    v.setUint32(ptr + 4, 1, true);
    return Errno.Success;
  }
  fd_prestat_dir_name(fd: number, ptr: number, len: number) {
    if (fd !== PREOPEN_FD) return Errno.Badf;
    if (len >= 1) this.bytes(ptr, 1)[0] = 0x2f;
    return Errno.Success;
  }
  fd_fdstat_get(fd: number, ptr: number) {
    const v = this.view();
    const open = this.fds.get(fd);
    let type: number;
    if (fd <= 2) type = FileType.CharacterDevice;
    else if (!open) return Errno.Badf;
    else type = open.node.kind === "dir" ? FileType.Directory : FileType.RegularFile;
    v.setUint8(ptr, type);
    v.setUint16(ptr + 2, 0, true);
    v.setBigUint64(ptr + 8, ALL_RIGHTS, true);
    v.setBigUint64(ptr + 16, ALL_RIGHTS, true);
    return Errno.Success;
  }
  fd_fdstat_set_flags(fd: number) {
    return fd <= 2 || this.fds.has(fd) ? Errno.Success : Errno.Badf;
  }
  fd_filestat_get(fd: number, ptr: number) {
    const open = this.fds.get(fd);
    if (!open) {
      if (fd > 2) return Errno.Badf;
      const v = this.view();
      for (let i = 0; i < 64; i += 8) v.setBigUint64(ptr + i, 0n, true);
      v.setUint8(ptr + 16, FileType.CharacterDevice);
      return Errno.Success;
    }
    this.writeFilestat(ptr, open.node);
    return Errno.Success;
  }
  fd_close(fd: number) {
    if (fd <= 2) return Errno.Success;
    if (fd === PREOPEN_FD || !this.fds.delete(fd)) return Errno.Badf;
    return Errno.Success;
  }
  fd_write(fd: number, iovs: number, count: number, written: number) {
    if (fd !== 1 && fd !== 2) {
      this.writes++;
      return this.fds.has(fd) ? Errno.Rofs : Errno.Badf;
    }
    const v = this.view();
    let total = 0;
    let text = "";
    for (let i = 0; i < count; i++) {
      const ptr = v.getUint32(iovs + i * 8, true);
      const len = v.getUint32(iovs + i * 8 + 4, true);
      text += this.decoder.decode(this.bytes(ptr, len), { stream: true });
      total += len;
    }
    const lines = (this.out[fd] + text).split("\n");
    this.out[fd] = lines.pop()!;
    for (const line of lines) this.print(fd === 1 ? "stdout" : "stderr", line);
    v.setUint32(written, total, true);
    return Errno.Success;
  }
  private readInto(data: Uint8Array, from: number, iovs: number, count: number) {
    const v = this.view();
    let at = from;
    for (let i = 0; i < count && at < data.length; i++) {
      const ptr = v.getUint32(iovs + i * 8, true);
      const len = v.getUint32(iovs + i * 8 + 4, true);
      const chunk = data.subarray(at, Math.min(data.length, at + len));
      this.bytes(ptr, chunk.length).set(chunk);
      at += chunk.length;
    }
    return at - from;
  }
  fd_read(fd: number, iovs: number, count: number, nread: number) {
    const open = this.fds.get(fd);
    if (fd === 0) {
      this.view().setUint32(nread, 0, true);
      return Errno.Success;
    }
    if (!open) return Errno.Badf;
    if (open.node.kind !== "file") return Errno.Isdir;
    const n = this.readInto(open.node.data, open.pos, iovs, count);
    open.pos += n;
    this.view().setUint32(nread, n, true);
    return Errno.Success;
  }
  fd_pread(fd: number, iovs: number, count: number, offset: bigint, nread: number) {
    const open = this.fds.get(fd);
    if (!open) return Errno.Badf;
    if (open.node.kind !== "file") return Errno.Isdir;
    this.view().setUint32(nread, this.readInto(open.node.data, Number(offset), iovs, count), true);
    return Errno.Success;
  }
  fd_seek(fd: number, offset: bigint, whence: number, result: number) {
    const open = this.fds.get(fd);
    if (fd <= 2) return Errno.Spipe;
    if (!open) return Errno.Badf;
    if (open.node.kind !== "file") return Errno.Isdir;
    const base = whence === 0 ? 0 : whence === 1 ? open.pos : open.node.data.length;
    const next = base + Number(offset);
    if (next < 0) return Errno.Inval;
    open.pos = next;
    this.view().setBigUint64(result, BigInt(next), true);
    return Errno.Success;
  }
  fd_tell(fd: number, result: number) {
    const open = this.fds.get(fd);
    if (!open) return fd <= 2 ? Errno.Spipe : Errno.Badf;
    this.view().setBigUint64(result, BigInt(open.pos), true);
    return Errno.Success;
  }
  fd_readdir(fd: number, buf: number, len: number, cookie: bigint, used: number) {
    const open = this.fds.get(fd);
    if (!open) return Errno.Badf;
    if (open.node.kind !== "dir") return Errno.Notdir;
    const names = [".", "..", ...[...open.node.entries.keys()].sort()];
    const v = this.view();
    let at = 0;
    for (let i = Number(cookie); i < names.length && at < len; i++) {
      const name = this.encoder.encode(names[i]!);
      const node = i < 2 ? open.node : open.node.entries.get(names[i]!)!;
      // A 24-byte header, then the name. Whatever does not fit is cut off; the reader sees a full buffer, asks
      // again with this entry's cookie, and gets it whole in a larger buffer.
      const entry = new Uint8Array(24 + name.length);
      const ev = new DataView(entry.buffer);
      ev.setBigUint64(0, BigInt(i + 1), true);
      ev.setBigUint64(8, BigInt(inode(node)), true);
      ev.setUint32(16, name.length, true);
      ev.setUint8(20, node.kind === "dir" ? FileType.Directory : FileType.RegularFile);
      entry.set(name, 24);
      const n = Math.min(entry.length, len - at);
      this.bytes(buf + at, n).set(entry.subarray(0, n));
      at += n;
    }
    v.setUint32(used, at, true);
    return Errno.Success;
  }

  /* ---------- Paths ---------- */

  path_open(
    fd: number,
    _dirflags: number,
    pathPtr: number,
    pathLen: number,
    oflags: number,
    rightsBase: bigint,
    _rightsInheriting: bigint,
    _fdflags: number,
    opened: number,
  ) {
    const found = this.lookup(fd, this.string(pathPtr, pathLen));
    const wantsWrite = (oflags & (OFLAGS_CREAT | OFLAGS_TRUNC)) !== 0 || (rightsBase & RIGHT_FD_WRITE) !== 0n;
    if (!found.node) {
      if (found.errno === Errno.Noent && oflags & OFLAGS_CREAT && found.parent) {
        this.writes++;
        return Errno.Rofs;
      }
      return found.errno;
    }
    if (oflags & OFLAGS_EXCL && oflags & OFLAGS_CREAT) return Errno.Exist;
    if (oflags & OFLAGS_DIRECTORY && found.node.kind !== "dir") return Errno.Notdir;
    if (wantsWrite) {
      this.writes++;
      return found.node.kind === "dir" ? Errno.Isdir : Errno.Rofs;
    }
    const n = this.nextFd++;
    this.fds.set(n, { node: found.node, pos: 0 });
    this.view().setUint32(opened, n, true);
    return Errno.Success;
  }
  path_filestat_get(fd: number, _flags: number, pathPtr: number, pathLen: number, ptr: number) {
    const found = this.lookup(fd, this.string(pathPtr, pathLen));
    if (!found.node) return found.errno;
    this.writeFilestat(ptr, found.node);
    return Errno.Success;
  }
  path_readlink(fd: number, pathPtr: number, pathLen: number) {
    // Nothing here is a symbolic link.
    const found = this.lookup(fd, this.string(pathPtr, pathLen));
    return found.node ? Errno.Inval : found.errno;
  }
  private refuseWrite() {
    this.writes++;
    return Errno.Rofs;
  }
  path_create_directory() {
    return this.refuseWrite();
  }
  path_remove_directory() {
    return this.refuseWrite();
  }
  path_unlink_file() {
    return this.refuseWrite();
  }
  path_rename() {
    return this.refuseWrite();
  }
  path_symlink() {
    return this.refuseWrite();
  }
  path_link() {
    return this.refuseWrite();
  }
  path_filestat_set_times() {
    return this.refuseWrite();
  }
  fd_filestat_set_size() {
    return this.refuseWrite();
  }
  fd_filestat_set_times() {
    return this.refuseWrite();
  }
  fd_sync() {
    return Errno.Success;
  }
  fd_datasync() {
    return Errno.Success;
  }
  fd_advise() {
    return Errno.Success;
  }
}

/** Milliseconds on WASI clock `id`: wall-clock time for the realtime clock (0), page-relative time for the rest. */
const now = (id: number) => (id === 0 ? Date.now() : performance.now());

/** A stable inode number per node, so that a directory walk that remembers what it visited sees each node once. */
const inodes = new WeakMap<Node, number>();
let lastInode = 0;
function inode(node: Node) {
  let n = inodes.get(node);
  if (n === undefined) inodes.set(node, (n = ++lastInode));
  return n;
}
