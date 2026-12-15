"""Handle-relative filesystem for the SFTP v3 example on Linux x86-64 and Windows x64."""

import ctypes as C
import errno
import os
import platform
import stat
import struct
from contextlib import contextmanager
from itertools import islice


def relative(path):
    if len(path) > 4096 or b"\0" in path or b"\\" in path:
        raise PermissionError("Invalid virtual path")
    parts = [p for p in path.split(b"/") if p not in (b"", b".")]
    if any(p == b".." or len(p) > 255 for p in parts):
        raise PermissionError("Invalid virtual path")
    if os.name == "nt" and any(b":" in p or p.endswith((b".", b" ")) for p in parts):
        raise PermissionError("Invalid Windows component")
    return b"/".join(parts) or b"."


@contextmanager
def owned(fd):
    try:
        yield fd
    finally:
        os.close(fd)


def regular(fd):
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise PermissionError("A regular file with one link is required")
    return info


if os.name == "nt":
    import msvcrt
    from ctypes import wintypes as W

    nt = C.WinDLL("ntdll")
    k32 = C.WinDLL("kernel32", use_last_error=True)

    class UnicodeString(C.Structure):
        _fields_ = [("length", W.USHORT), ("maximum", W.USHORT), ("buffer", C.c_void_p)]

    class Attributes(C.Structure):
        _fields_ = [("size", W.ULONG), ("root", W.HANDLE), ("name", C.POINTER(UnicodeString)),
                    ("flags", W.ULONG), ("security", C.c_void_p), ("qos", C.c_void_p)]

    class IoStatus(C.Structure):
        _fields_ = [("status", C.c_void_p), ("info", C.c_size_t)]

    nt.NtCreateFile.argtypes = [C.POINTER(W.HANDLE), W.DWORD, C.POINTER(Attributes), C.POINTER(IoStatus),
                                C.c_void_p, W.ULONG, W.ULONG, W.ULONG, W.ULONG, C.c_void_p, W.ULONG]
    nt.RtlNtStatusToDosError.argtypes = [W.LONG]
    nt.RtlNtStatusToDosError.restype = W.ULONG
    nt.NtQueryDirectoryFile.argtypes = [W.HANDLE, W.HANDLE, C.c_void_p, C.c_void_p, C.POINTER(IoStatus),
                                        C.c_void_p, W.ULONG, W.ULONG, C.c_ubyte, C.c_void_p, C.c_ubyte]
    k32.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, C.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
    k32.CreateFileW.restype = W.HANDLE
    k32.CloseHandle.argtypes = [W.HANDLE]
    nt.NtSetInformationFile.argtypes = [W.HANDLE, C.POINTER(IoStatus), C.c_void_p, W.ULONG, W.ULONG]
    k32.GetFileInformationByHandleEx.argtypes = [W.HANDLE, C.c_int, C.c_void_p, W.DWORD]

    class RenameInfo(C.Structure):
        _fields_ = [("replace", C.c_ubyte), ("root", W.HANDLE), ("length", W.ULONG), ("name", C.c_wchar)]

    class BasicInfo(C.Structure):
        _fields_ = [(name, C.c_int64) for name in ("created", "access", "written", "changed")] + [("attrs", W.DWORD)]

    def set_info(fd, cls, value, length=None):
        checked(nt.NtSetInformationFile(msvcrt.get_osfhandle(fd), C.byref(IoStatus()),
                                        C.byref(value), length or C.sizeof(value), cls))

    def rename_handle(fd, dest, name):
        encoded = name.decode("utf-8").encode("utf-16-le")
        buf = C.create_string_buffer(C.sizeof(RenameInfo) + len(encoded))
        info = RenameInfo.from_buffer(buf)
        info.root = msvcrt.get_osfhandle(dest)
        info.length = len(encoded)
        C.memmove(C.addressof(buf) + RenameInfo.name.offset, encoded, len(encoded))
        set_info(fd, 10, buf)

    def checked(status):
        if status < 0:
            code = nt.RtlNtStatusToDosError(status)
            if code == 4395:  # ERROR_REPARSE_POINT_ENCOUNTERED
                raise PermissionError("Reparse point denied")
            raise C.WinError(code)

    def as_fd(handle, flags=0):
        try:
            return msvcrt.open_osfhandle(handle, os.O_BINARY | flags)
        except BaseException:
            k32.CloseHandle(handle)
            raise

    def root_fd(path):
        # Inspect the directory itself, including its reparse attribute.
        h = k32.CreateFileW(str(path.absolute()), 0x80000000, 3, None, 3, 0x02200000, None)
        if h == C.c_void_p(-1).value:
            raise C.WinError(C.get_last_error())
        return as_fd(h)

    def win_open(root, rel, access, disposition, options, mode=0):
        name = rel.decode("utf-8").replace("/", "\\")
        # An empty relative name opens the directory denoted by RootDirectory.
        buf = C.create_unicode_buffer("" if name == "." else name)
        size = C.sizeof(buf) - C.sizeof(C.c_wchar)
        u = UnicodeString(size, size + 2, C.cast(buf, C.c_void_p))
        # OBJ_DONT_REPARSE applies to the whole lookup. The synchronous handle
        # denies delete sharing, pinning its location for its lifetime.
        obj = Attributes(C.sizeof(Attributes), msvcrt.get_osfhandle(root), C.pointer(u), 0x1040, None, None)
        h = W.HANDLE()
        checked(nt.NtCreateFile(C.byref(h), access | 0x100080, C.byref(obj), C.byref(IoStatus()),
                                None, 0, 3, disposition, options | 0x20, None, 0))
        fd = as_fd(h.value, mode)
        try:
            if os.fstat(fd).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise PermissionError("Reparse point denied")
            return fd
        except BaseException:
            os.close(fd)
            raise

    def entries(fd):
        buf = C.create_string_buffer(16384)
        ios = IoStatus()
        restart = True
        while True:
            status = nt.NtQueryDirectoryFile(msvcrt.get_osfhandle(fd), None, None, None, C.byref(ios),
                                             buf, len(buf), 12, 0, None, restart)
            restart = False
            if status & 0xffffffff == 0x80000006:  # STATUS_NO_MORE_FILES
                return
            checked(status)
            raw = buf.raw[:ios.info]
            i = 0
            while True:
                step = int.from_bytes(raw[i:i + 4], "little")
                length = int.from_bytes(raw[i + 8:i + 12], "little")
                name = raw[i + 12:i + 12 + length].decode("utf-16-le")
                if name not in (".", ".."):
                    yield name.encode()
                if step == 0:
                    break
                i += step
else:
    class OpenHow(C.Structure):
        _fields_ = [(name, C.c_uint64) for name in ("flags", "mode", "resolve")]

    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long

    def root_fd(path):
        if platform.system() != "Linux" or platform.machine() != "x86_64":
            raise OSError("This adapter requires Linux x86-64 with openat2 or Windows x64")
        return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)

    def linux_open(root, path, flags, mode=0):
        # Linux x86-64 __NR_openat2. RESOLVE_BENEATH | NO_SYMLINKS | NO_XDEV.
        how = OpenHow(flags | os.O_CLOEXEC, mode, 0x0d)
        fd = libc.syscall(437, root, C.c_char_p(path), C.byref(how), C.sizeof(how))
        if fd < 0:
            err = C.get_errno()
            raise OSError(err, os.strerror(err))
        return fd

    def entries(fd):
        with os.scandir(fd) as listing:
            for entry in listing:
                yield os.fsencode(entry.name)


class Root:
    def __init__(self, path):
        self.fd = root_fd(path)
        try:
            info = os.fstat(self.fd)
            if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise PermissionError("Invalid SFTP root")
        except BaseException:
            os.close(self.fd)
            raise

    def close(self):
        os.close(self.fd)

    def directory(self, path):
        rel = relative(path)
        if os.name == "nt":
            return win_open(self.fd, rel, 1, 1, 1)
        return linux_open(self.fd, rel, os.O_RDONLY | os.O_DIRECTORY)

    def attributes(self, path):
        rel = relative(path)
        fd = win_open(self.fd, rel, 0, 1, 0) if os.name == "nt" else linux_open(self.fd, rel, os.O_PATH)
        with owned(fd):
            info = os.fstat(fd)
            return info if stat.S_ISDIR(info.st_mode) else regular(fd)

    @contextmanager
    def parent(self, path):
        rel = relative(path)
        if rel == b".":
            raise PermissionError("The export root is fixed")
        parent, _, name = rel.rpartition(b"/")
        with owned(self.directory(parent)) as fd:
            yield fd, name

    def mkdir(self, path, mode):
        with self.parent(path) as (parent, name):
            if os.name == "nt":
                with owned(win_open(parent, name, 1, 2, 1)):
                    pass
            else:
                os.mkdir(name, mode, dir_fd=parent)

    def change_entry(self, path, directory=None, destination=None):
        with self.parent(path) as (parent, name):
            pin = (win_open(parent, name, 0x10000, 1, 0) if os.name == "nt"
                   else linux_open(parent, name, os.O_PATH))
            with owned(pin):
                isdir = stat.S_ISDIR(os.fstat(pin).st_mode)
                if not isdir:
                    regular(pin)
                if destination is not None:
                    with self.parent(destination) as (target, leaf):
                        if os.name == "nt":
                            rename_handle(pin, target, leaf)
                        elif libc.renameat2(parent, C.c_char_p(name), target, C.c_char_p(leaf), 1) != 0:
                            err = C.get_errno()
                            raise OSError(err, os.strerror(err))
                elif directory != isdir:
                    raise ValueError("Wrong entry type")
                elif os.name == "nt":
                    set_info(pin, 13, C.c_ubyte(1))
                elif isdir:
                    os.rmdir(name, dir_fd=parent)
                else:
                    os.unlink(name, dir_fd=parent)

    def set_attributes(self, path, changes):
        rel = relative(path)
        if rel == b".":
            raise PermissionError("The export root is fixed")
        resize = changes.size is not None
        if os.name == "nt":
            with owned(win_open(self.fd, rel, 0x100 | (2 if resize else 0), 1, 0,
                                os.O_WRONLY if resize else os.O_RDONLY)) as fd:
                changes.apply(fd)
        else:
            with owned(linux_open(self.fd, rel, os.O_PATH)) as pin:
                isdir = stat.S_ISDIR(os.fstat(pin).st_mode)
                if not isdir:
                    regular(pin)
                if resize and isdir:
                    raise ValueError("Cannot resize a directory")
                with owned(os.open(f"/proc/self/fd/{pin}", os.O_WRONLY if resize else os.O_RDONLY)) as fd:
                    changes.apply(fd)

    def file(self, path, flags, create_mode=0o600):
        rel = relative(path)
        read, write, append, create, trunc, exclusive = [bool(flags & bit) for bit in (1, 2, 4, 8, 16, 32)]
        if (flags & ~63 or not (read or write) or (append or create or trunc) and not write
                or exclusive and not create or append and trunc):
            raise ValueError("Invalid file open flags")
        mode = os.O_RDWR if read and write else os.O_WRONLY if write else os.O_RDONLY
        if append:
            mode |= os.O_APPEND
        if os.name == "nt":
            access = int(read) | (4 if append else 2 if write else 0) | (0x100 if write else 0)
            disposition = 2 if exclusive else 3 if create else 1
            fd = win_open(self.fd, rel, access, disposition, 0x40, mode)
        else:
            fd = None
            if create:
                try:
                    fd = linux_open(self.fd, rel, mode | os.O_CREAT | os.O_EXCL, create_mode)
                except FileExistsError:
                    if exclusive:
                        raise
            if fd is None:
                # Inspect an O_PATH handle before obtaining data access to the
                # same inode. Opening a device/FIFO has effects even before I/O.
                with owned(linux_open(self.fd, rel, os.O_PATH)) as pin:
                    regular(pin)
                    fd = os.open(f"/proc/self/fd/{pin}", mode | os.O_CLOEXEC)
        try:
            regular(fd)
            if trunc:
                os.ftruncate(fd, 0)
            return fd
        except BaseException:
            os.close(fd)
            raise


def field(data):
    return struct.pack(">I", len(data)) + data


def attributes(info):
    return struct.pack(">IQIII", 13, info.st_size, info.st_mode, max(0, min(int(info.st_atime), 0xffffffff)),
                       max(0, min(int(info.st_mtime), 0xffffffff)))


class Reader:
    def __init__(self, data):
        self.data = memoryview(data)

    def take(self, count):
        if count > len(self.data):
            raise ValueError("Incomplete SFTP field")
        part, self.data = self.data[:count], self.data[count:]
        return part

    def number(self, width=4):
        return int.from_bytes(self.take(width), "big")

    def string(self):
        return bytes(self.take(self.number()))


class Changes:
    """Supported v3 ATTRS. Validate every field before changing the filesystem."""

    def __init__(self, reader):
        flags = reader.number()
        if flags & ~13:
            raise NotImplementedError("Owner, group and extended attributes are unsupported")
        self.size = reader.number(8) if flags & 1 else None
        self.mode = reader.number() if flags & 4 else None
        self.times = (reader.number(), reader.number()) if flags & 8 else None
        if self.size is not None and self.size >= 1 << 63:
            raise ValueError("Unsupported size")
        if self.mode is not None:
            if self.mode & ~0o170777:
                raise PermissionError("Special mode bits denied")
            self.mode &= 0o777

    def creation_mode(self, default):
        if self.size is not None or self.times is not None:
            raise NotImplementedError("Use SETSTAT after creation for size and timestamps")
        return default if self.mode is None else self.mode & default

    def apply(self, fd):
        isdir = stat.S_ISDIR(os.fstat(fd).st_mode)
        if not isdir:
            regular(fd)
        if self.size is not None and isdir:
            raise ValueError("Cannot resize a directory")
        if os.name == "nt" and self.mode is not None and (isdir or self.mode not in (0o444, 0o666)):
            raise NotImplementedError("Windows maps regular-file modes 0444 and 0666 to the read-only attribute")
        if self.size is not None:
            os.ftruncate(fd, self.size)
        if os.name == "nt" and (self.times is not None or self.mode is not None):
            info = BasicInfo()
            if self.mode is not None:
                current = BasicInfo()
                if not k32.GetFileInformationByHandleEx(msvcrt.get_osfhandle(fd), 0, C.byref(current), C.sizeof(current)):
                    raise C.WinError(C.get_last_error())
                info.attrs = ((current.attrs & ~0x81) | int(self.mode == 0o444)) or 0x80
            if self.times is not None:
                info.access, info.written = ((value + 11644473600) * 10000000 for value in self.times)
            set_info(fd, 4, info)
        elif os.name != "nt":
            if self.times is not None:
                os.utime(fd, self.times)
            if self.mode is not None:
                os.fchmod(fd, self.mode)


class AccountFiles:
    """Bind this connection to its configured root after SSH verifies the account key."""

    def __init__(self, roots, default=None):
        self.roots = roots
        self.files = None
        if default is not None:
            self.select(default)

    def select(self, name):
        if self.files is not None or name not in self.roots:
            return False
        self.files = Files(*self.roots[name])
        return True

    def reply(self, body):
        if self.files is None:
            raise RuntimeError("Missing authenticated SFTP account")
        return self.files.reply(body)

    def close(self):
        if self.files is not None:
            self.files.close()


class Files:
    """Per-authenticated-session handles; each directory read returns at most 32 entries."""

    def __init__(self, root, read_only=False):
        self.root = root
        self.read_only = read_only
        self.handles = {}

    def close(self):
        for token in list(self.handles):
            self.release(token)

    def release(self, token):
        fd, _, listing, _ = self.handles.pop(token)
        try:
            if listing is not None:
                listing.close()
        finally:
            os.close(fd)

    @staticmethod
    def status(code):
        return 101, struct.pack(">I", code) + field({0: b"OK", 1: b"EOF", 2: b"No such file", 3: b"Permission denied",
                                                   4: b"Failure", 8: b"Unsupported"}[code]) + field(b"")

    def reply(self, body):
        op, request_id = struct.unpack_from(">BI", body)
        try:
            kind, payload = self.execute(op, Reader(body[5:]))
        except FileNotFoundError:
            kind, payload = self.status(2)
        except (PermissionError, UnicodeError):
            kind, payload = self.status(3)
        except NotImplementedError:
            kind, payload = self.status(8)
        except (KeyError, ValueError, OverflowError, OSError) as exc:
            denied = getattr(exc, "errno", None) in (errno.EXDEV, errno.ELOOP, errno.EACCES)
            kind, payload = self.status(3 if denied else 4)
        return struct.pack(">BI", kind, request_id) + payload

    def execute(self, op, f):
        if self.read_only and op in (6, 9, 10, 13, 14, 15, 18, 20):
            return self.status(3)
        if op in (3, 11):
            path = relative(f.string())
            flags = f.number() if op == 3 else 0
            if self.read_only and op == 3 and flags != 1:
                return self.status(3)
            if len(self.handles) >= 32:
                return self.status(4)
            token = os.urandom(16)
            while token in self.handles:
                token = os.urandom(16)
            if op == 3:
                mode = Changes(f).creation_mode(0o600)
                fd = self.root.file(path, flags, mode)
                self.handles[token] = fd, flags, None, path
            else:
                fd = self.root.directory(path)
                self.handles[token] = fd, 0, entries(fd), path
            return 102, field(token)
        if op == 4:
            self.release(f.string())
            return self.status(0)
        if op in (5, 6, 8, 12):
            fd, flags, listing, path = self.handles[f.string()]
            if op == 8:
                return 105, attributes(os.fstat(fd))
            if op == 12:
                if listing is None:
                    return self.status(4)
                names = []
                for name in islice(listing, 32):
                    try:
                        attrs = attributes(self.root.attributes(path + b"/" + name))
                    except (ValueError, UnicodeError, OSError):
                        attrs = struct.pack(">I", 0)
                    names.append(field(name) + field(name) + attrs)
                if not names:
                    return self.status(1)
                return 104, struct.pack(">I", len(names)) + b"".join(names)
            if listing is not None or not flags & (1 if op == 5 else 2):
                return self.status(3)
            offset = f.number(8)
            os.lseek(fd, offset, os.SEEK_SET)
            if op == 5:
                data = os.read(fd, min(f.number(), 65536))
                return (103, field(data)) if data else self.status(1)
            data = f.take(f.number())
            while data:
                count = os.write(fd, data)
                if count <= 0:
                    return self.status(4)
                data = data[count:]
            return self.status(0)
        if op in (7, 16, 17):
            path = relative(f.string())
            attrs = attributes(self.root.attributes(path))
            if op == 16:
                name = b"/" if path == b"." else b"/" + path
                return 104, struct.pack(">I", 1) + field(name) + field(name) + attrs
            return 105, attrs
        if op == 9:
            path = f.string()
            self.root.set_attributes(path, Changes(f))
        elif op == 10:
            fd, flags, listing, path = self.handles[f.string()]
            if path == b"." or not (flags & 2 or listing is not None):
                return self.status(3)
            changes = Changes(f)
            if listing is not None and os.name == "nt":
                return self.status(8)
            changes.apply(fd)
        elif op == 14:
            path = f.string()
            self.root.mkdir(path, Changes(f).creation_mode(0o700))
        elif op in (13, 15):
            self.root.change_entry(f.string(), directory=op == 15)
        elif op == 18:
            self.root.change_entry(f.string(), destination=f.string())
        else:
            return self.status(8)
        return self.status(0)
