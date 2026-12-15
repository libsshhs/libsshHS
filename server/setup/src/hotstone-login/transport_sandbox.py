"""Linux amd64 parser sandbox. Install after imports/native initialization.

No file opens, new sockets, process creation, signals to other processes,
ptrace, exec, identity changes or filesystem mutations are allowed afterwards.
The transport and private RPC socket are already open. Fail closed if unavailable.
"""
import ctypes as C
import errno
import fcntl
import os
from pathlib import Path
import platform
import resource
import sys
import termios


class _Argument(C.Structure):
    # libseccomp's struct scmp_arg_cmp (native Linux amd64 ABI).
    _fields_ = [('arg', C.c_uint), ('op', C.c_int),
                ('datum_a', C.c_uint64), ('datum_b', C.c_uint64)]


def _identity():
    uid, gid = os.getuid(), os.getgid()
    if (sys.platform != 'linux' or platform.machine() != 'x86_64'
            or uid == 0 or gid == 0 or set(os.getresuid()) != {uid}
            or set(os.getresgid()) != {gid} or set(os.getgroups()) - {gid}):
        raise PermissionError('Transport sandbox requires an isolated unprivileged Linux amd64 identity')
    capabilities = {}
    for line in Path('/proc/self/status').read_text(encoding='ascii').splitlines():
        name, _, value = line.partition(':')
        if name in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb'):
            capabilities[name] = int(value.strip(), 16)
    if len(capabilities) != 4 or any(capabilities.values()):
        raise PermissionError('The transport parser must not retain process capabilities')


def install():
    _identity()
    libc = C.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [C.c_int, C.c_ulong, C.c_ulong, C.c_ulong, C.c_ulong]
    libc.prctl.restype = C.c_int
    if libc.prctl(38, 1, 0, 0, 0) or libc.prctl(4, 0, 0, 0, 0):
        raise OSError(C.get_errno(), 'Cannot set no_new_privs and disable dumpability')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    lib = C.CDLL('libseccomp.so.2', use_errno=True)
    lib.seccomp_init.argtypes = [C.c_uint32]
    lib.seccomp_init.restype = C.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [C.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = C.c_int
    lib.seccomp_rule_add.argtypes = [C.c_void_p, C.c_uint32, C.c_int, C.c_uint]
    lib.seccomp_rule_add.restype = C.c_int
    lib.seccomp_rule_add_array.argtypes = [C.c_void_p, C.c_uint32, C.c_int,
                                         C.c_uint, C.POINTER(_Argument)]
    lib.seccomp_rule_add_array.restype = C.c_int
    lib.seccomp_load.argtypes = [C.c_void_p]
    lib.seccomp_load.restype = C.c_int
    lib.seccomp_release.argtypes = [C.c_void_p]
    lib.seccomp_release.restype = None
    context = lib.seccomp_init(0x00050000 | errno.EPERM)
    if not context:
        raise OSError('Cannot allocate seccomp filter')
    calls = '''read write readv writev close fstat newfstatat lseek
        poll ppoll select pselect6 recvfrom sendto recvmsg sendmsg shutdown
        getsockname getpeername getsockopt setsockopt
        mmap mprotect munmap mremap brk madvise futex futex_waitv
        rt_sigaction rt_sigprocmask rt_sigreturn sigaltstack restart_syscall
        getrandom getpid getppid gettid getuid geteuid getgid getegid
        getresuid getresgid getgroups clock_gettime clock_nanosleep nanosleep
        sched_yield getrusage times exit exit_group'''.split()
    try:
        for name in calls:
            syscall = lib.seccomp_syscall_resolve_name(name.encode())
            if syscall >= 0 and lib.seccomp_rule_add(context, 0x7fff0000, syscall, 0):
                raise OSError('Cannot create seccomp allow rule: ' + name)

        def restricted(name, *comparisons):
            syscall = lib.seccomp_syscall_resolve_name(name.encode())
            if syscall < 0:
                raise OSError('Required restricted syscall is unavailable: ' + name)
            arguments = (_Argument * len(comparisons))(*comparisons)
            if lib.seccomp_rule_add_array(context, 0x7fff0000, syscall, len(arguments), arguments):
                raise OSError('Cannot create restricted seccomp rule: ' + name)

        # A shared transport UID must not be able to lower another worker's
        # resource limits.  Permit only read-only queries about this process.
        equal, masked_equal = 4, 7  # SCMP_CMP_EQ, SCMP_CMP_MASKED_EQ
        restricted('prlimit64', _Argument(0, equal, 0, 0), _Argument(2, equal, 0, 0))

        # F_SETOWN/F_SETSIG + O_ASYNC otherwise provide a signal-sending route
        # despite denying kill/tgkill.  Python only needs fd/nonblocking flags.
        for operation in (fcntl.F_GETFL, fcntl.F_GETFD):
            restricted('fcntl', _Argument(1, equal, operation, 0))
        for flags in (0, fcntl.FD_CLOEXEC):
            restricted('fcntl', _Argument(1, equal, fcntl.F_SETFD, 0),
                       _Argument(2, equal, flags, 0))
        allowed_status_flags = os.O_ACCMODE | os.O_NONBLOCK
        forbidden_status_flags = (~allowed_status_flags) & 0xFFFFFFFFFFFFFFFF
        restricted('fcntl', _Argument(1, equal, fcntl.F_SETFL, 0),
                   _Argument(2, masked_equal, forbidden_status_flags, 0))

        # CPython uses FIONBIO for socket.settimeout()/setblocking().  No other
        # ioctl is exposed: in particular no TIOCSTI or terminal manipulation.
        restricted('ioctl', _Argument(1, equal, termios.FIONBIO, 0))
        if lib.seccomp_load(context):
            raise OSError('Cannot activate seccomp filter')
    finally:
        lib.seccomp_release(context)
