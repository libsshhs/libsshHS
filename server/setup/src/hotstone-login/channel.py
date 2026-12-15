"""Bridge one authenticated SSH session channel to a Linux process."""
import errno
import fcntl
import os
import select
import signal
import struct
import subprocess
import sys
import termios
from pathlib import Path


def resize(fd, dimensions):
    if len(dimensions) != 16:
        raise ValueError("An SSH terminal size has exactly sixteen bytes")
    cols, rows, width, height = struct.unpack(">4I", dimensions)
    size = (min(value, 65535) for value in (rows, cols, width, height))
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("4H", *size))


# RFC 4254 section 8. Ignore recognized protocol modes absent on this platform.
MODE_GROUPS = (
    (1, 6, "VINTR VQUIT VERASE VKILL VEOF VEOL VEOL2 VSTART VSTOP VSUSP VDSUSP VREPRINT VWERASE VLNEXT VFLUSH VSWTCH VSTATUS VDISCARD"),
    (30, 0, "IGNPAR PARMRK INPCK ISTRIP INLCR IGNCR ICRNL IUCLC IXON IXANY IXOFF IMAXBEL IUTF8"),
    (50, 3, "ISIG ICANON XCASE ECHO ECHOE ECHOK ECHONL NOFLSH TOSTOP IEXTEN ECHOCTL ECHOKE PENDIN"),
    (70, 1, "OPOST OLCUC ONLCR OCRNL ONOCR ONLRET"),
    (92, 2, "PARENB PARODD"),
)
MODES = {start + offset: (group, getattr(termios, name))
         for start, group, names in MODE_GROUPS for offset, name in enumerate(names.split())
         if hasattr(termios, name)}


def setup_terminal(fd, body):
    if len(body) < 24:
        raise ValueError("Truncated SSH terminal request")
    length = int.from_bytes(body[:4], "big")
    if length > 256 or len(body) < 4 + length + 20:
        raise ValueError("Invalid SSH terminal name length")
    name = body[4:4 + length].decode("ascii")
    rest = body[4 + length:]
    if int.from_bytes(rest[16:20], "big") != len(rest) - 20:
        raise ValueError("Invalid SSH terminal modes length")
    resize(fd, rest[:16])
    modes = rest[20:]  # The native library validates both SSH strings.
    attrs = termios.tcgetattr(fd)
    for i in range(0, len(modes), 5):
        opcode = modes[i]
        if opcode == 0 or opcode >= 160:
            break
        if len(modes) - i < 5:
            raise ValueError("Truncated SSH terminal mode")
        value = int.from_bytes(modes[i + 1:i + 5], "big")
        if opcode in MODES:
            group, flag = MODES[opcode]
            if group == 6:
                # RFC value 255 represents a disabled control character.
                attrs[6][flag] = bytes([0 if value >= 255 else value])
            elif value:
                attrs[group] |= flag
            else:
                attrs[group] &= ~flag
        elif opcode in (90, 91) and value:
            attrs[2] = (attrs[2] & ~termios.CSIZE) | (termios.CS7 if opcode == 90 else termios.CS8)
        elif opcode in (128, 129) and hasattr(termios, "B" + str(value)):
            attrs[4 if opcode == 128 else 5] = getattr(termios, "B" + str(value))
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    return name


class Channel:
    def __init__(self, launcher=None):
        self.launcher = launcher
        self.master = self.slave = self.input = None
        self.outputs = {}
        self.process = None
        self.term = None
        self.buffer = bytearray()
        self.banner = b""
        self.eof = self.sent_exit = False
        self.capacity = 0

    def pty(self, data):
        self.master, self.slave = os.openpty()
        try:
            self.term = setup_terminal(self.slave, data)
        except BaseException:
            self.close()
            raise

    def start(self, service, arg, account, env, banner):
        if self.process is not None or len(arg) > 32768 or b"\x00" in arg:
            return False
        shell = account.pw_shell
        if service == 1:
            argv, executable = ["-" + Path(shell).name], shell
        elif service == 2:
            argv, executable = [shell, "-c", os.fsdecode(arg)], shell
        elif service == 3 and arg == b"sftp" and self.master is None:
            argv = ["/usr/bin/python3", "-I", "-B", str(Path(__file__).with_name("sftp_service.py"))]
            executable = argv[0]
        else:
            return False
        opts = {"cwd": account.pw_dir, "env": env, "start_new_session": True}
        if self.launcher is not None:
            # The root monitor applies PAM and changes identity before executing
            # any account shell. The packet engine cannot call this directly.
            return self._start_brokered(argv, executable, account, env, banner)
        if self.master is not None:
            tty_command = ["/usr/bin/python3", "-I", "-B", __file__, executable, *argv]
            self.process = subprocess.Popen(tty_command, stdin=self.slave, stdout=self.slave, stderr=self.slave,
                                            **opts)
            os.close(self.slave)
            self.slave = None
            self.input = os.dup(self.master)
            self.outputs[self.master] = 1
        else:
            self.process = subprocess.Popen(argv, executable=executable, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                            stderr=subprocess.PIPE, bufsize=0, **opts)
            self.input = os.dup(self.process.stdin.fileno())
            self.outputs = {os.dup(self.process.stdout.fileno()): 1, os.dup(self.process.stderr.fileno()): 2}
            for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
                stream.close()
        for fd in [self.input, *self.outputs]:
            os.set_blocking(fd, False)
        self.banner = banner
        return True

    def _start_brokered(self, argv, executable, account, env, banner):
        if self.master is not None:
            self.process = self.launcher(argv, executable, account, env,
                                         self.slave, self.slave, self.slave)
            os.close(self.slave)
            self.slave = None
            self.input = os.dup(self.master)
            self.outputs[self.master] = 1
        else:
            self.process = self.launcher(argv, executable, account, env,
                                         subprocess.PIPE, subprocess.PIPE, subprocess.PIPE)
            self.input = os.dup(self.process.stdin.fileno())
            self.outputs = {os.dup(self.process.stdout.fileno()): 1,
                            os.dup(self.process.stderr.fileno()): 2}
            for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
                stream.close()
        for fd in [self.input, *self.outputs]:
            os.set_blocking(fd, False)
        self.banner = banner
        return True

    def finish_input(self):
        if self.input is not None:
            os.close(self.input)
            self.input = None

    def flush(self):
        consumed = 0
        if self.buffer and self.input is None:
            consumed = len(self.buffer)  # The command has closed its input.
        elif self.buffer:
            try:
                consumed = os.write(self.input, self.buffer)
            except BlockingIOError:
                return 0
            except OSError as error:
                if error.errno not in (errno.EPIPE, errno.EIO):
                    raise
                self.finish_input()
                consumed = len(self.buffer)
        del self.buffer[:consumed]
        if self.eof and not self.buffer and self.input is not None:
            if self.master is not None:
                try:
                    # In canonical mode an unterminated line consumes one VEOF.
                    eot = termios.tcgetattr(self.input)[6][termios.VEOF]
                    os.write(self.input, eot * 2)
                except BlockingIOError:
                    return consumed
                except (OSError, termios.error):
                    pass
            self.finish_input()
        return consumed

    def produce(self, capacity):
        self.capacity = capacity
        if self.banner:
            if not capacity:
                return b""
            block, self.banner = self.banner[:capacity], self.banner[capacity:]
            return b"\x01" + block
        if capacity and self.outputs:
            for fd in list(self.outputs):
                try:
                    block = os.read(fd, min(capacity, 32768))
                except BlockingIOError:
                    continue
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    block = b""
                stream = self.outputs.pop(fd)
                if block:
                    self.outputs[fd] = stream  # Alternate ready stdout and stderr.
                    return bytes([stream]) + block
                os.close(fd)
                if fd == self.master:
                    self.master = None
        if self.process is not None and not self.outputs and self.process.poll() is not None:
            self.sent_exit = True
            status = self.process.returncode
            if status < 0:
                try:
                    name = signal.Signals(-status).name.removeprefix("SIG").encode()
                except ValueError:
                    name = ("signal-" + str(-status) + "@hotstone.local").encode("ascii")
                return b"\x03" + struct.pack(">I", len(name)) + name + bytes(9)
            return struct.pack(">BI", 0, status)
        return b""

    def close(self):
        self.finish_input()
        for fd in set(self.outputs) | {self.master, self.slave} - {None}:
            os.close(fd)
        self.outputs.clear()
        self.master = self.slave = None
        if self.process is not None and self.process.poll() is None:
            if self.launcher is not None:
                # Close the transport and notify the PAM monitor. Detached user
                # processes follow the host's logind policy, not a worker killpg.
                try:
                    self.process.send_signal(signal.SIGHUP)
                except ProcessLookupError:
                    pass
                return
            try:
                os.killpg(self.process.pid, signal.SIGHUP)
                self.process.wait(timeout=.25)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.process.wait()
            except ProcessLookupError:
                self.process.wait()


def wait_channels(conn, active, block):
    while True:
        reading, writing = {}, {}
        waiting_exit = []
        for ident, ch in active.items():
            if not ch.process or ch.sent_exit:
                continue
            if ch.capacity:
                reading.update((fd, ident) for fd in ch.outputs)
            if ch.input is not None and (ch.buffer or ch.eof):
                writing[ch.input] = ident
            if not ch.outputs:
                waiting_exit.append(ident)
        # A wake by channel ID is valid only after the native producer has paused.
        if block:
            for ident in waiting_exit:
                if active[ident].process.poll() is not None:
                    return struct.pack(">I", ident)
        timeout = (.1 if waiting_exit else None) if block else 0
        ready, writable, _ = select.select([conn, *reading], list(writing), [], timeout)
        for fd in writable:
            ident = writing[fd]
            consumed = active[ident].flush()
            if consumed:
                return struct.pack(">II", ident, consumed)
        if conn in ready:
            return b"\x01"
        if not block:
            return b""
        if ready:
            return struct.pack(">I", reading[ready[0]])


if __name__ == "__main__":
    # This process is already a session leader with the PTY slave on fd 0.
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    os.execv(sys.argv[1], sys.argv[2:])
