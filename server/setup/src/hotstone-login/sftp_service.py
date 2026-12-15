"""SFTP v3 subsystem for an authenticated login channel."""
import os
import pwd
import runpy
import struct
import sys
from contextlib import closing
from pathlib import Path

HERE = Path(__file__).resolve().parent
backend = HERE / "sftp_root.py"
api = runpy.run_path(str(backend if backend.exists() else HERE.parent / "examples" / backend.name))
MAX_FRAME = 256 * 1024


def frame(stream):
    head = stream.read(4)
    if not head:
        return None
    if len(head) != 4:
        raise ValueError("Incomplete SFTP length")
    length = int.from_bytes(head, "big")
    if not 5 <= length <= MAX_FRAME:
        raise ValueError("Invalid SFTP frame length")
    body = stream.read(length)
    if len(body) != length:
        raise ValueError("Incomplete SFTP frame")
    return body


def send(body):
    sys.stdout.buffer.write(struct.pack(">I", len(body)) + body)
    sys.stdout.buffer.flush()


def replacement(root, payload):
    fields = api["Reader"](payload)
    if fields.string() != b"posix-rename@openssh.com":
        raise NotImplementedError
    source, target = fields.string(), fields.string()
    if fields.data:
        raise ValueError("Trailing rename data")
    with (root.parent(source) as (src, old), root.parent(target) as (dst, new),
          api["owned"](api["linux_open"](src, old, os.O_PATH)) as pin):
        api["regular"](pin)
        os.replace(old, new, src_dir_fd=src, dst_dir_fd=dst)


def validate(op, payload):
    layout = {3: "pfa", 4: "h", 5: "hon", 6: "hod", 7: "p", 8: "h", 9: "pa", 10: "ha",
              11: "p", 12: "h", 13: "p", 14: "pa", 15: "p", 16: "p", 17: "p", 18: "pp"}
    reader = api["Reader"](payload)
    for field in layout[op]:
        if field == "p":
            api["relative"](reader.string())
        elif field == "h":
            if len(reader.string()) > 256:
                raise ValueError("Invalid handle")
        elif field == "f":
            flags = reader.number()
            if flags & ~63 or not flags & 3:
                raise ValueError("Invalid open flags")
        elif field == "a":
            api["Changes"](reader)
        elif field == "o":
            reader.number(8)
        elif field == "n":
            if not reader.number():
                raise ValueError("Invalid read size")
        elif field == "d":
            reader.take(reader.number())
    if reader.data:
        raise ValueError("Trailing request data")


def main():
    stream = sys.stdin.buffer
    init = frame(stream)
    if init is None or init[0] != 1 or int.from_bytes(init[1:5], "big") < 3:
        raise ValueError("SFTP v3 initialization required")
    extensions = api["Reader"](init[5:])
    while extensions.data:
        extensions.string()
        extensions.string()
    send(struct.pack(">BI", 2, 3) + api["field"](b"posix-rename@openssh.com") + api["field"](b"1"))
    with closing(api["Root"](Path(pwd.getpwuid(os.getuid()).pw_dir))) as root, closing(api["Files"](root)) as files:
        while (body := frame(stream)) is not None:
            try:
                if body[0] == 200:
                    replacement(root, body[5:])
                    result, rest = files.status(0)
                    send(bytes([result]) + body[1:5] + rest)
                    continue
                validate(body[0], body[5:])
            except (KeyError, NotImplementedError):
                result, rest = files.status(8)
            except PermissionError:
                result, rest = files.status(3)
            except FileNotFoundError:
                result, rest = files.status(2)
            except (ValueError, OverflowError, OSError):
                result, rest = files.status(4)
            else:
                send(files.reply(body))
                continue
            send(bytes([result]) + body[1:5] + rest)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(str(error))
