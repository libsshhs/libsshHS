"""Drive the Windows SDK console example through a headless Win32 pseudoconsole."""
import contextlib
import ctypes as C
import msvcrt
import os
import queue
import runpy
import subprocess
import sys
import threading
import time
from ctypes import wintypes as W


class Coord(C.Structure):
    _fields_ = [("x", C.c_short), ("y", C.c_short)]


class StartupInfo(C.Structure):
    _fields_ = [("size", W.DWORD), ("reserved", W.LPWSTR), ("desktop", W.LPWSTR), ("title", W.LPWSTR),
                ("x", W.DWORD), ("y", W.DWORD), ("width", W.DWORD), ("height", W.DWORD),
                ("chars_x", W.DWORD), ("chars_y", W.DWORD), ("fill", W.DWORD), ("flags", W.DWORD),
                ("show", W.WORD), ("reserved_size", W.WORD), ("reserved_data", C.c_void_p),
                ("stdin", W.HANDLE), ("stdout", W.HANDLE), ("stderr", W.HANDLE), ("attributes", C.c_void_p)]


class ProcessInfo(C.Structure):
    _fields_ = [("process", W.HANDLE), ("thread", W.HANDLE), ("pid", W.DWORD), ("tid", W.DWORD)]


def test_console(command, *, interaction=None, expected_status=0):
    kernel = C.WinDLL("kernel32", use_last_error=True)
    ptr, size = C.c_void_p, C.c_size_t
    for name, result, args in (
        ("CreatePseudoConsole", C.c_long, [Coord, W.HANDLE, W.HANDLE, W.DWORD, C.POINTER(W.HANDLE)]),
        ("ResizePseudoConsole", C.c_long, [W.HANDLE, Coord]), ("ClosePseudoConsole", None, [W.HANDLE]),
        ("InitializeProcThreadAttributeList", W.BOOL, [ptr, W.DWORD, W.DWORD, C.POINTER(size)]),
        ("UpdateProcThreadAttribute", W.BOOL, [ptr, W.DWORD, size, ptr, size, ptr, ptr]),
        ("DeleteProcThreadAttributeList", None, [ptr]),
        ("CreateProcessW", W.BOOL, [W.LPCWSTR, W.LPWSTR, ptr, ptr, W.BOOL, W.DWORD, ptr, W.LPCWSTR,
                                    C.POINTER(StartupInfo), C.POINTER(ProcessInfo)]),
        ("WaitForSingleObject", W.DWORD, [W.HANDLE, W.DWORD]),
        ("GetExitCodeProcess", W.BOOL, [W.HANDLE, C.POINTER(W.DWORD)]),
        ("TerminateProcess", W.BOOL, [W.HANDLE, W.UINT]), ("CloseHandle", W.BOOL, [W.HANDLE]),
    ):
        function = getattr(kernel, name)
        function.restype, function.argtypes = result, args

    def checked(ok):
        if not ok:
            raise C.WinError(C.get_last_error())

    with contextlib.ExitStack() as stack:
        input_read, keyboard = os.pipe()
        screen, output_write = os.pipe()
        stack.callback(os.close, keyboard)
        stack.callback(os.close, screen)
        console = W.HANDLE()
        try:
            result = kernel.CreatePseudoConsole(Coord(80, 24), msvcrt.get_osfhandle(input_read),
                                                msvcrt.get_osfhandle(output_write), 0, C.byref(console))
            assert result == 0, hex(result & 0xFFFFFFFF)
        finally:
            os.close(input_read)
            os.close(output_write)
        stack.callback(kernel.ClosePseudoConsole, console)
        output = queue.Queue()
        def drain():
            try:
                while chunk := os.read(screen, 4096):
                    output.put(chunk)
            except OSError:
                pass  # The pseudoconsole closes its output pipe on shutdown.
            finally:
                output.put(None)
        threading.Thread(target=drain, daemon=True).start()
        needed = size()
        kernel.InitializeProcThreadAttributeList(None, 1, 0, C.byref(needed))
        attributes = C.create_string_buffer(needed.value)
        checked(kernel.InitializeProcThreadAttributeList(attributes, 1, 0, C.byref(needed)))
        stack.callback(kernel.DeleteProcThreadAttributeList, attributes)
        checked(kernel.UpdateProcThreadAttribute(attributes, 0, 0x20016, console, C.sizeof(console), None, None))
        startup = StartupInfo(size=C.sizeof(StartupInfo), attributes=C.cast(attributes, ptr))
        process = ProcessInfo()
        args = C.create_unicode_buffer(subprocess.list2cmdline([sys.executable, "-B", __file__, "--attached", *command]))
        checked(kernel.CreateProcessW(sys.executable, args, None, None, False, 0x80000, None, None,
                                      C.byref(startup), C.byref(process)))
        kernel.CloseHandle(process.thread)
        stack.callback(kernel.CloseHandle, process.process)

        seen = bytearray()
        cursor = 0
        def expect(text):
            nonlocal cursor
            deadline = time.monotonic() + 8
            while (position := seen.find(text, cursor)) < 0:
                try:
                    chunk = output.get(timeout=max(.01, deadline - time.monotonic()))
                except queue.Empty:
                    raise AssertionError((text, bytes(seen))) from None
                assert chunk is not None, (text, bytes(seen))
                seen.extend(chunk)
            cursor = position + len(text)
        try:
            if interaction is None:
                expect(b">")  # ConPTY may encode the trailing prompt space as a cursor move.
                os.write(keyboard, b"size\r")
                expect(b"80x24")
                assert kernel.ResizePseudoConsole(console, Coord(101, 37)) == 0
                time.sleep(.15)
                os.write(keyboard, b"size\r")
                expect(b"101x37")
                os.write(keyboard, b"exit\r")
            else:
                interaction(expect, lambda data: os.write(keyboard, data))
            assert kernel.WaitForSingleObject(process.process, 5000) == 0
            code = W.DWORD()
            checked(kernel.GetExitCodeProcess(process.process, C.byref(code)))
            assert code.value == expected_status, code.value
            return bytes(seen)
        finally:
            if kernel.WaitForSingleObject(process.process, 0) != 0:
                kernel.TerminateProcess(process.process, 1)
                kernel.WaitForSingleObject(process.process, 3000)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--attached"]:
        # A WSL-launched parent may have redirected standard streams even with a
        # console attached. Open the actual console belonging to this child.
        with (
            open("CONIN$", encoding="utf-8") as keyboard,
            open("CONOUT$", "w", encoding="utf-8") as screen,
            open("CONOUT$", "w", encoding="utf-8") as errors,
        ):
            original = sys.stdin, sys.stdout, sys.stderr
            sys.stdin, sys.stdout, sys.stderr = keyboard, screen, errors
            try:
                assert sys.stdin.isatty() and sys.stdout.isatty()
                sys.argv = sys.argv[2:]
                if sys.argv[0] == "--native":
                    sys.exit(subprocess.run(sys.argv[1:], stdin=keyboard, stdout=screen, stderr=errors).returncode)
                runpy.run_path(sys.argv[0], run_name="__main__")
            finally:
                sys.stdin, sys.stdout, sys.stderr = original
    else:
        test_console(sys.argv[1:])
