"""A dependency-free terminal interface for the HotStone installer.

This module owns only presentation and keyboard input.  It never installs a
package, starts a service, creates an account or writes configuration.  The
caller decides what cancellation and restart mean at each transaction boundary.

Interactive input is read directly from the TTY.  Terminal attributes and cursor
visibility are restored on every question exit and by ``close``.  A progress
page keeps input active until the caller closes/suspends the console so that
``poll_action`` can report a requested, controlled cancellation.
"""

from contextlib import contextmanager
import codecs
import fcntl
import os
import re
import select
import shutil
import struct
import sys
import termios
import time
import unicodedata

from setup_i18n import get_language, set_language, tr


class Navigation(Exception):
    """A user navigation request; the caller owns its semantic consequences."""

    def __init__(self, action):
        if action not in ("cancel", "restart", "back"):
            raise ValueError("Unknown setup navigation action")
        self.action = action
        super().__init__(action)


_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)")
_SEQUENCES = {
    b"\x1bOP": "f1", b"\x1bOQ": "f2", b"\x1bOR": "f3",
    b"\x1b[11~": "f1", b"\x1b[12~": "f2", b"\x1b[13~": "f3",
    b"\x1b[[A": "f1", b"\x1b[[B": "f2", b"\x1b[[C": "f3",
    b"\x1b[A": "up", b"\x1b[B": "down", b"\x1b[C": "right", b"\x1b[D": "left",
    b"\x1bOA": "up", b"\x1bOB": "down", b"\x1bOC": "right", b"\x1bOD": "left",
    b"\x1b[H": "home", b"\x1b[F": "end", b"\x1bOH": "home", b"\x1bOF": "end",
    b"\x1b[1~": "home", b"\x1b[4~": "end", b"\x1b[3~": "delete",
    b"\x1b[5~": "pageup", b"\x1b[6~": "pagedown",
    b"\x1b[200~": "paste_begin", b"\x1b[201~": "paste_end",
}
_PASTE_END = b"\x1b[201~"
_VARIABLE = re.compile(r"\$(?:\{[A-Za-z_][A-Za-z0-9_:]*\}|[A-Za-z_][A-Za-z0-9_:]*|[?@#0-9$])")
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_COMMANDS = frozenset(("ssh", "ssh-keygen", "sftp", "ssh-keyscan", "printf", "read", "cat", "mkdir", "chmod",
    "mktemp", "rm", "sed", "awk", "tr", "cut", "head", "tail", "command", "grep", "pbcopy", "wl-copy",
    "xclip", "id", "sudo", "test", "dirname", "basename", "Get-Command", "Test-Path", "Join-Path", "New-Item",
    "Read-Host", "Write-Host", "Write-Error", "Write-Output", "Set-Clipboard", "Get-Content", "Set-Content",
    "Get-Item", "Select-String", "Select-Object", "Where-Object", "ForEach-Object", "Split-Path", "Resolve-Path",
    "Start-Process", "Out-Null", "Measure-Object", "Remove-Item", "powershell", "Connect-HotStone",
    "New-HotStoneKey", "Use-HotStoneKey", "Copy-HotStonePublicKey", "Get-HotStoneKeyFingerprint",
    "systemctl", "hotstone-login-setup", "LOAD", "READY", "SWITCH", "CONFIRM", "INSTALL", "CHECK", "EDIT"))
# Only annotate explicit guide lines. Never decorate the text copied to the PC.
_DESTINATION = re.compile(r"^(?:\d{1,2}\. )?\[(?:A \| Setup|B \| (?:PowerShell|Linux|Terminal)|PC \| Run|Server)\]  ")
_KEYWORDS = frozenset(("if", "then", "else", "elif", "fi", "while", "for", "do", "done", "case", "esac", "in",
    "function", "return", "exit", "break", "continue", "try", "catch", "finally", "throw", "foreach", "param"))


def safe_text(value):
    """Do not let account names, errors or subprocess logs inject VT commands."""
    value = _ANSI.sub("", str(value)).replace("\r\n", "\n").replace("\r", "\n")
    return "".join(c for c in value if c in "\n\t" or unicodedata.category(c)[0] != "C")


def cell_width(text):
    """Visible cell width for the Latin/CJK text used by this interface."""
    width = 0
    for ch in text:
        if unicodedata.combining(ch):
            continue
        width += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return width


def clip_cells(text, width):
    if width <= 0:
        return ""
    out, used = [], 0
    for char in text:
        size = 0 if unicodedata.combining(char) else 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
        if used + size > width:
            break
        out.append(char)
        used += size
    return "".join(out)


def wrap_cells(text, width):
    """Display-only wrapping; the original strings remain available for copying."""
    width = max(1, width)
    result = []
    for original in safe_text(text).expandtabs(4).split("\n"):
        if not original:
            result.append("")
            continue
        rest = original
        while cell_width(rest) > width:
            part = clip_cells(rest, width)
            if not part:
                # Even a one-column viewport must consume wide characters.
                # The replacement is display-only, never used for copying.
                result.append("…")
                rest = rest[1:]
                continue
            # Preserve long paths/commands exactly in the source, only wrap the
            # on-screen copy.  The detail viewer also has a raw-copy mode.
            split = part.rfind(" ")
            if split >= width // 3 and not original.startswith((" ", "$", "&", "{", "ssh")):
                result.append(part[:split])
                rest = rest[split + 1:]
            else:
                result.append(part)
                rest = rest[len(part):]
        result.append(rest)
    return result


def syntax_fragments(text):
    """Highlight shell/PowerShell hints without ever changing command text.

    This is a conservative presentation lexer, not a shell parser.  Only the
    caller's generated, sanitised and clipped command lines reach it.  Single
    quoted strings stay literal; variables in double quoted strings retain
    their own style.  No token is executed or used to build the copy text.
    """
    text = safe_text(text)
    fragments = []

    def add(style, value):
        if not value:
            return
        if fragments and fragments[-1][0] == style:
            fragments[-1] = (style, fragments[-1][1] + value)
        else:
            fragments.append((style, value))

    position = 0
    while position < len(text):
        char = text[position]
        if char == "#" and (position == 0 or text[position - 1].isspace() or text[position - 1] in ";{}"):
            add("syntax_comment", text[position:])
            break
        if char in ("'", '"'):
            quote, end = char, position + 1
            while end < len(text):
                if quote == '"' and text[end] in ("\\", "`"):
                    end += 2
                    continue
                if text[end] == quote:
                    if quote == "'" and text[end:end + 2] == "''":
                        end += 2
                        continue
                    end += 1
                    break
                end += 1
            literal = text[position:min(end, len(text))]
            if quote == '"':
                offset = 0
                for variable in _VARIABLE.finditer(literal):
                    # Shell backslash / PowerShell backtick escape a dollar.
                    if variable.start() and literal[variable.start() - 1] in ("\\", "`"):
                        continue
                    add("syntax_string", literal[offset:variable.start()])
                    add("syntax_variable", variable.group())
                    offset = variable.end()
                add("syntax_string", literal[offset:])
            else:
                add("syntax_string", literal)
            position += len(literal)
            continue
        variable = _VARIABLE.match(text, position)
        if variable:
            add("syntax_variable", variable.group())
            position = variable.end()
            continue
        word = _WORD.match(text, position)
        if word:
            token = word.group()
            style = "syntax_command" if token in _COMMANDS else "syntax_keyword" if token in _KEYWORDS else "normal"
            add(style, token)
            position = word.end()
            continue
        add("normal", char)
        position += 1
    return fragments


class Console:
    def __init__(self, language="en", plain=False, color="auto", input_stream=None, output_stream=None):
        if color not in ("auto", "always", "never"):
            raise ValueError("color must be auto, always or never")
        set_language(language)
        self.input = input_stream if input_stream is not None else sys.stdin
        self.output = output_stream if output_stream is not None else sys.stdout
        self.plain = bool(plain)
        self._closed = False
        self._fd = self._fileno(self.input)
        self._out_fd = self._fileno(self.output)
        self._tty = self._fd is not None and self._out_fd is not None and os.isatty(self._fd) and os.isatty(self._out_fd)
        self._screen = self._tty and not self.plain and os.environ.get("TERM", "") not in ("", "dumb")
        self._color = color == "always" or (color == "auto" and self._screen and "NO_COLOR" not in os.environ)
        if color == "never":
            self._color = False
        truecolor = os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit")
        term = os.environ.get("TERM", "")
        # Preserve the established editor layout for legacy TERM identifiers.
        extended = "256" in term or term in ("xterm", "putty")
        # The editor layout uses box and check glyphs; it needs a UTF-8 output.
        utf8 = "utf" in (getattr(self.output, "encoding", None) or "").lower()
        if truecolor or extended:
            if truecolor:
                palette = {"editor": (31, 31, 31), "chrome": (24, 24, 24), "text": (204, 204, 204),
                           "muted": (157, 157, 157), "white": (255, 255, 255), "accent": (0, 120, 212),
                           "link": (77, 170, 252), "select": (4, 57, 94), "line": (40, 40, 40),
                           "ok": (137, 209, 133), "warn": (204, 167, 0), "icon": (227, 121, 51),
                           "gutter": (139, 148, 158), "string": (206, 145, 120), "variable": (156, 220, 254),
                           "keyword": (86, 156, 214), "command": (220, 220, 170), "comment": (124, 166, 104)}

                def sgr(fg, bg, bold=False):
                    return "\x1b[%d;38;2;%d;%d;%d;48;2;%d;%d;%dm" % (1 if bold else 0, *fg, *bg)
            else:
                # Nearest xterm-256 entries; white on accent/select keeps 4.5:1.
                palette = {"editor": 234, "chrome": 233, "text": 252, "muted": 247, "white": 231, "accent": 25,
                           "link": 75, "select": 24, "line": 235, "ok": 114, "warn": 178, "icon": 172,
                           "gutter": 245, "string": 173, "variable": 117, "keyword": 68, "command": 187,
                           "comment": 71}

                def sgr(fg, bg, bold=False):
                    return "\x1b[%d;38;5;%d;48;5;%dm" % (1 if bold else 0, fg, bg)
            p, editor, chrome = palette, palette["editor"], palette["chrome"]
            self._styles = {
                "normal": sgr(p["text"], editor), "title": sgr(p["link"], editor, True),
                "muted": sgr(p["muted"], editor), "bar": sgr(p["text"], chrome),
                "key": sgr(p["white"], chrome, True), "off": sgr(p["gutter"], chrome),
                "success": sgr(p["ok"], editor, True), "warning": sgr(p["warn"], editor, True),
                "syntax_string": sgr(p["string"], editor), "syntax_variable": sgr(p["variable"], editor),
                "syntax_keyword": sgr(p["keyword"], editor, True), "syntax_command": sgr(p["command"], editor),
                "syntax_comment": sgr(p["comment"], editor),
                # Editor layout: menu bar, activity bar, tab, gutter, selection and status badge.
                "chrome": sgr(p["text"], chrome), "chrome_title": sgr(p["white"], chrome, True),
                "chrome_muted": sgr(p["muted"], chrome), "icon": sgr(p["icon"], chrome),
                "tab": sgr(p["white"], editor, True), "tab_icon": sgr(p["icon"], editor),
                "gutter": sgr(p["gutter"], editor), "act_off": sgr(p["gutter"], chrome),
                "act_done": sgr(p["ok"], chrome), "act_mark": sgr(p["accent"], editor),
                "act_now": sgr(p["white"], editor, True), "select": sgr(p["white"], p["select"]),
                "select_mark": sgr(p["white"], p["select"], True), "line": sgr(p["text"], p["line"]),
                "badge": sgr(p["white"], p["accent"], True)}
            self._editor = utf8
        else:
            self._styles = {"normal": "\x1b[0;37;40m", "title": "\x1b[1;36;40m", "muted": "\x1b[0;37;40m",
                            "bar": "\x1b[0;37;44m", "key": "\x1b[1;36;44m", "off": "\x1b[0;37;44m"}
            self._styles.update(syntax_string="\x1b[0;32;40m", syntax_variable="\x1b[0;35;40m",
                                syntax_keyword="\x1b[1;34;40m")
            self._styles.update(success="\x1b[1;32;40m", warning="\x1b[1;33;40m")
            self._styles["syntax_command"] = self._styles["title"]
            self._styles["syntax_comment"] = self._styles["muted"]
            self._editor = False
        self._choice_rows = None
        self._attrs = None
        self._raw = False
        self._buffer = bytearray()
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._escape_started = None
        self._paste = None
        self._paste_overflow = False
        self._menu = None
        self._edit_setting = None
        self._last_event = None
        self._refresh = None
        self.confirm_discard = False
        self.confirm_exit = False
        self.cancel_origin = ""
        self._step = None
        self._title = ""
        self._lines = []
        self._notice = ""
        self._scroll = 0
        self._body_height = 1
        self._max_scroll = 0
        self._progress = False
        self._allow_cancel = True
        self._pending_action = None
        self._last_size = None
        self._plain_page_stamp = None
        self._input_snapshot = None
        self._syntax = False

    @staticmethod
    def _fileno(stream):
        try:
            return stream.fileno()
        except (AttributeError, OSError, ValueError):
            return None

    @property
    def language(self):
        return get_language()

    @property
    def interactive(self):
        return self._tty

    def set_language(self, language):
        set_language(language)

    def _write(self, text):
        self.output.write(text)
        self.output.flush()

    def _style(self, name):
        return self._styles[name] if self._color else ""

    def _highlight(self, text):
        if not self._color:
            return text
        return "".join(self._style(style) + token for style, token in syntax_fragments(text)) + self._style("normal")

    def _action(self, text):
        """Keep prompt labels visible without colour and style only trusted guide text."""
        tag = _DESTINATION.match(text)
        if not tag or not self._color:
            return text
        label = tag.group().rstrip()
        value = text[tag.end():]
        badge = "badge" if self._editor else "key"
        word = _WORD.match(value)
        if word and (word.group() in _COMMANDS or word.group() in _KEYWORDS):
            body = self._highlight(value)
        else:
            body = self._style("title") + value + self._style("normal")
        return self._style(badge) + label + self._style("normal") + "  " + body

    def _size(self):
        for fd in (self._out_fd, self._fd):
            if fd is None:
                continue
            try:
                rows, cols, _, _ = struct.unpack("HHHH", fcntl.ioctl(fd, termios.TIOCGWINSZ, b"\0" * 8))
                if rows and cols:
                    return max(1, cols), max(1, rows)
            except (OSError, ValueError):
                pass
        fallback = shutil.get_terminal_size((80, 24))
        return max(1, fallback.columns), max(1, fallback.lines)

    def _ensure_raw(self):
        if not self._tty or self._raw:
            return
        self._attrs = termios.tcgetattr(self._fd)
        attrs = termios.tcgetattr(self._fd)
        attrs[0] &= ~(termios.IXON | termios.ICRNL | termios.INLCR)
        attrs[3] &= ~(termios.ECHO | termios.ICANON | termios.ISIG | termios.IEXTEN)
        attrs[6][termios.VMIN] = 0
        attrs[6][termios.VTIME] = 0
        termios.tcsetattr(self._fd, termios.TCSANOW, attrs)
        self._raw = True
        if self._screen:
            try:
                self._write("\x1b[?2004h")
            except BaseException:
                # Output may disappear while an SSH session is disconnecting.
                # Restore echo/canonical input even if no reset can be printed.
                termios.tcsetattr(self._fd, termios.TCSANOW, self._attrs)
                self._attrs, self._raw = None, False
                raise

    def _restore_tty(self):
        if self._raw:
            try:
                if self._screen:
                    self._write("\x1b[?2004l\x1b[?25h\x1b[0m")
            finally:
                try:
                    if self._attrs is not None:
                        termios.tcsetattr(self._fd, termios.TCSANOW, self._attrs)
                finally:
                    self._attrs = None
                    self._raw = False

    @contextmanager
    def suspend(self):
        """Temporarily return the TTY to normal for a foreign interactive tool."""
        active = self._raw
        self._restore_tty()
        try:
            yield
        finally:
            if active and not self._closed:
                self._ensure_raw()
                if self._screen:
                    self._render()

    def close(self):
        try:
            self._restore_tty()
            if self._screen and not self._closed:
                self._write("\x1b[0m\x1b[?25h\x1b[H\x1b[2J")
        except (OSError, UnicodeError, termios.error):
            # A disconnected terminal cannot be restored. Cleanup must not
            # replace an already durable installation result with an EIO.
            pass
        finally:
            self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        self.close()

    def page(self, step, title, lines):
        self._step = step
        self._title = safe_text(title)
        self._lines = [safe_text(line) for line in lines]
        self._notice = ""
        self._scroll = 0
        self._progress = False
        self._input_snapshot = None
        self._syntax = False
        self._plain_page_stamp = None

    def _footer(self, width, allow_back, allow_restart, enter_label=None, viewer=False):
        items = [
            ("Esc", tr("Abbrechen", "Cancel"), self._allow_cancel),
            ("Enter", enter_label or tr("Weiter", "Continue"), not self._progress or viewer),
            ("F1", tr("Setup neu starten", "Restart setup"), allow_restart and not self._progress),
            ("F2", tr("Zurück", "Back"), allow_back and not self._progress),
            ("F3", tr("Hilfe", "Help"), True),
        ]
        rows, current, used = [], [], 0
        for key, label, active in items:
            if not active:
                continue
            text = key + " " + label
            length = cell_width(text)
            if current and used + 3 + length > width:
                rows.append(current)
                current, used = [], 0
            if current:
                used += 3
            current.append((key, label, active))
            used += length
        if current:
            rows.append(current)
        return rows

    def _plain_header(self, allow_back=True, allow_restart=True, enter_label=None):
        stamp = (self._step, self._title, tuple(self._lines))
        if stamp != self._plain_page_stamp:
            title = "HOTSTONE SETUP"
            if self._step is not None:
                title += " | " + tr("Schritt", "Step") + f" {self._step}/9"
            self._write("\n" + title + "\n" + self._title + "\n\n")
            if self._lines:
                self._write("\n".join(self._lines) + "\n")
            self._plain_page_stamp = stamp
        footer = self._footer(10000, allow_back, allow_restart, enter_label)
        self._write("\n" + " | ".join(key + " " + label for row in footer for key, label, active in row if active) + "\n\n")

    def _render(self, label=None, value="", cursor=None, secret=False, default="", allow_back=True,
                allow_restart=True, enter_label=None, viewer=False):
        if not self._screen:
            return
        width, height = self._size()
        self._last_size = (width, height)
        if width < 18 or height < 6:
            # Retain form/input state until the terminal is usable again.
            # Never send cursor coordinates beyond the actual viewport.
            self._write(self._style("normal") + "\x1b[?25l\x1b[H\x1b[2J" +
                        clip_cells(tr("Fenster vergrößern", "Enlarge window"), max(0, width - 1)))
            return
        inner = max(1, width - 2)
        foot = self._footer(inner, allow_back, allow_restart, enter_label, viewer)
        # A tiny viewport uses a compact bar; all bindings still work.  It must
        # never position the cursor outside the terminal.
        if len(foot) > max(1, height // 3):
            # Keep every key visible when the labels cannot fit the viewport.
            foot = [[(key, "", active) for row in foot for key, _, active in row]]
        footer_height = min(len(foot), max(1, height // 3))
        footer_start = height - footer_height + 1
        compact = height < 12
        header_rows = 2 if compact else 3
        prompt_rows = 1 if compact else 3
        body_start = header_rows + 1
        prompt_start = max(body_start, footer_start - prompt_rows)
        body_height = max(0, prompt_start - body_start)
        self._body_height = max(1, body_height)
        wrapped = []
        for line in self._lines:
            wrapped.extend(wrap_cells(line, inner))
        # Editor layout: 3 activity cells and 3 gutter cells precede the text.
        rows = None
        if self._color and self._editor and width >= 60 and height >= 14:
            rows = self._editor_rows(width - 7)
            if len(rows) > body_height and len(wrapped) <= body_height:
                # The narrower text column would hide lines behind a scroll
                # bar. Keep such a screen complete in the classic layout.
                rows = None
        editor = rows is not None
        if not editor:
            rows = [(None, text, None, None) for text in wrapped]
        indent = 6 if editor else 0
        avail = width - indent
        # Fit the footer to the content and keep a single blank line around
        # the prompt. Tall windows should not separate a question and its input.
        prompt_start = min(prompt_start, body_start + len(rows))
        footer_start = min(footer_start, prompt_start + prompt_rows)
        if editor:
            # Keep all nine activity entries (rows 3-11) above the status bar.
            footer_start = max(footer_start, min(height - footer_height + 1, 13))
        self._max_scroll = max(0, len(rows) - body_height)
        self._scroll = min(max(0, self._scroll), self._max_scroll)
        frame = [self._style("normal"), "\x1b[?25l\x1b[H\x1b[2J"]
        drawn = set()

        def activity(row):
            """Steps 1-9 run down rows 3-11: done, current (marked) or open."""
            step = row - 2
            if self._step and 1 <= step <= 9 and row < footer_start:
                if step == self._step:
                    return self._style("act_mark") + "▌" + self._style("act_now") + f"{step} "
                if step < self._step:
                    return self._style("act_done") + f" {step}✓"
                return self._style("act_off") + f" {step} "
            return self._style("chrome") + "   "

        def line(row, text, style="normal", syntax=False, gutter="", gutter_style="gutter"):
            if not 1 <= row <= height:
                return
            drawn.add(row)
            text = clip_cells(safe_text(text), avail - 1)
            prefix = ""
            if editor:
                prefix = activity(row) + self._style(gutter_style) + clip_cells(gutter, 2).rjust(2) + " "
            if syntax:
                content = self._highlight(text)
            elif style == "input":
                # Never tokenize a user's answer. Only the fixed window tag gets a badge.
                tag, sep, body = text.partition("  ")
                content = (self._style("badge" if editor else "key") + tag +
                           self._style("line" if editor else "title") + sep + body)
            elif not viewer and style == "normal":
                content = self._action(text)
            else:
                content = text
            frame.append(f"\x1b[{row};1H" + prefix + self._style(style if style != "input" else "normal") +
                         content + "\x1b[K")

        if editor:
            where = tr("FENSTER A", "WINDOW A") if self._step else ""
            brand = clip_cells(" ◆ HOTSTONE   SERVER SETUP", width - cell_width(where) - 2)
            frame.append("\x1b[1;1H" + self._style("icon") + brand[:3] + self._style("chrome_title") + brand[3:11] +
                         self._style("chrome_muted") + brand[11:] + "\x1b[K")
            if where:
                frame.append(f"\x1b[1;{width - cell_width(where) - 1}H" + where)
            frame.append("\x1b[2;1H" + activity(2) + self._style("tab_icon") + " ◇ " + self._style("tab") +
                         clip_cells(self._title, width - 8) + " " + self._style("chrome") + "\x1b[K")
            crumb = tr("Einrichtung", "Setup") + (" › " + tr("Schritt", "Step") + f" {self._step}" if self._step else "")
            frame.append("\x1b[3;1H" + activity(3) + self._style("muted") + "  " + self._style("tab_icon") + "◇" +
                         self._style("muted") + " " + clip_cells(crumb, width - 8) + "\x1b[K")
            drawn.update((1, 2, 3))
        else:
            heading = "HOTSTONE SETUP"
            if self._step:
                meter = "#" * self._step + "." * (9 - self._step)
                where = tr("FENSTER A", "WINDOW A")
                counter = tr("SCHRITT", "STEP") + f" {self._step}/9"
                heading = (f"HOTSTONE   /   SERVER SETUP       {where}     [{meter}]   {counter}"
                           if width >= 76 else f"HOTSTONE    {counter}")
            line(1, heading, "title")
            line(2, self._title, "title")
            if not compact:
                line(3, "-" * min(inner, 78), "muted")
        for row, (gutter, text, style, gutter_style) in enumerate(rows[self._scroll:self._scroll + body_height],
                                                                  body_start):
            if editor:
                line(row, text, style, syntax=self._syntax, gutter=gutter, gutter_style=gutter_style)
                continue
            stripped = text.lstrip()
            style = "title" if stripped.startswith(("✓", "[OK]", ">", "›")) else "muted" if stripped.startswith(("○", "[ ]")) else "normal"
            if not self._syntax:
                if re.match(r"^\d+\. ", stripped):
                    style = "title"
                elif stripped.startswith(("[FAILED]", "[STOP]", "[WAITING]", "Warning", "Achtung")):
                    style = "warning"
                elif stripped.startswith(("[OK]", "SHA256:", "[ACTIVE]", "[RESTORED]")):
                    style = "success"
            line(row, text, style, syntax=self._syntax)
        if self._notice and prompt_rows > 1:
            line(prompt_start, self._notice, "title")
        elif self._max_scroll and prompt_rows > 1:
            line(prompt_start, tr("↑↓ / Bild↑↓: Text scrollen", "↑↓ / PgUp/PgDn: scroll text") +
                 f" ({self._scroll + 1}/{self._max_scroll + 1})", "muted")
        cursor_position = None
        if label is not None:
            field = safe_text(label) + (f" [{safe_text(default)}]" if default and not secret else "") + ": "
            tag = "[A | Setup]  " if cell_width(field) + 13 <= avail - 8 else "[A]  "
            prompt = tag + field
            row = min(footer_start - 1, prompt_start + (1 if prompt_rows > 1 else 0))
            rendered = ("****" if value else "") if secret else safe_text(value)
            index = len(rendered) if secret or cursor is None else cursor
            prefix_width = cell_width(prompt)
            # Keep the entire default visible, including the last IP octet.
            # A long default gets its own row directly above the field.
            if prefix_width > avail - 8 and prompt_rows > 1:
                if default and not secret and not self._notice:
                    line(prompt_start, tr("Vorgabe  ", "Default  ") + safe_text(default), "title")
                prompt = tag + safe_text(label) + ": "
            if cell_width(prompt) > avail - 8:
                prompt = clip_cells(prompt, max(5, avail - 10)) + "> "
            prefix_width = cell_width(prompt)
            visible_width = max(1, avail - prefix_width - 2)
            before = rendered[:index]
            offset = 0
            while cell_width(before[offset:]) > visible_width:
                offset += 1
            view = clip_cells(rendered[offset:], visible_width)
            line(row, prompt + view, "input", gutter_style="line")
            cursor_position = (row, min(width - 1, indent + prefix_width + cell_width(before[offset:]) + 1))
        elif self._progress:
            line(min(footer_start - 1, prompt_start + 1), tr("Bitte warten …", "Please wait …"), "muted")
        if editor:
            # Continue the activity bar and gutter through empty editor rows.
            for row in range(4, footer_start):
                if row not in drawn:
                    line(row, "")
        for offset, entries in enumerate(foot[:footer_height]):
            row = footer_start + offset
            frame.append(f"\x1b[{row};1H" + self._style("bar") + " " * (width - 1))
            frame.append(f"\x1b[{row};1H")
            used = 0
            for idx, (key, text, active) in enumerate(entries):
                separator = (" " if not text else "   ") if idx else ""
                fragment = separator + key + (" " + text if text else "")
                if used + cell_width(fragment) >= width:
                    break
                frame.append(self._style("bar") + separator)
                frame.append(self._style("key" if active else "off") + key)
                frame.append(self._style("bar" if active else "off") + (" " + text if text else ""))
                used += cell_width(fragment)
            if editor and offset == 0 and self._step:
                badge = " " + tr("Schritt", "Step") + f" {self._step}/9 "
                if used + 2 + cell_width(badge) <= width - 1:
                    frame.append(f"\x1b[{row};{width - cell_width(badge)}H" + self._style("badge") + badge)
        frame.append(self._style("normal"))
        if cursor_position:
            frame.append(f"\x1b[{cursor_position[0]};{cursor_position[1]}H\x1b[?25h")
        self._write("".join(frame))

    def _editor_rows(self, width):
        """Wrap the page for the editor layout as (gutter, text, style, gutter style).

        Instruction numbers move into the gutter and their three-space
        continuation indent is dropped. Display only: copy views keep the text.
        """
        rows = []
        choices = self._choice_rows or ()
        first_choice = len(self._lines) - len(choices)
        if not choices or first_choice < 0 or tuple(self._lines[first_choice:]) != choices:
            first_choice = len(self._lines)
        for index, original in enumerate(self._lines):
            gutter, text, style, gutter_style = "", original, "normal", "gutter"
            if self._syntax:
                pass
            elif index >= first_choice:
                if original.startswith("> "):
                    gutter, style, gutter_style = "›", "select", "select_mark"
                text = original[2:]
            else:
                numbered = re.match(r"^(\d{1,2})\. (.*)$", original)
                if numbered:
                    gutter, text = numbered.group(1), numbered.group(2)
                elif original.startswith("   "):
                    text = original[3:]
                stripped = text.lstrip()
                if stripped.startswith(("✓", "›")):
                    style = "title"
                elif stripped.startswith(("○", "[ ]")):
                    style = "muted"
                if stripped.startswith(("[FAILED]", "[STOP]", "[WAITING]", "Warning", "Achtung")):
                    style = "warning"
                elif stripped.startswith(("[OK]", "SHA256:", "[ACTIVE]", "[RESTORED]")):
                    style = "success"
            for part, piece in enumerate(wrap_cells(text, width)):
                if part:
                    gutter, gutter_style = "", "select" if style == "select" else "gutter"
                rows.append((gutter, piece, style, gutter_style))
        return rows

    def copy_panel(self, text, title, prompt, *, allow_back=True, answers=None):
        """Keep a single selectable block and all its instructions on screen."""
        rows = safe_text(text).splitlines()
        guide = safe_text(prompt).splitlines()
        total = 2 + len(rows) + len(guide)
        if not rows or not guide or total > 24:
            raise ValueError("A copy panel must fit a 24-line window.")
        title = safe_text(title)
        width_needed = max(max(map(cell_width, [title, *rows, *guide])), cell_width(guide[-1]) + (6 if answers else 0))
        if not self._screen:
            self.page(self._step, title, ["", *rows, "", *guide[:-1]])
            while True:
                answer = self.ask(_DESTINATION.sub("", guide[-1]).rstrip(" >"),
                                  allow_back=allow_back, allow_restart=allow_back)
                if answers is None or answer.strip().upper() in answers:
                    return answer.strip().upper()
                self.notice("Stay on this page. Follow the last instruction above.")
        self._ensure_raw()
        value = ""
        correction = False
        try:
            last = None
            while True:
                width, height = size = self._size()
                fits = height >= total and width > width_needed
                if size != last:
                    last = size
                    frame = ["\x1b[?25l\x1b[H\x1b[2J", self._style("title")]
                    if fits:
                        if correction:
                            frame.extend((self._style("warning"), "WAIT | In A type READY only after B shows [READY]. R opens help."))
                        else:
                            frame.append(self._action(title))
                        # One selectable payload, no line numbers, window tags or ANSI inside.
                        frame.extend((self._style("syntax_command"), "\r\n\r\n", "\r\n".join(rows),
                                      "\r\n", self._style("title"), "\r\n".join(self._action(g) for g in guide)))
                        if answers:
                            frame.extend((" ", value, "\x1b[?25h"))
                    else:
                        frame.append(clip_cells("Enlarge Window A to 80 columns and 24 rows. Your place is saved.",
                                                max(0, width - 1)))
                    self._write("".join(frame))
                event, char = self._read_event()
                if event == "enter" and fits:
                    if answers is None or value in answers:
                        return value
                    correction = True
                    value, last = "", None
                if answers and fits:
                    if event == "backspace":
                        value, last = value[:-1], None
                    elif event == "clear":
                        value, last = "", None
                    elif event == "paste" and char.strip().upper() in answers:
                        value, last = char.strip().upper(), None
                    elif event == "text" and len(value) < 5 and char.isascii() and char.isalpha():
                        value, last = value + char.upper(), None
                if self._needs_confirmation(event, allow_back):
                    if not self._discard(event == "f1", event == "cancel"):
                        self._ensure_raw()
                        last = None
                        continue
                self._navigation(event, allow_back, allow_back)
        finally:
            self._restore_tty()

    def _read_event(self, timeout=0.1):
        """Decode one logical key/paste event without losing subsequent bytes."""
        deadline = time.monotonic() + max(0, timeout)
        while True:
            if self._paste is not None:
                end = self._buffer.find(_PASTE_END)
                if end >= 0:
                    self._paste.extend(self._buffer[:end])
                    del self._buffer[:end + len(_PASTE_END)]
                    payload = bytes(self._paste)
                    overflow = self._paste_overflow or len(payload) > 65536
                    self._paste = None
                    self._paste_overflow = False
                    return ("paste_overflow", "") if overflow else ("paste", payload.decode("utf-8", "replace"))
                keep = max(0, len(self._buffer) - len(_PASTE_END) + 1)
                if keep:
                    if len(self._paste) + keep <= 65536:
                        self._paste.extend(self._buffer[:keep])
                    else:
                        self._paste_overflow = True
                    del self._buffer[:keep]
            elif self._buffer:
                first = self._buffer[0]
                if first == 27:
                    matched = next((seq for seq in _SEQUENCES if self._buffer.startswith(seq)), None)
                    if matched:
                        event = _SEQUENCES[matched]
                        del self._buffer[:len(matched)]
                        self._escape_started = None
                        if event == "paste_begin":
                            self._paste = bytearray()
                            continue
                        if event == "paste_end":
                            continue
                        return event, ""
                    if self._escape_started is None:
                        self._escape_started = time.monotonic()
                    possible = any(seq.startswith(self._buffer) for seq in _SEQUENCES)
                    if len(self._buffer) > 1 and not possible:
                        # Ignore unsupported complete VT key sequences, rather
                        # than treating their final letters as user input.
                        if self._buffer[1] in (ord("["), ord("O")):
                            for pos in range(2, len(self._buffer)):
                                if 0x40 <= self._buffer[pos] <= 0x7e:
                                    del self._buffer[:pos + 1]
                                    self._escape_started = None
                                    return "ignored", ""
                        else:
                            del self._buffer[0]
                            self._escape_started = None
                            return "escape", ""
                    if time.monotonic() - self._escape_started >= 0.075:
                        del self._buffer[0]
                        self._escape_started = None
                        return "escape", ""
                else:
                    del self._buffer[0]
                    if first in (10, 13):
                        # Bracketed paste protects embedded newlines.  A CRLF
                        # produced by a plain terminal is a single Enter key.
                        if first == 13 and self._buffer[:1] == b"\n":
                            del self._buffer[:1]
                        return "enter", ""
                    if first in (8, 127):
                        return "backspace", ""
                    if first == 3:
                        return "cancel", ""
                    if first == 4:
                        return "eof", ""
                    if first == 21:
                        return "clear", ""
                    if first < 32:
                        return "ignored", ""
                    chars = self._decoder.decode(bytes([first]), final=False)
                    if chars:
                        return "text", chars
                    continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, ""
            ready, _, _ = select.select([self._fd], [], [], min(remaining, 0.025))
            if ready:
                data = os.read(self._fd, 4096)
                if not data:
                    return "eof", ""
                self._buffer.extend(data)

    def _navigation(self, event, allow_back, allow_restart):
        self._last_event = event
        if event in ("escape", "cancel", "eof"):
            raise Navigation("cancel")
        if event == "f1":
            if allow_restart:
                raise Navigation("restart")
            self._notice = tr("Neustart ist an dieser Stelle nicht möglich.", "Restart is not available at this point.")
        if event == "f2":
            if allow_back:
                raise Navigation("back")
            self._notice = tr("Dies ist der erste Schritt.", "This is the first step.")

    def _pipe_ask(self, label, default, secret, help_text, allow_back, allow_restart, max_length, enter_label):
        self._plain_header(allow_back, allow_restart, enter_label)
        prompt = "[A | Setup]  " + safe_text(label) + (f" [{safe_text(default)}]" if default and not secret else "") + ": "
        while True:
            self._write(prompt)
            line = self.input.readline(max_length + 2)
            if line == "":
                raise Navigation("cancel")
            if len(line.rstrip("\r\n")) > max_length:
                if not line.endswith("\n"):
                    while True:
                        tail = self.input.readline(max_length + 2)
                        if not tail or tail.endswith("\n"):
                            break
                self.notice(tr("Die Eingabe ist zu lang.", "The input is too long."))
                continue
            value = line.rstrip("\r\n")
            event = {"\x1b": "escape", "\x03": "cancel", "\x1bOP": "f1", "\x1b[11~": "f1",
                     "\x1bOQ": "f2", "\x1b[12~": "f2", "\x1bOR": "f3", "\x1b[13~": "f3"}.get(value)
            if event:
                if event == "f3":
                    self._write(safe_text(help_text or tr("Wähle eine Option oder verwende die Befehlsleiste.",
                                                        "Choose an option or use the command bar.")) + "\n")
                elif not self._needs_confirmation(event, allow_restart) or self._discard(event == "f1", event == "cancel"):
                    self._navigation(event, allow_back, allow_restart)
                continue
            if any(unicodedata.category(ch)[0] == "C" for ch in value):
                self.notice(tr("Die Eingabe enthält ungültige Steuerzeichen.", "The input contains invalid control characters."))
                continue
            return value or default

    def ask(self, label, default="", secret=False, help_text="", allow_back=True, allow_restart=True,
            max_length=16384, enter_label=None):
        if not isinstance(max_length, int) or max_length < 1:
            raise ValueError("max_length must be a positive integer")
        self._closed = False
        self._progress = False
        self._allow_cancel = True
        if not self._tty:
            return self._pipe_ask(label, default, secret, help_text, allow_back, allow_restart, max_length, enter_label)
        value, cursor = "", 0
        next_refresh = time.monotonic() + (self._refresh or 0)
        self._ensure_raw()
        plain_prompt = "[A | Setup]  " + safe_text(label) + (f" [{safe_text(default)}]" if default and not secret else "") + ": "
        plain_previous = 0
        try:
            if not self._screen:
                self._plain_header(allow_back, allow_restart, enter_label)
            while True:
                self._input_snapshot = (label, value, cursor, secret, default, allow_back, allow_restart, enter_label)
                if self._screen:
                    self._render(label, value, cursor, secret, default, allow_back, allow_restart, enter_label)
                else:
                    self._last_size = self._size()
                    display = ("****" if value else "") if secret else value
                    line = plain_prompt + display
                    self._write("\r" + line + " " * max(0, plain_previous - cell_width(line)))
                    plain_previous = cell_width(line)
                event, text = self._read_event()
                if event is None:
                    if self._screen and self._refresh:
                        if time.monotonic() >= next_refresh:
                            return ""
                        while event is None and self._last_size == self._size() and time.monotonic() < next_refresh:
                            event, text = self._read_event()
                        if event is None:
                            if time.monotonic() >= next_refresh:
                                return ""
                            continue
                    if event is None and self._last_size == self._size():
                        # Avoid painting the same full screen ten times a
                        # second; wait for data or a resize before redraw.
                        while True:
                            event, text = self._read_event()
                            if event is not None or self._last_size != self._size():
                                break
                    if event is None:
                        continue
                if self._needs_confirmation(event, allow_restart):
                    if not self._discard(event == "f1", event == "cancel"):
                        self._ensure_raw()
                        continue
                self._navigation(event, allow_back, allow_restart)
                if self._menu and event in ("up", "down", "left", "right"):
                    before, options = self._menu
                    keys = [key for key, _ in options]
                    selected = value if value in keys else default
                    if event in ("left", "right"):
                        if self._edit_setting and selected in keys:
                            options[:] = self._edit_setting(selected, 1 if event == "right" else -1)
                        else:
                            continue
                    elif selected in keys:
                        selected = keys[(keys.index(selected) + (1 if event == "down" else -1)) % len(keys)]
                    else:
                        selected = keys[0] if event == "down" else keys[-1]
                    default, value, cursor = selected, "", 0
                    self._draw_choices(before, options, selected)
                    self._notice = ""
                    if not self._screen:
                        self._plain_header(allow_back, allow_restart, enter_label)
                        plain_prompt = "[A | Setup]  " + safe_text(label) + " [" + default + "]: "
                    continue
                if event == "enter":
                    result = value or default
                    self._write("\r\n")
                    return result
                if event == "f3":
                    self.log_view(help_text or tr("Wähle eine Option. F2 geht zurück; Esc bricht die Einrichtung ab.",
                                                 "Choose an option. F2 goes back; Esc cancels setup."),
                                  title=tr("Hilfe", "Help"))
                elif event == "backspace" and cursor:
                    start = cursor - 1
                    while start > 0 and unicodedata.combining(value[start]):
                        start -= 1
                    value, cursor = value[:start] + value[cursor:], start
                    self._notice = ""
                elif event == "delete" and cursor < len(value):
                    end = cursor + 1
                    while end < len(value) and unicodedata.combining(value[end]):
                        end += 1
                    value = value[:cursor] + value[end:]
                elif event == "clear":
                    value, cursor = "", 0
                elif event == "left":
                    cursor = max(0, cursor - 1)
                elif event == "right":
                    cursor = min(len(value), cursor + 1)
                elif event == "home":
                    cursor = 0
                elif event == "end":
                    cursor = len(value)
                elif event in ("up", "down", "pageup", "pagedown"):
                    delta = {"up": -1, "down": 1, "pageup": -self._body_height, "pagedown": self._body_height}[event]
                    self._scroll = min(self._max_scroll, max(0, self._scroll + delta))
                elif event in ("text", "paste"):
                    if event == "paste":
                        text = text.strip("\r\n")
                    if any(unicodedata.category(ch)[0] == "C" for ch in text):
                        self._notice = tr("Bitte nur eine Zeile ohne Steuerzeichen einfügen.",
                                          "Paste one line without control characters.")
                        continue
                    if len(value) + len(text) > max_length:
                        self._notice = tr("Die Eingabe ist zu lang.", "The input is too long.")
                        continue
                    value = value[:cursor] + text + value[cursor:]
                    cursor += len(text)
                    self._notice = ""
                elif event == "paste_overflow":
                    self._notice = tr("Der eingefügte Text ist zu lang.", "The pasted text is too long.")
        finally:
            self._input_snapshot = None
            self._restore_tty()

    def _draw_choices(self, before, options, selected):
        choices = [("> " if selected == k else "  ") + k + "  " + text for k, text in options]
        self._lines = before + [""] + choices
        self._choice_rows = tuple(choices)
        self._plain_page_stamp = None
        if self._screen:
            width, height = self._size()
            if width >= 18 and height >= 6:
                index = next((i for i, (k, _) in enumerate(options) if k == selected), 0)
                offset = sum(len(wrap_cells(row, width - 2)) for row in self._lines[:len(before)+1+index])
                if offset < self._scroll or offset >= self._scroll + max(1, height - 8):
                    self._scroll = max(0, offset - max(0, height - 9))

    def wait_status(self, help_text):
        """Refresh a pending recovery deadline while idle without touching the timer."""
        self._refresh = 1.0
        try:
            self.ask(tr("Enter aktualisiert", "Enter to refresh"), allow_restart=False, allow_back=False,
                     help_text=help_text, enter_label=tr("Aktualisieren", "Refresh"))
        finally:
            self._refresh = None

    def settings_menu(self, rows, rotate, help_text):
        """Use left/right to edit a choice in place. Plain input uses individual prompts."""
        self._edit_setting = rotate
        try:
            self.choose(rows, default="1", help_text=help_text, enter_label=tr("Prüfen", "Review"))
        finally:
            self._edit_setting = None

    def _needs_confirmation(self, event, allow_restart):
        return ((self.confirm_discard or self.confirm_exit) and
                (event in ("escape", "cancel") or (event == "f1" and allow_restart)))

    def _discard(self, restart, ctrl_c=False):
        saved = self._title, self._lines, self._notice, self._scroll, self._menu, self._edit_setting, self._syntax, self._input_snapshot, self._choice_rows
        self._syntax = False
        draft, final, refresh = self.confirm_discard, self.confirm_exit, self._refresh
        self.confirm_discard = self.confirm_exit = False
        self._refresh = self._edit_setting = None
        try:
            lines = []
            if ctrl_c:
                lines += [tr("Strg+C öffnet die Abbruchfrage in Fenster A.",
                             "Ctrl+C asks to stop setup in Window A."),
                          tr("1. Enter kehrt zur aktuellen Seite zurück.",
                             "1. Press Enter to return to the same screen. Your input is saved."),
                          tr("2. Text markieren. Bei Bedarf im Terminal Kopieren wählen.",
                             "2. Select the text. If needed, use Copy in your terminal menu."), ""]
            if draft:
                lines += [tr("Ein Abbruch verwirft die noch nicht übernommenen Eingaben.",
                             "Stopping now discards the choices in this draft."),
                          tr("Debian-Pakete und lokale Schlüssel bleiben erhalten.",
                             "Debian prerequisites and local keys stay in place.")]
            else:
                lines += [tr("HotStone ist installiert. Ein laufender Timer bleibt aktiv.",
                             "HotStone is installed. Any active recovery timer keeps running."),
                          tr("Lasse deine Serververbindung offen.", "Keep your working server connection open.")]
            lines += [tr("Wähle 2 nur zum Verlassen dieser Seite.",
                         "Choose 2 only if you intend to leave this screen.")]
            self.page(self._step, tr("Einrichtung verlassen?", "Leave setup?") if final else
                      tr("Eingaben verwerfen?", "Discard your choices?"), lines)
            action = tr("Neu beginnen", "Restart setup") if restart else tr("Zur Shell zurückkehren", "Return to the server shell")
            leave = self.choose([("1", tr("Weiterarbeiten", "Keep working")), ("2", action)],
                                default="1", allow_restart=False, allow_back=False) == "2"
            if leave and not restart:
                self.cancel_origin = "Ctrl+C" if ctrl_c else "Esc"
            return leave
        except Navigation as nav:
            if nav.action == "cancel" and self._last_event in ("escape", "cancel"):
                return False
            raise
        finally:
            self.confirm_discard, self.confirm_exit, self._refresh = draft, final, refresh
            self._title, self._lines, self._notice, self._scroll, self._menu, self._edit_setting, self._syntax, self._input_snapshot, self._choice_rows = saved
            self._plain_page_stamp = None

    def choose(self, options, label=None, default=None, help_text="", allow_back=True, allow_restart=True,
               enter_label=None):
        options = [(str(key), str(text)) for key, text in options]
        keys = [key for key, _ in options]
        if not options or len(set(keys)) != len(keys):
            raise ValueError("Choices must have distinct keys")
        if default is not None and str(default) not in keys:
            raise ValueError("Default is not one of the choices")
        default = str(default) if default is not None else ""
        if len(options) == 1 and default == keys[0]:
            self.ask(label or options[0][1], help_text=help_text, allow_back=allow_back,
                     allow_restart=allow_restart, enter_label=enter_label)
            return default
        before = self._lines
        self._menu = (before, options)
        self._draw_choices(before, options, default)
        self._plain_page_stamp = None
        try:
            while True:
                answer = self.ask(label or tr("Auswahl", "Choice"), default, help_text=help_text,
                                  allow_back=allow_back, allow_restart=allow_restart, max_length=80,
                                  enter_label=enter_label).strip()
                if answer in keys:
                    return answer
                self.notice(tr("Bitte wähle: ", "Please choose: ") + ", ".join(keys))
        finally:
            self._menu = None
            self._choice_rows = None
            self._lines = before
            self._plain_page_stamp = None

    def yes(self, label, default=False, help_text="", allow_back=True, allow_restart=True, enter_label=None):
        before = self._lines
        self._lines = before + [safe_text(label)]
        try:
            return self.choose([("1", tr("Ja", "Yes")), ("2", tr("Nein", "No"))],
                               default="1" if default else "2", help_text=help_text, allow_back=allow_back,
                               allow_restart=allow_restart, enter_label=enter_label) == "1"
        finally:
            self._lines = before

    def notice(self, text):
        self._notice = safe_text(text)
        if not self._screen:
            self._write(self._notice + "\n")
        elif self._input_snapshot:
            self._render(*self._input_snapshot)
        else:
            self._render()

    def log_view(self, text, title=None, syntax=False):
        """Show details without losing a form; P provides unmodified copy text.

        ``text`` must not contain secrets.  VT/control characters are removed
        from display.  P uses the same sanitised text but never wraps, prefixes,
        truncates or reformats command lines, so copying from scrollback is safe.
        """
        text = safe_text(text)
        if not self._tty:
            self._write("\n" + safe_text(title or tr("Details", "Details")) + "\n" + text + "\n")
            return
        saved = (self._step, self._title, self._lines, self._notice, self._scroll, self._input_snapshot,
                 self._progress, self._allow_cancel, self._plain_page_stamp, self._syntax)
        was_raw = self._raw
        progress = self._progress
        can_restart = not progress and (self._input_snapshot is None or self._input_snapshot[6])
        self._ensure_raw()
        self._title = safe_text(title or tr("Details", "Details"))
        self._lines = text.splitlines() + ["", tr("P: unveränderten Text zum Kopieren ausgeben",
                                                "P: print original text for copying")]
        self._notice = tr("Enter / F3: schließen · ↑↓: scrollen · P: Kopieransicht",
                          "Enter / F3: close · ↑↓: scroll · P: copy view")
        self._scroll = 0
        self._input_snapshot = None
        self._syntax = bool(syntax)
        try:
            if not self._screen:
                self._write("\n" + self._title + "\n" + text + "\n")
                self._write(tr("Enter: zurück\n", "Enter: return\n"))
            while True:
                if self._screen:
                    self._render(allow_back=not progress, allow_restart=can_restart,
                                 enter_label=tr("Schließen", "Close"), viewer=True)
                event, value = self._read_event()
                if event is None:
                    while event is None and (not self._screen or self._last_size == self._size()):
                        event, value = self._read_event()
                    if event is None:
                        continue
                if event in ("enter", "f3") or (event == "f2" and not progress):
                    return
                if not progress and self._needs_confirmation(event, can_restart):
                    if not self._discard(event == "f1", event == "cancel"):
                        self._ensure_raw()
                        continue
                if event in ("escape", "cancel", "eof"):
                    if progress:
                        if self._allow_cancel:
                            self._pending_action = "cancel"
                        return
                    raise Navigation("cancel")
                if event == "f1" and can_restart:
                    raise Navigation("restart")
                if event in ("up", "down", "pageup", "pagedown", "home", "end"):
                    if event == "home":
                        self._scroll = 0
                    elif event == "end":
                        self._scroll = self._max_scroll
                    else:
                        amount = {"up": -1, "down": 1, "pageup": -self._body_height, "pagedown": self._body_height}[event]
                        self._scroll = min(self._max_scroll, max(0, self._scroll + amount))
                if event == "text" and value.lower() == "p":
                    # The normal screen buffer is used intentionally so these
                    # exact original lines remain in the terminal scrollback.
                    self._write("\x1b[0m\x1b[?25h" if self._screen else "")
                    self._write("\r\n" + text.replace("\n", "\r\n") + "\r\n\r\n")
                    if syntax:
                        self._write(tr("1. In A den Block markieren. Bei Bedarf Kopieren wählen. Kein Strg+C.\r\n"
                                       "2. Enter zur Ansicht, dann erneut Enter zum Installer.\r\n",
                                       "1. In A select the block above. Use Copy if needed. Avoid Ctrl+C.\r\n"
                                       "2. Press Enter for the viewer, then Enter to return to the installer.\r\n"))
                    else:
                        self._write(tr("Enter: zum Installer zurück\r\n", "Enter: return to the installer\r\n"))
                    while True:
                        key, _ = self._read_event()
                        if key in ("enter", "f3") or (key == "f2" and not progress):
                            break
                        if not progress and self._needs_confirmation(key, can_restart):
                            if not self._discard(key == "f1", key == "cancel"):
                                self._ensure_raw()
                                break
                        if key in ("cancel", "escape", "eof"):
                            if progress:
                                if self._allow_cancel:
                                    self._pending_action = "cancel"
                                return
                            raise Navigation("cancel")
                        if key == "f1" and can_restart:
                            raise Navigation("restart")
        finally:
            (self._step, self._title, self._lines, self._notice, self._scroll, self._input_snapshot,
             self._progress, self._allow_cancel, self._plain_page_stamp, self._syntax) = saved
            if not was_raw:
                self._restore_tty()
            if self._screen and was_raw:
                if self._input_snapshot:
                    self._render(*self._input_snapshot)
                else:
                    self._render()

    def progress(self, step, title, lines, allow_cancel=True):
        self._closed = False
        self._scroll = 0
        self._notice = ""
        self._step = step
        self._title = safe_text(title)
        self._lines = [safe_text(line) for line in lines]
        self._progress = True
        self._input_snapshot = None
        self._syntax = False
        self._allow_cancel = bool(allow_cancel)
        self._ensure_raw()
        if self._screen:
            self._render(allow_back=False, allow_restart=False)
        else:
            self._plain_page_stamp = None
            self._plain_header(allow_back=False, allow_restart=False)

    def poll_action(self):
        """Return a request to the transaction owner; never interrupt its work."""
        if self._pending_action:
            action, self._pending_action = self._pending_action, None
            return action
        if not self._tty:
            return None
        self._ensure_raw()
        while True:
            event, value = self._read_event(timeout=0)
            # _read_event(0) processes buffered bytes but does not touch the fd.
            if event is None:
                ready, _, _ = select.select([self._fd], [], [], 0)
                if ready:
                    data = os.read(self._fd, 4096)
                    if not data:
                        return "cancel" if self._allow_cancel else None
                    self._buffer.extend(data)
                    continue
                if self._screen and self._last_size != self._size():
                    self._render(allow_back=False, allow_restart=False)
                return None
            if event in ("escape", "cancel", "eof"):
                if self._allow_cancel:
                    return "cancel"
                self._notice = tr("Dieser Vorgang wird zuerst kontrolliert abgeschlossen.",
                                  "This operation must first finish safely.")
            elif event == "f3":
                return "help"
            elif event in ("f1", "f2", "enter"):
                self._notice = tr("Während dieses Vorgangs ist diese Aktion gesperrt.",
                                  "This action is unavailable during the operation.")
            elif event in ("up", "down", "pageup", "pagedown"):
                amount = {"up": -1, "down": 1, "pageup": -self._body_height, "pagedown": self._body_height}[event]
                self._scroll = min(self._max_scroll, max(0, self._scroll + amount))
            if self._screen:
                self._render(allow_back=False, allow_restart=False)
