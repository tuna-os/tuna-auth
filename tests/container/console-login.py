#!/usr/bin/python3
"""One login through util-linux's login(1), for C1 in docs/test-plan-sssd.md. Run
as root. Standard library only.

  CONSOLE_PW=PASSWORD console-login.py USER shell|incorrect|refused

On a pseudo-terminal, where it starts login itself. For sssd-console.sh, in the
client containers.

  CONSOLE_PW=PASSWORD console-login.py --line PORT GETTY_PORT USER shell|incorrect|refused

At PORT (such as ttyS5), a serial port whose other end is GETTY_PORT (ttyS4). It
starts the packaged serial-getty@GETTY_PORT.service afresh and types USER at
agetty's prompt. For sssd-vm-guest.sh, in the VM. login's exit status is not
known here: a shell's session, or a refused login, has ended when agetty asks for
a user name again.

shell:      the user gets a shell, on this terminal and as USER, and leaves it.
incorrect:  "Login incorrect", and login asks for a user name again.
refused:    the password was right, but the account step refused the user.

Exits with 0 if that is what happened. Otherwise, or after its time limit, it
exits with 1 and prints why, and what was on the terminal.
"""

import os
import pty
import re
import select
import signal
import subprocess
import sys
import termios
import time
import tty

LIMIT = 18
# Includes the getty's start, and a session with systemd-logind.
LINE_LIMIT = 40
# The shell puts the words together, so its echo of this line is no answer.
QUESTION = "printf '%s-%s:%s:%s\\n' shell answer \"$(id -un)\" \"$(tty)\"\n"


class Failed(Exception):
    pass


class Login:
    limit = LIMIT
    # What login ends with when the account step refuses the user.
    refused_status = 1
    # What login asks for another user name with.
    prompt = "login: "

    def __init__(self, user):
        self.text = ""
        self.raw = ""  # only LineLogin's
        self.status = None
        self.deadline = time.monotonic() + self.limit
        # This end of the terminal stays open too: login closes its own for a
        # moment, and reading would fail meanwhile.
        self.master, self.slave = pty.openpty()
        self.tty = os.ttyname(self.slave)
        # Wide enough for the shell not to wrap QUESTION.
        termios.tcsetwinsize(self.slave, (24, 200))
        self.pid = os.fork()
        if self.pid == 0:
            try:
                os.close(self.master)
                os.login_tty(self.slave)
                # dumb: no escape sequences around the shell's prompt.
                env = {"PATH": "/usr/bin:/usr/sbin", "TERM": "dumb", "LC_ALL": "C"}
                os.execve("/usr/bin/login", ["login", user], env)
            except OSError as error:
                print(error, file=sys.stderr, flush=True)
            finally:
                os._exit(127)

    def begin(self):
        """login has the user name already."""

    def poll(self):
        """Sets the status once login has ended."""
        if self.status is None:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.status = os.waitstatus_to_exitcode(status)

    def read(self, seconds):
        """Whether there was output within that time."""
        if not select.select([self.master], [], [], seconds)[0]:
            return False
        self.text += os.read(self.master, 4096).decode(errors="replace").replace("\r", "")
        return True

    def wait_for(self, what, pattern, start=0):
        """The match for pattern in the output from start on, or None once login
        has ended without one."""
        while True:
            # Before the last look at the output, so that none is missed.
            self.poll()
            while self.read(0 if self.status is not None else 0.1):
                if time.monotonic() > self.deadline:
                    break
            match = re.compile(pattern, re.MULTILINE).search(self.text, start)
            if match or self.status is not None:
                return match
            if time.monotonic() > self.deadline:
                raise Failed(f"no {what} within {self.limit} s")

    def write(self, line):
        """Returns where the output after it starts."""
        start = len(self.text)
        os.write(self.master, line.encode())
        return start

    def leave(self):
        self.wait_for("end of the session", r"(?!)", self.write("exit\n"))
        if self.status != 0:
            raise Failed(f"login ended with status {self.status}, want 0")

    def end(self):
        if self.status is None:
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
        # Hangs up on a shell that is still there.
        os.close(self.slave)
        os.close(self.master)


class LineLogin(Login):
    """status stays None: nothing here says when login ends."""

    limit = LINE_LIMIT
    refused_status = None
    # agetty's and login's. The whole line: "Last login: " is no prompt.
    prompt = rf"^{re.escape(os.uname().nodename.split('.')[0])} login: "
    # Terminal control sequences, which systemd, agetty and bash send here: CSI,
    # then strings such as OSC, then the short ones. The hangup between two gettys
    # can cut one off: then it ends before the next control character.
    CONTROL = re.compile(
        r"\x1b(?:\[[0-?]*[ -/]*(?:[@-~]|(?=[\0-\x1f]))"
        r"|[\]PX^_][^\0-\x1f]*(?:\x07|\x1b\\|(?=[\0-\x06\x08-\x1a\x1c-\x1f]|\x1b[^\\]))"
        r"|[ -/]*(?:[0-OQ-WYZ\\`-~]|(?=[\0-\x1f])))"
    )

    def __init__(self, port, getty_port, user):
        self.text = ""
        self.raw = ""
        self.status = None
        self.deadline = time.monotonic() + self.limit
        self.user = user
        self.tty = f"/dev/{getty_port}"
        self.unit = f"serial-getty@{getty_port}.service"
        # Open before the getty starts, so that nothing it writes is lost.
        self.master = os.open(f"/dev/{port}", os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        # No echo: it would type the getty's own output back to it.
        tty.setraw(self.master)

    def systemctl(self, *args):
        left = max(self.deadline - time.monotonic(), 1)
        try:
            done = subprocess.run(
                ["systemctl", *args, self.unit], capture_output=True, text=True, timeout=left, check=False
            )
        except subprocess.TimeoutExpired:
            raise Failed(f"systemctl {args[0]} {self.unit}: not within {self.limit} s") from None
        if done.returncode != 0:
            raise Failed(f"systemctl {args[0]} {self.unit}: {done.stderr.strip()}")

    def begin(self):
        # A getty of its own for each login, not what the one before left.
        self.systemctl("stop")
        while self.read(0.3):
            if time.monotonic() > self.deadline:
                raise Failed(f"{self.tty} is not silent without its getty")
        self.text = self.raw = ""
        self.systemctl("start")
        self.wait_for("login prompt from agetty", self.prompt + r"\Z")
        self.write(self.user + "\n")

    def poll(self):
        pass

    def read(self, seconds):
        if not select.select([self.master], [], [], seconds)[0]:
            return False
        self.raw += os.read(self.master, 4096).decode(errors="replace")
        # A control sequence can arrive in parts: its start waits for the rest.
        text, escape, rest = self.CONTROL.sub("", self.raw).partition("\x1b")
        self.text += re.sub(r"[\r\a\0]", "", text)
        self.raw = escape + rest
        return True

    def write(self, line):
        # What the Enter key sends.
        return super().write(line.replace("\n", "\r"))

    def leave(self):
        self.wait_for("new login prompt after the session", self.prompt + r"\Z", self.write("exit\n"))

    def end(self):
        os.close(self.master)


def attempt(login, user, password, want):
    login.begin()
    # login drops what was typed before it asks.
    if not login.wait_for("password prompt", r"^Password: \Z"):
        raise Failed(f"login ended with status {login.status} before it asked for the password")
    start = login.write(password + "\n")
    # A shell's prompt, or login's for another user name.
    prompt = login.wait_for("shell, refusal or new login prompt", rf"({login.prompt}|[$#] )\Z", start)

    if prompt and not prompt[1].endswith("login: "):
        got = "shell"
    elif prompt and re.search(r"^Login incorrect$", login.text, re.MULTILINE):
        got = "incorrect"
    # login says "Login incorrect" for every failure of the authentication, and
    # PAM's own message, with status 1, for one in a later step. This message is
    # the account step's: pam_sss's session module is optional, and pam_unix's
    # has another one.
    elif (
        login.status == login.refused_status
        and re.search(r"^Permission denied$", login.text, re.MULTILINE)
        and "Login incorrect" not in login.text
    ):
        got = "refused"
    else:
        got = f"something else (login's status: {login.status})"
    if got != want:
        raise Failed(f"want {want}, got {got}")
    if want != "shell":
        return

    start = login.write(QUESTION)
    answer = login.wait_for("answer from the shell", r"^shell-answer:(.*)\n(?:.*\n)*.*[$#] \Z", start)
    if not answer:
        raise Failed("the shell ended without an answer")
    if answer[1] != f"{user}:{login.tty}":
        raise Failed(f"the shell answered '{answer[1]}', want '{user}:{login.tty}'")
    login.leave()


def main():
    args = sys.argv[1:]
    # Out of the environment before login starts.
    password = os.environ.pop("CONSOLE_PW")
    if args[0] == "--line":
        _, port, getty_port, user, want = args
        login = LineLogin(port, getty_port, user)
    else:
        user, want = args
        login = Login(user)
    try:
        attempt(login, user, password, want)
    except Failed as why:
        print(why)
        print("terminal:")
        print(login.text.replace(password, "[password]"))
        if login.raw:
            print("unfinished control sequence, and what followed:", repr(login.raw.replace(password, "[password]")))
        return 1
    finally:
        login.end()
    return 0


if __name__ == "__main__":
    sys.exit(main())
