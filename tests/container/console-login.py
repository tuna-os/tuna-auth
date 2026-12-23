#!/usr/bin/python3
"""One login through util-linux's login(1) on a pseudo-terminal, for C1 in
docs/test-plan-sssd.md. Run as root by sssd-console.sh in the client containers.
Standard library only.

  CONSOLE_PW=PASSWORD console-login.py USER shell|incorrect|refused

shell:      the user gets a shell, on this terminal and as USER, and leaves it.
incorrect:  "Login incorrect", and login asks for a user name again.
refused:    the password was right, but the account step refused the user.

Exits with 0 if that is what happened. Otherwise, or after LIMIT seconds, it
exits with 1 and prints why, and what was on the terminal.
"""

import os
import pty
import re
import select
import signal
import sys
import termios
import time

LIMIT = 18
# The shell puts the words together, so its echo of this line is no answer.
QUESTION = "printf '%s-%s:%s:%s\\n' shell answer \"$(id -un)\" \"$(tty)\"\n"


class Failed(Exception):
    pass


class Login:
    def __init__(self, user):
        self.text = ""
        self.status = None
        self.deadline = time.monotonic() + LIMIT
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
            if self.status is None:
                pid, status = os.waitpid(self.pid, os.WNOHANG)
                if pid:
                    self.status = os.waitstatus_to_exitcode(status)
            while self.read(0 if self.status is not None else 0.1):
                if time.monotonic() > self.deadline:
                    break
            match = re.compile(pattern, re.MULTILINE).search(self.text, start)
            if match or self.status is not None:
                return match
            if time.monotonic() > self.deadline:
                raise Failed(f"no {what} within {LIMIT} s")

    def write(self, line):
        """Returns where the output after it starts."""
        start = len(self.text)
        os.write(self.master, line.encode())
        return start

    def end(self):
        if self.status is None:
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
        # Hangs up on a shell that is still there.
        os.close(self.slave)
        os.close(self.master)


def attempt(login, user, password, want):
    # login drops what was typed before it asks.
    if not login.wait_for("password prompt", r"^Password: \Z"):
        raise Failed(f"login ended with status {login.status} before it asked for the password")
    start = login.write(password + "\n")
    # A shell's prompt, or login's for another user name.
    prompt = login.wait_for("shell, refusal or new login prompt", r"(login: |[$#] )\Z", start)

    if prompt and prompt[1] != "login: ":
        got = "shell"
    elif prompt and re.search(r"^Login incorrect$", login.text, re.MULTILINE):
        got = "incorrect"
    # login says "Login incorrect" for every failure of the authentication, and
    # PAM's own message, with status 1, for one in a later step. This message is
    # the account step's: pam_sss's session module is optional, and pam_unix's
    # has another one.
    elif (
        login.status == 1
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
    login.wait_for("end of the session", r"(?!)", login.write("exit\n"))
    if login.status != 0:
        raise Failed(f"login ended with status {login.status}, want 0")


def main():
    _, user, want = sys.argv
    # Out of the environment before login starts.
    password = os.environ.pop("CONSOLE_PW")
    login = Login(user)
    try:
        attempt(login, user, password, want)
    except Failed as why:
        print(why)
        print("terminal:")
        print(login.text.replace(password, "[password]"))
        return 1
    finally:
        login.end()
    return 0


if __name__ == "__main__":
    sys.exit(main())
