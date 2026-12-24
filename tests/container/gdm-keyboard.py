#!/usr/bin/python3
"""A virtual keyboard that types into GDM's greeter, for C1 in
docs/test-plan-sssd.md. Run as root in the VM, by sssd-vm-guest.sh. Standard
library only; needs the uinput module. US layout.

It makes the keyboard, says "ready", and then reads one command per line from
standard input, answering "done" after each:

  type TEXT   types TEXT, then Enter
  esc         presses Escape

The text comes in on standard input, so that no password is in an argument. The
keyboard stays until the input ends: one that exists only while it types would be
gone before the compositor has opened it.
"""

import fcntl
import os
import struct
import subprocess
import sys
import time

EV_SYN, EV_KEY = 0, 1
UI_DEV_CREATE, UI_DEV_DESTROY = 0x5501, 0x5502
UI_DEV_SETUP, UI_SET_EVBIT, UI_SET_KEYBIT = 0x405C5503, 0x40045564, 0x40045565
BUS_USB = 3

KEY_ESC, KEY_ENTER, KEY_LEFTSHIFT = 1, 28, 42
# The keys of each row, from its first key code on: without and with Shift.
ROWS = (
    (2, "1234567890-=", "!@#$%^&*()_+"),
    (16, "qwertyuiop[]", "QWERTYUIOP{}"),
    (30, "asdfghjkl;'`", 'ASDFGHJKL:"~'),
    (43, "\\zxcvbnm,./", "|ZXCVBNM<>?"),
)
KEYS = {" ": (57, False), "\n": (KEY_ENTER, False)}
for first, plain, shifted in ROWS:
    for offset, (low, high) in enumerate(zip(plain, shifted)):
        KEYS[low] = (first + offset, False)
        KEYS[high] = (first + offset, True)


def strokes(text):
    """(key code, 1 for press or 0 for release) for typing text."""
    for character in text:
        code, shift = KEYS[character]
        if shift:
            yield KEY_LEFTSHIFT, 1
        yield code, 1
        yield code, 0
        if shift:
            yield KEY_LEFTSHIFT, 0


def event(device, kind, code, value):
    # struct input_event; the kernel sets the time.
    os.write(device, struct.pack("llHHi", 0, 0, kind, code, value))


def press(device, events):
    for code, down in events:
        event(device, EV_KEY, code, down)
        event(device, EV_SYN, 0, 0)
        # Not faster than a compositor reads.
        time.sleep(0.01)


def main():
    device = os.open("/dev/uinput", os.O_WRONLY | os.O_NONBLOCK)
    fcntl.ioctl(device, UI_SET_EVBIT, EV_KEY)
    for code in {KEY_ESC, KEY_LEFTSHIFT, *(code for code, _ in KEYS.values())}:
        fcntl.ioctl(device, UI_SET_KEYBIT, code)
    # struct uinput_setup: the IDs, the name, and no force feedback.
    fcntl.ioctl(device, UI_DEV_SETUP, struct.pack("HHHH80sI", BUS_USB, 1, 1, 1, b"tunatest keyboard", 0))
    fcntl.ioctl(device, UI_DEV_CREATE)
    # Until udev has given it to the seat.
    subprocess.run(["udevadm", "settle", "--timeout=30"], check=True, timeout=40)
    print("ready", flush=True)
    for line in sys.stdin:
        command, _, text = line.rstrip("\n").partition(" ")
        if command == "type":
            press(device, strokes(text + "\n"))
        elif command == "esc":
            press(device, [(KEY_ESC, 1), (KEY_ESC, 0)])
        else:
            sys.exit(f"unknown command {command!r}")
        print("done", flush=True)
    fcntl.ioctl(device, UI_DEV_DESTROY)


if __name__ == "__main__":
    main()
