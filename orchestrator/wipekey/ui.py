import getpass
import shutil
import sys

RESET, BOLD, RED, GREEN, YELLOW, CYAN, INV = "\033[0m", "\033[1m", "\033[31;1m", "\033[32;1m", "\033[33;1m", "\033[36m", "\033[7m"
RESULT_COLOR = {"PURGE": GREEN, "CLEAR": YELLOW, "FAIL": RED, "INCOMPLETE": RED, "DRY-RUN": CYAN}


def color(text, c):
    return f"{c}{text}{RESET}"


def result(r):
    return color(r, RESULT_COLOR.get(r, BOLD))


class UI:
    def __init__(self, script=None):
        self.script = script

    @property
    def width(self):
        return max(80, shutil.get_terminal_size((100, 30)).columns)

    def clear(self):
        if self.script is None:
            sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()

    def header(self, title, sub=""):
        self.clear()
        print(color(f" WipeKey  -  {title} ".ljust(self.width - 1), INV))
        if sub:
            print(sub)
        print()

    def say(self, *a):
        print(*a)
        sys.stdout.flush()

    def warn(self, msg):
        self.say(color("! ", YELLOW) + msg)

    def error(self, msg):
        self.say(color("X ", RED) + msg)

    def ask(self, prompt, secret=False):
        if self.script is not None:
            if not self.script:
                raise EOFError("autotest script ran out of answers at: " + prompt)
            v = self.script.pop(0)
            self.say(prompt + ("*" * len(v) if secret else v))
            return v
        sys.stdout.flush()
        if secret:
            return getpass.getpass(prompt)
        return input(prompt)

    def pause(self, msg="Press Enter to continue."):
        self.ask(color(msg, BOLD) + " ")

    def yes(self, prompt):
        while True:
            v = self.ask(prompt + " [y/n] ").strip().lower()
            if v in ("y", "yes"):
                return True
            if v in ("n", "no"):
                return False

    def table(self, rows, headers):
        widths = [len(h) for h in headers]
        plain = [[str(c) for c in r] for r in rows]
        for r in plain:
            for i, c in enumerate(r):
                widths[i] = min(max(widths[i], len(_strip(c))), 40)
        line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
        self.say(color(line, BOLD))
        for r in plain:
            self.say("  ".join(_pad(c, widths[i]) for i, c in enumerate(r)))


def _strip(s):
    import re
    return re.sub(r"\033\[[0-9;]*m", "", s)


def _pad(s, w):
    vis = _strip(s)
    if len(vis) > w:
        return vis[: w - 1] + "~"
    return s + " " * (w - len(vis))
