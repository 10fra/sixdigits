#!/usr/bin/env python3
"""End-to-end test of the screen in a built sixdigits-tui program.

Usage: test_screen_end_to_end.py PROGRAM

Runs the program inside tmux, presses keys, and reads the screen back. Expected
codes come from an independent implementation below. Needs tmux. The result is
written to results/.
"""
import base64, hashlib, hmac, json, os, platform, re, subprocess, sys, tempfile, time

ROUNDS = 1 << 21
PROGRAM = os.path.abspath(sys.argv[1])
PASSPHRASE = "correct horse battery"
SOCKET = f"sixdigits-{os.getpid()}"
work = tempfile.mkdtemp(prefix="sixdigits-tui-")
checks = []


def check(name, condition, detail=""):
    checks.append({"check": name, "passed": bool(condition)})
    print(("pass  " if condition else "FAIL  ") + name + (f"\n{detail}" if not condition else ""), flush=True)


# ---- Independent implementation of the code and the file ----

def code_at(secret, moment):
    mac = hmac.new(secret, int(moment // 30).to_bytes(8, "big"), hashlib.sha1).digest()
    start = mac[19] & 15
    return str((int.from_bytes(mac[start:start + 4], "big") & 0x7FFFFFFF) % 10 ** 6).zfill(6)


def seal(records):
    plain = b"".join(bytes([len(n), len(s)]) + n.encode() + s for n, s in records)
    salt = os.urandom(16)
    key = hashlib.pbkdf2_hmac("sha1", PASSPHRASE.encode(), salt, ROUNDS, 20)
    stream = b"".join(hmac.new(key, i.to_bytes(4, "little"), hashlib.sha1).digest() for i in range(len(plain) // 20 + 1))
    body = bytes(a ^ b for a, b in zip(plain, stream))
    tag = hmac.new(key, salt + body, hashlib.sha1).digest()[:16]
    return base64.b32encode(salt + body + tag).decode().rstrip("=") + "\n"


def file_for(name, records):
    path = os.path.join(work, name)
    with open(path, "w") as f:
        f.write(seal(records))
    return path


# ---- Driving a terminal ----

def tmux(*arguments):
    return subprocess.run(["tmux", "-L", SOCKET, "-f", "/dev/null", *arguments], capture_output=True, text=True)


def screen(escapes=False):
    return tmux("capture-pane", "-p", *(["-e"] if escapes else [])).stdout


def press(*keys):
    tmux("send-keys", *keys)
    time.sleep(0.6)


def type_text(text):
    tmux("send-keys", "-l", text)
    time.sleep(0.6)


def wait_for(pattern, seconds=15):
    end = time.time() + seconds
    while time.time() < end:
        if re.search(pattern, screen(), re.M):
            return True
        time.sleep(0.1)
    return False


def shell(width=80, rows=24):
    tmux("kill-server")
    time.sleep(0.2)
    subprocess.run(["tmux", "-L", SOCKET, "-f", "/dev/null", "new-session", "-d", "-x", str(width), "-y", str(rows),
                    "env", "PS1=ready$ ", "ENV=", "sh"], check=True)
    tmux("set-option", "-s", "set-clipboard", "on")
    wait_for("^ready")


def launch(path, after="; echo status=$?"):
    tmux("send-keys", "-l", f"clear; SIXDIGITS_FILE='{path}' '{PROGRAM}'{after}")
    press("Enter")
    return wait_for("Passphrase:")


def unlock(path, after="; echo status=$?"):
    launch(path, after)
    type_text(PASSPHRASE)
    press("Enter")
    return wait_for(r"^ \d{6}  ")


def rows():
    return re.findall(r"^ (\d{6})  (.*?) *$", screen(), re.M)


def selected():
    found = re.search(r"\x1b\[[0-9;]*7m(.*)", screen(True))
    return re.sub(r"\x1b\[[0-9;]*m", "", found.group(1)).split()[1] if found else None


def settle():
    """Wait until the current code has at least eight seconds left."""
    while time.time() % 30 > 22:
        time.sleep(0.2)


sites = [(n, os.urandom(20)) for n in ("github", "gitlab", "google", "hetzner", "Proton Mail", "x")]
secrets = dict(sites)
small = file_for("small", sites)
before = open(small).read()

try:
    # Refusals.
    shell()
    launch(os.path.join(work, "absent"), "; echo status=$?")
    wait_for("status=")
    check("missing file", "No sites yet" in screen() and "status=1" in screen(), screen())
    launch(small)
    type_text("wrong")
    check("passphrase is hidden", "wrong" not in screen(), screen())
    press("Enter")
    wait_for("status=")
    check("wrong passphrase", "Wrong passphrase" in screen() and "status=1" in screen(), screen())
    result = subprocess.run([PROGRAM], input=PASSPHRASE + "\n", env={"SIXDIGITS_FILE": small}, capture_output=True, text=True, timeout=60)
    check("without a terminal it lists names", result.returncode == 0 and result.stdout.split("\n") == [n for n, _ in sites] + [""], result)

    # The download works alone: add a site, then open the screen.
    fresh = os.path.join(work, "fresh")
    launch(fresh, " add first; echo status=$?")
    for text in (PASSPHRASE, PASSPHRASE, "JBSWY3DPEHPK3PXP"):
        type_text(text)
        press("Enter")
    wait_for("status=")
    settle()
    unlock(fresh)
    check("a site added by the same program", rows() == [(code_at(base64.b32decode("JBSWY3DPEHPK3PXP"), time.time()), "first")], screen())
    press("Escape")

    # The list.
    settle()
    check("opens", unlock(small), screen())
    check("every site with its code", rows() == [(code_at(s, time.time()), n) for n, s in sites], screen())
    check("hint is shown", "type to find" in screen().split("\n")[0], screen())
    check("first site is selected", selected() == "github", screen(True))

    # The clock: the underlined digits of an unselected row.
    for _ in range(4):
        time.sleep(5)
        moment = time.time()
        if moment % 5 < 1 or moment % 5 > 4.5:
            time.sleep(1.5)
            moment = time.time()
        row = next(l for l in screen(True).split("\n") if "gitlab" in l)
        underlined = re.search(r"\x1b\[[0-9;]*4m(\d*)", row).group(1)
        check(f"clock with {30 - int(moment % 30)} s left", len(underlined) == 6 - int(moment % 30) // 5, repr(row))
    time.sleep(31 - time.time() % 30 + 0.5)
    check("codes change without a key", rows() == [(code_at(s, time.time()), n) for n, s in sites], screen())

    # Finding and choosing.
    type_text("git")
    check("typing narrows the list", [n for _, n in rows()] == ["github", "gitlab"], screen())
    check("hint goes away", "type to find" not in screen() and screen().startswith(" git"), screen())
    press("Down")
    check("down selects the next site", selected() == "gitlab", screen(True))
    press("Down")
    check("down stops at the end", selected() == "gitlab", screen(True))
    press("Up")
    press("Up")
    check("up stops at the start", selected() == "github", screen(True))
    press("Tab")
    check("tab selects the next site", selected() == "gitlab", screen(True))
    for key in ("DC", "NPage", "F5"):
        tmux("send-keys", key)
    time.sleep(1)
    check("unused keys do nothing", screen().startswith(" git\n"), screen())
    for _ in "git":
        press("BSpace")
    press("BSpace")
    check("backspace restores the list", len(rows()) == 6, screen())
    type_text("proton m")
    check("case and spaces are handled", [n for _, n in rows()] == ["Proton Mail"], screen())
    type_text("zz")
    press("Enter")
    check("enter without a match does nothing", rows() == [] and "status" not in screen(), screen())
    for _ in range(10):
        press("BSpace")
    type_text("o" * 60)
    check("long filter is limited", screen().startswith(" " + "o" * 32 + "\n"), screen())
    for _ in range(32):
        tmux("send-keys", "BSpace")
    time.sleep(1)
    settle()
    type_text("hetz")
    press("Enter")
    wait_for("status=")
    code = code_at(secrets["hetzner"], time.time())
    check("enter prints the code", re.search(rf"^{code}\nstatus=0$", screen(), re.M), screen())
    check("enter copies the code", tmux("show-buffer").stdout == code, tmux("show-buffer"))
    check("screen is restored", "type to find" not in screen() and "hetzner" not in screen(), screen())
    type_text("echo visible")
    check("terminal echo returns", "echo visible" in screen(), screen())
    press("C-u")

    # Leaving without a code.
    for key in ("Escape", "C-c", "C-s"):
        unlock(small)
        press(key)
        wait_for("status=")
        check(f"{key} leaves without a code", "status=1" in screen() and not re.search(r"^\d{6}$", screen(), re.M), screen())

    # Codes never go to a redirected standard error.
    log = os.path.join(work, "log")
    tmux("send-keys", "-l", f"clear; SIXDIGITS_FILE='{small}' '{PROGRAM}' 2> {log}; echo status=$?")
    press("Enter")
    type_text(PASSPHRASE)
    press("Enter")
    wait_for("status=")
    check("no screen in a redirected error stream", "github" in screen() and not re.search(r"\d{6}", open(log).read()), open(log).read())

    # A pipe gets the code and nothing else.
    settle()
    target = os.path.join(work, "piped")
    unlock(small, f" > {target}; echo status=$?")
    press("Enter")
    wait_for("status=")
    check("a pipe gets only the code", open(target).read() == code_at(secrets["github"], time.time()) + "\n", open(target).read())

    # More sites than rows, and a long name.
    large = file_for("large", [(f"site{i:03}", os.urandom(20)) for i in range(60)] + [("z" * 255, os.urandom(20))])
    shell(60, 12)
    unlock(large)
    check("list fits a small window", [n for _, n in rows()] == [f"site{i:03}" for i in range(9)] and "type to find" in screen(), screen())
    for _ in range(25):
        tmux("send-keys", "Down")
    time.sleep(1.5)
    check("list scrolls to the selection", selected() == "site025" and rows()[-1][1] == "site025", screen())
    tmux("resize-window", "-x", "50", "-y", "8")
    press("Down")
    check("list follows a new window size", selected() == "site026" and len(rows()) == 5 and "type to find" in screen(), screen())
    type_text("zzz")
    check("a long name does not wrap", len(rows()) == 1 and len([l for l in screen().split("\n") if l.strip()]) == 2, screen())
    press("Escape")

    # Left alone, it closes after two minutes.
    unlock(small)
    start = time.time()
    closed = wait_for("status=", 140)
    check("closes when left alone", closed and 110 < time.time() - start < 140, time.time() - start)
    check("data file is never changed", open(small).read() == before)
finally:
    tmux("kill-server")

failed = [c["check"] for c in checks if not c["passed"]]
here = os.path.dirname(os.path.abspath(__file__))
os.makedirs(os.path.join(here, "results"), exist_ok=True)
with open(PROGRAM, "rb") as f:
    data = f.read()
name = "screen-" + platform.system().lower()
with open(os.path.join(here, "results", name + ".json"), "w") as f:
    json.dump({"program": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
               "system": platform.platform(), "date": time.strftime("%Y-%m-%d"),
               "passed": len(checks) - len(failed), "failed": failed, "checks": checks}, f, indent=1)
    f.write("\n")
print(f"{len(checks) - len(failed)} passed, {len(failed)} failed")
sys.exit(bool(failed))
