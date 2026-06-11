#!/usr/bin/env python3
"""End-to-end test of a built sixdigits program.

Usage: test_end_to_end.py PROGRAM [RUNNER...]

RUNNER is an optional command prefix, such as wine. The test drives the program
only through its command line and data file. Expected codes and file contents
come from an independent implementation below, which is itself checked against
the published RFC 6238 values. The result is written to results/.
"""
import base64, hashlib, hmac, json, os, platform, stat, subprocess, sys, tempfile, time

ROUNDS = 1 << 21
MAX_TEXT = 1 << 16
PROGRAM = os.path.abspath(sys.argv[1])
COMMAND = sys.argv[2:] + [PROGRAM]
WINDOWS = PROGRAM.endswith(".exe")
PASSPHRASE = "correct horse battery"
DAMAGED = "Wrong passphrase or damaged file"
checks = []


def check(name, condition, detail=""):
    checks.append({"check": name, "passed": bool(condition)})
    print(("pass  " if condition else "FAIL  ") + name + (f"  {detail}" if not condition else ""), flush=True)


# ---- Independent implementation ----

def code_at(secret, moment, digits=6):
    mac = hmac.new(secret, int(moment // 30).to_bytes(8, "big"), hashlib.sha1).digest()
    start = mac[19] & 15
    value = int.from_bytes(mac[start:start + 4], "big") & 0x7FFFFFFF
    return str(value % 10 ** digits).zfill(digits)


def key_for(passphrase, salt):
    return hashlib.pbkdf2_hmac("sha1", passphrase.encode(), salt, ROUNDS, 20)


def keystream(key, size):
    blocks = (hmac.new(key, i.to_bytes(4, "little"), hashlib.sha1).digest() for i in range(size // 20 + 1))
    return b"".join(blocks)[:size]


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def unseal(text, passphrase=PASSPHRASE):
    text = "".join(text.split())
    blob = base64.b32decode(text + "=" * (-len(text) % 8))
    salt, body, tag = blob[:16], blob[16:-16], blob[-16:]
    key = key_for(passphrase, salt)
    assert hmac.new(key, salt + body, hashlib.sha1).digest()[:16] == tag, "tag"
    plain, records = xor(body, keystream(key, len(body))), []
    while plain:
        n, s = plain[0], plain[1]
        records.append((plain[2:2 + n].decode(), plain[2 + n:2 + n + s]))
        plain = plain[2 + n + s:]
    return records


def seal(records, passphrase=PASSPHRASE):
    plain = b"".join(bytes([len(n), len(s)]) + n.encode() + s for n, s in records)
    salt = os.urandom(16)
    key = key_for(passphrase, salt)
    body = xor(plain, keystream(key, len(plain)))
    tag = hmac.new(key, salt + body, hashlib.sha1).digest()[:16]
    return base64.b32encode(salt + body + tag).decode().rstrip("=") + "\n"


# ---- Driving the program ----

work = tempfile.mkdtemp(prefix="sixdigits-test-")
store = os.path.join(work, "store")


def native(path):
    return "Z:" + path.replace("/", "\\") if WINDOWS and os.name != "nt" else path


def run(*arguments, lines=(), file=store, environment=None):
    variables = dict(os.environ if environment is None else environment)
    if file:
        variables["SIXDIGITS_FILE"] = native(file)
    result = subprocess.run(COMMAND + list(arguments), input="".join(l + "\n" for l in lines).encode("latin-1"),
                            capture_output=True, env=variables, timeout=120)
    return result.returncode, result.stdout.decode().replace("\r", ""), result.stderr.decode(errors="replace")


def read(path=store):
    with open(path, newline="") as f:
        return f.read()


def write(text, path=store):
    with open(path, "w", newline="") as f:
        f.write(text)


def shows_code(name, secret, *arguments, lines):
    before = code_at(secret, time.time())
    status, out, err = run(*arguments, lines=lines)
    after = code_at(secret, time.time())
    check(name, status == 0 and out in (before + "\n", after + "\n"), (status, out, err, before, after))


def fails(name, message, *arguments, lines=(), file=store):
    before = read(file) if os.path.isfile(file) and os.access(file, os.R_OK) else None
    status, out, err = run(*arguments, lines=lines, file=file)
    after = read(file) if os.path.isfile(file) and os.access(file, os.R_OK) else None
    check(name, status == 1 and out == "" and message in err and before == after, (status, out, err))


# The reference itself, against RFC 6238 appendix B (SHA-1).
for moment, expected in ((59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                         (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")):
    check(f"reference code at {moment}", code_at(b"12345678901234567890", moment, 8) == expected)

# First use.
fails("no file yet", "No sites yet", "github")
fails("repeat differs", "Passphrases differ", "add", "github", lines=[PASSPHRASE, "other", "JBSWY3DPEHPK3PXP"])
fails("empty passphrase", "Input is empty", "add", "github", lines=["", "", "JBSWY3DPEHPK3PXP"])
fails("passphrase of 65 characters", "Input is empty, too long", "add", "github", lines=["x" * 65] * 2 + ["JBSWY3DPEHPK3PXP"])
fails("non-ASCII passphrase", "not plain ASCII", "add", "github", lines=["p\xe4ss"] * 2 + ["JBSWY3DPEHPK3PXP"])
check("no file after failures", not os.path.exists(store))

fails("overlong path", "Path is too long", "add", "x", lines=[PASSPHRASE, PASSPHRASE, "JBSWY3DPEHPK3PXP"], file=store + "x" * 1024)

# Adding sites. The lengths cover the SHA-1 block boundaries of the key.
hello = base64.b32decode("JBSWY3DPEHPK3PXP")
expected = [("github", hello)]
shows_code("add the first site", hello, "add", "github", lines=[PASSPHRASE, PASSPHRASE, "JBSWY3DPEHPK3PXP"])
check("file holds only base32 text", set(read()) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567\n"))
check("file opens independently", unseal(read()) == expected)
check("no temporary file left", os.listdir(work) == ["store"], os.listdir(work))
if not WINDOWS:
    check("file is private", stat.S_IMODE(os.stat(store).st_mode) == 0o600)

salts = {read()[:24]}
for size in (1, 16, 20, 32, 35, 55, 63, 64):
    secret, name = os.urandom(size), f"site{size}"
    typed = base64.b32encode(secret).decode()
    if size == 20:
        typed = " ".join(typed[i:i + 4].lower() for i in range(0, len(typed), 4))
    shows_code(f"add a secret of {size} bytes", secret, "add", name, lines=[PASSPHRASE, typed])
    expected.append((name, secret))
    salts.add(read()[:24])
check("file opens independently with many sites", unseal(read()) == expected)
check("every save uses a new salt", len(salts) == 9)

# Reading.
for name, secret in (expected[0], expected[3], expected[-1]):
    shows_code(f"show {name}", secret, name, lines=[PASSPHRASE])
status, out, err = run(lines=[PASSPHRASE])
check("list names", status == 0 and out.split("\n") == [n for n, _ in expected] + [""], (status, out, err))

# Refusals leave the file as it was.
fails("wrong passphrase", DAMAGED, "github", lines=["wrong"])
fails("wrong passphrase on add", DAMAGED, "add", "new", lines=["wrong", "JBSWY3DPEHPK3PXP"])
fails("unknown name", "No such name", "git", lines=[PASSPHRASE])
fails("remove unknown name", "No such name", "remove", "nothing", lines=[PASSPHRASE])
fails("duplicate name", "Name already exists", "add", "github", lines=[PASSPHRASE, "JBSWY3DPEHPK3PXP"])
fails("secret that is not base32", "Secret is not valid", "add", "new", lines=[PASSPHRASE, "JBSWY3DP1HPK3PXP"])
fails("secret of 65 bytes", "Secret is not valid", "add", "new", lines=[PASSPHRASE, base64.b32encode(b"x" * 65).decode()])
fails("secret with no data", "Secret is not valid", "add", "new", lines=[PASSPHRASE, "===="])
for arguments in (["--help"], ["frob", "x"], ["add", "a", "b"], [""], ["add", "n" * 256]):
    fails(f"usage for {[a[:8] for a in arguments]}", "list names", *arguments)

# A file that was copied through other tools.
good = read()
write("\r\n".join(good.strip().lower()[i:i + 40] for i in range(0, len(good), 40)) + "\r\n\r\n")
shows_code("file with wrapped lower-case lines", hello, "github", lines=[PASSPHRASE])
for position in (0, 30, len(good) // 2, len(good) - 3):
    write(good[:position] + ("A" if good[position] != "A" else "B") + good[position + 1:])
    fails(f"file changed at {position}", DAMAGED, "github", lines=[PASSPHRASE])
for size in (0, 1, 40, 52, len(good) // 2):
    write(good[:size])
    fails(f"file cut to {size}", DAMAGED, "add", "new", lines=[PASSPHRASE, "JBSWY3DPEHPK3PXP"])
write("not base32! " + good)
fails("file with other text", DAMAGED, "github", lines=[PASSPHRASE])

# Removing.
write(good)
for index in (4, 0, -1):
    name, _ = expected.pop(index)
    status, out, err = run("remove", name, lines=[PASSPHRASE])
    check(f"remove {name}", status == 0 and out == "" and unseal(read()) == expected, (status, out, err))
fails("removed name is gone", "No such name", "github", lines=[PASSPHRASE])

# Size limits.
write(seal([("a", b"k" * 20)]))
shows_code("file made by another program", b"k" * 20, "a", lines=[PASSPHRASE])
room = MAX_TEXT * 5 // 8 - 32
many, used = [], 0
while used + 255 + 2 + 64 <= room:
    many.append((f"{len(many):0255d}", b"k" * 64))
    used += 255 + 2 + 64
write(seal(many))
shows_code("file near the size limit", b"k" * 64, many[-1][0], lines=[PASSPHRASE])
fails("add to a full file", "File is full", "add", "z" * 255, lines=[PASSPHRASE, "JBSWY3DPEHPK3PXP"])
write(seal(many * 2))
fails("file over the size limit", DAMAGED, many[0][0], lines=[PASSPHRASE])
write("A" * 300000)
fails("very large file", DAMAGED, "x", lines=[PASSPHRASE])

# File system problems.
fails("missing directory", "Cannot", "add", "x", lines=[PASSPHRASE, PASSPHRASE, "JBSWY3DPEHPK3PXP"],
      file=os.path.join(work, "missing", "store"))
if not WINDOWS and os.geteuid():
    write(good)
    os.chmod(store, 0)
    fails("unreadable file is not replaced", "Cannot read file", "add", "x", lines=[PASSPHRASE, PASSPHRASE, "JBSWY3DPEHPK3PXP"])
    os.chmod(store, 0o600)
    check("unreadable file kept its contents", read() == good)
    link = os.path.join(work, "link")
    os.symlink(store, link)
    fails("symbolic link is refused", "Cannot read file", "add", "x", lines=[PASSPHRASE, "JBSWY3DPEHPK3PXP"], file=link)
    check("symbolic link is kept", os.path.islink(link))
    home = os.path.join(work, "home")
    os.mkdir(home)
    status, out, err = run("add", "x", lines=[PASSPHRASE, PASSPHRASE, "JBSWY3DPEHPK3PXP"], file=None, environment={"HOME": home})
    check("default file is in the home directory", status == 0 and os.listdir(home) == [".sixdigits"], (status, out, err))

    # A real terminal must not show what is typed, and must get its echo back.
    import pty, termios
    master, slave = pty.openpty()
    process = subprocess.Popen(COMMAND + ["github"], stdin=slave, stdout=slave, stderr=slave, env={"SIXDIGITS_FILE": store})
    time.sleep(0.3)
    hidden = not termios.tcgetattr(slave)[3] & termios.ECHO
    os.write(master, PASSPHRASE.encode() + b"\n")
    process.wait(timeout=60)
    restored = bool(termios.tcgetattr(slave)[3] & termios.ECHO)
    screen = os.read(master, 4096).decode()
    check("terminal hides the passphrase", hidden and PASSPHRASE not in screen, screen)
    check("terminal echo returns", restored)

failed = [c["check"] for c in checks if not c["passed"]]
here = os.path.dirname(os.path.abspath(__file__))
os.makedirs(os.path.join(here, "results"), exist_ok=True)
with open(PROGRAM, "rb") as f:
    data = f.read()
name = os.path.basename(os.path.dirname(PROGRAM))
with open(os.path.join(here, "results", name + ".json"), "w") as f:
    json.dump({"program": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
               "runner": sys.argv[2:], "system": platform.platform(), "date": time.strftime("%Y-%m-%d"),
               "passed": len(checks) - len(failed), "failed": failed, "checks": checks}, f, indent=1)
    f.write("\n")
print(f"{len(checks) - len(failed)} passed, {len(failed)} failed")
sys.exit(bool(failed))
