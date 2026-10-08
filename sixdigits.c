/* sixdigits: time-based one-time passwords (RFC 6238) kept in one encrypted text file.
 *
 * Uses no library, including the C library. Codes use SHA-1, six digits, and 30 seconds.
 * Every cryptographic step uses HMAC-SHA1, which TOTP already requires.
 *
 * The file is ~/.sixdigits, or the one named by SIXDIGITS_FILE. It is Base32 text of:
 *   salt        16 random bytes, new for every save
 *   ciphertext  plaintext XOR keystream
 *   tag         first 16 bytes of HMAC-SHA1(key, salt + ciphertext)
 *
 * key        PBKDF2-HMAC-SHA1(passphrase, salt), 2097152 rounds, 20 bytes
 * keystream  HMAC-SHA1(key, n) for n = 0, 1, 2... as four little-endian bytes
 * plaintext  for each site: name length (1 byte), secret length (1 byte), name, secret
 */

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;

enum {
    SALT = 16, TAG = 16, DIGEST = 20,
    ROUNDS = 1 << 21,      /* PBKDF2 iterations */
    MAX_PASSPHRASE = 64,   /* one SHA-1 block */
    MAX_LINE = 160,
    MAX_SECRET = 64,
    MAX_TEXT = 1 << 16,
    MAX_BLOB = MAX_TEXT * 5 / 8,
    MAX_PATH_LENGTH = 1024
};

static u8 text[MAX_TEXT + 8], blob[MAX_BLOB + 8];
static char path[MAX_PATH_LENGTH + 8], temporary[MAX_PATH_LENGTH + 8];

static int length(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void copy(void *d, const void *s, int n) {
    for (int i = 0; i < n; i++) ((u8 *)d)[i] = ((const u8 *)s)[i];
}
static int same(const void *a, const void *b, int n) {
    for (int i = 0; i < n; i++) if (((u8 *)a)[i] != ((u8 *)b)[i]) return 0;
    return 1;
}
_Noreturn static void die(const char *message);

/* ---- Operating system ---- */

#if defined(_WIN32)

#define API __declspec(dllimport)
API void *GetStdHandle(u32);
API int ReadFile(void *, void *, u32, u32 *, void *);
API int WriteFile(void *, const void *, u32, u32 *, void *);
API void *CreateFileA(const char *, u32, u32, void *, u32, u32, void *);
API int FlushFileBuffers(void *);
API int CloseHandle(void *);
API int MoveFileExA(const char *, const char *, u32);
API u32 GetLastError(void);
API int GetConsoleMode(void *, u32 *);
API int SetConsoleMode(void *, u32);
API u32 GetEnvironmentVariableA(const char *, char *, u32);
API void GetSystemTimeAsFileTime(u64 *);
API char *GetCommandLineA(void);
API __declspec(noreturn) void ExitProcess(u32);
API int BCryptGenRandom(void *, u8 *, u32, u32);

#define HOME "USERPROFILE"
#define HOME_FILE "\\.sixdigits"
#define INVALID ((void *)-1)

static void *stream(int fd) { return GetStdHandle((u32)(-10 - fd)); }
_Noreturn static void quit(int code) { ExitProcess(code); }
static int input(u8 *c) { u32 n = 0; return ReadFile(stream(0), c, 1, &n, 0) && n; }
static void output(int fd, const void *s, int n) { u32 done; WriteFile(stream(fd), s, n, &done, 0); }
static void echo(int on) {
    u32 mode;
    if (GetConsoleMode(stream(0), &mode)) SetConsoleMode(stream(0), on ? mode | 4 : mode & ~4u);
}
static u64 now(void) { u64 t; GetSystemTimeAsFileTime(&t); return t / 10000000 - 11644473600ull; }
static void entropy(u8 *p) { if (BCryptGenRandom(0, p, SALT, 2)) die("No randomness"); }
static int environment(const char *name, char *out) {
    u32 n = GetEnvironmentVariableA(name, out, MAX_PATH_LENGTH);
    if (n >= MAX_PATH_LENGTH) die("Path is too long");
    return n;
}
static int load(void) {
    void *f = CreateFileA(path, 0x80000000, 1, 0, 3, 0, 0);
    u32 n = 0;
    if (f == INVALID) { if (GetLastError() != 2) die("Cannot read file"); return -1; }
    ReadFile(f, text, MAX_TEXT, &n, 0);
    CloseHandle(f);
    return n;
}
static int store(int n) {
    void *f = CreateFileA(temporary, 0x40000000, 0, 0, 2, 0, 0);
    u32 done = 0;
    int ok = f != INVALID && WriteFile(f, text, n, &done, 0) && (int)done == n && FlushFileBuffers(f);
    if (f != INVALID) CloseHandle(f);
    return ok && MoveFileExA(temporary, path, 9);
}

#else

#define HOME "HOME"
#define HOME_FILE "/.sixdigits"

#if defined(__APPLE__) && defined(__aarch64__)
enum { EXIT = 1, READ = 3, WRITE = 4, OPEN = 5, IOCTL = 54, FSYNC = 95, TIME = 116, RENAME = 128,
       RANDOM = 500, CREATE = 0x601, NO_FOLLOW = 0x100, GET_TERMINAL = 0x40487413, LOCAL_FLAGS = 24 };
#define SET_TERMINAL 0x80487414
static long call(long n, long a, long b, long c) {
    register long x16 asm("x16") = n, x0 asm("x0") = a, x1 asm("x1") = b, x2 asm("x2") = c;
    asm volatile("svc #0x80\n\tcneg x0, x0, cs" : "+r"(x0), "+r"(x1) : "r"(x16), "r"(x2) : "cc", "memory");
    return x0;
}
#elif defined(__linux__) && defined(__x86_64__)
enum { EXIT = 60, READ = 0, WRITE = 1, OPEN = 2, IOCTL = 16, FSYNC = 74, TIME = 96, RENAME = 82,
       RANDOM = 318, CREATE = 0x241, NO_FOLLOW = 0x20000, GET_TERMINAL = 0x5401, LOCAL_FLAGS = 12 };
#define SET_TERMINAL 0x5402
static long call(long n, long a, long b, long c) {
    long r;
    asm volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return r;
}
#else
#error "Supported targets: macOS arm64, Linux x86_64, Windows x86_64"
#endif

static char **variables;

_Noreturn static void quit(int code) { for (;;) call(EXIT, code, 0, 0); }
static int input(u8 *c) { return call(READ, 0, (long)c, 1) == 1; }
static void output(int fd, const void *s, int n) { call(WRITE, fd, (long)s, n); }
static void echo(int on) {
    u8 t[128];
    if (call(IOCTL, 0, GET_TERMINAL, (long)t) < 0) return;
    t[LOCAL_FLAGS] = on ? t[LOCAL_FLAGS] | 8 : t[LOCAL_FLAGS] & ~8;
    call(IOCTL, 0, SET_TERMINAL, (long)t);
}
static u64 now(void) { u64 t[2]; call(TIME, (long)t, 0, 0); return t[0]; }
static void entropy(u8 *p) { if (call(RANDOM, (long)p, SALT, 0) < 0) die("No randomness"); }
static int environment(const char *name, char *out) {
    int n = length(name);
    for (char **v = variables; *v; v++)
        if (same(*v, name, n) && (*v)[n] == '=') {
            int m = length(*v + n + 1);
            if (m >= MAX_PATH_LENGTH) die("Path is too long");
            copy(out, *v + n + 1, m);
            return m;
        }
    return 0;
}
static int load(void) {
    /* Saving replaces the file, which would silently detach a symbolic link. */
    long f = call(OPEN, (long)path, NO_FOLLOW, 0), n = 0, r;
    if (f < 0) { if (f != -2) die("Cannot read file"); return -1; }
    while ((r = call(READ, f, (long)(text + n), MAX_TEXT - n)) > 0) n += r;
    return n;
}
static int store(int n) {
    long f = call(OPEN, (long)temporary, CREATE, 0600);
    return f >= 0 && call(WRITE, f, (long)text, n) == n && call(FSYNC, f, 0, 0) >= 0
        && call(RENAME, (long)temporary, (long)path, 0) >= 0;
}

#endif

static void print(int fd, const char *s) { output(fd, s, length(s)); }
_Noreturn static void die(const char *message) { print(2, message); print(2, "\n"); quit(1); }

/* ---- HMAC-SHA1 ---- */

static u32 rotate(u32 x, int n) { return x << n | x >> (32 - n); }

static void compress(u32 *h, const u8 *p) {
    u32 w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; i++) {
        u32 f, t;
        w[i] = i < 16 ? (u32)p[4 * i] << 24 | p[4 * i + 1] << 16 | p[4 * i + 2] << 8 | p[4 * i + 3]
                      : rotate(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        if (i < 20) f = ((c ^ d) & b ^ d) + 0x5A827999;
        else if (i < 40) f = (b ^ c ^ d) + 0x6ED9EBA1;
        else if (i < 60) f = (b & c | (b | c) & d) + 0x8F1BBCDC;
        else f = (b ^ c ^ d) + 0xCA62C1D6;
        t = rotate(a, 5) + f + e + w[i];
        e = d; d = c; c = rotate(b, 30); b = a; a = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

/* k receives the SHA-1 state after the inner and the outer key block. */
static void set_key(u32 *k, const u8 *key, int n) {
    for (int pad = 0x36; pad <= 0x5c; pad += 0x5c - 0x36, k += 5) {
        u8 b[64];
        for (int i = 0; i < 64; i++) b[i] = (i < n ? key[i] : 0) ^ pad;
        k[0] = 0x67452301; k[1] = 0xEFCDAB89; k[2] = 0x98BADCFE; k[3] = 0x10325476; k[4] = 0xC3D2E1F0;
        compress(k, b);
    }
}

static void hmac(const u32 *k, const u8 *m, u32 n, u8 *out) {
    u8 t[DIGEST];
    for (int pass = 0; pass < 2; pass++, k += 5) {
        u32 h[5], i = 0;
        u8 b[64];
        copy(h, k, sizeof h);
        do {
            for (int j = 0; j < 64; j++, i++) b[j] = i < n ? m[i] : i == n ? 0x80 : 0;
            if (i >= n + 9) for (int j = 0; j < 4; j++) b[63 - j] = (n + 64) * 8 >> 8 * j;
            compress(h, b);
        } while (i < n + 9);
        for (int j = 0; j < DIGEST; j++) t[j] = h[j / 4] >> (24 - j % 4 * 8);
        m = t; n = DIGEST;
    }
    copy(out, t, DIGEST);
}

/* ---- File encryption: the salt is the first field of blob ---- */

static void derive(u32 *key, const u32 *passphrase) {
    u8 u[DIGEST], t[DIGEST];
    copy(u, blob, SALT);
    u[16] = u[17] = u[18] = 0; u[19] = 1;
    for (int i = 0; i < DIGEST; i++) t[i] = 0;
    for (int r = 0; r < ROUNDS; r++) {
        hmac(passphrase, u, DIGEST, u);
        for (int i = 0; i < DIGEST; i++) t[i] ^= u[i];
    }
    set_key(key, t, DIGEST);
}

static void crypt(const u32 *key, u8 *d, u32 n) {
    u8 s[DIGEST];
    for (u32 i = 0; i < n; i++) {
        u32 block = i / DIGEST;
        if (i % DIGEST == 0) hmac(key, (u8 *)&block, 4, s);
        d[i] ^= s[i % DIGEST];
    }
}

/* ---- Base32 ---- */

static int decode(u8 *out, const u8 *in, int n) {
    u32 bits = 0, count = 0;
    int size = 0;
    for (int i = 0; i < n; i++) {
        u32 c = in[i], v;
        if (c <= ' ' || c == '=' || c == '-') continue;
        v = (c | 32) - 'a';
        if (v > 25) { v = c - '2'; if (v > 5) return -1; v += 26; }
        bits = bits << 5 | v;
        count += 5;
        if (count >= 8) out[size++] = bits >> (count -= 8);
    }
    return size;
}

static int encode(u8 *out, const u8 *in, int n) {
    u32 bits = 0, count = 0;
    int size = 0;
    for (int i = 0; i < n || count; ) {
        if (count < 5 && i < n) { bits = bits << 8 | in[i++]; count += 8; }
        else if (count < 5) { bits <<= 5 - count; count = 5; }
        u32 v = bits >> (count -= 5) & 31;
        out[size++] = v < 26 ? 'A' + v : '2' + v - 26;
    }
    out[size++] = '\n';
    return size;
}

/* ---- Codes ---- */

/* record points at one site in the plaintext. */
static void generate(const u8 *record, u64 step, u8 *code) {
    u32 key[10];
    u8 counter[8], digest[DIGEST];
    for (int i = 8; i--; step >>= 8) counter[i] = step;
    set_key(key, record + 2 + record[0], record[1]);
    hmac(key, counter, 8, digest);
    u8 *p = digest + (digest[19] & 15);
    u32 value = (u32)(p[0] & 127) << 24 | p[1] << 16 | p[2] << 8 | p[3];
    for (int i = 6; i--; value /= 10) code[i] = '0' + value % 10;
}

#ifdef SCREEN
#include "screen.c"
#endif

/* ---- Command line ---- */

static int ask(const char *prompt, u8 *out, int limit) {
    int n = 0, valid = 1;
    u8 c;
    echo(0);
    print(2, prompt);
    while (input(&c) && c != '\n') {
        if (c == '\r') continue;
        if (c < 32 || c > 126 || n == limit) valid = 0;
        else out[n++] = c;
    }
    echo(1);
    print(2, "\n");
    if (!valid || !n) die("Input is empty, too long, or not plain ASCII");
    return n;
}

static void run(int argc, char **argv) {
    u32 passphrase[10], key[10];
    u8 line[MAX_LINE], again[MAX_LINE], digest[DIGEST], *data = blob + SALT, *record, *found = 0;
    u8 code[7];
    int add = argc == 3 && same(argv[1], "add", 4);
    int remove = argc == 3 && same(argv[1], "remove", 7);
    const char *name = argc > 1 ? argv[argc - 1] : "";
    int name_size = length(name), size = 0, n;

    if (argc > 3 || (argc == 3 && !add && !remove) || *name == '-' || name_size > 255 || (argc > 1 && !name_size))
        die("sixdigits               list names\n"
            "sixdigits NAME          show code\n"
            "sixdigits add NAME      add a site\n"
            "sixdigits remove NAME   remove a site");

    n = environment("SIXDIGITS_FILE", path);
    if (!n) {
        n = environment(HOME, path);
        if (!n || n > MAX_PATH_LENGTH - 8) die("No home directory");
        copy(path + n, HOME_FILE, sizeof HOME_FILE);
        n += sizeof HOME_FILE - 1;
    }
    copy(temporary, path, n);
    temporary[n] = '~';

    n = load();
    if (n < 0 && !add) die("No sites yet. Run: sixdigits add NAME");
    int line_size = ask("Passphrase: ", line, MAX_PASSPHRASE);
    set_key(passphrase, line, line_size);
    if (n < 0) {
        if (ask("Repeat passphrase: ", again, MAX_PASSPHRASE) != line_size || !same(line, again, line_size))
            die("Passphrases differ");
    } else {
        size = decode(blob, text, n) - SALT - TAG;
        if (size >= 0) {
            derive(key, passphrase);
            hmac(key, blob, SALT + size, digest);
        }
        if (size < 0 || !same(digest, data + size, TAG)) die("Wrong passphrase or damaged file");
        crypt(key, data, size);
    }

#ifdef SCREEN
    if (!name_size) screen(data, data + size);   /* returns only without a terminal */
#endif
    for (record = data; record < data + size; record += 2 + record[0] + record[1]) {
        if (!name_size) { output(1, record + 2, record[0]); print(1, "\n"); }
        else if (record[0] == name_size && same(record + 2, name, name_size)) { found = record; break; }
    }
    if (!name_size) return;
    if (add) {
        if (found) die("Name already exists");
        if (size + 2 + name_size + MAX_LINE > MAX_BLOB - SALT - TAG) die("File is full");
        n = ask("Secret: ", line, MAX_LINE);
        n = decode(record + 2 + name_size, line, n);
        if (n < 1 || n > MAX_SECRET) die("Secret is not valid base32");
        record[0] = name_size;
        record[1] = n;
        copy(record + 2, name, name_size);
        size += 2 + name_size + n;
        found = record;
    }
    if (!found) die("No such name");

    generate(found, now() / 30, code);
    code[6] = '\n';

    if (remove) {
        n = 2 + found[0] + found[1];
        size -= n;
        copy(found, found + n, data + size - found);
    }
    if (add || remove) {
        entropy(blob);
        derive(key, passphrase);
        crypt(key, data, size);
        hmac(key, blob, SALT + size, digest);
        copy(data + size, digest, TAG);
        if (!store(encode(text, blob, SALT + size + TAG))) die("Cannot write file");
    }
    if (!remove) output(1, code, 7);
}

/* ---- Entry points ---- */

#if defined(_WIN32)
void mainCRTStartup(void) {
    static char *argv[8], words[1 << 17];
    char *s = GetCommandLineA(), *d = words;
    int argc = 0;
    for (;;) {
        int quoted = 0;
        while (*s == ' ' || *s == '\t') s++;
        if (!*s || argc == 8) break;
        argv[argc++] = d;
        for (; *s && (quoted || (*s != ' ' && *s != '\t')); s++)
            if (*s == '"') quoted = !quoted;
            else *d++ = *s;
        if (*s) s++;
        *d++ = 0;
    }
    run(argc, argv);
    quit(0);
}
#elif defined(__APPLE__)
int main(int argc, char **argv, char **envp) {
    variables = envp;
    run(argc, argv);
    quit(0);
}
#else
__attribute__((used)) static void begin(long *stack) {
    char **argv = (char **)(stack + 1);
    variables = argv + *stack + 1;
    run(*stack, argv);
    quit(0);
}
__attribute__((naked, noreturn)) void _start(void) {
    asm("mov %rsp, %rdi\n\tand $-16, %rsp\n\tcall begin");
}
#endif
