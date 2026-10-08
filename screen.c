/* The screen of sixdigits-tui. sixdigits.c includes this file when SCREEN is defined.
 *
 * It only reads the sites. It draws on standard error and prints the chosen code on
 * standard output, so "sixdigits | pbcopy" works. The underline below each code is
 * the clock: it loses one digit every five seconds.
 */

typedef unsigned short u16;

/* Arrow keys share their value with a control key: Ctrl-P and Tab. */
enum { UP = 16, DOWN = 9, IDLE = 600 /* waits of 0.2 s, so two minutes */, MAX_FILTER = 32 };

static u8 frame[1 << 16];

/* ---- Terminal ---- */

#if defined(_WIN32)

API u32 WaitForSingleObject(void *, u32);
API int ReadConsoleInputA(void *, void *, u32, u32 *);
API int GetConsoleScreenBufferInfo(void *, void *);

static int raw(int on) {
    static u32 in, out;
    if (on && !(GetConsoleMode(stream(0), &in) && GetConsoleMode(stream(2), &out))) return 0;
    if (!SetConsoleMode(stream(2), on ? out | 5 : out)) return 0;
    SetConsoleMode(stream(0), on ? 0 : in);
    return 1;
}

static int height(void) {
    struct { u16 skip[6], top, right, bottom, rest[2]; } s;
    return GetConsoleScreenBufferInfo(stream(2), &s) ? s.bottom - s.top + 1 : 0;
}

static int key(void) {
    struct { u32 type, down; u16 repeat, code, scan; u8 c, skip; u32 control; } e;
    u32 n;
    while (!WaitForSingleObject(stream(0), 200) && ReadConsoleInputA(stream(0), &e, 1, &n)) {
        if ((e.type & 0xFFFF) != 1 || !e.down) continue;
        if (e.code == 38) return UP;
        if (e.code == 40) return DOWN;
        if (e.c) return e.c;
    }
    return 0;
}

#else

#if defined(__APPLE__)
enum { GET_SIZE = 0x40087468, MINIMUM = 48, TIMEOUT = 49 };
#else
enum { GET_SIZE = 0x5413, MINIMUM = 23, TIMEOUT = 22 };
#endif

static int raw(int on) {
    static u8 old[128];
    u8 t[128];
    if (on && call(IOCTL, 0, GET_TERMINAL, (long)old) < 0) return 0;
    copy(t, old, sizeof t);
    if (on) {
        /* Byte 1 holds the flow control flags, so Ctrl-S cannot stop the screen. */
        t[1] = t[LOCAL_FLAGS] = t[LOCAL_FLAGS + 1] = t[MINIMUM] = 0;
        t[TIMEOUT] = 2;
    }
    call(IOCTL, 0, SET_TERMINAL, (long)t);
    return 1;
}

static int height(void) {
    u16 s[4];
    return call(IOCTL, 2, GET_SIZE, (long)s) < 0 ? 0 : s[0];
}

static int key(void) {
    u8 c;
    if (!input(&c)) return 0;
    if (c != 27 || !input(&c)) return c;
    do if (!input(&c)) return 27; while (c < 64);   /* the last byte of a key sequence */
    return c == 'A' ? UP : c == 'B' ? DOWN : 255;
}

#endif

static int matches(const u8 *record, const u8 *filter, int n) {
    for (int i = 0; i + n <= record[0]; i++) {
        int j = 0;
        while (j < n && !((record[2 + i + j] ^ filter[j]) & ~32)) j++;
        if (j == n) return 1;
    }
    return 0;
}

/* ---- Screen ---- */

static u8 *put(u8 *o, const char *s) {
    while (*s) *o++ = *s++;
    return o;
}

static u8 base64(u32 v) { return v < 26 ? 'A' + v : v < 52 ? 'a' + v - 26 : '0' + v - 52; }

static void screen(const u8 *data, const u8 *end) {
    u8 *o, filter[MAX_FILTER], chosen[7];
    int typed = 0, selected = 0, count = 0, idle = 0, c = 255;
    u64 drawn = 0;

    if (!height() || !raw(1)) return;
    print(2, "\33[?1049h\33[?7l");
    for (;;) {
        u64 t = now();
        if (c || t / 5 != drawn) {
            int rows = height() - 3, left = 6 - t % 30 / 5, first;
            if (rows < 1) rows = 1;
            if (rows > 200) rows = 200;   /* frame holds 225 rows of the longest names */
            first = selected < rows ? 0 : selected - rows + 1;
            drawn = t / 5;
            count = 0;
            o = put(frame, "\33[H ");
            copy(o, filter, typed);
            o = put(o + typed, "\0337");
            if (!typed) o = put(o, "\33[2mtype to find, enter to pick, esc to quit\33[m");
            o = put(o, "\33[J\n\n");
            for (const u8 *r = data; r < end; r += 2 + r[0] + r[1]) {
                u8 code[6];
                int i = count;
                if (!matches(r, filter, typed)) continue;
                count++;
                if (i < first || i >= first + rows) continue;
                generate(r, t / 30, code);
                if (i == selected) { copy(chosen, code, 6); o = put(o, "\33[7m"); }
                o = put(o, " \33[4m");
                for (int j = 0; j < 6; j++) {
                    if (j == left) o = put(o, "\33[24m");
                    *o++ = code[j];
                }
                o = put(o, "\33[24m  ");
                copy(o, r + 2, r[0]);
                o = put(o + r[0], " \33[m\n");
            }
            o = put(o, "\0338");
            output(2, frame, o - frame);
        }
        c = key();
        if (c) idle = 0;
        else if (++idle == IDLE) c = 27;
        if (!c || c == 255) continue;
        if (c == UP) selected -= selected > 0;
        else if (c == DOWN) selected += selected + 1 < count;
        else if (c == '\r' || c == '\n') { if (count) break; }
        else if (c == 127 || c == 8) { typed -= typed > 0; selected = 0; }
        else if (c < 32) { count = 0; break; }
        else if (c < 127 && typed < MAX_FILTER) { filter[typed++] = c; selected = 0; }
    }
    print(2, "\33[?1049l\33[?7h");
    if (count) {
        /* Ask the terminal to copy the code (OSC 52). */
        o = put(frame, "\33]52;c;");
        for (u8 *p = chosen; p < chosen + 6; p += 3) {
            *o++ = base64(p[0] >> 2);
            *o++ = base64((p[0] & 3) << 4 | p[1] >> 4);
            *o++ = base64((p[1] & 15) << 2 | p[2] >> 6);
            *o++ = base64(p[2] & 63);
        }
        *o++ = 7;
        output(2, frame, o - frame);
    }
    raw(0);
    chosen[6] = '\n';
    if (count) output(1, chosen, 7);
    quit(!count);
}
