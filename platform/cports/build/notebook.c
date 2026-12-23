/* One request on fd 0, one reply on fd 1. Private trusted transport only. */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "sqlite3.h"

#ifndef NOTEBOOK_DIR
#define NOTEBOOK_DIR "/home/operator/Services/notes"
#endif

enum { REQUEST = 16384, BODY = 8192, NAME = 64, ROWS = 512 };
static char input[REQUEST + 1], output[(NAME + 1) * ROWS];
static size_t used, outlen, bodylen;
static char *body, *name;
static int put;

static int send_all(const char *data, size_t n) {
    while (n) {
        ssize_t count = write(1, data, n);
        if (count <= 0) return 1;
        data += count;
        n -= count;
    }
    return 0;
}

static int reply(int status) {
    const char *why;
    switch (status) {
    case 200: why = "OK"; break;
    case 201: why = "Created"; break;
    case 400: why = "Bad Request"; break;
    case 401: why = "Unauthorized"; break;
    case 404: why = "Not Found"; break;
    case 409: why = "Conflict"; break;
    case 411: why = "Length Required"; break;
    case 413: why = "Content Too Large"; break;
    case 417: why = "Expectation Failed"; break;
    case 507: why = "Insufficient Storage"; break;
    default: status = 503; why = "Service Unavailable"; break;
    }
    if (status != 200) {
        strcpy(output, why);
        outlen = strlen(why);
        output[outlen++] = '\n';
    }
    char h[384];
    int n = snprintf(h, sizeof h,
        "HTTP/1.1 %d %s\r\nConnection: close\r\nCache-Control: no-store\r\n"
        "X-Notebook: %c\r\nContent-Type: text/plain; charset=utf-8\r\n"
        "%sContent-Length: %u\r\n\r\n",
        status, why, NOTEBOOK_B ? 'B' : 'A',
        status == 401 ? "WWW-Authenticate: Bearer\r\n" : "", (unsigned)outlen);
    return n < 0 || (size_t)n >= sizeof h || send_all(h, n) || send_all(output, outlen);
}

static int valid(const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned c = (unsigned char)s[i];
        if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
            !(c >= '0' && c <= '9') && c != '-' && c != '_' && c != '.') return 0;
    }
    return n > 0;
}

static int authorized(const char *auth) {
    char secret[98];
    size_t n = 0;
    if (!auth || strncmp(auth, "Bearer ", 7)) return 0;
    int fd = open(NOTEBOOK_DIR "/token", O_RDONLY);
    if (fd < 0) return 0;
    while (n < sizeof secret) {
        ssize_t r = read(fd, secret + n, sizeof secret - n);
        if (r < 0) { n = 0; break; }
        if (!r) break;
        n += r;
    }
    close(fd);
    if (n && secret[n-1] == '\n') n--;
    if (n < 32 || n > 96 || !valid(secret, n) || strlen(auth + 7) != n) return 0;
    volatile unsigned diff = 0;
    for (size_t i = 0; i < n; i++) diff |= auth[i+7] ^ secret[i];
    return diff == 0;
}

/* Text, including tabs and newlines. Reject surrogates and overlong sequences. */
static int text_ok(const unsigned char *s, size_t n) {
    while (n) {
        unsigned c = *s++;
        n--;
        if (c < 128) {
            if ((c < 32 && c != 9 && c != 10 && c != 13) || c == 127) return 0;
            continue;
        }
        if (c < 194 || c > 244) return 0;
        unsigned k = c < 224 ? 1 : c < 240 ? 2 : 3;
        if (n < k || (c == 224 && *s < 160) || (c == 237 && *s >= 160) ||
            (c == 240 && *s < 144) || (c == 244 && *s >= 144)) return 0;
        n -= k;
        while (k--) if ((*s++ & 192) != 128) return 0;
    }
    return 1;
}

static int receive(size_t limit) {
    ssize_t n = read(0, input + used, limit - used);
    if (n <= 0) return 0;
    used += n;
    input[used] = 0;
    return 1;
}

static int request(void) {
    size_t scanned = 0;
    char *end = NULL;
    while (!end) {
        if (used == REQUEST) return 413;
        if (!receive(REQUEST)) return 400;
        if (used >= 4 && memcmp(input, "GET ", 4) && memcmp(input, "PUT ", 4)) return 400;
        while (scanned < used) {
            unsigned c = (unsigned char)input[scanned++];
            if (c == '\n') {
                if (scanned < 2 || input[scanned-2] != '\r') return 400;
                if (scanned >= 4 && !memcmp(input+scanned-4, "\r\n\r\n", 4)) {
                    end = input + scanned;
                    break;
                }
            } else if ((c < 32 && c != '\r') || c > 126 ||
                       (scanned > 1 && input[scanned-2] == '\r')) return 400;
        }
    }
    char *line = strstr(input, "\r\n");
    *line = 0;
    if (!strncmp(input, "PUT ", 4)) put = 1;
    else if (strncmp(input, "GET ", 4)) return 400;
    char *path = input + 4, *version = strchr(path, ' ');
    if (!version || strcmp(version, " HTTP/1.1")) return 400;
    *version = 0;
    char *auth = NULL;
    int length = 0, host = 0, expect = 0;
    for (line += 2; line < end-2; ) {
        char *next = strstr(line, "\r\n");
        *next = 0;
        char *v = strchr(line, ':');
        if (!v || v == line) return 400;
        *v++ = 0;
        while (*v == ' ') v++;
        for (char *p = line; *p; p++) {
            if (*p >= 'A' && *p <= 'Z') *p += 'a' - 'A';
            if (!valid(p, 1)) return 400;
        }
        if (!strcmp(line, "host")) {
            if (host++ || !*v || strchr(v, ' ')) return 400;
        } else if (!strcmp(line, "authorization")) {
            if (auth) return 400;
            auth = v;
        } else if (!strcmp(line, "content-length")) {
            if (length++ || !*v) return 400;
            for (; *v; v++) {
                if (*v < '0' || *v > '9') return 400;
                bodylen = bodylen * 10 + *v - '0';
                if (bodylen > BODY) return 413;
            }
        } else if (!strcmp(line, "transfer-encoding") ||
                   !strcmp(line, "content-encoding")) return 400;
        else if (!strcmp(line, "expect")) expect = 1;
        line = next + 2;
    }
    if (!host) return 400;
    if (expect) return 417;
    if (put && !length) return 411;
    if (put != (bodylen != 0)) return 400;
    if (scanned + bodylen > REQUEST) return 413;
    if (used > scanned + bodylen) return 400;
    while (used < scanned + bodylen) if (!receive(scanned + bodylen)) return 400;
    if (!authorized(auth)) return 401;
    body = end;
    if (!text_ok((unsigned char *)body, bodylen)) return 400;
    if (NOTEBOOK_B && !put && !strcmp(path, "/notes")) return 0;
    if (strncmp(path, "/notes/", 7)) return 404;
    name = path + 7;
    if (strlen(name) > NAME || *name == '.' || !valid(name, strlen(name))) return 400;
    return 0;
}

static int query(sqlite3 *db) {
    sqlite3_stmt *stmt = NULL;
    int result = 503, rc;
    if (!name) {
        if (sqlite3_prepare_v2(db, "SELECT name FROM notes ORDER BY name", -1,
                               &stmt, NULL) != SQLITE_OK) return 503;
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            const char *s = (const char *)sqlite3_column_text(stmt, 0);
            int n = sqlite3_column_bytes(stmt, 0);
            if (!s || n <= 0 || n > NAME || !valid(s, n) ||
                outlen + n + 1 > sizeof output) goto done;
            memcpy(output + outlen, s, n);
            outlen += n;
            output[outlen++] = '\n';
        }
        if (rc == SQLITE_DONE) result = 200;
        goto done;
    }
    if (sqlite3_prepare_v2(db, "SELECT entry FROM notes WHERE name=?1", -1,
                           &stmt, NULL) != SQLITE_OK ||
        sqlite3_bind_text(stmt, 1, name, -1, SQLITE_STATIC) != SQLITE_OK) goto done;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        const unsigned char *s = sqlite3_column_text(stmt, 0);
        int n = sqlite3_column_bytes(stmt, 0);
        if (!s || n <= 0 || n > BODY || !text_ok(s, n)) goto done;
        if (put) {
            result = (size_t)n == bodylen && !memcmp(s, body, bodylen) ? 200 : 409;
            if (result == 200) { strcpy(output, "Unchanged\n"); outlen = 10; }
        } else {
            memcpy(output, s, n);
            outlen = n;
            result = 200;
        }
        goto done;
    }
    if (rc != SQLITE_DONE) goto done;
    if (!put) { result = 404; goto done; }
    if (sqlite3_finalize(stmt) != SQLITE_OK) return 503;
    stmt = NULL;
    if (sqlite3_prepare_v2(db, "INSERT INTO notes(name,entry) SELECT ?1,?2 "
                          "WHERE (SELECT count(*) FROM notes)<?3", -1, &stmt, NULL) == SQLITE_OK &&
        sqlite3_bind_text(stmt, 1, name, -1, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_bind_text(stmt, 2, body, (int)bodylen, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_bind_int(stmt, 3, ROWS) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_DONE) result = sqlite3_changes(db) ? 201 : 507;
done:
    return sqlite3_finalize(stmt) == SQLITE_OK ? result : 503;
}

static int serve(void) {
    int result = request();
    if (result) return result;
    sqlite3 *db = NULL;
    result = 503;
    if (sqlite3_open_v2(NOTEBOOK_DIR "/notes.db", &db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, "unix-excl") == SQLITE_OK &&
        sqlite3_exec(db, "PRAGMA trusted_schema=OFF; PRAGMA journal_mode=DELETE;"
                         "PRAGMA synchronous=FULL; BEGIN IMMEDIATE;"
                         "CREATE TABLE IF NOT EXISTS notes(name TEXT PRIMARY KEY NOT NULL,"
                         "entry TEXT NOT NULL) WITHOUT ROWID;", NULL, NULL, NULL) == SQLITE_OK) {
        result = query(db);
        if (result != 503 && sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
            result = 503;
    }
    /* Closing an uncommitted transaction rolls it back. Never acknowledge early. */
    return sqlite3_close(db) == SQLITE_OK ? result : 503;
}

int main(void) { return reply(serve()); }
