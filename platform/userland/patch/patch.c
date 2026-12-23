/* Bounded ABSD adaptation of Toybox 0.8.15 toys/posix/patch.c.
 * Copyright 2007 Rob Landley <rob@landley.net>
 * Licensed 0BSD (userland/patch/LICENSE, Toybox's release LICENSE).
 *
 * Applies a unified diff. Retained from Toybox: unified-only input, the
 * "--- "/"+++ " name lines with optional tab-separated dates (a date year
 * 1969/1970 means /dev/null), quoted and escaped names, creation and
 * deletion through /dev/null (an empty range also creates a missing file),
 * -p stripping with
 * "strip all" as the default, -R, -s, -d, -i, -F and --dry-run, ordered
 * single-pass hunk application located by content, and "only modify a
 * file when all of its hunks apply".
 *
 * Changed for ABSD (userland/patch/README.md): the whole patch is parsed and
 * every target name, type and identity checked before any file is written
 * (content is checked per file while applying); absolute names, ".."
 * components, aliases of one file and non-regular or symlink targets are
 * refused; dates are read within their line; a deletion
 * unlinks only when the hunks remove the file's exact content; output goes
 * through a mkstemp temporary (in the target directory or an explicit
 * launcher-provided stage) that is fsynced and renamed;
 * hunk headers and counts are validated; "\ No newline at end of file" is
 * honoured; the default fuzz is 0; hunks are placed at the match nearest
 * their header line plus the running offset; inputs are bounded; -l, -v,
 * -g and the positional PATCH argument are not supported.
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_BYTES (4L << 20)      /* patch and each target file, bytes */
#define MAX_NUMBER 10000000L      /* any @@ field */
#define MAX_FILES 256
#define MAX_STRIP 1000
#define MAX_FUZZ 100
#define TEMP_PATH_SIZE 4096
#define TEMP_LEAF ".patch-XXXXXX"

struct line { const char *s; size_t n; int eol; };
struct hline { char kind; struct line l; };
struct hunk { long oldline, oldlen, newline, newlen; size_t first, count, lead, trail, context; };
struct target {
  char *oldname, *newname, *name;
  int create, del, maycreate, exists;
  dev_t dev; ino_t ino;
  size_t first, count;          /* hunks */
  long at;                      /* patch line of its "+++ " */
};

static const char *progname = "patch";
static int opt_R, opt_s, opt_dry;
static long opt_p = -1, opt_F;
static const char *opt_d, *opt_i, *opt_file, *stage_dir;
static int status;

static struct hline *hl; static size_t nhl, caphl;
static struct hunk *hk; static size_t nhk, caphk;
static struct target *tg; static size_t ntg;

static void err(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void err(const char *fmt, ...)
{
  va_list ap;
  fprintf(stderr, "%s: ", progname);
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}

static void fail(int code)
{
  if (code > status) status = code;
}

static _Noreturn void die(const char *what)
{
  err("%s", what);
  exit(2);
}

static void *grow(void *p, size_t *cap, size_t need, size_t size)
{
  if (need <= *cap) return p;
  size_t n = *cap ? *cap : 16;
  while (n < need) {
    if (n > SIZE_MAX / 2 / size) die("out of memory");
    n *= 2;
  }
  p = realloc(p, n * size);
  if (!p) die("out of memory");
  *cap = n;
  return p;
}

static void usage(void)
{
  fprintf(stderr, "usage: %s [-Rsu] [--dry-run] [-p N] [-F N] [-d DIR] [-i PATCHFILE] [FILE]\n", progname);
  exit(2);
}

/* Read all of fd, at most MAX_BYTES bytes. NUL is refused: neither patches
 * nor targets are binary. Returns 0 on success, -1 with a message printed. */
static int read_all(int fd, const char *label, char **out, size_t *len)
{
  size_t cap = 0, n = 0;
  char *buf = 0;
  for (;;) {
    buf = grow(buf, &cap, n + 4096 + 1, 1);
    ssize_t r = read(fd, buf + n, cap - n - 1);
    if (r < 0) {
      if (errno == EINTR) continue;
      err("read %s: %s", label, strerror(errno));
      free(buf);
      return -1;
    }
    if (!r) break;
    n += (size_t)r;
    if (n > (size_t)MAX_BYTES) {
      err("%s: larger than %ld bytes", label, MAX_BYTES);
      free(buf);
      return -1;
    }
  }
  if (memchr(buf, 0, n)) {
    err("%s: binary data (NUL byte) is not supported", label);
    free(buf);
    return -1;
  }
  buf[n] = 0;
  *out = buf;
  *len = n;
  return 0;
}

static size_t split_lines(const char *buf, size_t len, struct line **out)
{
  size_t cap = 0, n = 0, i = 0;
  struct line *v = 0;
  while (i < len) {
    const char *nl = memchr(buf + i, '\n', len - i);
    size_t end = nl ? (size_t)(nl - buf) : len;
    v = grow(v, &cap, n + 1, sizeof(*v));
    v[n].s = buf + i;
    v[n].n = end - i;
    v[n].eol = nl != 0;
    n++;
    i = nl ? end + 1 : len;
  }
  *out = v;
  return n;
}

static int starts(const struct line *l, const char *p)
{
  size_t k = strlen(p);
  return l->n >= k && !memcmp(l->s, p, k);
}

/* A name from a "--- " or "+++ " line: quoted with C escapes (Toybox
 * unquote_file), or the text up to a tab. A tab-separated date whose year is
 * 1969 or 1970 means /dev/null (Toybox). NULL on a malformed name. */
static char *parse_name(const char *s, size_t n)
{
  char *name = malloc(n + 1), *t = name;
  size_t i = 0;
  if (!name) die("out of memory");
  if (n && s[0] == '"') {
    for (i = 1;; i++) {
      if (i >= n) { free(name); return 0; }
      unsigned char c = (unsigned char)s[i];
      if (c == '"') break;
      if (c != '\\') { *t++ = (char)c; continue; }
      if (++i >= n) { free(name); return 0; }
      c = (unsigned char)s[i];
      if (c >= '0' && c <= '7') {
        unsigned v = 0, k;
        for (k = 0; k < 3 && i < n && s[i] >= '0' && s[i] <= '7'; k++, i++) v = v * 8 + (unsigned)(s[i] - '0');
        i--;
        if (!v || v > 255) { free(name); return 0; }
        *t++ = (char)v;
      } else {
        const char *from = "abfnrtv\\\"", *to = "\a\b\f\n\r\t\v\\\"";
        const char *f = strchr(from, c);
        if (!f || !c) { free(name); return 0; }
        *t++ = to[f - from];
      }
    }
    *t = 0;
    i++;
  } else {
    while (i < n && s[i] != '\t') *t++ = s[i++];
    *t = 0;
  }
  while (i < n && s[i] != '\t') i++;
  /* The date is read only inside this line: its year must be exactly
     1969 or 1970 (the epoch, as diff writes for a missing file). */
  while (i < n && (s[i] == '\t' || s[i] == ' ')) i++;
  if (n - i >= 4 && (!memcmp(s + i, "1969", 4) || !memcmp(s + i, "1970", 4)) &&
      (n - i == 4 || s[i + 4] < '0' || s[i + 4] > '9')) {
    free(name);
    name = strdup("/dev/null");
    if (!name) die("out of memory");
  }
  return name;
}

static int parse_number(const char **p, long *out)
{
  const char *s = *p;
  long v = 0;
  if (*s < '0' || *s > '9') return -1;
  while (*s >= '0' && *s <= '9') {
    v = v * 10 + (*s++ - '0');
    if (v > MAX_NUMBER) return -1;
  }
  *p = s;
  *out = v;
  return 0;
}

/* "@@ -a[,b] +c[,d] @@" (trailing text ignored); the line is NUL-free. */
static int parse_header(const struct line *l, struct hunk *h)
{
  char buf[128];
  const char *p;
  if (l->n >= sizeof(buf)) return -1;
  memcpy(buf, l->s, l->n);
  buf[l->n] = 0;
  p = buf + 4;
  h->oldlen = h->newlen = 1;
  if (parse_number(&p, &h->oldline)) return -1;
  if (*p == ',' && (p++, parse_number(&p, &h->oldlen))) return -1;
  if (p[0] != ' ' || p[1] != '+') return -1;
  p += 2;
  if (parse_number(&p, &h->newline)) return -1;
  if (*p == ',' && (p++, parse_number(&p, &h->newlen))) return -1;
  if (strncmp(p, " @@", 3)) return -1;
  return 0;
}

static _Noreturn void malformed(long lineno, const char *why)
{
  fprintf(stderr, "%s: malformed patch at line %ld: %s\n", progname, lineno, why);
  exit(2);
}

static void finish_hunk(struct hunk *h)
{
  size_t i;
  h->lead = h->trail = h->context = 0;
  for (i = 0; i < h->count; i++) h->context += hl[h->first + i].kind == ' ';
  for (i = 0; i < h->count && hl[h->first + i].kind == ' '; i++) h->lead++;
  if (h->lead == h->count) { h->trail = 0; return; }
  for (i = h->count; i > 0 && hl[h->first + i - 1].kind == ' '; i--) h->trail++;
}

static void parse_patch(struct line *pl, size_t np)
{
  long remold = 0, remnew = 0;
  int state = 0, lastbody = 0;   /* 0 outside, 1 after ---, 2 in a file */
  char *oldname = 0;
  struct hunk *cur = 0;
  for (size_t i = 0; i < np; i++) {
    const struct line *l = &pl[i];
    long lineno = (long)i + 1;
    if (l->n && l->s[0] == '\\') {
      struct hline *prev;
      if (!lastbody) malformed(lineno, "\"\\\" line without a hunk line before it");
      prev = &hl[nhl - 1];
      prev->l.eol = 0;
      lastbody = 0;       /* at most one marker per line */
      continue;
    }
    if (remold || remnew) {
      char c = l->n ? l->s[0] : ' ';     /* an empty line is empty context */
      if (c != ' ' && c != '-' && c != '+') malformed(lineno, "hunk shorter than its @@ counts");
      if ((c != '+' && !remold) || (c != '-' && !remnew)) malformed(lineno, "hunk line exceeds its @@ counts");
      hl = grow(hl, &caphl, nhl + 1, sizeof(*hl));
      hl[nhl].kind = c;
      hl[nhl].l.s = l->n ? l->s + 1 : l->s;
      hl[nhl].l.n = l->n ? l->n - 1 : 0;
      hl[nhl].l.eol = 1;
      nhl++;
      cur->count++;
      if (c != '+') remold--;
      if (c != '-') remnew--;
      lastbody = 1;
      if (!remold && !remnew) finish_hunk(cur);
      continue;
    }
    lastbody = 0;
    if (starts(l, "--- ")) {
      free(oldname);
      if (!(oldname = parse_name(l->s + 4, l->n - 4))) malformed(lineno, "bad name on --- line");
      state = 1;
    } else if (starts(l, "+++ ")) {
      struct target *t;
      if (state != 1) malformed(lineno, "+++ line without a --- line before it");
      if (ntg == MAX_FILES) malformed(lineno, "too many files");
      tg = realloc(tg, (ntg + 1) * sizeof(*tg));
      if (!tg) die("out of memory");
      t = &tg[ntg++];
      memset(t, 0, sizeof(*t));
      t->oldname = oldname;
      oldname = 0;
      if (!(t->newname = parse_name(l->s + 4, l->n - 4))) malformed(lineno, "bad name on +++ line");
      t->first = nhk;
      t->at = lineno;
      state = 2;
    } else if (starts(l, "@@ -")) {
      if (state != 2) malformed(lineno, "hunk outside a file");
      hk = grow(hk, &caphk, nhk + 1, sizeof(*hk));
      cur = &hk[nhk++];
      memset(cur, 0, sizeof(*cur));
      if (parse_header(l, cur)) malformed(lineno, "bad @@ header");
      cur->first = nhl;
      tg[ntg - 1].count++;
      remold = cur->oldlen;
      remnew = cur->newlen;
      if (!remold && !remnew) malformed(lineno, "empty hunk");
    }
    /* Anything else between hunks (git headers, text) is ignored. */
  }
  if (remold || remnew) malformed((long)np, "patch ends inside a hunk");
  if (state == 1) malformed((long)np, "--- line without a +++ line");
  free(oldname);
  if (!ntg) die("no unified diff found in the patch");
}

static int is_null(const char *n)
{
  return !strcmp(n, "/dev/null");
}

static void reverse_all(void)
{
  for (size_t i = 0; i < nhl; i++)
    if (hl[i].kind != ' ') hl[i].kind = hl[i].kind == '+' ? '-' : '+';
  for (size_t i = 0; i < nhk; i++) {
    long a = hk[i].oldline, b = hk[i].oldlen;
    hk[i].oldline = hk[i].newline; hk[i].oldlen = hk[i].newlen;
    hk[i].newline = a; hk[i].newlen = b;
  }
  for (size_t i = 0; i < ntg; i++) {
    char *n = tg[i].oldname;
    tg[i].oldname = tg[i].newname;
    tg[i].newname = n;
  }
}

/* -p stripping (default: all directories), then the containment checks. */
static char *resolve(struct target *t)
{
  const char *n = t->del ? t->oldname : t->newname, *s;
  if (opt_file) return (char *)opt_file;
  if (opt_p < 0) {
    s = strrchr(n, '/');
    n = s ? s + 1 : n;
  } else {
    for (long i = 0; i < opt_p; i++) {
      s = strchr(n, '/');
      if (!s) {
        fprintf(stderr, "%s: cannot strip %ld components from \"%s\"\n", progname, opt_p, t->del ? t->oldname : t->newname);
        exit(2);
      }
      n = s + 1;
      while (*n == '/') n++;
    }
  }
  return (char *)n;
}

static void validate(void)
{
  for (size_t i = 0; i < ntg; i++) {
    struct target *t = &tg[i];
    struct hunk *h0 = &hk[t->first];
    struct stat st;
    if (!t->count) { fprintf(stderr, "%s: no hunks for \"%s\"\n", progname, t->newname); exit(2); }
    if (is_null(t->oldname) && is_null(t->newname)) malformed(t->at, "both names are /dev/null");
    /* /dev/null (or an epoch date) creates or removes. An empty range on a
       real name is an empty file: it creates only when the file is absent
       (apply_target), and never removes. */
    t->create = is_null(t->oldname);
    t->del = is_null(t->newname);
    t->maycreate = h0->oldline == 0 && h0->oldlen == 0;
    if (t->create && t->del) malformed(t->at, "file is both created and removed");
    const char *raw = resolve(t);
    if (!*raw) { fprintf(stderr, "%s: empty target name at line %ld\n", progname, t->at); exit(2); }
    if (raw[0] == '/') { fprintf(stderr, "%s: refusing absolute target \"%s\"\n", progname, raw); exit(2); }
    /* Normalise: drop "." components and repeated or trailing slashes, so
       aliases compare equal; refuse ".." anywhere. */
    char *n = malloc(strlen(raw) + 1), *w = n;
    if (!n) die("out of memory");
    for (const char *c = raw; *c;) {
      const char *e = strchr(c, '/');
      size_t k = e ? (size_t)(e - c) : strlen(c);
      if (k == 2 && c[0] == '.' && c[1] == '.') { fprintf(stderr, "%s: refusing target outside the directory \"%s\"\n", progname, raw); exit(2); }
      if (k && !(k == 1 && c[0] == '.')) {
        if (w != n) *w++ = '/';
        memcpy(w, c, k);
        w += k;
      }
      c += k;
      while (*c == '/') c++;
    }
    *w = 0;
    if (!*n || raw[strlen(raw) - 1] == '/') { fprintf(stderr, "%s: empty target name at line %ld\n", progname, t->at); exit(2); }
    t->name = n;
    for (size_t j = 0; j < i; j++)
      if (!strcmp(tg[j].name, n)) { fprintf(stderr, "%s: \"%s\" is patched twice; split the patch\n", progname, n); exit(2); }
    if (lstat(n, &st) == 0) {
      if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "%s: refusing \"%s\": not a regular file\n", progname, n);
        exit(2);
      }
      /* Hard links and any remaining aliases: the same file twice. */
      for (size_t j = 0; j < i; j++)
        if (tg[j].exists && tg[j].dev == st.st_dev && tg[j].ino == st.st_ino) {
          fprintf(stderr, "%s: \"%s\" and \"%s\" are the same file; split the patch\n", progname, tg[j].name, n);
          exit(2);
        }
      t->exists = 1;
      t->dev = st.st_dev;
      t->ino = st.st_ino;
    } else if (errno != ENOENT) {
      /* Only absence passes unchecked; any other lookup error refuses the whole patch before a write. */
      err("%s: %s", n, strerror(errno));
      exit(2);
    }
  }
}

/* --- application --- */

static char *out; static size_t nout, capout;
static int dangling, joined;   /* a line without its newline, then more output */

static void emit(const struct line *l)
{
  if (dangling) joined = 1;
  dangling = !l->eol;
  out = grow(out, &capout, nout + l->n + 1, 1);
  memcpy(out + nout, l->s, l->n);
  nout += l->n;
  if (l->eol) out[nout++] = '\n';
}

static int same(const struct line *a, const struct line *b)
{
  return a->n == b->n && a->eol == b->eol && !memcmp(a->s, b->s, a->n);
}

/* Old-side line k of hunk h (context and removals, in order). */
static const struct line *oldside(const struct hunk *h, size_t k)
{
  for (size_t i = 0; i < h->count; i++) {
    const struct hline *x = &hl[h->first + i];
    if (x->kind == '+') continue;
    if (!k--) return &x->l;
  }
  return 0;
}

static int matches(const struct hunk *h, const struct line *fl, size_t nf, size_t start, size_t skip_lead, size_t skip_trail)
{
  size_t oldn = (size_t)h->oldlen;
  if (start + oldn > nf) return 0;
  for (size_t k = skip_lead; k < oldn - skip_trail; k++)
    if (!same(oldside(h, k), &fl[start + k])) return 0;
  return 1;
}

/* Returns 0 when the hunk applied; *cursor and *offset advance. */
static int apply_hunk(const struct hunk *h, size_t hunknum, const struct line *fl, size_t nf, size_t *cursor, long *offset)
{
  size_t oldn = (size_t)h->oldlen;
  long expect = (h->oldlen ? h->oldline - 1 : h->oldline) + *offset;
  /* Short leading context anchors to the file start only when the header
     says the hunk begins there; diffs can emit adjacent hunks with short
     context mid-file. There is no end anchor: placement nearest the header
     line chooses among equal matches. */
  int anchor_start = h->lead < h->trail && h->oldline <= 1;
  int zero = !h->context;      /* no context line anywhere in the hunk */
  /* Fuzz never discards every context line of a side that has context. */
  size_t maxfuzz = (h->lead > h->trail ? h->lead : h->trail);
  maxfuzz = maxfuzz ? maxfuzz - 1 : 0;
  long found = -1;
  size_t fuzz;
  for (fuzz = 0; fuzz <= (size_t)opt_F && fuzz <= maxfuzz && found < 0; fuzz++) {
    size_t sl = h->lead ? (fuzz < h->lead ? fuzz : h->lead - 1) : 0;
    size_t st = h->trail ? (fuzz < h->trail ? fuzz : h->trail - 1) : 0;
    if (zero && fuzz) break;
    for (size_t start = *cursor; start + oldn <= nf; start++) {
      if (anchor_start && start != 0) break;
      if (zero && (long)start != expect) continue;
      if (!matches(h, fl, nf, start, sl, st)) continue;
      long d = (long)start - expect, best = found < 0 ? LONG_MAX : labs(found - expect);
      if (labs(d) < best) found = (long)start;
    }
    if (found >= 0) break;
  }
  if (found < 0) {
    fprintf(stderr, "Hunk #%zu FAILED at %ld.\n", hunknum, h->oldline);
    return -1;
  }
  size_t start = (size_t)found;
  for (size_t i = *cursor; i < start; i++) emit(&fl[i]);
  size_t k = 0;
  for (size_t i = 0; i < h->count; i++) {
    const struct hline *x = &hl[h->first + i];
    if (x->kind == ' ') emit(&fl[start + k++]);
    else if (x->kind == '-') k++;
    else emit(&x->l);
  }
  *cursor = start + oldn;
  long d = (long)start - expect;
  if ((d || fuzz) && !opt_s) {
    printf("Hunk #%zu succeeded at %zu", hunknum, start + 1);
    if (fuzz) printf(" with fuzz %zu", fuzz);
    if (d) printf(" (offset %ld line%s)", d, labs(d) == 1 ? "" : "s");
    printf(".\n");
  }
  /* Header line numbers are the original file's; so are fl's indices. */
  *offset += d;
  return 0;
}

static void validate_stage(void)
{
  struct stat st;
  size_t len;

  stage_dir = getenv("ABSD_PATCH_STAGE");
  if (!stage_dir) return;
  len = strnlen(stage_dir, TEMP_PATH_SIZE);
  if (!len || len + sizeof("/" TEMP_LEAF) > TEMP_PATH_SIZE ||
      stage_dir[0] != '/' || stage_dir[len - 1] == '/')
    die("ABSD_PATCH_STAGE must be a bounded absolute directory path without a trailing slash");
  if (lstat(stage_dir, &st) < 0 || !S_ISDIR(st.st_mode))
    die("ABSD_PATCH_STAGE must name an existing directory");
#ifdef __linux__
  /* On ABSD, directory access comes from FSD grants. stat synthesizes
     POSIX ownership and mode rather than expressing those grants. */
  if (st.st_uid != geteuid() || (st.st_mode & 0077))
    die("ABSD_PATCH_STAGE must be private to the effective user");
#endif
}

static int publish(const char *name, mode_t mode)
{
  const char *slash = strrchr(name, '/');
  size_t prefix = slash ? (size_t)(slash - name) + 1 : 0;
  char tmp[TEMP_PATH_SIZE];
  int fd, r;
  FILE *f;
  if (stage_dir) r = snprintf(tmp, sizeof(tmp), "%s/" TEMP_LEAF, stage_dir);
  else r = snprintf(tmp, sizeof(tmp), "%.*s" TEMP_LEAF, (int)prefix, name);
  if (r < 0 || (size_t)r >= sizeof(tmp)) { err("%s: name too long", name); return -1; }
  if ((fd = mkstemp(tmp)) < 0) { err("%s: cannot create a temporary: %s", name, strerror(errno)); return -1; }
  if (fchmod(fd, mode) < 0 || !(f = fdopen(fd, "w"))) {
    err("%s: cannot prepare the temporary: %s", name, strerror(errno));
    close(fd);
    unlink(tmp);
    return -1;
  }
  r = nout && fwrite(out, 1, nout, f) != nout;
  if (!r) r = fflush(f) != 0;
  if (!r) r = fsync(fileno(f)) != 0;
  if (fclose(f)) r = 1;
  if (r) {
    err("%s: write error", name);
    unlink(tmp);
    return -1;
  }
  /* rename publishes; an error is reported, never retried. */
  if (rename(tmp, name) < 0) {
    err("%s: cannot replace: %s", name, strerror(errno));
    unlink(tmp);
    return -1;
  }
  return 0;
}

static void apply_target(struct target *t)
{
  char *buf = 0;
  size_t len = 0, nf = 0, cursor = 0;
  struct line *fl = 0;
  struct stat st;
  mode_t mode = 0644;
  long offset = 0;
  int failed = 0, exists = lstat(t->name, &st) == 0, lookup = exists ? 0 : errno;

  /* Only a name that is not there is missing; any other lookup error is reported as itself. */
  if (t->maycreate && !exists && lookup == ENOENT) t->create = 1;

  if (!opt_s) printf("%s %s\n", t->create ? "creating" : t->del ? "removing" : "patching", t->name);
  if (!exists && lookup != ENOENT) {
    err("%s: %s", t->name, strerror(lookup));
    fail(2);
    return;
  }
  if (t->create && exists) {
    fprintf(stderr, "%s: \"%s\" already exists; not creating it\n", progname, t->name);
    fail(1);
    return;
  }
  if (!t->create && !exists) {
    fprintf(stderr, "%s: cannot find \"%s\"\n", progname, t->name);
    fail(1);
    return;
  }
  if (exists) {
#ifdef O_NOFOLLOW
    int fd = open(t->name, O_RDONLY | O_NOFOLLOW);
#else
    int fd = open(t->name, O_RDONLY);
#endif
    if (fd < 0) { err("%s: %s", t->name, strerror(errno)); fail(2); return; }
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) { err("%s: not a regular file", t->name); close(fd); fail(2); return; }
    mode = st.st_mode & 07777;
    if (read_all(fd, t->name, &buf, &len)) { close(fd); fail(2); return; }
    close(fd);
    nf = split_lines(buf, len, &fl);
  }
  nout = 0;
  dangling = joined = 0;
  for (size_t i = 0; i < t->count; i++)
    if (apply_hunk(&hk[t->first + i], i + 1, fl, nf, &cursor, &offset)) failed = 1;
  for (size_t i = cursor; i < nf; i++) emit(&fl[i]);
  /* "\ No newline" may only mark the result's last line. */
  if (!failed && joined) {
    fprintf(stderr, "%s: \"%s\": a no-newline line is not at the end of the result\n", progname, t->name);
    failed = 1;
  }
  if (failed) {
    fprintf(stderr, "%s: \"%s\" not changed: a hunk failed\n", progname, t->name);
    fail(1);
  } else if (t->del) {
    if (nout) {
      fprintf(stderr, "%s: not removing \"%s\": content remains after the hunks\n", progname, t->name);
      fail(1);
    } else if (!opt_dry && unlink(t->name) < 0) {
      err("%s: cannot remove: %s", t->name, strerror(errno));
      fail(2);
    }
  } else if (!opt_dry && publish(t->name, mode)) {
    fail(2);
  }
  free(fl);
  free(buf);
}

static long option_number(const char *s, long max)
{
  long v = 0;
  if (!s || !*s) usage();
  for (; *s; s++) {
    if (*s < '0' || *s > '9') usage();
    v = v * 10 + (*s - '0');
    if (v > max) usage();
  }
  return v;
}

int main(int argc, char *argv[])
{
  int i, fd = 0;
  char *pbuf;
  size_t plen;
  struct line *pl;
  size_t np;

  if (argc > 0 && argv[0]) progname = argv[0];
  for (i = 1; i < argc; i++) {
    char *a = argv[i];
    if (!strcmp(a, "--")) { i++; break; }
    if (!strcmp(a, "--dry-run")) { opt_dry = 1; continue; }
    if (a[0] != '-' || !a[1]) break;
    for (char *c = a + 1; *c; c++) {
      if (*c == 'R') opt_R = 1;
      else if (*c == 's') opt_s = 1;
      else if (*c == 'u') ;
      else if (strchr("pFdi", *c)) {
        char o = *c, *v = c[1] ? c + 1 : (i + 1 < argc ? argv[++i] : 0);
        if (!v) usage();
        if (o == 'p') opt_p = option_number(v, MAX_STRIP);
        else if (o == 'F') opt_F = option_number(v, MAX_FUZZ);
        else if (o == 'd') opt_d = v;
        else opt_i = v;
        break;
      } else usage();
    }
  }
  if (argc - i > 1) usage();
  if (argc - i == 1) opt_file = argv[i];

  if (opt_i && (fd = open(opt_i, O_RDONLY)) < 0) {
    err("%s: %s", opt_i, strerror(errno));
    return 2;
  }
  if (read_all(fd, opt_i ? opt_i : "<stdin>", &pbuf, &plen)) return 2;
  if (opt_i) close(fd);
  if (opt_d && chdir(opt_d) < 0) {
    err("%s: %s", opt_d, strerror(errno));
    return 2;
  }
  np = split_lines(pbuf, plen, &pl);
  parse_patch(pl, np);
  if (opt_R) reverse_all();
  validate();
  validate_stage();
  for (size_t t = 0; t < ntg; t++) apply_target(&tg[t]);
  if (fflush(stdout) || ferror(stdout)) {
    err("write error on standard output");
    fail(2);
  }
  return status;
}
