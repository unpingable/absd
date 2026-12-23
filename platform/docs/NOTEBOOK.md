# Field notebook for private links

The operator can record observations and retrieve them by name. Generation B
adds an alphabetical index. A reads entries made under B. Both use the same
on-disk SQLite schema. This service neither listens on a port nor configures
network access. Use a trusted private link only. HTTP exposes both the bearer
credential and notes in transit. Anyone holding the credential can read and
append. Do not put it in URLs, command arguments, traces or request logs.

## Operator setup

Create /home/operator/Services/notes on persistent storage. Keep the directory
private to the operator and this worker. Install an independently generated
random bearer credential as the file token inside that directory. Use 32 to
96 ASCII letters, digits, dots, underscores or hyphens with an optional final
LF. For example, provision 32 random bytes encoded as 64 hexadecimal digits
over the existing authenticated administration channel. Distribute the same
credential privately to the client. Never include a default in an image.

Provision a serial worker per connection, forwarding HTTP bytes to notebook-a
or notebook-b on stdin and returning stdout to the client. Close after one
reply. Bound incomplete reads with the listener's timeout. Limit each request
to 16384 bytes and allow up to 65536 bytes of response. Deny ambient access
to unrelated operator files. The worker needs directory access for token,
notes.db and SQLite rollback journal operations. The first authenticated
query can initialize the database. An empty success response from the index
means no entries. If the directory or token cannot be read, check local
provisioning before changing network policy.

To revoke a client, replace token atomically with a fresh credential or
remove token to stop all future admissions. A request already authorized can
finish. Drain before rotation if no old request may remain. The new token
applies on the next invocation. Rotation affects every client. Changing the
worker generation does not restore a previous credential.

## Client contract

Send HTTP/1.1 with Host and Authorization headers. The latter's value is
Bearer followed by one space and the credential. Use CRLF line endings and a
blank line after the headers. Do not use compression, chunked transfer,
Expect or pipelining. X-Notebook identifies the responding worker generation.

* PUT /notes/NAME with Content-Length and 1 to 8192 bytes of UTF-8 text
  creates an immutable entry (201). Tabs, CR and LF are allowed. Names use
  1 to 64 characters from the credential alphabet and cannot start with a dot.
  Use a fresh name for each observation, for example north-gate-0001.
* GET /notes/NAME returns the exact original text (200) or 404.
* GET /notes returns one name per line in byte order on B. A returns 404.

After a lost reply, retry the same name and exact bytes. A matching entry
returns 200 Unchanged. Different content returns 409 and leaves the old
entry intact. Inspect it before deciding whether to submit another name.
Missing or invalid credentials return 401. Storage errors including a busy
database return 503. Check the previous entry before retrying. At 512 entries
new names return 507. Existing reads and identical retries still work. There
is no remote delete, overwrite or SQL endpoint.

SQLite uses unix-excl, a rollback journal and synchronous FULL. The worker
commits before sending a successful reply. Keep one owner, stop and drain
before offline inspection or backup, and retain any journal for recovery.
An HTTP reply alone does not demonstrate power-loss durability.

## Build and checks

From the platform root with the existing ABSD C kit, POSIX archive and
verified SQLite amalgamation staged in the usual cports layout, use absolute
paths for the environment variables below.

```sh
make -f cports/build/Makefile ROOT="$PWD" CAMP="$(dirname "$PWD")" \
  UP="$ABSD_CPORTS_UPSTREAM" OUT="$ABSD_CPORTS_BUILD" SIDE=absd \
  CC_ABSD="$ABSD_CKIT_BUILD/kit/bin/absd-cc" \
  "$ABSD_CPORTS_BUILD/absd/notebook-a" "$ABSD_CPORTS_BUILD/absd/notebook-b"
python3 -I scripts/test-notebook.py
```

The host test requires a C compiler and SQLite development files. It passes
each request to a new process through pipes with input kept open. The two
explicit ABSD targets reuse the upstream SQLite object. Neither target is
added to the default image. Check the actual transport, persistent directory,
operator rotation and restart separately on the installed system.
