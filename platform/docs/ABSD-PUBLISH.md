# Publish a static directory

The optional `absd_publish` worker handles one HTTP request on its standard
streams. It has no listener. Install it separately from the base image, outside
the public directory. A supervisor supplies plain pipes for stdin and stdout,
keeps stderr separate, drains stdout while the worker runs, bounds the request
and response time, and closes the connection after this one response. Use a
read-only mount of `/home/operator/Services/public`, access to the worker image
and no other application files or network grants.

Place **only files meant for public access** under that directory. All
matching regular files are published. Use `index.html` for the root page.
For example, `GET /notes/today.txt` reads `public/notes/today.txt`.
Use fresh files and rename them into place to avoid mixing versions during
a read. Keep links and untrusted writers out of the tree. Entry checks do
not provide atomic containment against a concurrent path replacement.

GET and HEAD support HTTP/1.0 and HTTP/1.1 origin-form paths. Supply Host
for HTTP/1.1. Headers end with a blank CRLF line and fit in 8192 bytes.
Request bodies, transfer coding, Expect and persistent connections are
unsupported. Use up to eight simple ASCII components of at most 128 bytes
each and at most 512 bytes total excluding the leading slash. Start with
a letter or digit. Subsequent characters may include dots, plus signs,
hyphens and underscores. Queries are ignored. No percent decoding, hidden
paths, symlinks or directory listings. Unsupported paths return 404.

The entire successful response including headers must fit within 1 MiB.
Larger resources return 413, including for HEAD. Unknown file types use
application/octet-stream. A completed HTTP error response also exits zero.
Check the HTTP status, Content-Length and body. A failed output exits one.
