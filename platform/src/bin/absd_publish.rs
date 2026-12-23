#![cfg_attr(target_os = "absd", feature(restricted_std))]
//! One request on stdin, one response on stdout. The listener owns the
//! connection deadline, disconnect and read-only public-directory grant.
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

const ROOT: &str = "/home/operator/Services/public";
const HEADER: usize = 8192;
const RESPONSE: usize = 1024 * 1024;
const BAD: &str = "400 Bad Request";
const MISSING: &str = "404 Not Found";
const METHOD: &str = "405 Method Not Allowed";
const LARGE: &str = "413 Content Too Large";
const FAILED: &str = "500 Internal Server Error";

type Status = &'static str;

fn read_header(mut input: impl Read) -> Result<Vec<u8>, Status> {
    let mut bytes = Vec::with_capacity(HEADER);
    let mut buf = [0; 1024];
    while bytes.len() < HEADER {
        let room = buf.len().min(HEADER - bytes.len());
        let n = match input.read(&mut buf[..room]) {
            Ok(0) => return Err(BAD),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(BAD),
        };
        for &b in &buf[..n] {
            bytes.push(b);
            if bytes.ends_with(b"\r\n\r\n") {
                bytes.truncate(bytes.len() - 4);
                return Ok(bytes);
            }
        }
    }
    Err("431 Request Header Fields Too Large")
}

fn token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn request(bytes: &[u8]) -> Result<(bool, &str), Status> {
    let text = std::str::from_utf8(bytes).map_err(|_| BAD)?;
    let mut lines = text.split("\r\n");
    let mut words = lines.next().ok_or(BAD)?.split(' ');
    let method = words.next().ok_or(BAD)?;
    let target = words.next().ok_or(BAD)?;
    let version = words.next().ok_or(BAD)?;
    if !token(method)
        || words.next().is_some()
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || !target.starts_with('/')
        || target.contains('#')
        || !target.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(BAD);
    }
    let mut host = false;
    let mut length = false;
    for line in lines {
        let (name, raw) = line.split_once(':').ok_or(BAD)?;
        if !token(name) || !raw.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~')) {
            return Err(BAD);
        }
        let value = raw.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("host") {
            if host
                || value.is_empty()
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
            {
                return Err(BAD);
            }
            host = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if length || value != "0" {
                return Err(BAD);
            }
            length = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("expect")
        {
            return Err(BAD);
        }
    }
    if version == "HTTP/1.1" && !host {
        return Err(BAD);
    }
    if !matches!(method, "GET" | "HEAD") {
        return Err(METHOD);
    }
    let path = target.split('?').next().ok_or(BAD)?;
    Ok((
        method == "HEAD",
        if path == "/" {
            "index.html"
        } else {
            &path[1..]
        },
    ))
}

fn mime(path: &str) -> &'static str {
    let extension = path.rsplit_once('.').map_or("", |(_, ext)| ext);
    match extension.to_ascii_lowercase().as_str() {
        "htm" | "html" => "text/html; charset=utf-8",
        "txt" | "log" => "text/plain; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    }
}

fn document(root: &Path, name: &str) -> Result<File, Status> {
    if name.len() > 512 || name.split('/').count() > 8 {
        return Err(MISSING);
    }
    let mut path = root.to_path_buf();
    let mut parts = name.split('/').peekable();
    if !fs::symlink_metadata(root).map_err(|_| MISSING)?.is_dir() {
        return Err(MISSING);
    }
    while let Some(part) = parts.next() {
        let mut bytes = part.bytes();
        if part.len() > 128
            || !bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
            || !bytes.all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b))
        {
            return Err(MISSING);
        }
        path.push(part);
        let entry = fs::symlink_metadata(&path).map_err(|_| MISSING)?;
        if !(if parts.peek().is_some() {
            entry.is_dir()
        } else {
            entry.is_file()
        }) {
            return Err(MISSING);
        }
    }
    let file = File::open(path).map_err(|_| MISSING)?;
    if !file.metadata().map_err(|_| MISSING)?.is_file() {
        return Err(MISSING);
    }
    Ok(file)
}

fn response(root: &Path, input: impl Read) -> Result<(String, Vec<u8>), Status> {
    let bytes = read_header(input)?;
    let (head, name) = request(&bytes)?;
    let mut file = document(root, name)?;
    let size = file.metadata().map_err(|_| FAILED)?.len();
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {size}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        mime(name)
    );
    if size > (RESPONSE - header.len()) as u64 {
        return Err(LARGE);
    }
    let mut body = Vec::new();
    if !head {
        // Finish reading before committing a successful response. A short
        // file must not be announced as a complete transfer.
        body.try_reserve_exact(size as usize).map_err(|_| FAILED)?;
        body.resize(size as usize, 0);
        file.read_exact(&mut body).map_err(|_| FAILED)?;
        if file.read(&mut [0]).map_err(|_| FAILED)? != 0 {
            return Err(FAILED);
        }
    }
    Ok((header, body))
}

fn serve(root: &Path, input: impl Read, mut output: impl Write) -> io::Result<()> {
    match response(root, input) {
        Ok((header, body)) => {
            output.write_all(header.as_bytes())?;
            output.write_all(&body)?;
        }
        Err(status) => {
            let allow = if status == METHOD {
                "Allow: GET, HEAD\r\n"
            } else {
                ""
            };
            write!(
                output,
                "HTTP/1.1 {status}\r\n{allow}Content-Length: 0\r\nConnection: close\r\n\r\n"
            )?;
        }
    }
    output.flush()
}

fn main() {
    #[cfg(target_os = "absd")]
    absd_runtime::link_anchor();
    if serve(Path::new(ROOT), io::stdin().lock(), io::stdout().lock()).is_err() {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Home(std::path::PathBuf);
    impl Home {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("absd-pub-{}-{name}", std::process::id()));
            fs::create_dir(&root).unwrap();
            fs::create_dir(root.join("public")).unwrap();
            Self(root)
        }
        fn public(&self) -> std::path::PathBuf {
            self.0.join("public")
        }
        fn send(&self, request: &[u8]) -> Vec<u8> {
            let mut output = Vec::new();
            serve(&self.public(), request, &mut output).unwrap();
            output
        }
    }
    impl Drop for Home {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    // Return exactly one byte per read. A read beyond the header is a
    // failed test, mirroring a peer waiting for a reply before closing.
    struct Fragment<'a>(&'a [u8]);
    impl Read for Fragment<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let (&byte, rest) = self.0.split_first().expect("waited for EOF");
            self.0 = rest;
            buf[0] = byte;
            Ok(1)
        }
    }
    #[derive(Default)]
    struct Short(Vec<u8>, bool);
    impl Write for Short {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let n = bytes.len().min(37);
            self.0.extend_from_slice(&bytes[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.1 = true;
            Ok(())
        }
    }

    #[test]
    fn fragmented_open_input_binary_short_output_and_head() {
        let h = Home::new("fragment");
        let data: Vec<u8> = (0..=255).cycle().take(65811).collect();
        fs::create_dir(h.public().join("build")).unwrap();
        fs::write(h.public().join("build/image.bin"), &data).unwrap();
        let mut out = Short::default();
        serve(
            &h.public(),
            Fragment(b"GET /build/image.bin?rev=2 HTTP/1.1\r\nhOSt: test:8080\r\n\r\n"),
            &mut out,
        )
        .unwrap();
        assert!(out.1);
        let head = h.send(b"HEAD /build/image.bin HTTP/1.0\r\n\r\n");
        assert_eq!(&head, b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 65811\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n");
        assert_eq!(out.0.strip_prefix(head.as_slice()).unwrap(), data);
    }

    #[test]
    fn single_index_and_current_contents() {
        let h = Home::new("index");
        let get = b"GET / HTTP/1.1\r\nHost: dev\r\n\r\nGET /missing HTTP/1.0\r\n\r\n";
        assert!(h.send(get).starts_with(b"HTTP/1.1 404 "));
        for name in ["old", "new"] {
            fs::write(h.public().join("index.html"), name).unwrap();
            let reply = String::from_utf8(h.send(get)).unwrap();
            assert!(reply.contains("Content-Type: text/html; charset=utf-8\r\n"));
            assert_eq!(reply.split_once("\r\n\r\n").unwrap().1, name);
        }
    }

    #[test]
    fn no_parent_hidden_aliases_or_directory_listing() {
        let h = Home::new("paths");
        fs::write(h.0.join("secret"), "private").unwrap();
        fs::write(h.public().join(".hidden"), "private").unwrap();
        fs::create_dir(h.public().join("docs")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(h.0.join("secret"), h.public().join("link")).unwrap();
            std::os::unix::fs::symlink(&h.0, h.public().join("alias")).unwrap();
        }
        for path in [
            "/../secret",
            "/docs/../../secret",
            "/%2e%2e/secret",
            "/.hidden",
            "/docs/.",
            "/docs/",
            "/docs",
            "//secret",
            "/..\\secret",
            "/link",
            "/alias/secret",
        ] {
            let out = h.send(format!("GET {path} HTTP/1.0\r\n\r\n").as_bytes());
            assert!(out.starts_with(b"HTTP/1.1 404 "), "{path}");
            assert!(out.ends_with(b"\r\n\r\n"));
        }
    }

    #[test]
    fn bounded_header_and_unambiguous_requests() {
        let h = Home::new("header");
        let mut bytes = b"GET / HTTP/1.0\r\nX: ".to_vec();
        bytes.resize(HEADER - 4, b'a');
        bytes.extend_from_slice(b"\r\n\r\n");
        assert!(h.send(&bytes).starts_with(b"HTTP/1.1 404 "));
        bytes.insert(50, b'a');
        assert!(h.send(&bytes).starts_with(b"HTTP/1.1 431 "));
        let method = h.send(b"POST / HTTP/1.0\r\n\r\n");
        assert!(method.starts_with(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\n"));
        for req in [
            "GET / HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.0\r\n",
            "GET / HTTP/1.1\r\nHost:a\r\nHost:b\r\n\r\n",
            "GET / HTTP/1.0\r\nContent-length: 1\r\n\r\n",
            "GET / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
            "GET / HTTP/1.0\r\n x:y\r\n\r\n",
            "GET / HTTP/1.0\r\nx:y\nz\r\n\r\n",
        ] {
            assert!(
                h.send(req.as_bytes()).starts_with(b"HTTP/1.1 400 "),
                "{req:?}"
            );
        }
    }

    #[test]
    fn wire_limit_includes_header() {
        let h = Home::new("limit");
        let f = File::create(h.public().join("data")).unwrap();
        f.set_len((RESPONSE - 1024) as u64).unwrap();
        let head = b"HEAD /data HTTP/1.0\r\n\r\n";
        let get = b"GET /data HTTP/1.0\r\n\r\n";
        let n = RESPONSE - h.send(head).len();
        f.set_len(n as u64).unwrap();
        assert_eq!(h.send(get).len(), RESPONSE);
        f.set_len((n + 1) as u64).unwrap();
        for req in [head.as_slice(), get] {
            assert!(h.send(req).starts_with(b"HTTP/1.1 413 "));
        }
    }
}
