//! The reading side of a stand-in HTTP server.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// The largest header read. A longer header gets no answer: `None` only.
const MAX_HEAD: usize = 16 * 1024;
/// The largest body read. A longer one is answered with 413 and refused, not cut short.
const MAX_BODY: usize = 1 << 20;

/// The request line and body. The header is read whole, with a size cap and a deadline
/// (docs/pitfalls.md). `None` when the request is unreadable, or its body is over `MAX_BODY`.
pub fn read_request(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let (mut head, mut byte) = (Vec::new(), [0u8]);
    while !head.ends_with(b"\r\n\r\n") {
        let left = deadline.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())?;
        stream.set_read_timeout(Some(left)).ok()?;
        if head.len() >= MAX_HEAD || stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    let length: usize = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").and_then(|n| n.trim().parse().ok())).unwrap_or(0);
    if length > MAX_BODY {
        // Answer, then end our side and read what the client still sends for a moment. Closing with
        // bytes unread would reset the connection before the client reads the answer.
        stream.set_read_timeout(Some(Duration::from_millis(100))).ok();
        let _ = stream.write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let mut sink = [0u8; 8192];
        let drain_deadline = Instant::now() + Duration::from_secs(1);
        let mut bytes_to_drain = length;
        while bytes_to_drain > 0 && Instant::now() < drain_deadline {
            let want = bytes_to_drain.min(sink.len());
            match stream.read(&mut sink[..want]) {
                Ok(n) if n > 0 => bytes_to_drain -= n,
                _ => break,
            }
        }
        return None;
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).ok()?;
    Some((head.lines().next().unwrap_or_default().to_string(), body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn a_body_over_the_cap_is_answered_413_and_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let mut client = TcpStream::connect(addr).unwrap();
            let body = vec![b'x'; MAX_BODY + 1];
            let _ = client.write_all(format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes());
            let _ = client.write_all(&body);
            let mut answer = String::new();
            let _ = client.read_to_string(&mut answer);
            answer
        });
        let (mut server, _) = listener.accept().unwrap();
        let got = read_request(&mut server);
        drop(server);
        let answer = peer.join().unwrap();
        assert!(got.is_none(), "a body over the cap is refused");
        assert!(answer.starts_with("HTTP/1.1 413"), "the caller sees why: {answer:?}");
    }
}
