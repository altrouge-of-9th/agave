//! Shares the pairs with the staked validators. The push sends the pairs of
//! this node to the RPC of each staked peer. The pull reads the pairs of each
//! staked peer, so a node that no peer can reach still gets them.

use {
    crate::{
        pairs::{Pair, pairs},
        view,
    },
    serde_json::Value,
    solana_pubkey::Pubkey,
    std::{
        io::{self, Read, Write},
        net::{SocketAddr, TcpStream},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        thread::JoinHandle,
        time::{Duration, Instant},
    },
};

/// The push and the pull name the pairs of this many eCash blocks below the
/// tip.
const PUSH_WINDOW: u64 = 144;

/// A peer that was away gets the pairs again after this time.
const REPEAT_INTERVAL: Duration = Duration::from_secs(15);

/// The node reads the pairs of its peers this often.
const PULL_INTERVAL: Duration = Duration::from_secs(5);

const TICK: Duration = Duration::from_millis(500);

/// One call to one peer takes at most this long in all.
const CALL_DEADLINE: Duration = Duration::from_secs(3);

/// The calls that run at the same time.
const PARALLEL: usize = 16;

const MAX_PUSH_REPLY: usize = 64 * 1024;
const MAX_PULL_REPLY: usize = 4 * 1024 * 1024;

/// The most pairs that the node takes from one pull.
const MAX_PULLED_PAIRS: usize = 16 * 1024;

/// A staked peer: its node identity and its RPC address.
pub type Peer = (Pubkey, SocketAddr);

/// Starts the thread that shares the pairs with the peers that
/// `staked_peers` gives.
pub fn start_pair_push(
    staked_peers: impl Fn() -> Vec<Peer> + Send + 'static,
    exit: Arc<AtomicBool>,
) -> io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("solBmmPairPush".to_owned())
        .spawn(move || {
            let mut sent = None;
            let mut sent_at = Instant::now();
            let mut pulled_at: Option<Instant> = None;
            while !exit.load(Ordering::Relaxed) {
                std::thread::sleep(TICK);
                if let Err(error) = pairs().maintain(view()) {
                    log::error!("cannot write the BMM pairs file: {error}");
                }
                let floor = view()
                    .tip()
                    .map(|(height, _)| height.saturating_sub(PUSH_WINDOW))
                    .unwrap_or_default();
                let generations = (pairs().generation(), view().generation());
                let push = sent != Some(generations) || sent_at.elapsed() >= REPEAT_INTERVAL;
                let pull = pulled_at.is_none_or(|at| at.elapsed() >= PULL_INTERVAL);
                if !push && !pull {
                    continue;
                }
                let targets = staked_peers();
                if push {
                    let recent = pairs().from_height(floor);
                    if !recent.is_empty() {
                        let body = request_body(&recent);
                        for_each_peer(&targets, |(_, address)| {
                            if let Err(error) = call(*address, &body, MAX_PUSH_REPLY) {
                                log::debug!("cannot send the BMM pairs to {address}: {error}");
                            }
                        });
                    }
                    sent = Some(generations);
                    sent_at = Instant::now();
                }
                if pull {
                    for_each_peer(&targets, |peer| pull_from(peer, floor));
                    pulled_at = Some(Instant::now());
                }
            }
        })
}

/// Runs `job` for each peer, `PARALLEL` at a time.
fn for_each_peer(targets: &[Peer], job: impl Fn(&Peer) + Sync) {
    let queue = Mutex::new(targets.iter());
    std::thread::scope(|scope| {
        for _ in 0..PARALLEL.min(targets.len()) {
            scope.spawn(|| {
                loop {
                    let Some(peer) = queue.lock().unwrap().next() else {
                        return;
                    };
                    job(peer);
                }
            });
        }
    });
}

fn pull_from((node, address): &Peer, floor: u64) {
    match call(*address, &get_pairs_body(floor), MAX_PULL_REPLY)
        .and_then(|reply| parse_pairs(&reply))
    {
        Ok(pulled) => {
            for (height, pair) in pulled {
                if let Err(error) = pairs().publish(height, pair, view()) {
                    log::warn!("cannot store a BMM pair from {node}: {error}");
                }
            }
        }
        Err(error) => log::debug!("cannot read the BMM pairs of {node} at {address}: {error}"),
    }
}

/// The JSON-RPC request `bmmPublishPairs` with each pair as
/// `[height, block, payee]` in base58.
pub fn request_body(recent: &[(u64, Pair)]) -> String {
    let list: Vec<String> = recent
        .iter()
        .map(|(height, pair)| {
            format!(
                "[{height},\"{}\",\"{}\"]",
                Pubkey::new_from_array(pair.block),
                Pubkey::new_from_array(pair.payee)
            )
        })
        .collect();
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"bmmPublishPairs\",\"params\":[[{}]]}}",
        list.join(",")
    )
}

fn get_pairs_body(floor: u64) -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"bmmGetPairs\",\"params\":[{floor}]}}")
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

fn result_of(reply: &[u8]) -> io::Result<Value> {
    let mut value: Value = serde_json::from_slice(reply).map_err(|_| invalid("bad JSON"))?;
    value
        .get_mut("result")
        .map(Value::take)
        .ok_or_else(|| invalid("no result"))
}

fn base58_32(value: &Value) -> Option<[u8; 32]> {
    crate::decode_base58(value.as_str()?)
}

/// The pairs of a `bmmGetPairs` reply.
fn parse_pairs(reply: &[u8]) -> io::Result<Vec<(u64, Pair)>> {
    let result = result_of(reply)?;
    let list = result.as_array().ok_or_else(|| invalid("no list"))?;
    list.iter()
        .take(MAX_PULLED_PAIRS)
        .map(|entry| {
            let [height, block, payee] = entry.as_array().map(Vec::as_slice).unwrap_or(&[]) else {
                return Err(invalid("bad pair"));
            };
            Ok((
                height.as_u64().ok_or_else(|| invalid("bad height"))?,
                Pair {
                    block: base58_32(block).ok_or_else(|| invalid("bad block"))?,
                    payee: base58_32(payee).ok_or_else(|| invalid("bad payee"))?,
                },
            ))
        })
        .collect()
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "the call took too long"))
}

/// Posts `body` and gives the body of the reply. The whole call ends at
/// `CALL_DEADLINE`, and a reply above `max_reply` bytes stops it.
fn call(peer: SocketAddr, body: &str, max_reply: usize) -> io::Result<Vec<u8>> {
    let deadline = Instant::now()
        .checked_add(CALL_DEADLINE)
        .ok_or_else(|| invalid("no deadline"))?;
    let mut stream = TcpStream::connect_timeout(&peer, CALL_DEADLINE)?;
    stream.set_write_timeout(Some(remaining(deadline)?))?;
    let request = format!(
        "POST / HTTP/1.1\r\nHost: {peer}\r\nContent-Type: application/json\r\nContent-Length: \
         {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes())?;
    let mut reply = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        reply.extend_from_slice(&chunk[..read]);
        if reply.len() > max_reply {
            return Err(invalid("the reply is too large"));
        }
    }
    http_body(&reply)
}

/// The body of an HTTP 200 reply, with a chunked body decoded.
fn http_body(reply: &[u8]) -> io::Result<Vec<u8>> {
    let split = reply
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| invalid("no header end"))?;
    let head = std::str::from_utf8(&reply[..split]).map_err(|_| invalid("bad header"))?;
    let body = &reply[split.saturating_add(4)..];
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or_default();
    if status.split_whitespace().nth(1) != Some("200") {
        return Err(invalid("not 200"));
    }
    let chunked = lines.any(|line| {
        let line = line.to_ascii_lowercase();
        line.starts_with("transfer-encoding:") && line.contains("chunked")
    });
    if !chunked {
        return Ok(body.to_vec());
    }
    let mut decoded = Vec::new();
    let mut rest = body;
    loop {
        let end = rest
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| invalid("bad chunk"))?;
        let size_text = std::str::from_utf8(&rest[..end]).map_err(|_| invalid("bad chunk"))?;
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| invalid("bad chunk size"))?;
        rest = &rest[end.saturating_add(2)..];
        if size == 0 {
            return Ok(decoded);
        }
        let data = rest.get(..size).ok_or_else(|| invalid("short chunk"))?;
        decoded.extend_from_slice(data);
        rest = rest
            .get(size.saturating_add(2)..)
            .ok_or_else(|| invalid("short chunk"))?;
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        std::net::{Shutdown, TcpListener},
    };

    #[test]
    fn the_request_lists_each_pair_in_base58() {
        let pair = Pair {
            block: [1; 32],
            payee: [2; 32],
        };
        let body = request_body(&[(105, pair)]);
        assert_eq!(
            body,
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"bmmPublishPairs","params":[[[105,"{}","{}"]]]}}"#,
                Pubkey::new_from_array([1; 32]),
                Pubkey::new_from_array([2; 32])
            )
        );
    }

    /// A server that answers each connection with `reply`, after `delay`
    /// between each byte when `trickle` is set.
    fn serve(reply: Vec<u8>, trickle: Option<Duration>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let reply = reply.clone();
                std::thread::spawn(move || {
                    let mut request = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !request.ends_with(b"\r\n\r\n{}") {
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(read) => request.extend_from_slice(&chunk[..read]),
                        }
                    }
                    match trickle {
                        Some(delay) => {
                            for byte in reply {
                                if stream.write_all(&[byte]).is_err() {
                                    return;
                                }
                                std::thread::sleep(delay);
                            }
                        }
                        None => {
                            let _ = stream.write_all(&reply);
                        }
                    }
                    let _ = stream.shutdown(Shutdown::Both);
                });
            }
        });
        address
    }

    fn ok(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn a_reply_gives_its_body() {
        let address = serve(ok(r#"{"result":[]}"#), None);
        assert_eq!(call(address, "{}", 1024).unwrap(), br#"{"result":[]}"#);
    }

    #[test]
    fn a_large_reply_stops_the_call() {
        let mut reply = ok("").to_vec();
        reply.extend(std::iter::repeat_n(b'x', 1024 * 1024));
        let address = serve(reply, None);
        assert!(call(address, "{}", 1024).is_err());
    }

    #[test]
    fn a_slow_reply_stops_the_call_at_the_deadline() {
        let reply = ok(&"x".repeat(10_000));
        let address = serve(reply, Some(Duration::from_millis(100)));
        let start = Instant::now();
        assert!(call(address, "{}", 1024 * 1024).is_err());
        assert!(start.elapsed() < CALL_DEADLINE + Duration::from_secs(1));
    }

    #[test]
    fn one_slow_peer_does_not_stop_the_others() {
        let slow = serve(ok(&"x".repeat(10_000)), Some(Duration::from_millis(100)));
        let fast = serve(ok(r#"{"result":[]}"#), None);
        let mut targets = vec![(Pubkey::new_from_array([7; 32]), slow); PARALLEL];
        targets.push((Pubkey::new_from_array([7; 32]), fast));
        let fast_done = Mutex::new(None);
        let start = Instant::now();
        for_each_peer(&targets, |(_, address)| {
            if *address == fast && call(*address, "{}", 1024).is_ok() {
                *fast_done.lock().unwrap() = Some(start.elapsed());
            } else {
                let _ = call(*address, "{}", 1024 * 1024);
            }
        });
        assert!(start.elapsed() < CALL_DEADLINE * 2 + Duration::from_secs(1));
        assert!(fast_done.lock().unwrap().is_some());
    }

    #[test]
    fn a_chunked_body_is_decoded() {
        let reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(http_body(reply).unwrap(), b"abcde");
        assert!(http_body(b"HTTP/1.1 500 Oops\r\n\r\n").is_err());
    }

    #[test]
    fn a_pull_reply_gives_the_pairs() {
        let block = Pubkey::new_from_array([1; 32]);
        let payee = Pubkey::new_from_array([2; 32]);
        let reply = format!(r#"{{"jsonrpc":"2.0","result":[[105,"{block}","{payee}"]],"id":1}}"#);
        assert_eq!(
            parse_pairs(reply.as_bytes()).unwrap(),
            vec![(
                105,
                Pair {
                    block: [1; 32],
                    payee: [2; 32]
                }
            )]
        );
        assert!(parse_pairs(br#"{"result":[[105,"x","y"]]}"#).is_err());
    }

    #[test]
    fn a_reply_with_a_huge_field_fails_fast() {
        let huge = "z".repeat(3_000_000);
        let reply = format!(r#"{{"result":[[105,"{huge}","{huge}"]]}}"#);
        let start = Instant::now();
        assert!(parse_pairs(reply.as_bytes()).is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
