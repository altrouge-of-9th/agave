//! The published pairs. A bidder sends the Solana block hash and the payee of
//! its bid to the validators, outside any transaction. A commitment h* counts
//! only when a pair with SHA-256(block hash ‖ payee) = h* is known.

use {
    crate::{BmmView, Commitment},
    std::{
        collections::{BTreeMap, HashMap, HashSet},
        fs,
        io::{self, Write},
        path::{Path, PathBuf},
        sync::{Mutex, OnceLock},
    },
};

/// The file in the ledger directory that keeps the pairs.
pub const PAIRS_FILE: &str = "bmm-pairs";

/// A store drops the pairs this many eCash blocks below the tip, the same
/// window that the view reads at start.
pub const PAIR_WINDOW: u64 = 4032;

/// The pairs that the view cannot check yet, per eCash height.
pub const MAX_UNCHECKED_PER_HEIGHT: usize = 16;

/// The bank hash of a Solana block and the payee of its bid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Pair {
    pub block: [u8; 32],
    pub payee: [u8; 32],
}

impl Pair {
    /// h* = SHA-256(block ‖ payee).
    pub fn commitment(&self) -> Commitment {
        solana_sha256_hasher::hashv(&[&self.block, &self.payee]).to_bytes()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publish {
    New,
    Known,
    Refused(&'static str),
}

/// The pairs at each height, and the pairs that once matched a block of the
/// active chain. An eCash reorg keeps such a pair, because the chain can come
/// back to its block.
#[derive(Default)]
struct State {
    by_height: BTreeMap<u64, Vec<Pair>>,
    checked: HashSet<(u64, Pair)>,
    generation: u64,
    /// The view generation of the last `maintain`.
    maintained: Option<u64>,
}

#[derive(Default)]
struct Log {
    path: Option<PathBuf>,
    file: crate::Sink,
    /// The lines in the file.
    lines: usize,
}

/// The pairs that this validator received, per eCash height.
#[derive(Default)]
pub struct PairStore {
    state: Mutex<State>,
    /// The file. Only the RPC and the peer sync write it, and never under
    /// the lock of `state`, which the replay thread takes.
    log: Mutex<Log>,
}

/// The store that the RPC fills and the fork choice reads.
pub fn pairs() -> &'static PairStore {
    static PAIRS: OnceLock<PairStore> = OnceLock::new();
    PAIRS.get_or_init(PairStore::default)
}

impl PairStore {
    /// Reads the pairs file in `ledger`, and adds each new pair to it from
    /// now on. A crash in a write can leave a part of the last line, and the
    /// open drops that part.
    pub fn open(&self, ledger: &Path) -> io::Result<()> {
        let path = ledger.join(PAIRS_FILE);
        let (by_height, checked) = match fs::read_to_string(&path) {
            Ok(text) => parse(complete_lines(&text)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                (BTreeMap::new(), HashSet::new())
            }
            Err(error) => return Err(error),
        };
        let mut log = self.log.lock().unwrap();
        let (text, lines) = render(&by_height, &checked);
        log.file = crate::Sink::File(crate::replace_file(&path, &text)?);
        log.lines = lines;
        log.path = Some(path);
        let mut state = self.state.lock().unwrap();
        state.by_height = by_height;
        state.checked = checked;
        state.generation = state.generation.wrapping_add(1);
        Ok(())
    }

    /// Adds a pair for eCash height `height`. A pair for a block that the
    /// view holds must match its commitment. A pair for the next block waits,
    /// up to `MAX_UNCHECKED_PER_HEIGHT` per height.
    pub fn publish(&self, height: u64, pair: Pair, view: &BmmView) -> io::Result<Publish> {
        let Some((tip_height, _)) = view.tip() else {
            return Ok(Publish::Refused("the eCash view is empty"));
        };
        if height > tip_height.saturating_add(1) {
            return Ok(Publish::Refused("the height is above the next eCash block"));
        }
        if height.saturating_add(PAIR_WINDOW) < tip_height {
            return Ok(Publish::Refused("the height is too old"));
        }
        let checked = match view.block_at(height) {
            Some(block) if block.commitment == Some(pair.commitment()) => true,
            Some(_) => return Ok(Publish::Refused("the pair does not match the commitment")),
            None => false,
        };
        {
            let mut state = self.state.lock().unwrap();
            let State {
                by_height,
                checked: validated,
                ..
            } = &mut *state;
            let at_height = by_height.entry(height).or_default();
            if at_height.contains(&pair) && (!checked || validated.contains(&(height, pair))) {
                return Ok(Publish::Known);
            }
            if checked {
                at_height.retain(|other| {
                    other.commitment() == pair.commitment() || validated.contains(&(height, *other))
                });
                validated.insert((height, pair));
            } else if at_height
                .iter()
                .filter(|other| !validated.contains(&(height, **other)))
                .count()
                >= MAX_UNCHECKED_PER_HEIGHT
            {
                return Ok(Publish::Refused("too many pairs wait at this height"));
            }
            if !at_height.contains(&pair) {
                at_height.push(pair);
                at_height.sort();
            }
            let floor = tip_height.saturating_sub(PAIR_WINDOW);
            state.by_height = state.by_height.split_off(&floor);
            state.checked.retain(|(at, _)| *at >= floor);
            state.generation = state.generation.wrapping_add(1);
        }
        self.append(&[(height, pair, checked)])?;
        Ok(Publish::New)
    }

    fn append(&self, entries: &[(u64, Pair, bool)]) -> io::Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let text: String = entries
            .iter()
            .map(|(height, pair, checked)| line(*height, pair, *checked))
            .collect();
        let mut log = self.log.lock().unwrap();
        crate::append_or_roll_back(&mut log.file, text.as_bytes(), |file, bytes| {
            file.write_all(bytes)
        })?;
        log.lines = log.lines.saturating_add(entries.len());
        Ok(())
    }

    /// Drops the pairs that wait at a height whose block does not match
    /// them, and the pairs below the window. A pair that once matched stays
    /// through an eCash reorg. Writes the file again when it holds many
    /// dropped pairs.
    pub fn maintain(&self, view: &BmmView) -> io::Result<()> {
        let generation = view.generation();
        let Some((tip_height, _)) = view.tip() else {
            return Ok(());
        };
        let heights: Vec<u64> = {
            let state = self.state.lock().unwrap();
            if state.maintained == Some(generation) {
                return Ok(());
            }
            state.by_height.keys().copied().collect()
        };
        let held: HashMap<u64, Option<Commitment>> = heights
            .into_iter()
            .filter_map(|height| Some((height, view.block_at(height)?.commitment)))
            .collect();
        let newly_checked = {
            let mut state = self.state.lock().unwrap();
            state.maintained = Some(generation);
            let floor = tip_height.saturating_sub(PAIR_WINDOW);
            state.by_height = state.by_height.split_off(&floor);
            state.checked.retain(|(at, _)| *at >= floor);
            let State {
                by_height, checked, ..
            } = &mut *state;
            let mut changed = false;
            let mut newly_checked = Vec::new();
            for (height, at_height) in by_height.iter_mut() {
                let Some(commitment) = held.get(height) else {
                    continue;
                };
                let before = at_height.len();
                at_height.retain(|pair| {
                    if *commitment == Some(pair.commitment()) {
                        if checked.insert((*height, *pair)) {
                            newly_checked.push((*height, *pair, true));
                        }
                        true
                    } else {
                        checked.contains(&(*height, *pair))
                    }
                });
                changed |= at_height.len() != before;
            }
            by_height.retain(|_, at_height| !at_height.is_empty());
            if changed {
                state.generation = state.generation.wrapping_add(1);
            }
            newly_checked
        };
        self.append(&newly_checked)?;
        // The log lock comes first, so no publish can append between the
        // snapshot and the rewrite.
        let mut log = self.log.lock().unwrap();
        let (snapshot, checked) = {
            let state = self.state.lock().unwrap();
            (state.by_height.clone(), state.checked.clone())
        };
        let count: usize = snapshot.values().map(Vec::len).sum();
        if log.lines
            <= count
                .saturating_mul(2)
                .saturating_add(MAX_UNCHECKED_PER_HEIGHT * 64)
        {
            return Ok(());
        }
        let Some(path) = log.path.clone() else {
            return Ok(());
        };
        let (text, lines) = render(&snapshot, &checked);
        log.file = crate::Sink::File(crate::replace_file(&path, &text)?);
        log.lines = lines;
        Ok(())
    }

    /// The pair at `height` whose hash is `commitment`.
    pub fn find(&self, height: u64, commitment: &Commitment) -> Option<Pair> {
        let state = self.state.lock().unwrap();
        state
            .by_height
            .get(&height)?
            .iter()
            .find(|pair| &pair.commitment() == commitment)
            .copied()
    }

    /// Every pair at or above `height`, from low to high, at most `limit`.
    pub fn from_height_limited(&self, height: u64, limit: usize) -> Vec<(u64, Pair)> {
        let state = self.state.lock().unwrap();
        state
            .by_height
            .range(height..)
            .flat_map(|(height, pairs)| pairs.iter().map(move |pair| (*height, *pair)))
            .take(limit)
            .collect()
    }

    /// Every pair at or above `height`, from low to high.
    pub fn from_height(&self, height: u64) -> Vec<(u64, Pair)> {
        self.from_height_limited(height, usize::MAX)
    }

    /// A number that changes at each new pair.
    pub fn generation(&self) -> u64 {
        self.state.lock().unwrap().generation
    }
}

fn line(height: u64, pair: &Pair, checked: bool) -> String {
    format!(
        "pair {height} {} {}{}\n",
        crate::fork_choice::to_hex(&pair.block),
        crate::fork_choice::to_hex(&pair.payee),
        if checked { " checked" } else { "" }
    )
}

/// The text up to the last line end.
fn complete_lines(text: &str) -> &str {
    text.rfind('\n').map_or("", |end| &text[..=end])
}

/// The text of the file, and its line count.
fn render(
    by_height: &BTreeMap<u64, Vec<Pair>>,
    checked: &HashSet<(u64, Pair)>,
) -> (Vec<u8>, usize) {
    let mut text = String::new();
    let mut lines = 0usize;
    for (height, pairs) in by_height {
        for pair in pairs {
            text.push_str(&line(*height, pair, checked.contains(&(*height, *pair))));
            lines = lines.saturating_add(1);
        }
    }
    (text.into_bytes(), lines)
}

type Parsed = (BTreeMap<u64, Vec<Pair>>, HashSet<(u64, Pair)>);

/// A pair comes again from the peers, so a bad line is dropped.
fn parse(text: &str) -> Parsed {
    let mut by_height: BTreeMap<u64, Vec<Pair>> = BTreeMap::new();
    let mut checked = HashSet::new();
    for (height, pair, is_checked) in text.lines().filter_map(parse_line) {
        let at_height = by_height.entry(height).or_default();
        if !at_height.contains(&pair) {
            at_height.push(pair);
            at_height.sort();
        }
        if is_checked {
            checked.insert((height, pair));
        }
    }
    (by_height, checked)
}

fn parse_line(line: &str) -> Option<(u64, Pair, bool)> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let (height, block, payee, is_checked) = match words.as_slice() {
        ["pair", height, block, payee] => (height, block, payee, false),
        ["pair", height, block, payee, "checked"] => (height, block, payee, true),
        _ => return None,
    };
    Some((
        height.parse().ok()?,
        Pair {
            block: crate::fork_choice::from_hex(block)?,
            payee: crate::fork_choice::from_hex(payee)?,
        },
        is_checked,
    ))
}

#[cfg(test)]
mod tests {
    use {super::*, crate::Block, std::fs::OpenOptions};

    fn pair(byte: u8) -> Pair {
        Pair {
            block: [byte; 32],
            payee: [byte.wrapping_add(100); 32],
        }
    }

    /// A view from height 100 to `tip`. Height 105 commits to `pair(5)`.
    fn view(tip: u64) -> BmmView {
        let view = BmmView::default();
        let blocks: Vec<(u64, Block)> = (100..=tip)
            .map(|height| {
                (
                    height,
                    Block {
                        hash: [height as u8; 32],
                        prev_hash: [(height as u8).wrapping_sub(1); 32],
                        commitment: (height == 105).then(|| pair(5).commitment()),
                        deposits: std::sync::Arc::from([]),
                        paid: std::sync::Arc::from([]),
                    },
                )
            })
            .collect();
        view.replace_from(&blocks);
        view
    }

    #[test]
    fn the_commitment_is_sha256_of_the_block_then_the_payee() {
        let mut bytes = [5u8; 32].to_vec();
        bytes.extend_from_slice(&[105u8; 32]);
        assert_eq!(
            pair(5).commitment(),
            solana_sha256_hasher::hash(&bytes).to_bytes()
        );
    }

    #[test]
    fn a_pair_that_matches_the_commitment_is_found() {
        let store = PairStore::default();
        let view = view(110);
        assert_eq!(store.publish(105, pair(5), &view).unwrap(), Publish::New);
        assert_eq!(store.publish(105, pair(5), &view).unwrap(), Publish::Known);
        assert_eq!(store.find(105, &pair(5).commitment()), Some(pair(5)));
        assert_eq!(store.find(106, &pair(5).commitment()), None);
    }

    #[test]
    fn a_pair_that_does_not_match_a_known_block_is_refused() {
        let store = PairStore::default();
        let view = view(110);
        assert!(matches!(
            store.publish(105, pair(6), &view).unwrap(),
            Publish::Refused(_)
        ));
        assert!(matches!(
            store.publish(104, pair(5), &view).unwrap(),
            Publish::Refused(_)
        ));
    }

    #[test]
    fn a_pair_for_the_next_block_waits() {
        let store = PairStore::default();
        let view = view(104);
        assert_eq!(store.publish(105, pair(5), &view).unwrap(), Publish::New);
        assert!(matches!(
            store.publish(106, pair(5), &view).unwrap(),
            Publish::Refused(_)
        ));
        assert_eq!(store.find(105, &pair(5).commitment()), Some(pair(5)));
    }

    #[test]
    fn the_unchecked_pairs_of_one_height_have_a_limit_but_a_match_always_enters() {
        let store = PairStore::default();
        for byte in 0..MAX_UNCHECKED_PER_HEIGHT as u8 {
            let junk = pair(byte.wrapping_add(50));
            assert_eq!(store.publish(105, junk, &view(104)).unwrap(), Publish::New);
        }
        assert!(matches!(
            store.publish(105, pair(5), &view(104)).unwrap(),
            Publish::Refused(_)
        ));
        assert_eq!(
            store.publish(105, pair(5), &view(110)).unwrap(),
            Publish::New
        );
    }

    #[test]
    fn an_empty_view_refuses_every_pair() {
        let store = PairStore::default();
        assert!(matches!(
            store.publish(1, pair(5), &BmmView::default()).unwrap(),
            Publish::Refused(_)
        ));
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bmm-pairs-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_pair_that_waits_leaves_when_its_block_does_not_match() {
        let store = PairStore::default();
        let junk = pair(50);
        assert_eq!(store.publish(105, junk, &view(104)).unwrap(), Publish::New);
        let arrived = view(110);
        store.maintain(&arrived).unwrap();
        assert_eq!(store.from_height(0), vec![]);
        assert_eq!(store.publish(105, pair(5), &arrived).unwrap(), Publish::New);
        store.maintain(&arrived).unwrap();
        assert_eq!(store.from_height(0), vec![(105, pair(5))]);
    }

    #[test]
    fn a_matching_pair_takes_the_place_of_the_waiting_junk() {
        let store = PairStore::default();
        for byte in 0..MAX_UNCHECKED_PER_HEIGHT as u8 {
            store
                .publish(105, pair(byte.wrapping_add(50)), &view(104))
                .unwrap();
        }
        assert_eq!(
            store.publish(105, pair(5), &view(110)).unwrap(),
            Publish::New
        );
        assert_eq!(store.from_height(105), vec![(105, pair(5))]);
    }

    #[test]
    fn a_part_of_a_last_line_is_dropped_at_the_open() {
        let dir = temp_dir("partial");
        let store = PairStore::default();
        store.open(&dir).unwrap();
        store.publish(105, pair(5), &view(110)).unwrap();
        let mut file = OpenOptions::new()
            .append(true)
            .open(dir.join(PAIRS_FILE))
            .unwrap();
        file.write_all(b"pair 106 0a0b").unwrap();
        let again = PairStore::default();
        again.open(&dir).unwrap();
        assert_eq!(again.from_height(0), vec![(105, pair(5))]);
        let text = fs::read_to_string(dir.join(PAIRS_FILE)).unwrap();
        assert!(text.ends_with('\n'));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_new_pair_adds_one_line_and_the_maintenance_drops_the_junk_lines() {
        let dir = temp_dir("append");
        let store = PairStore::default();
        store.open(&dir).unwrap();
        for byte in 0..MAX_UNCHECKED_PER_HEIGHT as u8 {
            store
                .publish(105, pair(byte.wrapping_add(50)), &view(104))
                .unwrap();
        }
        let lines = || {
            fs::read_to_string(dir.join(PAIRS_FILE))
                .unwrap()
                .lines()
                .count()
        };
        assert_eq!(lines(), MAX_UNCHECKED_PER_HEIGHT);
        store.log.lock().unwrap().lines = usize::MAX / 2;
        store.maintain(&view(110)).unwrap();
        assert_eq!(lines(), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The same heights as `view`, with other blocks from height 103 up.
    fn reorged(tip: u64) -> BmmView {
        let view = view(tip);
        let blocks: Vec<(u64, Block)> = (103..=tip)
            .map(|height| {
                (
                    height,
                    Block {
                        hash: [(height as u8).wrapping_add(50); 32],
                        prev_hash: [(height as u8).wrapping_add(49); 32],
                        commitment: None,
                        deposits: std::sync::Arc::from([]),
                        paid: std::sync::Arc::from([]),
                    },
                )
            })
            .collect();
        view.replace_from(&blocks);
        view
    }

    #[test]
    fn a_checked_pair_stays_through_a_reorg_and_counts_when_the_chain_returns() {
        let dir = temp_dir("reorg");
        let store = PairStore::default();
        store.open(&dir).unwrap();
        assert_eq!(
            store.publish(105, pair(5), &view(110)).unwrap(),
            Publish::New
        );
        store.maintain(&reorged(110)).unwrap();
        assert_eq!(store.find(105, &pair(5).commitment()), Some(pair(5)));
        assert_eq!(
            store.publish(105, pair(50), &view(104)).unwrap(),
            Publish::New
        );
        store.maintain(&view(110)).unwrap();
        assert_eq!(store.from_height(0), vec![(105, pair(5))]);
        let again = PairStore::default();
        again.open(&dir).unwrap();
        again.maintain(&reorged(110)).unwrap();
        assert_eq!(again.find(105, &pair(5).commitment()), Some(pair(5)));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_waiting_pair_that_its_block_matches_becomes_checked() {
        let store = PairStore::default();
        assert_eq!(
            store.publish(105, pair(5), &view(104)).unwrap(),
            Publish::New
        );
        store.maintain(&view(110)).unwrap();
        store.maintain(&reorged(110)).unwrap();
        assert_eq!(store.find(105, &pair(5).commitment()), Some(pair(5)));
    }

    #[test]
    fn a_pair_published_during_a_rewrite_stays_in_the_file() {
        let dir = temp_dir("concurrent");
        let store = std::sync::Arc::new(PairStore::default());
        store.open(&dir).unwrap();
        let tip = view(110);
        let writer = std::sync::Arc::clone(&store);
        let publisher = std::thread::spawn(move || {
            let tip = view(110);
            for byte in 0..MAX_UNCHECKED_PER_HEIGHT as u8 {
                writer
                    .publish(111, pair(byte.wrapping_add(150)), &tip)
                    .unwrap();
            }
        });
        for _ in 0..50 {
            store.log.lock().unwrap().lines = usize::MAX / 2;
            store.state.lock().unwrap().maintained = None;
            store.maintain(&tip).unwrap();
        }
        publisher.join().unwrap();
        let again = PairStore::default();
        again.open(&dir).unwrap();
        assert_eq!(again.from_height(0), store.from_height(0));
        assert_eq!(again.from_height(111).len(), MAX_UNCHECKED_PER_HEIGHT);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_append_leaves_no_part_of_a_line() {
        let dir = temp_dir("partial-write");
        let store = PairStore::default();
        store.open(&dir).unwrap();
        store.publish(105, pair(5), &view(110)).unwrap();
        let mut log = store.log.lock().unwrap();
        let failed =
            crate::append_or_roll_back(&mut log.file, b"pair 106 0a0b0c\n", |file, bytes| {
                file.write_all(&bytes[..6])?;
                Err(io::Error::other("no space left"))
            });
        assert!(failed.is_err());
        assert!(matches!(log.file, crate::Sink::File(_)));
        drop(log);
        store.publish(106, pair(6), &view(104)).ok();
        store.publish(111, pair(9), &view(110)).unwrap();
        let text = fs::read_to_string(dir.join(PAIRS_FILE)).unwrap();
        assert!(
            text.lines().all(|line| parse_line(line).is_some()),
            "{text}"
        );
        let again = PairStore::default();
        again.open(&dir).unwrap();
        assert_eq!(again.from_height(0), store.from_height(0));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_cut_breaks_the_log_and_later_writes_fail() {
        let dir = temp_dir("broken");
        let store = PairStore::default();
        store.open(&dir).unwrap();
        store.log.lock().unwrap().file = crate::Sink::Broken;
        assert!(store.publish(105, pair(5), &view(110)).is_err());
        assert!(store.publish(106, pair(6), &view(105)).is_err());
        let memory = PairStore::default();
        assert_eq!(
            memory.publish(105, pair(5), &view(110)).unwrap(),
            Publish::New
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_rewrite_that_cannot_rename_keeps_the_old_file_and_handle() {
        let dir = temp_dir("rename");
        let store = PairStore::default();
        store.open(&dir).unwrap();
        store.publish(105, pair(5), &view(110)).unwrap();
        fs::create_dir_all(dir.join(PAIRS_FILE).with_extension("tmp")).unwrap();
        store.log.lock().unwrap().lines = usize::MAX / 2;
        store.state.lock().unwrap().maintained = None;
        assert!(store.maintain(&view(110)).is_err());
        assert!(matches!(
            store.log.lock().unwrap().file,
            crate::Sink::File(_)
        ));
        store.publish(111, pair(9), &view(110)).unwrap();
        let again = PairStore::default();
        fs::remove_dir_all(dir.join(PAIRS_FILE).with_extension("tmp")).unwrap();
        again.open(&dir).unwrap();
        assert_eq!(again.from_height(0), store.from_height(0));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_bad_inner_line_is_dropped_at_the_open() {
        let dir = temp_dir("bad-inner");
        let store = PairStore::default();
        store.open(&dir).unwrap();
        store.publish(105, pair(5), &view(110)).unwrap();
        let mut file = OpenOptions::new()
            .append(true)
            .open(dir.join(PAIRS_FILE))
            .unwrap();
        file.write_all(b"pair 1pair 2\n").unwrap();
        drop(file);
        let again = PairStore::default();
        again.open(&dir).unwrap();
        assert_eq!(again.from_height(0), vec![(105, pair(5))]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_file_keeps_the_pairs_over_a_restart() {
        let dir = std::env::temp_dir().join(format!("bmm-pairs-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let store = PairStore::default();
        store.open(&dir).unwrap();
        store.publish(105, pair(5), &view(110)).unwrap();
        let again = PairStore::default();
        again.open(&dir).unwrap();
        assert_eq!(again.from_height(0), vec![(105, pair(5))]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
