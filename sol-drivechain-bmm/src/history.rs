use {
    crate::{
        RecordedBlock,
        fork_choice::{BankHash, Slot},
    },
    std::{
        collections::{BTreeMap, BTreeSet, HashMap, HashSet},
        fs::{self, File, OpenOptions},
        io::{self, Write},
        path::{Path, PathBuf},
    },
};

const HISTORY_FILE: &str = "bmm-fork-choice-history";
const HISTORY_TEMP_FILE: &str = "bmm-fork-choice-history.tmp";
const MAGIC_V1: &[u8; 8] = b"BMMHST01";
const MAGIC: &[u8; 8] = b"BMMHST02";
const PUT_RECORD: u8 = 1;
const PUT_HASH: u8 = 2;
const TRUNCATE: u8 = 3;
const PRUNE_RECORDS: u8 = 4;
const RECORD_LEN: usize = 8 + 32 + 8 + 32 + 32;
const SNAPSHOT_RECORD_LEN: usize = 8 + 8 + 32 + 32;
const HASH_LEN: usize = 8 + 32;
const COMPACT_MIN_JOURNAL: u64 = 1 << 20;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RootHistory {
    path: Option<PathBuf>,
    lineage: BTreeMap<Slot, BankHash>,
    slot_by_hash: HashMap<BankHash, Slot>,
    records: BTreeMap<Slot, RecordedBlock>,
    records_by_credit: BTreeSet<(u64, Slot)>,
    credit_floor: u64,
    snapshot_len: u64,
    journal_len: u64,
}

impl RootHistory {
    pub fn load(ledger: &Path) -> io::Result<Self> {
        let path = ledger.join(HISTORY_FILE);
        let mut history = Self {
            path: Some(path.clone()),
            ..Self::default()
        };
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(history),
            Err(error) => return Err(error),
        };
        if bytes.len() < MAGIC.len() {
            return Err(invalid_history());
        }
        let version = if &bytes[..MAGIC.len()] == MAGIC_V1 {
            1
        } else if &bytes[..MAGIC.len()] == MAGIC {
            2
        } else {
            return Err(invalid_history());
        };

        let mut cursor = MAGIC.len();
        history.credit_floor = read_u64(&bytes, &mut cursor)?;
        let lineage_count = read_count(&bytes, &mut cursor)?;
        ensure_snapshot_bytes(&bytes, cursor, lineage_count, HASH_LEN)?;
        for _ in 0..lineage_count {
            let slot = read_u64(&bytes, &mut cursor)?;
            let hash = read_hash(&bytes, &mut cursor)?;
            if history.lineage.contains_key(&slot) {
                return Err(invalid_history());
            }
            history.insert_hash(slot, hash);
        }
        let record_count = read_count(&bytes, &mut cursor)?;
        ensure_snapshot_bytes(
            &bytes,
            cursor,
            record_count,
            if version == 1 {
                RECORD_LEN
            } else {
                SNAPSHOT_RECORD_LEN
            },
        )?;
        for _ in 0..record_count {
            let block = if version == 1 {
                let block = read_record(&bytes, &mut cursor)?;
                if history.lineage.get(&block.slot) != Some(&block.bank_hash) {
                    return Err(invalid_history());
                }
                block
            } else {
                let slot = read_u64(&bytes, &mut cursor)?;
                let credited_height = read_u64(&bytes, &mut cursor)?;
                let credited_block = read_hash(&bytes, &mut cursor)?;
                let part_block = read_hash(&bytes, &mut cursor)?;
                let Some(bank_hash) = history.lineage.get(&slot).copied() else {
                    return Err(invalid_history());
                };
                RecordedBlock {
                    slot,
                    bank_hash,
                    credited_height,
                    credited_block,
                    part_block,
                }
            };
            if block.credited_height < history.credit_floor {
                return Err(invalid_history());
            }
            history.insert_record(block);
        }
        history.snapshot_len = cursor as u64;

        let mut valid_len = cursor;
        while cursor < bytes.len() {
            let event_start = cursor;
            let kind = bytes[cursor];
            cursor += 1;
            let payload_len = match kind {
                PUT_RECORD => RECORD_LEN,
                PUT_HASH => HASH_LEN,
                TRUNCATE | PRUNE_RECORDS => 8,
                _ => return Err(invalid_history()),
            };
            let Some(end) = cursor.checked_add(payload_len) else {
                return Err(invalid_history());
            };
            if end > bytes.len() {
                valid_len = event_start;
                break;
            }
            match kind {
                PUT_RECORD => {
                    let block = decode_record(&bytes[cursor..end])?;
                    history.insert_record(block);
                }
                PUT_HASH => {
                    let slot = u64::from_le_bytes(bytes[cursor..cursor + 8].try_into().unwrap());
                    let hash = bytes[cursor + 8..end].try_into().unwrap();
                    history.insert_hash(slot, hash);
                }
                TRUNCATE => {
                    let slot = u64::from_le_bytes(bytes[cursor..end].try_into().unwrap());
                    history.apply_truncate(slot);
                }
                PRUNE_RECORDS => {
                    let floor = u64::from_le_bytes(bytes[cursor..end].try_into().unwrap());
                    history.apply_prune(floor);
                }
                _ => unreachable!(),
            }
            cursor = end;
            valid_len = cursor;
        }
        if valid_len < bytes.len() {
            OpenOptions::new()
                .write(true)
                .open(&path)?
                .set_len(valid_len as u64)?;
            File::open(&path)?.sync_all()?;
        }
        history.journal_len = valid_len as u64 - history.snapshot_len;
        Ok(history)
    }

    pub fn contains_hash(&self, hash: &BankHash) -> bool {
        self.slot_by_hash.contains_key(hash)
    }

    pub fn contains_slot_hash(&self, slot: Slot, hash: &BankHash) -> bool {
        self.lineage.get(&slot) == Some(hash)
    }

    pub fn slot_for_hash(&self, hash: &BankHash) -> Option<Slot> {
        self.slot_by_hash.get(hash).copied()
    }

    pub fn records_for(&self, hashes: &[BankHash]) -> Vec<RecordedBlock> {
        let mut seen = HashSet::with_capacity(hashes.len());
        hashes
            .iter()
            .filter(|hash| seen.insert(**hash))
            .filter_map(|hash| {
                self.slot_by_hash
                    .get(hash)
                    .and_then(|slot| self.records.get(slot))
                    .copied()
            })
            .collect()
    }

    pub fn merge_root(&mut self, blocks: &[RecordedBlock], root: Slot) -> io::Result<bool> {
        let mut events = Vec::new();
        if self
            .lineage
            .last_key_value()
            .is_some_and(|(slot, _)| *slot > root)
        {
            push_event(&mut events, TRUNCATE, &root.to_le_bytes());
        }

        let mut blocks: Vec<_> = blocks
            .iter()
            .filter(|block| block.slot <= root)
            .copied()
            .collect();
        blocks.sort_unstable_by_key(|block| block.slot);
        blocks.dedup_by_key(|block| block.slot);
        for block in blocks {
            let current_hash = self.lineage.get(&block.slot);
            let current_record = self.records.get(&block.slot);
            if current_hash != Some(&block.bank_hash) {
                if block.credited_height >= self.credit_floor {
                    push_record_event(&mut events, block);
                } else {
                    push_hash_event(&mut events, block.slot, &block.bank_hash);
                }
            } else if block.credited_height >= self.credit_floor && current_record != Some(&block) {
                push_record_event(&mut events, block);
            }
        }
        self.commit_events(events)
    }

    pub fn truncate_above(&mut self, slot: Slot) -> io::Result<bool> {
        if !self
            .lineage
            .last_key_value()
            .is_some_and(|(current, _)| *current > slot)
        {
            return Ok(false);
        }
        let mut events = Vec::with_capacity(9);
        push_event(&mut events, TRUNCATE, &slot.to_le_bytes());
        self.commit_events(events)
    }

    pub fn prune_before_credit(&mut self, floor: u64) -> io::Result<bool> {
        if floor <= self.credit_floor {
            return Ok(false);
        }
        let mut events = Vec::with_capacity(9);
        push_event(&mut events, PRUNE_RECORDS, &floor.to_le_bytes());
        self.commit_events(events)
    }

    pub fn compact(&mut self) -> io::Result<()> {
        let Some(path) = &self.path else {
            self.journal_len = 0;
            return Ok(());
        };
        let temp = path.with_file_name(HISTORY_TEMP_FILE);
        let mut file = File::create(&temp)?;
        file.write_all(MAGIC)?;
        write_u64(&mut file, self.credit_floor)?;
        write_u64(&mut file, self.lineage.len() as u64)?;
        for (slot, hash) in &self.lineage {
            write_u64(&mut file, *slot)?;
            file.write_all(hash)?;
        }
        write_u64(&mut file, self.records.len() as u64)?;
        for block in self.records.values() {
            write_u64(&mut file, block.slot)?;
            write_u64(&mut file, block.credited_height)?;
            file.write_all(&block.credited_block)?;
            file.write_all(&block.part_block)?;
        }
        file.sync_all()?;
        fs::rename(&temp, path)?;
        crate::sync_parent(path)?;
        self.snapshot_len = fs::metadata(path)?.len();
        self.journal_len = 0;
        Ok(())
    }

    fn commit_events(&mut self, events: Vec<u8>) -> io::Result<bool> {
        if events.is_empty() {
            return Ok(false);
        }
        if self.path.is_some() {
            if self.snapshot_len == 0 {
                self.compact()?;
            }
            let path = self.path.as_ref().unwrap();
            let mut file = OpenOptions::new().append(true).open(path)?;
            file.write_all(&events)?;
            file.sync_all()?;
            self.journal_len = self.journal_len.saturating_add(events.len() as u64);
        }
        self.apply_events(&events)?;
        if self.path.is_some() && self.journal_len >= self.snapshot_len.max(COMPACT_MIN_JOURNAL) {
            self.compact()?;
        }
        Ok(true)
    }

    fn apply_events(&mut self, events: &[u8]) -> io::Result<()> {
        let mut cursor = 0;
        while cursor < events.len() {
            let kind = events[cursor];
            cursor += 1;
            let payload_len = match kind {
                PUT_RECORD => RECORD_LEN,
                PUT_HASH => HASH_LEN,
                TRUNCATE | PRUNE_RECORDS => 8,
                _ => return Err(invalid_history()),
            };
            let end = cursor
                .checked_add(payload_len)
                .ok_or_else(invalid_history)?;
            if end > events.len() {
                return Err(invalid_history());
            }
            match kind {
                PUT_RECORD => self.insert_record(decode_record(&events[cursor..end])?),
                PUT_HASH => {
                    let slot = u64::from_le_bytes(events[cursor..cursor + 8].try_into().unwrap());
                    let hash = events[cursor + 8..end].try_into().unwrap();
                    self.insert_hash(slot, hash);
                }
                TRUNCATE => {
                    let slot = u64::from_le_bytes(events[cursor..end].try_into().unwrap());
                    self.apply_truncate(slot);
                }
                PRUNE_RECORDS => {
                    let floor = u64::from_le_bytes(events[cursor..end].try_into().unwrap());
                    self.apply_prune(floor);
                }
                _ => unreachable!(),
            }
            cursor = end;
        }
        Ok(())
    }

    fn insert_record(&mut self, block: RecordedBlock) {
        self.insert_hash(block.slot, block.bank_hash);
        self.remove_record(block.slot);
        self.records.insert(block.slot, block);
        self.records_by_credit
            .insert((block.credited_height, block.slot));
    }

    fn insert_hash(&mut self, slot: Slot, hash: BankHash) {
        if self.lineage.get(&slot) == Some(&hash) {
            return;
        }
        self.remove_record(slot);
        self.remove_hash(slot);
        self.lineage.insert(slot, hash);
        self.slot_by_hash.insert(hash, slot);
    }

    fn remove_hash(&mut self, slot: Slot) {
        let Some(hash) = self.lineage.remove(&slot) else {
            return;
        };
        if self.slot_by_hash.get(&hash) == Some(&slot) {
            self.slot_by_hash.remove(&hash);
        }
    }

    fn remove_record(&mut self, slot: Slot) {
        if let Some(block) = self.records.remove(&slot) {
            self.records_by_credit
                .remove(&(block.credited_height, block.slot));
        }
    }

    fn apply_truncate(&mut self, slot: Slot) {
        let removed: Vec<_> = self
            .lineage
            .range((std::ops::Bound::Excluded(slot), std::ops::Bound::Unbounded))
            .map(|(slot, _)| *slot)
            .collect();
        for slot in removed {
            self.remove_record(slot);
            self.remove_hash(slot);
        }
    }

    fn apply_prune(&mut self, floor: u64) {
        self.credit_floor = self.credit_floor.max(floor);
        let expired: Vec<_> = self
            .records_by_credit
            .range(..(self.credit_floor, 0))
            .map(|(_, slot)| *slot)
            .collect();
        for slot in expired {
            self.remove_record(slot);
        }
    }
}

fn push_record_event(events: &mut Vec<u8>, block: RecordedBlock) {
    let mut payload = Vec::with_capacity(RECORD_LEN);
    encode_record(&mut payload, &block);
    push_event(events, PUT_RECORD, &payload);
}

fn push_hash_event(events: &mut Vec<u8>, slot: Slot, hash: &BankHash) {
    let mut payload = Vec::with_capacity(HASH_LEN);
    payload.extend_from_slice(&slot.to_le_bytes());
    payload.extend_from_slice(hash);
    push_event(events, PUT_HASH, &payload);
}

fn push_event(events: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    events.push(kind);
    events.extend_from_slice(payload);
}

fn encode_record(bytes: &mut Vec<u8>, block: &RecordedBlock) {
    bytes.extend_from_slice(&block.slot.to_le_bytes());
    bytes.extend_from_slice(&block.bank_hash);
    bytes.extend_from_slice(&block.credited_height.to_le_bytes());
    bytes.extend_from_slice(&block.credited_block);
    bytes.extend_from_slice(&block.part_block);
}

fn decode_record(bytes: &[u8]) -> io::Result<RecordedBlock> {
    if bytes.len() != RECORD_LEN {
        return Err(invalid_history());
    }
    Ok(RecordedBlock {
        slot: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        bank_hash: bytes[8..40].try_into().unwrap(),
        credited_height: u64::from_le_bytes(bytes[40..48].try_into().unwrap()),
        credited_block: bytes[48..80].try_into().unwrap(),
        part_block: bytes[80..112].try_into().unwrap(),
    })
}

fn read_record(bytes: &[u8], cursor: &mut usize) -> io::Result<RecordedBlock> {
    let end = cursor.checked_add(RECORD_LEN).ok_or_else(invalid_history)?;
    let block = decode_record(bytes.get(*cursor..end).ok_or_else(invalid_history)?)?;
    *cursor = end;
    Ok(block)
}

fn read_count(bytes: &[u8], cursor: &mut usize) -> io::Result<usize> {
    let count = read_u64(bytes, cursor)?;
    usize::try_from(count).map_err(|_| invalid_history())
}

fn ensure_snapshot_bytes(
    bytes: &[u8],
    cursor: usize,
    count: usize,
    record_len: usize,
) -> io::Result<()> {
    let len = count.checked_mul(record_len).ok_or_else(invalid_history)?;
    let end = cursor.checked_add(len).ok_or_else(invalid_history)?;
    if end > bytes.len() {
        return Err(invalid_history());
    }
    Ok(())
}

fn write_u64(writer: &mut impl Write, value: u64) -> io::Result<()> {
    writer.write_all(&value.to_le_bytes())
}

fn read_u64(bytes: &[u8], cursor: &mut usize) -> io::Result<u64> {
    let end = cursor.checked_add(8).ok_or_else(invalid_history)?;
    let value = u64::from_le_bytes(
        bytes
            .get(*cursor..end)
            .ok_or_else(invalid_history)?
            .try_into()
            .unwrap(),
    );
    *cursor = end;
    Ok(value)
}

fn read_hash(bytes: &[u8], cursor: &mut usize) -> io::Result<BankHash> {
    let end = cursor.checked_add(32).ok_or_else(invalid_history)?;
    let hash = bytes
        .get(*cursor..end)
        .ok_or_else(invalid_history)?
        .try_into()
        .unwrap();
    *cursor = end;
    Ok(hash)
}

fn invalid_history() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "BMM root history is corrupt")
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        std::sync::atomic::{AtomicUsize, Ordering},
    };

    static NEXT_LEDGER: AtomicUsize = AtomicUsize::new(0);

    fn block(slot: Slot, byte: u8, credited_height: u64) -> RecordedBlock {
        RecordedBlock {
            slot,
            bank_hash: [byte; 32],
            credited_height,
            credited_block: [byte.wrapping_add(1); 32],
            part_block: [byte.wrapping_add(2); 32],
        }
    }

    fn ledger() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "bmm-root-history-{}-{}",
            std::process::id(),
            NEXT_LEDGER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn history_journal_round_trips_hashes_and_recent_records() {
        let ledger = ledger();
        let first = block(32, 1, 100);
        let second = block(64, 2, 101);
        let mut history = RootHistory::load(&ledger).unwrap();
        assert!(history.merge_root(&[first, second], 64).unwrap());
        let journal_len = fs::metadata(ledger.join(HISTORY_FILE)).unwrap().len();
        assert!(!history.merge_root(&[first, second], 64).unwrap());
        assert_eq!(
            fs::metadata(ledger.join(HISTORY_FILE)).unwrap().len(),
            journal_len
        );
        assert!(history.prune_before_credit(101).unwrap());

        let mut loaded = RootHistory::load(&ledger).unwrap();
        assert!(loaded.contains_hash(&first.bank_hash));
        assert_eq!(
            loaded.records_for(&[first.bank_hash]),
            Vec::<RecordedBlock>::new()
        );
        assert_eq!(loaded.records_for(&[second.bank_hash]), vec![second]);
        assert_eq!(
            loaded.records_for(&[first.bank_hash, second.bank_hash]),
            vec![second]
        );

        loaded.compact().unwrap();
        let loaded = RootHistory::load(&ledger).unwrap();
        assert!(loaded.contains_hash(&first.bank_hash));
        assert_eq!(
            loaded.records_for(&[first.bank_hash]),
            Vec::<RecordedBlock>::new()
        );
        assert_eq!(loaded.records_for(&[second.bank_hash]), vec![second]);
        fs::remove_dir_all(ledger).unwrap();
    }

    #[test]
    fn history_loads_full_record_snapshots_from_the_previous_format() {
        let ledger = ledger();
        let block = block(32, 1, 100);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC_V1);
        bytes.extend_from_slice(&0u64.to_le_bytes());
        bytes.extend_from_slice(&1u64.to_le_bytes());
        bytes.extend_from_slice(&block.slot.to_le_bytes());
        bytes.extend_from_slice(&block.bank_hash);
        bytes.extend_from_slice(&1u64.to_le_bytes());
        encode_record(&mut bytes, &block);
        fs::write(ledger.join(HISTORY_FILE), bytes).unwrap();

        let mut history = RootHistory::load(&ledger).unwrap();
        assert_eq!(history.records_for(&[block.bank_hash]), vec![block]);
        history.compact().unwrap();
        let history = RootHistory::load(&ledger).unwrap();
        assert_eq!(history.records_for(&[block.bank_hash]), vec![block]);
        fs::remove_dir_all(ledger).unwrap();
    }

    #[test]
    fn rollback_removes_hashes_above_the_selected_root() {
        let ledger = ledger();
        let first = block(32, 1, 100);
        let second = block(64, 2, 101);
        let mut history = RootHistory::load(&ledger).unwrap();
        history.merge_root(&[first, second], 64).unwrap();
        assert!(history.truncate_above(32).unwrap());
        let loaded = RootHistory::load(&ledger).unwrap();
        assert!(loaded.contains_hash(&first.bank_hash));
        assert!(!loaded.contains_hash(&second.bank_hash));
        fs::remove_dir_all(ledger).unwrap();
    }

    #[test]
    fn history_ignores_a_truncated_final_event() {
        let ledger = ledger();
        let first = block(32, 1, 100);
        let mut history = RootHistory::load(&ledger).unwrap();
        history.merge_root(&[first], 32).unwrap();
        OpenOptions::new()
            .append(true)
            .open(ledger.join(HISTORY_FILE))
            .unwrap()
            .write_all(&[PUT_RECORD, 1, 2])
            .unwrap();
        let loaded = RootHistory::load(&ledger).unwrap();
        assert!(loaded.contains_hash(&first.bank_hash));
        assert_eq!(
            fs::metadata(ledger.join(HISTORY_FILE)).unwrap().len(),
            loaded.snapshot_len + loaded.journal_len
        );
        fs::remove_dir_all(ledger).unwrap();
    }
}
