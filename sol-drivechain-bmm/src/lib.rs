//! The eCash view of a SOL drivechain validator.
//!
//! Each validator reads the active eCash chain from its own enforcer. Before a
//! `settle_bmm(H, M, S)` runs, the runtime asks this view: is block M the
//! active block at height H, deep enough, and which commitment does its
//! coinbase hold for the sidechain? The bank adds if Solana block S is in its
//! block record. The answer goes into the `BmmAnswer` account of that tx.
//!
//! Before a `credit_deposits(H, M, first, count)` runs, the runtime asks this
//! view for the deposits of block M at height H. The answer goes into the
//! `DepositAnswer` account of that tx.

pub mod answers;
#[cfg(feature = "poller")]
mod enforcer;
pub mod fork_choice;
pub mod history;
pub mod pairs;
#[cfg(feature = "poller")]
mod poller;
#[cfg(feature = "poller")]
mod push;

#[cfg(feature = "poller")]
pub use {poller::start_poller, push::start_pair_push};
use {
    solana_pubkey::Pubkey,
    std::{
        collections::{BTreeMap, HashMap},
        sync::{
            Arc, Condvar, Mutex, OnceLock,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    },
};

/// The bridge program of the SOL drivechain.
pub const BRIDGE_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("ARA8mQfWk85ULDLAujy3b8gLknFF2QzrsAKHYbc8beu");

/// The account that holds the pre-check answer for one tx. The runtime builds
/// it for each tx, the same way as the instructions sysvar.
pub const BMM_ANSWER_ID: Pubkey =
    Pubkey::from_str_const("BmmAnswer1111111111111111111111111111111111");

/// The account that holds the answer for one `bundle_paid`. The runtime
/// builds it for each tx, the same way as the instructions sysvar.
pub const BMM_PAID_ID: Pubkey =
    Pubkey::from_str_const("BmmPaid111111111111111111111111111111111111");

/// The length of the `BmmPaid` data: height, block hash, M6ID, status, and
/// the height of the Succeeded event.
pub const BMM_PAID_LEN: usize = 8 + 32 + 32 + 1 + 8;

/// The Anchor discriminator of `bundle_paid`:
/// sha256("global:bundle_paid")[..8].
pub const BUNDLE_PAID_DISCRIMINATOR: [u8; 8] = [252, 58, 105, 195, 106, 211, 35, 52];

/// The ID of a withdrawal bundle, in the byte order of its ConsensusHex.
pub type M6id = [u8; 32];

/// The account that holds the block record: the last block of each
/// `BLOCK_RECORD_STRIDE` slots on the fork, for `BLOCK_RECORD_ENTRIES`
/// strides. A settle can pay only a commitment to a block in this record. The
/// genesis holds this account at `BLOCK_RECORD_LEN` bytes and rent-exempt.
pub const BMM_BLOCKS_ID: Pubkey =
    Pubkey::from_str_const("BmmB1ocks1111111111111111111111111111111111");

pub const BLOCK_RECORD_STRIDE: u64 = 32;
pub const BLOCK_RECORD_ENTRIES: usize = 2048;

/// One entry: the slot, the bank hash, the credited eCash height, the
/// credited eCash block, and the eCash block of the parts so far.
const BLOCK_RECORD_ENTRY_LEN: usize = 8 + 32 + 8 + 32 + 32;
pub const BLOCK_RECORD_LEN: usize = BLOCK_RECORD_ENTRIES * BLOCK_RECORD_ENTRY_LEN;

/// One block of a block record, with the deposit credits of its bank.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecordedBlock {
    pub slot: u64,
    pub bank_hash: [u8; 32],
    pub credited_height: u64,
    pub credited_block: BlockHash,
    pub part_block: BlockHash,
}

impl RecordedBlock {
    /// The credits of the bank of this block, with the lag of the bridge
    /// config.
    pub fn credits(&self, lag: u64) -> Credits {
        Credits {
            credited_height: self.credited_height,
            credited_block: self.credited_block,
            part_block: self.part_block,
            lag,
        }
    }
}

/// The account that holds the deposits of one eCash block for one
/// `credit_deposits`. The runtime builds it for each tx, the same way as the
/// instructions sysvar.
pub const DEPOSIT_ANSWER_ID: Pubkey =
    Pubkey::from_str_const("DepositAnswer111111111111111111111111111111");

/// The seed of the treasury PDA, which collects every transaction fee.
pub const TREASURY_SEED: &[u8] = b"treasury";

/// The seed of the bridge config PDA.
pub const CONFIG_SEED: &[u8] = b"config";

/// The Anchor discriminator of the bridge `Config` account:
/// sha256("account:Config")[..8].
pub const CONFIG_DISCRIMINATOR: [u8; 8] = [155, 12, 170, 224, 30, 250, 204, 130];

/// The offsets of the deposit fields in the bridge `Config` account. The
/// bridge tests read the account at these offsets.
const CONFIG_BMM_NEXT_HEIGHT: usize = 64;
const CONFIG_DEPOSIT_CONFIRMATIONS: usize = 80;
const CONFIG_DEPOSIT_LAG: usize = 88;
const CONFIG_CREDITED_HEIGHT: usize = 96;
const CONFIG_CREDITED_BLOCK: usize = 104;
const CONFIG_CREDITED_BLOCK_END: usize = 136;
const CONFIG_CREDIT_INDEX: usize = 136;
const CONFIG_CREDIT_PART_BLOCK: usize = 144;
const CONFIG_CREDIT_PART_BLOCK_END: usize = 176;
const CONFIG_PAID_THROUGH: usize = 203;
const CONFIG_BUNDLED_THROUGH: usize = 211;
const CONFIG_BUNDLE_SEALED_HEIGHT: usize = 219;

/// The Anchor discriminator of `credit_deposits`:
/// sha256("global:credit_deposits")[..8].
pub const CREDIT_DEPOSITS_DISCRIMINATOR: [u8; 8] = [81, 116, 1, 140, 214, 108, 237, 178];

/// The head of the `DepositAnswer` data: height, block hash, parent hash,
/// deposit count of the block, first index, entry count.
pub const DEPOSIT_ANSWER_HEAD_LEN: usize = 8 + 32 + 32 + 4 + 4 + 1;

/// One `DepositAnswer` entry: sequence number, value in sats, a flag, and the
/// target pubkey.
pub const DEPOSIT_ANSWER_ENTRY_LEN: usize = 8 + 8 + 1 + 32;

/// The Anchor discriminator of `settle_bmm`: sha256("global:settle_bmm")[..8].
pub const SETTLE_BMM_DISCRIMINATOR: [u8; 8] = [223, 214, 151, 212, 138, 42, 77, 15];

/// N when the genesis holds no `BmmParams` account.
pub const DEFAULT_CONFIRMATIONS: u64 = 6;

/// The account that holds the BMM values of the cluster. Only the genesis
/// writes it, so every validator reads the same values.
pub const BMM_PARAMS_ID: Pubkey =
    Pubkey::from_str_const("BmmParams1111111111111111111111111111111111");

const PARAMS_MAGIC: [u8; 8] = *b"bmmprm01";
pub const PARAMS_LEN: usize = 8 + 1 + 8 + 8 + 8;

/// The BMM values of the cluster, from the genesis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainParams {
    /// The BIP300 slot of the sidechain on eCash.
    pub sidechain_slot: u8,
    /// N, the eCash blocks on top of a block before its settle.
    pub confirmations: u64,
    /// K, the eCash blocks on top of a checkpoint before it becomes a root.
    pub root_depth: u64,
    /// L, the eCash blocks without a checkpoint before the stake votes root.
    pub fallback_blocks: u64,
}

impl ChainParams {
    pub fn to_data(&self) -> [u8; PARAMS_LEN] {
        let mut data = [0u8; PARAMS_LEN];
        data[..8].copy_from_slice(&PARAMS_MAGIC);
        data[8] = self.sidechain_slot;
        data[9..17].copy_from_slice(&self.confirmations.to_le_bytes());
        data[17..25].copy_from_slice(&self.root_depth.to_le_bytes());
        data[25..33].copy_from_slice(&self.fallback_blocks.to_le_bytes());
        data
    }

    pub fn read(data: &[u8]) -> Option<Self> {
        let data: &[u8; PARAMS_LEN] = data.try_into().ok()?;
        if data[..8] != PARAMS_MAGIC {
            return None;
        }
        let word = |at: usize| {
            Some(u64::from_le_bytes(
                data.get(at..at.checked_add(8)?)?.try_into().ok()?,
            ))
        };
        Some(Self {
            sidechain_slot: data[8],
            confirmations: word(9)?,
            root_depth: word(17)?,
            fallback_blocks: word(25)?,
        })
    }
}

/// The questions of one replayed slot wait this long in all for a late
/// eCash block, while the enforcer answers.
pub const REPLAY_WAIT: Duration = Duration::from_secs(10);

/// The replayed slots of one leader in one epoch wait this long in all, so a
/// staked leader cannot make each of its blocks wait `REPLAY_WAIT`.
pub const LEADER_REPLAY_WAIT: Duration = Duration::from_secs(60);

/// The size of the `BmmAnswer` data: height, block hash, found, commitment,
/// Solana block, recorded, credited height, credits active.
pub const BMM_ANSWER_LEN: usize = 8 + 32 + 1 + 32 + 32 + 1 + 8 + 1;

/// A 32-byte block hash, in the internal byte order of Bitcoin. That is the
/// reverse of the hex that block explorers show.
pub type BlockHash = [u8; 32];

/// A 32-byte BMM commitment from an eCash coinbase.
pub type Commitment = [u8; 32];

/// An eCash height, its block hash, and the commitment in its coinbase.
pub type HeightCommitment = (u64, BlockHash, Commitment);

/// Where a store writes its lines.
#[derive(Debug, Default)]
pub(crate) enum Sink {
    /// No file, by design: the store lives in memory.
    #[default]
    Memory,
    File(std::fs::File),
    /// A write failed and its cut failed too. Every later write fails.
    Broken,
}

/// Appends `text` to the file of `sink`, with one sync. A failed write cuts
/// the file back to its old length, so no part of a line stays. A failed cut
/// breaks the sink.
pub(crate) fn append_or_roll_back(
    sink: &mut Sink,
    text: &[u8],
    write: impl FnOnce(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let handle = match sink {
        Sink::Memory => return Ok(()),
        Sink::Broken => return Err(std::io::Error::other("an earlier write to the log failed")),
        Sink::File(handle) => handle,
    };
    let len = handle.metadata()?.len();
    let Err(error) = write(handle, text).and_then(|()| handle.sync_data()) else {
        return Ok(());
    };
    if handle
        .set_len(len)
        .and_then(|()| handle.sync_data())
        .is_err()
    {
        *sink = Sink::Broken;
    }
    Err(error)
}

/// Writes `text` as the new file at `path` in one rename, and gives a handle
/// that appends to it. The handle opens before the rename, so a failure leaves
/// the old file and its handle as they were.
pub(crate) fn replace_file(path: &std::path::Path, text: &[u8]) -> std::io::Result<std::fs::File> {
    use std::io::Write;
    let temp = path.with_extension("tmp");
    let mut out = std::fs::File::create(&temp)?;
    out.write_all(text)?;
    out.sync_all()?;
    let handle = std::fs::OpenOptions::new().append(true).open(&temp)?;
    std::fs::rename(&temp, path)?;
    sync_parent(path)?;
    Ok(handle)
}

/// Syncs the directory of `path`, so a rename into it survives a crash.
pub(crate) fn sync_parent(path: &std::path::Path) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::File::open(parent)?.sync_all()
}

/// `N` bytes from base58 text. Text longer than the base58 of `N` bytes fails
/// before the decode, which takes time in the square of its length.
pub(crate) fn decode_base58<const N: usize>(text: &str) -> Option<[u8; N]> {
    let longest = N.saturating_mul(137).checked_div(100)?.saturating_add(1);
    if text.len() > longest {
        return None;
    }
    bs58::decode(text).into_vec().ok()?.try_into().ok()
}

thread_local! {
    static PRODUCTION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs `f` as block production, so the BMM check of the bank asks as a
/// leader: no wait, and N + 2 blocks on top.
pub fn produce_block<T>(f: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            PRODUCTION.set(self.0);
        }
    }
    let _restore = Restore(PRODUCTION.replace(true));
    f()
}

/// True inside `produce_block` on this thread.
pub fn in_block_production() -> bool {
    PRODUCTION.get()
}

/// The treasury PDA of the bridge.
pub fn treasury() -> Pubkey {
    static TREASURY: OnceLock<Pubkey> = OnceLock::new();
    *TREASURY.get_or_init(|| Pubkey::find_program_address(&[TREASURY_SEED], &BRIDGE_PROGRAM_ID).0)
}

/// The config PDA of the bridge.
pub fn config() -> Pubkey {
    static CONFIG: OnceLock<Pubkey> = OnceLock::new();
    *CONFIG.get_or_init(|| Pubkey::find_program_address(&[CONFIG_SEED], &BRIDGE_PROGRAM_ID).0)
}

fn config_u64(data: &[u8], at: usize) -> Option<u64> {
    if data.get(..8)? != CONFIG_DISCRIMINATOR {
        return None;
    }
    let end = at.checked_add(8)?;
    Some(u64::from_le_bytes(data.get(at..end)?.try_into().ok()?))
}

/// D, the eCash confirmations before a credit, from the bridge config data.
pub fn deposit_confirmations(config_data: &[u8]) -> Option<u64> {
    config_u64(config_data, CONFIG_DEPOSIT_CONFIRMATIONS)
}

/// The credited eCash height when the live bundle was sealed, or `None`
/// without a live bundle. Its M6 pays out at a higher eCash height.
pub fn live_bundle_sealed_height(config_data: &[u8]) -> Option<u64> {
    let paid_through = config_u64(config_data, CONFIG_PAID_THROUGH)?;
    let bundled_through = config_u64(config_data, CONFIG_BUNDLED_THROUGH)?;
    (bundled_through > paid_through)
        .then(|| config_u64(config_data, CONFIG_BUNDLE_SEALED_HEIGHT))
        .flatten()
}

/// The lowest eCash height that a settle may still name, from the bridge
/// config data.
pub fn bmm_next_height(config_data: &[u8]) -> Option<u64> {
    config_u64(config_data, CONFIG_BMM_NEXT_HEIGHT)
}

/// The index of the next deposit to credit, from the bridge config data.
pub fn credit_index(config_data: &[u8]) -> Option<u64> {
    config_u64(config_data, CONFIG_CREDIT_INDEX)
}

/// The deposit credits of a bank, from its bridge config data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Credits {
    /// The highest eCash height whose deposits the bank credited in full.
    pub credited_height: u64,
    /// The eCash block at `credited_height`. Zero before the first credit.
    pub credited_block: BlockHash,
    /// The eCash block at `credited_height + 1` whose first deposits the
    /// bank credited. Zero when no part is open.
    pub part_block: BlockHash,
    /// A checkpoint at eCash height H counts only with
    /// `credited_height + lag >= H`.
    pub lag: u64,
}

impl Credits {
    /// Reads the deposit credits from the bridge config data.
    pub fn read(config_data: &[u8]) -> Option<Self> {
        Some(Self {
            credited_height: config_u64(config_data, CONFIG_CREDITED_HEIGHT)?,
            credited_block: config_data
                .get(CONFIG_CREDITED_BLOCK..CONFIG_CREDITED_BLOCK_END)?
                .try_into()
                .ok()?,
            part_block: config_data
                .get(CONFIG_CREDIT_PART_BLOCK..CONFIG_CREDIT_PART_BLOCK_END)?
                .try_into()
                .ok()?,
            lag: config_u64(config_data, CONFIG_DEPOSIT_LAG)?,
        })
    }
}

/// What a `settle_bmm` instruction names: the eCash height, the eCash block,
/// and the Solana block of the pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Question {
    pub height: u64,
    pub block_hash: BlockHash,
    pub solana_block: [u8; 32],
}

/// The question of a `settle_bmm` instruction, or `None` for any other
/// instruction.
pub fn settle_bmm_question(program_id: &Pubkey, data: &[u8]) -> Option<Question> {
    if program_id != &BRIDGE_PROGRAM_ID {
        return None;
    }
    let (discriminator, arguments) = data.split_first_chunk::<8>()?;
    if discriminator != &SETTLE_BMM_DISCRIMINATOR {
        return None;
    }
    let (height, rest) = arguments.split_first_chunk::<8>()?;
    let (block_hash, rest) = rest.split_first_chunk::<32>()?;
    let solana_block = rest.first_chunk::<32>()?;
    Some(Question {
        height: u64::from_le_bytes(*height),
        block_hash: *block_hash,
        solana_block: *solana_block,
    })
}

/// The credits of the Solana block of a settle, from its entry in the block
/// record of the bank.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordAnswer {
    pub credited_height: u64,
    /// The active eCash chain holds every block that the bank credited.
    pub credits_active: bool,
}

/// The data of the `BmmAnswer` account for one question and its answer.
/// `record` is `None` when the block record does not hold the Solana block.
pub fn answer_data(
    question: &Question,
    commitment: Option<Commitment>,
    record: Option<RecordAnswer>,
) -> [u8; BMM_ANSWER_LEN] {
    let mut data = [0u8; BMM_ANSWER_LEN];
    data[..8].copy_from_slice(&question.height.to_le_bytes());
    data[8..40].copy_from_slice(&question.block_hash);
    if let Some(commitment) = commitment {
        data[40] = 1;
        data[41..73].copy_from_slice(&commitment);
    }
    data[73..105].copy_from_slice(&question.solana_block);
    if let Some(record) = record {
        data[105] = 1;
        data[106..114].copy_from_slice(&record.credited_height.to_le_bytes());
        data[114] = u8::from(record.credits_active);
    }
    data
}

/// What a `bundle_paid` instruction names: the eCash height and block of the
/// Succeeded event, and the M6ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaidQuestion {
    pub height: u64,
    pub block_hash: BlockHash,
    pub m6id: M6id,
}

/// The question of a `bundle_paid(through, height, block_hash, m6id)`
/// instruction, or `None` for any other instruction.
pub fn bundle_paid_question(program_id: &Pubkey, data: &[u8]) -> Option<PaidQuestion> {
    if program_id != &BRIDGE_PROGRAM_ID {
        return None;
    }
    let (discriminator, arguments) = data.split_first_chunk::<8>()?;
    if discriminator != &BUNDLE_PAID_DISCRIMINATOR {
        return None;
    }
    let (_through, rest) = arguments.split_first_chunk::<8>()?;
    let (height, rest) = rest.split_first_chunk::<8>()?;
    let (block_hash, rest) = rest.split_first_chunk::<32>()?;
    let m6id = rest.first_chunk::<32>()?;
    Some(PaidQuestion {
        height: u64::from_le_bytes(*height),
        block_hash: *block_hash,
        m6id: *m6id,
    })
}

/// The data of the `BmmPaid` account. Status 1 and the paid height H when
/// block `block_hash` at H holds a Succeeded event for the M6ID, else 0.
pub fn paid_answer_data(question: &PaidQuestion, paid: bool) -> [u8; BMM_PAID_LEN] {
    let mut data = [0u8; BMM_PAID_LEN];
    data[..8].copy_from_slice(&question.height.to_le_bytes());
    data[8..40].copy_from_slice(&question.block_hash);
    data[40..72].copy_from_slice(&question.m6id);
    if paid {
        data[72] = 1;
        data[73..81].copy_from_slice(&question.height.to_le_bytes());
    }
    data
}

/// What a `credit_deposits` instruction names: the eCash height, the eCash
/// block, the index of the first deposit, and the deposit count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreditQuestion {
    pub height: u64,
    pub block_hash: BlockHash,
    pub first: u32,
    pub count: u8,
}

/// The question of a `credit_deposits` instruction, or `None` for any other
/// instruction.
pub fn credit_deposits_question(program_id: &Pubkey, data: &[u8]) -> Option<CreditQuestion> {
    if program_id != &BRIDGE_PROGRAM_ID {
        return None;
    }
    let (discriminator, arguments) = data.split_first_chunk::<8>()?;
    if discriminator != &CREDIT_DEPOSITS_DISCRIMINATOR {
        return None;
    }
    let (height, rest) = arguments.split_first_chunk::<8>()?;
    let (block_hash, rest) = rest.split_first_chunk::<32>()?;
    let (first, rest) = rest.split_first_chunk::<4>()?;
    let count = rest.first()?;
    Some(CreditQuestion {
        height: u64::from_le_bytes(*height),
        block_hash: *block_hash,
        first: u32::from_le_bytes(*first),
        count: *count,
    })
}

/// A deposit to the sidechain in an eCash block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deposit {
    pub sequence_number: u64,
    pub value_sats: u64,
    /// The OP_RETURN payload of the deposit.
    pub address: Vec<u8>,
}

impl Deposit {
    /// The Solana pubkey that the OP_RETURN names, or `None`. The payload is
    /// a bare base58 pubkey, or `s<slot>_<pubkey>_<checksum>` with
    /// `sidechain_slot` in decimal and the checksum in lower-case hex of the
    /// first 3 bytes of SHA-256("s<slot>_<pubkey>_").
    pub fn target(&self, sidechain_slot: u8) -> Option<[u8; 32]> {
        let text = std::str::from_utf8(&self.address).ok()?;
        let pubkey = match text.split('_').collect::<Vec<_>>().as_slice() {
            [pubkey] => *pubkey,
            [prefix, pubkey, checksum] => {
                if *prefix != format!("s{sidechain_slot}") {
                    return None;
                }
                let signed = format!("{prefix}_{pubkey}_");
                let digest = solana_sha256_hasher::hash(signed.as_bytes()).to_bytes();
                let expected: String = digest[..3]
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                if *checksum != expected {
                    return None;
                }
                *pubkey
            }
            _ => return None,
        };
        decode_base58(pubkey)
    }
}

/// The data of the `DepositAnswer` account: the head, then the deposits from
/// index `first`, at most `count` of them.
pub fn deposit_answer_data(
    question: &CreditQuestion,
    block: &Block,
    sidechain_slot: u8,
) -> Vec<u8> {
    let total = u32::try_from(block.deposits.len()).unwrap_or(u32::MAX);
    let entries: Vec<&Deposit> = block
        .deposits
        .iter()
        .skip(question.first as usize)
        .take(usize::from(question.count))
        .collect();
    let mut data = Vec::with_capacity(
        DEPOSIT_ANSWER_HEAD_LEN
            .saturating_add(entries.len().saturating_mul(DEPOSIT_ANSWER_ENTRY_LEN)),
    );
    data.extend_from_slice(&question.height.to_le_bytes());
    data.extend_from_slice(&block.hash);
    data.extend_from_slice(&block.prev_hash);
    data.extend_from_slice(&total.to_le_bytes());
    data.extend_from_slice(&question.first.to_le_bytes());
    data.push(entries.len() as u8);
    for deposit in entries {
        data.extend_from_slice(&deposit.sequence_number.to_le_bytes());
        data.extend_from_slice(&deposit.value_sats.to_le_bytes());
        match deposit.target(sidechain_slot) {
            Some(target) => {
                data.push(1);
                data.extend_from_slice(&target);
            }
            None => {
                data.push(0);
                data.extend_from_slice(&[0u8; 32]);
            }
        }
    }
    data
}

/// The `DepositAnswer` data for a credit that the bridge refuses from its
/// config alone: the question with no block and no deposit.
pub fn refused_deposit_answer_data(question: &CreditQuestion) -> Vec<u8> {
    let mut data = Vec::with_capacity(DEPOSIT_ANSWER_HEAD_LEN);
    data.extend_from_slice(&question.height.to_le_bytes());
    data.extend_from_slice(&[0u8; 64]);
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&question.first.to_le_bytes());
    data.push(0);
    data
}

/// Writes a block into a block record. The record keeps one block per stride,
/// so a later block of the same stride takes the place of an earlier one.
pub fn record_block(record: &mut [u8], block: &RecordedBlock) {
    if record.len() != BLOCK_RECORD_LEN {
        return;
    }
    let index = block
        .slot
        .checked_div(BLOCK_RECORD_STRIDE)
        .and_then(|stride| stride.checked_rem(BLOCK_RECORD_ENTRIES as u64))
        .unwrap_or_default() as usize;
    if let Some(entry) = record.chunks_exact_mut(BLOCK_RECORD_ENTRY_LEN).nth(index) {
        entry[..8].copy_from_slice(&block.slot.to_le_bytes());
        entry[8..40].copy_from_slice(&block.bank_hash);
        entry[40..48].copy_from_slice(&block.credited_height.to_le_bytes());
        entry[48..80].copy_from_slice(&block.credited_block);
        entry[80..112].copy_from_slice(&block.part_block);
    }
}

/// The blocks in a block record.
pub fn recorded_blocks(record: &[u8]) -> impl Iterator<Item = RecordedBlock> + '_ {
    record
        .chunks_exact(BLOCK_RECORD_ENTRY_LEN)
        .filter_map(|entry| {
            let block = RecordedBlock {
                slot: u64::from_le_bytes(entry[..8].try_into().ok()?),
                bank_hash: entry[8..40].try_into().ok()?,
                credited_height: u64::from_le_bytes(entry[40..48].try_into().ok()?),
                credited_block: entry[48..80].try_into().ok()?,
                part_block: entry[80..112].try_into().ok()?,
            };
            (block.bank_hash != [0u8; 32]).then_some(block)
        })
}

/// The entry of a block record for the bank hash `bank_hash`.
pub fn find_recorded(record: &[u8], bank_hash: &[u8; 32]) -> Option<RecordedBlock> {
    recorded_blocks(record).find(|block| &block.bank_hash == bank_hash)
}

/// True when a block record holds the bank hash `bank_hash`.
pub fn is_recorded(record: &[u8], bank_hash: &[u8; 32]) -> bool {
    find_recorded(record, bank_hash).is_some()
}

/// The checkpoints of the active chain: each commitment with a known pair,
/// from low to high, and the heights of the commitments without one. `None`
/// before the first read from the enforcer.
pub fn checkpoints() -> Option<(u64, Vec<fork_choice::Checkpoint>, Vec<u64>)> {
    matched_checkpoints(view(), pairs::pairs())
}

fn matched_checkpoints(
    view: &BmmView,
    pairs: &pairs::PairStore,
) -> Option<(u64, Vec<fork_choice::Checkpoint>, Vec<u64>)> {
    let (tip_height, commitments) = view.commitments()?;
    let mut checkpoints = Vec::new();
    let mut unmatched = Vec::new();
    for (height, block_hash, commitment) in commitments {
        match pairs.find(height, &commitment) {
            Some(pair) => checkpoints.push(fork_choice::Checkpoint {
                height,
                block_hash,
                bank_hash: pair.block,
            }),
            None => unmatched.push(height),
        }
    }
    Some((tip_height, checkpoints, unmatched))
}

/// One block of the active eCash chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub hash: BlockHash,
    pub prev_hash: BlockHash,
    pub commitment: Option<Commitment>,
    /// The deposits to the sidechain, in block order.
    pub deposits: Arc<[Deposit]>,
    /// The M6IDs of the withdrawal bundles with a Succeeded event here.
    pub paid: Arc<[M6id]>,
}

/// What the view gives for a question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup<T> {
    Ready(T),
    /// The view can give the answer after new eCash blocks, after a reorg,
    /// or after a backfill.
    NotYet,
    /// No answer can come from the active chain that this view holds.
    Never,
}

impl<T> Lookup<T> {
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Lookup<U> {
        match self {
            Self::Ready(value) => Lookup::Ready(f(value)),
            Self::NotYet => Lookup::NotYet,
            Self::Never => Lookup::Never,
        }
    }

    pub fn ready(self) -> Option<T> {
        match self {
            Self::Ready(value) => Some(value),
            Self::NotYet | Self::Never => None,
        }
    }
}

/// How long a question may wait for the enforcer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// A leader or a simulation: no wait.
    No,
    /// Replay of `slot` of `leader` in `epoch`. All questions of one slot
    /// share `REPLAY_WAIT`, and all slots of the leader in the epoch share
    /// `LEADER_REPLAY_WAIT`. While the enforcer does not answer, the wait has
    /// no limit, so an outage stops the replay and marks no block dead.
    Replay {
        slot: u64,
        leader: [u8; 32],
        epoch: u64,
    },
}

/// The view drops blocks this far below the tip, except a backfill that a
/// question asked for in the last `PIN_TIME`.
const RETAIN: u64 = 8064;
const PIN_TIME: Duration = Duration::from_secs(3600);

/// The enforcer is away when the poller read nothing for this long.
const HEALTH_WINDOW: Duration = Duration::from_secs(10);

/// A backfill that adds no block for this long stops to hold a replay.
const BACKFILL_STALL: Duration = Duration::from_secs(5);

/// One step of a wait, so an exit or a recovered enforcer is seen soon.
const WAIT_STEP: Duration = Duration::from_secs(1);

const MAX_BUDGETS: usize = 512;

/// A lookup inside the view. `Backfill` waits for older blocks.
enum Found<T> {
    Ready(T),
    NotYet,
    Backfill,
    Never,
}

#[derive(Default)]
struct State {
    /// The height of the active tip.
    tip_height: Option<u64>,
    /// The active chain, from the lowest height that the view holds up to
    /// the tip.
    active: BTreeMap<u64, Block>,
    /// The lowest height that a question asked for and the view did not hold.
    wanted_low: Option<u64>,
    /// The lowest backfill height of a recent question, which pruning keeps.
    pinned: Option<(u64, Instant)>,
    /// Goes up by one at each change of the active chain.
    generation: u64,
    /// The last time the poller read the enforcer.
    synced_at: Option<Instant>,
    /// The exit flag of the poller. `None` while no poller runs.
    exit: Option<Arc<AtomicBool>>,
    /// The end of the wait of each replayed slot.
    budgets: HashMap<u64, Duration>,
    /// The wait that each leader has left in an epoch.
    leader_budgets: HashMap<([u8; 32], u64), Duration>,
    /// The last time that a backfill started or added older blocks.
    backfill_progress: Option<Instant>,
}

impl State {
    /// True while a backfill adds blocks. Its wait takes no slot budget,
    /// and the floor of each question bounds its length.
    fn backfilling(&self) -> bool {
        self.backfill_progress
            .is_some_and(|at| at.elapsed() < BACKFILL_STALL)
    }

    fn healthy(&self) -> bool {
        self.synced_at
            .is_some_and(|synced_at| synced_at.elapsed() < HEALTH_WINDOW)
    }

    fn exiting(&self) -> bool {
        self.exit
            .as_ref()
            .is_some_and(|exit| exit.load(Ordering::Relaxed))
    }

    fn lowest(&self) -> Option<u64> {
        self.active.keys().next().copied()
    }

    /// `Never` for a height below `floor`. Else asks for a backfill.
    fn below_view<T>(&mut self, height: u64, floor: u64) -> Found<T> {
        if height < floor {
            return Found::Never;
        }
        if self.wanted_low.is_none_or(|wanted| height < wanted) {
            self.backfill_progress = Some(Instant::now());
        }
        self.wanted_low = Some(self.wanted_low.map_or(height, |wanted| wanted.min(height)));
        let pin = self
            .pinned
            .filter(|(_, at)| at.elapsed() < PIN_TIME)
            .map_or(height, |(pinned, _)| pinned.min(height));
        self.pinned = Some((pin, Instant::now()));
        Found::Backfill
    }

    /// Block `block_hash` at `height` with `depth` blocks on top.
    fn deep_block(
        &mut self,
        height: u64,
        block_hash: &BlockHash,
        depth: u64,
        floor: u64,
    ) -> Found<Block> {
        let Some(tip_height) = self.tip_height else {
            return Found::NotYet;
        };
        if self.lowest().is_some_and(|lowest| height < lowest) {
            return self.below_view(height, floor);
        }
        match self.active.get(&height) {
            Some(block)
                if height.saturating_add(depth) <= tip_height && &block.hash == block_hash =>
            {
                Found::Ready(block.clone())
            }
            _ => Found::NotYet,
        }
    }

    /// The hash of the active block at `height`.
    fn hash_at(&mut self, height: u64, floor: u64) -> Found<BlockHash> {
        if let Some(block) = self.active.get(&height) {
            return Found::Ready(block.hash);
        }
        if self.lowest().is_some_and(|lowest| height < lowest) {
            return self.below_view(height, floor);
        }
        Found::NotYet
    }

    /// The healthy wait that `slot` and its leader have left. A wait while
    /// the enforcer is away or a backfill adds blocks uses none of it.
    fn budget(&mut self, slot: u64, leader: ([u8; 32], u64)) -> Duration {
        if self.budgets.len() >= MAX_BUDGETS {
            let mut slots: Vec<u64> = self.budgets.keys().copied().collect();
            slots.sort_unstable();
            for old in &slots[..slots.len() / 2] {
                self.budgets.remove(old);
            }
        }
        if self.leader_budgets.len() >= MAX_BUDGETS {
            let newest = self.leader_budgets.keys().map(|(_, epoch)| *epoch).max();
            self.leader_budgets
                .retain(|(_, epoch), _| Some(*epoch) == newest);
        }
        let slot_left = *self.budgets.entry(slot).or_insert(REPLAY_WAIT);
        let leader_left = *self
            .leader_budgets
            .entry(leader)
            .or_insert(LEADER_REPLAY_WAIT);
        slot_left.min(leader_left)
    }

    fn spend(&mut self, slot: u64, leader: ([u8; 32], u64), spent: Duration) {
        if let Some(left) = self.budgets.get_mut(&slot) {
            *left = left.saturating_sub(spent);
        }
        if let Some(left) = self.leader_budgets.get_mut(&leader) {
            *left = left.saturating_sub(spent);
        }
    }

    fn prune(&mut self) {
        let Some(tip_height) = self.tip_height else {
            return;
        };
        let mut keep = tip_height.saturating_sub(RETAIN);
        if let Some((pinned, at)) = self.pinned {
            if at.elapsed() < PIN_TIME {
                keep = keep.min(pinned);
            } else {
                self.pinned = None;
            }
        }
        self.active = self.active.split_off(&keep);
    }
}

/// The active eCash chain of the local enforcer.
#[derive(Default)]
pub struct BmmView {
    state: Mutex<State>,
    changed: Condvar,
}

/// The view that the runtime reads.
pub fn view() -> &'static BmmView {
    static VIEW: OnceLock<BmmView> = OnceLock::new();
    VIEW.get_or_init(BmmView::default)
}

impl BmmView {
    /// Block `block_hash` if it is the active block at `height` with at least
    /// `depth` blocks on top of it. A height below `floor` asks for no
    /// backfill.
    pub fn deep_block(
        &self,
        height: u64,
        block_hash: &BlockHash,
        depth: u64,
        floor: u64,
        wait: Wait,
    ) -> Lookup<Block> {
        self.resolve(wait, |state| {
            state.deep_block(height, block_hash, depth, floor)
        })
    }

    /// The commitment of block `block_hash`, with the rules of `deep_block`.
    /// `Ready(None)` means that its coinbase holds no commitment for the
    /// sidechain.
    pub fn answer(
        &self,
        height: u64,
        block_hash: &BlockHash,
        depth: u64,
        floor: u64,
        wait: Wait,
    ) -> Lookup<Option<Commitment>> {
        self.deep_block(height, block_hash, depth, floor, wait)
            .map(|block| block.commitment)
    }

    /// The hash of the active block at `height`. A height below `floor` asks
    /// for no backfill.
    pub fn hash_at(&self, height: u64, floor: u64, wait: Wait) -> Lookup<BlockHash> {
        self.resolve(wait, |state| state.hash_at(height, floor))
    }

    /// A leader does not wait. A replay waits within `REPLAY_WAIT` per slot
    /// and `LEADER_REPLAY_WAIT` per leader and epoch, because its own view
    /// can lag.
    fn resolve<T>(&self, wait: Wait, mut query: impl FnMut(&mut State) -> Found<T>) -> Lookup<T> {
        let mut state = self.state.lock().unwrap();
        loop {
            let found = query(&mut state);
            let Wait::Replay {
                slot,
                leader,
                epoch,
            } = wait
            else {
                return match found {
                    Found::Ready(value) => Lookup::Ready(value),
                    Found::NotYet | Found::Backfill => Lookup::NotYet,
                    Found::Never => Lookup::Never,
                };
            };
            // A view that the enforcer does not update cannot say "never".
            let away = state.exit.is_some() && !state.healthy();
            let backfill = matches!(found, Found::Backfill) && state.backfilling();
            match found {
                Found::Ready(value) => return Lookup::Ready(value),
                Found::Never if !away => return Lookup::Never,
                _ if state.exiting() => return Lookup::NotYet,
                _ => (),
            }
            let paused = away || backfill;
            let step = if paused {
                WAIT_STEP
            } else {
                match state.budget(slot, (leader, epoch)) {
                    left if left.is_zero() => return Lookup::NotYet,
                    left => left.min(WAIT_STEP),
                }
            };
            let start = Instant::now();
            state = self.changed.wait_timeout(state, step).unwrap().0;
            if !paused {
                state.spend(slot, (leader, epoch), start.elapsed());
            }
        }
    }

    /// Ties the view to a poller. From now on a replay waits while the
    /// enforcer is away, until `exit`.
    pub fn set_source(&self, exit: Arc<AtomicBool>) {
        self.state.lock().unwrap().exit = Some(exit);
    }

    /// The poller failed to read the enforcer. A replay stops to use its
    /// budget at once.
    pub fn mark_failed(&self) {
        let mut state = self.state.lock().unwrap();
        state.synced_at = None;
        self.changed.notify_all();
    }

    /// The poller read the enforcer.
    pub fn mark_synced(&self) {
        let mut state = self.state.lock().unwrap();
        state.synced_at = Some(Instant::now());
        self.changed.notify_all();
    }

    /// Replaces the active chain from the lowest height in `blocks` upward.
    /// `blocks` runs from low to high and ends at the new tip. When the parent
    /// of the lowest block is not the view block below it, the view drops all
    /// blocks below too, so a gap asks for a backfill.
    pub fn replace_from(&self, blocks: &[(u64, Block)]) {
        let (Some((lowest, oldest)), Some(&(tip_height, _))) = (blocks.first(), blocks.last())
        else {
            return;
        };
        let lowest = *lowest;
        let mut state = self.state.lock().unwrap();
        state.active.split_off(&lowest);
        let joins = lowest.checked_sub(1).is_none_or(|below| {
            state
                .active
                .get(&below)
                .is_some_and(|parent| parent.hash == oldest.prev_hash)
        });
        if !joins {
            state.active.clear();
        }
        state.active.extend(blocks.iter().cloned());
        state.tip_height = Some(tip_height);
        if state.wanted_low.is_some_and(|wanted| wanted >= lowest) {
            state.wanted_low = None;
        }
        state.prune();
        state.generation = state.generation.wrapping_add(1);
        self.changed.notify_all();
    }

    /// Adds older blocks below the lowest block that the view holds.
    pub fn extend_below(&self, blocks: &[(u64, Block)]) {
        let mut state = self.state.lock().unwrap();
        let lowest = state.lowest();
        for (height, block) in blocks {
            if lowest.is_none_or(|lowest| *height < lowest) {
                state.active.insert(*height, block.clone());
                state.backfill_progress = Some(Instant::now());
            }
        }
        if let (Some(wanted), Some(new_lowest)) = (state.wanted_low, state.lowest())
            && wanted >= new_lowest
        {
            state.wanted_low = None;
        }
        state.generation = state.generation.wrapping_add(1);
        self.changed.notify_all();
    }

    /// The active block at `height`, if the view holds it.
    pub fn block_at(&self, height: u64) -> Option<Block> {
        self.state.lock().unwrap().active.get(&height).cloned()
    }

    /// The height and hash of the active tip.
    pub fn tip(&self) -> Option<(u64, BlockHash)> {
        let state = self.state.lock().unwrap();
        state
            .active
            .iter()
            .next_back()
            .map(|(height, block)| (*height, block.hash))
    }

    /// The lowest height that the view holds.
    pub fn lowest(&self) -> Option<u64> {
        self.state.lock().unwrap().lowest()
    }

    /// The lowest height that a question asked for and the view did not hold.
    pub fn wanted_low(&self) -> Option<u64> {
        self.state.lock().unwrap().wanted_low
    }

    /// A number that changes at each change of the active chain.
    pub fn generation(&self) -> u64 {
        self.state.lock().unwrap().generation
    }

    /// The tip height and every active block with a commitment, from low to
    /// high, or `None` before the first read from the enforcer.
    pub fn commitments(&self) -> Option<(u64, Vec<HeightCommitment>)> {
        let state = self.state.lock().unwrap();
        let commitments = state
            .active
            .iter()
            .filter_map(|(height, block)| {
                block
                    .commitment
                    .map(|commitment| (*height, block.hash, commitment))
            })
            .collect();
        Some((state.tip_height?, commitments))
    }
}

#[cfg(test)]
mod tests {
    use {super::*, std::sync::Arc};

    /// A replay of `slot` by a leader of its own.
    fn replay(slot: u64) -> Wait {
        Wait::Replay {
            slot,
            leader: [slot as u8; 32],
            epoch: 0,
        }
    }

    fn hash(byte: u8) -> BlockHash {
        [byte; 32]
    }

    /// Blocks from `from` to `to`. The hash of height `h` is `[h + salt; 32]`,
    /// and even heights hold the commitment `[h; 32]`.
    fn chain(from: u64, to: u64, salt: u8) -> Vec<(u64, Block)> {
        (from..=to)
            .map(|height| {
                let low = height as u8;
                (
                    height,
                    Block {
                        hash: hash(low.wrapping_add(salt)),
                        prev_hash: hash(low.wrapping_sub(1).wrapping_add(salt)),
                        commitment: (height % 2 == 0).then_some([low; 32]),
                        deposits: Arc::from([]),
                        paid: Arc::from([]),
                    },
                )
            })
            .collect()
    }

    fn settle_data(height: u64, block_hash: &BlockHash) -> Vec<u8> {
        let mut data = SETTLE_BMM_DISCRIMINATOR.to_vec();
        data.extend_from_slice(&height.to_le_bytes());
        data.extend_from_slice(block_hash);
        data.extend_from_slice(&[3; 32]);
        data
    }

    fn question(height: u64, block_hash: BlockHash) -> Question {
        Question {
            height,
            block_hash,
            solana_block: [3; 32],
        }
    }

    #[test]
    fn a_bundle_paid_instruction_gives_its_question_and_answer() {
        let mut data = BUNDLE_PAID_DISCRIMINATOR.to_vec();
        data.extend_from_slice(&7u64.to_le_bytes());
        data.extend_from_slice(&120u64.to_le_bytes());
        data.extend_from_slice(&[4; 32]);
        data.extend_from_slice(&[6; 32]);
        let question = PaidQuestion {
            height: 120,
            block_hash: [4; 32],
            m6id: [6; 32],
        };
        assert_eq!(
            bundle_paid_question(&BRIDGE_PROGRAM_ID, &data),
            Some(question)
        );
        assert_eq!(bundle_paid_question(&Pubkey::default(), &data), None);
        assert_eq!(
            bundle_paid_question(&BRIDGE_PROGRAM_ID, &data[..data.len() - 1]),
            None
        );
        let paid = paid_answer_data(&question, true);
        assert_eq!(paid[..8], 120u64.to_le_bytes());
        assert_eq!(paid[8..40], [4; 32]);
        assert_eq!(paid[40..72], [6; 32]);
        assert_eq!(paid[72], 1);
        assert_eq!(paid[73..81], 120u64.to_le_bytes());
        let unpaid = paid_answer_data(&question, false);
        assert_eq!(unpaid[..72], paid[..72]);
        assert_eq!(unpaid[72..], [0; 9]);
    }

    #[test]
    fn the_discriminator_is_eight_bytes_of_sha256() {
        let digest = solana_sha256_hasher::hash(b"global:settle_bmm").to_bytes();
        assert_eq!(SETTLE_BMM_DISCRIMINATOR, digest[..8]);
        let digest = solana_sha256_hasher::hash(b"global:credit_deposits").to_bytes();
        assert_eq!(CREDIT_DEPOSITS_DISCRIMINATOR, digest[..8]);
        let digest = solana_sha256_hasher::hash(b"global:bundle_paid").to_bytes();
        assert_eq!(BUNDLE_PAID_DISCRIMINATOR, digest[..8]);
        let digest = solana_sha256_hasher::hash(b"account:Config").to_bytes();
        assert_eq!(CONFIG_DISCRIMINATOR, digest[..8]);
    }

    fn credit_data(height: u64, block_hash: &BlockHash, first: u32, count: u8) -> Vec<u8> {
        let mut data = CREDIT_DEPOSITS_DISCRIMINATOR.to_vec();
        data.extend_from_slice(&height.to_le_bytes());
        data.extend_from_slice(block_hash);
        data.extend_from_slice(&first.to_le_bytes());
        data.push(count);
        data
    }

    fn deposit(sequence_number: u64, address: &[u8]) -> Deposit {
        Deposit {
            sequence_number,
            value_sats: sequence_number.saturating_mul(1000),
            address: address.to_vec(),
        }
    }

    #[test]
    fn a_credit_instruction_gives_its_question() {
        assert_eq!(
            credit_deposits_question(&BRIDGE_PROGRAM_ID, &credit_data(42, &hash(7), 3, 2)),
            Some(CreditQuestion {
                height: 42,
                block_hash: hash(7),
                first: 3,
                count: 2,
            })
        );
        assert_eq!(
            settle_bmm_question(&BRIDGE_PROGRAM_ID, &credit_data(42, &hash(7), 3, 2)),
            None
        );
        let data = credit_data(42, &hash(7), 3, 2);
        assert_eq!(
            credit_deposits_question(&BRIDGE_PROGRAM_ID, &data[..data.len() - 1]),
            None
        );
        let other = Pubkey::new_from_array([9; 32]);
        assert_eq!(credit_deposits_question(&other, &data), None);
    }

    #[test]
    fn a_deposit_names_a_base58_pubkey_or_nothing() {
        let key = Pubkey::new_from_array([7; 32]);
        assert_eq!(
            deposit(1, key.to_string().as_bytes()).target(8),
            Some([7; 32])
        );
        assert_eq!(deposit(1, b"s8_abc_000000").target(8), None);
        assert_eq!(deposit(1, &[0xff, 0xfe]).target(8), None);
        let short = bs58::encode([1u8; 16]).into_string();
        assert_eq!(deposit(1, short.as_bytes()).target(8), None);
    }

    fn checksummed(prefix: &str, pubkey: &str) -> String {
        let digest =
            solana_sha256_hasher::hash(format!("{prefix}_{pubkey}_").as_bytes()).to_bytes();
        let checksum: String = digest[..3]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        format!("{prefix}_{pubkey}_{checksum}")
    }

    #[test]
    fn base58_longer_than_its_size_fails_before_the_decode() {
        let key = Pubkey::new_from_array([255; 32]).to_string();
        assert_eq!(key.len(), 44);
        assert_eq!(decode_base58::<32>(&key), Some([255; 32]));
        let signature = bs58::encode([255u8; 64]).into_string();
        assert_eq!(signature.len(), 88);
        assert_eq!(decode_base58::<64>(&signature), Some([255; 64]));
        let start = Instant::now();
        assert_eq!(decode_base58::<32>(&"z".repeat(4_000_000)), None);
        assert!(start.elapsed() < Duration::from_millis(50));
        assert_eq!(decode_base58::<32>(&format!("1{key}")), None);
    }

    #[test]
    fn a_deposit_names_a_full_address_of_this_slot() {
        let key = Pubkey::new_from_array([7; 32]).to_string();
        let full = checksummed("s8", &key);
        assert_eq!(deposit(1, full.as_bytes()).target(8), Some([7; 32]));
        assert_eq!(deposit(1, full.as_bytes()).target(9), None);
        assert_eq!(
            deposit(1, checksummed("s08", &key).as_bytes()).target(8),
            None
        );
        let upper = full.to_uppercase();
        assert_eq!(deposit(1, upper.as_bytes()).target(8), None);
        let mut wrong = full.clone();
        wrong.replace_range(
            wrong.len() - 1..,
            if full.ends_with('0') { "1" } else { "0" },
        );
        assert_eq!(deposit(1, wrong.as_bytes()).target(8), None);
        assert_eq!(deposit(1, format!("s8_{key}").as_bytes()).target(8), None);
        assert_eq!(
            deposit(1, checksummed("s8", "abc").as_bytes()).target(8),
            None
        );
    }

    #[test]
    fn a_deposit_address_longer_than_the_longest_form_names_nothing() {
        let key = Pubkey::new_from_array([255; 32]).to_string();
        let longest = checksummed("s255", &key);
        assert_eq!(longest.len(), 56);
        assert_eq!(deposit(1, longest.as_bytes()).target(255), Some([255; 32]));
        let long = "z".repeat(2_200_000);
        assert_eq!(deposit(1, long.as_bytes()).target(8), None);
        assert_eq!(
            deposit(1, checksummed("s8", &long).as_bytes()).target(8),
            None
        );
        assert_eq!(
            deposit(1, format!("{key}{long}").as_bytes()).target(8),
            None
        );
        assert_eq!(deposit(1, "_".repeat(2_200_000).as_bytes()).target(8), None);
    }

    #[test]
    fn the_checksum_matches_the_bitwindow_rule() {
        let solana = "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T";
        let digest = solana_sha256_hasher::hash(format!("s8_{solana}_").as_bytes()).to_bytes();
        let full = format!(
            "s8_{solana}_{:02x}{:02x}{:02x}",
            digest[0], digest[1], digest[2]
        );
        assert!(deposit(1, full.as_bytes()).target(8).is_some());
    }

    #[test]
    fn the_deposit_answer_holds_the_part_that_the_question_names() {
        let key = Pubkey::new_from_array([7; 32]);
        let block = Block {
            hash: hash(50),
            prev_hash: hash(49),
            commitment: None,
            deposits: Arc::from([
                deposit(4, key.to_string().as_bytes()),
                deposit(5, b"junk"),
                deposit(6, key.to_string().as_bytes()),
            ]),
            paid: Arc::from([]),
        };
        let question = CreditQuestion {
            height: 50,
            block_hash: hash(50),
            first: 1,
            count: 5,
        };
        let data = deposit_answer_data(&question, &block, 8);
        assert_eq!(
            data.len(),
            DEPOSIT_ANSWER_HEAD_LEN + 2 * DEPOSIT_ANSWER_ENTRY_LEN
        );
        assert_eq!(&data[..8], &50u64.to_le_bytes());
        assert_eq!(&data[8..40], &hash(50));
        assert_eq!(&data[40..72], &hash(49));
        assert_eq!(&data[72..76], &3u32.to_le_bytes());
        assert_eq!(&data[76..80], &1u32.to_le_bytes());
        assert_eq!(data[80], 2);
        let first = &data[DEPOSIT_ANSWER_HEAD_LEN..];
        assert_eq!(&first[..8], &5u64.to_le_bytes());
        assert_eq!(&first[8..16], &5000u64.to_le_bytes());
        assert_eq!(first[16], 0);
        let second = &first[DEPOSIT_ANSWER_ENTRY_LEN..];
        assert_eq!(&second[..8], &6u64.to_le_bytes());
        assert_eq!(second[16], 1);
        assert_eq!(&second[17..49], &[7u8; 32]);
    }

    #[test]
    fn the_config_gives_the_credits_and_d() {
        let mut data = vec![0u8; 187];
        data[..8].copy_from_slice(&CONFIG_DISCRIMINATOR);
        data[80..88].copy_from_slice(&6u64.to_le_bytes());
        data[88..96].copy_from_slice(&100u64.to_le_bytes());
        data[96..104].copy_from_slice(&700u64.to_le_bytes());
        data[104..136].copy_from_slice(&hash(9));
        data[144..176].copy_from_slice(&hash(10));
        data[64..72].copy_from_slice(&900u64.to_le_bytes());
        data[136..144].copy_from_slice(&4u64.to_le_bytes());
        assert_eq!(deposit_confirmations(&data), Some(6));
        assert_eq!(bmm_next_height(&data), Some(900));
        assert_eq!(credit_index(&data), Some(4));
        assert_eq!(
            Credits::read(&data),
            Some(Credits {
                credited_height: 700,
                credited_block: hash(9),
                part_block: hash(10),
                lag: 100,
            })
        );
        data[0] ^= 1;
        assert_eq!(deposit_confirmations(&data), None);
        assert_eq!(Credits::read(&data), None);
        assert_eq!(Credits::read(&CONFIG_DISCRIMINATOR), None);
    }

    #[test]
    fn a_deep_block_gives_its_deposits() {
        let view = BmmView::default();
        let mut blocks = chain(100, 110, 0);
        blocks[4].1.deposits = Arc::from([deposit(3, b"x")]);
        view.replace_from(&blocks);
        let block = view
            .deep_block(104, &hash(104), 6, 0, Wait::No)
            .ready()
            .unwrap();
        assert_eq!(block.deposits.len(), 1);
        assert_eq!(
            view.deep_block(105, &hash(105), 6, 0, Wait::No),
            Lookup::NotYet
        );
        assert_eq!(
            view.deep_block(104, &hash(1), 6, 0, Wait::No),
            Lookup::NotYet
        );
    }

    #[test]
    fn a_settle_instruction_gives_its_question() {
        assert_eq!(
            settle_bmm_question(&BRIDGE_PROGRAM_ID, &settle_data(42, &hash(7))),
            Some(question(42, hash(7)))
        );
    }

    #[test]
    fn another_program_gives_no_question() {
        let other = Pubkey::new_from_array([9; 32]);
        assert_eq!(
            settle_bmm_question(&other, &settle_data(42, &hash(7))),
            None
        );
    }

    #[test]
    fn another_instruction_gives_no_question() {
        let mut data = settle_data(42, &hash(7));
        data[0] ^= 1;
        assert_eq!(settle_bmm_question(&BRIDGE_PROGRAM_ID, &data), None);
    }

    #[test]
    fn short_data_gives_no_question() {
        let data = settle_data(42, &hash(7));
        assert_eq!(settle_bmm_question(&BRIDGE_PROGRAM_ID, &data[..79]), None);
    }

    #[test]
    fn the_answer_data_holds_the_question_and_the_answer() {
        let record = RecordAnswer {
            credited_height: 700,
            credits_active: true,
        };
        let data = answer_data(&question(42, hash(7)), Some(hash(9)), Some(record));
        assert_eq!(&data[..8], &42u64.to_le_bytes());
        assert_eq!(&data[8..40], &hash(7));
        assert_eq!(data[40], 1);
        assert_eq!(&data[41..73], &hash(9));
        assert_eq!(&data[73..105], &[3u8; 32]);
        assert_eq!(data[105], 1);
        assert_eq!(&data[106..114], &700u64.to_le_bytes());
        assert_eq!(data[114], 1);
        let none = answer_data(&question(42, hash(7)), None, None);
        assert_eq!(none[40], 0);
        assert_eq!(&none[41..73], &[0u8; 32]);
        assert_eq!(none[105], 0);
        assert_eq!(none[114], 0);
    }

    fn recorded(slot: u64, seed: u8) -> RecordedBlock {
        RecordedBlock {
            slot,
            bank_hash: hash(seed),
            credited_height: slot.saturating_add(1000),
            credited_block: hash(seed.wrapping_add(100)),
            part_block: hash(seed.wrapping_add(150)),
        }
    }

    #[test]
    fn the_block_record_keeps_the_last_block_of_each_stride() {
        let mut record = vec![0u8; BLOCK_RECORD_LEN];
        record_block(&mut record, &recorded(64, 1));
        record_block(&mut record, &recorded(70, 2));
        record_block(&mut record, &recorded(96, 3));
        assert!(!is_recorded(&record, &hash(1)));
        assert!(is_recorded(&record, &hash(2)));
        assert!(is_recorded(&record, &hash(3)));
        let mut blocks: Vec<RecordedBlock> = recorded_blocks(&record).collect();
        blocks.sort_by_key(|block| block.slot);
        assert_eq!(blocks, vec![recorded(70, 2), recorded(96, 3)]);
    }

    #[test]
    fn a_record_entry_holds_the_credits_at_fixed_offsets() {
        let mut record = vec![0u8; BLOCK_RECORD_LEN];
        record_block(&mut record, &recorded(33, 4));
        let entry = &record[BLOCK_RECORD_ENTRY_LEN..BLOCK_RECORD_ENTRY_LEN * 2];
        assert_eq!(&entry[..8], &33u64.to_le_bytes());
        assert_eq!(&entry[8..40], &hash(4));
        assert_eq!(&entry[40..48], &1033u64.to_le_bytes());
        assert_eq!(&entry[48..80], &hash(104));
        assert_eq!(&entry[80..112], &hash(154));
        assert_eq!(BLOCK_RECORD_LEN, 229_376);
    }

    #[test]
    fn the_block_record_drops_a_block_after_one_full_turn() {
        let mut record = vec![0u8; BLOCK_RECORD_LEN];
        let turn = BLOCK_RECORD_STRIDE.saturating_mul(BLOCK_RECORD_ENTRIES as u64);
        record_block(&mut record, &recorded(5, 1));
        record_block(&mut record, &recorded(turn.saturating_sub(1), 2));
        assert!(is_recorded(&record, &hash(1)));
        record_block(&mut record, &recorded(turn.saturating_add(5), 3));
        assert!(!is_recorded(&record, &hash(1)));
        assert!(is_recorded(&record, &hash(2)));
    }

    #[test]
    fn a_record_of_another_size_stays_as_it_is() {
        let mut record = vec![0u8; 40];
        record_block(&mut record, &recorded(5, 1));
        assert_eq!(record, vec![0u8; 40]);
    }

    #[test]
    fn only_a_commitment_with_a_pair_is_a_checkpoint() {
        let view = BmmView::default();
        let pair = pairs::Pair {
            block: hash(50),
            payee: hash(51),
        };
        let blocks: Vec<(u64, Block)> = (100..=105)
            .map(|height| {
                let commitment = match height {
                    102 => Some(pair.commitment()),
                    104 => Some(hash(99)),
                    _ => None,
                };
                (
                    height,
                    Block {
                        hash: hash(height as u8),
                        prev_hash: hash((height as u8).wrapping_sub(1)),
                        commitment,
                        deposits: Arc::from([]),
                        paid: Arc::from([]),
                    },
                )
            })
            .collect();
        view.replace_from(&blocks);
        let store = pairs::PairStore::default();
        let (tip, checkpoints, unmatched) = matched_checkpoints(&view, &store).unwrap();
        assert_eq!(tip, 105);
        assert!(checkpoints.is_empty());
        assert_eq!(unmatched, vec![102, 104]);

        store.publish(102, pair, &view).unwrap();
        let (_, checkpoints, unmatched) = matched_checkpoints(&view, &store).unwrap();
        assert_eq!(
            checkpoints,
            vec![fork_choice::Checkpoint {
                height: 102,
                block_hash: hash(102),
                bank_hash: hash(50),
            }]
        );
        assert_eq!(unmatched, vec![104]);
    }

    #[test]
    fn the_treasury_is_the_bridge_pda() {
        let expected = Pubkey::find_program_address(&[b"treasury"], &BRIDGE_PROGRAM_ID).0;
        assert_eq!(treasury(), expected);
    }

    fn ask(
        view: &BmmView,
        height: u64,
        block_hash: BlockHash,
        depth: u64,
    ) -> Lookup<Option<Commitment>> {
        view.answer(height, &block_hash, depth, 0, Wait::No)
    }

    #[test]
    fn an_empty_view_is_not_ready() {
        let view = BmmView::default();
        assert_eq!(ask(&view, 10, hash(10), 6), Lookup::NotYet);
    }

    #[test]
    fn an_active_block_deep_enough_gives_its_commitment() {
        let view = BmmView::default();
        view.replace_from(&chain(100, 110, 0));
        assert_eq!(
            ask(&view, 104, hash(104), 6),
            Lookup::Ready(Some([104; 32]))
        );
        assert_eq!(ask(&view, 103, hash(103), 6), Lookup::Ready(None));
    }

    #[test]
    fn a_block_one_or_two_blocks_short_is_not_ready_yet() {
        let view = BmmView::default();
        view.replace_from(&chain(100, 110, 0));
        assert_eq!(ask(&view, 105, hash(105), 6), Lookup::NotYet);
        assert_eq!(ask(&view, 106, hash(106), 6), Lookup::NotYet);
        assert_eq!(ask(&view, 105, hash(105), 5), Lookup::Ready(None));
    }

    #[test]
    fn a_block_far_above_the_tip_is_not_ready() {
        let view = BmmView::default();
        view.replace_from(&chain(100, 110, 0));
        assert_eq!(ask(&view, 107, hash(107), 6), Lookup::NotYet);
        assert_eq!(ask(&view, 500, hash(200), 6), Lookup::NotYet);
        assert_eq!(ask(&view, 113, hash(113), 0), Lookup::NotYet);
    }

    #[test]
    fn another_block_deep_enough_at_the_height_is_not_ready() {
        let view = BmmView::default();
        view.replace_from(&chain(100, 110, 0));
        assert_eq!(ask(&view, 104, hash(200), 6), Lookup::NotYet);
    }

    /// A fork of `chain(from, to, salt)` whose lowest block has the parent
    /// `chain(.., 0)` at `from - 1`.
    fn fork(from: u64, to: u64, salt: u8) -> Vec<(u64, Block)> {
        let mut blocks = chain(from, to, salt);
        blocks[0].1.prev_hash = hash((from as u8).wrapping_sub(1));
        blocks
    }

    #[test]
    fn a_reorg_replaces_the_active_blocks() {
        let view = BmmView::default();
        view.replace_from(&chain(100, 110, 0));
        view.replace_from(&fork(104, 120, 50));
        assert_eq!(ask(&view, 104, hash(104), 6), Lookup::NotYet);
        assert_eq!(
            ask(&view, 104, hash(104 + 50), 6),
            Lookup::Ready(Some([104; 32]))
        );
        assert_eq!(view.block_at(103).map(|block| block.hash), Some(hash(103)));
    }

    #[test]
    fn a_shorter_new_chain_drops_the_old_blocks_above_it() {
        let view = BmmView::default();
        view.replace_from(&chain(100, 120, 0));
        view.replace_from(&chain(110, 112, 50));
        assert_eq!(view.block_at(115), None);
        assert_eq!(view.tip(), Some((112, hash(112 + 50))));
    }

    #[test]
    fn a_run_that_does_not_join_drops_the_blocks_below_it() {
        let view = BmmView::default();
        view.replace_from(&chain(1, 4000, 0));
        view.replace_from(&chain(5000, 9032, 0));
        assert_eq!(view.lowest(), Some(5000));
        assert_eq!(
            view.deep_block(4500, &hash(4500u64 as u8), 6, 0, Wait::No),
            Lookup::NotYet
        );
        assert_eq!(view.wanted_low(), Some(4500));
        assert_eq!(view.hash_at(4400, 0, Wait::No), Lookup::NotYet);
        assert_eq!(view.wanted_low(), Some(4400));
    }

    #[test]
    fn a_question_below_the_view_asks_for_a_backfill() {
        let view = BmmView::default();
        view.replace_from(&chain(100, 120, 0));
        assert_eq!(view.answer(90, &hash(90), 6, 90, Wait::No), Lookup::NotYet);
        assert_eq!(view.wanted_low(), Some(90));
        view.extend_below(&chain(90, 99, 0));
        assert_eq!(view.wanted_low(), None);
        assert_eq!(
            view.answer(90, &hash(90), 6, 90, Wait::No),
            Lookup::Ready(Some([90; 32]))
        );
    }

    #[test]
    fn a_question_below_its_floor_asks_for_no_backfill() {
        let view = BmmView::default();
        view.replace_from(&chain(100, 120, 0));
        assert_eq!(view.answer(0, &hash(0), 6, 95, Wait::No), Lookup::Never);
        assert_eq!(view.hash_at(3, 95, Wait::No), Lookup::Never);
        assert_eq!(view.wanted_low(), None);
        assert_eq!(view.hash_at(96, 95, Wait::No), Lookup::NotYet);
        assert_eq!(view.wanted_low(), Some(96));
    }

    #[test]
    fn the_view_drops_old_blocks_but_keeps_a_recent_backfill() {
        let view = BmmView::default();
        view.replace_from(&chain(0, 10, 0));
        view.replace_from(&chain(11, RETAIN + 20, 0));
        assert_eq!(view.lowest(), Some(20));
        assert_eq!(view.hash_at(15, 15, Wait::No), Lookup::NotYet);
        view.extend_below(&chain(15, 19, 0));
        view.replace_from(&chain(RETAIN + 21, RETAIN + 30, 0));
        assert_eq!(view.lowest(), Some(15));
    }

    #[test]
    fn a_replay_waits_until_the_block_is_deep_enough() {
        let view = Arc::new(BmmView::default());
        view.replace_from(&chain(100, 108, 0));
        let writer = Arc::clone(&view);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            writer.replace_from(&chain(109, 110, 0));
        });
        assert_eq!(
            view.answer(104, &hash(104), 6, 0, replay(1)),
            Lookup::Ready(Some([104; 32]))
        );
        handle.join().unwrap();
    }

    #[test]
    fn a_replay_waits_for_a_reorg_to_the_named_block_within_the_slot_wait() {
        let view = Arc::new(BmmView::default());
        view.replace_from(&chain(100, 110, 0));
        view.mark_synced();
        let writer = Arc::clone(&view);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            writer.replace_from(&fork(104, 111, 50));
            writer.mark_synced();
        });
        assert_eq!(
            view.answer(104, &hash(104 + 50), 6, 0, replay(2)),
            Lookup::Ready(Some([104; 32]))
        );
        handle.join().unwrap();
        assert_eq!(view.answer(105, &hash(200), 6, 0, Wait::No), Lookup::NotYet);
        view.state
            .lock()
            .unwrap()
            .budgets
            .insert(9, Duration::from_millis(100));
        let start = Instant::now();
        assert_eq!(
            view.answer(105, &hash(200), 6, 0, replay(9)),
            Lookup::NotYet
        );
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_lagging_replay_waits_for_a_deep_reorg_to_the_named_block() {
        let view = Arc::new(BmmView::default());
        view.replace_from(&chain(90, 111, 0));
        view.mark_synced();
        let writer = Arc::clone(&view);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            writer.replace_from(&fork(104, 112, 50));
            writer.mark_synced();
        });
        let found = view.deep_block(104, &hash(104 + 50), 6, 104, replay(7));
        handle.join().unwrap();
        assert!(matches!(found, Lookup::Ready(_)));
    }

    #[test]
    fn a_progressing_backfill_holds_a_replay_past_the_slot_wait() {
        let view = Arc::new(BmmView::default());
        view.replace_from(&chain(100, 120, 0));
        view.mark_synced();
        view.state
            .lock()
            .unwrap()
            .budgets
            .insert(10, Duration::ZERO);
        let writer = Arc::clone(&view);
        let handle = std::thread::spawn(move || {
            for low in (90..100).rev() {
                std::thread::sleep(Duration::from_millis(300));
                writer.extend_below(&chain(low, low, 0));
                writer.mark_synced();
            }
        });
        assert_eq!(
            view.answer(90, &hash(90), 6, 90, replay(10)),
            Lookup::Ready(Some([90; 32]))
        );
        handle.join().unwrap();
    }

    #[test]
    fn an_outage_does_not_use_the_slot_wait() {
        let view = Arc::new(BmmView::default());
        view.set_source(Arc::new(AtomicBool::new(false)));
        view.replace_from(&chain(100, 108, 0));
        view.state
            .lock()
            .unwrap()
            .budgets
            .insert(12, Duration::from_millis(300));
        let writer = Arc::clone(&view);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1500));
            writer.mark_synced();
            std::thread::sleep(Duration::from_millis(100));
            writer.replace_from(&chain(109, 110, 0));
            writer.mark_synced();
        });
        assert_eq!(
            view.answer(104, &hash(104), 6, 0, replay(12)),
            Lookup::Ready(Some([104; 32]))
        );
        handle.join().unwrap();
    }

    #[test]
    fn a_failed_poll_stops_the_slot_wait_at_once() {
        let view = Arc::new(BmmView::default());
        view.set_source(Arc::new(AtomicBool::new(false)));
        view.replace_from(&chain(100, 108, 0));
        view.mark_synced();
        view.state
            .lock()
            .unwrap()
            .budgets
            .insert(13, Duration::from_millis(400));
        let writer = Arc::clone(&view);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            writer.mark_failed();
            std::thread::sleep(Duration::from_millis(1500));
            writer.replace_from(&chain(109, 110, 0));
            writer.mark_synced();
        });
        assert_eq!(
            view.answer(104, &hash(104), 6, 0, replay(13)),
            Lookup::Ready(Some([104; 32]))
        );
        handle.join().unwrap();
    }

    #[test]
    fn a_stalled_backfill_takes_the_slot_wait() {
        let view = BmmView::default();
        view.replace_from(&chain(100, 120, 0));
        view.mark_synced();
        view.state
            .lock()
            .unwrap()
            .budgets
            .insert(11, Duration::ZERO);
        view.state.lock().unwrap().wanted_low = Some(80);
        view.state.lock().unwrap().backfill_progress =
            Instant::now().checked_sub(BACKFILL_STALL * 2);
        let start = Instant::now();
        assert_eq!(
            view.answer(90, &hash(90), 6, 90, replay(11)),
            Lookup::NotYet
        );
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_lagging_replay_waits_for_its_view_within_the_slot_wait() {
        let view = Arc::new(BmmView::default());
        view.replace_from(&chain(100, 105, 0));
        view.mark_synced();
        let writer = Arc::clone(&view);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            writer.replace_from(&chain(106, 116, 0));
            writer.mark_synced();
        });
        assert_eq!(
            view.answer(110, &hash(110), 6, 0, replay(7)),
            Lookup::Ready(Some([110; 32]))
        );
        handle.join().unwrap();
        assert_eq!(view.answer(300, &hash(44), 6, 0, Wait::No), Lookup::NotYet);
        view.state
            .lock()
            .unwrap()
            .budgets
            .insert(8, Duration::from_millis(100));
        let start = Instant::now();
        assert_eq!(view.answer(300, &hash(44), 6, 0, replay(8)), Lookup::NotYet);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn the_slots_of_one_leader_in_an_epoch_share_one_wait() {
        let view = BmmView::default();
        view.replace_from(&chain(100, 110, 0));
        view.mark_synced();
        let leader = [9; 32];
        view.state
            .lock()
            .unwrap()
            .leader_budgets
            .insert((leader, 4), Duration::from_millis(200));
        let start = Instant::now();
        for slot in 20..25 {
            let wait = Wait::Replay {
                slot,
                leader,
                epoch: 4,
            };
            assert_eq!(view.answer(106, &hash(106), 6, 0, wait), Lookup::NotYet);
        }
        assert!(start.elapsed() < Duration::from_secs(1));
        let state = view.state.lock().unwrap();
        assert_eq!(
            state.leader_budgets.get(&(leader, 4)),
            Some(&Duration::ZERO)
        );
    }

    #[test]
    fn the_questions_of_one_slot_share_one_wait() {
        let view = BmmView::default();
        view.replace_from(&chain(100, 110, 0));
        view.mark_synced();
        view.state
            .lock()
            .unwrap()
            .budgets
            .insert(3, Duration::from_millis(200));
        let start = Instant::now();
        for _ in 0..5 {
            assert_eq!(
                view.answer(105, &hash(105), 6, 0, replay(3)),
                Lookup::NotYet
            );
        }
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    /// A view at tip 109 whose replay of `slot` has `leader_left` of the
    /// leader wait.
    fn view_with_leader_wait(slot: u64, leader_left: Duration) -> Arc<BmmView> {
        let view = Arc::new(BmmView::default());
        view.replace_from(&chain(100, 109, 0));
        view.mark_synced();
        view.state
            .lock()
            .unwrap()
            .leader_budgets
            .insert(([slot as u8; 32], 0), leader_left);
        view
    }

    #[test]
    fn a_replay_waits_the_slot_wait_when_the_leader_has_more_left() {
        let leader_left = Duration::from_secs(5);
        let view = view_with_leader_wait(17, leader_left);
        view.state
            .lock()
            .unwrap()
            .budgets
            .insert(17, Duration::from_millis(400));
        let start = Instant::now();
        assert_eq!(
            view.answer(104, &hash(104), 6, 0, replay(17)),
            Lookup::NotYet
        );
        assert!(start.elapsed() >= Duration::from_millis(400));
        assert!(start.elapsed() < Duration::from_secs(1));
        let state = view.state.lock().unwrap();
        assert!(
            state
                .leader_budgets
                .get(&([17; 32], 0))
                .is_some_and(|left| *left < leader_left)
        );
        assert_eq!(state.budgets.get(&17), Some(&Duration::ZERO));
    }

    #[test]
    fn a_block_one_past_the_view_fails_at_once_on_an_empty_leader_wait() {
        let view = view_with_leader_wait(18, Duration::ZERO);
        let start = Instant::now();
        assert_eq!(
            view.answer(104, &hash(104), 6, 0, replay(18)),
            Lookup::NotYet
        );
        assert_eq!(view.hash_at(110, 0, replay(18)), Lookup::NotYet);
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn a_replay_waits_while_the_enforcer_is_away() {
        let view = Arc::new(BmmView::default());
        let exit = Arc::new(AtomicBool::new(false));
        view.set_source(exit.clone());
        view.replace_from(&chain(100, 109, 0));
        view.state.lock().unwrap().budgets.insert(4, Duration::ZERO);
        let writer = Arc::clone(&view);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1500));
            writer.replace_from(&chain(110, 110, 0));
            writer.mark_synced();
        });
        assert_eq!(
            view.answer(104, &hash(104), 6, 0, replay(4)),
            Lookup::Ready(Some([104; 32]))
        );
        handle.join().unwrap();
        view.state.lock().unwrap().synced_at = None;
        exit.store(true, Ordering::Relaxed);
        assert_eq!(
            view.answer(105, &hash(105), 7, 0, replay(5)),
            Lookup::NotYet
        );
    }

    #[test]
    fn a_stale_view_waits_and_does_not_say_never() {
        let view = Arc::new(BmmView::default());
        view.set_source(Arc::new(AtomicBool::new(false)));
        view.replace_from(&chain(100, 105, 0));
        let writer = Arc::clone(&view);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1200));
            writer.replace_from(&chain(106, 116, 0));
            writer.mark_synced();
        });
        assert_eq!(
            view.answer(110, &hash(110), 6, 0, replay(6)),
            Lookup::Ready(Some([110; 32]))
        );
        handle.join().unwrap();
    }

    #[test]
    fn commitments_list_the_blocks_with_a_commitment() {
        let view = BmmView::default();
        assert_eq!(view.commitments(), None);
        let before = view.generation();
        view.replace_from(&chain(100, 105, 0));
        assert_ne!(view.generation(), before);
        let (tip, commitments) = view.commitments().unwrap();
        assert_eq!(tip, 105);
        let heights: Vec<u64> = commitments.iter().map(|(height, _, _)| *height).collect();
        assert_eq!(heights, vec![100, 102, 104]);
        assert_eq!(commitments[1], (102, hash(102), [102; 32]));
    }

    #[test]
    fn a_held_hash_comes_at_once() {
        let view = BmmView::default();
        view.replace_from(&chain(100, 110, 0));
        assert_eq!(view.hash_at(104, 0, Wait::No), Lookup::Ready(hash(104)));
        assert_eq!(view.hash_at(112, 0, Wait::No), Lookup::NotYet);
    }

    #[test]
    fn the_params_round_trip_and_a_bad_account_gives_none() {
        let params = ChainParams {
            sidechain_slot: 8,
            confirmations: 6,
            root_depth: 2,
            fallback_blocks: 12,
        };
        assert_eq!(ChainParams::read(&params.to_data()), Some(params));
        let mut bad = params.to_data();
        bad[0] ^= 1;
        assert_eq!(ChainParams::read(&bad), None);
        assert_eq!(ChainParams::read(&params.to_data()[..10]), None);
    }

    #[test]
    fn block_production_holds_only_inside_its_scope() {
        assert!(!in_block_production());
        assert!(produce_block(in_block_production));
        assert!(!in_block_production());
    }
}
