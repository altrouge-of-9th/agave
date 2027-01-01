//! BMM fork choice. eCash checkpoints select the Solana branch, and they move
//! the Solana root.
//!
//! A checkpoint is an eCash block whose BMM commitment h* has a published pair
//! (bank hash, payee) with SHA-256(bank hash ‖ payee) = h*. It counts when its
//! bank is frozen. The branch with the most checkpoints above the root wins.
//! In a tie the node builds on the lower bank hash, but a tie roots and
//! prunes nothing, so the next checkpoint decides it. The root moves to the
//! newest checkpoint on the winning branch with `root_depth` eCash blocks on
//! top.
//! When no checkpoint comes for `fallback_blocks` eCash blocks, the root
//! follows the stake votes again. A checkpoint for an absent bank never
//! stops the fallback, but it counts for a restart, and the replay after the
//! restart decides. A commitment without a pair is not a checkpoint.
//!
//! A checkpoint at eCash height H counts only when the bridge config of its
//! bank credited every deposit through H - lag, and the active eCash chain
//! still holds those credits. While the view cannot check the credits, the
//! checkpoint stays pending. A checkpoint whose bank credited a block that
//! the active eCash chain dropped never counts.

use {
    crate::{BlockHash, Credits, RecordAnswer, RecordedBlock, history::RootHistory},
    std::{
        collections::{HashMap, HashSet},
        fs,
        io::{self, Write},
        path::{Path, PathBuf},
        sync::atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

pub type Slot = u64;

/// The hash of a frozen bank, as `Bank::hash` gives it.
pub type BankHash = [u8; 32];

/// K, the eCash blocks on top of a checkpoint before it becomes a root.
pub const DEFAULT_ROOT_DEPTH: u64 = 2;

/// L, the eCash blocks without a checkpoint before the root follows the stake
/// votes.
pub const DEFAULT_FALLBACK_BLOCKS: u64 = 6;

/// The anchors stay this many eCash blocks below the tip, the same window that
/// the view reads at start.
pub const ANCHOR_WINDOW: u64 = 4032;

/// The file in the ledger directory that keeps the anchors and the restart
/// request.
pub const STATE_FILE: &str = "bmm-fork-choice";

/// The directory in the ledger directory that takes the snapshot archives
/// above a restart slot.
pub const SET_ASIDE_DIR: &str = "bmm-set-aside";

static ENABLED: AtomicBool = AtomicBool::new(false);
static FINAL_ROOT: AtomicU64 = AtomicU64::new(0);
static ROOT_DEPTH: AtomicU64 = AtomicU64::new(DEFAULT_ROOT_DEPTH);
static FALLBACK_BLOCKS: AtomicU64 = AtomicU64::new(DEFAULT_FALLBACK_BLOCKS);
static VOTE_FLOOR: AtomicU64 = AtomicU64::new(0);

/// Lets BMM checkpoints select the fork and move the root.
pub fn enable() {
    ENABLED.store(true, Ordering::Relaxed);
}

/// Sets K and L from the genesis.
pub fn set_params(params: Params) {
    ROOT_DEPTH.store(params.root_depth, Ordering::Relaxed);
    FALLBACK_BLOCKS.store(params.fallback_blocks, Ordering::Relaxed);
}

/// Sets the newest root that BMM checkpoints moved. Later pairs cannot take
/// it back, and the RPC `finalized` commitment stops there.
pub fn set_final_root(slot: Slot) {
    FINAL_ROOT.store(slot, Ordering::Relaxed);
}

pub fn final_root() -> Slot {
    FINAL_ROOT.load(Ordering::Relaxed)
}

/// True when BMM checkpoints select the fork and move the root.
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Stops every vote at or below `slot`. A start that drops the tower sets it
/// to the last vote of that tower.
pub fn raise_vote_floor(slot: Slot) {
    VOTE_FLOOR.fetch_max(slot, Ordering::Relaxed);
}

/// The highest slot that this process must not vote on.
pub fn vote_floor() -> Slot {
    VOTE_FLOOR.load(Ordering::Relaxed)
}

/// The values that `enable` set.
pub fn params() -> Params {
    Params {
        root_depth: ROOT_DEPTH.load(Ordering::Relaxed),
        fallback_blocks: FALLBACK_BLOCKS.load(Ordering::Relaxed),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub root_depth: u64,
    pub fallback_blocks: u64,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            root_depth: DEFAULT_ROOT_DEPTH,
            fallback_blocks: DEFAULT_FALLBACK_BLOCKS,
        }
    }
}

/// A frozen bank at or above the root. The root has no parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForkBank {
    pub slot: Slot,
    pub hash: BankHash,
    pub parent: Option<Slot>,
}

/// An eCash block of the active chain with a BMM commitment and its pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub height: u64,
    pub block_hash: BlockHash,
    /// The Solana bank hash of the pair.
    pub bank_hash: BankHash,
}

/// A checkpoint whose bank became a root. The bank leaves the fork tree, so
/// the node keeps this record of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub slot: Slot,
    pub bank_hash: BankHash,
    pub height: u64,
    pub block_hash: BlockHash,
}

impl Anchor {
    /// True when the active eCash chain still holds this checkpoint.
    pub fn is_active(&self, checkpoints: &[Checkpoint]) -> bool {
        checkpoints
            .iter()
            .any(|checkpoint| self.matches(checkpoint))
    }

    /// True when `checkpoint` is the checkpoint of this anchor.
    pub fn matches(&self, checkpoint: &Checkpoint) -> bool {
        checkpoint.height == self.height
            && checkpoint.block_hash == self.block_hash
            && checkpoint.bank_hash == self.bank_hash
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Choice {
    /// The newest checkpoint bank on the branch with the most checkpoints
    /// above the root.
    pub head: Option<Slot>,
    /// The checkpoints above the root on that branch.
    pub count: usize,
    /// The newest checkpoint bank on that branch with `root_depth` eCash
    /// blocks on top, when it is above the root.
    pub new_root: Option<Slot>,
    /// The checkpoints at or below `new_root` and above the root.
    pub new_anchors: Vec<Anchor>,
    /// The checkpoints for banks that the move to `new_root` prunes. They
    /// lost the fork choice, so they ask for no restart while the checkpoint
    /// that beat them stays on the active eCash chain.
    pub new_pruned: Vec<Pruned>,
    /// No checkpoint came for `fallback_blocks` eCash blocks.
    pub fallback: bool,
    /// The heads with the most checkpoints. More than one is a tie.
    pub tied: usize,
}

/// Selects the branch and the next root from the fork tree and the active
/// eCash chain.
pub fn choose(
    root: Slot,
    banks: &[ForkBank],
    checkpoints: &[Checkpoint],
    tip_height: u64,
    params: Params,
) -> Choice {
    let tree = Tree::new(banks);
    let matched: Vec<(Checkpoint, Slot)> = checkpoints
        .iter()
        .filter_map(|checkpoint| {
            tree.slot_of(&checkpoint.bank_hash)
                .map(|slot| (*checkpoint, slot))
        })
        .collect();

    // Only the first checkpoint of each bank counts, so commitments to the
    // root bank again and again do not hold the fallback off.
    let mut first_heights: HashMap<BankHash, u64> = HashMap::new();
    for (checkpoint, _) in matched.iter().filter(|(_, slot)| *slot >= root) {
        let height = first_heights
            .entry(checkpoint.bank_hash)
            .or_insert(checkpoint.height);
        *height = (*height).min(checkpoint.height);
    }
    let fallback = first_heights
        .values()
        .max()
        .is_none_or(|height| tip_height.saturating_sub(*height) >= params.fallback_blocks);

    let mut direct: HashMap<Slot, usize> = HashMap::new();
    for (_, slot) in matched.iter().filter(|(_, slot)| *slot > root) {
        let count = direct.entry(*slot).or_default();
        *count = count.saturating_add(1);
    }
    let mut counts: HashMap<Slot, usize> = HashMap::new();
    let heads: Vec<(Slot, usize)> = direct
        .keys()
        .map(|slot| (*slot, tree.count(*slot, root, &direct, &mut counts)))
        .collect();
    let Some(count) = heads.iter().map(|(_, count)| *count).max() else {
        return Choice {
            fallback,
            ..Choice::default()
        };
    };
    let tied: Vec<Slot> = heads
        .iter()
        .filter(|(_, head_count)| *head_count == count)
        .map(|(slot, _)| *slot)
        .collect();
    let Some(head) = tied.iter().copied().min_by_key(|slot| tree.hash(*slot)) else {
        return Choice {
            fallback,
            ..Choice::default()
        };
    };
    // A tie roots and prunes nothing. The next checkpoint decides it.
    let decided = tied.len() == 1;

    let path: HashSet<Slot> = tree.path(head, root).collect();
    let deep_enough =
        |checkpoint: &Checkpoint| tip_height.saturating_sub(checkpoint.height) >= params.root_depth;
    let new_root = matched
        .iter()
        .filter(|(checkpoint, slot)| path.contains(slot) && deep_enough(checkpoint))
        .map(|(_, slot)| *slot)
        .max()
        .filter(|_| decided);
    let new_anchors: Vec<Anchor> = new_root
        .map(|new_root| {
            matched
                .iter()
                .filter(|(_, slot)| *slot <= new_root && path.contains(slot))
                .map(|(checkpoint, slot)| Anchor {
                    slot: *slot,
                    bank_hash: checkpoint.bank_hash,
                    height: checkpoint.height,
                    block_hash: checkpoint.block_hash,
                })
                .collect()
        })
        .unwrap_or_default();
    let winner = new_anchors
        .iter()
        .max_by_key(|anchor| anchor.height)
        .map(|anchor| (anchor.height, anchor.block_hash));
    let new_pruned = new_root
        .zip(winner)
        .map(|(new_root, winner)| {
            matched
                .iter()
                .filter(|(_, slot)| {
                    *slot > root && !path.contains(slot) && !tree.descends(*slot, new_root)
                })
                .map(|(checkpoint, _)| Pruned {
                    checkpoint: *checkpoint,
                    winner,
                })
                .collect()
        })
        .unwrap_or_default();
    Choice {
        head: Some(head),
        count,
        new_root,
        new_anchors,
        new_pruned,
        fallback,
        tied: tied.len(),
    }
}

/// The deposit credits of a bank, checked against the active eCash chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deposits {
    /// The active eCash chain holds every credit of the bank, through
    /// `credited_height`.
    Credited { credited_height: u64, lag: u64 },
    /// The active eCash chain dropped a block whose deposits the bank
    /// credited.
    Dropped,
    /// The bank holds no bridge config, or the view does not hold the
    /// credited block.
    Unknown,
}

/// Checks the credits of a bank: the credited block, and the block of the
/// parts so far at the next height. `active_block` gives the hash of the
/// active eCash block at a height, when the view holds it.
pub fn check_deposits(
    credits: Option<Credits>,
    mut active_block: impl FnMut(u64) -> Option<BlockHash>,
) -> Deposits {
    let Some(credits) = credits else {
        return Deposits::Unknown;
    };
    let blocks = [
        (credits.credited_height, credits.credited_block),
        (
            credits.credited_height.saturating_add(1),
            credits.part_block,
        ),
    ];
    let mut unknown = false;
    for (height, block) in blocks.into_iter().filter(|(_, block)| *block != [0u8; 32]) {
        match active_block(height) {
            Some(hash) if hash == block => (),
            Some(_) => return Deposits::Dropped,
            None => unknown = true,
        }
    }
    if unknown {
        return Deposits::Unknown;
    }
    Deposits::Credited {
        credited_height: credits.credited_height,
        lag: credits.lag,
    }
}

/// Rule 3 for the settle of a checkpoint at eCash height `height` for the
/// block of a record entry: the same check as `screen`. `None` means not
/// ready, the same as a pending checkpoint.
pub fn record_answer(
    block: &RecordedBlock,
    lag: u64,
    height: u64,
    active_block: impl FnMut(u64) -> Option<BlockHash>,
) -> Option<RecordAnswer> {
    if block.credited_height.saturating_add(lag) < height {
        return Some(RecordAnswer {
            credited_height: block.credited_height,
            credits_active: false,
        });
    }
    let credits_active = match check_deposits(Some(block.credits(lag)), active_block) {
        Deposits::Credited { .. } => true,
        Deposits::Dropped => false,
        Deposits::Unknown if block.credited_height.saturating_add(lag) < height => false,
        Deposits::Unknown => return None,
    };
    Some(RecordAnswer {
        credited_height: block.credited_height,
        credits_active,
    })
}

/// Why a checkpoint does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// The bank credited the deposits only through this eCash height.
    TooFewCredits(u64),
    /// The active eCash chain dropped a block that the bank credited.
    Dropped,
    /// The bank is a saved anchor that left the block record of the root,
    /// so this node cannot check its credits for a later checkpoint.
    OutOfRecord,
}

/// The checkpoints after rules 3 and 4.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Screened {
    /// The checkpoints that count.
    pub counted: Vec<Checkpoint>,
    /// The checkpoints whose bank this node does not hold.
    pub absent: Vec<Checkpoint>,
    /// The heights of the checkpoints whose credits the view cannot check yet.
    pub pending: Vec<u64>,
    pub rejected: Vec<(Checkpoint, Rejection)>,
}

/// The deposit credits of a block in the block record of the root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ancestor {
    pub credited_height: u64,
    pub lag: u64,
    pub deposits: Deposits,
}

/// The banks below the root that this node holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BelowRoot<'a> {
    /// The saved anchors. Each one counts only its own checkpoint.
    pub anchors: Vec<Anchor>,
    /// The blocks of the block record of the root.
    pub ancestors: HashMap<BankHash, Ancestor>,
    known_hashes: Option<&'a HashSet<BankHash>>,
    known_history: Option<&'a RootHistory>,
}

impl<'a> BelowRoot<'a> {
    /// Checks the credits of each block of the block record against the
    /// active eCash chain. `lag` is the deposit lag of the root bank.
    pub fn new(
        anchors: &[Anchor],
        record: &[RecordedBlock],
        lag: Option<u64>,
        mut active_block: impl FnMut(u64) -> Option<BlockHash>,
    ) -> Self {
        Self::new_with_known_hashes(anchors, record, lag, None, &mut active_block)
    }

    /// Like `new`, and also recognizes root-lineage hashes whose full
    /// Rule 3 record has aged out.
    pub fn new_with_known_hashes(
        anchors: &[Anchor],
        record: &[RecordedBlock],
        lag: Option<u64>,
        known_hashes: Option<&'a HashSet<BankHash>>,
        mut active_block: impl FnMut(u64) -> Option<BlockHash>,
    ) -> Self {
        let ancestors = lag
            .map(|lag| {
                record
                    .iter()
                    .map(|block| {
                        let ancestor = Ancestor {
                            credited_height: block.credited_height,
                            lag,
                            deposits: check_deposits(Some(block.credits(lag)), &mut active_block),
                        };
                        (block.bank_hash, ancestor)
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            anchors: anchors.to_vec(),
            ancestors,
            known_hashes,
            known_history: None,
        }
    }

    /// Like `new_with_known_hashes`, using the indexed persisted root history.
    pub fn new_with_history(
        anchors: &[Anchor],
        record: &[RecordedBlock],
        lag: Option<u64>,
        history: &'a RootHistory,
        mut active_block: impl FnMut(u64) -> Option<BlockHash>,
    ) -> Self {
        let mut below_root =
            Self::new_with_known_hashes(anchors, record, lag, None, &mut active_block);
        below_root.known_history = Some(history);
        below_root
    }

    /// True when a saved anchor or a block of the block record has this bank hash.
    pub fn holds(&self, bank_hash: &BankHash) -> bool {
        self.ancestors.contains_key(bank_hash)
            || self
                .known_hashes
                .is_some_and(|known| known.contains(bank_hash))
            || self
                .known_history
                .is_some_and(|history| history.contains_hash(bank_hash))
            || self
                .anchors
                .iter()
                .any(|anchor| anchor.bank_hash == *bank_hash)
    }
}

/// Applies rules 3 and 4 to the checkpoints. `deposits` holds the credits of
/// each frozen bank. A checkpoint for a bank below the root counts when it is
/// the checkpoint of a saved anchor, or when it passes rule 3 for its block of
/// the block record. Only a bank that this node does not hold is absent.
pub fn screen(
    checkpoints: &[Checkpoint],
    deposits: &HashMap<BankHash, Deposits>,
    below_root: &BelowRoot<'_>,
) -> Screened {
    let mut screened = Screened::default();
    for checkpoint in checkpoints {
        match deposits.get(&checkpoint.bank_hash) {
            None if below_root
                .anchors
                .iter()
                .any(|anchor| anchor.matches(checkpoint)) =>
            {
                screened.counted.push(*checkpoint)
            }
            None => match below_root.ancestors.get(&checkpoint.bank_hash) {
                None if below_root.holds(&checkpoint.bank_hash) => screened
                    .rejected
                    .push((*checkpoint, Rejection::OutOfRecord)),
                None => screened.absent.push(*checkpoint),
                Some(ancestor)
                    if ancestor.credited_height.saturating_add(ancestor.lag)
                        < checkpoint.height =>
                {
                    screened.rejected.push((
                        *checkpoint,
                        Rejection::TooFewCredits(ancestor.credited_height),
                    ))
                }
                Some(ancestor) => match ancestor.deposits {
                    Deposits::Credited { .. } => screened.counted.push(*checkpoint),
                    Deposits::Dropped => screened.rejected.push((*checkpoint, Rejection::Dropped)),
                    Deposits::Unknown => screened.pending.push(checkpoint.height),
                },
            },
            Some(Deposits::Unknown) => screened.pending.push(checkpoint.height),
            Some(Deposits::Dropped) => screened.rejected.push((*checkpoint, Rejection::Dropped)),
            Some(Deposits::Credited {
                credited_height,
                lag,
            }) => {
                if credited_height.saturating_add(*lag) >= checkpoint.height {
                    screened.counted.push(*checkpoint);
                } else {
                    screened
                        .rejected
                        .push((*checkpoint, Rejection::TooFewCredits(*credited_height)));
                }
            }
        }
    }
    screened
}

/// True when a pending checkpoint came less than `fallback_blocks` eCash
/// blocks ago. Such a checkpoint stops the fallback.
pub fn pending_stops_fallback(pending: &[u64], tip_height: u64, params: Params) -> bool {
    pending
        .iter()
        .any(|height| tip_height.saturating_sub(*height) < params.fallback_blocks)
}

/// True when a recent, rule-3-screened checkpoint names a bank below `root`.
/// Only the first checkpoint height for each bank counts.
pub fn below_root_stops_fallback(
    checkpoints: &[Checkpoint],
    records: &[RecordedBlock],
    anchors: &[Anchor],
    root: Slot,
    tip_height: u64,
    params: Params,
) -> bool {
    let slots = below_root_slots(records, anchors, root);
    let mut first_heights: HashMap<BankHash, u64> = HashMap::new();
    for checkpoint in checkpoints {
        if slots.contains_key(&checkpoint.bank_hash) {
            let height = first_heights
                .entry(checkpoint.bank_hash)
                .or_insert(checkpoint.height);
            *height = (*height).min(checkpoint.height);
        }
    }
    first_heights
        .values()
        .max()
        .is_some_and(|height| tip_height.saturating_sub(*height) < params.fallback_blocks)
}

/// Checkpoints on the current root's ancestry that have reached `root_depth`.
/// `checkpoints` must already have passed rule 3.
pub fn below_root_anchors(
    checkpoints: &[Checkpoint],
    records: &[RecordedBlock],
    anchors: &[Anchor],
    root: Slot,
    tip_height: u64,
    params: Params,
) -> Vec<Anchor> {
    let slots = below_root_slots(records, anchors, root);
    checkpoints
        .iter()
        .filter(|checkpoint| tip_height.saturating_sub(checkpoint.height) >= params.root_depth)
        .filter_map(|checkpoint| {
            Some(Anchor {
                slot: *slots.get(&checkpoint.bank_hash)?,
                bank_hash: checkpoint.bank_hash,
                height: checkpoint.height,
                block_hash: checkpoint.block_hash,
            })
        })
        .collect()
}

fn below_root_slots(
    records: &[RecordedBlock],
    anchors: &[Anchor],
    root: Slot,
) -> HashMap<BankHash, Slot> {
    records
        .iter()
        .filter(|block| block.slot < root)
        .map(|block| (block.bank_hash, block.slot))
        .chain(
            anchors
                .iter()
                .filter(|anchor| anchor.slot < root)
                .map(|anchor| (anchor.bank_hash, anchor.slot)),
        )
        .collect()
}
/// The tips that a fallback root waits behind. A bid for the next eCash block
/// names a bank from after the tip before it, so the root stays below that
/// bank until the block after the bid comes.
const FALLBACK_TIPS: usize = 3;

/// The most slots that a fallback keeps above the root, about one hour. Each
/// bank above the root holds memory, so a slow eCash block cannot grow it
/// without end.
pub const FALLBACK_MAX_HOLD_SLOTS: Slot = 9_000;

/// The highest frozen slot when this node first saw each of the last eCash
/// tips, oldest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TipSlots(Vec<(u64, Slot)>);

impl TipSlots {
    /// Takes the highest frozen slot when the tip changes.
    pub fn note(&mut self, tip_height: u64, highest: Slot) {
        if self.0.last().is_some_and(|(height, _)| *height == tip_height) {
            return;
        }
        self.0.push((tip_height, highest));
        let drop = self.0.len().saturating_sub(FALLBACK_TIPS);
        self.0.drain(..drop);
    }

    /// The highest slot that the stake votes can root in a fallback, when
    /// `highest` is the highest frozen slot.
    pub fn fallback_root_cap(&self, highest: Slot) -> Slot {
        let behind_tips = (self.0.len() == FALLBACK_TIPS)
            .then(|| self.0.first().map(|(_, slot)| *slot))
            .flatten()
            .unwrap_or_default();
        behind_tips.max(highest.saturating_sub(FALLBACK_MAX_HOLD_SLOTS))
    }
}

/// A request to restart from a snapshot at or below `anchor.slot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Restart {
    pub anchor: Anchor,
    /// The highest eCash height of the unknown checkpoints that caused it.
    pub trigger_height: u64,
}

/// A checkpoint for a bank that a root move pruned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pruned {
    pub checkpoint: Checkpoint,
    /// The eCash height and block of the newest checkpoint that beat it.
    pub winner: (u64, BlockHash),
}

impl Pruned {
    /// True while the checkpoint that beat it stays on the active eCash
    /// chain. After an eCash reorg drops that checkpoint, the pruned one
    /// counts again.
    pub fn is_lost(&self, checkpoints: &[Checkpoint]) -> bool {
        let (height, block_hash) = self.winner;
        checkpoints
            .iter()
            .any(|checkpoint| checkpoint.height == height && checkpoint.block_hash == block_hash)
    }
}

/// The saved anchors and the anchors that the block record of the root
/// gives: each active checkpoint for an ancestor of the root in that record.
fn known_anchors(saved: &Saved, checkpoints: &[Checkpoint], history: &RootHistory) -> Vec<Anchor> {
    saved
        .anchors
        .iter()
        .copied()
        .chain(checkpoints.iter().filter_map(|checkpoint| {
            history
                .slot_for_hash(&checkpoint.bank_hash)
                .map(|slot| Anchor {
                    slot,
                    bank_hash: checkpoint.bank_hash,
                    height: checkpoint.height,
                    block_hash: checkpoint.block_hash,
                })
        }))
        .collect()
}

/// The newest saved anchor on the chain of the root: the root itself, a
/// block of its block record, or a slot that the ledger roots with the same
/// bank hash, all by slot and bank hash. A slot number alone can name a block
/// of an abandoned branch.
pub fn final_from_anchors(
    anchors: &[Anchor],
    root: (Slot, BankHash),
    record: &[RecordedBlock],
    rooted: impl Fn(Slot, &BankHash) -> bool,
) -> Option<Slot> {
    let on_chain: HashSet<(Slot, BankHash)> = record
        .iter()
        .map(|block| (block.slot, block.bank_hash))
        .chain(std::iter::once(root))
        .collect();
    anchors
        .iter()
        .filter(|anchor| {
            anchor.slot <= root.0
                && (on_chain.contains(&(anchor.slot, anchor.bank_hash))
                    || rooted(anchor.slot, &anchor.bank_hash))
        })
        .map(|anchor| anchor.slot)
        .max()
}

/// Like `final_from_anchors`, using the indexed root-lineage hash archive.
pub fn final_from_history(
    anchors: &[Anchor],
    root: (Slot, BankHash),
    history: &RootHistory,
    rooted: impl Fn(Slot, &BankHash) -> bool,
) -> Option<Slot> {
    anchors
        .iter()
        .filter(|anchor| {
            anchor.slot <= root.0
                && (history.contains_slot_hash(anchor.slot, &anchor.bank_hash)
                    || rooted(anchor.slot, &anchor.bank_hash))
        })
        .map(|anchor| anchor.slot)
        .max()
}

/// Finds a branch that splits behind the root and holds more checkpoints than
/// this branch.
///
/// The root can pass the newest active anchor in two ways: the stake votes
/// moved it in a fallback, or an eCash reorg removed a newer anchor. If more
/// checkpoints above the split name banks that this node does not know, the
/// node must replay from a snapshot at or below an anchor below the split.
/// Unknown checkpoints at or below `saved.handled_height` caused an earlier
/// restart, so they cannot cause another, and they do not set the split. A
/// restart loses the record of which checkpoints failed rule 3, so an old
/// one can look unknown. A checkpoint for a bank that the hold waits for
/// causes no restart while the hold runs. `ancestors` is the block record of
/// the root.
///
/// No shared data gives the slot of the split, so the eCash height of the
/// first unknown checkpoint stands for it. The anchor is the newest active
/// anchor below that height and below the root, because the root can be an
/// anchor on the losing branch. Without one, it is the newest saved anchor
/// below both. Without one, the node replays from `saved.base`, the root of
/// its first start.
///
/// `credited_tip` is the highest eCash height that a frozen bank credited. An
/// unknown checkpoint above it can name a bank that a node in catch-up did
/// not replay yet, so it causes no restart.
#[allow(clippy::too_many_arguments)]
pub fn restart(
    root: Slot,
    banks: &[ForkBank],
    checkpoints: &[Checkpoint],
    tip_height: u64,
    saved: &Saved,
    ancestors: &[RecordedBlock],
    credited_tip: u64,
    params: Params,
) -> Option<Restart> {
    let blocks: Vec<_> = saved.history.iter().chain(ancestors).copied().collect();
    let mut history = RootHistory::default();
    history.merge_root(&blocks, Slot::MAX).ok()?;
    restart_with_history(
        root,
        banks,
        checkpoints,
        tip_height,
        saved,
        &history,
        credited_tip,
        params,
    )
}

/// Finds a restart using the indexed root-lineage history.
#[allow(clippy::too_many_arguments)]
pub fn restart_with_history(
    root: Slot,
    banks: &[ForkBank],
    checkpoints: &[Checkpoint],
    tip_height: u64,
    saved: &Saved,
    history: &RootHistory,
    credited_tip: u64,
    params: Params,
) -> Option<Restart> {
    let anchors = known_anchors(saved, checkpoints, history);
    let saved_base = saved.base.map(|base| Anchor {
        slot: base.slot,
        bank_hash: [0u8; 32],
        height: base.credited_height,
        block_hash: [0u8; 32],
    });
    let base = saved_base.filter(|_| saved.anchors.is_empty());
    let floor = anchors
        .iter()
        .chain(base.iter())
        .map(|anchor| anchor.height)
        .min()?;
    let lost: HashSet<BankHash> = saved
        .pruned
        .iter()
        .filter(|pruned| pruned.is_lost(checkpoints))
        .map(|pruned| pruned.checkpoint.bank_hash)
        .collect();
    let known: HashSet<BankHash> = banks
        .iter()
        .map(|bank| bank.hash)
        .chain(anchors.iter().map(|anchor| anchor.bank_hash))
        .chain(lost.iter().copied())
        .collect();
    let is_known = |hash: &BankHash| known.contains(hash) || history.contains_hash(hash);
    let waited: HashSet<BankHash> = saved
        .hold
        .iter()
        .flat_map(|hold| hold.bank_hashes.iter().copied())
        .collect();
    let theirs: Vec<u64> = checkpoints
        .iter()
        .filter(|checkpoint| {
            checkpoint.height > floor.max(saved.handled_height)
                && !is_known(&checkpoint.bank_hash)
                && !waited.contains(&checkpoint.bank_hash)
                && checkpoint.height <= credited_tip
                && tip_height.saturating_sub(checkpoint.height) >= params.root_depth
        })
        .map(|checkpoint| checkpoint.height)
        .collect();
    let ours_above = |height: u64| {
        checkpoints
            .iter()
            .filter(|checkpoint| {
                checkpoint.height > height
                    && is_known(&checkpoint.bank_hash)
                    && !lost.contains(&checkpoint.bank_hash)
            })
            .count()
    };
    let mut heights = theirs.clone();
    heights.sort_unstable();
    // An old unknown checkpoint, such as a lost tie that the state file no
    // longer names, must not pull the split below our own checkpoints.
    let split_height = heights
        .iter()
        .enumerate()
        .find(|(index, height)| heights.len().saturating_sub(*index) > ours_above(**height))
        .map(|(_, height)| *height)?;
    let usable = |anchor: &&Anchor| anchor.height < split_height && anchor.slot < root;
    let anchor = anchors
        .iter()
        .filter(usable)
        .filter(|anchor| anchor.is_active(checkpoints))
        .max_by_key(|anchor| anchor.slot)
        .or_else(|| {
            saved
                .anchors
                .iter()
                .filter(usable)
                .max_by_key(|anchor| anchor.slot)
        })
        .or(saved_base.as_ref().filter(usable))
        .copied()?;
    let trigger_height = *heights.last()?;
    Some(Restart {
        anchor,
        trigger_height,
    })
}

/// Keeps the pruned checkpoints that the view can still hold.
pub fn retain_pruned(pruned: &mut Vec<Pruned>, tip_height: u64) {
    let floor = tip_height.saturating_sub(ANCHOR_WINDOW);
    pruned.retain(|pruned| pruned.checkpoint.height >= floor);
    pruned.sort_by_key(|pruned| pruned.checkpoint.height);
    pruned.dedup();
}

/// Keeps the anchors that the view can still check, and always the newest.
pub fn retain_anchors(anchors: &mut Vec<Anchor>, tip_height: u64) {
    let newest = anchors.iter().map(|anchor| anchor.slot).max();
    let floor = tip_height.saturating_sub(ANCHOR_WINDOW);
    anchors.retain(|anchor| anchor.height >= floor || Some(anchor.slot) == newest);
    anchors.sort_by_key(|anchor| (anchor.slot, anchor.height));
    anchors.dedup();
}

struct Tree {
    parent: HashMap<Slot, Option<Slot>>,
    hash: HashMap<Slot, BankHash>,
    slot: HashMap<BankHash, Slot>,
}

impl Tree {
    fn new(banks: &[ForkBank]) -> Self {
        Self {
            parent: banks.iter().map(|bank| (bank.slot, bank.parent)).collect(),
            hash: banks.iter().map(|bank| (bank.slot, bank.hash)).collect(),
            slot: banks.iter().map(|bank| (bank.hash, bank.slot)).collect(),
        }
    }

    fn slot_of(&self, hash: &BankHash) -> Option<Slot> {
        self.slot.get(hash).copied()
    }

    fn hash(&self, slot: Slot) -> BankHash {
        self.hash.get(&slot).copied().unwrap_or_default()
    }

    /// True when `slot` is `ancestor` or one of its descendants.
    fn descends(&self, slot: Slot, ancestor: Slot) -> bool {
        self.path(slot, ancestor.saturating_sub(1))
            .any(|step| step == ancestor)
    }

    /// The slots from `slot` down to the slot above `root`.
    fn path(&self, slot: Slot, root: Slot) -> impl Iterator<Item = Slot> + '_ {
        std::iter::successors(Some(slot), |slot| self.parent.get(slot).copied().flatten())
            .take_while(move |slot| *slot > root)
    }

    /// The checkpoints on the path from `slot` down to the slot above `root`.
    fn count(
        &self,
        slot: Slot,
        root: Slot,
        direct: &HashMap<Slot, usize>,
        memo: &mut HashMap<Slot, usize>,
    ) -> usize {
        let mut unknown = Vec::new();
        let mut base = 0;
        for step in self.path(slot, root) {
            if let Some(known) = memo.get(&step) {
                base = *known;
                break;
            }
            unknown.push(step);
        }
        for step in unknown.into_iter().rev() {
            base = base.saturating_add(direct.get(&step).copied().unwrap_or_default());
            memo.insert(step, base);
        }
        base
    }
}

/// The root of the first start of a node, and the eCash height that its bank
/// credited. A checkpoint at or below that height came before the root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Base {
    pub slot: Slot,
    pub credited_height: u64,
}

/// What a node keeps on disk between two runs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Saved {
    pub anchors: Vec<Anchor>,
    pub pruned: Vec<Pruned>,
    /// The recorded blocks on the root lineage that have left `BmmB1ocks`.
    pub history: Vec<RecordedBlock>,
    /// The root of the first start of the node: the genesis or the snapshot
    /// that it joined from.
    pub base: Option<Base>,
    /// Unknown checkpoints up to this eCash height caused a restart before.
    pub handled_height: u64,
    /// The next start must load a snapshot at or below this slot.
    pub restart_to: Option<Slot>,
    /// While a restart waits for its banks, nothing moves the root.
    pub hold: Option<Hold>,
    /// No restart starts a hold below this eCash height.
    pub hold_pause_until: u64,
}

/// The banks that a restart waits for, and the first eCash tip that the node
/// saw after the restart. An eCash block can come while the node starts, so
/// the tip at the stop does not count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hold {
    pub tip_height: Option<u64>,
    pub bank_hashes: Vec<BankHash>,
}

/// Starts a hold for a restart to `bank_hashes` at eCash tip `tip_height`,
/// unless the pause after a hold that brought no bank still runs. A restart
/// during a hold adds its banks, and the hold keeps its first tip.
pub fn start_hold(saved: &mut Saved, bank_hashes: Vec<BankHash>, tip_height: u64) {
    if bank_hashes.is_empty() {
        return;
    }
    match &mut saved.hold {
        Some(hold) => {
            for bank_hash in bank_hashes {
                if !hold.bank_hashes.contains(&bank_hash) {
                    hold.bank_hashes.push(bank_hash);
                }
            }
        }
        None if tip_height >= saved.hold_pause_until => {
            saved.hold = Some(Hold {
                tip_height: None,
                bank_hashes,
            });
        }
        None => (),
    }
}

/// Stops the fallback and the BMM root moves while the hold waits, because a
/// waited bank can be on any branch above the root. The hold ends when this
/// node holds each of its banks, because a bank that is still absent causes a
/// restart after the end. The first eCash block after the first tip that
/// the node saw ends it too, and then no hold starts for one block, so fakes
/// cannot keep the root still. True when `saved` changed.
pub fn apply_hold(
    choice: &mut Choice,
    saved: &mut Saved,
    holds: impl Fn(&BankHash) -> bool,
    tip_height: u64,
) -> bool {
    let Some(hold) = &mut saved.hold else {
        return false;
    };
    if hold.bank_hashes.iter().all(holds) {
        saved.hold = None;
        return true;
    }
    let changed = match hold.tip_height {
        Some(first) if tip_height > first => {
            saved.hold = None;
            saved.hold_pause_until = tip_height.saturating_add(1);
            return true;
        }
        Some(_) => false,
        None => {
            hold.tip_height = Some(tip_height);
            true
        }
    };
    choice.fallback = false;
    choice.new_root = None;
    changed
}

impl Saved {
    /// Reads the state file in `ledger`. A missing file gives the default.
    pub fn load(ledger: &Path) -> io::Result<Self> {
        let text = match fs::read_to_string(ledger.join(STATE_FILE)) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error),
        };
        Self::parse(&text).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} holds a bad line", ledger.join(STATE_FILE).display()),
            )
        })
    }

    /// Drops the anchors above `slot`, which a rollback to `slot` abandons.
    pub fn drop_anchors_above(&mut self, slot: Slot) {
        self.anchors.retain(|anchor| anchor.slot <= slot);
    }

    /// Drops recorded blocks above `slot`, which a rollback abandons.
    pub fn drop_history_above(&mut self, slot: Slot) -> bool {
        let old_len = self.history.len();
        self.history.retain(|block| block.slot <= slot);
        self.history.len() != old_len
    }

    /// Merges a root's block record into the saved root lineage.
    pub fn merge_history(&mut self, blocks: &[RecordedBlock], root: Slot) -> bool {
        let old = std::mem::take(&mut self.history);
        let mut incoming: Vec<_> = blocks
            .iter()
            .filter(|block| block.slot <= root)
            .copied()
            .collect();
        incoming.sort_unstable_by_key(|block| block.slot);
        incoming.dedup_by_key(|block| block.slot);

        let mut changed = old.iter().any(|block| block.slot > root);
        let mut saved = old
            .into_iter()
            .filter(|block| block.slot <= root)
            .peekable();
        let mut incoming = incoming.into_iter().peekable();
        while saved.peek().is_some() || incoming.peek().is_some() {
            match (saved.peek(), incoming.peek()) {
                (Some(old), Some(new)) if old.slot == new.slot => {
                    let old = saved.next().unwrap();
                    let new = incoming.next().unwrap();
                    changed |= old != new;
                    self.history.push(new);
                }
                (Some(old), Some(new)) if old.slot < new.slot => {
                    self.history.push(saved.next().unwrap());
                }
                (_, Some(_)) => {
                    self.history.push(incoming.next().unwrap());
                    changed = true;
                }
                (Some(_), None) => self.history.push(saved.next().unwrap()),
                (None, None) => unreachable!(),
            }
        }
        changed
    }

    /// Drops history that cannot pass rule 3 for any checkpoint in the view.
    pub fn retain_history(&mut self, tip_height: u64, lag: u64) -> bool {
        let floor = tip_height.saturating_sub(ANCHOR_WINDOW);
        let old_len = self.history.len();
        self.history
            .retain(|block| block.credited_height.saturating_add(lag) >= floor);
        self.history.len() != old_len
    }

    /// Writes the state file in `ledger` in one rename.
    pub fn store(&self, ledger: &Path) -> io::Result<()> {
        let path = ledger.join(STATE_FILE);
        let temp = ledger.join(format!("{STATE_FILE}.tmp"));
        let mut file = fs::File::create(&temp)?;
        file.write_all(self.render().as_bytes())?;
        file.sync_all()?;
        fs::rename(temp, &path)?;
        crate::sync_parent(&path)
    }

    fn render(&self) -> String {
        let mut text = String::new();
        for anchor in &self.anchors {
            text.push_str(&format!(
                "anchor {} {} {} {}\n",
                anchor.slot,
                to_hex(&anchor.bank_hash),
                anchor.height,
                to_hex(&anchor.block_hash)
            ));
        }
        for block in &self.history {
            text.push_str(&format!(
                "history {} {} {} {} {}\n",
                block.slot,
                to_hex(&block.bank_hash),
                block.credited_height,
                to_hex(&block.credited_block),
                to_hex(&block.part_block)
            ));
        }
        for pruned in &self.pruned {
            let checkpoint = &pruned.checkpoint;
            text.push_str(&format!(
                "pruned {} {} {}",
                checkpoint.height,
                to_hex(&checkpoint.bank_hash),
                to_hex(&checkpoint.block_hash)
            ));
            let (height, block_hash) = pruned.winner;
            text.push_str(&format!(" {height} {}\n", to_hex(&block_hash)));
        }
        if let Some(base) = self.base {
            text.push_str(&format!("base {} {}\n", base.slot, base.credited_height));
        }
        text.push_str(&format!("handled {}\n", self.handled_height));
        if let Some(slot) = self.restart_to {
            text.push_str(&format!("restart {slot}\n"));
        }
        if let Some(hold) = &self.hold {
            let banks: Vec<String> = hold.bank_hashes.iter().map(to_hex).collect();
            let tip = hold
                .tip_height
                .map_or_else(|| "-".to_string(), |tip| tip.to_string());
            text.push_str(&format!("hold {tip} {}\n", banks.join(",")));
        }
        if self.hold_pause_until > 0 {
            text.push_str(&format!("pause {}\n", self.hold_pause_until));
        }
        text
    }

    fn parse(text: &str) -> Option<Self> {
        let mut saved = Self::default();
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                ["anchor", slot, bank_hash, height, block_hash] => saved.anchors.push(Anchor {
                    slot: slot.parse().ok()?,
                    bank_hash: from_hex(bank_hash)?,
                    height: height.parse().ok()?,
                    block_hash: from_hex(block_hash)?,
                }),
                [
                    "history",
                    slot,
                    bank_hash,
                    credited_height,
                    credited_block,
                    part_block,
                ] => saved.history.push(RecordedBlock {
                    slot: slot.parse().ok()?,
                    bank_hash: from_hex(bank_hash)?,
                    credited_height: credited_height.parse().ok()?,
                    credited_block: from_hex(credited_block)?,
                    part_block: from_hex(part_block)?,
                }),
                [
                    "pruned",
                    height,
                    bank_hash,
                    block_hash,
                    winner_height,
                    winner_block,
                ] => saved.pruned.push(Pruned {
                    checkpoint: Checkpoint {
                        height: height.parse().ok()?,
                        block_hash: from_hex(block_hash)?,
                        bank_hash: from_hex(bank_hash)?,
                    },
                    winner: (winner_height.parse().ok()?, from_hex(winner_block)?),
                }),
                ["base", slot, credited_height] => {
                    saved.base = Some(Base {
                        slot: slot.parse().ok()?,
                        credited_height: credited_height.parse().ok()?,
                    })
                }
                ["handled", height] => saved.handled_height = height.parse().ok()?,
                ["restart", slot] => saved.restart_to = Some(slot.parse().ok()?),
                ["hold", tip_height, banks] => {
                    saved.hold = Some(Hold {
                        tip_height: match *tip_height {
                            "-" => None,
                            tip => Some(tip.parse().ok()?),
                        },
                        bank_hashes: banks.split(',').map(from_hex).collect::<Option<Vec<_>>>()?,
                    })
                }
                ["pause", height] => saved.hold_pause_until = height.parse().ok()?,
                _ => return None,
            }
        }
        saved.history.sort_unstable_by_key(|block| block.slot);
        if saved
            .history
            .windows(2)
            .any(|pair| pair[0].slot == pair[1].slot)
        {
            return None;
        }
        Some(saved)
    }
}

pub(crate) fn to_hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn from_hex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(bytes)
}

/// The slot of a full snapshot archive, or the slot of an incremental one.
fn archive_slot(name: &str) -> Option<Slot> {
    let rest = name
        .strip_prefix("incremental-snapshot-")
        .map(|rest| rest.split_once('-').map(|(_, rest)| rest))
        .unwrap_or_else(|| name.strip_prefix("snapshot-"))?;
    rest.split_once('-')?.0.parse().ok()
}

fn is_full_archive(name: &str) -> bool {
    name.starts_with("snapshot-")
}

/// The highest full snapshot archive slot in `dir` at or below `slot`.
pub fn highest_full_archive_at_or_below(dir: &Path, slot: Slot) -> io::Result<Option<Slot>> {
    let mut highest = None;
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(archive) = archive_slot(name).filter(|_| is_full_archive(name))
            && archive <= slot
        {
            highest = highest.max(Some(archive));
        }
    }
    Ok(highest)
}

/// Moves every snapshot archive in `dirs` above `slot` into `aside`, so the
/// next start loads an older one. Nothing gets deleted. Returns the moved
/// paths.
pub fn set_aside_archives_above(
    dirs: &[&Path],
    slot: Slot,
    aside: &Path,
) -> io::Result<Vec<PathBuf>> {
    let mut moved = Vec::new();
    for dir in dirs {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if archive_slot(name).is_some_and(|archive| archive > slot) {
                fs::create_dir_all(aside)?;
                let target = aside.join(name);
                fs::rename(&path, &target)?;
                moved.push(target);
            }
        }
    }
    Ok(moved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fallback_root_waits_two_tips_behind_the_tip() {
        let mut tips = TipSlots::default();
        tips.note(100, 10);
        tips.note(100, 20);
        tips.note(101, 30);
        assert_eq!(tips.fallback_root_cap(50), 0);
        tips.note(102, 40);
        assert_eq!(tips.fallback_root_cap(50), 10);
        tips.note(103, 50);
        assert_eq!(tips.fallback_root_cap(60), 30);
    }

    #[test]
    fn a_slow_ecash_block_holds_the_fallback_root_at_most_the_max_hold() {
        let mut tips = TipSlots::default();
        for (tip_height, highest) in [(100, 10), (101, 20), (102, 30)] {
            tips.note(tip_height, highest);
        }
        let highest = 30 + FALLBACK_MAX_HOLD_SLOTS + 5;
        assert_eq!(tips.fallback_root_cap(highest), 35);
        assert_eq!(TipSlots::default().fallback_root_cap(highest), 35);
    }

    #[test]
    fn a_bid_bank_stays_above_the_fallback_root_until_the_block_after_the_bid() {
        let mut tips = TipSlots::default();
        tips.note(100, 10);
        tips.note(101, 20);
        // The bid for 102 names a bank from after tip 101 came.
        let bid_bank = 25;
        tips.note(102, 30);
        assert!(tips.fallback_root_cap(30) < bid_bank);
        tips.note(103, 40);
        assert!(tips.fallback_root_cap(40) < bid_bank);
    }

    const PARAMS: Params = Params {
        root_depth: 2,
        fallback_blocks: 6,
    };

    fn hash(slot: Slot) -> BankHash {
        let mut hash = [0u8; 32];
        hash[..8].copy_from_slice(&slot.to_be_bytes());
        hash[31] = 1;
        hash
    }

    /// A fork tree from `(slot, parent)` pairs. The first pair is the root.
    fn tree(pairs: &[(Slot, Slot)]) -> Vec<ForkBank> {
        pairs
            .iter()
            .enumerate()
            .map(|(index, (slot, parent))| ForkBank {
                slot: *slot,
                hash: hash(*slot),
                parent: (index > 0).then_some(*parent),
            })
            .collect()
    }

    fn block(height: u64) -> BlockHash {
        [height as u8; 32]
    }

    fn checkpoint(height: u64, slot: Slot) -> Checkpoint {
        Checkpoint {
            height,
            block_hash: block(height),
            bank_hash: hash(slot),
        }
    }

    fn unknown(height: u64) -> Checkpoint {
        Checkpoint {
            height,
            block_hash: block(height),
            bank_hash: [0xee; 32],
        }
    }

    fn anchor(height: u64, slot: Slot) -> Anchor {
        Anchor {
            slot,
            bank_hash: hash(slot),
            height,
            block_hash: block(height),
        }
    }

    fn recorded(slot: Slot, bank: Slot, credited_height: u64) -> RecordedBlock {
        RecordedBlock {
            slot,
            bank_hash: hash(bank),
            credited_height,
            credited_block: block(credited_height),
            part_block: [0; 32],
        }
    }

    /// Root 10. Branch A: 11, 12, 13. Branch B: 14, 15 off 10.
    fn split() -> Vec<ForkBank> {
        tree(&[(10, 0), (11, 10), (12, 11), (13, 12), (14, 10), (15, 14)])
    }

    fn saved(anchors: &[Anchor], pruned: &[Pruned], handled_height: u64) -> Saved {
        Saved {
            anchors: anchors.to_vec(),
            pruned: pruned.to_vec(),
            handled_height,
            ..Saved::default()
        }
    }

    fn restart_at(
        checkpoints: &[Checkpoint],
        tip_height: u64,
        anchors: &[Anchor],
        pruned: &[Pruned],
        handled_height: u64,
    ) -> Option<Restart> {
        restart(
            10,
            &split(),
            checkpoints,
            tip_height,
            &saved(anchors, pruned, handled_height),
            &[],
            u64::MAX,
            PARAMS,
        )
    }

    fn credited(credited_height: u64) -> Deposits {
        Deposits::Credited {
            credited_height,
            lag: 3,
        }
    }

    #[test]
    fn credits_on_the_active_chain_are_credited() {
        let credits = Credits {
            credited_height: 50,
            credited_block: block(50),
            part_block: [0; 32],
            lag: 3,
        };
        assert_eq!(
            check_deposits(Some(credits), |height| Some(block(height))),
            credited(50)
        );
    }

    #[test]
    fn credits_of_a_dropped_block_are_dropped() {
        let credits = Credits {
            credited_height: 50,
            credited_block: block(50),
            part_block: [0; 32],
            lag: 3,
        };
        assert_eq!(
            check_deposits(Some(credits), |_| Some([0xaa; 32])),
            Deposits::Dropped
        );
    }

    #[test]
    fn credits_of_a_part_of_a_dropped_block_are_dropped() {
        let credits = Credits {
            credited_height: 50,
            credited_block: block(50),
            part_block: block(51),
            lag: 3,
        };
        assert_eq!(
            check_deposits(Some(credits), |height| Some(block(height))),
            credited(50)
        );
        assert_eq!(
            check_deposits(Some(credits), |height| {
                Some(if height == 51 {
                    [0xaa; 32]
                } else {
                    block(height)
                })
            }),
            Deposits::Dropped
        );
        assert_eq!(
            check_deposits(Some(credits), |height| (height == 50).then(|| block(50))),
            Deposits::Unknown
        );
    }

    fn entry(credited_height: u64) -> RecordedBlock {
        RecordedBlock {
            slot: 12,
            bank_hash: hash(12),
            credited_height,
            credited_block: block(credited_height),
            part_block: [0; 32],
        }
    }

    #[test]
    fn the_settle_answer_applies_the_same_rule_3_as_the_screen() {
        let active = |height: u64| Some(block(height));
        let answer = |credited_height, credits_active| {
            Some(RecordAnswer {
                credited_height,
                credits_active,
            })
        };
        assert_eq!(record_answer(&entry(97), 3, 100, active), answer(97, true));
        assert_eq!(record_answer(&entry(96), 3, 100, active), answer(96, false));
        assert_eq!(
            record_answer(&entry(97), 3, 100, |_| Some([0xaa; 32])),
            answer(97, false)
        );
        assert_eq!(record_answer(&entry(97), 3, 100, |_| None), None);
        assert_eq!(
            record_answer(&entry(96), 3, 100, |_| None),
            answer(96, false)
        );
        let deposits = HashMap::from([(hash(12), credited(97)), (hash(11), Deposits::Dropped)]);
        let screened = screen(
            &[checkpoint(100, 12), checkpoint(100, 11)],
            &deposits,
            &BelowRoot::default(),
        );
        assert_eq!(screened.counted, vec![checkpoint(100, 12)]);
    }

    #[test]
    fn credits_that_the_view_cannot_check_are_unknown() {
        let credits = Credits {
            credited_height: 50,
            credited_block: block(50),
            part_block: [0; 32],
            lag: 3,
        };
        assert_eq!(check_deposits(Some(credits), |_| None), Deposits::Unknown);
        assert_eq!(
            check_deposits(None, |height| Some(block(height))),
            Deposits::Unknown
        );
    }

    #[test]
    fn a_bank_without_a_credit_is_credited_through_the_start_height() {
        let credits = Credits {
            credited_height: 50,
            credited_block: [0; 32],
            part_block: [0; 32],
            lag: 3,
        };
        assert_eq!(check_deposits(Some(credits), |_| None), credited(50));
    }

    #[test]
    fn rule_3_holds_at_exactly_h_minus_lag() {
        let deposits = HashMap::from([(hash(11), credited(97)), (hash(12), credited(96))]);
        let at_100 = [checkpoint(100, 11), checkpoint(100, 12)];
        let screened = screen(&at_100, &deposits, &BelowRoot::default());
        assert_eq!(screened.counted, vec![checkpoint(100, 11)]);
        assert_eq!(
            screened.rejected,
            vec![(checkpoint(100, 12), Rejection::TooFewCredits(96))]
        );
    }

    #[test]
    fn a_dropped_credit_rejects_the_checkpoint() {
        let deposits = HashMap::from([(hash(11), Deposits::Dropped)]);
        let screened = screen(&[checkpoint(100, 11)], &deposits, &BelowRoot::default());
        assert!(screened.counted.is_empty());
        assert_eq!(
            screened.rejected,
            vec![(checkpoint(100, 11), Rejection::Dropped)]
        );
    }

    #[test]
    fn an_unknown_credit_leaves_the_checkpoint_pending_until_the_view_holds_it() {
        let before = HashMap::from([(hash(13), Deposits::Unknown)]);
        let screened = screen(&[checkpoint(100, 13)], &before, &BelowRoot::default());
        assert!(screened.counted.is_empty());
        assert_eq!(screened.pending, vec![100]);
        assert!(pending_stops_fallback(&screened.pending, 105, PARAMS));
        assert!(!pending_stops_fallback(&screened.pending, 106, PARAMS));
        let after = HashMap::from([(hash(13), credited(98))]);
        let screened = screen(&[checkpoint(100, 13)], &after, &BelowRoot::default());
        assert_eq!(screened.counted, vec![checkpoint(100, 13)]);
        assert_eq!(
            choose(10, &split(), &screened.counted, 100, PARAMS).head,
            Some(13)
        );
    }

    #[test]
    fn a_checkpoint_for_an_absent_bank_does_not_count() {
        let screened = screen(&[unknown(100)], &HashMap::new(), &BelowRoot::default());
        assert!(screened.counted.is_empty());
        assert_eq!(screened.absent, vec![unknown(100)]);
    }

    #[test]
    fn a_checkpoint_for_a_bank_below_the_root_counts() {
        let below = BelowRoot {
            anchors: vec![anchor(100, 5)],
            ..BelowRoot::default()
        };
        let screened = screen(&[checkpoint(100, 5)], &HashMap::new(), &below);
        assert_eq!(screened.counted, vec![checkpoint(100, 5)]);
        assert!(screened.absent.is_empty());
    }

    #[test]
    fn a_persisted_history_block_is_still_screened_by_rule_3() {
        let history = [entry(100)];
        let below_root = BelowRoot::new(&[], &history, Some(3), |height| Some(block(height)));
        let screened = screen(
            &[checkpoint(102, 12), checkpoint(104, 12)],
            &HashMap::new(),
            &below_root,
        );
        assert_eq!(screened.counted, vec![checkpoint(102, 12)]);
        assert_eq!(
            screened.rejected,
            vec![(checkpoint(104, 12), Rejection::TooFewCredits(100))]
        );
    }

    #[test]
    fn a_pruned_root_history_hash_is_rejected_instead_of_treated_as_absent() {
        let known_hashes = HashSet::from([hash(12)]);
        let below_root =
            BelowRoot::new_with_known_hashes(&[], &[], None, Some(&known_hashes), |_| None);
        let screened = screen(&[checkpoint(105, 12)], &HashMap::new(), &below_root);
        assert!(screened.counted.is_empty());
        assert!(screened.absent.is_empty());
        assert_eq!(
            screened.rejected,
            vec![(checkpoint(105, 12), Rejection::OutOfRecord)]
        );
    }

    #[test]
    fn an_indexed_hash_without_a_rule_3_record_is_not_absent() {
        let record = entry(100);
        let mut history = RootHistory::default();
        history.prune_before_credit(101).unwrap();
        history.merge_root(&[record], record.slot).unwrap();
        assert!(history.records_for(&[record.bank_hash]).is_empty());

        let below_root = BelowRoot::new_with_history(&[], &[], None, &history, |_| None);
        let screened = screen(&[checkpoint(105, 12)], &HashMap::new(), &below_root);
        assert!(screened.counted.is_empty());
        assert!(screened.absent.is_empty());
        assert_eq!(
            screened.rejected,
            vec![(checkpoint(105, 12), Rejection::OutOfRecord)]
        );
    }

    fn screen_root(
        checkpoints: &[Checkpoint],
        ancestors: &[RecordedBlock],
        saved: &Saved,
    ) -> Screened {
        let deposits = HashMap::from([(
            hash(96),
            Deposits::Credited {
                credited_height: 200,
                lag: 100,
            },
        )]);
        let below_root = BelowRoot::new(&saved.anchors, ancestors, Some(100), |height| {
            Some(block(height))
        });
        screen(checkpoints, &deposits, &below_root)
    }

    fn check_ancestor_checkpoint(
        credited_height: u64,
        credited_block: BlockHash,
        rejection: Rejection,
    ) {
        let banks = tree(&[(96, 0)]);
        let saved = saved(&[anchor(100, 32)], &[], 0);
        let ancestors = [
            RecordedBlock {
                slot: 32,
                bank_hash: hash(32),
                credited_height: 90,
                credited_block: block(90),
                part_block: [0; 32],
            },
            RecordedBlock {
                slot: 64,
                bank_hash: hash(64),
                credited_height,
                credited_block,
                part_block: [0; 32],
            },
        ];
        let mut checkpoints = vec![
            checkpoint(100, 32),
            checkpoint(198, 128),
            checkpoint(199, 160),
        ];
        let expected = Some(Restart {
            anchor: anchor(100, 32),
            trigger_height: 199,
        });
        for attack in [false, true] {
            if attack {
                checkpoints.push(checkpoint(201, 64));
            }
            let screened = screen_root(&checkpoints, &ancestors, &saved);
            let mut choice = choose(96, &banks, &screened.counted, 206, PARAMS);
            choice.fallback &= !pending_stops_fallback(&screened.pending, 206, PARAMS);
            assert!(choice.fallback);
            let candidates: Vec<_> = screened
                .counted
                .iter()
                .chain(screened.absent.iter())
                .copied()
                .collect();
            assert_eq!(
                restart(
                    96,
                    &banks,
                    &candidates,
                    206,
                    &saved,
                    &ancestors,
                    200,
                    PARAMS
                ),
                expected
            );
            if attack {
                assert_eq!(screened.rejected, vec![(checkpoint(201, 64), rejection)]);
            }
        }
        assert_eq!(
            record_answer(&ancestors[1], 100, 201, |height| Some(block(height))),
            Some(RecordAnswer {
                credited_height,
                credits_active: false,
            })
        );
    }

    #[test]
    fn an_ancestor_with_old_credits_keeps_the_fallback_and_restart() {
        check_ancestor_checkpoint(100, block(100), Rejection::TooFewCredits(100));
    }

    #[test]
    fn an_ancestor_with_dropped_credits_keeps_the_fallback_and_restart() {
        check_ancestor_checkpoint(101, [0xda; 32], Rejection::Dropped);
    }

    #[test]
    fn an_ancestor_that_the_view_cannot_check_still_obeys_rule_3() {
        let ancestors = [RecordedBlock {
            slot: 64,
            bank_hash: hash(64),
            credited_height: 101,
            credited_block: block(101),
            part_block: [0; 32],
        }];
        let below_root = BelowRoot::new(&[], &ancestors, Some(100), |_| None);
        let screened = screen(
            &[checkpoint(150, 64), checkpoint(202, 64)],
            &HashMap::new(),
            &below_root,
        );
        assert!(screened.counted.is_empty());
        assert_eq!(screened.pending, vec![150]);
        assert_eq!(
            screened.rejected,
            vec![(checkpoint(202, 64), Rejection::TooFewCredits(101))]
        );
    }

    #[test]
    fn a_saved_anchor_counts_only_its_exact_checkpoint() {
        let saved = saved(&[anchor(100, 32)], &[], 0);
        let checkpoints = [
            checkpoint(100, 32),
            checkpoint(201, 32),
            Checkpoint {
                block_hash: [0xda; 32],
                ..checkpoint(100, 32)
            },
            checkpoint(100, 64),
        ];
        let screened = screen_root(&checkpoints, &[], &saved);
        assert_eq!(screened.counted, vec![checkpoint(100, 32)]);
        assert_eq!(
            screened.rejected,
            vec![
                (checkpoints[1], Rejection::OutOfRecord),
                (checkpoints[2], Rejection::OutOfRecord)
            ]
        );
        assert_eq!(screened.absent, checkpoints[3..]);
    }

    #[test]
    fn checkpoints_for_absent_banks_never_stop_the_fallback() {
        let checkpoints = [checkpoint(90, 11), unknown(104), unknown(105)];
        let screened = screen(
            &checkpoints,
            &HashMap::from([(hash(11), credited(90))]),
            &BelowRoot::default(),
        );
        assert!(choose(10, &split(), &screened.counted, 105, PARAMS).fallback);
    }

    #[test]
    fn repeated_checkpoints_for_an_anchor_out_of_the_record_never_stop_the_fallback() {
        let banks = tree(&[(96, 0), (97, 96)]);
        let deposits = HashMap::from([(hash(96), credited(300)), (hash(97), credited(300))]);
        let record = [RecordedBlock {
            slot: 64,
            bank_hash: hash(64),
            credited_height: 150,
            credited_block: block(150),
            part_block: [0; 32],
        }];
        let saved = Saved {
            anchors: vec![anchor(100, 32)],
            ..Saved::default()
        };
        let below_root = BelowRoot::new(&saved.anchors, &record, Some(100), |height| {
            Some(block(height))
        });
        for tip_height in [206, 212, 218] {
            let old_bank = Checkpoint {
                height: tip_height,
                block_hash: block(tip_height),
                bank_hash: hash(32),
            };
            let screened = screen(&[old_bank], &deposits, &below_root);
            assert!(screened.absent.is_empty());
            assert_eq!(screened.rejected, vec![(old_bank, Rejection::OutOfRecord)]);
            let choice = choose(96, &banks, &screened.counted, tip_height, PARAMS);
            assert!(choice.fallback);
            assert!(!pending_stops_fallback(
                &screened.pending,
                tip_height,
                PARAMS
            ));
        }
    }

    #[test]
    fn a_censoring_branch_with_more_checkpoints_loses() {
        let deposits = HashMap::from([
            (hash(12), credited(90)),
            (hash(13), credited(90)),
            (hash(15), credited(99)),
        ]);
        let checkpoints = [
            checkpoint(100, 12),
            checkpoint(101, 13),
            checkpoint(102, 15),
        ];
        let screened = screen(&checkpoints, &deposits, &BelowRoot::default());
        let choice = choose(10, &split(), &screened.counted, 102, PARAMS);
        assert_eq!(choice.head, Some(15));
        assert_eq!(choice.count, 1);
    }

    #[test]
    fn the_vote_floor_only_goes_up() {
        raise_vote_floor(50);
        raise_vote_floor(20);
        assert_eq!(vote_floor(), 50);
    }

    #[test]
    fn no_checkpoint_gives_no_head_and_a_fallback() {
        let choice = choose(10, &split(), &[], 100, PARAMS);
        assert_eq!(choice.head, None);
        assert!(choice.fallback);
    }

    #[test]
    fn the_branch_with_more_checkpoints_wins() {
        let checkpoints = [
            checkpoint(100, 11),
            checkpoint(101, 12),
            checkpoint(102, 15),
        ];
        let choice = choose(10, &split(), &checkpoints, 102, PARAMS);
        assert_eq!(choice.head, Some(12));
        assert_eq!(choice.count, 2);
    }

    #[test]
    fn a_newer_checkpoint_on_the_same_branch_moves_the_head() {
        let checkpoints = [checkpoint(100, 11), checkpoint(101, 13)];
        let choice = choose(10, &split(), &checkpoints, 101, PARAMS);
        assert_eq!(choice.head, Some(13));
        assert_eq!(choice.count, 2);
    }

    /// Root 10. Common bank 11. Branch A: 12, 14. Branch B: 13.
    fn shared() -> Vec<ForkBank> {
        tree(&[(10, 0), (11, 10), (12, 11), (13, 11), (14, 12)])
    }

    #[test]
    fn a_tie_builds_on_the_lower_bank_hash_and_roots_nothing() {
        let checkpoints = [checkpoint(99, 11), checkpoint(100, 12), checkpoint(101, 13)];
        let choice = choose(10, &shared(), &checkpoints, 200, PARAMS);
        assert_eq!(choice.head, Some(12));
        assert!(hash(12) < hash(13));
        assert_eq!(choice.count, 2);
        assert_eq!(choice.new_root, None);
        assert!(choice.new_anchors.is_empty());
        assert!(choice.new_pruned.is_empty());
    }

    #[test]
    fn only_an_anchor_with_the_bank_of_the_chain_is_final() {
        let record = [ancestor(100), ancestor(200)];
        let same_slot_other_bank = Anchor {
            slot: 250,
            bank_hash: [0xab; 32],
            height: 70,
            block_hash: block(70),
        };
        let anchors = [anchor(50, 100), same_slot_other_bank];
        assert_eq!(
            final_from_anchors(&anchors, (250, hash(250)), &record, |_, _| false),
            Some(100)
        );
        let at_root = [anchor(60, 250)];
        assert_eq!(
            final_from_anchors(&at_root, (250, hash(250)), &record, |_, _| false),
            Some(250)
        );
        assert_eq!(
            final_from_anchors(&[], (250, hash(250)), &record, |_, _| false),
            None
        );
    }

    #[test]
    fn an_anchor_past_the_record_stays_final_when_the_ledger_roots_it() {
        let old = anchor(50, 100);
        let rooted = |slot: Slot, bank_hash: &BankHash| slot == 100 && bank_hash == &hash(100);
        assert_eq!(
            final_from_anchors(&[old], (90_000, hash(90_000)), &[], rooted),
            Some(100)
        );
        let other_bank = Anchor {
            bank_hash: [0xab; 32],
            ..old
        };
        assert_eq!(
            final_from_anchors(&[other_bank], (90_000, hash(90_000)), &[], rooted),
            None
        );
    }

    #[test]
    fn a_rollback_drops_the_anchors_of_the_abandoned_branch() {
        let mut saved = Saved {
            anchors: vec![anchor(50, 100), anchor(60, 200), anchor(70, 300)],
            ..Saved::default()
        };
        saved.drop_anchors_above(200);
        assert_eq!(saved.anchors, vec![anchor(50, 100), anchor(60, 200)]);
    }

    fn fake(height: u64) -> Checkpoint {
        Checkpoint {
            height,
            block_hash: block(height),
            bank_hash: [height as u8; 32],
        }
    }

    #[test]
    fn a_tie_that_lasts_l_blocks_falls_back_and_roots_nothing() {
        let checkpoints = [checkpoint(100, 12), checkpoint(101, 13)];
        let choice = choose(
            10,
            &shared(),
            &checkpoints,
            101 + PARAMS.fallback_blocks,
            PARAMS,
        );
        assert!(choice.fallback);
        assert_eq!(choice.new_root, None);
        assert!(choice.new_anchors.is_empty());
    }

    #[test]
    fn a_tie_broken_by_one_checkpoint_roots_the_leader_after_k() {
        let checkpoints = [
            checkpoint(100, 12),
            checkpoint(101, 13),
            checkpoint(102, 13),
        ];
        let early = choose(10, &shared(), &checkpoints, 103, PARAMS);
        assert_eq!(early.head, Some(13));
        assert_eq!(early.new_root, Some(13));
        assert_eq!(early.new_pruned.len(), 1);
        let shallow = choose(10, &shared(), &checkpoints, 102, PARAMS);
        assert_eq!(shallow.new_root, None);
    }

    #[test]
    fn a_running_node_and_a_node_from_the_common_bank_reach_the_same_root() {
        let checkpoints = [
            checkpoint(99, 11),
            checkpoint(100, 12),
            checkpoint(101, 13),
            checkpoint(102, 14),
        ];
        let tied = choose(10, &shared(), &checkpoints[..3], 110, PARAMS);
        assert_eq!(tied.new_root, None);
        let running = choose(10, &shared(), &checkpoints, 104, PARAMS);
        let from_11: Vec<ForkBank> = shared()
            .into_iter()
            .filter(|bank| bank.slot != 10)
            .map(|bank| ForkBank {
                parent: bank.parent.filter(|_| bank.slot != 11),
                ..bank
            })
            .collect();
        let fresh = choose(11, &from_11, &checkpoints, 104, PARAMS);
        assert_eq!(running.new_root, Some(14));
        assert_eq!(fresh.new_root, running.new_root);
        assert_eq!(fresh.head, running.head);
    }

    #[test]
    fn checkpoints_at_or_below_the_root_do_not_count() {
        let checkpoints = [
            checkpoint(100, 10),
            checkpoint(101, 10),
            checkpoint(102, 15),
        ];
        let choice = choose(10, &split(), &checkpoints, 102, PARAMS);
        assert_eq!(choice.head, Some(15));
        assert_eq!(choice.count, 1);
    }

    #[test]
    fn a_checkpoint_for_an_absent_bank_stays_pending_until_the_bank_freezes() {
        let checkpoints = [
            checkpoint(100, 12),
            checkpoint(101, 15),
            checkpoint(102, 16),
        ];
        let before = choose(10, &split(), &checkpoints, 102, PARAMS);
        assert_eq!(before.head, Some(12));
        let mut banks = split();
        banks.push(ForkBank {
            slot: 16,
            hash: hash(16),
            parent: Some(15),
        });
        let after = choose(10, &banks, &checkpoints, 102, PARAMS);
        assert_eq!(after.head, Some(16));
        assert_eq!(after.count, 2);
    }

    #[test]
    fn the_root_moves_to_the_newest_checkpoint_with_k_blocks_on_top() {
        let checkpoints = [
            checkpoint(100, 11),
            checkpoint(101, 12),
            checkpoint(102, 13),
        ];
        let choice = choose(10, &split(), &checkpoints, 103, PARAMS);
        assert_eq!(choice.head, Some(13));
        assert_eq!(choice.new_root, Some(12));
        assert_eq!(choice.new_anchors, vec![anchor(100, 11), anchor(101, 12)]);
    }

    #[test]
    fn the_root_stays_without_a_deep_checkpoint() {
        let checkpoints = [checkpoint(100, 11)];
        let choice = choose(10, &split(), &checkpoints, 101, PARAMS);
        assert_eq!(choice.head, Some(11));
        assert_eq!(choice.new_root, None);
        assert!(choice.new_anchors.is_empty());
    }

    #[test]
    fn a_deep_checkpoint_on_the_losing_branch_never_becomes_a_root() {
        let checkpoints = [
            checkpoint(100, 15),
            checkpoint(105, 11),
            checkpoint(106, 12),
        ];
        let choice = choose(10, &split(), &checkpoints, 106, PARAMS);
        assert_eq!(choice.head, Some(12));
        assert_eq!(choice.new_root, None);
    }

    #[test]
    fn the_fallback_starts_after_l_blocks_without_a_checkpoint() {
        let checkpoints = [checkpoint(100, 11)];
        assert!(!choose(10, &split(), &checkpoints, 105, PARAMS).fallback);
        assert!(choose(10, &split(), &checkpoints, 106, PARAMS).fallback);
    }

    #[test]
    fn a_recent_screened_checkpoint_below_the_root_stops_the_fallback() {
        let record = [entry(200)];
        let below_root = BelowRoot::new(&[], &record, Some(3), |height| Some(block(height)));
        let screened = screen(&[checkpoint(105, 12)], &HashMap::new(), &below_root);
        assert_eq!(screened.counted, vec![checkpoint(105, 12)]);
        assert!(below_root_stops_fallback(
            &screened.counted,
            &record,
            &[],
            20,
            110,
            PARAMS
        ));
        let mut choice = choose(20, &tree(&[(20, 0)]), &screened.counted, 110, PARAMS);
        choice.fallback &=
            !below_root_stops_fallback(&screened.counted, &record, &[], 20, 110, PARAMS);
        assert!(!choice.fallback);
        assert_eq!(choice.head, None);
        assert_eq!(choice.new_root, None);
    }

    #[test]
    fn an_old_or_repeated_below_root_checkpoint_does_not_stop_the_fallback() {
        let record = [entry(200)];
        let below_root = BelowRoot::new(&[], &record, Some(3), |height| Some(block(height)));
        let screened = screen(
            &[checkpoint(100, 12), checkpoint(109, 12)],
            &HashMap::new(),
            &below_root,
        );
        assert_eq!(screened.counted.len(), 2);
        assert!(!below_root_stops_fallback(
            &screened.counted,
            &record,
            &[],
            20,
            110,
            PARAMS
        ));
    }

    #[test]
    fn only_deep_rule3_screened_below_root_checkpoints_become_anchors() {
        let record = [entry(200)];
        let checkpoints = [checkpoint(100, 12), checkpoint(109, 12)];
        let anchors = below_root_anchors(&checkpoints, &record, &[], 20, 110, PARAMS);
        assert_eq!(anchors, vec![anchor(100, 12)]);
        assert!(
            below_root_anchors(
                &[checkpoint(109, 12)],
                &record,
                &[],
                20,
                110,
                Params {
                    root_depth: 2,
                    fallback_blocks: 20,
                }
            )
            .is_empty()
        );
        assert!(
            below_root_anchors(&[checkpoint(109, 21)], &record, &[], 20, 110, PARAMS).is_empty()
        );
    }

    #[test]
    fn a_pending_checkpoint_stops_the_fallback() {
        let checkpoints = [checkpoint(90, 11)];
        for (tip_height, fallback) in [(105, false), (110, true)] {
            let choice = choose(10, &split(), &checkpoints, tip_height, PARAMS);
            assert!(choice.fallback);
            assert_eq!(
                choice.fallback && !pending_stops_fallback(&[104], tip_height, PARAMS),
                fallback,
                "tip {tip_height}"
            );
        }
    }

    #[test]
    fn repeated_commitments_to_the_root_bank_never_stop_the_fallback() {
        for tip_height in 100..110 {
            let checkpoints: Vec<Checkpoint> = (100..=tip_height)
                .map(|height| checkpoint(height, 10))
                .collect();
            let choice = choose(10, &split(), &checkpoints, tip_height, PARAMS);
            assert_eq!(choice.head, None);
            assert_eq!(
                choice.fallback,
                tip_height >= 100 + PARAMS.fallback_blocks,
                "fallback at tip {tip_height}"
            );
        }
    }

    #[test]
    fn the_anchor_at_the_root_holds_the_fallback_from_its_first_height() {
        let banks = tree(&[(12, 0), (13, 12)]);
        let checkpoints = [
            checkpoint(100, 11),
            checkpoint(101, 12),
            checkpoint(105, 12),
        ];
        assert!(!choose(12, &banks, &checkpoints, 106, PARAMS).fallback);
        assert!(choose(12, &banks, &checkpoints, 107, PARAMS).fallback);
    }

    #[test]
    fn no_restart_while_the_root_is_the_newest_anchor() {
        let checkpoints = [checkpoint(100, 10), unknown(101), unknown(102)];
        let anchors = [anchor(100, 10)];
        assert_eq!(restart_at(&checkpoints, 105, &anchors, &[], 0), None);
    }

    #[test]
    fn more_unknown_checkpoints_past_the_anchor_ask_for_a_restart() {
        let checkpoints = [checkpoint(100, 5), unknown(101), unknown(102)];
        let anchors = [anchor(100, 5)];
        assert_eq!(
            restart_at(&checkpoints, 105, &anchors, &[], 0),
            Some(Restart {
                anchor: anchor(100, 5),
                trigger_height: 102,
            })
        );
    }

    #[test]
    fn a_restart_waits_for_k_blocks_on_the_unknown_checkpoints() {
        let checkpoints = [checkpoint(100, 5), unknown(101), unknown(102)];
        let anchors = [anchor(100, 5)];
        assert_eq!(restart_at(&checkpoints, 102, &anchors, &[], 0), None);
    }

    #[test]
    fn our_own_checkpoints_past_the_anchor_hold_off_a_restart() {
        let checkpoints = [checkpoint(100, 5), unknown(101), checkpoint(102, 12)];
        let anchors = [anchor(100, 5)];
        assert_eq!(restart_at(&checkpoints, 105, &anchors, &[], 0), None);
    }

    #[test]
    fn a_checkpoint_for_an_unknown_bank_never_stops_the_fallback_but_counts_for_a_restart() {
        let banks = tree(&[(96, 0)]);
        let saved = saved(&[anchor(100, 32)], &[], 0);
        let fake = unknown(203);
        let screened = screen_root(&[fake], &[], &saved);
        assert_eq!(screened.absent, vec![fake]);
        assert!(screened.pending.is_empty());
        let mut choice = choose(96, &banks, &screened.counted, 204, PARAMS);
        choice.fallback &= !pending_stops_fallback(&screened.pending, 204, PARAMS);
        assert!(choice.fallback);
        let after_k = 203 + PARAMS.root_depth;
        assert_eq!(
            restart(
                96,
                &banks,
                &screened.absent,
                after_k,
                &saved,
                &[],
                u64::MAX,
                PARAMS
            ),
            Some(Restart {
                anchor: anchor(100, 32),
                trigger_height: 203,
            })
        );
        let handled = Saved {
            handled_height: 203,
            ..saved
        };
        assert_eq!(
            restart(
                96,
                &banks,
                &screened.absent,
                after_k,
                &handled,
                &[],
                u64::MAX,
                PARAMS
            ),
            None
        );
    }

    #[test]
    fn a_stale_unknown_checkpoint_below_our_checkpoints_does_not_hide_a_newer_branch() {
        let stale = Checkpoint {
            height: 99,
            block_hash: block(99),
            bank_hash: [0xdd; 32],
        };
        let checkpoints = [
            checkpoint(98, 3),
            stale,
            checkpoint(100, 5),
            checkpoint(101, 7),
            unknown(103),
        ];
        let saved = Saved {
            base: Some(base(0, 0)),
            ..Saved::default()
        };
        assert_eq!(
            restart(
                10,
                &split(),
                &checkpoints,
                106,
                &saved,
                &[ancestor(3), ancestor(5), ancestor(7)],
                u64::MAX,
                PARAMS
            ),
            Some(Restart {
                anchor: anchor(101, 7),
                trigger_height: 103,
            })
        );
    }

    fn held(new_root: Option<Slot>) -> Choice {
        Choice {
            new_root,
            fallback: true,
            ..Choice::default()
        }
    }

    /// A hold whose node saw eCash tip `tip` after the restart.
    fn seen_hold(saved: &mut Saved, bank_hashes: Vec<BankHash>, tip: u64) {
        start_hold(saved, bank_hashes, tip);
        assert!(apply_hold(&mut held(None), saved, |_| false, tip));
    }

    #[test]
    fn a_hold_stops_the_fallback_and_the_root_until_its_bank_arrives() {
        let mut saved = Saved::default();
        seen_hold(&mut saved, vec![[0xee; 32]], 120);
        let mut choice = held(Some(12));
        assert!(!apply_hold(&mut choice, &mut saved, |_| false, 120));
        assert!(!choice.fallback);
        assert_eq!(choice.new_root, None);
        let mut choice = held(Some(12));
        assert!(apply_hold(
            &mut choice,
            &mut saved,
            |bank| *bank == [0xee; 32],
            120
        ));
        assert!(choice.fallback);
        assert_eq!(choice.new_root, Some(12));
        assert_eq!(saved.hold, None);
        assert_eq!(saved.hold_pause_until, 0);
    }

    #[test]
    fn a_hold_ends_at_the_next_ecash_block_and_pauses_one_block() {
        let mut saved = Saved::default();
        seen_hold(&mut saved, vec![[0xee; 32]], 120);
        let mut choice = held(Some(12));
        assert!(apply_hold(&mut choice, &mut saved, |_| false, 121));
        assert!(choice.fallback);
        assert_eq!(choice.new_root, Some(12));
        assert_eq!(saved.hold, None);
        start_hold(&mut saved, vec![[0xef; 32]], 121);
        assert_eq!(saved.hold, None, "the pause block starts no hold");
        start_hold(&mut saved, vec![[0xef; 32]], 122);
        assert_eq!(
            saved.hold,
            Some(Hold {
                tip_height: None,
                bank_hashes: vec![[0xef; 32]],
            })
        );
    }

    #[test]
    fn the_hold_starts_at_the_first_tip_after_the_restart() {
        let mut saved = Saved::default();
        start_hold(&mut saved, vec![[0xee; 32]], 120);
        let mut choice = held(Some(12));
        assert!(apply_hold(&mut choice, &mut saved, |_| false, 121));
        assert_eq!(
            choice.new_root, None,
            "a block during the start ends no hold"
        );
        assert!(!choice.fallback);
        assert_eq!(
            saved.hold,
            Some(Hold {
                tip_height: Some(121),
                bank_hashes: vec![[0xee; 32]],
            })
        );
        let mut choice = held(Some(12));
        assert!(!apply_hold(&mut choice, &mut saved, |_| false, 121));
        assert_eq!(choice.new_root, None);
        let mut choice = held(Some(12));
        assert!(apply_hold(&mut choice, &mut saved, |_| false, 122));
        assert_eq!(choice.new_root, Some(12));
        assert_eq!(saved.hold, None);
        assert_eq!(saved.hold_pause_until, 123);
    }

    #[test]
    fn a_restart_during_a_hold_adds_its_banks_and_keeps_the_first_tip() {
        let mut saved = Saved::default();
        seen_hold(&mut saved, vec![[0xee; 32]], 120);
        start_hold(&mut saved, vec![[0xee; 32], [0xef; 32]], 120);
        assert_eq!(
            saved.hold,
            Some(Hold {
                tip_height: Some(120),
                bank_hashes: vec![[0xee; 32], [0xef; 32]],
            })
        );
        let mut choice = held(None);
        assert!(apply_hold(&mut choice, &mut saved, |_| false, 121));
        assert_eq!(saved.hold, None);
    }

    /// Root 10. Blocks 11 and 12 have parent 10, and 13 has parent 11. eCash
    /// 99 commits 10, 100 commits 12, 101 commits 11, and 102 commits 13.
    fn rooted_own_checkpoint() -> (Vec<Checkpoint>, Saved) {
        let checkpoints = vec![
            checkpoint(99, 10),
            checkpoint(100, 12),
            checkpoint(101, 11),
            checkpoint(102, 13),
        ];
        let saved = saved(&[anchor(99, 10), anchor(100, 12)], &[], 0);
        (checkpoints, saved)
    }

    #[test]
    fn checkpoints_of_an_earlier_restart_do_not_pull_the_split_down() {
        let stale = |height: u64, byte: u8| Checkpoint {
            height,
            block_hash: block(height),
            bank_hash: [byte; 32],
        };
        let checkpoints = [
            checkpoint(170, 5),
            stale(176, 0xd1),
            stale(177, 0xd2),
            checkpoint(178, 10),
            stale(189, 0xd3),
            checkpoint(201, 12),
            checkpoint(204, 20),
            unknown(205),
        ];
        let saved = saved(
            &[
                anchor(170, 5),
                anchor(178, 10),
                anchor(201, 12),
                anchor(204, 20),
            ],
            &[],
            189,
        );
        assert_eq!(
            restart(
                20,
                &tree(&[(20, 0)]),
                &checkpoints,
                207,
                &saved,
                &[],
                u64::MAX,
                PARAMS
            ),
            Some(Restart {
                anchor: anchor(201, 12),
                trigger_height: 205,
            })
        );
    }

    #[test]
    fn a_bank_that_the_hold_waits_for_causes_no_second_restart() {
        let checkpoints = [checkpoint(100, 5), unknown(101), unknown(102)];
        let mut saved = saved(&[anchor(100, 5)], &[], 101);
        let at = |saved: &Saved| restart_at_saved(&checkpoints, 105, saved);
        assert_eq!(
            at(&saved),
            Some(Restart {
                anchor: anchor(100, 5),
                trigger_height: 102,
            })
        );
        start_hold(&mut saved, vec![[0xee; 32]], 104);
        assert_eq!(at(&saved), None);
        saved.hold = None;
        assert!(at(&saved).is_some(), "a hold that ended stops no restart");
    }

    fn restart_at_saved(
        checkpoints: &[Checkpoint],
        tip_height: u64,
        saved: &Saved,
    ) -> Option<Restart> {
        restart(
            10,
            &split(),
            checkpoints,
            tip_height,
            saved,
            &[],
            u64::MAX,
            PARAMS,
        )
    }

    #[test]
    fn a_restart_picks_an_anchor_below_the_root() {
        let (checkpoints, saved) = rooted_own_checkpoint();
        let banks = tree(&[(12, 0)]);
        assert_eq!(
            restart(12, &banks, &checkpoints, 104, &saved, &[], u64::MAX, PARAMS),
            Some(Restart {
                anchor: anchor(99, 10),
                trigger_height: 102,
            })
        );
    }

    #[test]
    fn a_restart_goes_to_the_base_when_each_anchor_is_at_or_above_the_root() {
        let (checkpoints, mut saved) = rooted_own_checkpoint();
        saved.anchors = vec![anchor(100, 12)];
        saved.base = Some(base(0, 0));
        assert_eq!(
            restart(
                12,
                &tree(&[(12, 0)]),
                &checkpoints,
                104,
                &saved,
                &[],
                u64::MAX,
                PARAMS
            ),
            Some(Restart {
                anchor: base_anchor(0),
                trigger_height: 102,
            })
        );
        saved.base = None;
        assert_eq!(
            restart(
                12,
                &tree(&[(12, 0)]),
                &checkpoints,
                104,
                &saved,
                &[],
                u64::MAX,
                PARAMS
            ),
            None
        );
    }

    #[test]
    fn a_rotated_block_record_does_not_turn_root_ancestors_into_theirs() {
        let turn = crate::BLOCK_RECORD_STRIDE * crate::BLOCK_RECORD_ENTRIES as u64;
        let first = recorded(5, 1, 200);
        let second = recorded(37, 2, 200);
        let mut record = vec![0; crate::BLOCK_RECORD_LEN];
        crate::record_block(&mut record, &first);
        crate::record_block(&mut record, &second);

        let mut saved = Saved::default();
        assert!(saved.merge_history(&[first, second], 1000));

        let rotated_first = recorded(turn + 5, 3, 200);
        let rotated_second = recorded(turn + 37, 4, 200);
        crate::record_block(&mut record, &rotated_first);
        crate::record_block(&mut record, &rotated_second);
        let current: Vec<_> = crate::recorded_blocks(&record).collect();
        assert!(
            !current
                .iter()
                .any(|block| block.bank_hash == first.bank_hash)
        );
        assert!(
            !current
                .iter()
                .any(|block| block.bank_hash == second.bank_hash)
        );
        assert!(saved.merge_history(&current, turn + 100));

        let checkpoints = [unknown(100), checkpoint(101, 1), checkpoint(102, 2)];
        let root = turn + 100;
        let banks = tree(&[(root, 0)]);
        saved.base = Some(base(0, 90));
        assert_eq!(
            restart(
                root,
                &banks,
                &checkpoints,
                110,
                &saved,
                &current,
                u64::MAX,
                PARAMS
            ),
            None
        );

        saved.history.clear();
        assert!(
            restart(
                root,
                &banks,
                &checkpoints,
                110,
                &saved,
                &current,
                u64::MAX,
                PARAMS
            )
            .is_some()
        );
    }

    #[test]
    fn saved_history_prunes_only_when_no_checkpoint_in_the_view_can_pass_rule_3() {
        let mut saved = Saved {
            history: vec![recorded(5, 1, 960), recorded(37, 2, 959)],
            ..Saved::default()
        };
        assert!(saved.retain_history(5000, 8));
        assert_eq!(saved.history, vec![recorded(5, 1, 960)]);
    }

    #[test]
    fn saved_history_replaces_a_fork_at_the_same_slot_only() {
        let first = recorded(32, 7, 95);
        let another_slot = recorded(64, 7, 96);
        let replacement = recorded(32, 9, 97);
        let mut saved = Saved::default();
        assert!(saved.merge_history(&[first, another_slot], 100));
        assert!(saved.merge_history(&[replacement], 100));
        assert_eq!(saved.history, vec![replacement, another_slot]);
        assert!(saved.drop_history_above(32));
        assert_eq!(saved.history, vec![replacement]);
        assert!(!saved.drop_history_above(32));
    }

    #[test]
    fn after_a_restart_the_hold_keeps_the_root_off_the_losing_branch_until_repair() {
        let (checkpoints, mut saved) = rooted_own_checkpoint();
        start_hold(&mut saved, vec![hash(11), hash(13)], 104);
        let replayed = tree(&[(10, 0), (12, 10)]);
        let mut choice = choose(10, &replayed, &checkpoints, 104, PARAMS);
        assert_eq!(choice.new_root, Some(12));
        assert!(apply_hold(&mut choice, &mut saved, |_| false, 105));
        assert_eq!(choice.new_root, None);

        let part = tree(&[(10, 0), (12, 10), (11, 10)]);
        let mut choice = choose(10, &part, &checkpoints, 105, PARAMS);
        let holds = |bank: &BankHash| part.iter().any(|fork| fork.hash == *bank);
        assert!(!apply_hold(&mut choice, &mut saved, holds, 105));
        assert_eq!(
            choice.new_root, None,
            "the hold waits for each of its banks"
        );

        let repaired = tree(&[(10, 0), (12, 10), (11, 10), (13, 11)]);
        let mut choice = choose(10, &repaired, &checkpoints, 105, PARAMS);
        let holds = |bank: &BankHash| repaired.iter().any(|fork| fork.hash == *bank);
        assert!(apply_hold(&mut choice, &mut saved, holds, 105));
        assert_eq!(choice.head, Some(13));
        assert_eq!(choice.new_root, Some(13));
    }

    #[test]
    fn handled_checkpoints_cause_no_second_restart() {
        let checkpoints = [checkpoint(100, 5), unknown(101), unknown(102)];
        let anchors = [anchor(100, 5)];
        assert_eq!(restart_at(&checkpoints, 105, &anchors, &[], 102), None);
    }

    #[test]
    fn a_reorged_anchor_falls_back_to_the_older_active_anchor() {
        let checkpoints = [checkpoint(100, 5), unknown(101), unknown(102), unknown(103)];
        let anchors = [anchor(100, 5), anchor(101, 10)];
        assert_eq!(
            restart_at(&checkpoints, 106, &anchors, &[], 0),
            Some(Restart {
                anchor: anchor(100, 5),
                trigger_height: 103,
            })
        );
    }

    #[test]
    fn a_checkpoint_that_lost_here_asks_for_no_restart() {
        let checkpoints = [checkpoint(100, 5), unknown(101), unknown(102)];
        let anchors = [anchor(100, 5)];
        let pruned = [beaten_by(unknown(101), 100), beaten_by(unknown(102), 100)];
        assert_eq!(restart_at(&checkpoints, 105, &anchors, &pruned, 0), None);
    }

    #[test]
    fn a_root_move_lists_the_checkpoints_that_it_prunes() {
        let checkpoints = [
            checkpoint(100, 15),
            checkpoint(101, 11),
            checkpoint(102, 12),
        ];
        let choice = choose(10, &split(), &checkpoints, 104, PARAMS);
        assert_eq!(choice.new_root, Some(12));
        assert_eq!(choice.new_pruned, vec![beaten_by(checkpoint(100, 15), 102)]);
    }

    #[test]
    fn a_root_move_keeps_checkpoints_above_the_new_root() {
        let checkpoints = [
            checkpoint(100, 11),
            checkpoint(101, 12),
            checkpoint(102, 13),
        ];
        let choice = choose(10, &split(), &checkpoints, 103, PARAMS);
        assert_eq!(choice.new_root, Some(12));
        assert!(choice.new_pruned.is_empty());
    }

    #[test]
    fn no_anchor_and_no_base_means_no_restart() {
        let checkpoints = [unknown(101), unknown(102)];
        assert_eq!(restart_at(&checkpoints, 105, &[], &[], 0), None);
    }

    fn base(slot: Slot, credited_height: u64) -> Base {
        Base {
            slot,
            credited_height,
        }
    }

    fn base_anchor(slot: Slot) -> Anchor {
        Anchor {
            slot,
            bank_hash: [0; 32],
            height: 0,
            block_hash: [0; 32],
        }
    }

    #[test]
    fn checkpoints_from_before_the_base_cause_no_restart() {
        let checkpoints = [unknown(98), unknown(99), unknown(101)];
        let saved = Saved {
            base: Some(base(0, 100)),
            ..Saved::default()
        };
        assert_eq!(
            restart(
                10,
                &split(),
                &checkpoints,
                105,
                &saved,
                &[],
                u64::MAX,
                PARAMS
            ),
            Some(Restart {
                anchor: Anchor {
                    height: 100,
                    ..base_anchor(0)
                },
                trigger_height: 101,
            })
        );
        let ours = [unknown(98), unknown(99), unknown(101), checkpoint(102, 12)];
        assert_eq!(
            restart(10, &split(), &ours, 105, &saved, &[], u64::MAX, PARAMS),
            None
        );
    }

    #[test]
    fn a_node_in_catch_up_waits_until_its_banks_credit_past_the_checkpoint() {
        let checkpoints = [unknown(101), unknown(102)];
        let saved = Saved {
            base: Some(base(0, 0)),
            ..Saved::default()
        };
        assert_eq!(
            restart(10, &split(), &checkpoints, 105, &saved, &[], 100, PARAMS),
            None
        );
        assert_eq!(
            restart(10, &split(), &checkpoints, 105, &saved, &[], 101, PARAMS)
                .map(|restart| restart.trigger_height),
            Some(101)
        );
        assert_eq!(
            restart(10, &split(), &checkpoints, 105, &saved, &[], 102, PARAMS)
                .map(|restart| restart.trigger_height),
            Some(102)
        );
    }

    #[test]
    fn a_node_without_a_saved_anchor_restarts_from_its_base() {
        let checkpoints = [unknown(101), unknown(102)];
        let saved = Saved {
            base: Some(base(0, 0)),
            ..Saved::default()
        };
        assert_eq!(
            restart(
                10,
                &split(),
                &checkpoints,
                105,
                &saved,
                &[],
                u64::MAX,
                PARAMS
            ),
            Some(Restart {
                anchor: base_anchor(0),
                trigger_height: 102,
            })
        );
        let late = Saved {
            base: Some(base(10, 0)),
            ..Saved::default()
        };
        assert_eq!(
            restart(
                10,
                &split(),
                &checkpoints,
                105,
                &late,
                &[],
                u64::MAX,
                PARAMS
            ),
            None
        );
    }

    fn ancestor(slot: Slot) -> RecordedBlock {
        RecordedBlock {
            slot,
            bank_hash: hash(slot),
            ..RecordedBlock::default()
        }
    }

    #[test]
    fn the_record_of_the_root_gives_the_anchor_after_a_snapshot_join() {
        let checkpoints = [
            checkpoint(98, 3),
            checkpoint(100, 5),
            unknown(101),
            unknown(102),
        ];
        let saved = Saved {
            base: Some(base(7, 0)),
            ..Saved::default()
        };
        assert_eq!(
            restart(
                10,
                &split(),
                &checkpoints,
                105,
                &saved,
                &[ancestor(3), ancestor(5)],
                u64::MAX,
                PARAMS
            ),
            Some(Restart {
                anchor: anchor(100, 5),
                trigger_height: 102,
            })
        );
        let one_unknown = [checkpoint(98, 3), checkpoint(100, 5), unknown(102)];
        assert_eq!(
            restart(
                10,
                &split(),
                &one_unknown,
                105,
                &saved,
                &[ancestor(3), ancestor(5)],
                u64::MAX,
                PARAMS
            ),
            Some(Restart {
                anchor: anchor(100, 5),
                trigger_height: 102,
            })
        );
    }

    #[test]
    fn the_newest_anchor_of_the_record_and_the_state_file_is_the_restart_point() {
        let checkpoints = [checkpoint(101, 5), checkpoint(102, 7), unknown(103)];
        let saved = Saved {
            base: Some(base(0, 0)),
            ..Saved::default()
        };
        assert_eq!(
            restart(
                10,
                &split(),
                &checkpoints,
                106,
                &saved,
                &[],
                u64::MAX,
                PARAMS
            ),
            Some(Restart {
                anchor: base_anchor(0),
                trigger_height: 103,
            })
        );
        assert_eq!(
            restart(
                10,
                &split(),
                &checkpoints[1..],
                106,
                &saved,
                &[ancestor(7)],
                u64::MAX,
                PARAMS
            ),
            Some(Restart {
                anchor: anchor(102, 7),
                trigger_height: 103,
            })
        );
        let older = Saved {
            anchors: vec![anchor(99, 2)],
            ..saved
        };
        let with_old_anchor = [
            checkpoint(99, 2),
            checkpoint(101, 5),
            checkpoint(102, 7),
            unknown(103),
        ];
        assert_eq!(
            restart(
                10,
                &split(),
                &with_old_anchor,
                106,
                &older,
                &[ancestor(5), ancestor(7)],
                u64::MAX,
                PARAMS
            )
            .map(|restart| restart.anchor),
            Some(anchor(102, 7))
        );
    }

    #[test]
    fn a_restart_without_an_active_anchor_goes_to_the_newest_saved_anchor() {
        let saved = Saved {
            anchors: vec![anchor(90, 4000), anchor(100, 5000)],
            base: Some(base(0, 0)),
            ..Saved::default()
        };
        let banks = tree(&[(9000, 0)]);
        let expected = Some(Restart {
            anchor: anchor(100, 5000),
            trigger_height: 4990,
        });
        assert_eq!(
            restart(9000, &banks, &[fake(4990)], 5000, &saved, &[], 4995, PARAMS),
            expected
        );
        let in_view = [checkpoint(100, 5000), fake(4990)];
        assert_eq!(
            restart(9000, &banks, &in_view, 5000, &saved, &[], 4995, PARAMS),
            expected
        );
    }

    #[test]
    fn an_ancestor_checkpoint_above_the_split_never_becomes_the_anchor() {
        let saved = Saved {
            anchors: vec![anchor(10, 50)],
            base: Some(base(0, 0)),
            ..Saved::default()
        };
        let banks = tree(&[(200, 0)]);
        let record = [
            RecordedBlock {
                credited_height: 18,
                ..ancestor(100)
            },
            RecordedBlock {
                credited_height: 20,
                ..ancestor(150)
            },
        ];
        let restart_with = |checkpoints: &[Checkpoint], tip_height, credited_tip| {
            restart(
                200,
                &banks,
                checkpoints,
                tip_height,
                &saved,
                &record,
                credited_tip,
                PARAMS,
            )
        };
        let mut checkpoints = vec![checkpoint(10, 50), fake(20), fake(21), fake(22)];
        let expected = Some(Restart {
            anchor: anchor(10, 50),
            trigger_height: 22,
        });
        assert_eq!(restart_with(&checkpoints, 28, 22), expected);
        let below_root = BelowRoot::new(&saved.anchors, &record, Some(6), |_| None);
        let late = checkpoint(25, 150);
        let screened = screen(&[late], &HashMap::new(), &below_root);
        assert_eq!(screened.counted, vec![late]);
        checkpoints.push(late);
        assert_eq!(restart_with(&checkpoints, 28, 22), expected);
        checkpoints.extend([fake(26), fake(27)]);
        assert_eq!(
            restart_with(&checkpoints, 30, 27),
            Some(Restart {
                anchor: anchor(10, 50),
                trigger_height: 27,
            })
        );
    }

    fn beaten_by(checkpoint: Checkpoint, winner: u64) -> Pruned {
        Pruned {
            checkpoint,
            winner: (winner, block(winner)),
        }
    }

    #[test]
    fn a_pruned_checkpoint_counts_again_when_a_reorg_drops_its_winner() {
        let checkpoints = [checkpoint(100, 5), unknown(101)];
        let anchors = [anchor(100, 5), anchor(102, 10)];
        let pruned = [beaten_by(unknown(101), 102)];
        assert_eq!(
            restart_at(&checkpoints, 105, &anchors, &pruned, 0),
            Some(Restart {
                anchor: anchor(100, 5),
                trigger_height: 101,
            })
        );
    }

    #[test]
    fn a_pruned_checkpoint_stays_out_while_its_winner_is_active() {
        let checkpoints = [checkpoint(100, 5), unknown(101), checkpoint(102, 10)];
        let anchors = [anchor(100, 5), anchor(102, 10)];
        let pruned = [beaten_by(unknown(101), 102)];
        assert_eq!(restart_at(&checkpoints, 105, &anchors, &pruned, 0), None);
    }

    #[test]
    fn retain_keeps_the_window_and_the_newest_anchor() {
        let mut anchors = vec![anchor(10, 50), anchor(5000, 70), anchor(9, 90)];
        retain_anchors(&mut anchors, 6000);
        assert_eq!(anchors, vec![anchor(5000, 70), anchor(9, 90)]);
    }

    #[test]
    fn the_state_file_keeps_anchors_and_the_restart() {
        let dir = std::env::temp_dir().join(format!("bmm-state-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(Saved::load(&dir).unwrap(), Saved::default());
        let saved = Saved {
            anchors: vec![anchor(100, 5), anchor(101, 12)],
            pruned: vec![beaten_by(checkpoint(102, 15), 103)],
            history: vec![recorded(32, 7, 95), recorded(64, 8, 96)],
            base: Some(base(3, 90)),
            handled_height: 102,
            restart_to: Some(5),
            hold: Some(Hold {
                tip_height: Some(110),
                bank_hashes: vec![[0xee; 32], [0xef; 32]],
            }),
            hold_pause_until: 98,
        };
        saved.store(&dir).unwrap();
        assert_eq!(Saved::load(&dir).unwrap(), saved);
        let unseen = Saved {
            hold: Some(Hold {
                tip_height: None,
                bank_hashes: vec![[0xee; 32]],
            }),
            ..saved
        };
        unseen.store(&dir).unwrap();
        assert_eq!(Saved::load(&dir).unwrap(), unseen);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_old_state_file_loads_with_empty_history() {
        let saved = Saved::parse(
            "anchor 5 0000000000000000000000000000000000000000000000000000000000000005 90 000000000000000000000000000000000000000000000000000000000000005a\nbase 3 80\nhandled 70\n",
        )
        .unwrap();
        let mut bank_hash = [0; 32];
        bank_hash[31] = 5;
        let mut block_hash = [0; 32];
        block_hash[31] = 90;
        assert_eq!(
            saved.anchors,
            vec![Anchor {
                slot: 5,
                bank_hash,
                height: 90,
                block_hash,
            }]
        );
        assert_eq!(saved.base, Some(base(3, 80)));
        assert_eq!(saved.handled_height, 70);
        assert!(saved.history.is_empty());
    }

    #[test]
    fn a_bad_state_file_is_an_error() {
        let dir = std::env::temp_dir().join(format!("bmm-bad-state-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(STATE_FILE), "anchor 1 2\n").unwrap();
        assert!(Saved::load(&dir).is_err());
        fs::write(
            dir.join(STATE_FILE),
            "history 32 00 90 000000000000000000000000000000000000000000000000000000000000005a 0000000000000000000000000000000000000000000000000000000000000000\n",
        )
        .unwrap();
        assert!(Saved::load(&dir).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn archive_names_give_their_slots() {
        assert_eq!(archive_slot("snapshot-2050003-DZwd.tar.zst"), Some(2050003));
        assert_eq!(
            archive_slot("incremental-snapshot-2050003-2074803-8Ea.tar.zst"),
            Some(2074803)
        );
        assert_eq!(archive_slot("genesis.tar.bz2"), None);
        assert_eq!(archive_slot("rocksdb"), None);
    }

    #[test]
    fn archives_above_the_slot_move_aside_and_older_ones_stay() {
        let dir = std::env::temp_dir().join(format!("bmm-archives-{}", std::process::id()));
        let aside = dir.join(SET_ASIDE_DIR);
        fs::create_dir_all(&dir).unwrap();
        for name in [
            "snapshot-100-a.tar.zst",
            "snapshot-200-b.tar.zst",
            "incremental-snapshot-100-150-c.tar.zst",
            "incremental-snapshot-100-180-d.tar.zst",
            "genesis.tar.bz2",
        ] {
            fs::write(dir.join(name), b"").unwrap();
        }
        assert_eq!(
            highest_full_archive_at_or_below(&dir, 170).unwrap(),
            Some(100)
        );
        assert_eq!(highest_full_archive_at_or_below(&dir, 99).unwrap(), None);
        let moved = set_aside_archives_above(&[&dir], 170, &aside).unwrap();
        assert_eq!(moved.len(), 2);
        assert!(dir.join("snapshot-100-a.tar.zst").exists());
        assert!(dir.join("incremental-snapshot-100-150-c.tar.zst").exists());
        assert!(aside.join("snapshot-200-b.tar.zst").exists());
        assert!(
            aside
                .join("incremental-snapshot-100-180-d.tar.zst")
                .exists()
        );
        assert!(dir.join("genesis.tar.bz2").exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
