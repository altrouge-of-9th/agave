//! sol-drivechain: BMM checkpoints select the fork and move the root. The
//! decision logic is in `sol_drivechain_bmm::fork_choice`. This module feeds it
//! the bank forks, the deposit credits of each bank, and the eCash view, and
//! it keeps the anchors on disk.

use {
    crate::consensus::{Tower, heaviest_subtree_fork_choice::HeaviestSubtreeForkChoice},
    sol_drivechain_bmm::{
        BLOCK_RECORD_LEN, BMM_BLOCKS_ID, BlockHash, Credits, RecordedBlock, checkpoints,
        fork_choice::{
            self, BankHash, Base, BelowRoot, Checkpoint, Choice, Deposits, ForkBank, Rejection,
            Restart, Saved, TipSlots,
        },
        history::RootHistory,
        pairs::{PAIR_WINDOW, pairs},
        recorded_blocks, view,
    },
    solana_account::ReadableAccount,
    solana_clock::Slot,
    solana_pubkey::Pubkey,
    solana_runtime::{bank::Bank, bank_forks::BankForks},
    std::{
        collections::{HashMap, HashSet},
        io,
        path::{Path, PathBuf},
        sync::{Arc, RwLock},
    },
};

/// The exit code of a validator that must start again from an older snapshot.
pub const RESTART_EXIT_CODE: i32 = 75;

pub(crate) struct BmmForkChoice {
    ledger: PathBuf,
    archives: Option<PathBuf>,
    saved: Saved,
    history: RootHistory,
    key: Option<(u64, u64, Slot, usize, Slot)>,
    banks: Vec<ForkBank>,
    next_root_history: Vec<RecordedBlock>,
    root_history_slot: Option<Slot>,
    checkpoints: Vec<Checkpoint>,
    /// Checkpoints whose bank this node does not hold. They count only for a
    /// restart, and the replay after it decides.
    absent: Vec<Checkpoint>,
    unmatched: Vec<u64>,
    tip_height: u64,
    choice: Choice,
    missing_archive_height: u64,
    credits: HashMap<(Slot, BankHash), Option<Credits>>,
    root_lag: Option<u64>,
    rejected: HashSet<(u64, BankHash)>,
    ancestors: Vec<RecordedBlock>,
    credited_tip: u64,
    tip_slots: TipSlots,
    highest: Slot,
}

impl BmmForkChoice {
    /// `None` when BMM does not control the forks. `start_root` is the root
    /// bank that this process loaded. The first start keeps it as the base.
    pub(crate) fn new(
        ledger: &Path,
        archives: Option<PathBuf>,
        start_root: &Bank,
        blockstore: &solana_ledger::blockstore::Blockstore,
    ) -> Option<Self> {
        if !fork_choice::enabled() {
            return None;
        }
        // The validator read this file at start, so an error here is new.
        let mut saved = Saved::load(ledger)
            .unwrap_or_else(|error| panic!("cannot read the BMM fork choice state: {error}"));
        let legacy_history = std::mem::take(&mut saved.history);
        let mut saved_changed = !legacy_history.is_empty();
        if saved.base.is_none() {
            let credited_height = start_root
                .get_account(&sol_drivechain_bmm::config())
                .and_then(|account| Credits::read(account.data()))
                .map_or(0, |credits| credits.credited_height);
            saved.base = Some(Base {
                slot: start_root.slot(),
                credited_height,
            });
            saved_changed = true;
        }
        let mut history = RootHistory::load(ledger)
            .unwrap_or_else(|error| panic!("cannot read the BMM root history: {error}"));
        history
            .truncate_above(start_root.slot())
            .unwrap_or_else(|error| panic!("cannot truncate the BMM root history: {error}"));
        history
            .merge_root(&legacy_history, start_root.slot())
            .unwrap_or_else(|error| panic!("cannot migrate the BMM root history: {error}"));
        let record: Vec<RecordedBlock> = start_root
            .get_account(&BMM_BLOCKS_ID)
            .map(|account| recorded_blocks(account.data()).collect())
            .unwrap_or_default();
        history
            .merge_root(&record, start_root.slot())
            .unwrap_or_else(|error| panic!("cannot merge the BMM root history: {error}"));
        if saved_changed {
            saved
                .store(ledger)
                .unwrap_or_else(|error| panic!("cannot write the BMM fork choice state: {error}"));
        }
        let final_root = fork_choice::final_from_history(
            &saved.anchors,
            (start_root.slot(), start_root.hash().to_bytes()),
            &history,
            |slot, bank_hash| {
                blockstore.is_root(slot)
                    && blockstore
                        .get_bank_hash(slot)
                        .is_some_and(|hash| &hash.to_bytes() == bank_hash)
            },
        )
        .unwrap_or_default();
        fork_choice::set_final_root(final_root);
        info!(
            "BMM fork choice is on with {:?} and {} anchors, final root {final_root}",
            fork_choice::params(),
            saved.anchors.len()
        );
        Some(Self {
            ledger: ledger.to_path_buf(),
            archives,
            saved,
            history,
            key: None,
            banks: Vec::new(),
            next_root_history: Vec::new(),
            root_history_slot: None,
            checkpoints: Vec::new(),
            absent: Vec::new(),
            unmatched: Vec::new(),
            tip_height: 0,
            choice: Choice::default(),
            missing_archive_height: 0,
            credits: HashMap::new(),
            root_lag: None,
            rejected: HashSet::new(),
            ancestors: Vec::new(),
            credited_tip: 0,
            tip_slots: TipSlots::default(),
            highest: 0,
        })
    }

    /// Computes the choice again when the eCash view, the pairs, or the
    /// frozen banks changed. `frozen_banks` holds the root and the frozen
    /// banks above it. An error means that the state file did not take the
    /// end of a hold.
    pub(crate) fn update(&mut self, root: Slot, frozen_banks: &[Arc<Bank>]) -> io::Result<()> {
        sol_drivechain_bmm::answers::answers().prune_noted_below(root);
        let highest = frozen_banks
            .iter()
            .map(|bank| bank.slot())
            .max()
            .unwrap_or(root);
        let key = (
            view().generation(),
            pairs().generation(),
            root,
            frozen_banks.len(),
            highest,
        );
        if self.key == Some(key) {
            return Ok(());
        }
        let root_changed = self.root_history_slot != Some(root);
        if root_changed {
            self.ancestors = frozen_banks
                .iter()
                .find(|bank| bank.slot() == root)
                .and_then(|bank| bank.get_account(&BMM_BLOCKS_ID))
                .map(|account| recorded_blocks(account.data()).collect())
                .unwrap_or_default();
            self.history.merge_root(&self.ancestors, root)?;
            self.root_history_slot = Some(root);
        }
        let Some((tip_height, checkpoints, unmatched)) = checkpoints() else {
            return Ok(());
        };
        self.tip_slots.note(tip_height, highest);
        self.highest = highest;
        let recent = tip_height.saturating_sub(fork_choice::params().fallback_blocks);
        for height in unmatched
            .iter()
            .filter(|height| **height >= recent && !self.unmatched.contains(height))
        {
            info!("BMM: the commitment at eCash height {height} has no published pair");
        }
        self.unmatched = unmatched;
        self.key = Some(key);
        self.banks = frozen_banks
            .iter()
            .map(|bank| ForkBank {
                slot: bank.slot(),
                hash: bank.hash().to_bytes(),
                parent: (bank.slot() != root).then(|| bank.parent_slot()),
            })
            .collect();
        let deposits = self.check_deposits(frozen_banks);
        self.credited_tip = deposits
            .values()
            .filter_map(|checked| match checked {
                Deposits::Credited {
                    credited_height, ..
                } => Some(*credited_height),
                _ => None,
            })
            .max()
            .unwrap_or_default();
        let root_lag = frozen_banks
            .iter()
            .find(|bank| bank.slot() == root)
            .and_then(|bank| self.credits.get(&(root, bank.hash().to_bytes())))
            .and_then(|credits| credits.map(|credits| credits.lag));
        self.root_lag = root_lag;
        if let Some(lag) = root_lag {
            let credit_floor = tip_height
                .saturating_sub(fork_choice::ANCHOR_WINDOW)
                .saturating_sub(lag);
            self.history.prune_before_credit(credit_floor)?;
        }
        let checkpoint_hashes: Vec<_> = checkpoints
            .iter()
            .map(|checkpoint| checkpoint.bank_hash)
            .collect();
        let root_history = self.history.records_for(&checkpoint_hashes);
        let below_root = BelowRoot::new_with_history(
            &self.saved.anchors,
            &root_history,
            root_lag,
            &self.history,
            |height| view().block_at(height).map(|block| block.hash),
        );
        let screened = fork_choice::screen(&checkpoints, &deposits, &below_root);
        for (checkpoint, rejection) in &screened.rejected {
            if self
                .rejected
                .insert((checkpoint.height, checkpoint.bank_hash))
            {
                let block = solana_hash::Hash::new_from_array(checkpoint.bank_hash);
                match rejection {
                    Rejection::TooFewCredits(credited) => info!(
                        "BMM: the checkpoint at eCash height {} fails rule 3: block {block} \
                         credited deposits only through eCash height {credited}",
                        checkpoint.height
                    ),
                    Rejection::Dropped => info!(
                        "BMM: the checkpoint at eCash height {} fails rule 3: block {block} \
                         credited deposits of an eCash block that the active chain dropped",
                        checkpoint.height
                    ),
                    Rejection::OutOfRecord => info!(
                        "BMM: the checkpoint at eCash height {} fails rule 3: block {block} \
                         is an anchor out of the block record, so this node cannot check its credits",
                        checkpoint.height
                    ),
                }
            }
        }
        self.rejected
            .retain(|(height, _)| height.saturating_add(PAIR_WINDOW) >= tip_height);
        self.absent = screened.absent;
        self.checkpoints = screened.counted;
        self.tip_height = tip_height;
        let mut choice = fork_choice::choose(
            root,
            &self.banks,
            &self.checkpoints,
            tip_height,
            fork_choice::params(),
        );
        let params = fork_choice::params();
        let below_root_anchors = fork_choice::below_root_anchors(
            &self.checkpoints,
            &root_history,
            &self.saved.anchors,
            root,
            tip_height,
            params,
        );
        let mut saved_changed = false;
        for anchor in &below_root_anchors {
            if !self.saved.anchors.contains(anchor) {
                self.saved.anchors.push(*anchor);
                saved_changed = true;
            }
        }
        if !below_root_anchors.is_empty() {
            fork_choice::retain_anchors(&mut self.saved.anchors, tip_height);
            if let Some(final_root) = below_root_anchors.iter().map(|anchor| anchor.slot).max() {
                fork_choice::set_final_root(fork_choice::final_root().max(final_root));
            }
        }
        choice.fallback &= !fork_choice::below_root_stops_fallback(
            &self.checkpoints,
            &root_history,
            &self.saved.anchors,
            root,
            tip_height,
            params,
        );
        choice.fallback &=
            !fork_choice::pending_stops_fallback(&screened.pending, tip_height, params);
        let banks = &self.banks;
        let holds = |bank_hash: &BankHash| {
            banks.iter().any(|bank| bank.hash == *bank_hash) || below_root.holds(bank_hash)
        };
        let hold_changed = apply_hold(
            &mut choice,
            &mut self.saved,
            &self.ledger,
            holds,
            tip_height,
        )?;
        if saved_changed && !hold_changed {
            self.saved.store(&self.ledger)?;
        }
        self.next_root_history = match choice.new_root.filter(|new_root| *new_root > root) {
            Some(new_root) => {
                let bank = frozen_banks
                    .iter()
                    .find(|bank| bank.slot() == new_root)
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("BMM root bank {new_root} is not frozen"),
                        )
                    })?;
                let account = bank.get_account(&BMM_BLOCKS_ID).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("BMM root bank {new_root} has no block record"),
                    )
                })?;
                if account.data().len() != BLOCK_RECORD_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("BMM root bank {new_root} has a block record of the wrong size"),
                    ));
                }
                recorded_blocks(account.data()).collect()
            }
            None => Vec::new(),
        };
        if choice.head != self.choice.head
            || choice.fallback != self.choice.fallback
            || choice.tied != self.choice.tied
        {
            info!(
                "BMM fork choice: head {:?} with {} checkpoints above root {root}, {} tied \
                 heads, eCash tip {tip_height}, fallback {}",
                choice.head, choice.count, choice.tied, choice.fallback
            );
        }
        self.choice = choice;
        Ok(())
    }

    /// The deposit credits of each frozen bank, checked against the active
    /// eCash chain. A frozen bank never changes, so its credits stay cached.
    fn check_deposits(&mut self, frozen_banks: &[Arc<Bank>]) -> HashMap<BankHash, Deposits> {
        let keys: HashSet<(Slot, BankHash)> = frozen_banks
            .iter()
            .map(|bank| (bank.slot(), bank.hash().to_bytes()))
            .collect();
        self.credits.retain(|key, _| keys.contains(key));
        let mut active: HashMap<u64, Option<BlockHash>> = HashMap::new();
        let mut deposits = HashMap::with_capacity(frozen_banks.len());
        for bank in frozen_banks {
            let key = (bank.slot(), bank.hash().to_bytes());
            let credits = *self.credits.entry(key).or_insert_with(|| {
                bank.get_account(&sol_drivechain_bmm::config())
                    .and_then(|account| Credits::read(account.data()))
            });
            let checked = fork_choice::check_deposits(credits, |height| {
                *active
                    .entry(height)
                    .or_insert_with(|| view().block_at(height).map(|block| block.hash))
            });
            deposits.insert(key.1, checked);
        }
        deposits
    }

    /// The highest slot that the stake votes can root. `None` when only BMM
    /// checkpoints move the root. In a fallback the root stays behind the
    /// banks that the bids of the last tips name, so a late checkpoint
    /// still counts.
    pub(crate) fn tower_root_cap(&self) -> Option<Slot> {
        self.choice
            .fallback
            .then(|| self.tip_slots.fallback_root_cap(self.highest))
    }

    /// The bank to build on and vote on: the heaviest bank under the BMM
    /// head. `None` when no checkpoint is above the root.
    pub(crate) fn heaviest(
        &self,
        fork_choice: &HeaviestSubtreeForkChoice,
        bank_forks: &RwLock<BankForks>,
    ) -> Option<Arc<Bank>> {
        let bank_forks = bank_forks.read().unwrap();
        let head = bank_forks.get(self.choice.head?)?;
        let slot = fork_choice.best_slot(&(head.slot(), head.hash()))?.0;
        bank_forks.get(slot)
    }

    /// The anchor that the root must move to. It writes the new anchors to
    /// disk first, so a restart still knows them.
    pub(crate) fn take_new_root(&mut self, root: Slot) -> io::Result<Option<Slot>> {
        let Some(new_root) = self.choice.new_root.filter(|new_root| *new_root > root) else {
            return Ok(None);
        };
        let mut saved = self.saved.clone();
        self.history.merge_root(&self.next_root_history, new_root)?;
        saved
            .anchors
            .extend(self.choice.new_anchors.iter().copied());
        fork_choice::retain_anchors(&mut saved.anchors, self.tip_height);
        saved.pruned.extend(self.choice.new_pruned.iter().copied());
        fork_choice::retain_pruned(&mut saved.pruned, self.tip_height);
        saved.store(&self.ledger)?;
        // Only a stored anchor is final. The caller moves the root next.
        fork_choice::set_final_root(new_root);
        self.saved = saved;
        self.choice.new_root = None;
        self.next_root_history.clear();
        Ok(Some(new_root))
    }

    /// A restart request when a branch that splits behind the root holds more
    /// checkpoints. It writes the request to disk. The request waits while no
    /// snapshot archive at or below the anchor exists.
    pub(crate) fn take_restart(&mut self, root: Slot) -> io::Result<Option<Restart>> {
        let candidates: Vec<Checkpoint> = self
            .checkpoints
            .iter()
            // A checkpoint that failed rule 3 stays out after a root move prunes its bank.
            .chain(self.absent.iter().filter(|checkpoint| {
                !self
                    .rejected
                    .contains(&(checkpoint.height, checkpoint.bank_hash))
            }))
            .copied()
            .collect();
        let restart = fork_choice::restart_with_history(
            root,
            &self.banks,
            &candidates,
            self.tip_height,
            &self.saved,
            &self.history,
            self.credited_tip,
            fork_choice::params(),
        );
        let Some(restart) = restart else {
            return Ok(None);
        };
        let archive = match &self.archives {
            Some(archives) => {
                fork_choice::highest_full_archive_at_or_below(archives, restart.anchor.slot)?
            }
            None => None,
        };
        // Slot 0 needs no archive: the start then replays from the genesis.
        if archive.is_none() && restart.anchor.slot > 0 {
            if restart.trigger_height > self.missing_archive_height {
                self.missing_archive_height = restart.trigger_height;
                error!(
                    "BMM checkpoints up to eCash height {} select a branch behind root {root}, \
                     but no snapshot archive is at or below anchor slot {}. The validator cannot \
                     roll back.",
                    restart.trigger_height, restart.anchor.slot
                );
            }
            return Ok(None);
        }
        let mut saved = self.saved.clone();
        saved.handled_height = restart.trigger_height;
        saved.restart_to = Some(restart.anchor.slot);
        let waited: Vec<BankHash> = self
            .absent
            .iter()
            .filter(|checkpoint| {
                checkpoint.height > restart.anchor.height.max(self.saved.handled_height)
            })
            .map(|checkpoint| checkpoint.bank_hash)
            .collect();
        fork_choice::start_hold(&mut saved, waited, self.tip_height);
        saved.store(&self.ledger)?;
        self.saved = saved;
        Ok(Some(restart))
    }
}

/// The kept answers move this many slots behind the lowest ledger slot
/// before the file shrinks.
const ANSWER_PRUNE_STEP: Slot = 100_000;

/// Drops the kept answers below `lowest_ledger_slot`, which no replay can
/// reach again.
pub(crate) fn prune_answers(lowest_ledger_slot: Slot) {
    let answers = sol_drivechain_bmm::answers::answers();
    if answers
        .lowest_slot()
        .is_some_and(|kept| kept.saturating_add(ANSWER_PRUNE_STEP) < lowest_ledger_slot)
        && let Err(error) = answers.prune_below(lowest_ledger_slot)
    {
        error!("cannot shrink the BMM answers file: {error}");
    }
}

/// Makes the tower fit the bank forks root `root` and the bank `heaviest`.
/// When the last vote is on the path of `heaviest`, only the tower root moves
/// up. Else the tower starts again from the lockouts that `heaviest` holds,
/// and the result is the old last vote: a vote at or below it would repeat an
/// older vote in gossip.
pub(crate) fn fit_tower(
    tower: &mut Tower,
    node: &Pubkey,
    vote_account: &Pubkey,
    root: Slot,
    heaviest: &Bank,
) -> Option<Slot> {
    let last = tower.last_voted_slot();
    let on_path =
        last.is_none_or(|last| last == heaviest.slot() || heaviest.ancestors.contains_key(&last));
    if on_path {
        if tower.root() < root {
            tower.set_bmm_root(root);
        }
        return None;
    }
    warn!(
        "BMM fork choice resets the tower: last vote {last:?}, tower root {}, root {root}, bank {}",
        tower.root(),
        heaviest.slot()
    );
    *tower = Tower::new(node, vote_account, root, heaviest);
    last
}

/// Applies the restart hold to `choice`, and writes `saved` when the hold
/// takes its first tip or ends. The change stays in memory when the write
/// fails, so the pause after an end still holds.
fn apply_hold(
    choice: &mut Choice,
    saved: &mut Saved,
    ledger: &Path,
    holds: impl Fn(&BankHash) -> bool,
    tip_height: u64,
) -> io::Result<bool> {
    if !fork_choice::apply_hold(choice, saved, holds, tip_height) {
        return Ok(false);
    }
    if saved.hold.is_some() {
        info!("BMM: the restart hold starts at eCash tip {tip_height}");
    } else {
        info!("BMM: the restart hold ends at eCash tip {tip_height}");
    }
    saved.store(ledger)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        sol_drivechain_bmm::fork_choice::{Anchor, Hold},
    };

    fn bmm_with(choice: Choice) -> BmmForkChoice {
        BmmForkChoice {
            tip_slots: TipSlots::default(),
            highest: 0,
            ledger: PathBuf::from("/nonexistent/bmm-ledger"),
            archives: None,
            saved: Saved::default(),
            history: RootHistory::default(),
            key: None,
            banks: Vec::new(),
            next_root_history: Vec::new(),
            root_history_slot: None,
            checkpoints: Vec::new(),
            absent: Vec::new(),
            unmatched: Vec::new(),
            tip_height: 100,
            choice,
            missing_archive_height: 0,
            credits: HashMap::new(),
            root_lag: None,
            rejected: HashSet::new(),
            ancestors: Vec::new(),
            credited_tip: 0,
        }
    }

    #[test]
    fn a_failed_store_moves_no_final_root() {
        let mut bmm = bmm_with(Choice {
            new_root: Some(777_777),
            new_anchors: vec![Anchor {
                slot: 777_777,
                bank_hash: [1; 32],
                height: 90,
                block_hash: [2; 32],
            }],
            ..Choice::default()
        });
        assert!(bmm.take_new_root(10).is_err());
        assert_ne!(fork_choice::final_root(), 777_777);
    }

    #[test]
    fn a_failed_store_keeps_the_end_of_a_hold() {
        let mut saved = Saved {
            hold: Some(Hold {
                tip_height: Some(50),
                bank_hashes: vec![[3; 32]],
            }),
            ..Saved::default()
        };
        let mut choice = Choice {
            fallback: true,
            ..Choice::default()
        };
        let ledger = PathBuf::from("/nonexistent/bmm-ledger");
        assert!(apply_hold(&mut choice, &mut saved, &ledger, |_| false, 51).is_err());
        assert_eq!(saved.hold, None);
        assert_eq!(saved.hold_pause_until, 52);
        assert!(choice.fallback);
    }
}
