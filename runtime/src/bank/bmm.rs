//! sol-drivechain: the settle and credit pre-checks.
//!
//! `settle_bmm(H, M, S)` pays the payee of the commitment in eCash block M at
//! height H. Each validator asks its own enforcer before the tx runs. The bank
//! adds if Solana block S is in its block record, which holds only blocks of
//! its own fork, and the credits of S from that record, checked against the
//! active eCash chain. The answer goes to the bridge in the `BmmAnswer`
//! account.
//!
//! `credit_deposits(H, M, first, count)` credits deposits of eCash block M at
//! height H. Block M must have D confirmations, with D from the bridge config
//! of the bank. The deposits go to the bridge in the `DepositAnswer` account.
//!
//! A question that the bridge refuses from the bank state alone gets a fixed
//! answer at once, so the tx runs, fails, and pays its fee. That is a tx
//! without a write lock on the bridge config, a settle below
//! `bmm_next_height`, and a credit at or below `credited_height`, both from
//! the config at the start of the bank.

use {
    super::Bank,
    bincode::Options,
    sol_drivechain_bmm::{
        BLOCK_RECORD_LEN, BLOCK_RECORD_STRIDE, BMM_ANSWER_ID, BMM_BLOCKS_ID, BMM_PAID_ID,
        BMM_PARAMS_ID, ChainParams, CreditQuestion, Credits, DEFAULT_CONFIRMATIONS,
        DEPOSIT_ANSWER_ID, Lookup, PaidQuestion, Question, RecordAnswer, RecordedBlock, Wait,
        answer_data, answers::answers, bmm_next_height, bundle_paid_question,
        credit_deposits_question, deposit_answer_data, deposit_confirmations, find_recorded,
        fork_choice, live_bundle_sealed_height, paid_answer_data, record_block,
        refused_deposit_answer_data, settle_bmm_question, view,
    },
    solana_account::{Account, AccountSharedData, ReadableAccount, WritableAccount},
    solana_hash::Hash,
    solana_packet::PACKET_DATA_SIZE,
    solana_pubkey::Pubkey,
    solana_runtime_transaction::transaction_with_meta::TransactionWithMeta,
    solana_svm::{
        account_loader::TransactionCheckResult,
        transaction_processing_result::{
            TransactionProcessingResult, TransactionProcessingResultExtensions,
        },
    },
    solana_svm_transaction::svm_message::SVMMessage,
    solana_transaction_error::TransactionError,
    solana_vote_interface::instruction::VoteInstruction,
};

/// Who runs the batch, which sets the depth and the wait of the check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BmmCheck {
    /// A leader. It needs N + 2 blocks on top, and it does not wait. It
    /// drops a "not ready" tx.
    Leader,
    /// A simulation. It asks the same as a leader, and it keeps no answer.
    Simulation,
    /// Replay of a block from another validator. It needs N blocks on top,
    /// and it waits for the local enforcer within `REPLAY_WAIT` per slot.
    Replay,
}

impl BmmCheck {
    pub(super) fn of(simulation: bool, leader_policy: bool) -> Self {
        if simulation {
            Self::Simulation
        } else if leader_policy || sol_drivechain_bmm::in_block_production() {
            Self::Leader
        } else {
            Self::Replay
        }
    }
}

/// A vote account with less than this part of the epoch stake pays its fee.
const MIN_VOTE_STAKE_PARTS: u64 = 1_000;

impl Bank {
    /// Writes the parent into the block record when it is the last block of
    /// its stride on this fork. No tx of this bank ran yet, so the bridge
    /// config holds the credits of the parent.
    pub(super) fn update_bmm_blocks(&self) {
        if self.parent_slot.checked_div(BLOCK_RECORD_STRIDE)
            == self.slot().checked_div(BLOCK_RECORD_STRIDE)
        {
            return;
        }
        let credits = self
            .get_account(&sol_drivechain_bmm::config())
            .and_then(|account| Credits::read(account.data()));
        let block = RecordedBlock {
            slot: self.parent_slot,
            bank_hash: self.parent_hash.to_bytes(),
            credited_height: credits.map_or(0, |credits| credits.credited_height),
            credited_block: credits.map_or([0; 32], |credits| credits.credited_block),
            part_block: credits.map_or([0; 32], |credits| credits.part_block),
        };
        self.update_sysvar_account(&BMM_BLOCKS_ID, |old| {
            let mut account = match old {
                Some(old) if old.data().len() == BLOCK_RECORD_LEN => old.clone(),
                _ => AccountSharedData::from(Account {
                    lamports: self.inherit_specially_retained_account_fields(old).0,
                    data: vec![0; BLOCK_RECORD_LEN],
                    owner: solana_sdk_ids::sysvar::id(),
                    ..Account::default()
                }),
            };
            record_block(account.data_as_mut_slice(), &block);
            account
        });
    }

    fn bmm_params(&self) -> Option<ChainParams> {
        self.get_account(&BMM_PARAMS_ID)
            .and_then(|account| ChainParams::read(account.data()))
    }

    /// N from the genesis.
    fn bmm_confirmations(&self) -> u64 {
        self.bmm_params()
            .map_or(DEFAULT_CONFIRMATIONS, |params| params.confirmations)
    }

    /// The bridge config at the start of this bank. A tx of the same block
    /// can move the cursors only up, so a check against this config gives the
    /// same result in every order that a leader or a replay runs the txs.
    fn bmm_start_config(&self) -> Option<Vec<u8>> {
        self.parent()
            .map_or_else(
                || self.get_account(&sol_drivechain_bmm::config()),
                |parent| parent.get_account(&sol_drivechain_bmm::config()),
            )
            .map(|account| account.data().to_vec())
    }

    fn bmm_recorded_block(&self, bank_hash: &[u8; 32]) -> Option<RecordedBlock> {
        self.get_account(&BMM_BLOCKS_ID)
            .and_then(|account| find_recorded(account.data(), bank_hash))
    }

    /// Answers the first top-level `settle_bmm`, `credit_deposits`, or
    /// `bundle_paid` of each tx, or fails the tx. A replay of a slot at or below the start root
    /// takes the answer of the first run, because an eCash reorg after that
    /// run can drop the block that the tx names.
    pub(super) fn check_bmm_settles(
        &self,
        sanitized_txs: &[impl TransactionWithMeta],
        check_results: Vec<TransactionCheckResult>,
        check: BmmCheck,
    ) -> Vec<TransactionCheckResult> {
        check_results
            .into_iter()
            .zip(sanitized_txs)
            .map(|(result, tx)| {
                let details = result?;
                let Some((program_id_index, question)) =
                    tx.program_instructions_iter()
                        .find_map(|(program_id, instruction)| {
                            BridgeQuestion::of(program_id, instruction.data)
                                .map(|question| (instruction.program_id_index, question))
                        })
                else {
                    return Ok(details);
                };
                let signature: Option<[u8; 64]> = tx.signature().as_ref().try_into().ok();
                let answer = match self.recorded_answer(signature.as_ref(), check) {
                    Some(answer) => Lookup::Ready(answer),
                    None => self.bridge_answer(tx, &question, signature.as_ref(), check),
                };
                let (key, data) = match answer {
                    Lookup::Ready(answer) => answer,
                    Lookup::NotYet | Lookup::Never => {
                        log::debug!("the BMM view has no answer for {question:?} as {check:?}");
                        return Err(TransactionError::ProgramExecutionTemporarilyRestricted {
                            account_index: program_id_index,
                        });
                    }
                };
                let account = AccountSharedData::from(Account {
                    data,
                    owner: solana_sdk_ids::sysvar::id(),
                    ..Account::default()
                });
                Ok(details.with_runtime_account(key, account))
            })
            .collect()
    }

    /// A simple vote pays no signature fee when its vote account holds stake
    /// in the epoch stakes and the authorized voter of that account signs
    /// it. Every other tx pays, so a free vote needs stake. The second value
    /// marks each tx without a fee for `drop_failed_free_votes`.
    pub(super) fn waive_staked_vote_fees(
        &self,
        sanitized_txs: &[impl TransactionWithMeta],
        check_results: Vec<TransactionCheckResult>,
    ) -> (Vec<TransactionCheckResult>, Vec<bool>) {
        check_results
            .into_iter()
            .zip(sanitized_txs)
            .map(|(result, tx)| match result {
                Ok(details) if self.is_staked_vote(tx) => {
                    (Ok(details.without_signature_fee()), true)
                }
                result => (result, false),
            })
            .unzip()
    }

    /// True for a simple vote that pays no signature fee: one vote state
    /// update, whose vote account holds at least 1/`MIN_VOTE_STAKE_PARTS` of
    /// the epoch stake and whose authorized voter signs it.
    pub fn is_staked_vote(&self, tx: &impl TransactionWithMeta) -> bool {
        tx.is_simple_vote_transaction()
            && is_vote_state_update(tx)
            && self.is_staked_vote_message(tx)
    }

    /// The same rule for a message alone, as a fee estimate sees it.
    pub(super) fn is_staked_simple_vote_message(&self, message: &impl SVMMessage) -> bool {
        let signatures = vec![
            solana_signature::Signature::default();
            usize::try_from(message.num_transaction_signatures())
                .unwrap_or(usize::MAX)
        ];
        let simple =
            solana_transaction::simple_vote_transaction_checker::is_simple_vote_transaction_impl(
                &signatures,
                message.version() == solana_transaction::versioned::TransactionVersion::LEGACY,
                message
                    .program_instructions_iter()
                    .map(|(program_id, _)| program_id),
            );
        simple && is_vote_state_update(message) && self.is_staked_vote_message(message)
    }

    fn is_staked_vote_message(&self, tx: &impl SVMMessage) -> bool {
        let Some((_, instruction)) = tx.program_instructions_iter().next() else {
            return false;
        };
        let account_keys = tx.account_keys();
        let Some(vote_key) = instruction
            .accounts
            .first()
            .and_then(|index| account_keys.get(usize::from(*index)))
        else {
            return false;
        };
        let Some((stake, vote_account)) = self.get_current_epoch_vote_accounts().get(vote_key)
        else {
            return false;
        };
        if stake.saturating_mul(MIN_VOTE_STAKE_PARTS) < self.get_current_epoch_total_stake() {
            return false;
        }
        let Some(voter) = vote_account
            .vote_state_view()
            .get_authorized_voter(self.epoch())
        else {
            return false;
        };
        account_keys
            .iter()
            .position(|key| key == voter)
            .is_some_and(|index| tx.is_signer(index))
    }

    fn recorded_answer(
        &self,
        signature: Option<&[u8; 64]>,
        check: BmmCheck,
    ) -> Option<(Pubkey, Vec<u8>)> {
        if check != BmmCheck::Replay {
            return None;
        }
        let answer = answers().recorded(self.slot(), &self.parent_hash.to_bytes(), signature?)?;
        log::debug!(
            "the replay of slot {} takes the answer of its first run",
            self.slot()
        );
        Some(answer)
    }

    /// The answer from the bank state, or else from the view. A view answer
    /// waits in `answers` for the freeze of this bank.
    fn bridge_answer(
        &self,
        tx: &impl TransactionWithMeta,
        question: &BridgeQuestion,
        signature: Option<&[u8; 64]>,
        check: BmmCheck,
    ) -> Lookup<(Pubkey, Vec<u8>)> {
        let config_index = tx
            .account_keys()
            .iter()
            .position(|key| key == &sol_drivechain_bmm::config());
        let config = config_index
            .filter(|index| tx.is_writable(*index))
            .and_then(|_| self.bmm_start_config());
        let wait = match check {
            BmmCheck::Leader | BmmCheck::Simulation => Wait::No,
            BmmCheck::Replay => Wait::Replay {
                slot: self.slot(),
                leader: self.leader_id().to_bytes(),
                epoch: self.epoch(),
            },
        };
        let answer = match (question, config) {
            (BridgeQuestion::Settle(question), None) => refused_settle(question),
            (BridgeQuestion::Credit(question), None) => refused_credit(question),
            (BridgeQuestion::Settle(question), Some(config)) => {
                self.settle_answer(question, &config, check, wait)
            }
            (BridgeQuestion::Credit(question), Some(config)) => {
                self.credit_answer(question, &config, check, wait)
            }
            (BridgeQuestion::Paid(question), None) => unpaid(question),
            (BridgeQuestion::Paid(question), Some(config)) => {
                self.paid_answer(question, &config, check, wait)
            }
        };
        let Lookup::Ready(Answer { key, data, kept }) = answer else {
            return answer.map(|answer| (answer.key, answer.data));
        };
        if kept
            && check != BmmCheck::Simulation
            && let Some(signature) = signature
        {
            answers().note(
                self.slot(),
                &self.parent_hash.to_bytes(),
                signature,
                &tx.recent_blockhash().to_bytes(),
                &key,
                &data,
            );
        }
        Lookup::Ready((key, data))
    }

    /// Status 1 when block M at H, with K blocks on top for a replay and two
    /// more for a leader, holds a Succeeded event for the M6ID.
    /// A question for a height at or below the seal of the live bundle, or
    /// without a live bundle, gets status 0 at once and asks the view nothing.
    fn paid_answer(
        &self,
        question: &PaidQuestion,
        config: &[u8],
        check: BmmCheck,
        wait: Wait,
    ) -> Lookup<Answer> {
        let Some(sealed_height) = live_bundle_sealed_height(config) else {
            return unpaid(question);
        };
        if question.height <= sealed_height {
            return unpaid(question);
        }
        let root_depth = self
            .bmm_params()
            .map_or(fork_choice::params().root_depth, |params| params.root_depth);
        let depth = match check {
            BmmCheck::Leader | BmmCheck::Simulation => root_depth.saturating_add(2),
            BmmCheck::Replay => root_depth,
        };
        view()
            .deep_block(
                question.height,
                &question.block_hash,
                depth,
                sealed_height.saturating_add(1),
                wait,
            )
            .map(|block| Answer {
                key: BMM_PAID_ID,
                data: paid_answer_data(question, block.paid.contains(&question.m6id)).to_vec(),
                kept: true,
            })
    }

    fn settle_answer(
        &self,
        question: &Question,
        config: &[u8],
        check: BmmCheck,
        wait: Wait,
    ) -> Lookup<Answer> {
        let Some(next_height) = bmm_next_height(config) else {
            return refused_settle(question);
        };
        if question.height < next_height {
            return refused_settle(question);
        }
        let depth = match check {
            BmmCheck::Leader | BmmCheck::Simulation => self.bmm_confirmations().saturating_add(2),
            BmmCheck::Replay => self.bmm_confirmations(),
        };
        let height = question.height;
        let commitment = match view().answer(height, &question.block_hash, depth, height, wait) {
            Lookup::Ready(commitment) => commitment,
            Lookup::NotYet => return Lookup::NotYet,
            Lookup::Never => return Lookup::Never,
        };
        let record = match self.bmm_recorded_block(&question.solana_block) {
            Some(block) => match self.bmm_record_answer(&block, config, height, wait) {
                Lookup::Ready(record) => Some(record),
                Lookup::NotYet => return Lookup::NotYet,
                Lookup::Never => return Lookup::Never,
            },
            None => None,
        };
        Lookup::Ready(Answer {
            key: BMM_ANSWER_ID,
            data: answer_data(question, commitment, record).to_vec(),
            kept: true,
        })
    }

    /// Rule 3 for a settle at eCash height `height` of the recorded block
    /// `block`, with the same check as the fork choice.
    fn bmm_record_answer(
        &self,
        block: &RecordedBlock,
        config: &[u8],
        height: u64,
        wait: Wait,
    ) -> Lookup<RecordAnswer> {
        let Some(lag) = Credits::read(config).map(|credits| credits.lag) else {
            return Lookup::Never;
        };
        let floor = height.saturating_sub(lag);
        let mut blocked = None;
        let answer = fork_choice::record_answer(block, lag, height, |at| {
            match view().hash_at(at, floor, wait) {
                Lookup::Ready(hash) => Some(hash),
                other => {
                    blocked.get_or_insert(other.map(|_| ()));
                    None
                }
            }
        });
        match (answer, blocked) {
            (Some(answer), _) => Lookup::Ready(answer),
            (None, Some(Lookup::Never)) => Lookup::Never,
            (None, _) => Lookup::NotYet,
        }
    }

    /// A block with D confirmations has D - 1 blocks on top of it.
    fn credit_answer(
        &self,
        question: &CreditQuestion,
        config: &[u8],
        check: BmmCheck,
        wait: Wait,
    ) -> Lookup<Answer> {
        let (Some(credits), Some(confirmations), Some(params)) = (
            Credits::read(config),
            deposit_confirmations(config),
            self.bmm_params(),
        ) else {
            return refused_credit(question);
        };
        if question.height <= credits.credited_height {
            return refused_credit(question);
        }
        let on_top = confirmations.saturating_sub(1);
        let depth = match check {
            BmmCheck::Leader | BmmCheck::Simulation => on_top.saturating_add(2),
            BmmCheck::Replay => on_top,
        };
        let height = question.height;
        view()
            .deep_block(height, &question.block_hash, depth, height, wait)
            .map(|block| Answer {
                key: DEPOSIT_ANSWER_ID,
                data: deposit_answer_data(question, &block, params.sidechain_slot),
                kept: true,
            })
    }

    /// Writes the answers of the committed txs of this bank to the answers
    /// file. A failed write stops the validator, because a later replay
    /// needs the answer.
    pub(super) fn keep_bmm_answers(&self) {
        let slot = self.slot();
        let status_cache = self.status_cache.read().unwrap();
        let kept = answers().freeze(
            slot,
            &self.parent_hash.to_bytes(),
            |signature, blockhash| {
                status_cache
                    .get_status(
                        solana_signature::Signature::from(*signature),
                        &Hash::new_from_array(*blockhash),
                        &self.ancestors,
                    )
                    .is_some_and(|(status_slot, _)| status_slot == slot)
            },
        );
        if let Err(error) = kept {
            panic!("cannot keep the BMM answers of slot {slot}: {error}");
        }
    }
}

/// A vote without a fee lands only when it succeeds. A failed one does not
/// land: a leader drops it, and a replay marks its block dead.
pub(super) fn drop_failed_free_votes(
    processing_results: &mut [TransactionProcessingResult],
    waived: &[bool],
) {
    for (result, waived) in processing_results.iter_mut().zip(waived) {
        if *waived && let Err(error) = result.flattened_result() {
            *result = Err(error);
        }
    }
}

/// True when the first instruction is one TowerSync or UpdateVoteState, in
/// any of their forms.
fn is_vote_state_update(message: &impl SVMMessage) -> bool {
    message
        .program_instructions_iter()
        .next()
        .is_some_and(|(_, instruction)| {
            bincode::options()
                .with_limit(PACKET_DATA_SIZE as u64)
                .with_fixint_encoding()
                .allow_trailing_bytes()
                .deserialize_from::<_, VoteInstruction>(instruction.data)
                .is_ok_and(|instruction| instruction.is_single_vote_state_update())
        })
}

struct Answer {
    key: Pubkey,
    data: Vec<u8>,
    /// False for an answer from the bank state alone, which every replay
    /// gives again.
    kept: bool,
}

fn refused_settle(question: &Question) -> Lookup<Answer> {
    Lookup::Ready(Answer {
        key: BMM_ANSWER_ID,
        data: answer_data(question, None, None).to_vec(),
        kept: false,
    })
}

fn refused_credit(question: &CreditQuestion) -> Lookup<Answer> {
    Lookup::Ready(Answer {
        key: DEPOSIT_ANSWER_ID,
        data: refused_deposit_answer_data(question),
        kept: false,
    })
}

fn unpaid(question: &PaidQuestion) -> Lookup<Answer> {
    Lookup::Ready(Answer {
        key: BMM_PAID_ID,
        data: paid_answer_data(question, false).to_vec(),
        kept: false,
    })
}

#[derive(Clone, Copy, Debug)]
enum BridgeQuestion {
    Settle(Question),
    Credit(CreditQuestion),
    Paid(PaidQuestion),
}

impl BridgeQuestion {
    fn of(program_id: &Pubkey, data: &[u8]) -> Option<Self> {
        settle_bmm_question(program_id, data)
            .map(Self::Settle)
            .or_else(|| credit_deposits_question(program_id, data).map(Self::Credit))
            .or_else(|| bundle_paid_question(program_id, data).map(Self::Paid))
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            bank::SlotLeader,
            genesis_utils::{
                ValidatorVoteKeypairs, create_genesis_config,
                create_genesis_config_with_vote_accounts,
            },
        },
        solana_clock::Slot,
        solana_instruction::{AccountMeta, Instruction},
        solana_keypair::Keypair,
        solana_runtime_transaction::runtime_transaction::RuntimeTransaction,
        solana_signer::Signer,
        solana_svm::account_loader::CheckedTransactionDetails,
        solana_transaction::{Transaction, sanitized::SanitizedTransaction},
        solana_vote_program::{
            vote_instruction,
            vote_state::{TowerSync, Vote, VoteStateUpdate},
        },
    };

    fn config_data(next_height: u64, credited_height: u64, index: u64) -> Vec<u8> {
        let mut data = vec![0u8; 243];
        data[..8].copy_from_slice(&sol_drivechain_bmm::CONFIG_DISCRIMINATOR);
        // A live bundle of record 0, sealed at eCash height 140.
        data[211..219].copy_from_slice(&1u64.to_le_bytes());
        data[219..227].copy_from_slice(&140u64.to_le_bytes());
        data[64..72].copy_from_slice(&next_height.to_le_bytes());
        data[80..88].copy_from_slice(&6u64.to_le_bytes());
        data[88..96].copy_from_slice(&100u64.to_le_bytes());
        data[96..104].copy_from_slice(&credited_height.to_le_bytes());
        data[136..144].copy_from_slice(&index.to_le_bytes());
        data
    }

    /// The shared view holds eCash heights 1 to 200.
    fn fill_view() {
        static FILLED: std::sync::Once = std::sync::Once::new();
        FILLED.call_once(|| {
            let blocks: Vec<_> = (1..=200u64)
                .map(|height| {
                    (
                        height,
                        sol_drivechain_bmm::Block {
                            hash: [height as u8; 32],
                            prev_hash: [height.wrapping_sub(1) as u8; 32],
                            commitment: None,
                            deposits: std::sync::Arc::from([]),
                            paid: if height == 150 {
                                std::sync::Arc::from([[0xaa; 32]])
                            } else {
                                std::sync::Arc::from([])
                            },
                        },
                    )
                })
                .collect();
            sol_drivechain_bmm::view().replace_from(&blocks);
        });
    }

    fn bank_with_config(next_height: u64, credited_height: u64, index: u64) -> Bank {
        let genesis = create_genesis_config(1_000_000_000);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        store_bridge(&bank, next_height, credited_height, index);
        bank
    }

    fn store_bridge(bank: &Bank, next_height: u64, credited_height: u64, index: u64) {
        fill_view();
        bank.store_account(
            &sol_drivechain_bmm::config(),
            &AccountSharedData::from(Account {
                lamports: 1_000_000,
                data: config_data(next_height, credited_height, index),
                owner: sol_drivechain_bmm::BRIDGE_PROGRAM_ID,
                ..Account::default()
            }),
        );
        let params = ChainParams {
            sidechain_slot: 8,
            confirmations: 6,
            root_depth: 2,
            fallback_blocks: 6,
        };
        bank.store_account(
            &BMM_PARAMS_ID,
            &AccountSharedData::from(Account {
                lamports: 1_000_000,
                data: params.to_data().to_vec(),
                owner: solana_sdk_ids::sysvar::id(),
                ..Account::default()
            }),
        );
    }

    fn settle(height: u64) -> Vec<u8> {
        let mut data = sol_drivechain_bmm::SETTLE_BMM_DISCRIMINATOR.to_vec();
        data.extend_from_slice(&height.to_le_bytes());
        data.extend_from_slice(&[7; 32]);
        data.extend_from_slice(&[3; 32]);
        data
    }

    fn credit(height: u64, first: u32) -> Vec<u8> {
        let mut data = sol_drivechain_bmm::CREDIT_DEPOSITS_DISCRIMINATOR.to_vec();
        data.extend_from_slice(&height.to_le_bytes());
        data.extend_from_slice(&[7; 32]);
        data.extend_from_slice(&first.to_le_bytes());
        data.push(1);
        data
    }

    fn tx(data: Vec<u8>, config_writable: bool) -> RuntimeTransaction<SanitizedTransaction> {
        let payer = Keypair::new();
        let config = if config_writable {
            AccountMeta::new(sol_drivechain_bmm::config(), false)
        } else {
            AccountMeta::new_readonly(sol_drivechain_bmm::config(), false)
        };
        let instruction =
            Instruction::new_with_bytes(sol_drivechain_bmm::BRIDGE_PROGRAM_ID, &data, vec![config]);
        let transaction = Transaction::new_signed_with_payer(
            &[instruction],
            Some(&payer.pubkey()),
            &[&payer],
            Hash::default(),
        );
        RuntimeTransaction::from_transaction_for_tests(transaction)
    }

    fn check(
        bank: &Bank,
        tx: RuntimeTransaction<SanitizedTransaction>,
        check: BmmCheck,
    ) -> TransactionCheckResult {
        bank.check_bmm_settles(&[tx], vec![Ok(CheckedTransactionDetails::default())], check)
            .pop()
            .unwrap()
    }

    fn not_ready(result: &TransactionCheckResult) -> bool {
        matches!(
            result,
            Err(TransactionError::ProgramExecutionTemporarilyRestricted { .. })
        )
    }

    #[test]
    fn a_settle_below_the_cursor_runs_at_once_and_fails_in_the_bridge() {
        let bank = bank_with_config(100, 0, 0);
        assert!(check(&bank, tx(settle(50), true), BmmCheck::Replay).is_ok());
        assert!(check(&bank, tx(settle(50), true), BmmCheck::Leader).is_ok());
    }

    #[test]
    fn a_question_without_a_write_lock_on_the_config_runs_at_once() {
        let bank = bank_with_config(100, 0, 0);
        assert!(check(&bank, tx(settle(200), false), BmmCheck::Replay).is_ok());
        assert!(check(&bank, tx(credit(1, 0), false), BmmCheck::Replay).is_ok());
    }

    #[test]
    fn a_credit_at_or_below_the_credited_height_runs_at_once() {
        let bank = bank_with_config(100, 40, 2);
        assert!(check(&bank, tx(credit(40, 2), true), BmmCheck::Replay).is_ok());
        assert!(check(&bank, tx(credit(39, 0), true), BmmCheck::Replay).is_ok());
    }

    fn credit_of_view(height: u64) -> Vec<u8> {
        let mut data = sol_drivechain_bmm::CREDIT_DEPOSITS_DISCRIMINATOR.to_vec();
        data.extend_from_slice(&height.to_le_bytes());
        data.extend_from_slice(&[height as u8; 32]);
        data.extend_from_slice(&0u32.to_le_bytes());
        data.push(1);
        data
    }

    fn answer_of(result: TransactionCheckResult) -> Vec<u8> {
        result
            .unwrap()
            .runtime_account()
            .map(|(_, account)| account.data().to_vec())
            .unwrap()
    }

    /// Two credits in one batch: the second sees the config before the
    /// first, as a leader does, or after it, as a replay one tx at a time
    /// does. Both give the same answer.
    #[test]
    fn a_credit_gets_the_same_answer_before_and_after_an_earlier_credit_of_its_block() {
        let genesis = create_genesis_config(1_000_000_000);
        let (start, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis.genesis_config);
        store_bridge(&start, 100, 40, 0);
        let child = |slot| {
            Bank::new_from_parent_with_bank_forks(
                bank_forks.as_ref(),
                start.clone(),
                SlotLeader::default(),
                slot,
            )
        };
        let before = child(1);
        let after = child(2);
        store_bridge(&after, 100, 41, 0);
        for check_as in [BmmCheck::Leader, BmmCheck::Replay] {
            for height in [41, 42] {
                let first = answer_of(check(&before, tx(credit_of_view(height), true), check_as));
                let second = answer_of(check(&after, tx(credit_of_view(height), true), check_as));
                assert_eq!(first, second);
            }
        }
    }

    fn bundle_paid(height: u64, block_hash: [u8; 32], m6id: [u8; 32]) -> Vec<u8> {
        let mut data = sol_drivechain_bmm::BUNDLE_PAID_DISCRIMINATOR.to_vec();
        data.extend_from_slice(&9u64.to_le_bytes());
        data.extend_from_slice(&height.to_le_bytes());
        data.extend_from_slice(&block_hash);
        data.extend_from_slice(&m6id);
        data
    }

    #[test]
    fn a_bundle_paid_learns_whether_its_block_paid_the_m6id() {
        let bank = bank_with_config(100, 40, 2);
        let paid_of = |data: Vec<u8>, config_writable: bool| {
            let result = check(&bank, tx(data, config_writable), BmmCheck::Leader).unwrap();
            let (key, account) = result.runtime_account().unwrap();
            assert_eq!(*key, BMM_PAID_ID);
            account.data().to_vec()
        };
        let paid = paid_of(bundle_paid(150, [150; 32], [0xaa; 32]), true);
        assert_eq!(paid[72], 1);
        assert_eq!(paid[73..81], 150u64.to_le_bytes());
        let other = paid_of(bundle_paid(150, [150; 32], [0xbb; 32]), true);
        assert_eq!(other[72..], [0; 9]);
        let unlocked = paid_of(bundle_paid(150, [150; 32], [0xaa; 32]), false);
        assert_eq!(unlocked[72..], [0; 9]);
        assert!(
            check(
                &bank,
                tx(bundle_paid(150, [7; 32], [0xaa; 32]), true),
                BmmCheck::Leader
            )
            .is_err()
        );
        assert!(not_ready(&check(
            &bank,
            tx(bundle_paid(199, [199; 32], [0xaa; 32]), true),
            BmmCheck::Simulation
        )));
        let wanted = sol_drivechain_bmm::view().wanted_low();
        for height in [0, 140] {
            let early = paid_of(bundle_paid(height, [height as u8; 32], [0xaa; 32]), true);
            assert_eq!(early[72..], [0; 9]);
        }
        assert_eq!(sol_drivechain_bmm::view().wanted_low(), wanted);
        let mut no_bundle = config_data(100, 40, 2);
        no_bundle[211..219].copy_from_slice(&0u64.to_le_bytes());
        let sealed = sol_drivechain_bmm::live_bundle_sealed_height;
        assert_eq!(sealed(&no_bundle), None);
        assert_eq!(sealed(&config_data(100, 40, 2)), Some(140));
    }

    fn settle_of_view(height: u64) -> Vec<u8> {
        let mut data = sol_drivechain_bmm::SETTLE_BMM_DISCRIMINATOR.to_vec();
        data.extend_from_slice(&height.to_le_bytes());
        data.extend_from_slice(&[height as u8; 32]);
        data.extend_from_slice(&[3; 32]);
        data
    }

    /// The view tip is 200, N is 6, and D is 6.
    #[test]
    fn a_leader_needs_two_more_blocks_on_top_than_a_replay() {
        let bank = bank_with_config(100, 40, 2);
        let ready = |data: Vec<u8>, check_as| check(&bank, tx(data, true), check_as).is_ok();
        assert!(ready(settle_of_view(194), BmmCheck::Replay));
        assert!(ready(settle_of_view(192), BmmCheck::Leader));
        assert!(!ready(settle_of_view(193), BmmCheck::Leader));
        assert!(ready(credit_of_view(195), BmmCheck::Replay));
        assert!(ready(credit_of_view(193), BmmCheck::Leader));
        assert!(!ready(credit_of_view(194), BmmCheck::Leader));
        assert!(not_ready(&check(
            &bank,
            tx(settle(1_000_000), true),
            BmmCheck::Leader
        )));
    }

    fn vote_fee(bank: &Bank, tx: Transaction) -> u64 {
        let details = CheckedTransactionDetails::new(
            None,
            solana_program_runtime::execution_budget::SVMTransactionExecutionAndFeeBudgetLimits {
                fee_details: solana_fee_structure::FeeDetails::new(5_000, 7),
                ..Default::default()
            },
        );
        let tx = RuntimeTransaction::from_transaction_for_tests(tx);
        let fee = bank
            .waive_staked_vote_fees(&[tx], vec![Ok(details)])
            .0
            .pop()
            .unwrap()
            .unwrap()
            .fee_details();
        assert_eq!(fee.prioritization_fee(), 7);
        fee.transaction_fee()
    }

    #[test]
    fn only_a_vote_of_a_staked_authority_is_free() {
        let staked = ValidatorVoteKeypairs::new_rand();
        let unstaked = ValidatorVoteKeypairs::new_rand();
        let tiny = ValidatorVoteKeypairs::new_rand();
        let mut genesis = create_genesis_config_with_vote_accounts(
            1_000_000_000_000,
            &[&staked, &unstaked, &tiny],
            vec![1_000_000_000, 0, 900_000],
        );
        genesis.genesis_config.fee_rate_governor =
            solana_fee_calculator::FeeRateGovernor::new(5_000, 0);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let voter_of = |keys: &ValidatorVoteKeypairs| {
            let vote_key = keys.vote_keypair.pubkey();
            let accounts = bank.get_current_epoch_vote_accounts();
            let voter = accounts.get(&vote_key).and_then(|(_, account)| {
                account
                    .vote_state_view()
                    .get_authorized_voter(bank.epoch())
                    .copied()
            });
            match voter {
                Some(voter) if voter == keys.node_keypair.pubkey() => {
                    keys.node_keypair.insecure_clone()
                }
                _ => keys.vote_keypair.insecure_clone(),
            }
        };
        let vote_tx = |vote_key: Pubkey, signer: &Keypair| {
            let instruction = vote_instruction::tower_sync(
                &vote_key,
                &signer.pubkey(),
                TowerSync::new_from_slot(0, Hash::default()),
            );
            Transaction::new_signed_with_payer(
                &[instruction],
                Some(&signer.pubkey()),
                &[signer],
                Hash::default(),
            )
        };
        let authority = voter_of(&staked);
        assert_eq!(
            vote_fee(&bank, vote_tx(staked.vote_keypair.pubkey(), &authority)),
            0
        );
        let stranger = Keypair::new();
        assert_eq!(
            vote_fee(&bank, vote_tx(staked.vote_keypair.pubkey(), &stranger)),
            5_000
        );
        let unstaked_authority = voter_of(&unstaked);
        assert_eq!(
            vote_fee(
                &bank,
                vote_tx(unstaked.vote_keypair.pubkey(), &unstaked_authority)
            ),
            5_000
        );
        let transfer = Transaction::new_signed_with_payer(
            &[solana_system_interface::instruction::transfer(
                &authority.pubkey(),
                &stranger.pubkey(),
                1,
            )],
            Some(&authority.pubkey()),
            &[&authority],
            Hash::default(),
        );
        assert_eq!(vote_fee(&bank, transfer), 5_000);
        let tiny_authority = voter_of(&tiny);
        assert_eq!(
            vote_fee(&bank, vote_tx(tiny.vote_keypair.pubkey(), &tiny_authority)),
            5_000
        );
        let estimate = |vote_key: Pubkey, signer: &Keypair| {
            let instruction = vote_instruction::tower_sync(
                &vote_key,
                &signer.pubkey(),
                TowerSync::new_from_slot(0, Hash::default()),
            );
            let message = solana_message::Message::new_with_blockhash(
                &[instruction],
                Some(&signer.pubkey()),
                &bank.last_blockhash(),
            );
            let message = solana_message::SanitizedMessage::try_from_legacy_message(
                message,
                &std::collections::HashSet::new(),
            )
            .unwrap();
            bank.get_fee_for_message(&message)
        };
        assert_eq!(estimate(staked.vote_keypair.pubkey(), &authority), Some(0));
        assert_eq!(
            estimate(staked.vote_keypair.pubkey(), &stranger),
            Some(5_000)
        );
        assert_eq!(
            estimate(tiny.vote_keypair.pubkey(), &tiny_authority),
            Some(5_000)
        );
    }

    fn voter_of(bank: &Bank, keys: &ValidatorVoteKeypairs) -> Keypair {
        let voter = bank
            .get_current_epoch_vote_accounts()
            .get(&keys.vote_keypair.pubkey())
            .and_then(|(_, account)| {
                account
                    .vote_state_view()
                    .get_authorized_voter(bank.epoch())
                    .copied()
            });
        match voter {
            Some(voter) if voter == keys.node_keypair.pubkey() => {
                keys.node_keypair.insecure_clone()
            }
            _ => keys.vote_keypair.insecure_clone(),
        }
    }

    fn signed(instruction: Instruction, signer: &Keypair, blockhash: Hash) -> Transaction {
        Transaction::new_signed_with_payer(
            &[instruction],
            Some(&signer.pubkey()),
            &[signer],
            blockhash,
        )
    }

    #[test]
    fn only_a_vote_state_update_is_free() {
        let staked = ValidatorVoteKeypairs::new_rand();
        let mut genesis = create_genesis_config_with_vote_accounts(
            1_000_000_000_000,
            &[&staked],
            vec![1_000_000_000],
        );
        genesis.genesis_config.fee_rate_governor =
            solana_fee_calculator::FeeRateGovernor::new(5_000, 0);
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let authority = voter_of(&bank, &staked);
        let vote_key = staked.vote_keypair.pubkey();
        let legacy = vote_instruction::vote(
            &vote_key,
            &authority.pubkey(),
            Vote::new(vec![0], Hash::default()),
        );
        assert_eq!(
            vote_fee(&bank, signed(legacy, &authority, Hash::default())),
            5_000
        );
        let mut garbage = vote_instruction::tower_sync(
            &vote_key,
            &authority.pubkey(),
            TowerSync::new_from_slot(0, Hash::default()),
        );
        garbage.data = vec![0xff; 8];
        assert_eq!(
            vote_fee(&bank, signed(garbage, &authority, Hash::default())),
            5_000
        );
        let update = vote_instruction::update_vote_state(
            &vote_key,
            &authority.pubkey(),
            VoteStateUpdate::from(vec![(0, 1)]),
        );
        assert_eq!(
            vote_fee(&bank, signed(update, &authority, Hash::default())),
            0
        );
    }

    #[test]
    fn a_free_vote_lands_only_when_it_succeeds() {
        let staked = ValidatorVoteKeypairs::new_rand();
        let unstaked = ValidatorVoteKeypairs::new_rand();
        let mut genesis = create_genesis_config_with_vote_accounts(
            1_000_000_000_000,
            &[&staked, &unstaked],
            vec![1_000_000_000, 0],
        );
        genesis.genesis_config.fee_rate_governor =
            solana_fee_calculator::FeeRateGovernor::new(5_000, 0);
        let (bank0, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis.genesis_config);
        let bank = Bank::new_from_parent_with_bank_forks(
            bank_forks.as_ref(),
            bank0.clone(),
            SlotLeader::default(),
            1,
        );
        let paid_by_node = |keys: &ValidatorVoteKeypairs, instruction: Instruction| {
            let authority = voter_of(&bank, keys);
            let payer = &keys.node_keypair;
            let mut signers = vec![payer];
            if authority.pubkey() != payer.pubkey() {
                signers.push(&authority);
            }
            Transaction::new_signed_with_payer(
                &[instruction],
                Some(&payer.pubkey()),
                &signers,
                bank.last_blockhash(),
            )
        };
        let tower_sync = |keys: &ValidatorVoteKeypairs, slot: Slot, hash: Hash| {
            let authority = voter_of(&bank, keys);
            let instruction = vote_instruction::tower_sync(
                &keys.vote_keypair.pubkey(),
                &authority.pubkey(),
                TowerSync::new_from_slot(slot, hash),
            );
            paid_by_node(keys, instruction)
        };
        let landed = |tx: &Transaction| {
            let _ = bank.process_transaction(tx);
            bank.get_signature_status(&tx.signatures[0])
        };

        let payer = staked.node_keypair.pubkey();
        let balance = bank.get_balance(&payer);
        let count = bank.transaction_count();
        assert_eq!(landed(&tower_sync(&staked, 5, Hash::default())), None);
        assert_eq!(bank.get_balance(&payer), balance);
        assert_eq!(bank.transaction_count(), count);

        assert_eq!(landed(&tower_sync(&staked, 0, bank0.hash())), Some(Ok(())));
        assert_eq!(bank.get_balance(&payer), balance);

        let mut repeat = vote_instruction::tower_sync(
            &staked.vote_keypair.pubkey(),
            &voter_of(&bank, &staked).pubkey(),
            TowerSync::new_from_slot(0, bank0.hash()),
        );
        repeat.accounts.push(AccountMeta::new_readonly(
            solana_sdk_ids::sysvar::clock::id(),
            false,
        ));
        assert_eq!(landed(&paid_by_node(&staked, repeat)), None);
        assert_eq!(bank.get_balance(&payer), balance);

        let unstaked_payer = unstaked.node_keypair.pubkey();
        let unstaked_balance = bank.get_balance(&unstaked_payer);
        let paid = tower_sync(&unstaked, 5, Hash::default());
        assert!(matches!(landed(&paid), Some(Err(_))));
        assert!(bank.get_balance(&unstaked_payer) < unstaked_balance);
    }

    #[test]
    fn block_production_asks_as_a_leader() {
        assert_eq!(BmmCheck::of(true, false), BmmCheck::Simulation);
        assert_eq!(BmmCheck::of(false, true), BmmCheck::Leader);
        assert_eq!(BmmCheck::of(false, false), BmmCheck::Replay);
        assert_eq!(
            sol_drivechain_bmm::produce_block(|| BmmCheck::of(false, false)),
            BmmCheck::Leader
        );
    }
}
