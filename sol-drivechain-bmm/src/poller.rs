//! Copies the active eCash chain from the local enforcer into the view.

use {
    crate::{
        Block, BlockHash, BmmView,
        enforcer::{Enforcer, EnforcerError, Header, decode_block_hash},
        view,
    },
    std::{
        collections::HashMap,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread::JoinHandle,
        time::Duration,
    },
};

/// At start, the view reads this many blocks below the tip.
const INITIAL_WINDOW: u64 = 4032;

/// A tip change first reads this many blocks, then doubles until the new
/// blocks connect to the view.
const FIRST_REORG_SPAN: u64 = 16;

/// The largest ancestor count in one enforcer call.
const MAX_BATCH: u64 = 1000;

const POLL_INTERVAL: Duration = Duration::from_millis(500);
const RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// After this many failures in a row, the poller writes an error, not a
/// warning. At one second per try that is about one minute.
const FAILURES_BEFORE_ALARM: u32 = 60;

/// While the enforcer stays away, the poller repeats the error this often.
const FAILURES_BETWEEN_ALARMS: u32 = 300;

/// Starts the thread that keeps the view in step with the enforcer at
/// `enforcer_url`, for the sidechain in `sidechain_slot`.
pub fn start_poller(
    enforcer_url: String,
    sidechain_slot: u8,
    exit: Arc<AtomicBool>,
) -> std::io::Result<JoinHandle<()>> {
    view().set_source(exit.clone());
    std::thread::Builder::new()
        .name("solBmmPoller".to_owned())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    log::error!("the BMM poller cannot start a tokio runtime: {error}");
                    return;
                }
            };
            runtime.block_on(poll(enforcer_url, sidechain_slot, exit));
        })
}

/// True when a failure count deserves an error in the log. An operator must
/// see a stalled enforcer before a settle arrives, because the validator
/// rejects a block with a settle that it cannot check.
pub(crate) fn alarm_now(failures: u32) -> bool {
    match failures.checked_sub(FAILURES_BEFORE_ALARM) {
        None => false,
        Some(0) => true,
        Some(since_alarm) => since_alarm.is_multiple_of(FAILURES_BETWEEN_ALARMS),
    }
}

async fn poll(enforcer_url: String, sidechain_slot: u8, exit: Arc<AtomicBool>) {
    let mut enforcer = None;
    let mut failures: u32 = 0;
    while !exit.load(Ordering::Relaxed) {
        let connected = match enforcer.as_mut() {
            Some(connected) => connected,
            None => match Enforcer::connect(&enforcer_url).await {
                Ok(connected) => {
                    log::info!("the BMM poller reads eCash from {enforcer_url}");
                    failures = 0;
                    enforcer.insert(connected)
                }
                Err(error) => {
                    view().mark_failed();
                    failures = failures.saturating_add(1);
                    report(failures, &error.to_string());
                    tokio::time::sleep(RETRY_INTERVAL).await;
                    continue;
                }
            },
        };
        match sync(connected, sidechain_slot, view()).await {
            Ok(()) => {
                view().mark_synced();
                failures = 0;
                tokio::time::sleep(POLL_INTERVAL).await;
            }
            Err(error) => {
                view().mark_failed();
                failures = failures.saturating_add(1);
                report(failures, &error.to_string());
                enforcer = None;
                tokio::time::sleep(RETRY_INTERVAL).await;
            }
        }
    }
}

fn report(failures: u32, error: &str) {
    if alarm_now(failures) {
        log::error!(
            "the BMM poller cannot read eCash after {failures} tries: {error}. This validator \
             rejects every block with a BMM settle until the enforcer answers again."
        );
    } else {
        log::warn!("the BMM poller failed, and it connects again: {error}");
    }
}

/// Brings the view to the enforcer tip, and fills any old heights that a
/// caller asked for.
async fn sync(
    enforcer: &mut Enforcer,
    sidechain_slot: u8,
    view: &BmmView,
) -> Result<(), EnforcerError> {
    let tip = enforcer.chain_tip().await?;
    let tip_hash = decode_block_hash(&tip.hash)?;
    if view.tip() != Some((tip.height, tip_hash)) {
        follow_tip(enforcer, sidechain_slot, view, &tip).await?;
    }
    backfill(enforcer, sidechain_slot, view).await
}

/// True when a run of new blocks joins the view. The parent of its lowest
/// block must be the block that the view holds at that height. Without this
/// test a jump of the tip leaves a gap, and every height in the gap stays
/// unanswered.
pub(crate) fn connects(lowest: u64, oldest_prev_hash: &BlockHash, parent: Option<Block>) -> bool {
    lowest == 0 || parent.is_some_and(|parent| &parent.hash == oldest_prev_hash)
}

/// Reads blocks down from the tip until they connect to the view, then puts
/// them in place of the old blocks at those heights.
async fn follow_tip(
    enforcer: &mut Enforcer,
    sidechain_slot: u8,
    view: &BmmView,
    tip: &Header,
) -> Result<(), EnforcerError> {
    let mut span = if view.tip().is_none() {
        INITIAL_WINDOW
    } else {
        FIRST_REORG_SPAN
    };
    loop {
        let from = tip.height.saturating_sub(span);
        let blocks = read_down(enforcer, sidechain_slot, &tip.hash, tip.height, from).await?;
        let Some((lowest, oldest_prev_hash)) = blocks
            .first()
            .map(|(height, block)| (*height, block.prev_hash))
        else {
            return Ok(());
        };
        let parent = lowest.checked_sub(1).and_then(|below| view.block_at(below));
        let joins = connects(lowest, &oldest_prev_hash, parent);
        if joins || span >= INITIAL_WINDOW {
            if !joins {
                log::warn!(
                    "the BMM view reaches only eCash height {lowest}, and the heights below it \
                     stay unanswered until a backfill"
                );
            }
            log::debug!(
                "the BMM view takes eCash heights {lowest} to {} from the enforcer",
                tip.height
            );
            view.replace_from(&blocks);
            return Ok(());
        }
        span = span.saturating_mul(2).min(INITIAL_WINDOW);
    }
}

/// The heights that one backfill step reads. The next tip read comes
/// between two steps.
pub(crate) fn backfill_span(below: u64, wanted: u64) -> Option<(u64, u64)> {
    (wanted <= below).then(|| (below, wanted.max(below.saturating_sub(MAX_BATCH - 1))))
}

/// Reads one step of the heights below the view that a question asked for.
async fn backfill(
    enforcer: &mut Enforcer,
    sidechain_slot: u8,
    view: &BmmView,
) -> Result<(), EnforcerError> {
    let (Some(wanted), Some(lowest)) = (view.wanted_low(), view.lowest()) else {
        return Ok(());
    };
    let (Some(below), Some(block)) = (lowest.checked_sub(1), view.block_at(lowest)) else {
        return Ok(());
    };
    let Some((top, from)) = backfill_span(below, wanted) else {
        return Ok(());
    };
    let blocks = read_down(
        enforcer,
        sidechain_slot,
        &reverse_hex(&block.prev_hash),
        top,
        from,
    )
    .await?;
    view.extend_below(&blocks);
    Ok(())
}

/// A block hash in the reversed hex of the enforcer.
fn reverse_hex(hash: &BlockHash) -> String {
    hex::encode(hash.iter().rev().copied().collect::<Vec<_>>())
}

/// Reads the blocks from `top` (at `top_height`) down to `from`, with their
/// deposits, and returns them from low to high. It returns fewer if the
/// enforcer holds no BMM data below its start height.
async fn read_down(
    enforcer: &mut Enforcer,
    sidechain_slot: u8,
    top: &str,
    top_height: u64,
    from: u64,
) -> Result<Vec<(u64, Block)>, EnforcerError> {
    let mut blocks = Vec::new();
    let mut cursor_hash = top.to_owned();
    let mut cursor_height = top_height;
    loop {
        let span = cursor_height.saturating_sub(from).min(MAX_BATCH);
        let ancestors = u32::try_from(span).unwrap_or(u32::MAX);
        let commitments = enforcer
            .commitments(&cursor_hash, sidechain_slot, ancestors)
            .await?;
        let headers = enforcer.headers(&cursor_hash, ancestors).await?;
        let count = commitments.len().min(headers.len());
        for (header, commitment) in headers.iter().zip(commitments).take(count) {
            blocks.push((
                header.height,
                Block {
                    hash: decode_block_hash(&header.hash)?,
                    prev_hash: decode_block_hash(&header.prev_hash)?,
                    commitment,
                    deposits: Arc::from([]),
                    paid: Arc::from([]),
                },
            ));
        }
        let Some(oldest) = count.checked_sub(1).and_then(|index| headers.get(index)) else {
            break;
        };
        let Some(below) = oldest.height.checked_sub(1) else {
            break;
        };
        if oldest.height <= from || (count as u64) <= span {
            break;
        }
        cursor_hash = oldest.prev_hash.clone();
        cursor_height = below;
    }
    blocks.reverse();
    read_deposits(enforcer, sidechain_slot, &mut blocks).await?;
    Ok(blocks)
}

/// Puts the deposits and the paid M6IDs of each block of `blocks`, from low
/// to high, in place.
/// A reply above the size limit splits its span in two, down to one block,
/// so a large block cannot stop the reads of the other blocks.
async fn read_deposits(
    enforcer: &mut Enforcer,
    sidechain_slot: u8,
    blocks: &mut [(u64, Block)],
) -> Result<(), EnforcerError> {
    let mut parts = vec![(0, blocks.len())];
    while let Some((first, end)) = parts.pop() {
        let (Some((lowest, oldest)), Some((highest, newest))) = (
            blocks.get(first),
            end.checked_sub(1).and_then(|last| blocks.get(last)),
        ) else {
            continue;
        };
        let start = (*lowest > 0).then(|| reverse_hex(&oldest.prev_hash));
        let read = match enforcer
            .deposits(sidechain_slot, start.as_deref(), &reverse_hex(&newest.hash))
            .await
        {
            Ok(read) => read,
            Err(error) if error.is_reply_too_large() && end.saturating_sub(first) > 1 => {
                let middle = first.midpoint(end);
                log::warn!(
                    "the enforcer reply for eCash heights {lowest} to {highest} is too large, and \
                     the poller reads it in two parts: {error}"
                );
                parts.push((middle, end));
                parts.push((first, middle));
                continue;
            }
            Err(error) => return Err(error),
        };
        let mut events: HashMap<BlockHash, _> = read
            .into_iter()
            .map(|(hash, deposits, paid)| (hash, (deposits, paid)))
            .collect();
        for (_, block) in &mut blocks[first..end] {
            if let Some((deposits, paid)) = events.remove(&block.hash) {
                block.deposits = Arc::from(deposits);
                block.paid = Arc::from(paid);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            Deposit,
            enforcer::{MAX_REPLY_BYTES, fake},
        },
    };

    fn block(byte: u8, prev: u8) -> Block {
        Block {
            hash: [byte; 32],
            prev_hash: [prev; 32],
            commitment: None,
            deposits: Arc::from([]),
            paid: Arc::from([]),
        }
    }

    #[tokio::test]
    async fn a_span_with_too_much_peg_data_splits_until_each_part_fits() {
        let deposit = |sequence_number, len| Deposit {
            sequence_number,
            value_sats: 5000,
            address: vec![b'a'; len],
        };
        let heavy = MAX_REPLY_BYTES * 3 / 10;
        let mut chain: Vec<(u64, Block)> = (1..=8)
            .map(|height| (height, block(height as u8, height as u8 - 1)))
            .collect();
        chain[2].1.deposits = Arc::from([deposit(1, heavy)]);
        chain[3].1.deposits = Arc::from([deposit(2, heavy)]);
        chain[5].1.deposits = Arc::from([deposit(3, 10)]);
        chain[4].1.paid = Arc::from([[0x55; 32]]);
        chain[5].1.paid = Arc::from([[0x66; 32], [0x67; 32]]);
        let url = fake::serve(chain.clone());
        let mut enforcer = Enforcer::connect(&url).await.unwrap();
        let mut blocks: Vec<(u64, Block)> = chain
            .iter()
            .map(|(height, found)| {
                (
                    *height,
                    Block {
                        deposits: Arc::from([]),
                        paid: Arc::from([]),
                        ..found.clone()
                    },
                )
            })
            .collect();
        read_deposits(&mut enforcer, 8, &mut blocks).await.unwrap();
        assert_eq!(blocks, chain);
    }

    #[test]
    fn the_alarm_waits_for_a_minute_and_then_repeats() {
        assert!(!alarm_now(1));
        assert!(!alarm_now(FAILURES_BEFORE_ALARM - 1));
        assert!(alarm_now(FAILURES_BEFORE_ALARM));
        assert!(!alarm_now(FAILURES_BEFORE_ALARM + 1));
        assert!(alarm_now(FAILURES_BEFORE_ALARM + FAILURES_BETWEEN_ALARMS));
        assert!(alarm_now(
            FAILURES_BEFORE_ALARM + 2 * FAILURES_BETWEEN_ALARMS
        ));
    }

    #[test]
    fn a_backfill_step_reads_at_most_one_batch() {
        assert_eq!(backfill_span(99, 100), None);
        assert_eq!(backfill_span(99, 90), Some((99, 90)));
        assert_eq!(backfill_span(5000, 0), Some((5000, 5000 - MAX_BATCH + 1)));
    }

    #[test]
    fn the_genesis_block_always_connects() {
        assert!(connects(0, &[0; 32], None));
    }

    #[test]
    fn a_run_connects_when_the_view_holds_its_parent() {
        assert!(connects(10, &[9; 32], Some(block(9, 8))));
    }

    #[test]
    fn a_run_with_no_parent_in_the_view_does_not_connect() {
        assert!(!connects(10, &[9; 32], None));
    }

    #[test]
    fn a_run_after_a_reorg_of_its_parent_does_not_connect() {
        assert!(!connects(10, &[9; 32], Some(block(99, 98))));
    }
}
