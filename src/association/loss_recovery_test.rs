use super::association_test::{association_with_full_window, gap_sack, sent_tsns};
use super::*;

const RTT: Duration = Duration::from_millis(100);
/// RTT / 4.
const REORDERING_WINDOW: Duration = Duration::from_millis(25);

/// To a peer that reports duplicates, on a path that keeps the order.
fn flight(count: u32, now: Instant) -> Association {
    let mut a = association_with_full_window(count, now);
    a.rack.window_quarters = Some(1);
    a
}

#[test]
fn test_rack_repairs_a_small_flight_without_t3() -> Result<()> {
    let start = Instant::now();
    let mut a = flight(3, start);
    // Only the last chunk arrives: one miss indication for the others, and no more to come.
    a.handle_sack(&gap_sack(0, 3, 3), start + RTT)?;
    assert!(sent_tsns(&mut a, start + RTT).is_empty());

    let lost_at = start + RTT + REORDERING_WINDOW;
    assert_eq!(a.poll_timeout(), Some(lost_at));
    a.handle_timeout(lost_at);
    assert_eq!(sent_tsns(&mut a, lost_at), [[1], [2]]);
    assert_eq!(a.stats.get_num_t3timeouts(), 0);
    Ok(())
}

#[test]
fn test_rack_waits_for_reordered_data() -> Result<()> {
    let start = Instant::now();
    let mut a = flight(3, start);
    a.handle_sack(&gap_sack(0, 3, 3), start + RTT)?;
    let cwnd = a.cwnd;

    // The missing chunks arrive just inside the reordering window.
    let now = start + RTT + REORDERING_WINDOW - Duration::from_millis(1);
    a.handle_sack(&cumulative_sack(3), now)?;
    assert_eq!(a.timers.get(Timer::Rack), None);
    a.handle_timeout(start + 2 * RTT);
    assert!(sent_tsns(&mut a, start + 2 * RTT).is_empty());
    assert_eq!((a.cwnd, a.in_fast_recovery), (cwnd, false));
    Ok(())
}

/// RFC 8985 section 9.3.
#[test]
fn test_rack_repairs_a_lost_retransmission() -> Result<()> {
    let start = Instant::now();
    let mut a = flight(20, start);
    let mut now = start + RTT;
    a.handle_sack(&gap_sack(0, 4, 20), now)?;
    now += REORDERING_WINDOW;
    a.handle_timeout(now);
    assert_eq!(a.cwnd, 10 * 1200);
    assert_eq!(sent_tsns(&mut a, now), [[1], [2], [3]]);

    // The first two are lost again, which only the third can tell.
    now += RTT;
    a.handle_sack(&gap_sack(0, 3, 20), now)?;
    assert!(sent_tsns(&mut a, now).is_empty());
    now = a.timers.get(Timer::Rack).expect("undecided chunks");
    a.handle_timeout(now);
    assert_eq!(a.cwnd, 5 * 1200);
    assert_eq!(sent_tsns(&mut a, now), [[1], [2]]);

    a.handle_sack(&cumulative_sack(20), now + RTT)?;
    assert!(!a.in_fast_recovery);
    assert_eq!(a.timers.get(Timer::Rack), None);
    Ok(())
}

/// Retransmissions of one round that are found lost one after the other reduce cwnd once.
#[test]
fn test_rack_reduces_cwnd_once_per_round_of_lost_retransmissions() -> Result<()> {
    let start = Instant::now();
    let mut a = flight(40, start);
    a.handle_sack(&gap_sack(0, 4, 40), start + RTT)?;
    let resent = start + RTT + REORDERING_WINDOW;
    a.handle_timeout(resent);
    assert_eq!(sent_tsns(&mut a, resent), [[1], [2], [3]]);
    let later = resent + Duration::from_millis(5);
    a.outbound_queue.get_mut(2).unwrap().since = Some(later);
    a.outbound_queue.get_mut(3).unwrap().since = Some(later);

    a.handle_sack(&gap_sack(0, 3, 40), later + RTT)?;
    let lost_at = resent + RTT + REORDERING_WINDOW;
    let lost = |a: &Association| [1, 2].map(|tsn| a.outbound_queue.get(tsn).unwrap().lost);
    a.detect_losses(lost_at);
    assert_eq!((lost(&a), a.cwnd), ([true, false], 10 * 1200));
    a.detect_losses(lost_at + Duration::from_millis(5));
    assert_eq!((lost(&a), a.cwnd), ([true, true], 10 * 1200));
    Ok(())
}

/// RFC 8985 section 6.2 step 2.
#[test]
fn test_rack_ignores_an_ack_too_early_for_the_retransmission() -> Result<()> {
    let start = Instant::now();
    let mut a = flight(4, start);
    a.handle_sack(&cumulative_sack(1), start + RTT)?;
    let resent = start + 2 * RTT;
    a.outbound_queue.mark_all_to_retransmit();
    assert_eq!(sent_tsns(&mut a, resent), [[2], [3], [4]]);

    // The original of TSN 4 was only late. That says nothing about the other two, which
    // were just sent again.
    a.handle_sack(&gap_sack(1, 3, 3), resent + Duration::from_millis(1))?;
    assert_eq!(a.timers.get(Timer::Rack), None);
    Ok(())
}

#[test]
fn test_rack_leaves_chunks_marked_by_t3_to_t3() -> Result<()> {
    let start = Instant::now();
    let mut a = flight(3, start);
    a.handle_sack(&gap_sack(0, 3, 3), start + RTT)?;
    a.outbound_queue.mark_all_to_retransmit();
    a.handle_timeout(start + 2 * RTT);
    assert_eq!(sent_tsns(&mut a, start + 2 * RTT), [[1], [2]]);
    assert!(!a.in_fast_recovery);
    Ok(())
}

/// A loss never raises cwnd, not even up to the lower bound of ssthresh.
#[test]
fn test_rack_does_not_raise_a_small_cwnd() -> Result<()> {
    let start = Instant::now();
    let mut a = flight(3, start);
    a.cwnd = 2 * 1200;
    a.handle_sack(&gap_sack(0, 3, 3), start + RTT)?;
    a.handle_timeout(start + RTT + REORDERING_WINDOW);
    assert!(a.in_fast_recovery);
    assert_eq!((a.cwnd, a.ssthresh), (2 * 1200, 4 * a.mtu));
    Ok(())
}

/// The peer may drop DATA again that it reported in a Gap Ack Block.
#[test]
fn test_rack_finds_a_chunk_again_after_a_withdrawn_gap_ack() -> Result<()> {
    let start = Instant::now();
    let mut a = flight(12, start);
    a.handle_sack(&gap_sack(0, 4, 6), start + RTT)?;
    let now = start + RTT + REORDERING_WINDOW;
    a.handle_timeout(now);
    // TSN 1 to 3 are lost. cwnd holds back all but the first.
    assert_eq!(sent_tsns(&mut a, now), [[1]]);
    a.handle_sack(&gap_sack(0, 2, 6), now)?;
    assert!(sent_tsns(&mut a, now).is_empty());

    a.handle_sack(&gap_sack(0, 4, 12), now)?;
    let lost_at = a.timers.get(Timer::Rack).expect("undecided chunks");
    a.handle_timeout(lost_at);
    assert_eq!(sent_tsns(&mut a, lost_at), [[2], [3]]);
    Ok(())
}

/// RFC 8985 section 6.2 step 4.
#[test]
fn test_rack_window_follows_duplicate_reports() -> Result<()> {
    let start = Instant::now();
    let mut a = association_with_full_window(4, start);
    a.handle_sack(&cumulative_sack(1), start + RTT)?;
    // Nobody could tell that it is too small.
    assert_eq!(a.reordering_window(), RTT);

    // Another quarter in each round trip with a report, up to the RTT.
    let report = |tsn| ChunkSelectiveAck {
        duplicate_tsn: vec![tsn],
        ..cumulative_sack(tsn)
    };
    let mut windows = vec![];
    for (acked, next) in [(1, 5), (2, 5), (3, 5), (4, 8), (6, 8), (7, 9), (8, 10)] {
        a.rack.on_sack(&report(acked), next);
        windows.push(a.reordering_window().as_millis());
    }
    assert_eq!(windows, [50, 50, 50, 75, 75, 100, 100]);

    // After 16 recoveries without one it starts over.
    let mut now = start + RTT;
    a.handle_sack(&cumulative_sack(4), now)?;
    for recovery in 1..=16 {
        assert_eq!(a.reordering_window(), RTT);
        a.stream(1)?.write(&[0; 1200])?;
        assert_eq!(sent_tsns(&mut a, now), [[4 + recovery]]);
        a.in_fast_recovery = true;
        a.fast_recover_exit_point = 4 + recovery;
        now += RTT;
        a.handle_sack(&cumulative_sack(4 + recovery), now)?;
    }
    assert_eq!(a.reordering_window(), REORDERING_WINDOW);
    Ok(())
}

/// RFC 8985 section 6.2 step 4: once chunks overtook each other, three later chunks prove no
/// loss any more. Only time does.
#[test]
fn test_reordering_suspends_the_three_miss_rule() -> Result<()> {
    let start = Instant::now();
    let now = start + RTT;
    for (duplicate_tsn, sent) in [(vec![], 1), (vec![2], 0)] {
        let mut a = flight(12, start);
        a.handle_sack(&gap_sack(0, 2, 2), now)?;
        let sack = ChunkSelectiveAck {
            duplicate_tsn,
            ..gap_sack(0, 2, 3)
        };
        a.handle_sack(&sack, now)?;
        a.handle_sack(&gap_sack(0, 2, 4), now)?;
        assert_eq!(sent_tsns(&mut a, now).len(), sent);

        let lost_at = now + 2 * REORDERING_WINDOW;
        a.handle_timeout(lost_at);
        assert_eq!(sent_tsns(&mut a, lost_at).len(), 1 - sent);
    }
    Ok(())
}

fn cumulative_sack(cumulative_tsn_ack: u32) -> ChunkSelectiveAck {
    ChunkSelectiveAck {
        cumulative_tsn_ack,
        advertised_receiver_window_credit: 1_000_000,
        ..Default::default()
    }
}
