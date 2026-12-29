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
        a.rack.on_sack(&report(acked), None, next);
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

/// TSN 1 was acknowledged after one RTT, at the returned time. `count` chunks remain.
fn flight_with_measured_rtt(count: u32) -> Result<(Association, Instant)> {
    let start = Instant::now();
    let mut a = flight(count + 1, start);
    a.handle_sack(&cumulative_sack(1), start + RTT)?;
    Ok((a, start + RTT))
}

/// Lets the probe timer expire. Returns when, and the TSNs that leave.
fn probe(a: &mut Association) -> (Instant, Vec<Vec<u32>>) {
    let at = a.timers.get(Timer::Probe).expect("probe timer");
    assert_eq!(a.poll_timeout(), Some(at));
    a.handle_timeout(at);
    (at, sent_tsns(a, at))
}

fn write_and_send(a: &mut Association, now: Instant) -> Vec<Vec<u32>> {
    a.stream(1).unwrap().write(b"next").unwrap();
    sent_tsns(a, now)
}

#[test]
fn test_loss_probe_repairs_a_lost_tail_and_reduces_cwnd() -> Result<()> {
    let (mut a, start) = flight_with_measured_rtt(9)?;
    let (at, sent) = probe(&mut a);
    assert_eq!((at, sent), (start + 2 * RTT, vec![vec![10]]));
    // The probe restarts T3-rtx, which stays the last resort.
    let rto = Duration::from_millis(a.rto_mgr.get_rto());
    assert_eq!(a.timers.get(Timer::T3RTX), Some(at + rto));

    // It only repaired a loss if later DATA is acknowledged without a duplicate report.
    a.handle_sack(&cumulative_sack(10), at + RTT)?;
    assert_eq!(a.cwnd, 10 * 1200);
    assert_eq!(write_and_send(&mut a, at + RTT), [[11]]);
    a.handle_sack(&cumulative_sack(11), at + 2 * RTT)?;
    assert_eq!(a.cwnd, 5 * 1200);
    assert_eq!(a.stats.get_num_t3timeouts(), 0);
    Ok(())
}

#[test]
fn test_unneeded_loss_probe_keeps_cwnd() -> Result<()> {
    let (mut a, _) = flight_with_measured_rtt(9)?;
    a.rack.window_quarters = None;
    let (at, _) = probe(&mut a);
    let mut sack = cumulative_sack(10);
    a.handle_sack(&sack, at + RTT / 2)?;
    sack.duplicate_tsn = vec![10];
    a.handle_sack(&sack, at + RTT)?;
    // The peer reports duplicates, but this one shows no reordering.
    assert_eq!(a.rack.window_quarters, Some(1));

    write_and_send(&mut a, at + RTT);
    a.handle_sack(&cumulative_sack(11), at + 2 * RTT)?;
    assert_eq!(a.cwnd, 10 * 1200);
    Ok(())
}

/// RFC 8985 section 7.4.1.
#[test]
fn test_loss_probe_lets_rack_find_the_other_losses() -> Result<()> {
    let (mut a, _) = flight_with_measured_rtt(3)?;
    let (at, sent) = probe(&mut a);
    assert_eq!(sent, [[4]]);
    a.handle_sack(&gap_sack(1, 3, 3), at + RTT)?;
    assert_eq!(sent_tsns(&mut a, at + RTT), [[2], [3]]);

    // Those are the new tail, and the first probe is no longer in flight.
    assert_eq!(probe(&mut a).1, [[3]]);
    assert_eq!(a.stats.get_num_t3timeouts(), 0);
    Ok(())
}

/// RACK cannot see a loss when nothing was sent after it, also in Fast Recovery.
#[test]
fn test_loss_probe_repairs_a_lost_retransmission_at_the_tail() -> Result<()> {
    let (mut a, start) = flight_with_measured_rtt(2)?;
    a.handle_sack(&gap_sack(1, 2, 2), start)?;
    let lost_at = a.timers.get(Timer::Rack).expect("undecided chunk");
    a.handle_timeout(lost_at);
    assert_eq!(sent_tsns(&mut a, lost_at), [[2]]);
    assert!(a.in_fast_recovery);
    assert_eq!(probe(&mut a), (lost_at + 2 * RTT, vec![vec![2]]));
    Ok(())
}

/// The wait doubles each time, and T3-rtx still expires when it would have after the first.
#[test]
fn test_loss_probe_is_repeated_until_t3() -> Result<()> {
    // The last one is only sent if two RTTs remain for the answer.
    for (rto, waits) in [(2999, &[2, 4, 8][..]), (3000, &[2, 4, 8, 16])] {
        let (mut a, mut now) = flight_with_measured_rtt(3)?;
        a.rto_mgr.set_rto(rto, false);
        let t3 = now + 2 * RTT + Duration::from_millis(rto);
        for wait in waits {
            assert_eq!(probe(&mut a), (now + *wait * RTT, vec![vec![4]]));
            assert_eq!(a.timers.get(Timer::T3RTX), Some(t3));
            now += *wait * RTT;
        }
        assert_eq!(a.timers.get(Timer::Probe), None);
        assert_eq!(a.poll_timeout(), Some(t3));
        a.handle_timeout(t3);
        assert_eq!(a.stats.get_num_t3timeouts(), 1);
    }
    Ok(())
}

/// The wait starts at the last transmission, also when that was a fast retransmission.
#[test]
fn test_repeated_loss_probe_waits_for_a_later_retransmission() -> Result<()> {
    let (mut a, _) = flight_with_measured_rtt(1)?;
    let (at, _) = probe(&mut a);
    a.outbound_queue.get_mut(2).unwrap().since = Some(at + RTT);
    a.schedule_loss_probe(at + RTT);
    assert_eq!(probe(&mut a), (at + 5 * RTT, vec![vec![2]]));
    Ok(())
}

/// New DATA takes the place of the next probe, and measures the RTT of a path that became slower.
#[test]
fn test_new_data_ends_the_repetition_of_a_loss_probe() -> Result<()> {
    let (mut a, _) = flight_with_measured_rtt(3)?;
    a.cwnd = 12_000;
    let (at, sent) = probe(&mut a);
    assert_eq!(sent, [[4]]);
    assert!(a.timers.get(Timer::Probe).is_some());
    let written = at + RTT;
    assert_eq!(write_and_send(&mut a, written), [[5]]);
    assert_eq!(a.timers.get(Timer::Probe), None);

    a.handle_sack(&gap_sack(1, 4, 4), written + 2 * RTT)?;
    assert_eq!(a.rto_mgr.srtt, (7 * 100 + 200) / 8);
    // RACK finds the others.
    let lost_at = a.timers.get(Timer::Rack).unwrap_or(written + 2 * RTT);
    a.handle_timeout(lost_at);
    assert_eq!(sent_tsns(&mut a, lost_at), [[2], [3], [4]]);
    assert_eq!(a.stats.get_num_t3timeouts(), 0);
    Ok(())
}

/// The path became so much slower that several probes left before the first acknowledgement.
/// Nothing was lost, and the original transmission measures the new RTT.
#[test]
fn test_repeated_loss_probes_that_were_not_needed() -> Result<()> {
    let (mut a, start) = reports_on(1)?;
    a.cwnd = 12_000;
    let first_sent = start - RTT;
    let slower = 9 * RTT;
    let (first, _) = probe(&mut a);
    let (second, _) = probe(&mut a);
    assert_eq!((first, second), (start + 2 * RTT, start + 6 * RTT));

    let mut sack = cumulative_sack(2);
    a.handle_sack(&sack, first_sent + slower)?;
    sack.duplicate_tsn = vec![2];
    a.handle_sack(&sack, first + slower)?;
    // The other one may still have repaired a loss.
    assert_eq!((a.rto_mgr.srtt, a.poll_data_delivery()), (100, None));
    a.handle_sack(&sack, second + slower)?;
    assert_eq!(a.rto_mgr.srtt, (7 * 100 + 900) / 8);
    let report = a.poll_data_delivery().expect("report");
    assert_eq!(report.lost_transmissions, 0);
    assert_eq!((a.cwnd, a.rack.window_quarters), (12_000, Some(1)));
    Ok(())
}

/// The first of two probes repaired the loss, so the second is reported as a duplicate.
#[test]
fn test_repeated_loss_probe_that_repaired_a_loss() -> Result<()> {
    let (mut a, start) = reports_on(1)?;
    a.cwnd = 12_000;
    let (first, _) = probe(&mut a);
    let (second, _) = probe(&mut a);
    let acked = second + RTT / 2;
    let mut sack = cumulative_sack(2);
    a.handle_sack(&sack, acked)?;
    sack.duplicate_tsn = vec![2];
    a.handle_sack(&sack, second + RTT)?;
    assert_eq!((a.cwnd, a.poll_data_delivery()), (12_000, None));

    // Until here, the other report could have followed.
    let first_sent = start - RTT;
    assert!(probe(&mut a).1.is_empty());
    assert_eq!((a.cwnd, a.poll_data_delivery()), (12_000, None));
    let (verdict, sent) = probe(&mut a);
    assert_eq!(verdict, acked + (second - first_sent) + REORDERING_WINDOW);
    assert!(sent.is_empty());
    let report = a.poll_data_delivery().expect("report");
    assert_eq!((report.last_sent, report.lost_transmissions), (second, 1));
    assert_eq!((a.cwnd, a.rto_mgr.srtt), (6000, 100));
    assert!(first < second);

    // A late report shows no reordering.
    a.handle_sack(&sack, verdict + RTT)?;
    assert_eq!(a.rack.window_quarters, Some(1));
    Ok(())
}

/// If the original had arrived, the report for the first probe would follow the acknowledgement
/// as soon as if there had been no other. So the next message does not wait longer either.
#[test]
fn test_repeated_loss_probe_does_not_delay_the_next_one() -> Result<()> {
    let (mut a, start) = reports_on(1)?;
    a.cwnd = 12_000;
    a.rto_mgr.set_rto(5000, false);
    for _ in 0..4 {
        assert_eq!(probe(&mut a).1, [[2]]);
    }
    let acked = start + 31 * RTT;
    a.handle_sack(&cumulative_sack(2), acked)?;
    assert_eq!(write_and_send(&mut a, acked), [[3]]);
    assert_eq!(
        probe(&mut a),
        (acked + 3 * RTT + REORDERING_WINDOW, vec![vec![3]])
    );
    assert_eq!(a.cwnd, 6000);
    let report = a.poll_data_delivery().expect("report");
    assert_eq!(report.lost_transmissions, 4);
    Ok(())
}

/// The acknowledgement for the original got lost. The one for the first probe reports that as a
/// duplicate, so it would measure the wrong time.
#[test]
fn test_loss_probe_measures_no_rtt_after_a_lost_ack() -> Result<()> {
    let (mut a, _) = reports_on(1)?;
    a.cwnd = 12_000;
    let (first, _) = probe(&mut a);
    let (second, _) = probe(&mut a);
    let mut sack = cumulative_sack(2);
    sack.duplicate_tsn = vec![2];
    a.handle_sack(&sack, first + 5 * RTT)?;
    a.handle_sack(&sack, second + 5 * RTT)?;
    assert_eq!((a.rto_mgr.srtt, a.cwnd), (100, 12_000));
    let report = a.poll_data_delivery().expect("report");
    assert_eq!(report.lost_transmissions, 0);
    Ok(())
}

/// RFC 9260 section 6.2: a SACK may report a TSN once for each duplicate since the last one.
#[test]
fn test_one_sack_reports_a_repeated_loss_probe() -> Result<()> {
    let (mut a, _) = reports_on(1)?;
    a.cwnd = 12_000;
    probe(&mut a);
    let (second, _) = probe(&mut a);
    let mut sack = cumulative_sack(2);
    a.handle_sack(&sack, second + RTT)?;
    sack.duplicate_tsn = vec![2, 2];
    a.handle_sack(&sack, second + 2 * RTT)?;
    let report = a.poll_data_delivery().expect("report");
    assert_eq!((report.lost_transmissions, a.cwnd), (0, 12_000));
    Ok(())
}

/// The acknowledgement arrives after the timer expired and before the next probe left.
#[test]
fn test_ack_just_before_a_repeated_loss_probe() -> Result<()> {
    let (mut a, _) = reports_on(1)?;
    a.cwnd = 12_000;
    probe(&mut a);
    let at = a.timers.get(Timer::Probe).expect("probe timer");
    a.handle_timeout(at);
    a.handle_sack(&cumulative_sack(2), at)?;
    assert!(sent_tsns(&mut a, at).is_empty());
    assert_eq!((a.cwnd, a.poll_data_delivery()), (12_000, None));
    let verdict = at + 3 * RTT + REORDERING_WINDOW;
    assert_eq!(a.timers.get(Timer::Probe), Some(verdict));
    Ok(())
}

/// A report that arrives in the meantime postpones the verdict and the next probe, which was to
/// take the place of T3-rtx. Then T3-rtx itself has to expire.
#[test]
fn test_t3_expires_when_the_verdict_was_postponed() -> Result<()> {
    let (mut a, _) = flight_with_measured_rtt(1)?;
    a.cwnd = 12_000;
    probe(&mut a);
    let (second, _) = probe(&mut a);
    let acked = second + RTT;
    let mut sack = cumulative_sack(2);
    a.handle_sack(&sack, acked)?;
    let t3 = acked + 3 * RTT + REORDERING_WINDOW;
    a.timers.set(Timer::T3RTX, Some(t3));
    assert_eq!(write_and_send(&mut a, acked), [[3]]);
    assert_eq!(a.timers.get(Timer::Probe), Some(t3));

    sack.duplicate_tsn = vec![2];
    a.handle_sack(&sack, acked + RTT)?;
    a.handle_timeout(t3);
    assert_eq!(sent_tsns(&mut a, t3), [[3]]);
    assert_eq!(a.stats.get_num_t3timeouts(), 1);
    Ok(())
}

/// A small message is probed right after a repaired loss, once a duplicate report for the
/// last probe would have arrived.
#[test]
fn test_successive_messages_are_probed() -> Result<()> {
    let (mut a, _) = flight_with_measured_rtt(1)?;
    a.cwnd = 12_000;
    let (at, _) = probe(&mut a);
    let acked = at + RTT;
    a.handle_sack(&cumulative_sack(2), acked)?;
    assert_eq!(write_and_send(&mut a, acked), [[3]]);
    let (next, sent) = probe(&mut a);
    assert_eq!(
        (next, sent),
        (acked + 3 * RTT + REORDERING_WINDOW, vec![vec![3]])
    );
    // The missing report means that the first probe repaired a loss.
    assert_eq!(a.cwnd, 6000);
    assert_eq!(a.stats.get_num_t3timeouts(), 0);
    Ok(())
}

/// The purpose of RFC 8985 section 7.3 condition 2: probes must not keep SRTT from following
/// a path that became slower, or every message would be sent twice from then on.
#[test]
fn test_early_loss_probes_measure_a_slower_path() -> Result<()> {
    let (mut a, mut now) = flight_with_measured_rtt(1)?;
    a.handle_sack(&cumulative_sack(2), now)?;
    let slower = 5 * RTT;
    for tsn in 3..=30 {
        let sent = now;
        assert_eq!(write_and_send(&mut a, now), [[tsn]]);
        let probed = a.timers.get(Timer::Probe).filter(|at| *at < sent + slower);
        if let Some(at) = probed {
            a.handle_timeout(at);
            assert_eq!(sent_tsns(&mut a, at), [[tsn]]);
        }
        now = sent + slower;
        let mut sack = cumulative_sack(tsn);
        a.handle_sack(&sack, now)?;
        if let Some(at) = probed {
            now = at + slower;
            sack.duplicate_tsn = vec![tsn];
            a.handle_sack(&sack, now)?;
        }
    }
    // SRTT passes half the new RTT with the fourth sample.
    assert_eq!(a.stats.get_num_loss_probes(), 4);
    assert!(a.rto_mgr.srtt > 450);
    assert_eq!((a.cwnd, a.stats.get_num_t3timeouts()), (2400, 0));
    Ok(())
}

/// Which transmission of a retransmitted chunk was acknowledged stays ambiguous.
#[test]
fn test_loss_probe_of_a_retransmission_measures_no_rtt() -> Result<()> {
    let (mut a, _) = flight_with_measured_rtt(1)?;
    a.outbound_queue.get_mut(2).unwrap().nsent = 2;
    let (at, _) = probe(&mut a);
    let mut sack = cumulative_sack(2);
    a.handle_sack(&sack, at + 3 * RTT)?;
    sack.duplicate_tsn = vec![2];
    a.handle_sack(&sack, at + 5 * RTT)?;
    assert_eq!(a.rto_mgr.srtt, 100);
    Ok(())
}

#[test]
fn test_loss_probe_respects_partial_reliability() -> Result<()> {
    let (mut a, _) = flight_with_measured_rtt(1)?;
    a.use_forward_tsn = true;
    a.stream(1)?
        .set_reliability_params(false, ReliabilityType::Rexmit, 0)?;
    let now = a.timers.get(Timer::Probe).expect("probe timer") - RTT;
    a.handle_sack(&cumulative_sack(2), now)?;
    assert_eq!(write_and_send(&mut a, now), [[3]]);
    assert_eq!(a.timers.get(Timer::Probe), None);
    Ok(())
}

#[test]
fn test_loss_probe_takes_the_place_of_an_earlier_t3() -> Result<()> {
    let (mut a, now) = flight_with_measured_rtt(1)?;
    let t3 = now + 3 * RTT / 2;
    a.timers.set(Timer::T3RTX, Some(t3));
    write_and_send(&mut a, now);
    assert_eq!(probe(&mut a), (t3, vec![vec![3]]));
    assert_eq!(a.stats.get_num_t3timeouts(), 0);

    // Without an answer to the probe, T3-rtx is next.
    let t3 = t3 + Duration::from_millis(a.rto_mgr.get_rto());
    assert_eq!(probe(&mut a).1, [[3]]);
    assert_eq!(a.timers.get(Timer::Probe), None);
    assert_eq!(a.poll_timeout(), Some(t3));
    a.handle_timeout(t3);
    assert_eq!(a.stats.get_num_t3timeouts(), 1);
    Ok(())
}

/// Everything in flight has expired when the probe is due at the time of T3-rtx. There is
/// nothing to probe, so T3-rtx itself has to expire. Otherwise a dead path goes unnoticed.
#[test]
fn test_t3_expires_when_there_is_nothing_to_probe() -> Result<()> {
    let (mut a, start) = flight_with_measured_rtt(1)?;
    a.handle_sack(&cumulative_sack(2), start)?;
    for _ in 0..30 {
        a.rto_mgr.set_new_rtt(700); // RTO 1000 ms, probe timeout 1400 ms
    }
    a.use_forward_tsn = true;
    a.stream(1)?
        .set_reliability_params(false, ReliabilityType::Timed, 20)?;

    // A message every 100 ms for a minute, and no answer.
    let mut now = start;
    for _ in 0..600 {
        a.stream(1)?.write(b"x")?;
        while a.poll_transmit(now).is_some() {}
        now += Duration::from_millis(100);
        while let Some(at) = a.poll_timeout().filter(|at| *at <= now) {
            a.handle_timeout(at);
            while a.poll_transmit(at).is_some() {}
        }
    }
    assert!(
        a.stats.get_num_t3timeouts() > 0,
        "RTO {}",
        a.rto_mgr.get_rto()
    );
    Ok(())
}

/// T3-rtx also sends a lost FORWARD-TSN again (RFC 3758 section 3.5 rule A5), so the probe
/// that takes its place has to do the same.
#[test]
fn test_loss_probe_sends_forward_tsn_again() -> Result<()> {
    let (mut a, start) = flight_with_measured_rtt(1)?;
    a.handle_sack(&cumulative_sack(2), start)?;
    a.use_forward_tsn = true;
    let t3 = start + 3 * RTT / 2;
    a.timers.set(Timer::T3RTX, Some(t3));

    // TSN 3 expires and is abandoned. TSN 4 is reliable.
    a.stream(1)?
        .set_reliability_params(false, ReliabilityType::Timed, 20)?;
    assert_eq!(write_and_send(&mut a, start), [[3]]);
    a.stream(1)?
        .set_reliability_params(false, ReliabilityType::Reliable, 0)?;
    a.stream(1)?.write(b"next")?;
    let forward_tsns = |a: &mut Association, now| -> Vec<u32> {
        let packets = a.gather_outbound(now).0;
        let packets = packets.iter().map(|raw| Packet::unmarshal(raw).unwrap());
        let chunks = packets.flat_map(|packet| packet.chunks);
        let forward_tsn = |c: Box<dyn Chunk + Send + Sync>| {
            let c = c.as_any().downcast_ref::<ChunkForwardTsn>()?;
            Some(c.new_cumulative_tsn)
        };
        chunks.filter_map(forward_tsn).collect()
    };
    assert_eq!(forward_tsns(&mut a, start + RTT / 2), [3]);

    a.handle_timeout(t3);
    assert_eq!(forward_tsns(&mut a, t3), [3]);
    assert_eq!(a.stats.get_num_loss_probes(), 1);
    assert_eq!(a.stats.get_num_t3timeouts(), 0);
    Ok(())
}

/// A chunk that cwnd held back leaves as the probe, and only once.
#[test]
fn test_loss_probe_can_be_the_retransmission() -> Result<()> {
    let (mut a, _) = flight_with_measured_rtt(1)?;
    a.outbound_queue.get_mut(2).unwrap().lost = true;
    a.fast_retransmit_blocked = true;
    let (at, sent) = probe(&mut a);
    assert_eq!(sent, [[2]]);
    a.handle_sack(&cumulative_sack(1), at)?;
    assert!(sent_tsns(&mut a, at).is_empty());
    Ok(())
}

#[test]
fn test_t3_ends_a_loss_probe() -> Result<()> {
    let (mut a, _) = flight_with_measured_rtt(1)?;
    probe(&mut a);
    let t3 = a.timers.get(Timer::T3RTX).expect("T3-rtx");
    a.handle_timeout(t3);
    assert_eq!(sent_tsns(&mut a, t3), [[2]]);
    assert_eq!(a.timers.get(Timer::Probe), None);
    // T3-rtx reduced cwnd already.
    a.ssthresh = 50_000;
    a.handle_sack(&cumulative_sack(2), t3 + RTT)?;
    write_and_send(&mut a, t3 + RTT);
    a.handle_sack(&cumulative_sack(3), t3 + 2 * RTT)?;
    assert_eq!(a.ssthresh, 50_000);
    Ok(())
}

fn cumulative_sack(cumulative_tsn_ack: u32) -> ChunkSelectiveAck {
    ChunkSelectiveAck {
        cumulative_tsn_ack,
        advertised_receiver_window_credit: 1_000_000,
        ..Default::default()
    }
}

fn reports_on(count: u32) -> Result<(Association, Instant)> {
    let (mut a, now) = flight_with_measured_rtt(count)?;
    a.delivery_reports = data_delivery::DeliveryReports::new(true);
    Ok((a, now))
}

#[test]
fn test_data_delivery_reports_count_lost_transmissions() -> Result<()> {
    let (mut a, start) = reports_on(3)?;
    let first_sent = start - RTT;
    let resent = start + REORDERING_WINDOW;
    a.handle_sack(&gap_sack(1, 3, 3), start)?;
    a.handle_timeout(resent);
    assert_eq!(sent_tsns(&mut a, resent), [[2], [3]]);
    let acked = resent + RTT;
    let sack = ChunkSelectiveAck {
        duplicate_tsn: vec![3],
        ..cumulative_sack(4)
    };
    a.handle_sack(&sack, acked)?;

    let report = |last_sent, acked_at, lost_transmissions| {
        Some(DataDelivery {
            first_sent,
            last_sent,
            acked_at,
            bytes: 1200,
            lost_transmissions,
        })
    };
    assert_eq!(a.poll_data_delivery(), report(first_sent, start, 0));
    assert_eq!(a.poll_data_delivery(), report(resent, acked, 1));
    // The duplicate shows that this one was not lost, only late.
    assert_eq!(a.poll_data_delivery(), report(resent, acked, 0));
    assert_eq!(a.poll_data_delivery(), None);
    Ok(())
}

/// The report for a probe comes once the duplicate report had time to arrive, even when
/// nothing else is sent.
#[test]
fn test_data_delivery_report_waits_for_the_verdict_on_a_loss_probe() -> Result<()> {
    for needed in [true, false] {
        let (mut a, _) = reports_on(1)?;
        a.cwnd = 12_000;
        let (at, _) = probe(&mut a);
        let acked = at + RTT;
        let mut sack = cumulative_sack(2);
        a.handle_sack(&sack, acked)?;
        assert_eq!(a.poll_data_delivery(), None);

        if needed {
            let (verdict, sent) = probe(&mut a);
            assert_eq!(verdict, acked + 3 * RTT + REORDERING_WINDOW);
            assert!(sent.is_empty());
        } else {
            sack.duplicate_tsn = vec![2];
            a.handle_sack(&sack, acked + RTT)?;
        }
        let report = a.poll_data_delivery().expect("report");
        assert_eq!((report.last_sent, report.acked_at), (at, acked));
        assert_eq!(report.lost_transmissions, u32::from(needed));
        assert_eq!(a.cwnd, if needed { 6000 } else { 12_000 });
    }
    Ok(())
}

/// T3-rtx ends the wait, so that a later SACK cannot change the report.
#[test]
fn test_t3_releases_the_data_delivery_report_of_a_loss_probe() -> Result<()> {
    let (mut a, _) = reports_on(1)?;
    let (at, _) = probe(&mut a);
    a.handle_sack(&cumulative_sack(2), at + RTT)?;
    write_and_send(&mut a, at + RTT);
    a.on_retransmission_timeout(Timer::T3RTX, 1);
    assert_eq!(
        a.poll_data_delivery().map(|r| r.lost_transmissions),
        Some(1)
    );
    Ok(())
}

#[test]
fn test_data_delivery_reports_are_off_by_default() -> Result<()> {
    let (mut a, _) = flight_with_measured_rtt(1)?;
    assert_eq!(a.poll_data_delivery(), None);
    let config = TransportConfig::default().with_data_delivery_reports(true);
    assert!(config.data_delivery_reports());
    assert!(!TransportConfig::default().data_delivery_reports());
    Ok(())
}

/// One duplicate report rules out one loss, also when it arrives with the acknowledgement.
#[test]
fn test_data_delivery_report_of_a_probed_retransmission() -> Result<()> {
    let (mut a, _) = reports_on(1)?;
    a.outbound_queue.get_mut(2).unwrap().nsent = 2;
    let (at, _) = probe(&mut a);
    let sack = ChunkSelectiveAck {
        duplicate_tsn: vec![2],
        ..cumulative_sack(2)
    };
    a.handle_sack(&sack, at + RTT)?;
    assert_eq!(
        a.poll_data_delivery().map(|r| r.lost_transmissions),
        Some(1)
    );
    Ok(())
}

/// A peer may take back a Gap Ack Block and acknowledge the chunk again later.
#[test]
fn test_data_delivery_is_reported_once() -> Result<()> {
    let (mut a, now) = reports_on(3)?;
    a.handle_sack(&gap_sack(1, 3, 3), now)?;
    assert!(a.poll_data_delivery().is_some());
    a.handle_sack(&cumulative_sack(1), now)?;
    a.handle_sack(&gap_sack(1, 3, 3), now)?;
    assert_eq!(a.poll_data_delivery(), None);
    a.handle_sack(&cumulative_sack(1), now)?;
    a.handle_sack(&cumulative_sack(4), now)?;
    let reports = core::iter::from_fn(|| a.poll_data_delivery());
    assert_eq!(reports.count(), 2);
    Ok(())
}
