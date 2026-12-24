use super::association_test::{association_with_full_window, gap_sack, sent_tsns};
use super::*;

const SSTHRESH: u32 = 1_000_000;
const RTT: Duration = Duration::from_millis(100);

/// T3-rtx expired with `count` chunks in flight. Nothing was sent again yet.
fn after_timeout(count: u32) -> (Association, Instant) {
    let mut a = association_with_full_window(count, Instant::now());
    a.max_send_message_size = 12_000;
    a.ssthresh = SSTHRESH;
    let now = expire_t3(&mut a);
    assert!(a.ssthresh < SSTHRESH);
    (a, now)
}

fn expire_t3(a: &mut Association) -> Instant {
    let at = a.timers.get(Timer::T3RTX).expect("T3-rtx");
    a.timers.stop(Timer::Probe);
    a.handle_timeout(at);
    at
}

fn sack(cumulative_tsn_ack: u32, duplicates: &[u32]) -> ChunkSelectiveAck {
    ChunkSelectiveAck {
        cumulative_tsn_ack,
        advertised_receiver_window_credit: 1_000_000,
        duplicate_tsn: duplicates.to_vec(),
        ..Default::default()
    }
}

#[test]
fn test_spurious_timeout_restores_ssthresh() -> Result<()> {
    let (mut a, now) = after_timeout(3);
    let reduced = a.ssthresh;
    assert_eq!(sent_tsns(&mut a, now), [[1]]);
    // The first transmissions arrive late. TSN 2 and 3 leave again in the meantime.
    a.handle_sack(&sack(1, &[]), now)?;
    assert_eq!(sent_tsns(&mut a, now), [[2], [3]]);
    a.handle_sack(&sack(3, &[1]), now)?;
    a.handle_sack(&sack(3, &[2]), now)?;
    assert_eq!(a.ssthresh, reduced);
    a.handle_sack(&sack(3, &[3]), now)?;
    assert_eq!(a.ssthresh, SSTHRESH);
    // Slow start continues from the present cwnd, without a burst.
    assert!(a.cwnd <= reduced);
    Ok(())
}

/// In congestion avoidance the flight size comes back, as in RFC 4015 section 3.2. A cwnd that
/// was not filled proves nothing, and neither does DATA beyond cwnd.
#[test]
fn test_spurious_timeout_restores_no_more_than_was_in_flight() -> Result<()> {
    for (cwnd, restored) in [(20_000, 12_000), (11_000, 11_000)] {
        let mut a = association_with_full_window(10, Instant::now());
        a.cwnd = cwnd;
        a.ssthresh = 5_000;
        let now = expire_t3(&mut a);
        assert_eq!(sent_tsns(&mut a, now), [[1]]);
        a.handle_sack(&sack(10, &[]), now)?;
        assert_eq!(a.ssthresh, cwnd / 2);
        a.handle_sack(&sack(10, &[1]), now)?;
        assert_eq!(a.ssthresh, restored);
    }
    Ok(())
}

/// The duplicate reports can take longer than the next timeout, which must not make the
/// reduced ssthresh the one to restore.
#[test]
fn test_spurious_timeouts_in_a_row_restore_the_first_ssthresh() -> Result<()> {
    let (mut a, now) = after_timeout(1);
    assert_eq!(sent_tsns(&mut a, now), [[1]]);
    a.handle_sack(&sack(1, &[]), now)?;
    a.stream(1)?.write(b"next")?;
    assert_eq!(sent_tsns(&mut a, now), [[2]]);

    let now = expire_t3(&mut a);
    assert_eq!(sent_tsns(&mut a, now), [[2]]);
    a.handle_sack(&sack(1, &[1]), now)?;
    a.handle_sack(&sack(2, &[]), now)?;
    assert!(a.ssthresh < SSTHRESH);
    a.handle_sack(&sack(2, &[2]), now)?;
    assert_eq!(a.ssthresh, SSTHRESH);
    Ok(())
}

/// Real loss, unclear reports and other signs of loss leave ssthresh reduced.
#[test]
fn test_other_timeouts_keep_the_reduced_ssthresh() -> Result<()> {
    type Step = fn(&mut Association, Instant) -> Result<()>;
    let cases: [(&str, Step); 7] = [
        (
            "later DATA is acknowledged without a duplicate report",
            |a, now| {
                a.handle_sack(&sack(1, &[]), now)?;
                a.stream(1)?.write(b"next")?;
                assert_eq!(sent_tsns(a, now), [[2]]);
                a.handle_sack(&sack(2, &[]), now)?;
                a.handle_sack(&sack(2, &[1]), now).map(drop)
            },
        ),
        (
            "the report comes with the first acknowledgement",
            |a, now| a.handle_sack(&sack(1, &[1]), now).map(drop),
        ),
        ("the chunk was sent three times", |a, _| {
            let now = expire_t3(a);
            assert_eq!(sent_tsns(a, now), [[1]]);
            a.handle_sack(&sack(1, &[]), now)?;
            a.handle_sack(&sack(1, &[1]), now).map(drop)
        }),
        ("the network duplicates packets", |a, now| {
            a.handle_sack(&sack(1, &[]), now)?;
            a.handle_sack(&sack(1, &[2, 1]), now).map(drop)
        }),
        ("RACK finds a loss", |a, now| {
            a.cwnd = 12_000;
            a.handle_sack(&sack(1, &[]), now)?;
            a.stream(1)?.write(&[0; 2 * 1200])?;
            assert_eq!(sent_tsns(a, now), [[2], [3]]);
            a.handle_sack(&gap_sack(1, 2, 2), now + RTT)?;
            a.handle_timeout(now + 2 * RTT);
            assert!(a.in_fast_recovery);
            a.handle_sack(&sack(1, &[1]), now + 2 * RTT).map(drop)
        }),
        ("three miss indications find a loss", |a, now| {
            a.cwnd = 12_000;
            a.handle_sack(&sack(1, &[]), now)?;
            a.stream(1)?.write(&[0; 4 * 1200])?;
            assert_eq!(sent_tsns(a, now), [[2], [3], [4], [5]]);
            for end in 2..=4 {
                a.handle_sack(&gap_sack(1, 2, end), now)?;
            }
            assert!(a.in_fast_recovery);
            a.handle_sack(&sack(1, &[1]), now).map(drop)
        }),
        ("nothing reports a duplicate", |a, now| {
            a.handle_sack(&sack(1, &[]), now).map(drop)
        }),
    ];
    for (name, step) in cases {
        let (mut a, now) = after_timeout(1);
        assert_eq!(sent_tsns(&mut a, now), [[1]]);
        step(&mut a, now)?;
        assert!(a.ssthresh < SSTHRESH, "{name}");
    }
    Ok(())
}

/// The peer never confirms DATA that was abandoned instead of sent again.
#[test]
fn test_abandoned_data_does_not_prove_a_spurious_timeout() -> Result<()> {
    let (mut a, now) = after_timeout(1);
    a.use_forward_tsn = true;
    let chunk = a.outbound_queue.get_mut(1).unwrap();
    chunk.reliability = Some((ReliabilityType::Rexmit, 0));
    assert!(sent_tsns(&mut a, now).is_empty());
    a.handle_sack(&sack(1, &[]), now)?;
    assert!(a.ssthresh < SSTHRESH);
    Ok(())
}

/// RFC 3708 section 3 rule A.4.
#[test]
fn test_network_duplicates_end_the_detection_for_good() -> Result<()> {
    let mut a = association_with_full_window(2, Instant::now());
    a.ssthresh = SSTHRESH;
    let start = a.timers.get(Timer::T3RTX).expect("T3-rtx") - RTT;
    a.handle_sack(&sack(1, &[1]), start)?;
    let now = expire_t3(&mut a);
    assert_eq!(sent_tsns(&mut a, now), [[2]]);
    a.handle_sack(&sack(2, &[]), now)?;
    a.handle_sack(&sack(2, &[2]), now)?;
    assert!(a.ssthresh < SSTHRESH);
    Ok(())
}

/// One confirmed retransmission says nothing about the rest of the flight.
#[test]
fn test_spurious_timeout_waits_for_the_whole_flight() -> Result<()> {
    let (mut a, now) = after_timeout(3);
    assert_eq!(sent_tsns(&mut a, now), [[1]]);
    a.handle_sack(&sack(1, &[]), now)?;
    a.handle_sack(&sack(1, &[1]), now)?;
    assert!(a.ssthresh < SSTHRESH);
    // The first transmissions of the others arrive before they are sent again.
    a.handle_sack(&sack(3, &[]), now)?;
    assert_eq!(a.ssthresh, SSTHRESH);
    Ok(())
}

/// `pipe_prev` of RFC 4015: in congestion avoidance the flight is larger than ssthresh.
#[test]
fn test_spurious_timeout_restores_the_flight_size() -> Result<()> {
    let mut a = association_with_full_window(12, Instant::now());
    a.ssthresh = 5000;
    expire_t3(&mut a);
    a.handle_sack(&sack(12, &[]), Instant::now())?;
    assert_eq!(a.ssthresh, 12 * 1200);
    Ok(())
}

/// The duplicate report for a loss probe is no sign of a duplicating network.
#[test]
fn test_loss_probe_does_not_end_the_detection() -> Result<()> {
    let start = Instant::now();
    let mut a = association_with_full_window(2, start);
    a.max_send_message_size = 12_000;
    a.ssthresh = SSTHRESH;
    a.handle_sack(&sack(1, &[]), start + RTT)?;
    let probe = a.timers.get(Timer::Probe).expect("probe timer");
    a.handle_timeout(probe);
    assert_eq!(sent_tsns(&mut a, probe), [[2]]);
    a.handle_sack(&sack(2, &[]), probe)?;
    a.handle_sack(&sack(2, &[2]), probe)?;

    a.stream(1)?.write(b"next")?;
    assert_eq!(sent_tsns(&mut a, probe), [[3]]);
    let now = expire_t3(&mut a);
    assert_eq!(sent_tsns(&mut a, now), [[3]]);
    a.handle_sack(&sack(3, &[]), now)?;
    a.handle_sack(&sack(3, &[3]), now)?;
    assert_eq!(a.ssthresh, SSTHRESH);
    Ok(())
}
