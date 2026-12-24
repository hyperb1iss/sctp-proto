//! Loss detection by time (RACK), from RFC 8985 section 6.
//!
//! Three miss indications need three later chunks to arrive, which a small message never
//! has. RACK calls a chunk lost once a chunk sent after it was delivered and a short time
//! for reordering has passed. That also covers retransmissions, which the three-miss rule
//! never counts. Lost chunks leave as fast retransmissions.

use super::*;

/// Lower bound of the reordering window: the clock granularity of RTT samples.
const MIN_REORDERING_WINDOW: Duration = Duration::from_millis(1);

/// Upper bound of the reordering window: the smoothed RTT.
const MAX_WINDOW_QUARTERS: u32 = 4;

/// State of RFC 8985 section 5.3.
#[derive(Debug, Default)]
pub(super) struct Rack {
    /// The most recently sent chunk that was delivered: when it was sent, and its TSN.
    latest: Option<(Instant, u32)>,
    /// The RTT of the last delivery.
    rtt: Duration,
    /// The smallest RTT of a chunk that was sent once.
    min_rtt: Option<Duration>,
    /// The reordering window, in quarters of the RTT.
    pub(super) window_quarters: Option<u32>,
    /// Ends the round trip in which the window grew, as the next TSN at that time.
    round_end: Option<u32>,
    /// How many recoveries the window stays that wide.
    recoveries_left: u32,
}

impl Rack {
    /// RFC 8985 section 6.2 steps 1 and 2, for a chunk that was acknowledged just now.
    pub(super) fn on_delivery(&mut self, c: &ChunkPayloadData, now: Instant) {
        let Some(sent) = c.since else {
            return;
        };
        let rtt = now.saturating_duration_since(sent);
        if c.nsent == 1 {
            self.min_rtt = Some(self.min_rtt.map_or(rtt, |min| min.min(rtt)));
        } else if self.min_rtt.is_some_and(|min| rtt < min) {
            // Too early for the retransmission: an earlier transmission arrived.
            return;
        }
        self.rtt = rtt;
        if self
            .latest
            .is_none_or(|latest| sent_after((sent, c.tsn), latest))
        {
            self.latest = Some((sent, c.tsn));
        }
    }

    /// RFC 8985 section 6.2 step 4. A duplicate report means that a chunk was sent again too
    /// early, so the window grows, once per round trip.
    pub(super) fn on_sack(&mut self, sack: &ChunkSelectiveAck, my_next_tsn: u32) {
        self.round_end
            .take_if(|end| sna32gte(sack.cumulative_tsn_ack.wrapping_add(1), *end));
        if sack.duplicate_tsn.is_empty() {
            return;
        }
        let quarters = self.window_quarters.get_or_insert(1);
        if self.round_end.is_none() {
            self.round_end = Some(my_next_tsn);
            self.recoveries_left = 16;
            *quarters = MAX_WINDOW_QUARTERS.min(*quarters + 1);
        }
    }

    pub(super) fn on_recovery_end(&mut self) {
        self.recoveries_left = self.recoveries_left.saturating_sub(1);
        if self.recoveries_left == 0 {
            self.window_quarters = self.window_quarters.and(Some(1));
        }
    }

    /// RFC 8985 section 6.2 step 4: "if some reordering has been observed, then RACK does not
    /// trigger fast recovery based on DupThresh", which is three miss indications here.
    pub(super) fn reordering_seen(&self) -> bool {
        self.window_quarters > Some(1)
    }
}

/// Whether `a` was sent after `b`. Chunks sent at the same time left in TSN order.
fn sent_after(a: (Instant, u32), b: (Instant, u32)) -> bool {
    a.0 > b.0 || (a.0 == b.0 && sna32gt(a.1, b.1))
}

impl Association {
    /// RFC 8985 section 6.2 step 4 starts at a quarter of the minimum RTT and stops at the
    /// smoothed RTT. A quarter of the smoothed RTT is never less, and tolerates more jitter.
    ///
    /// Not every peer reports duplicates. Without them nothing would tell that the window is
    /// too small, so it starts at the maximum until the first report.
    pub(super) fn reordering_window(&self) -> Duration {
        let quarters = self.rack.window_quarters.unwrap_or(MAX_WINDOW_QUARTERS);
        let window = self.rto_mgr.srtt.saturating_mul(250 * u64::from(quarters));
        Duration::from_micros(window).max(MIN_REORDERING_WINDOW)
    }

    /// RFC 8985 section 6.2 step 5. Runs after each SACK and when the Rack timer expires.
    pub(super) fn detect_losses(&mut self, now: Instant) {
        self.timers.stop(Timer::Rack);
        let Some(latest) = self.rack.latest else {
            return;
        };
        let window = self.rack.rtt + self.reordering_window();

        let mut lost = false;
        let mut lost_retransmission: Option<Instant> = None;
        let mut undecided_until: Option<Instant> = None;
        let mut tsn = self.cumulative_tsn_ack_point;
        for _ in 0..self.outbound_queue.inflight_len() {
            tsn = tsn.wrapping_add(1);
            let Some(c) = self.outbound_queue.get_mut(tsn) else {
                break;
            };
            let Some(sent) = c.since else {
                continue;
            };
            if !sent_after(latest, (sent, tsn)) {
                if c.nsent == 1 {
                    // Higher TSNs left even later.
                    break;
                }
                continue;
            }
            if c.acked || c.abandoned || c.lost || c.retransmit {
                continue;
            }
            if now < sent + window {
                undecided_until = undecided_until.max(Some(sent + window));
                continue;
            }

            trace!("[{}] RACK: lost tsn={} sent={}", self.side, tsn, c.nsent);
            c.lost = true;
            lost = true;
            if c.nsent > 1 {
                lost_retransmission = lost_retransmission.max(Some(sent));
            }
        }
        self.timers.set(Timer::Rack, undecided_until);

        if lost {
            self.will_retransmit_fast = true;
            self.on_loss_detected(lost_retransmission, now);
        }
    }

    /// RFC 9260 section 7.2.4 reduces cwnd once per Fast Recovery. RFC 8985 section 9.3:
    /// losing a retransmission is another sign of congestion and MUST reduce it again. All
    /// retransmissions sent since the last reduction count as one.
    fn on_loss_detected(&mut self, lost_retransmission: Option<Instant>, now: Instant) {
        if !self.in_fast_recovery {
            self.in_fast_recovery = true;
            self.fast_retransmit_ignores_cwnd = true;
            self.fast_recover_exit_point = self.my_next_tsn.wrapping_sub(1);
        } else if lost_retransmission.is_none() || lost_retransmission < self.cwnd_reduced_at {
            return;
        }
        self.ssthresh = core::cmp::max(self.cwnd / 2, 4 * self.mtu);
        self.cwnd = core::cmp::min(self.cwnd, self.ssthresh);
        self.partial_bytes_acked = 0;
        self.cwnd_reduced_at = Some(now);
        trace!(
            "[{}] updated cwnd={} ssthresh={} (RACK)",
            self.side, self.cwnd, self.ssthresh
        );
    }
}
