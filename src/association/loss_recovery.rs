//! Loss detection by time (RACK) and tail loss probes (TLP), from RFC 8985.
//!
//! Three miss indications need three later chunks to arrive, which a small message never
//! has. RACK calls a chunk lost once a chunk sent after it was delivered and a short time
//! for reordering has passed. That also covers retransmissions, which the three-miss rule
//! never counts. Lost chunks leave as fast retransmissions.
//!
//! When the last chunks of a flight are lost, nothing sent later can arrive. After two RTTs
//! of silence the highest TSN is sent again. The SACK for that probe tells RACK about the rest.
//!
//! RFC 8985 sends one probe and leaves the rest to the RTO. Its lower bound is many round trips
//! on a short path, and a full queue or a policer often drops the probe as well. So the probe is
//! repeated until T3-rtx, each time after twice the wait, like the probe timeout of RFC 9002
//! section 6.2. That ends with new DATA, whose acknowledgement tells RACK the same.

use super::*;

/// Lower bound of the reordering window: the clock granularity of RTT samples.
const MIN_REORDERING_WINDOW: Duration = Duration::from_millis(1);

/// Upper bound of the reordering window: the smoothed RTT.
const MAX_WINDOW_QUARTERS: u32 = 4;

/// Lower bound of the probe timeout, against timer granularity and scheduling delays.
const MIN_PROBE_TIMEOUT: Duration = Duration::from_millis(10);

/// State of RFC 8985 section 5.3 for RACK.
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
    /// early, so the window grows, once per round trip. A report for `probe` says nothing about
    /// reordering.
    pub(super) fn on_sack(
        &mut self,
        sack: &ChunkSelectiveAck,
        probe: Option<u32>,
        my_next_tsn: u32,
    ) {
        self.round_end
            .take_if(|end| sna32gte(sack.cumulative_tsn_ack.wrapping_add(1), *end));
        if sack.duplicate_tsn.is_empty() {
            return;
        }
        let quarters = self.window_quarters.get_or_insert(1);
        let too_early = sack.duplicate_tsn.iter().any(|tsn| Some(*tsn) != probe);
        if too_early && self.round_end.is_none() {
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

/// State of RFC 8985 section 5.3 for tail loss probes.
#[derive(Debug, Default)]
pub(super) struct LossProbe {
    /// The probe timer expired.
    pub(super) due: bool,
    /// The last probe, until it is known whether that repaired a loss.
    last: Option<Probe>,
    /// The TSN of the last probe. Its repetitions may be reported as duplicates later on.
    last_tsn: Option<u32>,
    /// An RTT was measured, so there is a probe timeout.
    pub(super) rtt_measured: bool,
}

impl LossProbe {
    pub(super) fn tsn(&self) -> Option<u32> {
        self.last.as_ref().map(|last| last.tsn)
    }

    pub(super) fn last_tsn(&self) -> Option<u32> {
        self.last_tsn
    }

    /// The probe nobody answered yet.
    fn unanswered(&self) -> Option<&Probe> {
        self.last.as_ref().filter(|last| last.acked.is_none())
    }
}

#[derive(Debug)]
struct Probe {
    tsn: u32,
    /// When this TSN was sent the last time before the probe.
    before: Instant,
    /// The acknowledgement for that time would measure the RTT.
    measures_rtt: bool,
    /// Each time the probe was sent. T3-rtx keeps this short.
    sent: Vec<Instant>,
    /// How many of those the peer reported as duplicates.
    duplicates: usize,
    /// When the TSN was acknowledged.
    acked: Option<Instant>,
}

impl Probe {
    /// If only the transmission before the probe was acknowledged so far, the report for each
    /// probe follows by the time between the two. Without it, something was lost.
    fn next_report(&self) -> Option<Instant> {
        let sent = self.sent.get(self.duplicates)?;
        Some(self.acked? + sent.saturating_duration_since(self.before))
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
        self.reduce_cwnd(now);
    }

    fn reduce_cwnd(&mut self, now: Instant) {
        self.spurious_timeout.give_up();
        self.ssthresh = core::cmp::max(self.cwnd / 2, 4 * self.mtu);
        self.cwnd = core::cmp::min(self.cwnd, self.ssthresh);
        self.partial_bytes_acked = 0;
        self.cwnd_reduced_at = Some(now);
        trace!(
            "[{}] updated cwnd={} ssthresh={} (RACK)",
            self.side, self.cwnd, self.ssthresh
        );
    }

    /// Starts the probe timer after new DATA, a fast retransmission, a probe or an
    /// acknowledgement.
    ///
    /// RFC 8985 section 7.2 schedules no probe in Fast Recovery or with gaps, where TCP has
    /// other ways to repair a tail. Here a lost retransmission at the tail would wait for
    /// T3-rtx, so it is probed as well. The I bit on the last chunk of a burst makes an
    /// allowance for a delayed SACK unnecessary.
    pub(super) fn schedule_loss_probe(&mut self, now: Instant) {
        let timeout = Duration::from_millis(2 * self.rto_mgr.srtt).max(MIN_PROBE_TIMEOUT);
        let t3 = self.timers.get(Timer::T3RTX);
        if let Some(last) = self.loss_probe.unanswered() {
            let wait = timeout.saturating_mul(1 << last.sent.len().min(16));
            let at = self.loss_probe_candidate(now).and_then(|tsn| {
                // A fast retransmission may have followed the probe.
                let at = self.outbound_queue.get(tsn)?.since? + wait;
                // T3-rtx is not postponed again, and has to leave time for the answer.
                (at + timeout <= t3?).then_some(at)
            });
            self.timers.set(Timer::Probe, at);
            return;
        }
        let next = self.loss_probe_candidate(now).map(|_| now + timeout);
        let verdict = self.loss_probe_verdict();
        // Section 7.2: "if the time at which an RTO would fire [...] is sooner than the computed
        // time for the PTO, then the sender schedules a TLP to be sent at that RTO time".
        let next = next.map(|at| t3.map_or(at, |t3| at.min(t3)));
        let at = next.max(verdict).filter(|at| t3.is_none_or(|t3| *at <= t3));
        self.timers.set(Timer::Probe, at);
    }

    /// When the last probe counts as having repaired a loss, once its TSN was acknowledged.
    pub(super) fn loss_probe_verdict(&self) -> Option<Instant> {
        let last = self.loss_probe.last.as_ref()?;
        Some(last.next_report()? + self.reordering_window())
    }

    /// The highest outstanding TSN. While nobody answered the last probe, that is only the same
    /// one again. Repeating it after new DATA would keep that DATA from measuring the RTT (RFC
    /// 9260 section 6.3.1 rule C5), and on a path that became slower, probes would never stop.
    ///
    /// RFC 8985 section 7.3 also waits for an RTT measurement since the last probe, so that
    /// probes cannot keep SRTT from following a slower path. After one repaired loss, the next
    /// small message would then go without a probe. Here a probe that was sent too early
    /// measures the RTT itself, see `judge_loss_probe`.
    pub(super) fn loss_probe_candidate(&self, now: Instant) -> Option<u32> {
        if !self.loss_probe.rtt_measured {
            return None;
        }
        let tsn = self.outbound_queue.highest_outstanding_tsn()?;
        let last = self.loss_probe.unanswered();
        if last.is_some_and(|last| last.tsn != tsn) {
            return None;
        }
        let c = self.outbound_queue.get(tsn)?;
        (!self.may_not_retransmit(c, now)).then_some(tsn)
    }

    /// RFC 8985 section 7.3. A probe may exceed cwnd by one packet.
    pub(super) fn gather_outbound_loss_probe(
        &mut self,
        mut raw_packets: Vec<Bytes>,
        now: Instant,
    ) -> Vec<Bytes> {
        if !core::mem::take(&mut self.loss_probe.due) {
            return raw_packets;
        }
        if let Some(verdict) = self.loss_probe_verdict() {
            if now < verdict {
                // The acknowledgement or a report only just came.
                self.schedule_loss_probe(now);
                return raw_packets;
            }
            self.on_loss_repaired_by_probe(now);
        }
        let Some(tsn) = self.loss_probe_candidate(now) else {
            return raw_packets;
        };
        self.stats.inc_loss_probes();

        let c = self.outbound_queue.get_mut(tsn).unwrap();
        let repeated = self.loss_probe.last.is_some();
        let last = self.loss_probe.last.get_or_insert(Probe {
            tsn,
            before: c.since.unwrap_or(now),
            measures_rtt: c.nsent == 1,
            sent: vec![],
            duplicates: 0,
            acked: None,
        });
        last.sent.push(now);
        self.loss_probe.last_tsn = Some(tsn);
        self.spurious_timeout.on_resend(c, self.my_next_tsn);
        // No TSN above this one is outstanding, so the others may still measure the RTT (RFC 9260
        // section 6.3.1 rule C5).
        c.nsent += 1;
        c.since = Some(now);
        c.lost = false;
        c.retransmit = false;
        trace!("[{}] loss probe: tsn={} sent={}", self.side, tsn, c.nsent);
        let chunks = vec![c.clone()];
        for p in &self.bundle_data_chunks_into_packets(chunks) {
            if let Ok(raw) = p.marshal() {
                raw_packets.push(raw);
            } else {
                warn!("[{}] failed to serialize a loss probe", self.side);
            }
        }
        if !repeated {
            self.timers.start(Timer::T3RTX, now, self.rto_mgr.get_rto());
        }
        self.schedule_loss_probe(now);
        // T3-rtx would also have sent a lost FORWARD-TSN again (RFC 3758 section 3.5 rule A5).
        self.will_send_forward_tsn |= self.use_forward_tsn;
        raw_packets
    }

    /// RFC 8985 section 7.4.2: a duplicate report shows that the probe was not needed. If
    /// later DATA is acknowledged without one, the probe repaired a loss. If it was repeated,
    /// that takes a report for each time.
    pub(super) fn judge_loss_probe(&mut self, sack: &ChunkSelectiveAck, now: Instant) {
        let Some(last) = &mut self.loss_probe.last else {
            return;
        };
        let reports = sack.duplicate_tsn.iter().filter(|tsn| **tsn == last.tsn);
        let reports = reports.count();
        last.duplicates += reports;
        // As the acknowledgement for the first transmission got lost, a later one took its place.
        last.measures_rtt &= last.acked.is_some() || reports == 0;
        if last.duplicates >= last.sent.len() {
            // An acknowledgement before the duplicates arrived was for the transmission before
            // the probe, which was only late. So it is not ambiguous, unlike in RFC 9260 section
            // 6.3.1 rule C5, and measures the RTT.
            if let (Some(acked), true) = (last.acked, last.measures_rtt) {
                let rtt = acked.saturating_duration_since(last.before);
                self.rto_mgr.set_new_rtt(rtt.as_millis() as u64);
            }
            self.end_loss_probe();
        } else if sna32gt(sack.cumulative_tsn_ack, last.tsn) {
            self.on_loss_repaired_by_probe(now);
        } else if last.acked.is_none() {
            let chunk = self.outbound_queue.get(last.tsn);
            if sack.cumulative_tsn_ack == last.tsn || chunk.is_some_and(|c| c.acked) {
                last.acked = Some(now);
            }
        }
    }

    fn end_loss_probe(&mut self) {
        let duplicates = self
            .loss_probe
            .last
            .take()
            .map_or(0, |last| last.duplicates as u32);
        self.delivery_reports.on_probe_judged(duplicates);
    }

    fn on_loss_repaired_by_probe(&mut self, now: Instant) {
        self.end_loss_probe();
        if !self.in_fast_recovery {
            self.reduce_cwnd(now);
        }
    }

    /// T3-rtx sends everything outstanding again and reduces cwnd further.
    pub(super) fn cancel_loss_probe(&mut self) {
        self.timers.stop(Timer::Probe);
        self.loss_probe.due = false;
        self.end_loss_probe();
    }
}
