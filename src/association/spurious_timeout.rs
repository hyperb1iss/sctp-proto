//! Detection of T3-rtx timeouts without loss, from RFC 3708.
//!
//! When the round trip suddenly takes longer than the RTO, everything in flight is sent
//! again although nothing was lost. The peer then reports each retransmission as a
//! duplicate. After that, the lower ssthresh from the timeout has no reason left.

use rustc_hash::FxHashSet;

use super::*;

#[derive(Debug, Default)]
pub(super) struct SpuriousTimeout {
    /// The last timeout, while it is unknown whether it was spurious.
    open: Option<OpenTimeout>,
    /// The highest TSN that was ever sent more than once.
    highest_resent: Option<u32>,
    /// RFC 3708 section 3 rule A.4: once the network itself duplicated a packet, duplicate
    /// reports prove nothing for the rest of the association.
    network_duplicates: bool,
}

#[derive(Debug)]
struct OpenTimeout {
    /// The ssthresh to return to.
    ssthresh: u32,
    /// The highest TSN that was in flight.
    end: u32,
    /// Sent again since, and not reported as duplicate yet.
    unconfirmed: FxHashSet<u32>,
    /// The first TSN sent after those.
    later: u32,
}

impl SpuriousTimeout {
    /// Call before each retransmission, with the chunk as it was sent last time.
    pub(super) fn on_resend(&mut self, c: &ChunkPayloadData, my_next_tsn: u32) {
        let highest = self.highest_resent.unwrap_or(c.tsn);
        self.highest_resent = Some(if sna32gt(c.tsn, highest) {
            c.tsn
        } else {
            highest
        });

        let Some(open) = self.open.as_mut().filter(|open| sna32lte(c.tsn, open.end)) else {
            return;
        };
        open.unconfirmed.insert(c.tsn);
        open.later = my_next_tsn;
        if c.nsent > 1 {
            // Rule A.3: one report cannot vouch for two retransmissions.
            self.open = None;
        }
    }

    /// Another sign of loss, or abandoned DATA that nobody will confirm.
    pub(super) fn give_up(&mut self) {
        self.open = None;
    }

    /// Returns the ssthresh to restore once the timeout turns out to be spurious.
    fn on_sack(&mut self, sack: &ChunkSelectiveAck, previous_cumulative_tsn: u32) -> Option<u32> {
        for tsn in &sack.duplicate_tsn {
            if self
                .highest_resent
                .is_none_or(|highest| sna32gt(*tsn, highest))
            {
                self.network_duplicates = true;
                self.open = None;
            }
            // As in rule A.1, the first acknowledgement did not get through.
            let ambiguous = |open: &mut OpenTimeout| {
                open.unconfirmed.remove(tsn) && sna32gt(*tsn, previous_cumulative_tsn)
            };
            self.open.take_if(ambiguous);
        }
        let open = self.open.as_ref()?;
        if !open.unconfirmed.is_empty() {
            if sna32gte(sack.cumulative_tsn_ack, open.later) {
                // Later DATA arrived first, so a retransmission did repair a loss.
                self.open = None;
            }
            return None;
        }
        // Rule B.1: every retransmission was a duplicate. Wait for the rest of the flight.
        if sna32lt(sack.cumulative_tsn_ack, open.end) {
            return None;
        }
        self.open.take().map(|open| open.ssthresh)
    }
}

impl Association {
    /// Call on T3-rtx, before it changes cwnd and ssthresh.
    pub(super) fn on_possibly_spurious_timeout(&mut self) {
        let end = self.my_next_tsn.wrapping_sub(1);
        if let Some(open) = &mut self.spurious_timeout.open {
            // RFC 4015 section 3.1: another timeout before the first one is resolved MUST
            // NOT start over, as ssthresh is already reduced.
            open.end = end;
        } else if !self.spurious_timeout.network_duplicates {
            let in_flight = self.outbound_queue.inflight_bytes() as u32;
            self.spurious_timeout.open = Some(OpenTimeout {
                // `pipe_prev` of RFC 4015
                ssthresh: self.ssthresh.max(self.cwnd.min(in_flight)),
                end,
                unconfirmed: FxHashSet::default(),
                later: self.my_next_tsn,
            });
        }
    }

    /// RFC 4015 section 3.4 also raises cwnd. Slow start gets there without a burst.
    pub(super) fn detect_spurious_timeout(
        &mut self,
        sack: &ChunkSelectiveAck,
        previous_cumulative_tsn: u32,
    ) {
        if let Some(ssthresh) = self.spurious_timeout.on_sack(sack, previous_cumulative_tsn) {
            self.ssthresh = self.ssthresh.max(ssthresh);
            trace!("[{}] spurious T3-rtx: ssthresh={}", self.side, ssthresh);
        }
    }
}
