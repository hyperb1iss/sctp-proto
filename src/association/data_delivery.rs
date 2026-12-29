//! Delivery reports for congestion control outside of SCTP.

use super::*;

/// The delivery of one DATA chunk, see
/// [`TransportConfig::with_data_delivery_reports`](crate::TransportConfig::with_data_delivery_reports).
///
/// A congestion controller for the whole path can count every transmission as a packet.
/// The last one left at `last_sent` and arrived. `lost_transmissions` earlier ones, from
/// `first_sent` on, did not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataDelivery {
    /// When the chunk was first sent.
    pub first_sent: Instant,
    /// When the chunk was last sent.
    pub last_sent: Instant,
    /// When the acknowledgement arrived.
    pub acked_at: Instant,
    /// User data bytes in the chunk.
    pub bytes: usize,
    /// Each retransmission counts as one loss, unless the peer had reported a duplicate by
    /// the time of this report.
    pub lost_transmissions: u32,
}

#[derive(Debug, Default)]
pub(super) struct DeliveryReports {
    enabled: bool,
    ready: VecDeque<DataDelivery>,
    /// The report for the last loss probe, until it is known whether that repaired a loss.
    held: Option<DataDelivery>,
}

impl DeliveryReports {
    pub(super) fn new(enabled: bool) -> Self {
        DeliveryReports {
            enabled,
            ..Default::default()
        }
    }

    /// Reports a chunk that `sack` acknowledges for the first time.
    pub(super) fn on_delivery(
        &mut self,
        c: &ChunkPayloadData,
        sack: &ChunkSelectiveAck,
        probed: Option<u32>,
        now: Instant,
    ) {
        let (true, Some(first_sent), Some(last_sent)) = (self.enabled, c.first_sent, c.since)
        else {
            return;
        };
        let probed = probed == Some(c.tsn);
        let duplicate = !probed && sack.duplicate_tsn.contains(&c.tsn);
        let report = DataDelivery {
            first_sent,
            last_sent,
            acked_at: now,
            bytes: c.user_data.len(),
            lost_transmissions: (c.nsent - 1).saturating_sub(duplicate.into()),
        };
        if probed {
            self.held = Some(report);
        } else {
            self.ready.push_back(report);
        }
    }

    /// The peer reported `duplicates` transmissions of the probed chunk.
    pub(super) fn on_probe_judged(&mut self, duplicates: u32) {
        if let Some(mut report) = self.held.take() {
            report.lost_transmissions = report.lost_transmissions.saturating_sub(duplicates);
            self.ready.push_back(report);
        }
    }
}

impl Association {
    /// The next delivery report. Always `None` unless
    /// [`TransportConfig::with_data_delivery_reports`](crate::TransportConfig::with_data_delivery_reports)
    /// turned them on.
    pub fn poll_data_delivery(&mut self) -> Option<DataDelivery> {
        self.delivery_reports.ready.pop_front()
    }
}
