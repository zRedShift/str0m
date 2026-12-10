use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::format::CodecSpec;
use crate::rtp_::{Mid, Pt, TwccSeq};

pub(crate) const MAX_AGE: Duration = Duration::from_secs(2);
const BIN_MS: u64 = 100;
const WINDOW_BINS: u64 = 2_000 / BIN_MS;
// Retain the full accounting window of a still-fresh observation, including
// the current bin that may still be receiving output.
const HISTORY_BINS: usize = (2 * WINDOW_BINS + 1) as usize;

/// Current-route send-side bandwidth evidence for one outgoing video stream.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VideoEgressBudget {
    /// Estimated primary video budget after tracked audio and RTX RTP body costs.
    pub net_video_bps: u32,
    /// Local arrival time of the TWCC observation that established this estimate.
    pub measured_at: Instant,
    /// Identity of the nominated sending path for the lifetime of this Rtc.
    pub route_epoch: u64,
    /// Combined send-side bandwidth estimate in RTP body bits per second.
    pub raw_rtp_payload_bps: u32,
    /// Loss in the retained, reported TWCC records on this path at the observation time.
    pub loss: f32,
}

/// What the new feedback established about the sender's estimated video budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressEstimateEvidence {
    /// New delay variation signalled overuse and the delay estimate bound a reduction.
    DelayOveruse,
    /// A new loss-controller decrease bound the combined estimate.
    LossReduction,
    /// A corroborated probe raised the combined estimate. The passive observer does not emit this.
    ProbeHeadroom,
    /// A throughput observation with no binding-capacity evidence. It can be application limited.
    ObservedThroughput,
}

impl EgressEstimateEvidence {
    /// Whether the feedback established a binding reduction in the sender's estimate.
    pub const fn is_congestion(self) -> bool {
        matches!(self, Self::DelayOveruse | Self::LossReduction)
    }
}

/// A current-route budget and the evidence from the TWCC report that produced it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QualifiedVideoEgressBudget {
    /// Estimated payload budget and the original observation timestamp.
    pub budget: VideoEgressBudget,
    /// Does not treat an ordinary application-limited measurement as a capacity ceiling.
    pub evidence: EgressEstimateEvidence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PacketKind {
    Video(Mid),
    Audio,
    Rtx,
    Padding,
}

#[derive(Default, Clone, Copy)]
struct CostBin {
    index: u64,
    bytes: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct PrimaryAck {
    pub mid: Mid,
    pub pt: Pt,
    pub seq: TwccSeq,
    pub sent_at: Instant,
}

#[derive(Clone, Copy)]
struct PrimaryScope {
    pt: Pt,
    codec: CodecSpec,
    negotiated_codec: Option<CodecSpec>,
    first_seq: TwccSeq,
}

pub(crate) struct EgressDecision {
    pub(crate) raw_bps: u32,
    pub(crate) loss: f32,
    pub(crate) evidence: EgressEstimateEvidence,
}

#[derive(Clone, Copy)]
struct Observation {
    primary: PrimaryAck,
    measured_at: Instant,
    raw_bps: u32,
    loss: f32,
    evidence: EgressEstimateEvidence,
}

pub(crate) struct EgressBudget {
    epoch: u64,
    origin: Option<Instant>,
    cost: [CostBin; HISTORY_BINS],
    primary_scope: HashMap<Mid, PrimaryScope>,
    negotiated_primary_codecs: HashMap<Mid, Vec<(Pt, CodecSpec)>>,
    latest_primary: Option<PrimaryAck>,
    latest: Option<Observation>,
    latest_decisive: Option<Observation>,
}

impl EgressBudget {
    pub(crate) fn new() -> Self {
        Self {
            epoch: 0,
            origin: None,
            cost: [CostBin::default(); HISTORY_BINS],
            primary_scope: HashMap::new(),
            negotiated_primary_codecs: HashMap::new(),
            latest_primary: None,
            latest: None,
            latest_decisive: None,
        }
    }

    pub(crate) fn start_route(&mut self, now: Instant) {
        self.epoch += 1;
        self.origin = Some(now);
        self.cost.fill(CostBin::default());
        self.primary_scope.clear();
        self.clear_observation();
    }

    pub(crate) fn record_primary_send(&mut self, mid: Mid, pt: Pt, codec: CodecSpec, seq: TwccSeq) {
        let negotiated_codec = match self.negotiated_primary_codecs.get(&mid) {
            Some(allowed) => {
                let Some(codec) = Self::negotiated_codec(allowed, pt) else {
                    return;
                };
                Some(codec)
            }
            None => None,
        };
        if self.primary_scope.get(&mid).is_none_or(|scope| {
            scope.pt != pt || scope.codec != codec || scope.negotiated_codec != negotiated_codec
        }) {
            self.primary_scope.insert(
                mid,
                PrimaryScope {
                    pt,
                    codec,
                    negotiated_codec,
                    first_seq: seq,
                },
            );
        }
    }

    pub(crate) fn forget_primary(&mut self, mid: Mid) {
        self.primary_scope.remove(&mid);
    }

    pub(crate) fn update_negotiated_primary_codecs(
        &mut self,
        codecs: HashMap<Mid, Vec<(Pt, CodecSpec)>>,
        has_media: impl Fn(Mid) -> bool,
    ) {
        self.negotiated_primary_codecs
            .retain(|mid, _| has_media(*mid));
        // A formerly negotiated MID that is absent must not become Direct API
        // for observation purposes. Unrelated changes leave matching formats live.
        for (mid, allowed) in &mut self.negotiated_primary_codecs {
            if !codecs.contains_key(mid) {
                allowed.clear();
            }
        }
        self.negotiated_primary_codecs.extend(codecs);
        self.primary_scope.retain(|mid, scope| {
            if !has_media(*mid) {
                return false;
            }
            match self.negotiated_primary_codecs.get(mid) {
                Some(allowed) => scope
                    .negotiated_codec
                    .is_some_and(|old| Self::negotiated_codec(allowed, scope.pt) == Some(old)),
                None => scope.negotiated_codec.is_none(),
            }
        });
    }

    fn negotiated_codec(allowed: &[(Pt, CodecSpec)], pt: Pt) -> Option<CodecSpec> {
        let mut matches = allowed
            .iter()
            .filter_map(|(candidate, codec)| (*candidate == pt).then_some(*codec));
        let codec = matches.next()?;
        // A contradictory SDP mapping cannot qualify an observation.
        matches.all(|other| other == codec).then_some(codec)
    }

    pub(crate) fn permits_primary_pt(&self, mid: Mid, pt: Pt) -> bool {
        self.negotiated_primary_codecs
            .get(&mid)
            .is_none_or(|allowed| Self::negotiated_codec(allowed, pt).is_some())
    }

    fn scope_for_ack(&self, ack: PrimaryAck) -> Option<PrimaryScope> {
        self.primary_scope
            .get(&ack.mid)
            .copied()
            .filter(|scope| scope.pt == ack.pt && ack.seq >= scope.first_seq)
    }

    pub(crate) fn acknowledges_current_primary(&self, ack: PrimaryAck) -> bool {
        self.scope_for_ack(ack).is_some()
    }

    pub(crate) fn route_epoch(&self) -> Option<u64> {
        self.origin.map(|_| self.epoch)
    }

    pub(crate) fn clear_observation(&mut self) {
        self.latest_primary = None;
        self.latest = None;
        self.latest_decisive = None;
    }

    pub(crate) fn record(&mut self, now: Instant, kind: PacketKind, twcc: bool, size: usize) {
        // RTP without TWCC competes with the measured service but its bytes
        // cannot be deducted from an estimate of the tracked body domain.
        if !twcc || !matches!(kind, PacketKind::Audio | PacketKind::Rtx) {
            return;
        }
        let Some(index) = self.bin(now) else { return };
        let bin = &mut self.cost[index as usize % HISTORY_BINS];
        if bin.index != index {
            *bin = CostBin { index, bytes: 0 };
        }
        bin.bytes = bin.bytes.saturating_add(size as u64);
    }

    pub(crate) fn observe(
        &mut self,
        primary: Option<PrimaryAck>,
        now: Instant,
        decision: Option<EgressDecision>,
    ) {
        let primary = primary.filter(|primary| {
            self.primary_is_fresh(*primary, now)
                && self
                    .latest_primary
                    .is_none_or(|prior| primary.seq > prior.seq)
        });
        if primary.is_some() {
            self.latest_primary = primary;
        }

        let Some(EgressDecision {
            raw_bps,
            loss,
            evidence,
        }) = decision
        else {
            return;
        };
        if raw_bps == 0 || !(0.0..=1.0).contains(&loss) {
            return;
        }
        let Some(witness) = primary else { return };
        let observation = Observation {
            primary: witness,
            measured_at: now,
            raw_bps,
            loss,
            evidence,
        };
        if self
            .latest
            .is_none_or(|previous| now >= previous.measured_at)
        {
            self.latest = Some(observation);
        }
        self.observe_decisive(observation);
    }

    fn observe_decisive(&mut self, observation: Observation) {
        let Observation {
            measured_at,
            evidence,
            ..
        } = observation;
        if evidence.is_congestion()
            && self
                .latest_decisive
                .is_none_or(|previous| measured_at >= previous.measured_at)
        {
            // A slower policy poll must be able to see the decision even if
            // another ordinary throughput window completes first.
            self.latest_decisive = Some(observation);
        }
    }

    fn primary_is_fresh(&self, primary: PrimaryAck, now: Instant) -> bool {
        self.acknowledges_current_primary(primary)
            && self.origin.is_some_and(|start| primary.sent_at >= start)
            && now
                .checked_duration_since(primary.sent_at)
                .is_some_and(|age| age < MAX_AGE)
    }

    pub(crate) fn get_qualified(
        &self,
        now: Instant,
        not_before: Instant,
        accepts_primary: impl Fn(Mid, Pt, CodecSpec) -> bool,
    ) -> Option<QualifiedVideoEgressBudget> {
        [self.latest_decisive, self.latest]
            .into_iter()
            .flatten()
            .filter(|observation| {
                let primary = observation.primary;
                self.scope_for_ack(primary)
                    .is_some_and(|scope| accepts_primary(primary.mid, primary.pt, scope.codec))
            })
            .find_map(|observation| {
                Some(QualifiedVideoEgressBudget {
                    budget: self.for_observation(observation, now, not_before)?,
                    evidence: observation.evidence,
                })
            })
    }

    fn for_observation(
        &self,
        observation: Observation,
        now: Instant,
        not_before: Instant,
    ) -> Option<VideoEgressBudget> {
        if observation.primary.sent_at < not_before
            || now.checked_duration_since(observation.measured_at)? >= MAX_AGE
        {
            return None;
        }
        let origin = self.origin?;
        let end = self.bin(observation.measured_at)?;
        // Exclude fractional cutoff and observation bins. This keeps old
        // costs outside a new scope and new sends outside a frozen estimate.
        let cutoff = not_before
            .saturating_duration_since(origin)
            .as_nanos()
            .div_ceil(u128::from(BIN_MS) * 1_000_000);
        let start = end
            .saturating_sub(WINDOW_BINS)
            .max(u64::try_from(cutoff).ok()?);
        let count = end.checked_sub(start).filter(|count| *count > 0)?;
        let bytes: u128 = (start..end)
            .map(|index| {
                let bin = self.cost[index as usize % HISTORY_BINS];
                if bin.index == index {
                    u128::from(bin.bytes)
                } else {
                    0
                }
            })
            .sum();
        let cost_bps = bytes * 8_000 / (u128::from(count) * u128::from(BIN_MS));
        let net_video_bps = observation
            .raw_bps
            .saturating_sub(u32::try_from(cost_bps).unwrap_or(u32::MAX));
        Some(VideoEgressBudget {
            net_video_bps,
            measured_at: observation.measured_at,
            route_epoch: self.epoch,
            raw_rtp_payload_bps: observation.raw_bps,
            loss: observation.loss,
        })
    }

    fn bin(&self, now: Instant) -> Option<u64> {
        let elapsed = now.checked_duration_since(self.origin?)?;
        u64::try_from(elapsed.as_millis() / u128::from(BIN_MS)).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn video_codec(codec: crate::format::Codec) -> CodecSpec {
        CodecSpec {
            codec,
            clock_rate: crate::rtp_::Frequency::NINETY_KHZ,
            channels: None,
            format: Default::default(),
        }
    }

    #[test]
    fn passive_scope_fences_same_mid_pt_and_codec_reuse() {
        let start = Instant::now();
        let mid = Mid::from("v0");
        let old_pt = Pt::from(96);
        let next_pt = Pt::from(97);
        let vp8 = video_codec(crate::format::Codec::Vp8);
        let h264 = video_codec(crate::format::Codec::H264);
        let mut budget = EgressBudget::new();
        budget.start_route(start);
        let at = start + Duration::from_millis(200);
        let observe = |budget: &mut EgressBudget, pt, seq, when| {
            budget.observe(
                Some(PrimaryAck {
                    mid,
                    pt,
                    seq,
                    sent_at: start,
                }),
                when,
                Some(EgressDecision {
                    raw_bps: 1_000_000,
                    loss: 0.0,
                    evidence: EgressEstimateEvidence::ObservedThroughput,
                }),
            );
        };
        let read = |budget: &EgressBudget| {
            budget.get_qualified(at + Duration::from_millis(20), start, |_, _, _| true)
        };
        budget.record_primary_send(mid, old_pt, vp8, 10u64.into());
        observe(&mut budget, old_pt, 10u64.into(), at);
        assert!(read(&budget).is_some());

        budget.record_primary_send(mid, next_pt, h264, 12u64.into());
        observe(
            &mut budget,
            old_pt,
            11u64.into(),
            at + Duration::from_millis(1),
        );
        assert!(read(&budget).is_none());
        observe(
            &mut budget,
            next_pt,
            12u64.into(),
            at + Duration::from_millis(2),
        );
        assert!(read(&budget).is_some());

        budget.record_primary_send(mid, old_pt, vp8, 14u64.into());
        observe(
            &mut budget,
            old_pt,
            11u64.into(),
            at + Duration::from_millis(3),
        );
        assert!(read(&budget).is_none());
        observe(
            &mut budget,
            old_pt,
            14u64.into(),
            at + Duration::from_millis(4),
        );
        assert!(read(&budget).is_some());

        budget.record_primary_send(mid, old_pt, h264, 16u64.into());
        observe(
            &mut budget,
            old_pt,
            15u64.into(),
            at + Duration::from_millis(5),
        );
        assert!(read(&budget).is_none());
        observe(
            &mut budget,
            old_pt,
            16u64.into(),
            at + Duration::from_millis(6),
        );
        assert!(read(&budget).is_some());
    }

    #[test]
    fn passive_budget_uses_primary_ack_cost_and_observation_lifetime() {
        let start = Instant::now();
        let mid = Mid::from("v0");
        let wrong_mid = Mid::from("v1");
        let at = start + Duration::from_millis(200);
        let mut budget = EgressBudget::new();
        budget.start_route(start);
        budget.record(start, PacketKind::Audio, true, 1_000);
        budget.record(start, PacketKind::Rtx, true, 500);
        budget.record(start, PacketKind::Audio, false, 20_000);
        budget.record(start, PacketKind::Padding, true, 20_000);
        let pt = Pt::from(96);
        let codec = video_codec(crate::format::Codec::Vp8);
        budget.record_primary_send(mid, pt, codec, 1u64.into());
        let primary = PrimaryAck {
            mid,
            pt,
            seq: 1u64.into(),
            sent_at: start,
        };
        let decision = || EgressDecision {
            raw_bps: 1_000_000,
            loss: 0.0,
            evidence: EgressEstimateEvidence::ObservedThroughput,
        };

        budget.observe(None, at, Some(decision()));
        assert!(budget.get_qualified(at, start, |_, _, _| true).is_none());
        budget.observe(Some(primary), at, Some(decision()));
        let read =
            |budget: &EgressBudget, now| budget.get_qualified(now, start, |m, _, _| m == mid);
        let exact = read(&budget, at).unwrap();
        assert_eq!(exact.budget.net_video_bps, 940_000);
        assert_eq!(exact.budget.measured_at, at);
        assert!(
            budget
                .get_qualified(at, start, |m, _, _| m == wrong_mid)
                .is_none()
        );
        assert!(budget.get_qualified(at, at, |_, _, _| true).is_none());

        budget.observe(
            Some(primary),
            at + Duration::from_millis(25),
            Some(decision()),
        );
        assert_eq!(read(&budget, at + Duration::from_millis(25)), Some(exact));
        assert!(read(&budget, at + MAX_AGE).is_none());
        budget.start_route(at);
        budget.observe(Some(primary), at, Some(decision()));
        assert!(read(&budget, at).is_none());
    }
}
