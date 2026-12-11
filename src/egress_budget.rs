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
    /// A corroborated ordinary or confirmed legacy probe raised the measured budget.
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

/// What an outgoing RTP packet carries, determined before SRTP protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PacketKind {
    /// Original video on this media section.
    Video(Mid),
    /// Original audio.
    Audio,
    /// RTP repair on the retransmission stream.
    Rtx,
    /// RTP padding, including padding on a probe stream.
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
    verification_cluster: Option<crate::rtp_::TwccClusterId>,
    revalidated: bool,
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
    latest_independent_primary: Option<(PrimaryAck, Instant, bool)>,
    latest_primary: Option<PrimaryAck>,
    latest: Option<Observation>,
    latest_decisive: Option<Observation>,
    verified: Option<Observation>,
}

impl EgressBudget {
    pub(crate) fn new() -> Self {
        Self {
            epoch: 0,
            origin: None,
            cost: [CostBin::default(); HISTORY_BINS],
            primary_scope: HashMap::new(),
            negotiated_primary_codecs: HashMap::new(),
            latest_independent_primary: None,
            latest_primary: None,
            latest: None,
            latest_decisive: None,
            verified: None,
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
                    self.primary_scope.remove(&mid);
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

    pub(crate) fn route_started_at(&self) -> Option<Instant> {
        self.origin
    }

    pub(crate) fn route_epoch(&self) -> Option<u64> {
        self.origin.map(|_| self.epoch)
    }

    pub(crate) fn clear_observation(&mut self) {
        self.latest_independent_primary = None;
        self.latest_primary = None;
        self.latest = None;
        self.latest_decisive = None;
        self.verified = None;
    }

    pub(crate) fn is_saved_verification(&self, route: u64, mid: Mid, pt: Pt, measured_at: Instant) -> bool {
        self.route_epoch() == Some(route) && self.verified.is_some_and(|v|
            v.measured_at == measured_at && (v.primary.mid, v.primary.pt) == (mid, pt)
            && self.acknowledges_current_primary(v.primary))
    }

    pub(crate) fn clear_verification(&mut self, id: crate::rtp_::TwccClusterId) {
        if self.verified.is_some_and(|o| o.verification_cluster == Some(id)) { self.verified = None; }
    }

    pub(crate) fn clear_headroom(&mut self) {
        for observation in [&mut self.latest, &mut self.latest_decisive, &mut self.verified] {
            if observation
                .is_some_and(|value| value.evidence == EgressEstimateEvidence::ProbeHeadroom)
            {
                *observation = None;
            }
        }
    }

    pub(crate) fn clear_revalidated_headroom(&mut self) {
        for observation in [&mut self.latest, &mut self.latest_decisive] {
            if observation.is_some_and(|value| value.revalidated) {
                *observation = None;
            }
        }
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

    pub(crate) fn remember_independent_primary(
        &mut self,
        primary: PrimaryAck,
        now: Instant,
        authenticated: bool,
    ) {
        if self.primary_is_fresh(primary, now)
            && self
                .latest_independent_primary
                .is_none_or(|(previous, _, _)| primary.seq > previous.seq)
        {
            self.latest_independent_primary = Some((primary, now, authenticated));
        }
    }

    pub(crate) fn current_independent_primary(&self, now: Instant) -> Option<PrimaryAck> {
        let (primary, accepted_at, _) = self.latest_independent_primary?;
        (accepted_at <= now && self.primary_is_fresh(primary, now)).then_some(primary)
    }

    #[cfg(test)]
    pub(crate) fn observe(
        &mut self,
        primary: Option<PrimaryAck>,
        now: Instant,
        decision: Option<EgressDecision>,
    ) {
        self.observe_feedback(primary, now, decision, false);
    }

    pub(crate) fn observe_feedback(
        &mut self,
        primary: Option<PrimaryAck>,
        now: Instant,
        decision: Option<EgressDecision>,
        revalidated: bool,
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
        // A cut can invalidate permission to raise without proving a new
        // source-scoped ceiling, for example when no new primary was ACKed.
        if evidence.is_congestion() {
            for slot in [&mut self.latest, &mut self.latest_decisive, &mut self.verified] {
                if slot.is_some_and(|previous| {
                    previous.evidence == EgressEstimateEvidence::ProbeHeadroom
                        && now >= previous.measured_at
                }) {
                    *slot = None;
                }
            }
        }
        let witness = if evidence == EgressEstimateEvidence::ProbeHeadroom {
            // A probe's paced primary cannot corroborate its own measurement.
            // Keep the separately received ordinary primary on the same scope.
            let authenticated = self.latest_independent_primary
                .is_some_and(|(_, _, authenticated)| authenticated);
            self.current_independent_primary(now).filter(|independent| {
                (!revalidated || authenticated) && self.latest_primary.is_some_and(|primary| {
                    (primary.mid, primary.pt) == (independent.mid, independent.pt)
                        && self.acknowledges_current_primary(primary)
                })
            })
        } else {
            primary
        };
        let Some(witness) = witness else { return };
        let observation = Observation {
            verification_cluster: None,
            revalidated,
            primary: witness,
            measured_at: now,
            raw_bps,
            loss,
            evidence,
        };
        if primary.is_some()
            && self.latest.is_none_or(|previous| {
                now > previous.measured_at
                    || (now == previous.measured_at
                        && !self.acknowledges_current_primary(previous.primary))
            })
        {
            self.latest = Some(observation);
        }
        self.observe_decisive(observation);
    }

    pub(crate) fn observe_confirmed_recovery(
        &mut self,
        primary: PrimaryAck,
        measured_at: Instant,
        raw_bps: u32,
        verification_cluster: Option<crate::rtp_::TwccClusterId>,
    ) {
        if !self.primary_is_fresh(primary, measured_at) || raw_bps == 0 {
            return;
        }
        // The confirmation is an eligibility check, not the observation that
        // measured this rate or the window that incurred the deducted costs.
        let observation = Observation {
            verification_cluster,
            revalidated: false,
            primary,
            measured_at,
            raw_bps,
            loss: 0.0,
            evidence: EgressEstimateEvidence::ProbeHeadroom,
        };
        if verification_cluster.is_some() {
            if self.latest_decisive.is_none_or(|d| d.measured_at < measured_at || !d.evidence.is_congestion()) {
                self.verified = Some(observation);
            }
        } else { self.observe_decisive(observation); }
    }

    fn observe_decisive(&mut self, observation: Observation) {
        let Observation {
            measured_at,
            evidence,
            ..
        } = observation;
        if evidence.is_congestion() && self.verified.is_some_and(|v| v.measured_at <= measured_at) {
            self.verified = None;
        }
        if evidence != EgressEstimateEvidence::ObservedThroughput
            && self.latest_decisive.is_none_or(|previous| {
                measured_at > previous.measured_at
                    || (measured_at == previous.measured_at
                        && (!self.acknowledges_current_primary(previous.primary)
                            || (evidence.is_congestion()
                                && previous.evidence == EgressEstimateEvidence::ProbeHeadroom)))
            })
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

    pub(crate) fn get(
        &self,
        now: Instant,
        not_before: Instant,
        accepts_primary: impl Fn(Mid, Pt, CodecSpec) -> bool,
    ) -> Option<VideoEgressBudget> {
        let observation = self.latest?;
        let primary = observation.primary;
        let scope = self.scope_for_ack(primary)?;
        if !accepts_primary(primary.mid, primary.pt, scope.codec) {
            return None;
        }
        self.for_observation(observation, now, not_before)
    }

    pub(crate) fn get_qualified(
        &self,
        now: Instant,
        not_before: Instant,
        accepts_primary: impl Fn(Mid, Pt, CodecSpec) -> bool,
    ) -> Option<QualifiedVideoEgressBudget> {
        self.read_qualified(now, not_before, true, accepts_primary)
    }

    pub(crate) fn read_qualified(
        &self, now: Instant, not_before: Instant, include_verification: bool,
        accepts_primary: impl Fn(Mid, Pt, CodecSpec) -> bool,
    ) -> Option<QualifiedVideoEgressBudget> {
        let verified = self.verified.filter(|_| include_verification);
        let verified_first = verified.is_some_and(|v| self.latest_decisive.is_none_or(|d|
            v.measured_at > d.measured_at && (d.evidence.is_congestion() || v.raw_bps >= d.raw_bps)));
        let precedence = if verified_first {
            [verified, self.latest_decisive, self.latest]
        } else { [self.latest_decisive, verified, self.latest] };
        precedence.into_iter()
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

    fn observe_legacy_fixture(
        budget: &mut EgressBudget,
        primary: Option<PrimaryAck>,
        now: Instant,
        decision: Option<EgressDecision>,
    ) {
        if let Some(primary) = primary {
            budget.record_primary_send(
                primary.mid,
                primary.pt,
                video_codec(crate::format::Codec::Vp8),
                primary.seq,
            );
        }
        if let Some(primary) = primary {
            budget.remember_independent_primary(primary, now, true);
        }
        budget.observe(primary, now, decision);
    }

    fn at(start: Instant, ms: u64) -> Instant {
        start + Duration::from_millis(ms)
    }

    fn ack(seq: u64, sent_at: Instant) -> PrimaryAck {
        PrimaryAck {
            mid: Mid::from("video"),
            pt: Pt::from(96),
            seq: seq.into(),
            sent_at,
        }
    }

    fn ordinary(
        budget: &mut EgressBudget,
        primary: PrimaryAck,
        now: Instant,
        raw_bps: u32,
        loss: f32,
    ) {
        observe_legacy_fixture(
            budget,
            Some(primary),
            now,
            Some(EgressDecision {
                raw_bps,
                loss,
                evidence: EgressEstimateEvidence::ObservedThroughput,
            }),
        );
    }

    #[test]
    fn body_costs_are_filtered_by_track_and_twcc() {
        let start = Instant::now();
        let mut budget = EgressBudget::new();
        budget.start_route(start);
        let primary = ack(10, at(start, 185));
        budget.record(at(start, 15), PacketKind::Audio, true, 1000);
        budget.record(at(start, 17), PacketKind::Audio, false, 9000);
        budget.record(at(start, 115), PacketKind::Padding, true, 9000);
        budget.record(at(start, 120), PacketKind::Rtx, true, 500);
        budget.record(at(start, 125), PacketKind::Video(primary.mid), true, 9000);
        assert!(
            budget
                .get(at(start, 190), start, |mid, _, _| mid == primary.mid)
                .is_none()
        );

        ordinary(&mut budget, primary, at(start, 200), 100_000, 0.1);
        let measured = budget
            .get(at(start, 200), start, |mid, _, _| mid == primary.mid)
            .unwrap();
        assert_eq!(measured.net_video_bps, 40_000);
        assert_eq!(measured.raw_rtp_payload_bps, 100_000);
        assert_eq!(measured.loss, 0.1);
        assert_eq!(
            budget
                .get(at(start, 200), at(start, 1), |mid, _, _| mid == primary.mid)
                .unwrap()
                .net_video_bps,
            60_000
        );

        budget.record(at(start, 205), PacketKind::Audio, true, 9000);
        assert_eq!(
            budget.get(at(start, 205), start, |mid, _, _| mid == primary.mid),
            Some(measured)
        );
        assert!(
            budget
                .get(at(start, 205), start, |mid, _, _| mid == Mid::from("other"))
                .is_none()
        );
    }

    #[test]
    fn duplicate_reordered_or_stale_primary_cannot_refresh() {
        let start = Instant::now();
        let mut budget = EgressBudget::new();
        budget.start_route(start);
        let primary = ack(10, at(start, 185));
        ordinary(&mut budget, primary, at(start, 200), 100_000, 0.1);
        let first = budget
            .get(at(start, 200), start, |mid, _, _| mid == primary.mid)
            .unwrap();
        ordinary(&mut budget, primary, at(start, 300), 120_000, 0.0);
        ordinary(
            &mut budget,
            ack(9, at(start, 190)),
            at(start, 400),
            120_000,
            0.0,
        );
        ordinary(
            &mut budget,
            ack(11, at(start, 199)),
            at(start, 200),
            120_000,
            0.0,
        );
        ordinary(
            &mut budget,
            ack(12, at(start, 199)),
            at(start, 2200),
            120_000,
            0.0,
        );
        assert_eq!(
            budget.get(at(start, 2199), start, |mid, _, _| mid == primary.mid),
            Some(first)
        );
        assert!(
            budget
                .get(at(start, 2200), start, |mid, _, _| mid == primary.mid)
                .is_none()
        );
        assert!(
            budget
                .get(at(start, 300), at(start, 190), |mid, _, _| mid
                    == primary.mid)
                .is_none()
        );
    }

    #[test]
    fn idle_renomination_advances_epoch_and_rejects_old_send() {
        let start = Instant::now();
        let mut budget = EgressBudget::new();
        budget.start_route(start);
        let old = ack(10, at(start, 150));
        budget.record(at(start, 45), PacketKind::Audio, true, 8000);
        ordinary(&mut budget, old, at(start, 200), 100_000, 0.1);
        let before = budget
            .get(at(start, 200), start, |mid, _, _| mid == old.mid)
            .unwrap();

        budget.start_route(at(start, 250));
        budget.start_route(at(start, 300));
        ordinary(&mut budget, old, at(start, 500), 100_000, 0.1);
        assert!(
            budget
                .get(at(start, 500), start, |mid, _, _| mid == old.mid)
                .is_none()
        );
        ordinary(
            &mut budget,
            ack(11, at(start, 450)),
            at(start, 500),
            100_000,
            0.0,
        );
        let after = budget
            .get(at(start, 500), start, |mid, _, _| mid == old.mid)
            .unwrap();
        assert_eq!(after.route_epoch, before.route_epoch + 2);
        assert_eq!(after.net_video_bps, 100_000);
    }

    #[test]
    fn full_cost_coverage_outlives_the_packet_count_window() {
        let start = Instant::now();
        let mut budget = EgressBudget::new();
        budget.start_route(start);
        for ms in 0..2000 {
            budget.record(at(start, ms), PacketKind::Rtx, true, 100);
        }
        let primary = ack(2001, at(start, 1999));
        ordinary(&mut budget, primary, at(start, 2000), 2_000_000, 0.0);
        let initial = budget
            .get(at(start, 2000), start, |mid, _, _| mid == primary.mid)
            .unwrap();
        assert_eq!(initial.net_video_bps, 1_200_000);
        for ms in 2000..4000 {
            budget.record(at(start, ms), PacketKind::Audio, true, 300);
        }
        assert_eq!(
            budget.get(at(start, 3999), start, |mid, _, _| mid == primary.mid),
            Some(initial)
        );
    }

    #[test]
    fn qualified_read_keeps_decisive_evidence_until_expiry_without_reviving_an_old_track() {
        let start = Instant::now();
        let mut budget = EgressBudget::new();
        budget.start_route(start);
        let main = ack(10, at(start, 185));
        let fourth = PrimaryAck {
            mid: Mid::from("fourth"),
            ..ack(11, at(start, 285))
        };
        let pressure = EgressDecision {
            raw_bps: 800_000,
            loss: 0.0,
            evidence: EgressEstimateEvidence::DelayOveruse,
        };
        observe_legacy_fixture(&mut budget, Some(main), at(start, 200), Some(pressure));
        ordinary(&mut budget, fourth, at(start, 300), 650_000, 0.0);

        let combined = budget
            .get_qualified(at(start, 950), start, |_, _, _| true)
            .unwrap();
        assert_eq!(combined.evidence, EgressEstimateEvidence::DelayOveruse);
        assert_eq!(combined.budget.measured_at, at(start, 200));
        assert_eq!(combined.budget.raw_rtp_payload_bps, 800_000);
        assert!(
            budget
                .get(at(start, 950), start, |mid, _, _| mid == main.mid)
                .is_none()
        );

        let after_scope_change = budget
            .get_qualified(at(start, 950), at(start, 190), |_, _, _| true)
            .unwrap();
        assert_eq!(
            after_scope_change.evidence,
            EgressEstimateEvidence::ObservedThroughput
        );
        assert_eq!(
            budget.get_qualified(at(start, 950), start, |mid, _, _| mid == fourth.mid),
            Some(after_scope_change)
        );
        assert_eq!(
            budget.get_qualified(at(start, 2200), start, |_, _, _| true),
            Some(after_scope_change)
        );
    }

    #[test]
    fn loss_reduction_supersedes_recent_headroom_even_without_a_primary_ack() {
        let start = Instant::now();
        for ack_in_loss_report in [false, true] {
            let mut budget = EgressBudget::new();
            budget.start_route(start);
            let probe = EgressDecision {
                raw_bps: 2_000_000,
                loss: 0.0,
                evidence: EgressEstimateEvidence::ProbeHeadroom,
            };
            observe_legacy_fixture(
                &mut budget,
                Some(ack(10, at(start, 100))),
                at(start, 150),
                Some(probe),
            );
            assert_eq!(
                budget
                    .get_qualified(at(start, 200), start, |_, _, _| true)
                    .unwrap()
                    .evidence,
                EgressEstimateEvidence::ProbeHeadroom,
            );
            let loss = EgressDecision {
                raw_bps: 900_000,
                loss: 0.12,
                evidence: EgressEstimateEvidence::LossReduction,
            };
            observe_legacy_fixture(
                &mut budget,
                ack_in_loss_report.then(|| ack(11, at(start, 250))),
                at(start, 300),
                Some(loss),
            );
            let current = budget.get_qualified(at(start, 750), start, |_, _, _| true);
            if ack_in_loss_report {
                let current = current.unwrap();
                assert_eq!(current.evidence, EgressEstimateEvidence::LossReduction);
                assert_eq!(current.budget.raw_rtp_payload_bps, 900_000);
            } else {
                assert!(current.is_none());
            }
        }
    }

    #[test]
    fn probe_only_feedback_requires_a_recent_primary_on_this_route() {
        let start = Instant::now();
        let mut budget = EgressBudget::new();
        let decision = || {
            Some(EgressDecision {
                raw_bps: 2_000_000,
                loss: 0.0,
                evidence: EgressEstimateEvidence::ProbeHeadroom,
            })
        };
        budget.start_route(start);
        observe_legacy_fixture(&mut budget, None, at(start, 200), decision());
        assert!(
            budget
                .get_qualified(at(start, 200), start, |_, _, _| true)
                .is_none()
        );

        let primary = ack(10, at(start, 205));
        observe_legacy_fixture(&mut budget, Some(primary), at(start, 220), None);
        assert!(
            budget
                .get_qualified(at(start, 220), start, |_, _, _| true)
                .is_none()
        );
        observe_legacy_fixture(&mut budget, None, at(start, 300), decision());
        let measured = budget
            .get_qualified(at(start, 300), start, |_, _, _| true)
            .unwrap();
        assert_eq!(measured.budget.measured_at, at(start, 300));
        assert_eq!(measured.evidence, EgressEstimateEvidence::ProbeHeadroom);
        assert!(
            budget
                .get(at(start, 300), start, |mid, _, _| mid == primary.mid)
                .is_none()
        );

        observe_legacy_fixture(&mut budget, None, at(start, 2_205), decision());
        assert_eq!(
            budget.get_qualified(at(start, 2_205), start, |_, _, _| true),
            Some(measured)
        );
        budget.start_route(at(start, 2_210));
        observe_legacy_fixture(&mut budget, Some(primary), at(start, 2_400), decision());
        assert!(
            budget
                .get_qualified(at(start, 2_400), start, |_, _, _| true)
                .is_none()
        );
        observe_legacy_fixture(
            &mut budget,
            Some(ack(11, at(start, 2_365))),
            at(start, 2_410),
            decision(),
        );
        let new = budget
            .get_qualified(at(start, 2_410), start, |_, _, _| true)
            .unwrap();
        assert_eq!(new.budget.route_epoch, measured.budget.route_epoch + 1);
    }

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
