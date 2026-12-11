//! Google Congestion Control (GoogCC) Bandwidth Estimation based on TWCC feedback.
//!
//! This implementation is ported from libWebRTC's GoogCC and goes beyond the simplified
//! IETF draft (<https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02>) to include
//! WebRTC's production features:
//!
//! - Delay-based control (trendline estimator with AIMD rate control)
//! - Loss-based control (with inherent loss rate estimation)
//! - Probe controller with state machine and multi-stage probing strategy
//! - ALR (Application Limited Region) detection and periodic probing
//! - Link capacity estimation from ALR probes
//!
//! The probe controller in particular closely matches WebRTC's `ProbeController` behavior
//! and default constants, enabling compatible bandwidth discovery with WebRTC endpoints.

use std::cmp::Ordering;
use std::fmt;
use std::time::{Duration, Instant};

use crate::Reason;
use crate::egress_budget::EgressEstimateEvidence;
use crate::rtp_::{Bitrate, DataSize, Mid, TwccClusterId, TwccSendRecord, TwccSeq};
use crate::util::Soonest;

mod acked_bitrate_estimator;
mod alr_detector;
pub(crate) mod api;
mod delay;
mod link_capacity_estimator;
mod loss_controller;
mod macros;
mod probe;
mod smoother;
mod time;

use acked_bitrate_estimator::AckedBitrateEstimator;
use alr_detector::AlrDetector;
use delay::DelayController;
use link_capacity_estimator::LinkCapacityEstimator;
use loss_controller::{LossController, LossControllerState};
use macros::log_loss;
use smoother::EstimateSmoother;

pub(crate) use macros::{log_pacer_media_debt, log_pacer_padding_debt};
#[cfg(test)]
pub(crate) use probe::ProbeKind;
pub(crate) use probe::{BandwidthLimitedCause, ProbeEstimator};
pub(crate) use probe::{ProbeClusterState, ProbeControl};

#[cfg(feature = "_internal_test_exports")]
pub use probe::ProbeClusterConfig;
#[cfg(not(feature = "_internal_test_exports"))]
pub(crate) use probe::ProbeClusterConfig;

const INITIAL_BITRATE_WINDOW: Duration = Duration::from_millis(500);
const BITRATE_WINDOW: Duration = Duration::from_millis(150);
const STARTUP_PHASE: Duration = Duration::from_secs(2);
pub(crate) const BOUNDED_PROBE_FEEDBACK_AGE: Duration = Duration::from_secs(1);

pub struct Bwe {
    bwe: SendSideBandwidthEstimator,
    desired_bitrate: Bitrate,
    minimum_bitrate: Bitrate,
    smoother: EstimateSmoother,
    initial_bitrate: Bitrate,
}

impl Bwe {
    pub fn new(initial: Bitrate) -> Self {
        let send_side_bwe = SendSideBandwidthEstimator::new(initial);
        Bwe {
            bwe: send_side_bwe,
            desired_bitrate: Bitrate::ZERO,
            minimum_bitrate: Bitrate::ZERO,
            smoother: EstimateSmoother::new(),
            initial_bitrate: initial,
        }
    }

    pub fn handle_timeout(&mut self, now: Instant, do_probe: bool) -> Option<ProbeClusterConfig> {
        let result = self.bwe.handle_timeout(self.desired_bitrate, do_probe, now);
        if let Some(estimate) = self.bwe.last_estimate() {
            self.smoother.record(now, estimate);
        }
        result
    }

    pub fn start_probe(&mut self, config: ProbeClusterConfig, now: Instant) -> bool {
        self.bwe.start_probe(config, now)
    }

    pub fn start_recovery_probe(
        &mut self,
        mid: Mid,
        ceiling: Bitrate,
        now: Instant,
    ) -> Option<ProbeClusterConfig> {
        let target = self.recovery_probe_target(ceiling, now)?;
        self.start_recovery_train(mid, target, now, false)
    }

    pub(crate) fn start_recovery_train(&mut self, mid: Mid, target: Bitrate, now: Instant, verification: bool) -> Option<ProbeClusterConfig> {
        let id = self.bwe.probe_control.next_cluster_id.inc();
        let config = ProbeClusterConfig::new(id, target, probe::ProbeKind::Recovery { mid });
        // Each verification packet is already spaced by its actual departure
        // time and size. The ordinary padding request batch timer would add a
        // second idle interval at the start of each batch.
        let config = if verification { config.with_min_probe_delta(Duration::ZERO) } else { config };
        self.start_probe(config, now).then_some(config)
    }

    pub fn recovery_probe_target(&self, ceiling: Bitrate, now: Instant) -> Option<Bitrate> {
        if self.is_bounded()
            || !self.desired_bitrate.is_zero()
            || !self.can_apply_recovery_rate(now)
        {
            return None;
        }
        let current = self.last_estimate()?;
        let target = (current * 1.5).min(ceiling);
        (target.is_valid() && target >= Bitrate::kbps(5)).then_some(target)
    }

    /// Independently measure a funded target only when the ordinary bounded
    /// estimator cannot confirm it by increasing its estimate.
    pub(crate) fn bounded_verification_target(&self, minimum: Bitrate, ceiling: Bitrate, now: Instant) -> Option<Bitrate> {
        if !self.is_bounded() || !self.can_apply_recovery_rate(now) || !minimum.is_valid() || minimum < Bitrate::kbps(5) { return None; }
        let current = self.last_estimate()?;
        let allowed = ceiling.min(self.desired_bitrate);
        if allowed > current * 1.10 && allowed * 0.90 > current * 1.03 { return None; }
        let target = current.min(allowed);
        (target >= minimum && target.is_valid()).then_some(target)
    }

    pub fn cancel_recovery_probe(&mut self, cluster: TwccClusterId) {
        self.bwe.probe_estimator.cancel_probe(cluster);
    }

    pub fn evidence_bitrate(&self, evidence: EgressEstimateEvidence) -> Option<Bitrate> {
        self.recovery_bitrate(evidence)
            .or_else(|| self.revalidated_probe_bitrate(evidence))
            .or_else(|| self.last_estimate())
    }

    pub(crate) fn revalidated_probe_bitrate(
        &self,
        evidence: EgressEstimateEvidence,
    ) -> Option<Bitrate> {
        if evidence == EgressEstimateEvidence::ProbeHeadroom {
            self.bwe.revalidated_probe_bitrate
        } else {
            None
        }
    }

    pub(crate) fn enable_bounded_probe_revalidation(&mut self) {
        self.bwe.revalidate_bounded_probes = self.is_bounded();
    }

    pub(crate) fn ordinary_feedback_cluster(&self) -> Option<TwccClusterId> {
        self.bwe.ordinary_feedback_cluster
    }

    pub fn recovery_bitrate(&self, evidence: EgressEstimateEvidence) -> Option<Bitrate> {
        if evidence == EgressEstimateEvidence::ProbeHeadroom {
            self.bwe.recovery_budget
        } else {
            None
        }
    }

    pub(crate) fn holds_recovery(&self) -> bool {
        self.bwe.loss_controller.holds_recovery()
    }

    pub(crate) fn can_apply_recovery_rate(&self, now: Instant) -> bool {
        self.bwe.feedback_allows_legacy_recovery(now)
    }

    pub fn apply_recovery_rate(&mut self, rate: Bitrate, now: Instant) -> Option<Bitrate> {
        if !self.can_apply_recovery_rate(now) {
            return None;
        }
        if rate > self.last_estimate()? * 1.03 {
            self.bwe.delay_controller.apply_probe_rate(rate, now);
            if let Some(estimate) = self.bwe.delay_controller.last_estimate() {
                self.bwe.loss_controller.apply_recovery_estimate(estimate);
            }
            self.bwe.propagate_estimate();
        }
        Some(self.last_estimate()?.min(rate))
    }

    pub fn end_probe(&mut self, now: Instant, cluster_id: TwccClusterId, sent_packets: usize) {
        self.bwe.end_probe(now, cluster_id, sent_packets);
    }

    pub fn reset(&mut self, init_bitrate: Bitrate) {
        self.initial_bitrate = init_bitrate;
        self.bwe.reset(init_bitrate);
    }

    pub fn enable_bounded_probing(&mut self) {
        self.bwe.enable_bounded_probing();
        self.bwe
            .alr_detector
            .set_estimated_bitrate(self.initial_bitrate);
    }

    pub fn is_bounded(&self) -> bool {
        self.bwe.probe_control.bounded
    }

    pub fn reset_path(&mut self) {
        self.reset(self.initial_bitrate);
        self.smoother = EstimateSmoother::new();
    }

    pub fn update<'t>(
        &mut self,
        records: impl Iterator<Item = &'t crate::rtp_::TwccSendRecord>,
        now: Instant,
    ) -> Option<EgressEstimateEvidence> {
        self.bwe.update(records, now)
    }

    pub fn poll_estimate(&mut self) -> Option<Bitrate> {
        self.smoother.poll()
    }

    pub fn poll_timeout(&self) -> (Option<Instant>, Reason) {
        self.bwe.poll_timeout()
    }

    pub fn last_estimate(&self) -> Option<Bitrate> {
        self.bwe.last_estimate()
    }

    pub(crate) fn initial_bitrate(&self) -> Bitrate {
        self.initial_bitrate
    }

    pub fn measured_estimate(&self, since: Instant, now: Instant) -> Option<Bitrate> {
        let observed_at = self.bwe.last_measured_at?;
        if observed_at < since || observed_at > now {
            return None;
        }
        self.bwe.last_estimate()
    }

    pub fn on_media_sent(&mut self, payload_size: DataSize, is_padding: bool, now: Instant) {
        if !is_padding {
            // Update ALR detector with media bytes sent
            self.bwe.on_media_sent(payload_size, now);
        }
    }

    pub fn is_overusing(&self) -> bool {
        self.bwe.is_overusing()
    }

    pub fn set_bitrate(&mut self, minimum: Bitrate, desired: Bitrate) {
        self.minimum_bitrate = minimum.min(desired);
        self.desired_bitrate = desired;
    }

    pub fn minimum_bitrate(&self) -> Bitrate {
        self.minimum_bitrate
    }
}

struct SendSideBandwidthEstimator {
    delay_controller: DelayController,
    loss_controller: LossController,
    acked_bitrate_estimator: AckedBitrateEstimator,
    probe_control: ProbeControl,
    probe_estimator: ProbeEstimator,
    // First nonempty transport feedback; starts loss estimation and enables ALR probing.
    started_at: Option<Instant>,
    last_acked_feedback: Option<Instant>,
    last_congested_feedback: Option<Instant>,
    last_accepted_probe: Option<TwccClusterId>,
    ordinary_feedback_cluster: Option<TwccClusterId>,
    revalidate_bounded_probes: bool,
    last_reported_ordinary_probe: Option<TwccClusterId>,
    revalidated_probe_bitrate: Option<Bitrate>,
    recovery_budget: Option<Bitrate>,
    last_measured_at: Option<Instant>,
    alr_detector: AlrDetector,
    link_capacity_estimator: LinkCapacityEstimator,
    last_updated_estimate: Option<Bitrate>,
}

impl SendSideBandwidthEstimator {
    pub fn new(initial_bitrate: Bitrate) -> Self {
        let mut alr_detector = AlrDetector::new();
        alr_detector.set_estimated_bitrate(initial_bitrate);

        let mut loss_controller = LossController::new();
        loss_controller.set_bandwidth_estimate(initial_bitrate);

        Self {
            delay_controller: DelayController::new(initial_bitrate),
            loss_controller,
            acked_bitrate_estimator: AckedBitrateEstimator::new(
                INITIAL_BITRATE_WINDOW,
                BITRATE_WINDOW,
            ),
            probe_control: ProbeControl::new(),
            probe_estimator: ProbeEstimator::new(),
            started_at: None,
            last_acked_feedback: None,
            last_congested_feedback: None,
            last_accepted_probe: None,
            ordinary_feedback_cluster: None,
            revalidate_bounded_probes: false,
            last_reported_ordinary_probe: None,
            revalidated_probe_bitrate: None,
            recovery_budget: None,
            last_measured_at: None,
            alr_detector,
            link_capacity_estimator: LinkCapacityEstimator::new(),
            last_updated_estimate: None,
        }
    }

    /// Whether the delay-based detector currently signals overuse.
    ///
    /// This is useful for gating behaviors (like padding/probing) that would otherwise
    /// re-excite the system while we're already congested.
    pub fn is_overusing(&self) -> bool {
        self.delay_controller.is_overusing()
    }

    /// Update ALR detector with actual bytes sent.
    ///
    /// Should be called for media packets (not padding/probes).
    /// This is typically called from the session's packet sending logic.
    pub fn on_media_sent(&mut self, bytes: DataSize, now: Instant) {
        self.alr_detector.on_bytes_sent(bytes, now);
    }

    fn enable_bounded_probing(&mut self) {
        self.probe_control.bounded = true;
        self.alr_detector.use_current_googcc_defaults();
    }

    /// Process a TWCC report and classify only decisions supported by new feedback.
    pub fn update<'t>(
        &mut self,
        records: impl Iterator<Item = &'t TwccSendRecord>,
        now: Instant,
    ) -> Option<EgressEstimateEvidence> {
        self.ordinary_feedback_cluster = None;
        self.revalidated_probe_bitrate = None;
        self.recovery_budget = None;
        let send_records: Vec<_> = records.collect();
        if send_records.is_empty() {
            return None;
        }
        let _ = self.started_at.get_or_insert(now);

        let mut acked_packets = vec![];

        let mut max_rtt = None;
        let mut count = 0;
        let mut lost = 0;
        for record in send_records.iter() {
            count += 1;
            let Ok(acked_packet) = (*record).try_into() else {
                lost += 1;
                continue;
            };
            acked_packets.push(acked_packet);
            max_rtt = max_rtt.max(record.rtt());
        }
        let bounded = self.probe_control.bounded;
        let current_record = |record: &TwccSendRecord| {
            now.checked_duration_since(record.local_send_time())
                .is_some_and(|age| age <= BOUNDED_PROBE_FEEDBACK_AGE)
        };
        let fresh_ack = send_records.iter().any(|record| current_record(record) && record.remote_recv_time().is_some());
        let fresh_loss = send_records.iter().any(|record| current_record(record) && record.remote_recv_time().is_none());
        if fresh_ack {
            self.last_acked_feedback = Some(now);
            if bounded {
                self.probe_control.arm_bounded_initial_probe(now);
            }
        }
        if (if bounded { lost != 0 } else { fresh_loss }) || self.is_overusing() {
            self.last_congested_feedback = Some(now);
        }

        let accept_bounded_probe = self.feedback_allows_bounded_probe(now);
        let estimate_before_probe = self.last_estimate();
        let delay_before_feedback = self.delay_controller.last_estimate();
        let loss_before_feedback = self.loss_controller.loss_based_result();
        let mut latest_probe_cluster = None;
        let mut latest_probe_result = None;
        let mut revalidated_probe = None;
        for result in self.probe_estimator.update(send_records.iter().copied()) {
            let config = result.config;
            let mut bitrate = result.bitrate;
            if bounded || config.is_recovery_probe() {
                tracing::debug!(target: "webrtc_io::probe_witness", cluster = *config.cluster(),
                    raw = bitrate.as_u64(), target_bps = config.target_bitrate().as_u64(),
                    prior = estimate_before_probe.map(|v| v.as_u64()),
                    credited = (bitrate.min(config.target_bitrate()) * 0.90).as_u64(),
                    accept_bounded_probe, fresh_ack, duplicate = self.last_accepted_probe == Some(config.cluster()),
                    "probe decision");
                if !accept_bounded_probe || !fresh_ack {
                    continue;
                }
                // Leave headroom when the probe crosses a narrow path. A short
                // cluster can briefly see more than the sustainable rate.
                let confirms_target = bitrate >= config.target_bitrate() * 0.90;
                bitrate = bitrate.min(config.target_bitrate()) * 0.90;
                if self.last_accepted_probe == Some(config.cluster()) {
                    continue;
                }
                let improves_estimate = estimate_before_probe.is_none_or(|previous| bitrate > previous * 1.03);
                if config.is_recovery_probe() {
                    // An independent downlink measurement can help restore
                    // an uplink-limited camera. The session checks the whole
                    // RTCP input before it can change local pacing as well.
                    self.recovery_budget = Some(bitrate);
                    self.last_accepted_probe = Some(config.cluster());
                    continue;
                }
                if !improves_estimate {
                    if self.revalidate_bounded_probes && confirms_target
                        && !self.loss_controller.holds_recovery()
                        && self.last_reported_ordinary_probe.is_none_or(|last| *last < *config.cluster())
                        && result.complete_from.is_some_and(|first| {
                            now.checked_duration_since(first)
                                .is_some_and(|age| age <= BOUNDED_PROBE_FEEDBACK_AGE)
                        })
                        && let Some(previous) = estimate_before_probe
                        && bitrate >= previous * 0.97
                    {
                        revalidated_probe = Some((config.cluster(), bitrate.min(previous)));
                    }
                    continue;
                }
                self.last_accepted_probe = Some(config.cluster());
                if confirms_target && bounded {
                    self.probe_control.confirm_bounded_capacity(now);
                }
            }
            latest_probe_cluster = Some(config.cluster());
            latest_probe_result = Some(bitrate);
            if config.is_alr_probe() {
                self.link_capacity_estimator.update_from_probe(bitrate, now);
            }
        }
        acked_packets.sort_by(AckedPacket::order_by_receive_time);

        let mut accepted_acked_sample = false;
        for acked_packet in acked_packets.iter() {
            accepted_acked_sample |= self
                .acked_bitrate_estimator
                .update(acked_packet.remote_recv_time, acked_packet.size);
        }

        let acked_bitrate = self.acked_bitrate_estimator.current_estimate();

        // Use the latest probe result from this update, if any
        let probe_result = latest_probe_result;

        let is_probe_result = probe_result.is_some();
        let accepted_measurement = is_probe_result || accepted_acked_sample;
        if is_probe_result || (!acked_packets.is_empty() && acked_bitrate.is_some()) {
            self.last_measured_at = Some(now);
        }

        // Update delay controller with the latest probe result
        let (maybe_estimate, new_overuse) =
            self.delay_controller
                .update(&acked_packets, acked_bitrate, probe_result, now);
        let Some(delay_estimate) = maybe_estimate else {
            return (self.recovery_budget.is_some() && !new_overuse)
                .then_some(EgressEstimateEvidence::ProbeHeadroom);
        };

        let loss = if count == 0 {
            0.0
        } else {
            lost as f64 / count as f64
        };
        log_loss!(loss);

        // During startup with no loss, use delay-based estimate directly
        if in_startup_phase(self.started_at, now) && loss <= 0.001 {
            self.loss_controller.set_bandwidth_estimate(delay_estimate);
        } else {
            // When probe succeeds, set bandwidth directly.
            if is_probe_result {
                self.loss_controller.set_bandwidth_estimate(delay_estimate);
            }

            if let Some(acked_bitrate) = acked_bitrate {
                self.loss_controller.set_acknowledged_bitrate(acked_bitrate);
            }

            // This corresponds to UpdateLossBasedEstimator + UpdateEstimate.
            self.loss_controller
                .update_bandwidth_estimate(&send_records, delay_estimate);

            // The loss-based result is capped by the delay controller.
            let loss_result = self.loss_controller.loss_based_result();
            if loss_result
                .bandwidth_estimate
                .is_some_and(|estimate| estimate > delay_estimate)
            {
                self.loss_controller.set_bandwidth_estimate(delay_estimate);
            }

            self.propagate_estimate();
        }

        let estimate = self.last_estimate()?;
        let binding_delay_reduction = new_overuse
            && estimate == delay_estimate
            && estimate_before_probe.is_some_and(|previous| estimate < previous);
        let loss_after_feedback = self.loss_controller.loss_based_result();
        let binding_loss_reduction = loss_after_feedback.state == LossControllerState::Decreasing
            && loss_after_feedback.bandwidth_estimate == Some(estimate)
            && estimate_before_probe.is_some_and(|previous| estimate < previous)
            && (loss_before_feedback.state != LossControllerState::Decreasing
                || loss_before_feedback
                    .bandwidth_estimate
                    .is_some_and(|previous| estimate < previous));
        let new_probe_headroom = is_probe_result
            && delay_before_feedback.is_some_and(|previous| delay_estimate > previous)
            && estimate_before_probe.is_some_and(|previous| estimate > previous);
        if latest_probe_cluster.is_some() || binding_delay_reduction || binding_loss_reduction {
            tracing::debug!(target: "webrtc_io::probe_witness", cluster = latest_probe_cluster.map(|id| *id),
                estimate = estimate.as_u64(), delay = delay_estimate.as_u64(),
                prior = estimate_before_probe.map(|v| v.as_u64()), lost, count,
                binding_delay_reduction, binding_loss_reduction, new_probe_headroom, new_overuse, "probe evidence");
        }
        if binding_delay_reduction {
            Some(EgressEstimateEvidence::DelayOveruse)
        } else if binding_loss_reduction {
            Some(EgressEstimateEvidence::LossReduction)
        } else if (new_probe_headroom || self.recovery_budget.is_some()) && !new_overuse {
            if self.recovery_budget.is_none() {
                self.ordinary_feedback_cluster = latest_probe_cluster;
                if let Some(cluster) = latest_probe_cluster {
                    self.remember_reported_ordinary_probe(cluster);
                }
            }
            Some(EgressEstimateEvidence::ProbeHeadroom)
        } else if let Some((cluster, measured)) = revalidated_probe
            && !new_overuse
            && !self.is_overusing()
            && !self.loss_controller.holds_recovery()
            && estimate_before_probe.is_some_and(|previous| estimate >= previous)
        {
            // Only refresh the measurement for the relay's peer. Do not
            // change the estimate or schedule a faster follow-up.
            let revalidated = measured.min(estimate);
            tracing::debug!(target: "webrtc_io::probe_witness", cluster = *cluster,
                bps = revalidated.as_u64(), current_bps = estimate.as_u64(),
                "revalidated bounded probe headroom");
            self.revalidated_probe_bitrate = Some(revalidated);
            self.ordinary_feedback_cluster = Some(cluster);
            self.remember_reported_ordinary_probe(cluster);
            Some(EgressEstimateEvidence::ProbeHeadroom)
        } else {
            accepted_measurement.then_some(EgressEstimateEvidence::ObservedThroughput)
        }
    }

    fn remember_reported_ordinary_probe(&mut self, cluster: TwccClusterId) {
        if self.last_reported_ordinary_probe.is_none_or(|last| *last < *cluster) {
            self.last_reported_ordinary_probe = Some(cluster);
        }
    }

    pub fn poll_timeout(&self) -> (Option<Instant>, Reason) {
        let delay_timeout = Some(self.delay_controller.poll_timeout());
        let probe_timeout = Some(self.probe_control.poll_timeout());
        let probe_estimator_timeout = Some(self.probe_estimator.poll_timeout());
        (delay_timeout, Reason::BweDelayControl)
            .soonest((probe_timeout, Reason::BweProbeControl))
            .soonest((probe_estimator_timeout, Reason::BweProbeEstimator))
    }

    /// Handle periodic timeout for BWE components.
    pub fn handle_timeout(
        &mut self,
        desired_bitrate: Bitrate,
        do_probe: bool,
        now: Instant,
    ) -> Option<ProbeClusterConfig> {
        self.delay_controller
            .handle_timeout(self.acked_bitrate_estimator.current_estimate(), now);

        // Update probe control with desired bitrate.
        self.probe_control.set_desired_bitrate(desired_bitrate);

        // Empty media queues are application-limited too. Advance the budget
        // without charging probe/padding bytes, including before the first media.
        if do_probe {
            self.alr_detector.handle_timeout(now);
        }

        // Get ALR state and forward to both probe control and loss controller
        let alr_start_time = self.alr_detector.alr_start_time();
        // ALR probing requires feedback for at least one sent packet.
        if let Some(t) = alr_start_time.filter(|_| self.started_at.is_some()) {
            self.probe_control.set_alr_start_time(t);
        } else {
            self.probe_control.set_alr_stop_time(now);
        }

        self.loss_controller.set_alr_start_time(alr_start_time);

        // Get link capacity estimate and forward to loss controller.
        let link_capacity = self.link_capacity_estimator.capacity_estimate(now);
        self.loss_controller
            .set_link_capacity_estimate(link_capacity);

        // Clean up expired probe cluster state
        self.probe_estimator.handle_timeout(now);

        // Feed the current estimate into subcontrollers, if it changed.
        self.propagate_estimate();

        // If we can't probe, clear any pending/active probes
        if !do_probe {
            self.probe_estimator.clear_probes();
        }

        self.probe_control.enable(do_probe);
        if self.probe_control.bounded && !self.feedback_allows_bounded_probe(now) {
            if now >= self.probe_control.poll_timeout() {
                tracing::debug!(target: "webrtc_io::probe_witness", gate = "feedback",
                    ack_age_ms = self.last_acked_feedback.map(|at| now.saturating_duration_since(at).as_millis() as u64),
                    congestion_age_ms = self.last_congested_feedback.map(|at| now.saturating_duration_since(at).as_millis() as u64),
                    overusing = self.is_overusing(), "bounded probe deferred");
            }
            #[cfg(feature = "_internal_test_exports")]
            tracing::trace!(
                target: "str0m::bwe::probe_gate",
                gate = "feedback",
                ack_age_ms = ?self.last_acked_feedback.map(|at| now.saturating_duration_since(at).as_millis()),
                congestion_age_ms = ?self.last_congested_feedback.map(|at| now.saturating_duration_since(at).as_millis()),
                overusing = self.is_overusing(),
                "bounded probe deferred",
            );
            self.probe_control
                .defer_bounded_probe_until(now + BITRATE_WINDOW);
            return None;
        }

        // Timeout-driven probe logic (WebRTC `Process()` equivalent).
        self.probe_control.handle_timeout(now)
    }

    fn propagate_estimate(&mut self) {
        // Do we have a value?
        let Some(estimate) = self.last_estimate() else {
            return;
        };
        // Did it change?
        if self.last_updated_estimate == Some(estimate) && !self.probe_control.bounded {
            return;
        }

        let cause = self.bandwidth_limited_cause();

        self.probe_control.set_estimated_bitrate(estimate, cause);
        self.alr_detector.set_estimated_bitrate(estimate);

        // Don't update until this changes.
        self.last_updated_estimate = Some(estimate);
    }

    fn feedback_allows_bounded_probe(&self, now: Instant) -> bool {
        self.last_acked_feedback
            .is_some_and(|at| now.saturating_duration_since(at) <= BOUNDED_PROBE_FEEDBACK_AGE)
            && self
                .last_congested_feedback
                .is_none_or(|at| now.saturating_duration_since(at) >= BOUNDED_PROBE_FEEDBACK_AGE)
            && !self.is_overusing()
    }

    fn feedback_allows_legacy_recovery(&self, now: Instant) -> bool {
        self.feedback_allows_bounded_probe(now) && !self.loss_controller.holds_recovery()
    }

    fn bandwidth_limited_cause(&self) -> BandwidthLimitedCause {
        if self.delay_controller.is_overusing() {
            return BandwidthLimitedCause::DelayBasedLimitedDelayIncreased;
        }

        match self.loss_controller.loss_based_result().state {
            LossControllerState::DelayBased => BandwidthLimitedCause::DelayBasedLimited,
            LossControllerState::Increasing => BandwidthLimitedCause::LossLimitedBweIncreasing,
            LossControllerState::Decreasing => BandwidthLimitedCause::LossLimitedBwe,
        }
    }

    /// Get the latest estimate.
    pub fn last_estimate(&self) -> Option<Bitrate> {
        let delay_estimate = self.delay_controller.last_estimate();

        let loss_result = self.loss_controller.loss_based_result();

        // Only apply loss-based limiting when actively in a loss-limiting state
        match loss_result.state {
            LossControllerState::DelayBased => {
                // Loss controller defers to delay-based estimate
                delay_estimate
            }
            LossControllerState::Decreasing | LossControllerState::Increasing => {
                // Loss controller is actively limiting or recovering
                match (delay_estimate, loss_result.bandwidth_estimate) {
                    (Some(de), Some(le)) => Some(de.min(le)),
                    (None, le @ Some(_)) => le,
                    (de @ Some(_), None) => de,
                    (None, None) => None,
                }
            }
        }
    }

    /// Start analyzing a probe cluster.
    ///
    /// This should be called when the pacer starts sending a probe cluster,
    /// to tell the estimator which cluster to watch for in TWCC feedback.
    /// Returns `true` if the probe was started, `false` if rejected.
    pub fn start_probe(&mut self, config: ProbeClusterConfig, now: Instant) -> bool {
        self.probe_estimator.probe_start(config, now)
    }

    /// End a probe cluster and mark it for cleanup.
    ///
    /// This should be called when the pacer finishes sending a probe cluster.
    /// The estimator will continue collecting feedback for a cluster history period
    /// to allow late-arriving TWCC reports to refine the estimate.
    pub fn end_probe(&mut self, now: Instant, cluster_id: TwccClusterId, sent_packets: usize) {
        self.probe_estimator.end_probe(now, cluster_id, sent_packets);
    }

    pub fn reset(&mut self, init_bitrate: Bitrate) {
        let bounded = self.probe_control.bounded;
        let revalidate_bounded_probes = self.revalidate_bounded_probes;
        let next_cluster_id = self.probe_control.next_cluster_id;
        *self = Self::new(init_bitrate);
        self.revalidate_bounded_probes = revalidate_bounded_probes;
        self.probe_control.next_cluster_id = next_cluster_id;
        if bounded {
            self.enable_bounded_probing();
            self.alr_detector.set_estimated_bitrate(init_bitrate);
        }
    }
}

/// A RTP packet that has been sent and acknowledged by the receiver in a TWCC report.
#[derive(Debug, Copy, Clone)]
pub struct AckedPacket {
    /// The TWCC sequence number
    seq_no: TwccSeq,
    /// The size of the packets in bytes.
    size: DataSize,
    /// When we sent the packet
    local_send_time: Instant,
    /// When the packet was received at the remote, note this Instant is only usable with other
    /// instants of the same type i.e. those that represent a TWCC reported receive time for this
    /// session.
    remote_recv_time: Instant,
    /// The local time when received confirmation that the other side received the seq i.e. when we
    /// received the TWCC report for this packet.
    local_recv_time: Instant,
}

impl AckedPacket {
    fn rtt(&self) -> Duration {
        self.local_recv_time - self.local_send_time
    }

    fn order_by_receive_time(lhs: &Self, rhs: &Self) -> Ordering {
        if lhs.remote_recv_time != rhs.remote_recv_time {
            lhs.remote_recv_time.cmp(&rhs.remote_recv_time)
        } else if lhs.local_send_time != rhs.local_send_time {
            lhs.local_send_time.cmp(&rhs.local_send_time)
        } else {
            lhs.seq_no.cmp(&rhs.seq_no)
        }
    }
}

// NB: Extracted for lifetime reasons
fn in_startup_phase(started_at: Option<Instant>, now: Instant) -> bool {
    started_at
        .map(|s| now.duration_since(s) <= STARTUP_PHASE)
        .unwrap_or(false)
}

impl TryFrom<&TwccSendRecord> for AckedPacket {
    type Error = ();

    fn try_from(value: &TwccSendRecord) -> Result<Self, Self::Error> {
        let Some(remote_recv_time) = value.remote_recv_time() else {
            return Err(());
        };
        let Some(local_recv_time) = value.local_recv_time() else {
            return Err(());
        };

        Ok(Self {
            seq_no: value.seq(),
            size: value.size().into(),
            local_send_time: value.local_send_time(),
            remote_recv_time,
            local_recv_time,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BandwidthUsage {
    Overuse,
    Normal,
    Underuse,
}

impl fmt::Display for BandwidthUsage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BandwidthUsage::Overuse => write!(f, "overuse"),
            BandwidthUsage::Normal => write!(f, "normal"),
            BandwidthUsage::Underuse => write!(f, "underuse"),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::rtp_::TwccPacketId;

    #[test]
    fn alr_probing_waits_for_nonempty_transport_feedback() {
        let start = Instant::now();
        let desired = Bitrate::mbps(3);
        let mut bwe = SendSideBandwidthEstimator::new(Bitrate::kbps(300));

        // Initial discovery must work before feedback or media exists.
        assert!(bwe.handle_timeout(desired, true, start).is_some());
        assert!(bwe.handle_timeout(desired, true, start).is_some());
        for second in 1..=7 {
            let now = start + Duration::from_secs(second);
            assert_eq!(bwe.update(std::iter::empty(), now), None);
            assert!(
                bwe.handle_timeout(desired, true, now).is_none(),
                "empty feedback must not authorize periodic ALR probes"
            );
        }
        assert!(bwe.alr_detector.alr_start_time().is_some());
        assert!(bwe.started_at.is_none());

        // Feedback for an actual sent packet authorizes ALR discovery.
        let now = start + Duration::from_secs(8);
        let record = TwccSendRecord::test_new(
            TwccPacketId::new(1u64),
            now - Duration::from_millis(20),
            240,
            now,
            Some(now - Duration::from_millis(10)),
        );
        assert_eq!(bwe.update(std::iter::once(&record), now), None);
        let probe = bwe.handle_timeout(desired, true, now).unwrap();
        assert!(probe.is_alr_probe());

        // A reset starts discovery afresh, including the feedback requirement.
        bwe.reset(Bitrate::kbps(300));
        assert!(bwe.handle_timeout(desired, true, now).is_some());
        assert!(bwe.handle_timeout(desired, true, now).is_some());
        for second in 1..=7 {
            assert!(
                bwe.handle_timeout(desired, true, now + Duration::from_secs(second))
                    .is_none()
            );
        }
    }

    #[test]
    fn egress_estimate_requires_a_measurement_on_the_current_path() {
        let start = Instant::now();
        for bounded in [false, true] {
            let mut bwe = Bwe::new(Bitrate::mbps(2));
            if bounded {
                bwe.enable_bounded_probing();
            }
            assert!(bwe.last_estimate().is_some());
            assert!(bwe.measured_estimate(start, start).is_none());

            for index in 0..=5 {
                let sent = start + Duration::from_millis(index * 100);
                let received = sent + Duration::from_millis(20);
                let feedback = received + Duration::from_millis(20);
                let sample = TwccSendRecord::test_new(
                    TwccPacketId::new(index),
                    sent,
                    1_200,
                    feedback,
                    Some(received),
                );
                let evidence = bwe.update(std::iter::once(&sample), feedback);
                assert_eq!(
                    evidence,
                    (index == 5).then_some(EgressEstimateEvidence::ObservedThroughput)
                );
                assert_eq!(bwe.measured_estimate(start, feedback).is_some(), index == 5);
            }

            let changed = start + Duration::from_secs(1);
            assert!(bwe.measured_estimate(changed, changed).is_none());
            bwe.reset_path();
            let first_ack = TwccSendRecord::test_new(
                TwccPacketId::new(20u64),
                changed,
                1_200,
                changed + Duration::from_millis(20),
                Some(changed + Duration::from_millis(10)),
            );
            assert_eq!(
                bwe.update(
                    std::iter::once(&first_ack),
                    changed + Duration::from_millis(20)
                ),
                None
            );
            assert!(
                bwe.measured_estimate(start, changed + Duration::from_millis(20))
                    .is_none(),
                "a first ACK cannot publish a seed even when the old route had a measurement"
            );
        }
    }

    #[test]
    fn only_a_completed_accepted_probe_attributes_headroom() {
        let start = Instant::now();
        for bounded in [false, true] {
            let mut bwe = Bwe::new(Bitrate::mbps(1));
            if bounded {
                bwe.enable_bounded_probing();
            }
            let cluster = 10.into();
            let config = ProbeClusterConfig::new(cluster, Bitrate::mbps(2), ProbeKind::Initial);
            assert!(bwe.start_probe(config, start));
            let feedback = start + Duration::from_millis(70);
            let probe: Vec<_> = (0..5)
                .map(|index| {
                    let sent = start + Duration::from_millis(index * 4);
                    TwccSendRecord::test_new(
                        TwccPacketId::with_cluster(index, cluster),
                        sent,
                        1_200,
                        feedback,
                        Some(sent + Duration::from_millis(20)),
                    )
                })
                .collect();

            assert_eq!(bwe.update(probe[..3].iter(), feedback), None);
            let next = feedback + Duration::from_millis(15);
            assert_eq!(
                bwe.update(probe[3..].iter(), next),
                Some(EgressEstimateEvidence::ProbeHeadroom)
            );
            assert!(
                bwe.last_estimate()
                    .is_some_and(|estimate| estimate > Bitrate::mbps(1))
            );
            assert_eq!(
                bwe.update(std::iter::empty(), next + Duration::from_millis(20)),
                None
            );
            bwe.reset_path();
            assert_eq!(
                bwe.update(probe.iter(), next + Duration::from_millis(40)),
                None
            );
        }
    }

    #[test]
    fn recovery_can_confirm_less_than_current_estimate_without_lowering_it() {
        let start = Instant::now();
        let mut bwe = Bwe::new(Bitrate::mbps(6));
        let first = start + Duration::from_millis(40);
        let warm = TwccSendRecord::test_new(
            TwccPacketId::new(1u64), start, 200, first, Some(start + Duration::from_millis(10)),
        );
        assert!(bwe.update(std::iter::once(&warm), first).is_none());
        let config = bwe.start_recovery_probe("video".into(), Bitrate::mbps(5), first).unwrap();
        bwe.end_probe(first + Duration::from_millis(16), config.cluster(), 8);
        let feedback = first + Duration::from_millis(100);
        let probe: Vec<_> = (0..8u64).map(|index| {
            let sent = first + Duration::from_millis(index * 2);
            TwccSendRecord::test_new(
                TwccPacketId::with_cluster(index + 2, config.cluster()),
                sent, 1_200, feedback, Some(sent + Duration::from_millis(20)),
            )
        }).collect();
        assert_ne!(
            bwe.update(probe[..7].iter(), feedback),
            Some(EgressEstimateEvidence::ProbeHeadroom),
            "a missing member can still report loss in the next feedback"
        );
        assert_eq!(bwe.update(probe[7..].iter(), feedback), Some(EgressEstimateEvidence::ProbeHeadroom));
        let confirmed = bwe.evidence_bitrate(EgressEstimateEvidence::ProbeHeadroom).unwrap();
        assert!(confirmed > Bitrate::mbps(2) && confirmed < Bitrate::mbps(5));
        assert_eq!(bwe.last_estimate(), Some(Bitrate::mbps(6)));
    }

    #[test]
    fn recovery_can_prove_more_than_an_application_limited_estimate() {
        let start = Instant::now();
        let mut bwe = Bwe::new(Bitrate::mbps(1));
        let armed_at = start + Duration::from_millis(40);
        let warm = TwccSendRecord::test_new(
            TwccPacketId::new(1u64),
            start,
            200,
            armed_at,
            Some(start + Duration::from_millis(10)),
        );
        bwe.update(std::iter::once(&warm), armed_at);
        let config = bwe
            .start_recovery_probe("video".into(), Bitrate::mbps(5), armed_at)
            .unwrap();
        assert_eq!(config.target_bitrate(), Bitrate::kbps(1_500));
        bwe.end_probe(armed_at + Duration::from_millis(15), config.cluster(), 10);
        let feedback = armed_at + Duration::from_millis(80);
        let records: Vec<_> = (0..10u64)
            .map(|index| {
                let sent = armed_at + Duration::from_micros(1_600 * index);
                TwccSendRecord::test_new(
                    TwccPacketId::with_cluster(index + 2, config.cluster()),
                    sent,
                    300,
                    feedback,
                    Some(sent + Duration::from_millis(20)),
                )
            })
            .collect();

        let evidence = bwe.update(records.iter(), feedback).unwrap();
        assert_eq!(evidence, EgressEstimateEvidence::ProbeHeadroom);
        let proved = bwe.evidence_bitrate(evidence).unwrap();
        assert!((1_349_000..=1_350_000).contains(&proved.as_u64()));
        assert_eq!(bwe.last_estimate(), Some(Bitrate::mbps(1)));

        assert_eq!(bwe.apply_recovery_rate(proved, feedback), Some(proved));
        assert_eq!(bwe.last_estimate(), Some(proved));
    }

    #[test]
    fn legacy_recovery_does_not_arm_during_active_loss_hold() {
        let start = Instant::now();
        let initial = Bitrate::mbps(1);
        let mut bwe = Bwe::new(initial);
        let feedback = start + Duration::from_millis(40);
        let warm = TwccSendRecord::test_new(
            TwccPacketId::new(1u64),
            start,
            1_200,
            feedback,
            Some(start + Duration::from_millis(20)),
        );
        bwe.update(std::iter::once(&warm), feedback);

        let now = start + Duration::from_millis(350);
        let lost: Vec<_> = (1..=27u64)
            .map(|index| {
                let sent = start + Duration::from_millis(index * 10);
                TwccSendRecord::test_new(TwccPacketId::new(index + 1), sent, 1_200, now, None)
            })
            .collect();
        let lost: Vec<_> = lost.iter().collect();
        let controller = &mut bwe.bwe.loss_controller;
        controller.set_bandwidth_estimate(initial);
        controller.set_acknowledged_bitrate(Bitrate::kbps(300));
        controller.update_bandwidth_estimate(&[&warm], initial);
        // Drive the real loss-controller transition without also tripping the
        // feedback gate, so HOLD is the only predicate rejecting recovery.
        controller.update_bandwidth_estimate(&lost, initial);
        assert!(controller.holds_recovery());
        assert!(bwe.bwe.feedback_allows_bounded_probe(now));

        let ceiling = Bitrate::mbps(2);
        let before = bwe.last_estimate();
        assert!(
            bwe.start_recovery_probe("video".into(), ceiling, now)
                .is_none()
        );
        assert_eq!(bwe.apply_recovery_rate(ceiling, now), None);
        assert_eq!(bwe.last_estimate(), before);
    }

    #[test]
    fn unrelated_fresh_ack_does_not_refresh_old_recovery_probe() {
        let start = Instant::now();
        let mut bwe = Bwe::new(Bitrate::mbps(1));
        let fresh_record = |sequence, sent, feedback| {
            TwccSendRecord::test_new(
                TwccPacketId::new(sequence),
                sent,
                1_200,
                feedback,
                Some(sent + Duration::from_millis(10)),
            )
        };
        let armed_at = start + Duration::from_millis(40);
        bwe.update([&fresh_record(1u64, start, armed_at)].into_iter(), armed_at);
        let config = bwe
            .start_recovery_probe("video".into(), Bitrate::mbps(2), armed_at)
            .unwrap();
        bwe.end_probe(armed_at + Duration::from_millis(20), config.cluster(), 5);
        let late = armed_at + Duration::from_millis(1_100);
        let stale: Vec<_> = (0..5u64)
            .map(|index| {
                let sent = armed_at + Duration::from_millis(index * 4);
                TwccSendRecord::test_new(
                    TwccPacketId::with_cluster(index + 2, config.cluster()),
                    sent,
                    1_200,
                    late,
                    Some(sent + Duration::from_millis(20)),
                )
            })
            .collect();
        let unrelated = fresh_record(7, late - Duration::from_millis(40), late);
        assert_ne!(
            bwe.update(stale.iter().chain([&unrelated]), late),
            Some(EgressEstimateEvidence::ProbeHeadroom)
        );
    }

    #[test]
    fn bounded_probing_respects_loss_reported_after_its_ack_freshness_window() {
        let start = Instant::now();
        let mut bwe = Bwe::new(Bitrate::mbps(1));
        bwe.enable_bounded_probing();
        let now = start + Duration::from_millis(1_100);
        let old_loss = TwccSendRecord::test_new(TwccPacketId::new(1u64), start, 200, now, None);
        let sent = now - Duration::from_millis(20);
        let current_ack = TwccSendRecord::test_new(
            TwccPacketId::new(2u64), sent, 200, now, Some(sent + Duration::from_millis(10)),
        );
        bwe.update([&old_loss, &current_ack].into_iter(), now);
        assert!(!bwe.bwe.feedback_allows_bounded_probe(now));
    }

    #[test]
    fn fresh_increasing_arrival_delay_can_bind_the_estimate() {
        let start = Instant::now();
        let mut bwe = Bwe::new(Bitrate::mbps(2));
        let mut decreased_on_fresh_overuse = false;
        for index in 0..55 {
            let sent = start + Duration::from_millis(index * 20);
            let received = sent + Duration::from_millis(20 + index * index / 4);
            let feedback = received + Duration::from_millis(10);
            let ack = TwccSendRecord::test_new(
                TwccPacketId::new(index),
                sent,
                1_200,
                feedback,
                Some(received),
            );
            let before = bwe.last_estimate();
            if bwe.update(std::iter::once(&ack), feedback)
                == Some(EgressEstimateEvidence::DelayOveruse)
            {
                assert!(bwe.is_overusing());
                assert!(bwe.last_estimate() < before);
                decreased_on_fresh_overuse = true;
                assert_eq!(
                    bwe.update(std::iter::empty(), feedback + Duration::from_millis(1)),
                    None
                );
            }
        }
        assert!(
            decreased_on_fresh_overuse,
            "a rising queue must support a binding delay reduction"
        );
    }

    #[test]
    fn bitrate_targets_survive_estimator_reset() {
        let mut bwe = Bwe::new(Bitrate::kbps(300));
        bwe.set_bitrate(Bitrate::kbps(800), Bitrate::mbps(3));
        bwe.reset(Bitrate::kbps(200));
        assert_eq!(bwe.minimum_bitrate(), Bitrate::kbps(800));
        assert_eq!(bwe.desired_bitrate, Bitrate::mbps(3));
        assert_eq!(bwe.last_estimate(), Some(Bitrate::kbps(200)));
    }

    #[test]
    fn minimum_is_clamped_to_desired_and_can_be_cleared() {
        let mut bwe = Bwe::new(Bitrate::kbps(300));
        bwe.set_bitrate(Bitrate::mbps(2), Bitrate::mbps(1));
        assert_eq!(bwe.minimum_bitrate(), Bitrate::mbps(1));
        assert_eq!(bwe.desired_bitrate, Bitrate::mbps(1));
        bwe.set_bitrate(Bitrate::ZERO, Bitrate::mbps(1));
        assert_eq!(bwe.minimum_bitrate(), Bitrate::ZERO);
        assert_eq!(bwe.desired_bitrate, Bitrate::mbps(1));
    }
}
