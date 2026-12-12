use std::collections::{HashMap, VecDeque};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::Event;
use crate::bwe::BweKind;
use crate::bwe_::Bwe;
use crate::config::KeyingMaterial;
use crate::config_mod::RtcpReportIntervals;
use crate::crypto::CryptoProvider;
use crate::crypto::dtls::SrtpProfile;
use crate::egress_budget::{
    EgressBudget, EgressDecision, MAX_AGE as EGRESS_EVIDENCE_MAX_AGE, PacketKind, PrimaryAck,
    QualifiedVideoEgressBudget, VideoEgressBudget,
};
use crate::format::{CodecConfig, CodecSpec, PayloadParams};
use crate::format::Vp9PacketizerMode;
use crate::io::DatagramSend;
use crate::media::AppSpecificFeedback;
use crate::media::Media;
use crate::media::{KeyframeRequestKind, MID_PROBE};
use crate::media::{MediaAdded, MediaChanged};
use crate::pacer::PacerControl;
use crate::pacer::{Pacer, PacerImpl};
use crate::packet::{RedBlock, RedDecoder, red_same_pt_blocks};
use crate::poll::Wake;
use crate::rtp::{Extension, RawPacket};
use crate::rtp_::Direction;
use crate::rtp_::ExtensionValues;
use crate::rtp_::MediaTime;
use crate::rtp_::MidRid;
use crate::rtp_::Pli;
use crate::rtp_::Pt;
use crate::rtp_::SRTCP_OVERHEAD;
use crate::rtp_::SeqNo;
use crate::rtp_::SeqNoWindow;
use crate::rtp_::{Bitrate, DataSize, ExtensionMap, Goodbye, Mid, ReportList, Rtcp, RtcpFb};
use crate::rtp_::{Dlrr, DlrrItem, ExtendedReport, ReportBlock};
use crate::rtp_::{RtpHeader, SessionId, TwccPacketId, extend_u16};
use crate::rtp_::{SrtpContext, Ssrc};
use crate::rtp_::{TwccClusterId, TwccRecvRegister, TwccSendRegister, TwccSeq};
use crate::sdp::{MediaType, Sdp};
use crate::stats::StatsSnapshot;
use crate::streams::{RtpPacket, StreamTimeoutConfig, Streams};
use crate::util::{Soonest, SystemTimeExt, already_happened, not_happening};
use crate::{Reason, net};
use crate::{RtcConfig, RtcError, RtpEgressFeedback, RtpEgressTag};

/// Minimum interval between NACK polls. Per-packet retries also wait for RTT.
/// Keep this high enough to avoid additional problems in very bad network conditions.
const NACK_MIN_INTERVAL: Duration = Duration::from_millis(33);

/// Delay between reports of TWCC. This is deliberately very low.
const TWCC_INTERVAL: Duration = Duration::from_millis(50);

/// Send-time window over which retained route feedback conditions egress decisions.
const EGRESS_DECISION_LOSS_WINDOW: Duration = Duration::from_secs(2);

const OFFERED_RATE_WINDOW: Duration = Duration::from_millis(500);
const REMB_PACING_MAX_AGE: Duration = Duration::from_secs(2);
// One 1,500-byte packet per 500 ms, the existing media debt horizon. Below
// this, integer byte accounting cannot represent a normal video packet well.
const MIN_FALLBACK_VIDEO_PACING_BPS: u64 = 24_000;

/// Maximum number of pending RRTR entries before oldest are dropped.
const MAX_PENDING_RRTRS: usize = 300;

/// Maximum number of DLRR items to include in a single ExtendedReport.
const MAX_DLRR_PER_REPORT: usize = 50;

pub(crate) struct Session {
    id: SessionId,

    // These fields are pub to allow session_sdp.rs modify them.
    // Notice the fields are maybe not in m-line index order since the app
    // might be spliced in somewhere.
    pub medias: Vec<Media>,

    // The actual RTP encoded streams.
    pub streams: Streams,

    /// The app m-line. Spliced into medias above.
    app: Option<(Mid, usize)>,

    reordering_size_audio: usize,
    reordering_size_video: usize,
    reordering_timeout_audio: Option<Duration>,
    intervals: RtcpReportIntervals,
    pub send_buffer_audio: usize,
    pub send_buffer_video: usize,

    /// Extension mappings are _per BUNDLE_, but we can only have one a=group BUNDLE
    /// in WebRTC (one ice connection), so they are effectively per session.
    pub exts: ExtensionMap,

    // Configuration of how we are sending/receiving media.
    pub codec_config: CodecConfig,

    // Payload params for SSRC 0 BWE probes.
    // Lazy init when we see the PT.
    probe_payload_params: Option<PayloadParams>,

    srtp_rx: Option<SrtpContext>,
    srtp_tx: Option<SrtpContext>,
    last_nack: Instant,
    last_twcc: Instant,
    twcc: u64,
    route_first_twcc: Option<TwccSeq>,
    recovery_reset_first_twcc: Option<TwccSeq>,
    video_recovery_probe: Option<VideoRecoveryProbe>,
    recent_primary_mids: [Option<(Mid, Instant)>; 2],
    verification_sample: Option<VerificationOriginal>,
    verification_acked: Option<VerificationOriginal>,
    video_recovery_retry_at: Option<Instant>,
    bounded_repair: bool,
    repair_route: Option<(TwccSeq, Instant)>,
    repair_rtt: Option<(Instant, Duration)>,
    // The controller's tuple path can outlive the currently nominated proof.
    active_egress_first_twcc: Option<TwccSeq>,
    egress_first_twcc: Option<TwccSeq>,
    egress_measurement: Option<(Instant, Bitrate)>,
    egress_probe_epochs: VecDeque<(TwccClusterId, u64)>,
    egress_budget: EgressBudget,
    no_twcc_pacing: Option<NoTwccPacing>,
    twcc_rx_register: TwccRecvRegister,
    twcc_tx_register: TwccSendRegister,
    max_rx_seq_lookup: HashMap<Ssrc, SeqNoWindow>,

    bwe: Option<Bwe>,
    bwe_last_event: Option<(Bitrate, bool)>,

    enable_twcc_feedback: bool,

    /// A pacer for sending RTP at specific rate.
    pacer: PacerImpl,
    pacer_control: PacerControl,
    ordinary_pacing_ceiling: Option<Bitrate>,
    pub(crate) egress_loss_reported_at: Option<Instant>,

    // temporary buffer when getting the next (unencrypted) RTP packet from Media line.
    poll_packet_buf: Vec<u8>,

    // Next packet for RtpPacket event.
    pending_packet: Option<RtpPacket>,

    // Total RTP payload bytes for media, including retransmissions.
    media_bytes_rx: u64,
    media_bytes_tx: u64,

    pub ice_lite: bool,

    /// Whether we are running in RTP-mode.
    pub rtp_mode: bool,

    /// VP9 packetizer mode.
    vp9_packetizer_mode: Vp9PacketizerMode,

    feedback_tx: VecDeque<Rtcp>,
    feedback_rx: VecDeque<Rtcp>,
    rtp_closing: bool,

    /// Pending RRTRs from remote SSRCs in FIFO order, deduplicated by SSRC.
    /// A new RRTR for an already-pending SSRC updates its value in place.
    /// Capped at 300 entries; at most 50 are consumed per DLRR report.
    pending_rrtrs: VecDeque<(Ssrc, LastRrtr)>,

    raw_packets: Option<VecDeque<Box<RawPacket>>>,

    // Pending application-specific feedback (PSFB FMT=15) messages to emit as events.
    pending_app_feedback: Option<AppSpecificFeedback>,

    /// Target MTU (start) and warn threshold (end). Buffer sizing uses the
    /// target; oversized outgoing datagrams above the warn threshold log a warning.
    mtu: RangeInclusive<usize>,

    #[cfg(feature = "_internal_test_exports")]
    pending_probe: Option<crate::bwe_::ProbeClusterConfig>,
}

/// Last RRTR (Receiver Reference Time Report, RFC 3611 §4.4) received from a remote SSRC.
/// Stored at session level so we can respond with a DLRR regardless of which local stream
/// the remote is observing.
#[derive(Debug, Clone, Copy)]
struct LastRrtr {
    /// Middle 32 bits of the RRTR NTP timestamp (compact NTP / LRR).
    lrr: u32,
    /// When the RRTR arrived locally.
    received_at: Instant,
}

#[derive(Clone, Copy)]
struct VerificationOriginal {
    primary: PrimaryAck,
    ssrc: Ssrc,
    rtx_ssrc: Ssrc,
    seq: SeqNo,
    epoch: u64,
}

#[derive(Clone, Copy)]
struct VideoRecoveryProbe {
    verification_until: Option<Instant>,
    verification_completed: bool,
    owner_selected: bool,
    original: Option<VerificationOriginal>,
    target: Bitrate,
    media: (Mid, Pt),
    witness: PrimaryAck,
    cluster: TwccClusterId,
    deadline: Instant,
    not_before: Instant,
    pending: Option<PendingVideoRecovery>,
}

#[derive(Clone, Copy)]
struct PendingVideoRecovery {
    measured_at: Instant,
    primary: PrimaryAck,
    raw_bps: u32,
}

#[derive(Default)]
struct NoTwccPacing {
    video_mids: Vec<Mid>,
    sampled_since: Option<Instant>,
    sampled_bytes: usize,
    nominal: Option<Bitrate>,
    remb: Option<(Ssrc, Bitrate, Instant)>,
}

impl NoTwccPacing {
    fn observe_primary(&mut self, now: Instant, bytes: usize) {
        if self.sampled_since.is_some_and(|since| {
            now.saturating_duration_since(since) > OFFERED_RATE_WINDOW * 2
        }) {
            self.sampled_since = None;
            self.sampled_bytes = 0;
            self.nominal = None;
        }
        if bytes == 0 {
            return;
        }
        let Some(since) = self.sampled_since else {
            // A single queued access unit, especially a keyframe, cannot
            // establish a rate. Count only arrivals after this boundary.
            self.sampled_since = Some(now);
            return;
        };
        let elapsed = now.saturating_duration_since(since);
        self.sampled_bytes = self.sampled_bytes.saturating_add(bytes);
        if elapsed >= OFFERED_RATE_WINDOW {
            self.nominal = Some(DataSize::from(self.sampled_bytes) / elapsed);
            self.sampled_since = Some(now);
            self.sampled_bytes = 0;
        }
    }
}

impl Session {
    pub fn new(config: &RtcConfig) -> Self {
        let mut id = SessionId::new();
        // Max 2^62 - 1: https://bugzilla.mozilla.org/show_bug.cgi?id=861895
        const MAX_ID: u64 = 2_u64.pow(62) - 1;
        while *id > MAX_ID {
            id = (*id >> 1).into();
        }
        let (pacer, bwe) = if let Some(config) = &config.bwe_config {
            let rate = config.initial_bitrate;
            let pacer = if config.bounded_probing {
                PacerImpl::congestion_limited(rate)
            } else {
                PacerImpl::leaky_bucket(rate * 2.0)
            };
            let mut bwe = Bwe::new(rate);
            if config.bounded_probing {
                bwe.enable_bounded_probing();
            }
            (pacer, Some(bwe))
        } else {
            (PacerImpl::null(), None)
        };

        let enable_stats = config.stats_interval.is_some();

        Session {
            id,
            medias: vec![],
            streams: Streams::new(enable_stats, *config.mtu.end(), config.pause_threshold),
            app: None,
            reordering_size_audio: config.reordering_size_audio,
            reordering_size_video: config.reordering_size_video,
            reordering_timeout_audio: config.reordering_timeout_audio,
            intervals: config.intervals,
            send_buffer_audio: config.send_buffer_audio,
            send_buffer_video: config.send_buffer_video,
            exts: config.exts.clone(),

            // Both sending and receiving starts from the configured codecs.
            // These can then be changed in the SDP OFFER/ANSWER dance.
            codec_config: config.codec_config.clone(),
            probe_payload_params: None,

            srtp_rx: None,
            srtp_tx: None,
            last_nack: already_happened(),
            last_twcc: already_happened(),
            twcc: 0,
            route_first_twcc: None,
            recovery_reset_first_twcc: None,
            video_recovery_probe: None,
            recent_primary_mids: [None; 2],
            verification_sample: None,
            verification_acked: None,
            video_recovery_retry_at: None,
            bounded_repair: config
                .bwe_config
                .as_ref()
                .is_some_and(|bwe| bwe.bounded_probing),
            repair_route: None,
            repair_rtt: None,
            active_egress_first_twcc: None,
            egress_first_twcc: None,
            egress_measurement: None,
            egress_probe_epochs: VecDeque::new(),
            egress_budget: EgressBudget::new(),
            no_twcc_pacing: None,
            twcc_rx_register: TwccRecvRegister::new(100),
            twcc_tx_register: TwccSendRegister::new(1000),
            max_rx_seq_lookup: HashMap::new(),
            bwe,
            bwe_last_event: None,
            enable_twcc_feedback: false,
            pacer,
            pacer_control: PacerControl::new(config.bwe_pacing_factor),
            ordinary_pacing_ceiling: None,
            egress_loss_reported_at: None,
            poll_packet_buf: vec![0; 2000],
            pending_packet: None,
            media_bytes_rx: 0,
            media_bytes_tx: 0,
            ice_lite: config.ice_lite,
            rtp_mode: config.rtp_mode,
            vp9_packetizer_mode: config.vp9_packetizer_mode,
            feedback_tx: VecDeque::new(),
            feedback_rx: VecDeque::new(),
            rtp_closing: false,
            pending_rrtrs: VecDeque::new(),
            raw_packets: if config.enable_raw_packets {
                Some(VecDeque::new())
            } else {
                None
            },
            pending_app_feedback: None,
            mtu: config.mtu.clone(),
            #[cfg(feature = "_internal_test_exports")]
            pending_probe: None,
        }
    }

    fn mtu(&self) -> usize {
        *self.mtu.start()
    }

    fn mtu_warn(&self) -> usize {
        *self.mtu.end()
    }

    pub fn id(&self) -> SessionId {
        self.id
    }

    pub fn set_app(&mut self, mid: Mid, index: usize) -> Result<(), String> {
        if let Some((mid_existing, index_existing)) = self.app {
            if mid_existing != mid {
                return Err(format!("App mid changed {} != {}", mid, mid_existing,));
            }
            if index_existing != index {
                return Err(format!("App index changed {} != {}", index, index_existing,));
            }
        } else {
            self.app = Some((mid, index));
        }
        Ok(())
    }

    pub fn app(&self) -> &Option<(Mid, usize)> {
        &self.app
    }

    pub fn set_keying_material(
        &mut self,
        mat: KeyingMaterial,
        crypto: &CryptoProvider,
        srtp_profile: SrtpProfile,
        active: bool,
    ) {
        // TODO: rename this to `initialise_srtp_context`?
        // Whether we're active or passive determines if we use the left or right
        // hand side of the key material to derive input/output.
        let left = active;

        self.srtp_rx = Some(SrtpContext::new(crypto, srtp_profile, &mat, !left));
        self.srtp_tx = Some(SrtpContext::new(crypto, srtp_profile, &mat, left));
    }

    pub fn handle_timeout(&mut self, now: Instant, wake: &mut Wake) -> Result<(), RtcError> {
        if self.rtp_closing {
            // Closing only drains previously queued BYEs; this timeout changes nothing.
            wake.no_events();
            wake.no_timeout();
            return Ok(());
        }

        // Payload ready media.
        self.do_payload(now)?;

        let sender_ssrc = self.streams.first_ssrc_local();

        let do_nack = now >= self.nack_at().unwrap_or(not_happening());

        let admitted_paced_bytes = self.streams.handle_timeout(
            now,
            sender_ssrc,
            do_nack,
            &self.medias,
            StreamTimeoutConfig {
                codecs: &self.codec_config,
                intervals: self.intervals,
            },
            &mut self.feedback_tx,
        );

        // Flush any pending RRTRs as a DLRR alongside the Sender Report compound packet.
        // We piggyback on the SR cadence so the DLRR doesn't generate extra standalone
        // RTCP traffic that could perturb bandwidth estimation.
        // Consume at most 50 entries per report; the rest remain for subsequent SRs.
        if !self.pending_rrtrs.is_empty()
            && self
                .feedback_tx
                .iter()
                .any(|r| matches!(r, Rtcp::SenderReport(_)))
        {
            let n = self.pending_rrtrs.len().min(MAX_DLRR_PER_REPORT);
            let items: Vec<DlrrItem> = self
                .pending_rrtrs
                .drain(..n)
                .map(|(ssrc, rrtr)| {
                    let delay = now.saturating_duration_since(rrtr.received_at);
                    let last_rr_delay = ((delay.as_micros() * 65_536) / 1_000_000) as u32;
                    DlrrItem {
                        ssrc,
                        last_rr_time: rrtr.lrr,
                        last_rr_delay,
                    }
                })
                .collect();

            self.feedback_tx
                .push_back(Rtcp::ExtendedReport(ExtendedReport {
                    ssrc: sender_ssrc,
                    blocks: vec![ReportBlock::Dlrr(Dlrr { items })],
                }));
        }

        if do_nack {
            self.last_nack = now;
        }

        let probe_media = self.handle_timeout_bwe(now, admitted_paced_bytes);
        self.update_queue_state(now, probe_media);

        if let Some(twcc_at) = self.twcc_at() {
            if now >= twcc_at {
                self.create_twcc_feedback(sender_ssrc, now);
            }
        }

        Ok(())
    }

    fn handle_timeout_bwe(&mut self, now: Instant, admitted_paced_bytes: usize) -> Option<(Mid, Pt)> {
        self.invalidate_changed_video_recovery_binding();
        self.expire_video_recovery_probe(now);
        self.bwe.as_ref()?;

        // We can request probes once SRTP keys are available and a non-stopped,
        // sending media section has both a transport sequence extension and a
        // payload type supporting TWCC feedback. No prior media packet or RTX
        // stream is required. The Direct API uses its configured capabilities.
        let probe_media = self.probe_media();
        let use_fallback = self.uses_no_twcc_video_pacing();
        self.update_no_twcc_pacing(now, admitted_paced_bytes, use_fallback);
        let probe_media = probe_media.filter(|_| self.srtp_tx.is_some() && !use_fallback);
        let do_probe = probe_media.is_some();
        let bwe = self.bwe.as_mut()?;

        if let Some(probe_config) = bwe.handle_timeout(now, do_probe) {
            // Only start the probe in the pacer if the estimator accepted it.
            if bwe.start_probe(probe_config, now) {
                tracing::debug!(target: "webrtc_io::probe_witness", cluster = *probe_config.cluster(),
                    target_bps = probe_config.target_bitrate().as_u64(), "probe start");
                #[cfg(feature = "_internal_test_exports")]
                {
                    self.pending_probe = Some(probe_config);
                }
                Self::stamp_egress_probe(
                    &mut self.egress_probe_epochs,
                    self.egress_budget
                        .route_epoch()
                        .filter(|_| self.egress_first_twcc.is_some()),
                    probe_config.cluster(),
                );
                self.pacer.start_probe(probe_config);
            }
        }

        // Check if active probe just completed
        if let Some((cluster_id, sent_packets)) = self.pacer.check_probe_complete(now) {
            tracing::debug!(target: "webrtc_io::probe_witness", cluster = *cluster_id, sent_packets,
                "probe pacing ended");
            bwe.end_probe(now, cluster_id, sent_packets);
            self.streams.set_probe_media(None);
        }
        probe_media
    }

    fn update_queue_state(&mut self, now: Instant, probe_media: Option<(Mid, Pt)>) {
        // Do not make unsendable media/padding ready before DTLS supplies keys.
        // Otherwise an immediate pacer deadline can starve the application's I/O.
        if self.srtp_tx.is_none() {
            return;
        }

        let probe_media = probe_media.filter(|_| self.pacer.active_cluster().is_some());
        self.streams.set_probe_media(probe_media);
        let recovery = self.active_video_recovery_probe().map(|probe| probe.media);
        let medias = &self.medias;
        let codecs = &self.codec_config;
        let iter = self.streams.send_queue_states(now, |mid, pt| {
            if recovery.is_some() {
                // Recovery padding belongs to the bound fallback stream and
                // can be retired without touching queued media or RTX.
                return false;
            }
            // Reuse the already-validated fallback binding when it matches.
            probe_media == Some((mid, pt))
                || medias
                    .iter()
                    .find(|m| m.mid() == mid)
                    .is_some_and(|media| Self::probe_pt(media, codecs, Some(pt)).is_some())
        });

        let Some(padding_request) = self.pacer.handle_timeout(now, iter) else {
            return;
        };

        if padding_request.midrid == MidRid(MID_PROBE, None)
            && self.active_video_recovery_probe().is_some_and(|p| p.original.is_some()) {
            // The virtual probe queue owns this send slot. Serialize the
            // nominated acknowledged original directly on the real RTX stream.
            return;
        }
        let stream = self
            .streams
            .stream_tx_by_midrid(padding_request.midrid)
            .expect("pacer to use an existing stream");

        stream.generate_padding(padding_request.padding, padding_request.blank_only);
    }

    // Use a negotiated PT and MID so browser transports can route the packet to
    // their receive-side congestion controller before discarding the empty payload.
    fn probe_media(&self) -> Option<(Mid, Pt)> {
        if let Some(probe) = self.active_video_recovery_probe() {
            let (mid, pt) = probe.media;
            return self
                .media_by_mid(mid)
                .and_then(|media| Self::probe_pt(media, &self.codec_config, Some(pt)))
                .map(|pt| (mid, pt));
        }
        self.medias.iter().find_map(|media| {
            Self::probe_pt(media, &self.codec_config, None).map(|pt| (media.mid(), pt))
        })
    }

    fn active_video_recovery_probe(&self) -> Option<VideoRecoveryProbe> {
        self.video_recovery_probe
            .filter(|probe| self.pacer.active_cluster() == Some(probe.cluster))
    }

    fn video_recovery_deadline(&self) -> Option<Instant> {
        let probe = self.video_recovery_probe?;
        let local = (probe.pending.is_some() || self.pacer.active_cluster() == Some(probe.cluster))
            .then(|| self.pacer.recovery_send_deadline().map_or(probe.deadline, |end| end.min(probe.deadline)));
        match (probe.verification_until, local) {
            (Some(until), Some(local)) => Some(until.min(local)),
            (until, local) => until.or(local),
        }
    }

    fn expire_video_recovery_probe(&mut self, now: Instant) {
        if self.video_recovery_deadline().is_some_and(|deadline| now >= deadline) {
            if let Some(probe) = self.video_recovery_probe {
                tracing::debug!(target: "webrtc_io::probe_witness", cluster = *probe.cluster,
                    awaiting_primary = probe.pending.is_some(), completed = probe.verification_completed,
                    "selected probe expired");
            }
            self.cancel_video_recovery_probe();
        }
    }

    // A regular padding source needs feedback for its actual payload type;
    // the SSRC 0 fallback can use any eligible payload type on this media.
    fn probe_pt(media: &Media, codecs: &CodecConfig, padding_pt: Option<Pt>) -> Option<Pt> {
        if media.stopped() || !media.direction().is_sending() {
            return None;
        }
        media
            .remote_extmap()
            .id_of(Extension::TransportSequenceNumber)?;
        codecs
            .params()
            .iter()
            .find(|p| {
                padding_pt.is_none_or(|pt| p.pt() == pt)
                    && p.fb_transport_cc()
                    && p.spec().codec.is_audio() == media.kind().is_audio()
                    && (media.remote_pts().is_empty() || media.remote_pts().contains(&p.pt()))
            })
            .map(|p| p.pt())
    }

    fn create_twcc_feedback(&mut self, sender_ssrc: Ssrc, now: Instant) -> Option<()> {
        self.last_twcc = now;
        let mut twcc = self.twcc_rx_register.build_report(self.mtu() - 100)?;

        // These SSRC are on media level, but twcc is on session level,
        // we fill in the first discovered media SSRC in each direction.
        twcc.sender_ssrc = sender_ssrc;
        twcc.ssrc = self.streams.first_ssrc_remote();

        trace!("Created feedback TWCC: {:?}", twcc);
        self.feedback_tx.push_front(Rtcp::Twcc(twcc));
        Some(())
    }

    /// Enqueue an application-specific feedback message (PSFB FMT=15, PT=206) for
    /// transmission as part of the regular RTCP compound packet.
    pub(crate) fn send_app_specific_feedback(
        &mut self,
        sender_ssrc: Ssrc,
        media_ssrc: Ssrc,
        payload: impl Into<Arc<[u8]>>,
    ) {
        use crate::rtp_::AppSpecificFeedback as RtcpAppFeedback;
        let feedback = RtcpAppFeedback {
            sender_ssrc,
            media_ssrc,
            payload: payload.into(),
        };
        self.feedback_tx
            .push_back(Rtcp::AppSpecificFeedback(feedback));
    }

    /// Enqueue a Picture Loss Indication (PLI, PT=206 FMT=1) for `media_ssrc`, to be
    /// sent as part of the regular RTCP compound packet. The feedback packet's sender
    /// SSRC is set to `sender_ssrc`.
    pub(crate) fn send_pli_feedback(&mut self, sender_ssrc: Ssrc, media_ssrc: Ssrc) {
        self.feedback_tx.push_back(Rtcp::Pli(Pli {
            sender_ssrc,
            ssrc: media_ssrc,
        }));
    }

    pub fn handle_rtp_receive(&mut self, now: Instant, message: &[u8], wake: &mut Wake) {
        let Some(header) = RtpHeader::parse(message, &self.exts) else {
            // Parsing has not touched stream state. Later rejection paths can have.
            wake.no_events();
            wake.no_timeout();
            trace!("Failed to parse RTP header");
            return;
        };

        self.handle_rtp(now, header, message);
    }

    pub fn handle_rtcp_receive(
        &mut self,
        now: Instant,
        message: &[u8],
        on_nominated_route: bool,
        observe: Option<&mut dyn FnMut(RtpEgressFeedback)>,
        wake: &mut Wake,
    ) {
        // According to spec, the outer enclosing SRTCP packet should always be a SR or RR,
        // even if it's irrelevant and empty.
        // In practice I'm not sure that is happening, because libWebRTC hates empty packets.
        if self.handle_rtcp(now, message, on_nominated_route, observe, wake).is_none() {
            // Missing keys or failed authentication: no reports reached the session.
            wake.no_events();
            wake.no_timeout();
        }
    }

    fn mid_and_ssrc_for_header(&mut self, now: Instant, header: &RtpHeader) -> Option<(Mid, Ssrc)> {
        let ssrc_header = header.ssrc;

        // SSRC 0 is used for non-media BWE probes from libwebrtc.
        // These probes need TWCC feedback but don't carry actual media.
        if ssrc_header.is_probe() {
            return self.ensure_probe_stream(header.payload_type);
        }

        if let Some(r) = self.streams.mid_ssrc_rx_by_ssrc_or_rtx(now, ssrc_header) {
            return Some(r);
        }

        // Attempt to dynamically map this header to some Media/ReceiveStream.
        self.map_dynamic(header);

        // The dynamic mapping might have added an entry by now.
        if let Some(r) = self.streams.mid_ssrc_rx_by_ssrc_or_rtx(now, ssrc_header) {
            return Some(r);
        }

        None
    }

    /// Creates the probe stream on-demand for handling SSRC 0 BWE probes.
    ///
    /// No Media is created since probes don't carry real media - they only need
    /// SRTP decryption and TWCC feedback.
    fn ensure_probe_stream(&mut self, pt: Pt) -> Option<(Mid, Ssrc)> {
        let ssrc: Ssrc = 0.into();
        let midrid = MidRid(MID_PROBE, None);

        // Add PayloadParams for this PT if not already configured.
        // Probes may use different PTs, so we add them as we see them.
        if self
            .probe_payload_params
            .as_ref()
            .is_none_or(|p| p.pt() != pt)
        {
            self.probe_payload_params = Some(PayloadParams::new_probe(pt));
        }

        // Create the stream with NACK suppressed (probes don't need retransmission).
        // Reusing it must not invalidate the cached NACK state on every packet.
        if !self.streams.has_stream_rx(ssrc) {
            self.streams.expect_stream_rx(ssrc, None, midrid, true);
        }

        Some((MID_PROBE, ssrc))
    }

    fn map_dynamic(&mut self, header: &RtpHeader) {
        // There are two strategies for dynamically mapping SSRC. Both use the RTP "mid"
        // header extension.
        // A) Mid+Rid - used when doing simulcast. Rid points out which
        //              simulcast layer is in use. There is a separate header
        //              to indicate repair (RTX) stream.
        // B) Mid+PT - when not doing simulcast, the PT identifies whether
        //             this is a repair stream.

        let Some(mid) = header.ext_vals.mid else {
            return;
        };
        let rid = header.ext_vals.rid.or(header.ext_vals.rid_repair);

        // The media the mid points out. Bail if the mid points to something
        // we don't know about.
        let Some(media) = self.medias.iter_mut().find(|m| m.mid() == mid) else {
            return;
        };

        // Figure out which payload the PT maps to. Either main or RTX.
        let maybe_payload = self.codec_config.iter().find(|p| {
            p.pt() == header.payload_type
                || p.resend() == Some(header.payload_type)
                || p.red() == Some(header.payload_type)
        });

        // If we don't find it, bail out.
        let Some(payload) = maybe_payload else {
            return;
        };

        if let Some(rid) = rid {
            // Case A - use the rid_repair header to identify RTX.
            let is_main = header.ext_vals.rid.is_some();

            let midrid = MidRid(mid, Some(rid));

            self.streams
                .map_dynamic_by_rid(header.ssrc, midrid, media, *payload, is_main);
        } else {
            // Case B - the payload type identifies RTX. RED rides the main SSRC, so a RED
            // PT is also "main".
            let is_main =
                payload.pt() == header.payload_type || payload.red() == Some(header.payload_type);

            let midrid = MidRid(mid, None);

            self.streams
                .map_dynamic_by_pt(header.ssrc, midrid, media, *payload, is_main);
        }
    }

    pub(crate) fn handle_rtp(&mut self, now: Instant, mut header: RtpHeader, buf: &[u8]) {
        // Rewrite absolute-send-time (if present) to be relative to now.
        header.ext_vals.update_absolute_send_time(now);

        trace!("Handle RTP: {:?}", header);

        // Early repair padding has no main stream yet, but still needs transport feedback.
        let mapped = self.mid_and_ssrc_for_header(now, &header);
        let can_receive = mapped.is_some() || self.is_early_rtx_padding(&header);
        if !can_receive {
            trace!("No mid/SSRC for header: {:?}", header);
            return;
        }

        let srtp = match self.srtp_rx.as_mut() {
            Some(v) => v,
            None => {
                trace!("Rejecting SRTP while missing SrtpContext");
                return;
            }
        };

        let mut stream = mapped.and_then(|(_, ssrc)| self.streams.stream_rx(&ssrc));
        let maybe_params = if header.ssrc.is_probe() {
            self.probe_payload_params.as_ref()
        } else {
            main_payload_params(&self.codec_config, header.payload_type)
        };

        let params = match maybe_params {
            Some(p) => p,
            None => {
                trace!(
                    "No payload params could be found (main or RTX) for {:?}",
                    header.payload_type
                );
                return;
            }
        };
        let clock_rate = params.spec().rtp_clock_rate();
        let pt = params.pt();
        let is_red = params.red() == Some(header.payload_type);
        // RTX padding may use the main payload type, so an associated RTX SSRC takes precedence.
        let repair_ssrc = stream.as_ref().and_then(|s| s.rtx());
        let is_repair = repair_ssrc == Some(header.ssrc) || (!is_red && pt != header.payload_type);
        let history = self.max_rx_seq_lookup.get(&header.ssrc);
        let mut seq_no = if let Some(stream) = &mut stream {
            let max_seq_lookup = make_max_seq_lookup(&self.max_rx_seq_lookup);
            stream.extend_seq(&header, is_repair, max_seq_lookup)
        } else {
            let max_seq = history.map(|s| s.max_seq());
            header.sequence_number(max_seq)
        };
        let is_repair_padding = is_repair && header.has_padding;
        let use_session_history = is_repair_padding || stream.is_none();
        // A newly discovered stream restores only the RTX maximum and blocks older packets.
        // Keep using the session bitmap for padding so unseen reordered packets still count,
        // while padding already received before discovery remains protected against replay.
        let is_new = if use_session_history {
            history.is_none_or(|history| history.accepts(seq_no))
        } else {
            let stream = stream.as_ref().unwrap();
            stream.is_new_packet(is_repair, seq_no)
        };
        if !is_new {
            trace!(
                "Ignoring dupe packet ssrc: {} seq_no: {}",
                header.ssrc, seq_no
            );
            return;
        }

        // The decrypted plaintext borrows from the SRTP scratch buffer. We
        // narrow it down to the actual payload via slicing only, then build
        // the final `Arc<[u8]>` in a single allocation at the end.
        let data = match srtp.unprotect_rtp(buf, &header, *seq_no) {
            Some(d) => d,
            None => {
                trace!(
                    "Failed to unprotect SRTP for SSRC: {} pt: {}  mid: {:?} \
                    rid: {:?} seq_no: {} is_repair: {}",
                    header.ssrc,
                    pt,
                    header.ext_vals.mid,
                    header.ext_vals.rid.or(header.ext_vals.rid_repair),
                    seq_no,
                    is_repair
                );
                return;
            }
        };

        let data = if header.has_padding {
            match RtpHeader::unpad_payload(data) {
                Some(d) => d,
                None => {
                    trace!("unpadding of unprotected payload failed");
                    return;
                }
            }
        } else {
            data
        };

        // The header padding flag alone does not mean the packet contains only padding.
        // Authenticate and unpad first; media payload needs a mapped stream to be processed.
        if stream.is_none() && !data.is_empty() {
            return;
        }

        if let Some(raw_packets) = &mut self.raw_packets {
            raw_packets.push_back(Box::new(RawPacket::RtpRx(header.clone(), data.to_vec())));
        }

        // Mark as received for TWCC purposes
        if let Some(transport_cc) = header.ext_vals.transport_cc {
            let prev = self.twcc_rx_register.max_seq();
            let extended = extend_u16(prev.map(|s| *s), transport_cc);
            self.twcc_rx_register.update_seq(extended.into(), now);
        }

        // Store largest seen seq_no for the SSRC. This is used in case we get SSRC changes
        // like A -> B -> A. When we go back to A, we must keep the ROC.
        update_max_seq(&mut self.max_rx_seq_lookup, header.ssrc, seq_no);

        let Some(stream) = stream else {
            return;
        };
        // A receive stream exists only when MID/SSRC mapping succeeded.
        let (mid, ssrc) = mapped.unwrap();

        // Register reception in nack registers.
        let receipt_outer = stream.update_register(now, &header, clock_rate, is_repair, seq_no);

        // RED-recovered packets (frame mode) are collected here and delivered after the
        // primary, filling single-packet losses from the next packet's redundancy.
        let mut red_recovered: Vec<(RtpHeader, Arc<[u8]>, SeqNo, MediaTime)> = Vec::new();

        // Capture the full wire payload length before RED unwrapping narrows `data` to the primary
        // block. The sender counts the whole RED-wrapped payload, so receive stats must too.
        let wire_payload_len = data.len();

        // RTX packets must be rewritten to be a normal packet. This only changes the
        // the seq_no, however MediaTime might be different when interpreted against the
        // the "main" register.
        let (receipt, data) = if is_repair {
            // Drop RTX packets that are just empty padding. The payload here
            // is empty because we would have done RtpHeader::unpad_payload above.
            // For unpausing, it's enough with the stream.update() already done above.
            if data.is_empty() {
                return;
            }

            // Rewrite the header, and strip the resent seq_no prefix from the body.
            let data = stream.un_rtx(&mut header, data, pt);

            let max_seq_lookup = make_max_seq_lookup(&self.max_rx_seq_lookup);

            // The outer RTX packet already counted for TWCC. A duplicate or
            // retired original must leave main media timing and ROC untouched.
            let Some(repaired) = stream.extend_repair_original(&header, max_seq_lookup) else {
                self.media_bytes_rx += data.len() as u64;
                stream.account_rtp_payload(data.len());
                return;
            };
            seq_no = repaired;

            // header.ssrc is changed by un_rtx() above to be main SSRC.
            update_max_seq(&mut self.max_rx_seq_lookup, header.ssrc, seq_no);

            // Now update the "main" register with the repaired packet info.
            let receipt = stream.update_register(now, &header, clock_rate, false, seq_no);
            (receipt, data)
        } else if is_red && !self.rtp_mode {
            // Frame mode: RED rides the main SSRC/seq. Decode to the primary (Opus) payload
            // and rewrite the header PT; drop the packet if the RED structure is malformed.
            let Some(un) = un_red(&mut header, data, pt) else {
                return;
            };
            // Each redundant block carries an earlier frame. Place it at the sequence number it
            // belongs to (derived from its timestamp and the packets received around it, see
            // `StreamRx::red_locate_seq`) and, if that is still missing, deliver it as a
            // recovered packet so a loss is filled without a retransmission. Only same-PT blocks
            // are considered: RFC 2198 permits a redundant block of another codec, which must
            // never be fed to this depayloader.
            for b in red_same_pt_blocks(&un.redundant, *pt) {
                // Skip recovery (rather than inject a bad timestamp) if the offset somehow
                // exceeds the primary's extended media time.
                let Some(numer) = receipt_outer
                    .time
                    .numer()
                    .checked_sub(b.timestamp_offset as u64)
                else {
                    continue;
                };
                // `None` when the block can't be tied to a currently-missing seq no (see
                // `red_locate_seq` for the exact vs. best-effort cases), or when that seq no
                // was already received or recovered. Recovery only ever fills a hole.
                let Some(rec_seq) = stream.red_locate_seq(seq_no, numer) else {
                    continue;
                };
                // Mark it so the seq is neither NACKed nor recovered again from a later packet.
                // It is not counted as received (it was lost on the wire), so reception reports
                // still carry the real loss. `red_locate_seq` now rejects this seq, which also
                // dedups a malformed packet repeating the same offset.
                stream.mark_red_recovered(rec_seq, numer);

                let rec_time = MediaTime::new(numer, clock_rate);
                let mut rec_header = header.clone();
                rec_header.sequence_number = *rec_seq as u16;
                // RFC 2198: the marker bit is not carried for redundant blocks. Clearing it also
                // stops a recovered (historical) audio frame being seen as a start-of-talkspurt.
                rec_header.marker = false;
                // Redundant blocks carry no header extensions, so a recovered frame cannot carry
                // its own (e.g. audio level). Clear the carrier's extensions rather than let the
                // recovered frame inherit the current packet's metadata.
                rec_header.ext_vals = ExtensionValues::default();
                red_recovered.push((rec_header, Arc::from(b.payload), rec_seq, rec_time));
            }
            (receipt_outer, un.primary)
        } else {
            // This is not RTX, the outer seq and time is what we use. The first
            // stream.update will have updated the main register.
            (receipt_outer, data)
        };

        // Probe packets (SSRC 0) contain only padding, no real media to process
        if ssrc.is_probe() {
            return;
        }

        // For RED (frame mode) `data` is now just the unwrapped primary; count the full RED wire
        // payload instead so receive accounting matches the sender's byte count.
        let rx_bytes = if is_red && !self.rtp_mode {
            wire_payload_len
        } else {
            data.len()
        };
        self.media_bytes_rx += rx_bytes as u64;

        // One-shot conversion to Arc<[u8]>: a single allocation that copies
        // only the trimmed payload bytes out of the SRTP scratch buffer.
        let payload: Arc<[u8]> = Arc::from(data);

        let packet = stream.handle_rtp(now, header, payload, seq_no, receipt.time, rx_bytes);

        if self.rtp_mode {
            // In RTP mode, we store the packet temporarily here for the next poll_output().
            // However only if this is a packet not seen before. This filters out spurious
            // resends for padding.
            if receipt.is_new_packet {
                self.pending_packet = Some(packet);
            }
        } else {
            // In non-RTP mode, we let the Media use a Depayloader.
            // unwrap is fine because mid_and_ssrc_for_header guarantees it.
            let media = self.medias.iter_mut().find(|m| m.mid() == mid).unwrap();
            media.depayload(
                stream.rid(),
                packet,
                self.reordering_size_audio,
                self.reordering_size_video,
                &self.codec_config,
            );
        }

        // Deliver any RED-recovered packets (frame mode only) through the same depayload
        // path. The jitter buffer orders them and dedups against any later real arrival.
        for (rec_header, rec_payload, rec_seq, rec_time) in red_recovered {
            // make_rtp_packet (not handle_rtp): recovered packets must not inflate RX stats.
            let rec_packet =
                stream.make_rtp_packet(now, rec_header, rec_payload, rec_seq, rec_time);
            let media = self.medias.iter_mut().find(|m| m.mid() == mid).unwrap();
            media.depayload(
                stream.rid(),
                rec_packet,
                self.reordering_size_audio,
                self.reordering_size_video,
                &self.codec_config,
            );
        }
    }

    /// Identifies candidates for padding receipt before the main SSRC is discovered.
    ///
    /// MID and repair RID must identify a negotiated simulcast layer, and the codec must
    /// support RTX. This limits the fallback to expected repair traffic instead of accepting
    /// arbitrary unmapped SSRCs. These header checks do not authenticate the packet or prove
    /// it contains only padding; the receive path verifies both before recording a receipt.
    fn is_early_rtx_padding(&self, header: &RtpHeader) -> bool {
        let Some(mid) = header.ext_vals.mid else {
            return false;
        };
        let Some(media) = self.medias.iter().find(|m| m.mid() == mid) else {
            return false;
        };
        let params = main_payload_params(&self.codec_config, header.payload_type);
        let has_rtx = params.is_some_and(|p| p.resend().is_some());
        let repair_rid = header.ext_vals.rid_repair;
        let is_expected_rid = repair_rid.is_some_and(|rid| media.rids_rx().contains(rid));
        // A regular RID identifies primary traffic, which must go through normal stream discovery.
        header.has_padding && header.ext_vals.rid.is_none() && has_rtx && is_expected_rid
    }

    fn handle_rtcp(
        &mut self,
        now: Instant,
        buf: &[u8],
        on_nominated_route: bool,
        mut observe: Option<&mut dyn FnMut(RtpEgressFeedback)>,
        wake: &mut Wake,
    ) -> Option<()> {
        self.invalidate_changed_video_recovery_binding();
        let srtp: &mut SrtpContext = self.srtp_rx.as_mut()?;
        let (unprotected, fresh_evidence) = srtp.unprotect_rtcp_for_egress_evidence(buf)?;
        self.expire_video_recovery_probe(now);

        Rtcp::read_packet(&unprotected, &mut self.feedback_rx);
        let mut need_configure_pacer = false;
        let mut may_move_timeout = false;
        let mut invalidate_recovery = false;
        let mut revoke_probe_headroom = false;
        let mut revoke_revalidated_headroom = false;
        let mut has_ordinary_headroom = false;
        // Defer typed observations until every TWCC report in this compound
        // has been considered. The usual single report needs no allocation.
        let mut first_egress_report = None;
        let mut more_egress_reports = Vec::new();
        let mut recovery_bps = None;
        let mut confirms_recovery = false;
        let remb_sender = (on_nominated_route
            && self.uses_no_twcc_video_pacing()
            && self.has_no_twcc_pacing_scope())
            .then(|| self.sole_remb_video_sender())
            .flatten();
        let mut no_twcc_remb = None;
        // The pending value is only set after draining this input. A second
        // TWCC message in the same SRTCP datagram cannot confirm its train.
        let pending_recovery = self
            .video_recovery_probe
            .and_then(|probe| Some((probe.media, probe.pending?.measured_at)));

        if let Some(raw_packets) = &mut self.raw_packets {
            for fb in &self.feedback_rx {
                raw_packets.push_back(Box::new(RawPacket::RtcpRx(fb.clone())));
            }
        }

        let repair_rtt = self.current_repair_rtt(now);
        let observation_epoch = observe.as_ref().filter(|_| fresh_evidence).and_then(|_| self.egress_route_epoch());
        for fb in RtcpFb::from_rtcp(self.feedback_rx.drain(..)) {
            if let RtcpFb::AppSpecificFeedback(asf) = fb {
                self.pending_app_feedback = Some(AppSpecificFeedback {
                    sender_ssrc: asf.sender_ssrc,
                    media_ssrc: asf.media_ssrc,
                    payload: asf.payload,
                });
                continue;
            }

            // Application feedback above only queues an event. Keep the conservative
            // timer wake for every other report, including reports in a compound packet.
            may_move_timeout = true;

            if let RtcpFb::Twcc(twcc) = fb {
                trace!("Handle TWCC: {:?}", twcc);
                let first = self.route_first_twcc;
                let egress_first = self.egress_first_twcc.filter(|_| on_nominated_route);
                let mut nominated = egress_first.is_some();
                let mut current_primary_scope = true;
                let mut confirms_report = false;
                let mut acknowledged_sample = false;
                let selected_scope = self.video_recovery_probe.filter(|p|p.owner_selected).map(|p|(p.media, p.not_before));
                let mut mixed_verification = false;
                let mut report_rtt = None;
                let repair_first = self.repair_route.map(|(seq, _)| seq);
                let mut fresh_loss = false;
                let mut fresh_ack = false;
                let mut overusing = false;
                let mut acked_probe_clusters = Vec::new();
                let mut independent_primary = None;
                let candidate = {
                    let changed = self.twcc_tx_register.apply_report_on_route(
                        twcc,
                        now,
                        nominated && fresh_evidence,
                        |record, receipt| {
                            if receipt.is_some() && observation_epoch.is_none() {
                                return;
                            }
                            let fresh_current_send = egress_first.is_some_and(|seq| record.seq() >= seq)
                                && now.checked_duration_since(record.local_send_time())
                                    .is_some_and(|age| age < EGRESS_EVIDENCE_MAX_AGE);
                            if let Some((remote_received_at, report)) = receipt {
                                if fresh_current_send
                                    && let (Some(route_epoch), Some(observe)) =
                                        (observation_epoch, observe.as_deref_mut())
                                {
                                    observe(RtpEgressFeedback {
                                        route_epoch,
                                        transport_sequence: *record.seq(),
                                        report,
                                        remote_received_at,
                                    });
                                }
                                return;
                            }
                            revoke_probe_headroom |= fresh_current_send
                                && record.primary_video().is_none_or(|(mid, pt)| {
                                    self.egress_budget.acknowledges_current_primary(PrimaryAck {
                                        mid, pt, seq: record.seq(), sent_at: record.local_send_time(),
                                    })
                                });
                        },
                    );
                    changed.and_then(|records| {
                        let bwe = self.bwe.as_mut()?;
                        let mut primary = None;
                        let evidence = bwe.update(
                            records
                                .inspect(|record| {
                                    // Inspect before the controller's tuple filter can hide an old seq.
                                    nominated &= egress_first.is_some_and(|seq| record.seq() >= seq)
                                        && now.checked_duration_since(record.local_send_time())
                                            .is_some_and(|age| age < EGRESS_EVIDENCE_MAX_AGE);
                                    if nominated && let Some((mid, pt)) = record.primary_video() {
                                        mixed_verification |= selected_scope.is_some_and(|(selected, since)| selected != (mid, pt) && record.local_send_time() >= since);
                                        let witness = PrimaryAck {
                                            mid, pt, seq: record.seq(), sent_at: record.local_send_time(),
                                        };
                                        if !self.egress_budget.acknowledges_current_primary(witness) {
                                            current_primary_scope = false;
                                        } else if record.remote_recv_time().is_some() {
                                            primary = Some(witness);
                                            if record.cluster().is_none() {
                                                independent_primary = Some((witness, record.first_ack_was_nominated()));
                                                acknowledged_sample |= self.verification_sample.is_some_and(|orig|
                                                    orig.primary.seq == witness.seq && orig.primary.mid == mid
                                                        && orig.primary.pt == pt && orig.primary.sent_at == witness.sent_at);
                                                confirms_report |= pending_recovery.is_some_and(|(media, measured_at)| {
                                                    media == (mid, pt)
                                                        && witness.sent_at > measured_at
                                                        && now.checked_duration_since(witness.sent_at)
                                                            .is_some_and(|age| age <= crate::bwe_::BOUNDED_PROBE_FEEDBACK_AGE)
                                                });
                                            }
                                        }
                                    }
                                })
                                .filter(|record| first.is_none_or(|seq| record.seq() >= seq))
                                .inspect(|record| {
                                    if record.remote_recv_time().is_some()
                                        && let Some(cluster) = record.cluster()
                                        && !acked_probe_clusters.contains(&cluster)
                                    {
                                        acked_probe_clusters.push(cluster);
                                    }
                                    if now.checked_duration_since(record.local_send_time())
                                        .is_some_and(|age| age <= EGRESS_DECISION_LOSS_WINDOW)
                                    {
                                        fresh_ack |= record.remote_recv_time().is_some();
                                        fresh_loss |= record.remote_recv_time().is_none();
                                    }
                                    if repair_first.is_some_and(|seq| record.seq() >= seq)
                                        && record.remote_recv_time().is_some()
                                        && let Some(rtt) = record.rtt()
                                    {
                                        report_rtt = Some(report_rtt.map_or(rtt, |min: Duration| min.min(rtt)));
                                    }
                                }),
                            now,
                        );
                        overusing = bwe.is_overusing();
                        revoke_revalidated_headroom |= on_nominated_route
                            && fresh_evidence
                            && (overusing || bwe.holds_recovery()
                                || evidence.is_some_and(|decision| decision.is_congestion()));
                        let estimate = evidence.and_then(|evidence| {
                            let rate = bwe.evidence_bitrate(evidence)?;
                            let raw_bps = u32::try_from(rate.as_u64()).ok()?;
                            Some((
                                raw_bps,
                                evidence,
                                bwe.recovery_bitrate(evidence),
                                bwe.ordinary_feedback_cluster(),
                                bwe.revalidated_probe_bitrate(evidence).is_some(),
                            ))
                        });
                        Some((primary, estimate))
                    })
                };
                if let Some(rtt) = report_rtt {
                    self.repair_rtt = Some((now, rtt));
                }
                if nominated && current_primary_scope && acknowledged_sample
                    && let Some(sample) = self.verification_sample.take()
                    && self.streams.stream_tx(&sample.ssrc).is_some_and(|stream| {
                        stream.rtx() == Some(sample.rtx_ssrc)
                            && stream.acknowledge_verification_original(sample.seq, sample.primary.seq)
                    })
                {
                    self.verification_acked = Some(sample);
                }
                if !nominated || !current_primary_scope {
                    // A generic ACK retains its first remote receive time. A
                    // later nominated duplicate cannot repair a mixed-path train.
                    self.egress_probe_epochs
                        .retain(|(cluster, _)| !acked_probe_clusters.contains(cluster));
                }
                invalidate_recovery |= mixed_verification;
                invalidate_recovery |= (fresh_loss || (fresh_ack && overusing))
                    && self.video_recovery_probe.is_some();
                if let Some((primary, estimate)) = candidate {
                    if estimate.is_some_and(|(_, evidence, _, _, _)| evidence.is_congestion()) {
                        invalidate_recovery |= self.video_recovery_probe.is_some();
                    }
                    confirms_recovery |= nominated && current_primary_scope && confirms_report;
                    let proof_epoch = self.egress_first_twcc.and(self.egress_budget.route_epoch());
                    let proof_is_current = |cluster| {
                        Self::has_egress_probe_proof(
                            &self.egress_probe_epochs,
                            proof_epoch,
                            cluster,
                        )
                    };
                    let revalidated = estimate.is_some_and(|(_, _, _, _, revalidated)| revalidated);
                    let decision = estimate.and_then(|(raw_bps, evidence, recovery, cluster, revalidated)| {
                        let loss = Self::recent_route_egress_loss(
                            &self.twcc_tx_register,
                            egress_first.filter(|_| nominated),
                            now,
                        )?;
                        if recovery.is_some() {
                            let active_loss = Self::recent_route_egress_loss(
                                &self.twcc_tx_register,
                                self.active_egress_first_twcc,
                                now,
                            );
                            if active_loss != Some(0.0) {
                                invalidate_recovery = true;
                            } else if current_primary_scope
                                && self
                                    .video_recovery_probe
                                    .is_some_and(|probe| proof_is_current(probe.cluster))
                            {
                                recovery_bps = Some(raw_bps);
                            }
                            return None;
                        }
                        if evidence == crate::EgressEstimateEvidence::ProbeHeadroom
                            && (!cluster.is_some_and(proof_is_current) || (revalidated && loss != 0.0))
                        {
                            return None;
                        }
                        if !revalidated {
                            self.egress_measurement = Some((now, Bitrate::bps(u64::from(raw_bps))));
                        }
                        Some(EgressDecision {
                            raw_bps,
                            loss,
                            evidence,
                        })
                    });
                    let egress_report = if nominated && current_primary_scope {
                        has_ordinary_headroom |= !revalidated && decision.as_ref().is_some_and(|d| {
                            d.evidence == crate::EgressEstimateEvidence::ProbeHeadroom
                        });
                        Some((independent_primary, primary, decision, revalidated))
                    } else if nominated
                        && decision
                            .as_ref()
                            .is_some_and(|d| d.evidence.is_congestion())
                    {
                        // Preserve revocation even if a retired PT prevents a new video observation.
                        Some((None, None, decision, false))
                    } else {
                        None
                    };
                    if let Some(report) = egress_report {
                        if first_egress_report.is_none() {
                            first_egress_report = Some(report);
                        } else {
                            more_egress_reports.push(report);
                        }
                    }
                }
                need_configure_pacer = true;

                // The funky thing about TWCC reports is that they are never stapled
                // together with other RTCP packet. If they were though, we want to
                // handle more packets.
                continue;
            }

            if let RtcpFb::Rrtr((rrtr, ssrc)) = fb {
                // DLRR responder (RFC 3611 §4.5): store the remote's RRTR so we can
                // reply with a DLRR, letting the remote compute RTT.
                let lrr = (rrtr.ntp_time.as_ntp_64() >> 16) as u32;
                let entry = LastRrtr {
                    lrr,
                    received_at: now,
                };

                // Update in place if this SSRC is already pending (preserves queue order).
                if let Some(existing) = self.pending_rrtrs.iter_mut().find(|(s, _)| *s == ssrc) {
                    existing.1 = entry;
                } else {
                    // Cap at 300 entries; drop the oldest if full.
                    if self.pending_rrtrs.len() >= MAX_PENDING_RRTRS {
                        self.pending_rrtrs.pop_front();
                    }
                    self.pending_rrtrs.push_back((ssrc, entry));
                }
                continue;
            }

            if let RtcpFb::DlrrItem(dlrr) = fb {
                self.streams.handle_dlrr(now, dlrr);
                continue;
            }

            if fb.is_for_rx() {
                let Some(stream) = self.streams.stream_rx(&fb.ssrc()) else {
                    continue;
                };
                stream.handle_rtcp(now, fb);
            } else {
                let Some(stream) = self.streams.stream_tx(&fb.ssrc()) else {
                    continue;
                };
                if self.video_recovery_probe.is_some_and(|probe| probe.media.0 == stream.mid()) {
                    invalidate_recovery |= matches!(&fb, RtcpFb::Nack(_, _) | RtcpFb::Pli(_) | RtcpFb::Fir(_));
                }
                if remb_sender == Some(stream.ssrc())
                    && let RtcpFb::Remb(report) = &fb
                    && report.ssrcs.as_slice() == [*stream.ssrc()]
                    && report.bitrate.is_finite()
                    && report.bitrate >= MIN_FALLBACK_VIDEO_PACING_BPS as f32
                {
                    no_twcc_remb = Some((stream.ssrc(), Bitrate::from(report.bitrate as f64), now));
                }
                stream.handle_rtcp(now, fb, self.bounded_repair, repair_rtt);
            }
        }

        if revoke_probe_headroom {
            self.egress_loss_reported_at = self.egress_loss_reported_at.max(Some(now));
            self.egress_budget.clear_headroom();
        }
        if revoke_revalidated_headroom {
            self.egress_budget.clear_revalidated_headroom();
        }
        for (independent_primary, primary, decision, revalidated) in
            first_egress_report.into_iter().chain(more_egress_reports)
        {
            if let Some((independent, authenticated)) = independent_primary {
                self.egress_budget.remember_independent_primary(independent, now, authenticated);
            }
            let decision = decision.filter(|d| {
                (!revoke_probe_headroom || d.evidence != crate::EgressEstimateEvidence::ProbeHeadroom)
                    && (!revalidated || (!revoke_revalidated_headroom && !has_ordinary_headroom))
            });
            self.egress_budget.observe_feedback(primary, now, decision, revalidated);
        }

        // Not in the above if due to lifetime issues, still okay because the method
        // doesn't do anything when BWE isn't configured.
        if invalidate_recovery {
            if let Some(probe) = self.video_recovery_probe {
                tracing::debug!(target: "webrtc_io::probe_witness", cluster = *probe.cluster,
                    "selected probe invalidated by feedback");
            }
            self.cancel_video_recovery_probe();
        } else if confirms_recovery {
            self.confirm_video_recovery(now);
        } else if let Some(raw_bps) = recovery_bps {
            self.stage_video_recovery(now, raw_bps);
        }
        if need_configure_pacer {
            self.configure_pacer();
        }
        if let Some(remb) = no_twcc_remb
            && let Some(pacing) = &mut self.no_twcc_pacing
        {
            pacing.remb = Some(remb);
            self.update_no_twcc_pacing(now, 0, true);
        }

        if !may_move_timeout {
            // Also covers empty reports; raw-packet capture only queues events.
            wake.no_timeout();
        }

        Some(())
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        #[cfg(feature = "_internal_test_exports")]
        {
            if let Some(probe) = self.pending_probe.take() {
                return Some(Event::Probe(probe));
            }
        }

        let can_probe =
            self.bwe.is_some() && self.srtp_tx.is_some() && self.probe_media().is_some();
        if let Some(bwe) = &mut self.bwe {
            // Drain estimates even while unavailable so they cannot be delivered later.
            let estimate = bwe.poll_estimate();
            let estimate = match (can_probe, self.bwe_last_event) {
                (false, Some((last, true))) => Some(last),
                (false, _) => None,
                (true, Some((_, true))) => estimate,
                (true, _) => bwe.last_estimate(),
            };
            if let Some(estimate) = estimate {
                self.bwe_last_event = Some((estimate, can_probe));
                let kind = BweKind::Twcc {
                    estimate,
                    can_probe,
                };
                return Some(Event::EgressBitrateEstimate(kind));
            }
        }

        // If we're not ready to flow media, don't send any events.
        if !self.ready_for_srtp() {
            return None;
        }

        if let Some(raw_packets) = &mut self.raw_packets {
            if let Some(p) = raw_packets.pop_front() {
                return Some(Event::RawPacket(p));
            }
        }

        if let Some(feedback) = self.pending_app_feedback.take() {
            return Some(Event::AppSpecificFeedback(feedback));
        }

        // This must be before pending_packet.take() since we need to emit the unpaused event
        // before the first packet causing the unpause.
        if let Some(paused) = self.streams.poll_stream_paused() {
            return Some(Event::StreamPaused(paused));
        }

        if self.rtp_mode {
            if let Some(packet) = self.pending_packet.take() {
                return Some(Event::RtpPacket(packet));
            }
        }

        if let Some(req) = self.streams.poll_keyframe_request() {
            return Some(Event::KeyframeRequest(req));
        }

        if let Some(report) = self.streams.poll_sender_feedback() {
            return Some(Event::SenderFeedback(report));
        }

        if let Some((mid, bitrate)) = self.streams.poll_remb_request() {
            return Some(Event::EgressBitrateEstimate(BweKind::Remb {
                estimate: bitrate,
                mid,
            }));
        }

        for media in &mut self.medias {
            if media.need_open_event {
                media.need_open_event = false;

                return Some(Event::MediaAdded(MediaAdded {
                    mid: media.mid(),
                    kind: media.kind(),
                    direction: media.direction(),
                    simulcast: media.simulcast().map(|s| s.clone().into()),
                }));
            }

            if media.need_changed_event {
                media.need_changed_event = false;
                return Some(Event::MediaChanged(MediaChanged {
                    mid: media.mid(),
                    direction: media.direction(),
                }));
            }
        }

        None
    }

    fn update_receive_recovery(&mut self) {
        for media in self.medias.iter_mut().filter(|m| m.kind().is_video()) {
            let mid = media.mid();
            for (rid, buf) in media.receive_buffers() {
                let deadline = buf.recovery_candidate().and_then(|(range, received)| {
                    match self.streams.stream_rx_by_midrid(MidRid(mid, rid)) {
                        Some(stream) => stream.recovery_deadline(range, received),
                        None => received.checked_add(Duration::from_millis(300)),
                    }
                });
                buf.set_recovery_deadline(deadline);
            }
        }
    }

    pub fn poll_event_fallible(&mut self, now: Instant) -> Result<Option<Event>, RtcError> {
        // Not relevant in rtp_mode, where the packets are picked up by poll_event().
        if self.rtp_mode {
            return Ok(None);
        }

        self.update_receive_recovery();
        for media in &mut self.medias {
            if let Some(e) =
                media.poll_sample(&self.codec_config, now, self.reordering_timeout_audio)?
            {
                return Ok(Some(Event::MediaData(e)));
            }
        }

        Ok(None)
    }

    fn ready_for_srtp(&self) -> bool {
        self.srtp_rx.is_some() && self.srtp_tx.is_some()
    }

    pub fn poll_datagram(
        &mut self,
        now: Instant,
    ) -> Option<(net::DatagramSend, Option<RtpEgressTag>)> {
        // Time must have progressed forward from start value.
        if now == already_happened() {
            return None;
        }

        let feedback = self.poll_feedback().map(|data| (data, None));
        let x = if self.rtp_closing {
            feedback
        } else {
            feedback.or_else(|| self.poll_packet(now))
        };

        if let Some((x, _)) = &x {
            // In RTP mode we trust the API user feeds the RTP packet sizes they
            // need for the MTU they are targeting. This warning is only for when
            // str0m does the RTP packetization.
            if !self.rtp_mode && x.len() > self.mtu_warn() {
                warn!("RTP above MTU {}: {}", self.mtu_warn(), x.len());
            }
        }

        x
    }

    /// To be called in lieu of [`Self::poll_datagram`] when the owner is not in a position to transmit any
    /// generated feedback, and thus such feedback should be dropped.
    pub fn clear_feedback(&mut self) {
        self.feedback_rx.clear();
        self.feedback_tx.clear();
    }

    pub fn close_rtp(&mut self) {
        if self.rtp_closing {
            return;
        }

        self.rtp_closing = true;
        self.clear_ordinary_pacing_ceiling();
        if self.video_recovery_probe.is_some() {
            self.cancel_video_recovery_probe();
        }
        self.clear_feedback();
        self.streams.reset_send_buffers();

        for reports in ReportList::lists_from_iter(self.streams.local_sender_ssrcs()) {
            self.feedback_tx
                .push_back(Rtcp::Goodbye(Goodbye { reports }));
        }
    }

    pub fn is_rtp_closed(&self) -> bool {
        self.rtp_closing && self.feedback_tx.is_empty()
    }

    fn poll_feedback(&mut self) -> Option<net::DatagramSend> {
        if self.feedback_tx.is_empty() {
            return None;
        }

        // Round to nearest multiple of 4 bytes.
        let encryptable_mtu: usize = (self.mtu() - SRTCP_OVERHEAD) & !3;
        assert!(encryptable_mtu.is_multiple_of(4));

        let mut data = vec![0_u8; encryptable_mtu];

        let mut raw_packets = self.raw_packets.as_mut();
        let output = move |fb| {
            if let Some(raw_packets) = &mut raw_packets {
                raw_packets.push_back(Box::new(RawPacket::RtcpTx(fb)));
            }
        };

        let len = Rtcp::write_packet(&mut self.feedback_tx, &mut data, output);

        if len == 0 {
            return None;
        }

        data.truncate(len);

        let srtp = self.srtp_tx.as_mut()?;
        let protected = srtp.protect_rtcp(&data);

        assert!(
            protected.len() < self.mtu(),
            "Encrypted SRTCP should be less than MTU"
        );

        Some(protected.into())
    }

    fn poll_packet(&mut self, now: Instant) -> Option<(DatagramSend, Option<RtpEgressTag>)> {
        if self.active_video_recovery_probe().is_some() || self.video_recovery_probe.is_some_and(|p|p.owner_selected) {
            self.invalidate_changed_video_recovery_binding();
            self.expire_video_recovery_probe(now);
        }
        let retain_template = self.sending_video_mids().nth(1).is_some();
        let srtp_tx = self.srtp_tx.as_mut()?;

        // Figure out which, if any, queue to poll
        // The cluster_id is captured by the pacer at poll time, before register_send() might clear it
        let (midrid, cluster_id) = self.pacer.poll_queue()?;
        let selected_recovery = midrid == MidRid(MID_PROBE, None)
            && self.video_recovery_probe.is_some_and(|probe| Some(probe.cluster) == cluster_id);
        let original = self.video_recovery_probe.filter(|_| selected_recovery)
            .and_then(|p| p.original.map(|original| (original, p.owner_selected)));
        let stream = if let Some((o, _)) = original {
            self.streams.stream_tx(&o.ssrc).filter(|stream| stream.rtx() == Some(o.rtx_ssrc))
        } else { self.streams.stream_tx_by_midrid(midrid) };
        let Some(stream) = stream else {
            if selected_recovery {
                self.cancel_video_recovery_probe();
            }
            return None;
        };
        let Some(media) = self.medias.iter().find(|m| m.mid() == stream.mid()) else {
            trace!("Pacer pointed to mid {} which has no media", midrid.mid());
            if selected_recovery {
                self.cancel_video_recovery_probe();
            }
            return None;
        };
        let buf = &mut self.poll_packet_buf;
        let twcc_seq = self.twcc;

        let params = &self.codec_config;
        let exts = media.remote_extmap();

        // TWCC might not be enabled for this m-line. Firefox do use TWCC, but not
        // for audio. This is indiciated via the SDP.
        let twcc_enabled = exts.id_of(Extension::TransportSequenceNumber).is_some();
        if selected_recovery && !twcc_enabled {
            self.cancel_video_recovery_probe();
            return None;
        }
        let twcc = twcc_enabled.then_some(&mut self.twcc);

        let receipt = stream.poll_selected_packet(now, exts, twcc, params, buf,
            original.map(|(o, retained)| (o.seq, o.primary.pt, o.primary.seq, retained)));
        let Some(receipt) = receipt else {
            if selected_recovery {
                self.cancel_video_recovery_probe();
            }
            return None;
        };

        let PacketReceipt {
            header,
            seq_no,
            is_padding,
            payload_size,
        } = receipt;

        trace!(payload_size, is_padding, "Poll RTP: {:?}", header);

        #[cfg(feature = "_internal_dont_use_log_stats")]
        {
            let kind = if is_padding { "padding" } else { "media" };

            crate::log_stat!("PACKET_SENT", header.ssrc, payload_size, kind);
        }

        // The fallback allowance and video REMB exclude unpaced streams.
        // Keep the pacer send lifecycle, but do not debit their payload.
        let pacing_bytes = if self.no_twcc_pacing.is_some() && stream.is_unpaced() {
            DataSize::ZERO
        } else {
            payload_size.into()
        };
        self.pacer.register_send(now, pacing_bytes, midrid);

        if let Some(raw_packets) = &mut self.raw_packets {
            raw_packets.push_back(Box::new(RawPacket::RtpTx(header.clone(), buf.clone())));
        }

        let protected = srtp_tx.protect_rtp(buf, &header, *seq_no);

        let mid = media.mid();
        let kind = if is_padding || header.ssrc.is_probe() {
            PacketKind::Padding
        } else if header.ssrc != stream.ssrc() {
            PacketKind::Rtx
        } else if media.kind().is_audio() {
            PacketKind::Audio
        } else {
            PacketKind::Video(mid)
        };
        if let PacketKind::Video(mid) = kind {
            Self::record_primary_egress(&mut self.recent_primary_mids, mid, now);
        }
        if twcc_enabled {
            let mut packet_id = if let Some(cluster) = cluster_id {
                tracing::debug!(target: "webrtc_io::probe_witness", cluster = *cluster, twcc = twcc_seq,
                    ssrc = *header.ssrc, seq = seq_no.as_u16(), pt = *header.payload_type, payload_size,
                    "probe serialized");
                TwccPacketId::with_cluster(twcc_seq, cluster)
            } else {
                TwccPacketId::new(twcc_seq)
            };
            if let PacketKind::Video(mid) = kind
                && let Some(params) = main_payload_params(&self.codec_config, header.payload_type)
            {
                // Normalize a RED wrapper to its actual primary codec PT.
                let pt = params.pt();
                self.egress_budget
                    .record_primary_send(mid, pt, params.spec(), twcc_seq.into());
                packet_id = packet_id.with_primary_video(mid, pt);
                if payload_size >= 1000 && cluster_id.is_none()
                    && let Some(rtx_ssrc) = stream.rtx()
                    && self.bwe.as_ref().is_some_and(|b| b.is_bounded())
                    && self.verification_sample.is_none_or(|p|
                        now.saturating_duration_since(p.primary.sent_at) > crate::bwe_::BOUNDED_PROBE_FEEDBACK_AGE)
                    && let Some(epoch) = self.egress_budget.route_epoch()
                    && stream.bind_verification_original(seq_no, pt, twcc_seq.into(), retain_template.then_some(now))
                {
                    self.verification_sample = Some(VerificationOriginal {
                        primary: PrimaryAck { mid, pt, seq: twcc_seq.into(), sent_at: now },
                        ssrc: stream.ssrc(), rtx_ssrc, seq: seq_no, epoch });
                }
            }
            self.egress_budget
                .record(now, kind, twcc_enabled, payload_size);
            self.twcc_tx_register
                .register_seq(packet_id, now, payload_size);
        }

        // Update BWE subsystem
        if let Some(bwe) = self.bwe.as_mut() {
            bwe.on_media_sent(payload_size.into(), is_padding, now);
        }

        if !is_padding && !header.ssrc.is_probe() {
            self.media_bytes_tx += payload_size as u64;
        }

        let tag = self.egress_route_epoch().map(|route_epoch| RtpEgressTag {
            route_epoch,
            mid,
            kind,
            transport_sequence: twcc_enabled.then_some(twcc_seq),
            probe_cluster: cluster_id.map(|cluster| *cluster),
            payload_bytes: payload_size,
        });
        Some((protected.into(), tag))
    }

    pub fn poll_timeout(&mut self) -> (Option<Instant>, Reason) {
        if self.rtp_closing {
            return if self.feedback_tx.is_empty() {
                (None, Reason::NotHappening)
            } else {
                (Some(already_happened()), Reason::Feedback)
            };
        }

        self.update_receive_recovery();
        let feedback_at = self.regular_feedback_at();
        let nack_at = self.nack_at();
        let twcc_at = self.twcc_at();
        let pacing_at = self.pacer.poll_timeout();
        let packetize_at = self.medias.iter().filter_map(|m| m.poll_timeout()).min();
        let receive_at = self
            .medias
            .iter_mut()
            .filter_map(|media| media.poll_receive_timeout(self.reordering_timeout_audio))
            .min();
        let paused_at = self.paused_at();
        let send_stream_at = self.streams.send_stream();
        let repair_at = self
            .srtp_tx
            .as_ref()
            .and_then(|_| self.streams.repair_retry_at());
        let recovery_deadline = self.video_recovery_deadline();
        let request_at = self.streams.pending_request();

        // Gives us built-in reason
        let bwe_at = self
            .bwe
            .as_ref()
            .map(|bwe| bwe.poll_timeout())
            // We should never see this reason.
            .unwrap_or((None, Reason::BweDelayControl));

        (feedback_at, Reason::Feedback)
            .soonest((request_at, Reason::Feedback))
            .soonest((nack_at, Reason::Nack))
            .soonest((twcc_at, Reason::Twcc))
            .soonest(pacing_at)
            .soonest((receive_at, Reason::ReceiveReorder))
            .soonest((packetize_at, Reason::Packetize))
            .soonest((paused_at, Reason::PauseCheck))
            .soonest((send_stream_at, Reason::SendStream))
            .soonest((repair_at, Reason::SendStream))
            .soonest((recovery_deadline, Reason::BweProbeControl))
            .soonest(bwe_at)
    }

    pub fn has_mid(&self, mid: Mid) -> bool {
        self.medias.iter().any(|m| m.mid() == mid)
            || self.app.is_some_and(|(app_mid, _)| app_mid == mid)
    }

    fn regular_feedback_at(&self) -> Option<Instant> {
        self.streams.regular_feedback_at(self.intervals)
    }

    fn paused_at(&self) -> Option<Instant> {
        self.streams.paused_at()
    }

    fn nack_at(&self) -> Option<Instant> {
        // Paused streams stop counting as NACK-enabled once their pending retries finish,
        // so an idle session doesn't wake every NACK_MIN_INTERVAL for as long as it lives.
        if !self.streams.any_nack_enabled() {
            return None;
        }

        Some(self.last_nack + NACK_MIN_INTERVAL)
    }

    fn twcc_at(&self) -> Option<Instant> {
        // Early RTX padding can create transport receipts before any receive stream exists.
        // Scheduling by pending receipts ensures that padding still receives timely feedback.
        if self.enable_twcc_feedback && self.twcc_rx_register.has_unreported() {
            Some(self.last_twcc + TWCC_INTERVAL)
        } else {
            None
        }
    }

    pub fn enable_twcc_feedback(&mut self) {
        if !self.enable_twcc_feedback {
            debug!("Enable TWCC feedback");
            self.enable_twcc_feedback = true;
        }
    }

    pub fn visit_stats(&mut self, now: Instant, snapshot: &mut StatsSnapshot) {
        for stream in self.streams.streams_tx() {
            stream.visit_stats(snapshot, now);
        }

        for stream in self.streams.streams_rx() {
            stream.visit_stats(snapshot, now);
        }

        snapshot.tx = self.media_bytes_tx;
        snapshot.rx = self.media_bytes_rx;
        snapshot.bwe_tx = self.bwe.as_ref().and_then(|bwe| bwe.last_estimate());

        snapshot.egress_loss_fraction = self.twcc_tx_register.loss(Duration::from_secs(1), now);
        snapshot.rtt = self.twcc_tx_register.rtt();
        snapshot.ingress_loss_fraction = self.twcc_rx_register.loss();
    }

    pub(crate) fn enable_bounded_probe_revalidation(&mut self) {
        if let Some(bwe) = &mut self.bwe {
            bwe.enable_bounded_probe_revalidation();
        }
    }

    pub fn set_bwe_bitrate(&mut self, minimum: Bitrate, desired: Bitrate) {
        if let Some(probe) = self.video_recovery_probe.filter(|p| p.verification_until.is_some()) {
            // This path carries its own scoped authorization. A key or cost
            // update may reassert the budget while feedback is in flight.
            // Revocation of a grant is explicit at its caller; zero mutes it.
            if desired.is_zero() || (!probe.verification_completed && desired < probe.target) {
                self.cancel_video_recovery_probe();
            }
        } else if !desired.is_zero() {
            self.cancel_video_recovery_probe();
        }
        if let Some(bwe) = self.bwe.as_mut() {
            bwe.set_bitrate(minimum, desired);
            self.configure_pacer();
        }
    }

    pub fn reset_bwe(&mut self, init_bitrate: Bitrate) {
        self.recent_primary_mids = [None; 2];
        self.verification_sample = None;
        self.verification_acked = None;
        self.cancel_video_recovery_probe();
        if let Some(bwe) = self.bwe.as_mut() {
            bwe.reset(init_bitrate);
            // Keep transport feedback for ordinary estimation, but require a
            // new selected send to witness a new legacy recovery attempt.
            self.egress_first_twcc = self.egress_first_twcc.map(|_| self.twcc.into());
            self.egress_measurement = None;
            self.egress_probe_epochs.clear();
            self.recovery_reset_first_twcc = Some(self.twcc.into());
            self.egress_budget.clear_observation();
            self.configure_pacer();
        }
    }

    fn stamp_egress_probe(
        stamps: &mut VecDeque<(TwccClusterId, u64)>,
        epoch: Option<u64>,
        cluster: TwccClusterId,
    ) {
        if let Some(epoch) = epoch {
            // The estimator keeps at most twenty active probe states.
            if stamps.len() == 20 {
                stamps.pop_front();
            }
            stamps.push_back((cluster, epoch));
        }
    }

    pub(crate) fn update_egress_sdp(&mut self, sdp: &Sdp) {
        // The local SDP serializes the effective media PT list. A later remote
        // SDP may narrow it, but a globally configured PT outside that list
        // cannot prove delivery. Keep the latest remote format for accepted PTs.
        let codecs = sdp
            .media_lines
            .iter()
            .filter(|line| line.typ == MediaType::Video)
            .map(|line| {
                let mid = line.mid();
                let media = self.media_by_mid(mid).filter(|media| {
                    line.direction().is_receiving() && Self::has_egress_video_transport(media)
                });
                let codecs = if let Some(media) = media {
                    line.rtp_params()
                        .into_iter()
                        .filter_map(|remote| {
                            let pt = remote.pt();
                            let compatible = self.codec_config.params().iter().any(|params| {
                                params.pt() == pt
                                    && params.fb_transport_cc()
                                    && params.match_score(&remote).is_some()
                            });
                            (media.remote_pts().contains(&pt)
                                && line.pts.contains(&pt)
                                && remote.fb_transport_cc()
                                && compatible)
                                .then_some((pt, remote.spec()))
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                (mid, codecs)
            })
            .collect();
        let medias = &self.medias;
        self.egress_budget
            .update_negotiated_primary_codecs(codecs, |mid| {
                medias.iter().any(|media| media.mid() == mid)
            });
        self.invalidate_changed_video_recovery_binding();
    }

    pub(crate) fn start_egress_observation(&mut self, now: Instant) {
        self.cancel_video_recovery_probe();
        self.active_egress_first_twcc = Some(self.twcc.into());
        self.egress_first_twcc = self.active_egress_first_twcc;
        self.egress_measurement = None;
        self.egress_loss_reported_at = None;
        self.egress_probe_epochs.clear();
        self.egress_budget.start_route(now);
        self.clear_ordinary_pacing_ceiling();
    }

    pub(crate) fn clear_egress_observation(&mut self) {
        self.cancel_video_recovery_probe();
        self.active_egress_first_twcc = None;
        self.egress_first_twcc = None;
        self.egress_measurement = None;
        self.egress_loss_reported_at = None;
        self.egress_probe_epochs.clear();
        self.egress_budget.clear_observation();
        self.clear_ordinary_pacing_ceiling();
    }

    pub(crate) fn egress_route_epoch(&self) -> Option<u64> {
        self.egress_first_twcc?;
        self.egress_budget.route_epoch()
    }

    pub(crate) fn set_ordinary_pacing_ceiling(&mut self, epoch: u64, ceiling: Option<Bitrate>) -> bool {
        if self.rtp_closing
            || self.egress_route_epoch() != Some(epoch)
            || !self.bwe.as_ref().is_some_and(Bwe::is_bounded)
            || ceiling.is_some_and(|rate| {
                !rate.is_valid() || rate < Bitrate::kbps(1) || self.uses_no_twcc_video_pacing()
            })
        {
            return false;
        }
        if self.ordinary_pacing_ceiling != ceiling {
            self.ordinary_pacing_ceiling = ceiling;
            self.configure_pacer();
        }
        true
    }

    pub(crate) fn clear_ordinary_pacing_ceiling(&mut self) {
        if self.ordinary_pacing_ceiling.take().is_some() {
            self.configure_pacer();
        }
    }

    fn probe_proof_is_current(&self, cluster: TwccClusterId) -> bool {
        Self::has_egress_probe_proof(
            &self.egress_probe_epochs,
            self.egress_route_epoch(),
            cluster,
        )
    }

    fn has_egress_probe_proof(
        stamps: &VecDeque<(TwccClusterId, u64)>,
        epoch: Option<u64>,
        cluster: TwccClusterId,
    ) -> bool {
        epoch.is_some_and(|epoch| stamps.contains(&(cluster, epoch)))
    }

    pub fn mark_new_egress_route(&mut self, now: Instant) {
        self.recent_primary_mids = [None; 2];
        self.verification_sample = None;
        self.verification_acked = None;
        self.video_recovery_retry_at = None;
        self.start_egress_observation(now);
        self.mark_repair_route(now, true);
        self.clear_fallback_remb(now);
        if self.route_first_twcc.replace(self.twcc.into()).is_some()
            && let Some(bwe) = self.bwe.as_mut()
        {
            bwe.reset_path();
            self.pacer.clear_probes();
            self.streams.set_probe_media(None);
            self.configure_pacer();
        }
    }

    pub(crate) fn is_saved_verification(&self, route: u64, mid: Mid, pt: Pt, measured_at: Instant) -> bool {
        self.can_read_verification() && self.egress_budget.is_saved_verification(route, mid, pt, measured_at)
    }

    pub fn request_video_recovery_probe(
        &mut self,
        mid: Mid,
        pt: Pt,
        ceiling: Bitrate,
        not_before: Instant,
        now: Instant,
    ) -> bool {
        if !self.can_request_video_recovery_probe(mid, pt, ceiling, not_before, now) {
            return false;
        }
        self.start_selected_recovery(mid, pt, ceiling, not_before, now, None, None)
    }

    pub(crate) fn request_bounded_video_verification(
        &mut self, mid: Mid, pt: Pt, gross_minimum: Bitrate, ceiling: Bitrate, not_before: Instant, until: Instant, now: Instant,
    ) -> bool {
        self.start_bounded_verification(mid, pt, gross_minimum, ceiling, not_before, until, now, None)
    }

    pub(crate) fn request_selected_bounded_video_verification(
        &mut self, mid: Mid, pt: Pt, gross_minimum: Bitrate, ceiling: Bitrate, not_before: Instant, until: Instant, now: Instant,
    ) -> bool {
        // Only recent competing sends matter at admission. Once armed,
        // freeze this lower bound: repeated checks must never age an in-trial
        // companion transmission out of the pending proof.
        let recent = now.checked_sub(crate::bwe_::BOUNDED_PROBE_FEEDBACK_AGE).unwrap_or(not_before);
        let admitted_since = not_before.max(recent);
        self.start_bounded_verification(mid, pt, gross_minimum, ceiling, admitted_since, until, now, Some(not_before))
    }

    fn start_bounded_verification(
        &mut self, mid: Mid, pt: Pt, gross_minimum: Bitrate, ceiling: Bitrate, not_before: Instant,
        until: Instant, now: Instant, template_scope: Option<Instant>,
    ) -> bool {
        if now >= until || !self.can_measure_selected_video(mid, pt, not_before, now, template_scope.is_some()) {
            tracing::debug!(target: "webrtc_io::probe_witness", payload_type = *pt, "Video verification missing current route or feedback admission");
            return false;
        }
        let Some(target) = self.bwe.as_ref().and_then(|bwe| bwe.bounded_verification_target(gross_minimum, ceiling, now)) else {
            tracing::debug!(target: "webrtc_io::probe_witness", payload_type = *pt, "Video verification target outside current bounded BWE");
            return false;
        };
        self.start_selected_recovery(mid, pt, target, not_before, now, Some(until), template_scope)
    }

    fn start_selected_recovery(
        &mut self, mid: Mid, pt: Pt, target: Bitrate, not_before: Instant, now: Instant,
        verification_until: Option<Instant>, template_scope: Option<Instant>,
    ) -> bool {
        let Some(witness) = self.recent_legacy_primary_ack((mid, pt), not_before, now) else { return false; };
        let owner_selected = template_scope.is_some();
        let original = if verification_until.is_some() {
            let max_age = if owner_selected {
                crate::streams::VERIFICATION_TEMPLATE_AGE
            } else {
                crate::bwe_::BOUNDED_PROBE_FEEDBACK_AGE
            };
            let Some(o) = self.verification_acked.filter(|o| o.primary.mid == mid && o.primary.pt == pt
                && o.primary.sent_at >= template_scope.unwrap_or(not_before)
                && now.checked_duration_since(o.primary.sent_at).is_some_and(|age| age < max_age)
                && Some(o.epoch) == self.egress_route_epoch()
                && self.active_egress_first_twcc.is_some_and(|first|
                    o.primary.seq >= first.max(self.recovery_reset_first_twcc.unwrap_or(first)))
                && self.egress_budget.acknowledges_current_primary(o.primary)) else {
                tracing::debug!(target: "webrtc_io::probe_witness", payload_type = *pt, "Video verification missing an acknowledged source packet");
                return false;
            };
            let Some((size, queued_at)) = self.streams.stream_tx(&o.ssrc).filter(|s| s.rtx() == Some(o.rtx_ssrc))
                .and_then(|s| s.verification_body(o.seq, pt, o.primary.seq, owner_selected.then_some(now))) else {
                tracing::debug!(target: "webrtc_io::probe_witness", payload_type = *pt, "Video verification source packet cannot be replayed");
                return false;
            };
            if template_scope.is_some_and(|scope| queued_at < scope) {
                tracing::debug!(target: "webrtc_io::probe_witness", payload_type = *pt, "Video verification source packet predates the selected scope");
                return false;
            }
            if !Self::verification_train_fits(size, target) {
                tracing::debug!(target: "webrtc_io::probe_witness", payload_type = *pt, size, target_bps=target.as_u64(), "Video verification source packet exceeds train budget");
                return false;
            }
            tracing::debug!(target: "webrtc_io::probe_witness", size, target_bps = target.as_u64(),
                original_twcc = *o.primary.seq, "selected probe template fits");
            Some(o)
        } else { None };
        let Some(config) = self.bwe.as_mut().and_then(|bwe| match verification_until {
            None => bwe.start_recovery_probe(mid, target, now),
            Some(_) => bwe.start_recovery_train(mid, target, now, true),
        }) else { return false; };
        self.video_recovery_probe = Some(VideoRecoveryProbe {
            verification_until,
            verification_completed: false,
            owner_selected,
            original,
            target,
            media: (mid, pt),
            witness,
            cluster: config.cluster(),
            deadline: now + crate::bwe_::BOUNDED_PROBE_FEEDBACK_AGE,
            not_before,
            pending: None,
        });
        if verification_until.is_some() {
            tracing::debug!(target: "webrtc_io::probe_witness", payload_type = *pt, cluster = *config.cluster(), target_bps = target.as_u64(),
                original_rtp=original.map(|o| *o.seq), original_twcc=original.map(|o| *o.primary.seq),
                original_ssrc=original.map(|o| *o.ssrc),
                original_age_ms=original.map(|o| now.saturating_duration_since(o.primary.sent_at).as_millis() as u64),
                "Armed saved video verification cluster");
        }
        let epoch = self.egress_route_epoch();
        Self::stamp_egress_probe(&mut self.egress_probe_epochs, epoch, config.cluster());
        self.video_recovery_retry_at = Some(now + Duration::from_secs(5));
        self.pacer.start_probe(config);
        true
    }

    pub fn can_request_video_recovery_probe(
        &self,
        mid: Mid,
        pt: Pt,
        ceiling: Bitrate,
        not_before: Instant,
        now: Instant,
    ) -> bool {
        self.can_measure_selected_video(mid, pt, not_before, now, false)
            && self.bwe.as_ref().and_then(|bwe| bwe.recovery_probe_target(ceiling, now)).is_some()
    }

    fn can_measure_selected_video(&self, mid: Mid, pt: Pt, not_before: Instant, now: Instant, owner_selected: bool) -> bool {
        self.srtp_tx.is_some()
            && self.pacer.active_cluster().is_none()
            && self.video_recovery_retry_at.is_none_or(|retry_at| now >= retry_at)
            && self.video_recovery_probe.is_none_or(|probe| probe.pending.is_none())
            && self.verification_binding(mid, pt, not_before, owner_selected)
            && self
                .recent_legacy_primary_ack((mid, pt), not_before, now)
                .is_some()
            && Self::recent_route_egress_loss(
                &self.twcc_tx_register,
                self.active_egress_first_twcc,
                now,
            ) == Some(0.0)
    }

    fn stage_video_recovery(&mut self, now: Instant, raw_bps: u32) {
        let Some(probe) = self.video_recovery_probe else { return };
        if now > probe.deadline
            || probe.pending.is_some()
            || !self.bwe.as_ref().is_some_and(|bwe| bwe.can_apply_recovery_rate(now))
        {
            return;
        }
        let Some(primary) = self.recent_legacy_primary_ack(probe.media, probe.not_before, now) else {
            return;
        };
        tracing::debug!(target: "webrtc_io::probe_witness", cluster = *probe.cluster,
            raw_bps, witness_twcc = *primary.seq, "selected probe awaits independent primary");
        // Once the train has completed, give confirmation its own time within
        // this measurement's original lifetime rather than the train deadline.
        self.video_recovery_probe = Some(VideoRecoveryProbe {
            deadline: now + EGRESS_EVIDENCE_MAX_AGE,
            pending: Some(PendingVideoRecovery {
                measured_at: now,
                primary,
                raw_bps,
            }),
            ..probe
        });
    }

    fn confirm_video_recovery(&mut self, now: Instant) {
        if !self
            .video_recovery_probe
            .is_some_and(|probe| self.probe_proof_is_current(probe.cluster))
        {
            return;
        }
        let Some(probe) = &mut self.video_recovery_probe else {
            return;
        };
        let Some(pending) = probe.pending.take() else {
            return;
        };
        if now < probe.deadline
            && self
                .egress_budget
                .acknowledges_current_primary(pending.primary)
            && Self::recent_route_egress_loss(
                &self.twcc_tx_register,
                self.active_egress_first_twcc,
                now,
            ) == Some(0.0)
            && let Some(bwe) = &mut self.bwe
            && let Some(rate) = if probe.verification_until.is_some() {
                // This cluster only reports measured service. Leave all local
                // estimator, pacer and allocation state with ordinary BWE.
                bwe.can_apply_recovery_rate(now).then(|| bwe.last_estimate()).flatten()
                    .map(|current| current.min(Bitrate::bps(u64::from(pending.raw_bps))))
            } else {
                bwe.apply_recovery_rate(Bitrate::bps(u64::from(pending.raw_bps)), now)
            }
        {
            if probe.verification_until.is_some() {
                probe.verification_completed = true;
                tracing::debug!(target: "webrtc_io::probe_witness", cluster = *probe.cluster,
                    measured_bps = pending.raw_bps, published_bps = rate.as_u64(),
                    "Confirmed saved video verification cluster");
            }
            self.egress_budget.observe_confirmed_recovery(
                pending.primary,
                pending.measured_at,
                rate.as_u64() as u32,
                probe.verification_until.map(|_| probe.cluster),
            );
        } else {
            self.cancel_video_recovery_probe();
        }
    }

    fn recent_route_egress_loss(
        register: &TwccSendRegister,
        route_start: Option<TwccSeq>,
        now: Instant,
    ) -> Option<f32> {
        let cutoff = now.checked_sub(EGRESS_DECISION_LOSS_WINDOW)?;
        register.recent_egress_loss(route_start?, cutoff, now)
    }

    fn recent_legacy_primary_ack(
        &self,
        media: (Mid, Pt),
        not_before: Instant,
        now: Instant,
    ) -> Option<PrimaryAck> {
        let first_send = now
            .checked_sub(crate::bwe_::BOUNDED_PROBE_FEEDBACK_AGE)?
            .max(not_before)
            .max(self.egress_budget.route_started_at()?);
        let route_start = self.active_egress_first_twcc?;
        let first_seq = route_start.max(self.recovery_reset_first_twcc.unwrap_or(route_start));
        let witness = self.egress_budget.current_independent_primary(now)?;
        ((witness.mid, witness.pt) == media
            && witness.seq >= first_seq
            && witness.sent_at >= first_send)
            .then_some(witness)
    }

    fn supports_video_recovery(&self, mid: Mid, pt: Pt) -> bool {
        self.is_only_video_sender(mid)
            && self.codec_config.params().iter().any(|params| {
                params.pt() == pt && self.has_live_primary_codec(mid, pt, params.spec())
            })
    }

    fn record_primary_egress(history: &mut [Option<(Mid, Instant)>; 2], mid: Mid, now: Instant) {
        // Remember the most recent different MID even if this media line has
        // no negotiated TWCC. A registered packet is not a prerequisite.
        if history[0].is_none_or(|(prior, _)| prior != mid) { history[1] = history[0]; }
        history[0] = Some((mid, now));
    }

    fn verification_train_fits(body_size: usize, target: Bitrate) -> bool {
        // A five-packet train needs at least four real inter-departure gaps.
        // Reject impossible requests before reserving a cluster or cooldown.
        body_size as u128 * 8 * 4 * 1000 < u128::from(target.as_u64()) * 40
    }

    fn verification_binding(&self, mid: Mid, pt: Pt, since: Instant, owner_selected: bool) -> bool {
        if !owner_selected { return self.supports_video_recovery(mid, pt); }
        self.media_by_mid(mid).is_some_and(|m| m.kind().is_video() && m.direction().is_sending() && !m.stopped())
            && self.codec_config.params().iter().any(|p| p.pt() == pt && self.has_live_primary_codec(mid, pt, p.spec()))
            && !self.recent_primary_mids.iter().flatten().any(|(other, at)| *other != mid && *at >= since)
            && !self.medias.iter().any(|m| m.kind().is_video() && m.mid() != mid
                && (m.has_pending_payloads() || self.streams.has_queued_primary(m.mid())))
    }

    fn can_read_verification(&self) -> bool {
        self.video_recovery_probe.filter(|p|p.owner_selected).is_none_or(|p|
            self.verification_binding(p.media.0,p.media.1,p.not_before,true))
    }

    fn invalidate_changed_video_recovery_binding(&mut self) {
        if self.video_recovery_probe.is_some_and(|probe| {
            !self.verification_binding(probe.media.0, probe.media.1, probe.not_before, probe.owner_selected)
                || !self
                    .egress_budget
                    .acknowledges_current_primary(probe.witness)
        }) {
            self.cancel_video_recovery_probe();
        }
    }

    pub fn cancel_video_recovery_probe(&mut self) {
        let Some(probe) = self.video_recovery_probe.take() else { return };
        if probe.verification_until.is_some() {
            if self.pacer.active_cluster() == Some(probe.cluster) { self.streams.set_probe_media(None); }
            self.pacer.cancel_probe(probe.cluster);
        } else if self.pacer.active_cluster() == Some(probe.cluster) {
            self.pacer.clear_probes();
            self.streams.set_probe_media(None);
        }
        if let Some(bwe) = self.bwe.as_mut() {
            bwe.cancel_recovery_probe(probe.cluster);
        }
        if probe.verification_until.is_some() {
            self.egress_budget.clear_verification(probe.cluster);
        } else { self.egress_budget.clear_headroom(); }
    }

    pub(crate) fn mark_repair_route(&mut self, now: Instant, replace: bool) {
        if self.bounded_repair && (replace || self.repair_route.is_none()) {
            self.repair_route = Some((self.twcc.into(), now));
            self.repair_rtt = None;
        }
    }

    pub(crate) fn clear_repair_route(&mut self) {
        self.repair_route = None;
        self.repair_rtt = None;
    }

    fn current_repair_rtt(&self, now: Instant) -> Option<(Instant, Duration)> {
        let (_, route_started_at) = self.repair_route?;
        let (observed_at, rtt) = self.repair_rtt?;
        (now.saturating_duration_since(observed_at) < Duration::from_secs(1))
            .then_some((route_started_at, rtt))
    }

    pub(crate) fn clear_fallback_remb(&mut self, now: Instant) {
        if let Some(pacing) = &mut self.no_twcc_pacing {
            pacing.remb = None;
            self.update_no_twcc_pacing(now, 0, self.uses_no_twcc_video_pacing());
        }
    }

    pub(crate) fn current_egress_feedback(
        &self,
        now: Instant,
        not_before: Instant,
    ) -> Option<(Bitrate, f32)> {
        let first = self.egress_first_twcc?;
        let (at, estimate) = self.egress_measurement?;
        let cutoff = now.checked_sub(EGRESS_EVIDENCE_MAX_AGE)?.max(not_before);
        if at < cutoff || at > now {
            return None;
        }
        let loss = self
            .twcc_tx_register
            .recent_egress_loss(first, cutoff, now)?;
        Some((estimate, loss))
    }

    pub(crate) fn current_video_egress_evidence(
        &self,
        now: Instant,
        not_before: Instant,
        primary_mid: Mid,
        primary_pt: Option<Pt>,
    ) -> Option<QualifiedVideoEgressBudget> {
        self.egress_first_twcc?;
        let mut sending = self.sending_video_mids();
        if sending.next() != Some(primary_mid) || sending.next().is_some() {
            return None;
        }
        self.egress_budget
            .read_qualified(now, not_before, self.can_read_verification(), |mid, pt, codec| {
                mid == primary_mid
                    && primary_pt.is_none_or(|selected| pt == selected)
                    && self.has_live_primary_codec(mid, pt, codec)
            })
    }

    pub(crate) fn current_transport_video_egress_budget(
        &self,
        now: Instant,
        not_before: Instant,
    ) -> Option<QualifiedVideoEgressBudget> {
        self.egress_first_twcc?;
        self.egress_budget
            .read_qualified(now, not_before, self.can_read_verification(), |mid, pt, codec| {
                self.has_live_primary_codec(mid, pt, codec)
            })
    }

    fn has_live_primary_codec(&self, mid: Mid, pt: Pt, codec: CodecSpec) -> bool {
        self.egress_budget.permits_primary_pt(mid, pt)
            && self
                .media_by_mid(mid)
                .is_some_and(Self::has_egress_video_transport)
            && self.codec_config.params().iter().any(|params| {
                params.pt() == pt && params.fb_transport_cc() && params.spec() == codec
            })
    }

    fn has_egress_video_transport(media: &Media) -> bool {
        media.kind().is_video()
            && media.direction().is_sending()
            && !media.stopped()
            && media
                .remote_extmap()
                .id_of(Extension::TransportSequenceNumber)
                .is_some()
    }

    pub(crate) fn current_video_egress_budget(
        &self,
        now: Instant,
        not_before: Instant,
        primary_mid: Mid,
    ) -> Option<VideoEgressBudget> {
        self.egress_first_twcc?;
        if !self.is_only_video_sender(primary_mid) {
            return None;
        }
        self.egress_budget.get(now, not_before, |mid, pt, codec| {
            mid == primary_mid && self.has_live_primary_codec(mid, pt, codec)
        })
    }

    fn is_only_video_sender(&self, mid: Mid) -> bool {
        let mut video = self.sending_video_mids();
        video.next() == Some(mid) && video.next().is_none()
    }

    fn sending_video_mids(&self) -> impl Iterator<Item = Mid> + '_ {
        self.medias
            .iter()
            .filter(|media| {
                media.kind().is_video() && media.direction().is_sending() && !media.stopped()
            })
            .map(Media::mid)
    }

    #[allow(dead_code)]
    pub fn line_count(&self) -> usize {
        self.medias.len() + if self.app.is_some() { 1 } else { 0 }
    }

    pub fn add_media(&mut self, media: Media) {
        self.medias.push(media);
    }

    pub fn medias(&self) -> &[Media] {
        &self.medias
    }

    pub fn remove_media(&mut self, mid: Mid) {
        self.egress_budget.forget_primary(mid);
        if self
            .video_recovery_probe
            .is_some_and(|probe| probe.media.0 == mid)
        {
            self.cancel_video_recovery_probe();
        }
        self.medias.retain(|media| media.mid() != mid);
        self.streams.remove_streams_by_mid(mid);
    }

    fn configure_pacer(&mut self) {
        let has_active_media = self.has_active_outgoing_media();
        if self.uses_no_twcc_video_pacing() {
            self.pacer.set_padding_rate(Bitrate::ZERO);
            return;
        }
        let Some(bwe) = self.bwe.as_mut() else {
            return;
        };

        let Some(current_estimate) = bwe.last_estimate() else {
            // No estimate yet, no padding
            return;
        };
        let is_overuse = bwe.is_overusing();
        let minimum = bwe.minimum_bitrate();

        if bwe.is_bounded() {
            if !has_active_media {
                // Preserve the prior no-feedback behavior when no video is sending.
                self.pacer = PacerImpl::null();
                return;
            }
            if matches!(self.pacer, PacerImpl::Null(_)) {
                self.pacer = PacerImpl::congestion_limited(current_estimate);
            }
        }

        // Calculate pacing and padding rates
        let result =
            self.pacer_control
                .calculate(has_active_media, current_estimate, is_overuse, minimum)
                .limit(self.ordinary_pacing_ceiling);

        self.pacer.set_padding_rate(result.padding_rate);
        self.pacer.set_pacing_rate(result.pacing_rate);
    }

    fn uses_no_twcc_video_pacing(&self) -> bool {
        self.bwe.as_ref().is_some_and(Bwe::is_bounded)
            && self.sending_video_mids().next().is_some()
            && !self.medias.iter().any(|media| {
                media.kind().is_video()
                    && Self::probe_pt(media, &self.codec_config, None).is_some()
            })
    }

    fn has_no_twcc_pacing_scope(&self) -> bool {
        self.no_twcc_pacing.as_ref().is_some_and(|state| {
            self.sending_video_mids().eq(state.video_mids.iter().copied())
        })
    }

    fn update_no_twcc_pacing(&mut self, now: Instant, admitted_bytes: usize, use_fallback: bool) {
        let Some(bwe) = &self.bwe else { return };
        if !use_fallback {
            if self.no_twcc_pacing.take().is_some() {
                self.pacer.set_fractional_media_drain(false);
                self.configure_pacer();
                // Restore normal pacing debt immediately. Padding resumes
                // through the ordinary feedback/configuration path.
                self.pacer.set_padding_rate(Bitrate::ZERO);
            }
            return;
        }

        let initial = bwe.initial_bitrate();
        if self.no_twcc_pacing.is_none() {
            if matches!(self.pacer, PacerImpl::Null(_)) {
                // An earlier no-video interval may have used the null pacer.
                self.pacer = PacerImpl::congestion_limited(initial);
            }
            self.pacer.set_fractional_media_drain(true);
            self.pacer.set_padding_rate(Bitrate::ZERO);
            self.pacer.clear_probes();
            self.streams.discard_send_padding();
        }
        if !self.has_no_twcc_pacing_scope() {
            self.no_twcc_pacing = Some(NoTwccPacing {
                video_mids: self.sending_video_mids().collect(),
                ..Default::default()
            });
        }
        let state = self.no_twcc_pacing.as_mut().unwrap();
        state.observe_primary(now, admitted_bytes);
        let remb = state.remb;
        let nominal = self
            .pacer_control
            .calculate(false, state.nominal.unwrap_or(initial), false, Bitrate::ZERO)
            .pacing_rate
            .max(Bitrate::bps(MIN_FALLBACK_VIDEO_PACING_BPS));
        let remb = remb.filter(|&(ssrc, _, at)| {
            now.checked_duration_since(at)
                .is_some_and(|age| age < REMB_PACING_MAX_AGE)
                && self.sole_remb_video_sender() == Some(ssrc)
        });
        self.no_twcc_pacing.as_mut().unwrap().remb = remb;
        self.pacer
            .set_pacing_rate(remb.map_or(nominal, |(_, ceiling, _)| nominal.min(ceiling)));
    }

    fn sole_remb_video_sender(&self) -> Option<Ssrc> {
        let mut video = self.sending_video_mids();
        let mid = video.next()?;
        if video.next().is_some() {
            return None;
        }
        let media = self.media_by_mid(mid)?;
        let accepts_remb = self.codec_config.params().iter().any(|params| {
            !params.spec().codec.is_audio()
                && params.fb_remb()
                && (media.remote_pts().is_empty() || media.remote_pts().contains(&params.pt()))
        });
        accepts_remb
            .then(|| self.streams.sole_primary_ssrc_tx(mid))
            .flatten()
    }

    fn has_active_outgoing_media(&self) -> bool {
        // Direct API media has no SDP remote payload list, so Media::disabled()
        // is not an availability check here. Use the same negotiated/configured
        // sending capabilities as probing, including TWCC feedback.
        self.probe_media().is_some()
    }

    pub fn media_by_mid(&self, mid: Mid) -> Option<&Media> {
        self.medias.iter().find(|m| m.mid() == mid)
    }

    pub fn media_by_mid_mut(&mut self, mid: Mid) -> Option<&mut Media> {
        self.medias.iter_mut().find(|m| m.mid() == mid)
    }

    fn do_payload(&mut self, now: Instant) -> Result<(), RtcError> {
        let mtu = self.mtu();
        for m in &mut self.medias {
            m.do_payload(
                now,
                &mut self.streams,
                &self.codec_config,
                self.vp9_packetizer_mode,
                mtu,
                self.codec_config.red_distances(),
            )?;
        }

        Ok(())
    }

    /// Toggle RFC 2198 RED wrapping on the send side at runtime. No renegotiation: RED availability
    /// is fixed at negotiation (or via DirectAPI); this only decides whether we wrap right now.
    /// Returns whether the setting changed.
    pub fn set_red_send(&mut self, mid: Mid, enabled: bool) -> bool {
        let Some(media) = self.media_by_mid_mut(mid) else {
            return false;
        };
        media.set_red_send(enabled)
    }

    pub fn set_direction(&mut self, mid: Mid, direction: Direction) -> bool {
        if !direction.is_sending() && self.video_recovery_probe.is_some_and(|probe| probe.media.0 == mid) {
            self.cancel_video_recovery_probe();
        }
        let Some(media) = self.media_by_mid_mut(mid) else {
            return false;
        };
        let old_dir = media.direction();
        if old_dir == direction {
            return false;
        }

        media.set_direction(direction);

        if old_dir.is_sending() && !direction.is_sending() {
            self.egress_budget.forget_primary(mid);
            self.streams.reset_buffers_tx(mid);
        }

        let max_seq_lookup = make_max_seq_lookup(&self.max_rx_seq_lookup);
        if old_dir.is_receiving() && !direction.is_receiving() {
            self.streams.reset_buffers_rx(mid, max_seq_lookup);
        }

        true
    }

    pub fn stop_media(&mut self, mid: Mid) -> bool {
        if self.video_recovery_probe.is_some_and(|probe| probe.media.0 == mid) {
            self.cancel_video_recovery_probe();
        }
        let Some(media) = self.media_by_mid_mut(mid) else {
            return false;
        };
        if media.disabled() {
            return false;
        }

        media.mark_stopped();
        self.set_direction(mid, Direction::Inactive);

        true
    }

    pub fn is_request_keyframe_possible(&self, kind: KeyframeRequestKind) -> bool {
        // TODO: It's possible to have different set of feedback enabled for different
        // payload types. I.e. we could have FIR enabled for H264, but not for VP8.
        // We might want to make this check more fine grained by testing which PT is
        // in "active use" right now.
        self.codec_config.iter().any(|r| match kind {
            KeyframeRequestKind::Pli => r.fb_pli,
            KeyframeRequestKind::Fir => r.fb_fir,
        })
    }

    /// Checks whether the SRTP contexts are up.
    pub fn is_connected(&self) -> bool {
        self.srtp_rx.is_some() && self.srtp_tx.is_some()
    }
}

pub struct PacketReceipt {
    pub header: RtpHeader,
    pub seq_no: SeqNo,
    pub is_padding: bool,
    pub payload_size: usize,
}

/// Find the PayloadParams for the given Pt, either when the Pt is the main Pt for the Codec or
/// when it's the RTX Pt.
fn main_payload_params(c: &CodecConfig, pt: Pt) -> Option<&PayloadParams> {
    c.iter()
        .find(|p| p.pt == pt || p.resend == Some(pt) || p.red == Some(pt))
}

/// A decoded RED (RFC 2198) packet: the primary block plus any redundant (older) blocks.
struct UnRed<'a> {
    primary: &'a [u8],
    redundant: Vec<RedBlock<'a>>,
}

/// Decode a RED packet, rewrite the header to the primary PT, and return the primary payload
/// plus the redundant blocks. Returns `None` (drop) when the RED structure is malformed.
fn un_red<'a>(header: &mut RtpHeader, data: &'a [u8], pt: Pt) -> Option<UnRed<'a>> {
    let blocks = RedDecoder::decode(data).ok()?;
    let mut primary = None;
    let mut redundant = Vec::new();
    for b in blocks {
        if b.is_primary {
            // RFC 2198 lets redundant blocks use a different PT, but the primary block must carry
            // the codec this RED stream negotiated (`pt`, e.g. Opus). A mismatch means this is not
            // the primary we expect, so drop the packet rather than mislabel a foreign codec (e.g.
            // reinterpret a PCMU primary as Opus).
            if b.pt != *pt {
                return None;
            }
            primary = Some(b.payload);
        } else {
            redundant.push(b);
        }
    }
    header.payload_type = pt;
    Some(UnRed {
        primary: primary?,
        redundant,
    })
}

fn make_max_seq_lookup(map: &HashMap<Ssrc, SeqNoWindow>) -> impl Fn(Ssrc) -> Option<SeqNo> + '_ {
    |ssrc| map.get(&ssrc).map(|s| s.max_seq())
}

fn update_max_seq(map: &mut HashMap<Ssrc, SeqNoWindow>, ssrc: Ssrc, seq_no: SeqNo) {
    map.entry(ssrc)
        .and_modify(|window| window.update(seq_no))
        .or_insert_with(|| SeqNoWindow::new(seq_no));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RtcConfig;
    use crate::io::DATAGRAM_MTU_TARGET;
    use crate::packet::RedEncoder;

    use crate::poll::Readiness;
    use crate::rtp_::RtcpPacket;

    fn keyed_session() -> Session {
        keyed_session_with_config(&RtcConfig::default())
    }

    fn keyed_session_with_config(config: &RtcConfig) -> Session {
        let mut session = Session::new(config);
        let crypto = crate::crypto::test_default_provider();
        let profile = SrtpProfile::AEAD_AES_128_GCM;
        let mat = KeyingMaterial::new(&vec![0; profile.keying_material_len()]);
        session.set_keying_material(mat, crypto, profile, true);
        session
    }

    #[test]
    fn ordinary_pacing_ceiling_is_bound_to_the_current_route() {
        let now = Instant::now();
        let config = RtcConfig::default()
            .enable_bwe(Some(Bitrate::mbps(2)))
            .set_bounded_bwe_probing(true);
        let mut session = keyed_session_with_config(&config);
        let cap = Some(Bitrate::kbps(550));
        assert!(!session.set_ordinary_pacing_ceiling(1, cap));
        session.start_egress_observation(now);
        let first = session.egress_route_epoch().unwrap();
        for invalid in [0.0, 1.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(!session.set_ordinary_pacing_ceiling(first, Some(invalid.into())));
        }
        assert!(session.set_ordinary_pacing_ceiling(first, cap));
        assert_eq!(session.ordinary_pacing_ceiling, cap);
        assert_eq!(session.bwe.as_ref().unwrap().last_estimate(), Some(Bitrate::mbps(2)));

        session.start_egress_observation(now + Duration::from_millis(250));
        let current = session.egress_route_epoch().unwrap();
        assert_ne!(current, first);
        assert_eq!(session.ordinary_pacing_ceiling, None);
        assert!(session.set_ordinary_pacing_ceiling(current, cap));
        assert!(!session.set_ordinary_pacing_ceiling(first, None));
        assert_eq!(session.ordinary_pacing_ceiling, cap);
        session.clear_egress_observation();
        assert_eq!(session.ordinary_pacing_ceiling, None);
        assert!(!session.set_ordinary_pacing_ceiling(current, cap));
    }

    #[test]
    fn repair_rtt_expires_and_cannot_follow_a_new_route() {
        let start = Instant::now();
        let config = RtcConfig::default()
            .enable_bwe(Some(Bitrate::mbps(1)))
            .set_bounded_bwe_probing(true);
        let mut session = Session::new(&config);
        session.mark_repair_route(start, true);
        let sample_at = start + Duration::from_millis(40);
        let rtt = Duration::from_millis(100);
        session.repair_rtt = Some((sample_at, rtt));
        assert_eq!(session.current_repair_rtt(sample_at), Some((start, rtt)));
        assert!(
            session
                .current_repair_rtt(sample_at + Duration::from_secs(1))
                .is_none()
        );
        let new_route = sample_at + Duration::from_millis(15);
        session.mark_repair_route(new_route, true);
        assert!(session.current_repair_rtt(new_route).is_none());
        session.repair_rtt = Some((new_route, rtt));
        assert_eq!(
            session.current_repair_rtt(new_route),
            Some((new_route, rtt))
        );
        // Repeated connected notifications preserve an established epoch.
        session.mark_repair_route(new_route + Duration::from_millis(1), false);
        assert_eq!(session.current_repair_rtt(new_route), Some((new_route, rtt)));
        // A disconnected peer can recover without changing tuples.
        session.clear_repair_route();
        assert!(session.current_repair_rtt(new_route).is_none());
        let reconnect = new_route + Duration::from_millis(2);
        session.mark_repair_route(reconnect, false);
        assert!(session.current_repair_rtt(reconnect).is_none());
        session.repair_rtt = Some((reconnect, rtt));
        assert_eq!(session.current_repair_rtt(reconnect), Some((reconnect, rtt)));
    }

    #[test]
    fn legacy_recovery_waits_for_two_second_route_loss_to_age_out() {
        let start = Instant::now();
        let config = RtcConfig::default().enable_bwe(Some(Bitrate::mbps(1)));
        let mut session = keyed_session_with_config(&config);
        let mid = "vid".into();
        let exts = session.exts.cloned_with_type(false);
        let media = Media::from_direct_api(mid, 0, crate::media::MediaKind::Video, exts);
        let pt = Session::probe_pt(&media, &session.codec_config, None).unwrap();
        session.add_media(media);
        session.mark_new_egress_route(start);

        let mut receiver = TwccRecvRegister::new(16);
        for (seq, delay_ms) in [(1u64, 0), (2, 10), (3, 20), (4, 1_460)] {
            let sent = start + Duration::from_millis(delay_ms);
            let codec = main_payload_params(&session.codec_config, pt)
                .unwrap()
                .spec();
            session
                .egress_budget
                .record_primary_send(mid, pt, codec, seq.into());
            session.twcc_tx_register.register_seq(
                TwccPacketId::new(seq).with_primary_video(mid, pt),
                sent,
                800,
            );
            if seq != 2 {
                receiver.update_seq(seq.into(), sent + Duration::from_millis(10));
            }
            if seq == 3 || seq == 4 {
                let report = receiver.build_report(80).unwrap();
                let mut buffer = [0; 80];
                let len = report.write_to(&mut buffer);
                let packet = session
                    .srtp_tx
                    .as_mut()
                    .unwrap()
                    .protect_rtcp(&buffer[..len]);
                let mut readiness = Readiness::idle();
                session
                    .handle_rtcp(
                        sent + Duration::from_millis(40),
                        &packet,
                        true,
                        None,
                        &mut readiness.wake(),
                    )
                    .unwrap();
            }
        }

        let now = start + Duration::from_millis(1_500);
        let ceiling = Bitrate::mbps(2);
        assert!(
            session
                .recent_legacy_primary_ack((mid, pt), start, now)
                .is_some()
        );
        assert!(
            session
                .bwe
                .as_ref()
                .unwrap()
                .recovery_probe_target(ceiling, now)
                .is_some(),
            "the short BWE feedback gate has already cleared"
        );
        let route_loss = |session: &Session, now| {
            Session::recent_route_egress_loss(&session.twcc_tx_register, session.route_first_twcc, now)
        };
        assert!(route_loss(&session, now).unwrap() > 0.0);
        assert!(!session.request_video_recovery_probe(mid, pt, ceiling, start, now));
        assert!(
            session.video_recovery_retry_at.is_none(),
            "a rejected request must not spend cooldown"
        );

        // The same ACK permits a new request as soon as the lost send ages out.
        let after = start + Duration::from_millis(2_011);
        assert_eq!(route_loss(&session, after), Some(0.0));
        assert!(session.request_video_recovery_probe(mid, pt, ceiling, start, after));
    }

    fn recovery_rtcp(session: &mut Session, at: Instant, reports: &[&dyn RtcpPacket]) {
        test_rtcp(session, at, reports, true);
    }

    fn protect_test_rtcp(session: &mut Session, reports: &[&dyn RtcpPacket]) -> Vec<u8> {
        let mut bytes = [0; 200];
        let mut len = 0;
        for report in reports {
            len += report.write_to(&mut bytes[len..]);
        }
        session
            .srtp_tx
            .as_mut()
            .unwrap()
            .protect_rtcp(&bytes[..len])
    }

    fn test_rtcp(
        session: &mut Session,
        at: Instant,
        reports: &[&dyn RtcpPacket],
        on_nominated_route: bool,
    ) {
        let packet = protect_test_rtcp(session, reports);
        session
            .handle_rtcp(at, &packet, on_nominated_route, None, &mut Readiness::idle().wake())
            .unwrap();
    }

    #[test]
    fn rtp_egress_feedback_requires_a_fresh_authenticated_srtcp_index() {
        let now = Instant::now();
        let mut session = keyed_session();
        session.start_egress_observation(now);
        let seq = 1u64.into();
        session.twcc_tx_register.register_seq(TwccPacketId::new(seq), now, 800);
        let mut receiver = TwccRecvRegister::new(16);
        receiver.update_seq(seq, now + Duration::from_millis(20));
        let report = receiver.build_report(80).unwrap();
        let mut bytes = [0u8; 80];
        let length = report.write_to(&mut bytes);
        let initial = session.srtp_tx.as_mut().unwrap().protect_rtcp(&bytes[..length]);
        let next = session.srtp_tx.as_mut().unwrap().protect_rtcp(&bytes[..length]);
        let arrival = now + Duration::from_millis(40);
        // Also track authenticated inputs without an observation witness.
        session.handle_rtcp(arrival, &initial, false, None, &mut Readiness::idle().wake()).unwrap();
        let mut observed = Vec::new();
        let mut read = |session: &mut Session, packet: &[u8]| {
            session.handle_rtcp(
                arrival,
                packet,
                true,
                Some(&mut |sample| observed.push(sample)),
                &mut Readiness::idle().wake(),
            )
        };
        assert!(read(&mut session, &[0; 32]).is_none());
        assert!(read(&mut session, &initial).is_some());
        assert!(read(&mut session, &next).is_some());
        assert!(read(&mut session, &next).is_some());
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].transport_sequence, 1);
        assert_eq!(Some(observed[0].route_epoch), session.egress_route_epoch());
    }

    #[test]
    fn passive_budget_requires_authenticated_current_route_primary_feedback() {
        let start = Instant::now();
        let seed = Bitrate::mbps(1);
        let config = RtcConfig::default().enable_bwe(Some(seed));
        let mut session = keyed_session_with_config(&config);
        let mid = Mid::from("vid");
        let media = Media::from_direct_api(
            mid,
            0,
            crate::media::MediaKind::Video,
            session.exts.cloned_with_type(false),
        );
        let pt = Session::probe_pt(&media, &session.codec_config, None).unwrap();
        session.add_media(media);
        session.start_egress_observation(start);
        let route = session.egress_route_epoch();
        let mut receiver = TwccRecvRegister::new(16);
        let send = |session: &mut Session, receiver: &mut TwccRecvRegister, at, current| {
            let seq = session.twcc;
            session.twcc += 1;
            let codec = main_payload_params(&session.codec_config, pt)
                .unwrap()
                .spec();
            session
                .egress_budget
                .record_primary_send(mid, pt, codec, seq.into());
            session.twcc_tx_register.register_seq(
                TwccPacketId::new(seq).with_primary_video(mid, pt),
                at,
                1_200,
            );
            receiver.update_seq(seq.into(), at + Duration::from_millis(20));
            test_rtcp(
                session,
                at + Duration::from_millis(40),
                &[&receiver.build_report(80).unwrap()],
                current,
            );
        };

        let bad = session.handle_rtcp(start, &[0; 32], true, None, &mut Readiness::idle().wake());
        assert!(bad.is_none());
        for index in 0..=5 {
            send(
                &mut session,
                &mut receiver,
                start + Duration::from_millis(index * 100),
                false,
            );
        }
        let checked = start + Duration::from_millis(550);
        assert!(session.current_egress_feedback(checked, start).is_none());
        assert!(
            session
                .current_video_egress_evidence(checked, start, mid, None)
                .is_none()
        );
        session.reset_bwe(seed);
        assert_eq!(session.egress_route_epoch(), route);

        let resumed = start + Duration::from_secs(1);
        for index in 0..=5 {
            send(
                &mut session,
                &mut receiver,
                resumed + Duration::from_millis(index * 100),
                true,
            );
        }
        let observed = resumed + Duration::from_millis(540);
        let evidence = session
            .current_video_egress_evidence(observed, resumed, mid, None)
            .unwrap();
        assert_eq!(
            evidence.evidence,
            crate::EgressEstimateEvidence::ObservedThroughput
        );
        assert_eq!(evidence.budget.measured_at, observed);
        assert_eq!(
            session.current_transport_video_egress_budget(observed, resumed),
            Some(evidence)
        );

        session.clear_egress_observation();
        assert!(session.current_egress_feedback(observed, resumed).is_none());
        session.start_egress_observation(observed);
        assert_ne!(session.egress_route_epoch(), route);
        assert!(
            session
                .current_video_egress_evidence(observed, resumed, mid, None)
                .is_none()
        );
    }

    #[test]
    fn passive_budget_rejects_old_payload_feedback_after_same_mid_rollover() {
        let start = Instant::now();
        let config = RtcConfig::default().enable_bwe(Some(Bitrate::mbps(1)));
        let mut session = keyed_session_with_config(&config);
        let mid = Mid::from("v0");
        let media = Media::from_direct_api(
            mid,
            0,
            crate::media::MediaKind::Video,
            session.exts.cloned_with_type(false),
        );
        let mut candidates = session.codec_config.params().iter().filter(|params| {
            Session::probe_pt(&media, &session.codec_config, Some(params.pt())).is_some()
        });
        let old = candidates.next().unwrap().pt();
        let next = candidates.find(|params| params.pt() != old).unwrap().pt();
        session.add_media(media);
        session.start_egress_observation(start);

        let send = |session: &mut Session, pt, at| {
            let seq = session.twcc;
            session.twcc += 1;
            let codec = main_payload_params(&session.codec_config, pt)
                .unwrap()
                .spec();
            session
                .egress_budget
                .record_primary_send(mid, pt, codec, seq.into());
            session.twcc_tx_register.register_seq(
                TwccPacketId::new(seq).with_primary_video(mid, pt),
                at,
                1_200,
            );
            seq
        };
        let report = |session: &mut Session, receiver: &mut TwccRecvRegister, seq, arrived, at| {
            receiver.update_seq(seq, arrived);
            test_rtcp(session, at, &[&receiver.build_report(80).unwrap()], true);
        };
        let read =
            |session: &Session, at| session.current_video_egress_evidence(at, start, mid, None);
        let mut receiver = TwccRecvRegister::new(16);
        for index in 0..=5 {
            let at = start + Duration::from_millis(index * 100);
            let seq = send(&mut session, old, at);
            report(
                &mut session,
                &mut receiver,
                seq.into(),
                at + Duration::from_millis(20),
                at + Duration::from_millis(40),
            );
        }
        assert!(read(&session, start + Duration::from_millis(550)).is_some());

        let mut pending = (0..6)
            .map(|index| {
                let sent = start + Duration::from_millis(600 + index * 100);
                let seq = send(&mut session, old, sent);
                (seq, sent)
            })
            .collect::<Vec<_>>();
        let rollover = start + Duration::from_millis(1_120);
        let first_next = send(&mut session, next, rollover);
        assert!(read(&session, rollover).is_none());
        assert!(
            session
                .current_transport_video_egress_budget(rollover, start)
                .is_none()
        );
        let (last_old, last_sent) = pending.pop().unwrap();
        for (index, (seq, sent)) in pending.into_iter().enumerate() {
            report(
                &mut session,
                &mut receiver,
                seq.into(),
                sent + Duration::from_millis(20),
                rollover + Duration::from_millis(20 + index as u64),
            );
        }
        assert!(read(&session, rollover + Duration::from_millis(30)).is_none());

        // In one report the retired ACK completes a bitrate window and the
        // new ACK is available as a tempting, but invalid, rate witness.
        receiver.update_seq(last_old.into(), last_sent + Duration::from_millis(20));
        receiver.update_seq(first_next.into(), rollover + Duration::from_millis(20));
        let mixed_at = rollover + Duration::from_millis(40);
        test_rtcp(
            &mut session,
            mixed_at,
            &[&receiver.build_report(80).unwrap()],
            true,
        );
        assert_eq!(session.egress_measurement.map(|(at, _)| at), Some(mixed_at));
        assert!(read(&session, mixed_at).is_none());
        for index in 1..=8 {
            let at = rollover + Duration::from_millis(index * 100);
            let seq = send(&mut session, next, at);
            report(
                &mut session,
                &mut receiver,
                seq.into(),
                at + Duration::from_millis(20),
                at + Duration::from_millis(40),
            );
        }
        let at = rollover + Duration::from_millis(840);
        let evidence = read(&session, at).unwrap();
        assert!(evidence.budget.measured_at >= rollover);
        assert_eq!(
            session.current_transport_video_egress_budget(at, start),
            Some(evidence)
        );

        let new_route_at = at + Duration::from_millis(20);
        let retired = send(&mut session, next, new_route_at);
        let old_epoch = session.egress_route_epoch();
        session.start_egress_observation(new_route_at);
        let fresh = send(&mut session, next, new_route_at);
        assert_ne!(session.egress_route_epoch(), old_epoch);
        receiver.update_seq(retired.into(), new_route_at + Duration::from_millis(10));
        receiver.update_seq(fresh.into(), new_route_at + Duration::from_millis(11));
        let mixed_at = new_route_at + Duration::from_millis(40);
        test_rtcp(
            &mut session,
            mixed_at,
            &[&receiver.build_report(80).unwrap()],
            true,
        );
        let registered = (&session.twcc_tx_register).into_iter().rev().take(2);
        assert!(
            registered
                .into_iter()
                .all(|record| record.remote_recv_time().is_some())
        );
        assert!(
            session
                .current_egress_feedback(mixed_at, new_route_at)
                .is_none()
        );
        assert!(read(&session, mixed_at).is_none());

        for index in 1..=8 {
            let at = new_route_at + Duration::from_millis(index * 100);
            let seq = send(&mut session, next, at);
            report(
                &mut session,
                &mut receiver,
                seq.into(),
                at + Duration::from_millis(20),
                at + Duration::from_millis(40),
            );
        }
        let observed = read(&session, new_route_at + Duration::from_millis(840)).unwrap();
        assert_eq!(
            Some(observed.budget.route_epoch),
            session.egress_route_epoch()
        );
    }

    #[test]
    fn passive_budget_discriminates_same_clock_old_route_mixed_feedback() {
        let start = Instant::now();
        let mut observed = Vec::new();
        for mixed in [false, true] {
            let config = RtcConfig::default().enable_bwe(Some(Bitrate::mbps(1)));
            let mut session = keyed_session_with_config(&config);
            let mid = Mid::from("v0");
            let media = Media::from_direct_api(
                mid,
                0,
                crate::media::MediaKind::Video,
                session.exts.cloned_with_type(false),
            );
            let pt = Session::probe_pt(&media, &session.codec_config, None).unwrap();
            let codec = main_payload_params(&session.codec_config, pt)
                .unwrap()
                .spec();
            session.add_media(media);
            session.start_egress_observation(start);
            let mut receiver = TwccRecvRegister::new(16);
            let send = |session: &mut Session, at| -> TwccSeq {
                let seq = session.twcc.into();
                session.twcc += 1;
                session
                    .egress_budget
                    .record_primary_send(mid, pt, codec, seq);
                session.twcc_tx_register.register_seq(
                    TwccPacketId::new(seq).with_primary_video(mid, pt),
                    at,
                    1_200,
                );
                seq
            };
            for index in 0..5 {
                let sent = start + Duration::from_millis(index * 100);
                let seq = send(&mut session, sent);
                receiver.update_seq(seq, sent + Duration::from_millis(20));
                test_rtcp(
                    &mut session,
                    sent + Duration::from_millis(40),
                    &[&receiver.build_report(80).unwrap()],
                    true,
                );
            }

            // Either arm finishes the 500 ms initial throughput window.
            // The earlier sequence in the mixed report is the only difference.
            let cut = start + Duration::from_millis(500);
            let retired = send(&mut session, cut);
            session.start_egress_observation(cut);
            // Simulate the controller's route cutoff independently of rebooting its
            // warmed estimator. The guard must see a mixed old record before filtering.
            session.route_first_twcc = session.egress_first_twcc;
            let current = send(&mut session, cut);
            receiver.update_seq(retired, cut + Duration::from_millis(20));
            if !mixed {
                // Drop the old feedback instead of creating a missing
                // sequence in the new nomination's report.
                let withheld = receiver.build_report(80).unwrap();
                assert_eq!((withheld.base_seq, withheld.status_count), (*retired as u16, 1));
            }
            receiver.update_seq(current, cut + Duration::from_millis(21));
            let feedback = cut + Duration::from_millis(140);
            let report = receiver.build_report(80).unwrap();
            test_rtcp(&mut session, feedback, &[&report], true);

            assert!(
                (&session.twcc_tx_register).into_iter().any(|record| {
                    record.seq() == current && record.remote_recv_time().is_some()
                })
            );
            observed.push((
                session.egress_measurement.map(|(at, _)| at),
                session
                    .current_video_egress_evidence(feedback, cut, mid, Some(pt))
                    .is_some(),
            ));
        }
        assert_eq!(
            observed,
            vec![
                (Some(start + Duration::from_millis(640)), true),
                (None, false)
            ]
        );
    }

    #[test]
    fn passive_budget_retires_pt_and_compatible_format_through_sdp_without_rtp() {
        use crate::format::Codec;
        use crate::sdp::{FormatParam, MediaAttribute, Msid, SdpOffer};

        let start = Instant::now();
        let crypto = Arc::new(crate::crypto::test_default_provider().clone());
        let mut local = RtcConfig::default()
            .set_crypto_provider(crypto.clone())
            .build(start);
        let mut remote = RtcConfig::default()
            .set_crypto_provider(crypto)
            .build(start);
        let mut change = remote.sdp_api();
        let mid = change.add_media(
            crate::media::MediaKind::Video,
            Direction::RecvOnly,
            None,
            None,
            None,
        );
        let (offer, pending) = change.apply().unwrap();
        let original = Sdp::parse(&offer.to_sdp_string()).unwrap();
        let answer = local.sdp_api().accept_offer(offer).unwrap();
        remote.sdp_api().accept_answer(pending, answer).unwrap();

        let original_video = original
            .media_lines
            .iter()
            .find(|line| line.mid() == mid)
            .unwrap();
        let available = original_video.rtp_params();
        let session = &local.session;
        let media = session.media_by_mid(mid).unwrap();
        let offered = available.iter().filter(|params| {
            Session::probe_pt(media, &session.codec_config, Some(params.pt())).is_some()
        });
        let a = offered
            .clone()
            .find(|params| params.spec().codec == Codec::H264)
            .unwrap()
            .pt();
        let b = offered
            .clone()
            .find(|params| params.pt() != a)
            .unwrap()
            .pt();

        let report_at = start + Duration::from_millis(200);
        let publish_a = |rtc: &mut crate::Rtc, seq, sent_at, measured_at| {
            let session = &mut rtc.session;
            let codec = main_payload_params(&session.codec_config, a)
                .unwrap()
                .spec();
            session
                .egress_budget
                .record_primary_send(mid, a, codec, seq);
            session.egress_budget.observe(
                Some(PrimaryAck {
                    mid,
                    pt: a,
                    seq,
                    sent_at,
                }),
                measured_at,
                Some(EgressDecision {
                    raw_bps: 1_000_000,
                    loss: 0.0,
                    evidence: crate::EgressEstimateEvidence::ObservedThroughput,
                }),
            );
        };
        local.session.start_egress_observation(start);
        publish_a(&mut local, 1u64.into(), start, report_at);
        let read = |rtc: &crate::Rtc, pt| {
            rtc.session
                .current_video_egress_evidence(report_at, start, mid, pt)
        };
        assert!(read(&local, Some(a)).is_some());
        assert!(read(&local, Some(b)).is_none());

        let mut harmless = original.clone();
        harmless.media_lines[0]
            .attrs
            .retain(|a| !matches!(a, MediaAttribute::Msid(_)));
        harmless.media_lines[0]
            .attrs
            .push(MediaAttribute::Msid(Msid {
                stream_id: "other-stream".into(),
                track_id: "other-track".into(),
            }));
        local
            .sdp_api()
            .accept_offer(SdpOffer::from(harmless))
            .unwrap();
        assert!(read(&local, Some(a)).is_some());

        let mut b_only = original.clone();
        let line = b_only
            .media_lines
            .iter_mut()
            .find(|line| line.mid() == mid)
            .unwrap();
        line.pts.retain(|pt| *pt == b);
        line.attrs.retain(|attr| match attr {
            MediaAttribute::RtpMap { pt, .. }
            | MediaAttribute::RtcpFb { pt, .. }
            | MediaAttribute::Fmtp { pt, .. } => *pt == b,
            _ => true,
        });
        local
            .sdp_api()
            .accept_offer(SdpOffer::from(b_only))
            .unwrap();
        assert!(read(&local, None).is_none());
        assert!(!local.session.egress_budget.permits_primary_pt(mid, a));
        assert!(local.session.egress_budget.permits_primary_pt(mid, b));

        // No B was sent. Returning to A must not revive its earlier witness.
        local
            .sdp_api()
            .accept_offer(SdpOffer::from(original.clone()))
            .unwrap();
        assert!(read(&local, Some(a)).is_none());
        assert!(read(&local, Some(b)).is_none());
        publish_a(&mut local, 2u64.into(), report_at, report_at);
        assert!(read(&local, Some(a)).is_some());
        assert!(read(&local, Some(b)).is_none());

        let old_spec = available
            .iter()
            .find(|params| params.pt() == a)
            .unwrap()
            .spec();
        let mut remap = original.clone();
        let line = remap
            .media_lines
            .iter_mut()
            .find(|line| line.mid() == mid)
            .unwrap();
        let old_level = line
            .attrs
            .iter_mut()
            .find_map(|attr| match attr {
                MediaAttribute::Fmtp { pt, values } if *pt == a => {
                    values.iter_mut().find_map(|value| match value {
                        FormatParam::ProfileLevelId(level) => Some(level),
                        _ => None,
                    })
                }
                _ => None,
            })
            .unwrap();
        // Same profile and packetization, compatible level change on the same PT.
        assert_eq!(*old_level & 0xff, 0x1f);
        *old_level = (*old_level & !0xff) | 0x1e;
        let remapped = line
            .rtp_params()
            .into_iter()
            .find(|params| params.pt() == a)
            .unwrap();
        assert_ne!(remapped.spec(), old_spec);
        assert!(
            main_payload_params(&local.session.codec_config, a)
                .unwrap()
                .match_score(&remapped)
                .is_some()
        );
        local.sdp_api().accept_offer(SdpOffer::from(remap)).unwrap();
        assert!(local.session.egress_budget.permits_primary_pt(mid, a));
        assert!(read(&local, Some(a)).is_none());
        local
            .sdp_api()
            .accept_offer(SdpOffer::from(original))
            .unwrap();
        assert!(read(&local, Some(a)).is_none());
        publish_a(&mut local, 3u64.into(), report_at, report_at);
        assert!(read(&local, Some(a)).is_some());
    }

    fn session_with_stored_ordinary_headroom(
        start: Instant,
        proof_at: Instant,
        config: &RtcConfig,
    ) -> (Session, Mid, Pt, Pt, QualifiedVideoEgressBudget) {
        let mut session = keyed_session_with_config(config);
        let mid = Mid::from("v0");
        let media = Media::from_direct_api(
            mid,
            0,
            crate::media::MediaKind::Video,
            session.exts.cloned_with_type(false),
        );
        let mut payloads = session.codec_config.params().iter().filter(|param| {
            Session::probe_pt(&media, &session.codec_config, Some(param.pt())).is_some()
        });
        let selected = payloads.next().unwrap();
        let pt = selected.pt();
        let codec = selected.spec();
        let retired_pt = payloads.find(|param| param.pt() != pt).unwrap().pt();
        session.add_media(media);
        session.mark_new_egress_route(start);

        // Start with active typed headroom and no in-flight legacy recovery.
        let seq = session.twcc.into();
        session.twcc += 1;
        session.egress_budget.record_primary_send(mid, pt, codec, seq);
        let witness = PrimaryAck {
            mid,
            pt,
            seq,
            sent_at: proof_at - Duration::from_millis(10),
        };
        session.egress_budget.remember_independent_primary(witness, proof_at, true);
        session.egress_budget.observe(
            Some(witness),
            proof_at,
            Some(EgressDecision {
                raw_bps: 1_400_000,
                loss: 0.0,
                evidence: crate::EgressEstimateEvidence::ProbeHeadroom,
            }),
        );
        let stored = session
            .current_video_egress_evidence(proof_at, start, mid, Some(pt))
            .unwrap();
        assert_eq!(stored.evidence, crate::EgressEstimateEvidence::ProbeHeadroom);
        assert!(session.video_recovery_probe.is_none());
        (session, mid, pt, retired_pt, stored)
    }

    #[test]
    fn first_nominated_loss_survives_generic_ack_dedup() {
        let start = Instant::now();
        let proof_at = start + Duration::from_millis(150);
        let seed = Bitrate::mbps(1);
        let config = RtcConfig::default()
            .enable_bwe(Some(seed))
            .set_bounded_bwe_probing(true);

        for earlier_ack_on_nominated_route in [false, true] {
            let (mut session, mid, pt, _, stored) =
                session_with_stored_ordinary_headroom(start, proof_at, &config);
            let first = session.twcc;
            for index in 0..3 {
                let sent = start + Duration::from_millis(160 + 4 * index);
                let seq = TwccPacketId::new(first + index).with_primary_video(mid, pt);
                session.twcc_tx_register.register_seq(seq, sent, 1_200);
            }
            session.twcc += 3;

            let mut receiver = TwccRecvRegister::new(8);
            receiver.update_seq((first + 1).into(), start + Duration::from_millis(180));
            let earlier_ack = receiver.build_report(80).unwrap();
            test_rtcp(
                &mut session,
                start + Duration::from_millis(200),
                &[&earlier_ack],
                earlier_ack_on_nominated_route,
            );

            let mut receiver = TwccRecvRegister::new(8);
            receiver.update_seq(first.into(), start + Duration::from_millis(180));
            receiver.update_seq((first + 2).into(), start + Duration::from_millis(188));
            let missing = receiver.build_report(80).unwrap();
            assert_eq!(missing.status_count, 3);
            let feedback_at = start + Duration::from_millis(220);
            test_rtcp(&mut session, feedback_at, &[&missing], true);

            assert_eq!(
                session.twcc_tx_register.loss(Duration::from_secs(2), feedback_at),
                Some(0.0),
                "the generic ACK is still irreversible",
            );
            let route_loss = if earlier_ack_on_nominated_route { 0.0 } else { 1.0 / 3.0 };
            assert_eq!(
                Session::recent_route_egress_loss(
                    &session.twcc_tx_register,
                    session.egress_first_twcc,
                    feedback_at,
                ),
                Some(route_loss),
            );
            assert_eq!(
                session.current_video_egress_evidence(feedback_at, start, mid, Some(pt)),
                earlier_ack_on_nominated_route.then_some(stored),
                "earlier ACK nominated={earlier_ack_on_nominated_route}",
            );

            if earlier_ack_on_nominated_route {
                let repeated_at = feedback_at + Duration::from_millis(10);
                test_rtcp(&mut session, repeated_at, &[&missing], true);
                assert_eq!(
                    session.current_video_egress_evidence(repeated_at, start, mid, Some(pt)),
                    Some(stored),
                );
            }
        }
    }

    #[test]
    fn fresh_scoped_twcc_loss_revokes_stored_ordinary_headroom_without_cut() {
        let start = Instant::now();
        let feedback_at = start + Duration::from_secs(3);
        let proof_at = feedback_at - Duration::from_millis(80);
        let seed = Bitrate::mbps(1);
        let config = RtcConfig::default()
            .enable_bwe(Some(seed))
            .set_bounded_bwe_probing(true);

        for (name, nominated, retired, stale, replay, revokes) in [
            ("fresh loss", true, false, false, false, true),
            ("off-route loss", false, false, false, false, false),
            ("retired PT loss", true, true, false, false, false),
            ("stale loss", true, false, true, false, false),
            ("replayed off-route loss", true, false, false, true, false),
        ] {
            let (mut session, mid, pt, retired_pt, stored) =
                session_with_stored_ordinary_headroom(start, proof_at, &config);

            let packet_pt = if retired { retired_pt } else { pt };
            let first_send = if stale {
                start + Duration::from_millis(10)
            } else {
                feedback_at - Duration::from_millis(550)
            };
            let mut receiver = TwccRecvRegister::new(32);
            // A short ACK/loss/ACK report inside the initial 500 ms
            // acknowledged-rate window cannot supply a binding cut.
            for index in 0..3 {
                let seq = session.twcc;
                session.twcc += 1;
                let sent = first_send + Duration::from_millis(6 * index);
                session.twcc_tx_register.register_seq(
                    TwccPacketId::new(seq).with_primary_video(mid, packet_pt),
                    sent,
                    1_200,
                );
                if index != 1 {
                    receiver.update_seq(
                        seq.into(),
                        first_send + Duration::from_millis(20 + 20 * index),
                    );
                }
            }
            let report = receiver.build_report(100).unwrap();
            assert_eq!(report.status_count, 3);
            if replay {
                let mut bytes = [0; 200];
                let size = report.write_to(&mut bytes);
                let protected = session.srtp_tx.as_mut().unwrap().protect_rtcp(&bytes[..size]);
                session.handle_rtcp(feedback_at - Duration::from_millis(5), &protected, false, None,
                    &mut Readiness::idle().wake()).unwrap();
                session.handle_rtcp(feedback_at, &protected, true, None, &mut Readiness::idle().wake()).unwrap();
            } else {
                test_rtcp(&mut session, feedback_at, &[&report], nominated);
            }

            let bwe = session.bwe.as_ref().unwrap();
            assert!(!bwe.is_overusing(), "{name}");
            assert_eq!(bwe.last_estimate(), Some(seed), "{name}");
            assert!(session.egress_measurement.is_none(), "{name}");
            assert_eq!(
                session.current_video_egress_evidence(feedback_at, start, mid, Some(pt)),
                (!revokes).then_some(stored),
                "{name}",
            );
            assert_eq!(session.egress_loss_reported_at, revokes.then_some(feedback_at), "{name}");
            if replay {
                let new_index_at = feedback_at + Duration::from_millis(1);
                test_rtcp(&mut session, new_index_at, &[&report], true);
                assert_eq!(session.egress_loss_reported_at, Some(new_index_at));
            }
            session.start_egress_observation(feedback_at + Duration::from_millis(1));
            assert_eq!(session.egress_loss_reported_at, None, "{name}");
        }
    }

    #[test]
    fn reoffer_does_not_authorize_globally_configured_b_outside_the_effective_answer() {
        use crate::format::Codec;
        use crate::rtp::RtpWrite;
        use crate::sdp::SdpOffer;

        let start = Instant::now();
        let seed = Bitrate::mbps(1);
        let a = Pt::from(114);
        let mut config = RtcConfig::default()
            .clear_codecs()
            .enable_bwe(Some(seed))
            .set_rtp_mode(true);
        config.codec_config().add_h264(a, None, true, 0x640028);
        config.codec_config().enable_vp8(true);
        let b = config
            .codec_config()
            .params()
            .iter()
            .find(|p| p.spec().codec == Codec::Vp8)
            .unwrap()
            .pt();
        assert_ne!(a, b);
        let crypto = crate::crypto::test_default_provider();
        let profile = SrtpProfile::AEAD_AES_128_GCM;

        for initially_negotiated_b in [false, true] {
            let mut local = config.clone().build(start);
            let mut remote = config.clone().build(start);
            let mut change = remote.sdp_api();
            let mid = change.add_media(
                crate::media::MediaKind::Video,
                Direction::RecvOnly,
                None,
                None,
                None,
            );
            let (mut offer, pending) = change.apply().unwrap();
            let reoffer = SdpOffer::from_sdp_string(&offer.to_sdp_string()).unwrap();
            if !initially_negotiated_b {
                offer.retain_media_payload_types(mid, &[a]).unwrap();
            }
            let first_answer = local.sdp_api().accept_offer(offer).unwrap();
            remote
                .sdp_api()
                .accept_answer(pending, first_answer)
                .unwrap();
            let second_answer = local.sdp_api().accept_offer(reoffer).unwrap();
            let answered = second_answer
                .media_lines
                .iter()
                .find(|line| line.mid() == mid)
                .unwrap();
            assert!(answered.pts.contains(&a));
            assert_eq!(answered.pts.contains(&b), initially_negotiated_b);
            assert!(main_payload_params(&local.session.codec_config, b).is_some());

            let session = &mut local.session;
            session.set_keying_material(
                KeyingMaterial::new(&vec![0; profile.keying_material_len()]),
                crypto,
                profile,
                true,
            );
            session.mark_new_egress_route(start);
            let media = session.media_by_mid(mid).unwrap();
            assert_eq!(
                Session::probe_pt(media, &session.codec_config, Some(b)),
                initially_negotiated_b.then_some(b)
            );
            let mut receiver = TwccRecvRegister::new(16);
            for index in 0..8u64 {
                let sent = start + Duration::from_millis(index * 100);
                let seq = session.twcc;
                let media = &session.medias[0];
                let codecs = &session.codec_config;
                let stream = session
                    .streams
                    .stream_tx_by_midrid(MidRid(mid, None))
                    .unwrap();
                stream.write_rtp(RtpWrite::new(
                    b,
                    (index + 1).into(),
                    (index * 3_000) as u32,
                    sent,
                    vec![1; 800],
                ));
                stream.handle_timeout(sent, || (media, codecs));
                session.update_queue_state(sent, None);
                session
                    .poll_packet(sent)
                    .expect("globally configured B serializes");
                assert_eq!(
                    (&session.twcc_tx_register)
                        .into_iter()
                        .last()
                        .unwrap()
                        .primary_video(),
                    Some((mid, b)),
                );
                receiver.update_seq(seq.into(), sent + Duration::from_millis(20));
                recovery_rtcp(
                    session,
                    sent + Duration::from_millis(40),
                    &[&receiver.build_report(80).unwrap()],
                );
            }
            let now = start + Duration::from_millis(740);
            assert_eq!(
                session
                    .current_video_egress_evidence(now, start, mid, Some(b))
                    .is_some(),
                initially_negotiated_b,
            );
            assert_eq!(
                session.supports_video_recovery(mid, b),
                initially_negotiated_b
            );
            assert_eq!(
                session.can_request_video_recovery_probe(mid, b, seed, start, now),
                initially_negotiated_b,
            );
        }
    }

    #[test]
    fn active_ordinary_probe_headroom_requires_current_nomination_and_independent_payload() {
        check_ordinary_probe_headroom(false);
    }

    #[test]
    fn stable_ordinary_probe_headroom_requires_a_complete_current_nomination() {
        check_ordinary_probe_headroom(true);
    }

    fn check_ordinary_probe_headroom(revalidation: bool) {
        use crate::bwe_::{ProbeClusterConfig, ProbeKind};
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Feedback {
            InOrder,
            StaleMember,
            StalePrimary,
        }

        let start = Instant::now();
        let seed = Bitrate::kbps(if revalidation { 2170 } else { 1000 });
        let ordinary = [
            (false, true, true, None, Feedback::InOrder),
            (true, true, true, None, Feedback::InOrder),
            (false, false, true, None, Feedback::InOrder),
            (false, true, false, None, Feedback::InOrder),
            (false, true, true, Some(false), Feedback::InOrder),
            (false, true, true, Some(true), Feedback::InOrder),
        ];
        let stale = [
            (false, true, true, None, Feedback::StaleMember),
            (false, true, true, None, Feedback::StalePrimary),
        ];
        for (retired_cluster, nominated_partial, independent_ack, loss_first, feedback_order) in
            ordinary.into_iter().chain(stale.into_iter().filter(|_| revalidation))
        {
            let config = RtcConfig::default()
                .enable_bwe(Some(seed))
                .set_bounded_bwe_probing(true);
            let mut session = keyed_session_with_config(&config);
            if revalidation {
                session.enable_bounded_probe_revalidation();
            }
            let mid = Mid::from("v0");
            let media = Media::from_direct_api(
                mid,
                0,
                crate::media::MediaKind::Video,
                session.exts.cloned_with_type(false),
            );
            let old = Session::probe_pt(&media, &session.codec_config, None).unwrap();
            let pt = session
                .codec_config
                .params()
                .iter()
                .find(|param| {
                    param.pt() != old
                        && Session::probe_pt(&media, &session.codec_config, Some(param.pt()))
                            .is_some()
                })
                .unwrap()
                .pt();
            session.add_media(media);
            session.mark_new_egress_route(start);
            let mut receiver = TwccRecvRegister::new(16);
            let new_primary = |session: &mut Session, pt, cluster, sent| {
                let seq = session.twcc;
                session.twcc += 1;
                let codec = main_payload_params(&session.codec_config, pt)
                    .unwrap()
                    .spec();
                session
                    .egress_budget
                    .record_primary_send(mid, pt, codec, seq.into());
                let id = match cluster {
                    Some(cluster) => TwccPacketId::with_cluster(seq, cluster),
                    None => TwccPacketId::new(seq),
                };
                session
                    .twcc_tx_register
                    .register_seq(id.with_primary_video(mid, pt), sent, 1_200);
                seq
            };
            let initial = new_primary(&mut session, old, None, start);
            receiver.update_seq(initial.into(), start + Duration::from_millis(20));
            let opening = receiver.build_report(80).unwrap();
            test_rtcp(&mut session, start + Duration::from_millis(30), &[&opening], true);

            let cluster = TwccClusterId::from(10);
            let probe_at = start + Duration::from_millis(40);
            let target = Bitrate::kbps(if revalidation { 2400 } else { 2000 });
            let probe = ProbeClusterConfig::new(cluster, target, ProbeKind::Initial)
                .with_min_packet_count(if revalidation { 5 } else { 7 });
            assert!(session.bwe.as_mut().unwrap().start_probe(probe, probe_at));
            let epoch = session.egress_route_epoch();
            Session::stamp_egress_probe(&mut session.egress_probe_epochs, epoch, cluster);
            if retired_cluster {
                // Re-nomination on the same tuple leaves the normal estimator
                // intact but invalidates the old cluster's authority to publish.
                session.start_egress_observation(probe_at);
            }
            if independent_ack {
                let seq = new_primary(&mut session, pt, None, probe_at);
                receiver.update_seq(seq.into(), probe_at + Duration::from_millis(10));
                let primary = receiver.build_report(80).unwrap();
                let at = probe_at + Duration::from_millis(20);
                let wire = protect_test_rtcp(&mut session, &[&primary]);
                if feedback_order == Feedback::StalePrimary {
                    test_rtcp(&mut session, at - Duration::from_millis(1), &[&opening], true);
                }
                session.handle_rtcp(at, &wire, true, None, &mut Readiness::idle().wake()).unwrap();
            }

            for index in 0..4 {
                let seq = session.twcc;
                session.twcc += 1;
                let sent = probe_at + Duration::from_millis(30 + index * 4);
                session.twcc_tx_register.register_seq(
                    TwccPacketId::with_cluster(seq, cluster),
                    sent,
                    1_200,
                );
                receiver.update_seq(seq.into(), sent + Duration::from_millis(20));
            }
            let partial = receiver.build_report(80).unwrap();
            let sent = probe_at + Duration::from_millis(46);
            let last = new_primary(&mut session, pt, Some(cluster), sent);
            if revalidation {
                session.bwe.as_mut().unwrap().end_probe(sent, cluster, 5);
            }
            let partial_at = start + Duration::from_millis(130);
            test_rtcp(&mut session, partial_at, &[&partial], nominated_partial);
            if !nominated_partial {
                // New SRTCP envelope, same received TWCC packets. The estimator
                // keeps the original ACK times and the proof remains disqualified.
                test_rtcp(
                    &mut session,
                    partial_at + Duration::from_millis(1),
                    &[&partial],
                    true,
                );
                assert!(!session.probe_proof_is_current(cluster));
            }
            assert!(
                session
                    .bwe
                    .as_ref()
                    .unwrap()
                    .ordinary_feedback_cluster()
                    .is_none()
            );
            receiver.update_seq(last.into(), sent + Duration::from_millis(20));
            let feedback = start + Duration::from_millis(180);
            let terminal = receiver.build_report(80).unwrap();
            let terminal_wire;
            if let Some(loss_first) = loss_first {
                terminal_wire = None;
                for index in 0..3 {
                    let sent = start + Duration::from_millis(120 + 4 * index);
                    let seq = new_primary(&mut session, pt, None, sent);
                    if index != 1 {
                        receiver.update_seq(seq.into(), sent + Duration::from_millis(20));
                    }
                }
                let loss = receiver.build_report(80).unwrap();
                assert_eq!(loss.status_count, 3);
                let compound: [&dyn RtcpPacket; 2] = if loss_first {
                    [&loss, &terminal]
                } else {
                    [&terminal, &loss]
                };
                test_rtcp(&mut session, feedback, &compound, true);
            } else {
                let wire = protect_test_rtcp(&mut session, &[&terminal]);
                if feedback_order == Feedback::StaleMember {
                    test_rtcp(&mut session, feedback - Duration::from_millis(1), &[&partial], true);
                }
                session.handle_rtcp(feedback, &wire, true, None, &mut Readiness::idle().wake()).unwrap();
                terminal_wire = Some(wire);
            }
            let bwe = session.bwe.as_ref().unwrap();
            if loss_first.is_none() && (!revalidation || (nominated_partial && feedback_order != Feedback::StaleMember)) {
                assert_eq!(bwe.ordinary_feedback_cluster(), Some(cluster));
                if revalidation {
                    assert_eq!(bwe.last_estimate(), Some(seed));
                    assert_eq!(
                        bwe.revalidated_probe_bitrate(crate::EgressEstimateEvidence::ProbeHeadroom),
                        Some(Bitrate::kbps(2160))
                    );
                }
            }
            if !revalidation && loss_first != Some(true) {
                assert!(bwe.last_estimate().unwrap() > seed);
            }
            let proof = session.current_video_egress_evidence(feedback, start, mid, Some(pt));
            let headroom =
                proof.is_some_and(|p| p.evidence == crate::EgressEstimateEvidence::ProbeHeadroom);
            assert_eq!(
                headroom,
                !retired_cluster && nominated_partial && independent_ack && loss_first.is_none()
                    && feedback_order == Feedback::InOrder,
                "retired={retired_cluster}, nominated={nominated_partial}, independent={independent_ack}, loss_first={loss_first:?}, order={feedback_order:?}"
            );
            if revalidation && headroom {
                let measured_at = proof.unwrap().budget.measured_at;
                let replayed_at = feedback + Duration::from_millis(40);
                let _ = session.handle_rtcp(
                    replayed_at, &terminal_wire.unwrap(), true, None, &mut Readiness::idle().wake(),
                );
                let current = session.current_video_egress_evidence(replayed_at, start, mid, Some(pt));
                assert_eq!(current.unwrap().budget.measured_at, measured_at);
            }
            assert!(
                session
                    .current_video_egress_evidence(feedback, start, mid, Some(old))
                    .is_none()
            );
        }
    }

    #[test]
    fn queued_primary_for_retired_payload_cuts_old_typed_scope() {
        use crate::rtp::RtpWrite;
        let start = Instant::now();
        let mut session = keyed_session();
        let mid = Mid::from("video");
        let media = Media::from_direct_api(
            mid,
            0,
            crate::media::MediaKind::Video,
            session.exts.cloned_with_type(false),
        );
        let mut candidates = session.codec_config.params().iter().filter(|params| {
            Session::probe_pt(&media, &session.codec_config, Some(params.pt())).is_some()
        });
        let a = candidates.next().unwrap().pt();
        let b = candidates.find(|params| params.pt() != a).unwrap().pt();
        let a_codec = main_payload_params(&session.codec_config, a)
            .unwrap()
            .spec();
        let b_codec = main_payload_params(&session.codec_config, b)
            .unwrap()
            .spec();
        let ssrc = 4242.into();
        session.add_media(media);
        session
            .streams
            .declare_stream_tx(ssrc, None, MidRid(mid, None));
        session.start_egress_observation(start);
        session.egress_budget.update_negotiated_primary_codecs(
            HashMap::from([(mid, vec![(a, a_codec), (b, b_codec)])]),
            |_| true,
        );

        let publish = |session: &mut Session, pt, seq, sent_at, now| {
            session.egress_budget.observe(
                Some(PrimaryAck {
                    mid,
                    pt,
                    seq,
                    sent_at,
                }),
                now,
                Some(EgressDecision {
                    raw_bps: 1_000_000,
                    loss: 0.0,
                    evidence: crate::EgressEstimateEvidence::ObservedThroughput,
                }),
            );
        };
        let read = |session: &Session, now| {
            session.current_video_egress_evidence(now, start, mid, Some(a))
        };
        let narrowed = start + Duration::from_millis(201);
        let initial = 10u64.into();
        session
            .egress_budget
            .record_primary_send(mid, a, a_codec, initial);
        publish(
            &mut session,
            a,
            initial,
            start,
            start + Duration::from_millis(200),
        );
        assert!(read(&session, narrowed).is_some());
        session.twcc = 11;

        let queue = |session: &mut Session, pt, seq, now| {
            let media = &session.medias[0];
            let codecs = &session.codec_config;
            let stream = session.streams.stream_tx(&ssrc).unwrap();
            stream.write_rtp(RtpWrite::new(pt, seq, 90_000, now, vec![1; 800]));
            stream.handle_timeout(now, || (media, codecs));
        };
        queue(&mut session, b, 1u64.into(), narrowed);
        session
            .egress_budget
            .update_negotiated_primary_codecs(HashMap::from([(mid, vec![(a, a_codec)])]), |_| true);
        assert!(
            read(&session, narrowed).is_some(),
            "A survived SDP narrowing by itself"
        );
        session.update_queue_state(narrowed, None);
        session
            .poll_packet(narrowed)
            .expect("serialize previously queued B");
        assert_eq!(
            (&session.twcc_tx_register)
                .into_iter()
                .last()
                .unwrap()
                .primary_video(),
            Some((mid, b)),
        );
        assert!(
            read(&session, narrowed).is_none(),
            "retired B rate cannot leave A proof live"
        );

        let resumed = narrowed + Duration::from_millis(100);
        queue(&mut session, a, 2u64.into(), resumed);
        session.update_queue_state(resumed, None);
        session.poll_packet(resumed).expect("serialize resumed A");
        publish(
            &mut session,
            a,
            initial,
            start,
            resumed + Duration::from_millis(10),
        );
        assert!(read(&session, resumed + Duration::from_millis(10)).is_none());
        publish(
            &mut session,
            a,
            12u64.into(),
            resumed,
            resumed + Duration::from_millis(20),
        );
        assert!(read(&session, resumed + Duration::from_millis(20)).is_some());
    }

    #[test]
    fn no_twcc_nominal_rate_and_remb_are_kept_separate() {
        let start = Instant::now();
        let mut disabled = keyed_session();
        disabled.update_no_twcc_pacing(start, 100_000, true);
        assert!(matches!(disabled.pacer, PacerImpl::Null(_)));
        assert!(disabled.no_twcc_pacing.is_none());

        let config = RtcConfig::default()
            .enable_bwe(Some(Bitrate::kbps(950)))
            .set_bounded_bwe_probing(true);
        let mut session = keyed_session_with_config(&config);
        let mid = "vid".into();
        let ssrc = 42.into();
        let no_feedback_video = |mid, index| {
            Media::from_direct_api(mid, index, crate::media::MediaKind::Video, ExtensionMap::empty())
        };
        let mut legacy = keyed_session_with_config(
            &RtcConfig::default().enable_bwe(Some(Bitrate::kbps(950))),
        );
        legacy.add_media(no_feedback_video(mid, 0));
        assert!(!legacy.uses_no_twcc_video_pacing());

        session.configure_pacer();
        assert!(matches!(session.pacer, PacerImpl::Null(_)));
        session.add_media(no_feedback_video(mid, 0));
        session.streams.declare_stream_tx(ssrc, None, MidRid(mid, None));
        session.mark_new_egress_route(start);
        assert!(session.uses_no_twcc_video_pacing());
        session.update_no_twcc_pacing(start, 240_000, true);
        assert!(matches!(session.pacer, PacerImpl::LeakyBucket(_)));
        for index in 1..=4 {
            let at = start + Duration::from_millis(index * 100);
            session.update_no_twcc_pacing(at, 37_500, true);
            assert!(session.no_twcc_pacing.as_ref().unwrap().nominal.is_none());
        }
        let settled = start + Duration::from_millis(500);
        session.update_no_twcc_pacing(settled, 37_500, true);
        assert_eq!(
            session.no_twcc_pacing.as_ref().unwrap().nominal,
            Some(Bitrate::mbps(3))
        );
        assert_eq!(session.bwe.as_ref().unwrap().last_estimate(), Some(Bitrate::kbps(950)));

        let remb = crate::rtp_::Remb {
            sender_ssrc: 17.into(),
            ssrc: 0.into(),
            bitrate: 500_000.0,
            ssrcs: vec![*ssrc],
        };
        let feedback = settled + Duration::from_millis(10);
        test_rtcp(&mut session, feedback, &[&remb], false);
        assert!(session.no_twcc_pacing.as_ref().unwrap().remb.is_none());
        test_rtcp(&mut session, feedback + Duration::from_millis(1), &[&remb], true);
        assert_eq!(
            session.no_twcc_pacing.as_ref().unwrap().remb.map(|(_, rate, _)| rate),
            Some(Bitrate::kbps(500))
        );
        for invalid in [0.0, 80.0, MIN_FALLBACK_VIDEO_PACING_BPS as f32 - 1.0] {
            let invalid = crate::rtp_::Remb { bitrate: invalid, ..remb.clone() };
            test_rtcp(&mut session, feedback + Duration::from_millis(2), &[&invalid], true);
            assert_eq!(
                session.no_twcc_pacing.as_ref().unwrap().remb.map(|(_, rate, _)| rate),
                Some(Bitrate::kbps(500)),
                "an unusable report cannot replace the valid cap"
            );
        }
        let floor = crate::rtp_::Remb {
            bitrate: MIN_FALLBACK_VIDEO_PACING_BPS as f32,
            ..remb.clone()
        };
        test_rtcp(&mut session, feedback + Duration::from_millis(3), &[&floor], true);
        assert_eq!(
            session.no_twcc_pacing.as_ref().unwrap().remb.map(|(_, rate, _)| rate),
            Some(Bitrate::bps(MIN_FALLBACK_VIDEO_PACING_BPS))
        );

        let new_route = feedback + Duration::from_millis(20);
        session.mark_new_egress_route(new_route);
        assert!(session.no_twcc_pacing.as_ref().unwrap().remb.is_none());
        test_rtcp(&mut session, new_route + Duration::from_millis(1), &[&remb], false);
        let pacing = session.no_twcc_pacing.as_ref().unwrap();
        assert!(pacing.remb.is_none(), "a packet from the retired path must not restore its cap");
        assert_eq!(pacing.nominal, Some(Bitrate::mbps(3)), "encoder demand survives path changes");
        test_rtcp(&mut session, new_route + Duration::from_millis(2), &[&remb], true);
        assert!(session.no_twcc_pacing.as_ref().unwrap().remb.is_some());

        let other = "other".into();
        let changed_scope = new_route + Duration::from_millis(5);
        session.add_media(no_feedback_video(other, 1));
        session.update_no_twcc_pacing(changed_scope, 0, true);
        session.remove_media(other);
        session.update_no_twcc_pacing(changed_scope, 0, true);
        let pacing = session.no_twcc_pacing.as_ref().unwrap();
        assert!(pacing.remb.is_none(), "returning to a single sender cannot restore its old cap");
        assert!(pacing.nominal.is_none(), "a different outgoing MID set starts a fresh sample");
        test_rtcp(&mut session, changed_scope + Duration::from_millis(1), &[&remb], true);
        let pacing = session.no_twcc_pacing.as_ref().unwrap();
        assert_eq!(pacing.remb.map(|(_, rate, _)| rate), Some(Bitrate::kbps(500)));
        assert!(pacing.nominal.is_none(), "valid REMB cannot serve as offered demand");

        let restart_at = changed_scope + Duration::from_millis(2);
        session.clear_repair_route();
        session.clear_fallback_remb(restart_at);
        // Connected may re-open repair before Rtc consumes a fresh send nomination.
        session.mark_repair_route(restart_at + Duration::from_millis(1), false);
        test_rtcp(&mut session, restart_at + Duration::from_millis(1), &[&remb], false);
        assert!(session.no_twcc_pacing.as_ref().unwrap().remb.is_none());
        session.clear_repair_route();
        test_rtcp(&mut session, restart_at + Duration::from_millis(3), &[&remb], true);
        assert!(session.no_twcc_pacing.as_ref().unwrap().remb.is_some());
    }

    #[test]
    fn no_twcc_sparse_offer_keeps_progress_and_expires_with_backlog() {
        let config = RtcConfig::default()
            .enable_bwe(Some(Bitrate::kbps(950)))
            .set_bounded_bwe_probing(true);
        let mut session = keyed_session_with_config(&config);
        let mid = "vid".into();
        let ssrc = 42.into();
        let video = |mid| {
            Media::from_direct_api(mid, 0, crate::media::MediaKind::Video, ExtensionMap::empty())
        };
        let pt = session
            .codec_config
            .params()
            .iter()
            .find(|params| params.spec().codec == crate::format::Codec::Vp8)
            .unwrap()
            .pt();
        session.add_media(video(mid));
        session.streams.declare_stream_tx(ssrc, None, MidRid(mid, None));
        let start = Instant::now();
        session.update_no_twcc_pacing(start, 8, true);
        let sampled_at = start + Duration::from_secs(1);
        session.update_no_twcc_pacing(sampled_at, 8, true);
        assert_eq!(session.no_twcc_pacing.as_ref().unwrap().nominal, Some(Bitrate::bps(64)));

        let first = sampled_at + Duration::from_millis(10);
        let stream = session.streams.stream_tx(&ssrc).unwrap();
        for (seq, bytes) in [(1u64, 8), (2, 1_200), (3, 1_200)] {
            stream.write_rtp(crate::rtp::RtpWrite::new(pt, seq.into(), 0, first, vec![0; bytes]));
        }
        let mut readiness = Readiness::idle();
        session.handle_timeout(first, &mut readiness.wake()).unwrap();
        assert!(session.poll_packet(first).is_some());
        let next = first + Duration::from_millis(40);
        session.handle_timeout(next, &mut readiness.wake()).unwrap();
        assert!(session.poll_packet(next).is_some(), "tiny demand must not stall byte-rounded debt");

        let expired = sampled_at + Duration::from_millis(1_001);
        session.update_no_twcc_pacing(expired, 0, true);
        assert!(session.no_twcc_pacing.as_ref().unwrap().nominal.is_none());
        assert!(session.streams.stream_tx(&ssrc).unwrap().queue_state(expired).snapshot.byte_size > 0);

        for index in 0..=5 {
            session.update_no_twcc_pacing(expired + Duration::from_millis(index * 100), 37_500, true);
        }
        assert_eq!(session.no_twcc_pacing.as_ref().unwrap().nominal, Some(Bitrate::mbps(3)));
        let successor = "next".into();
        session.remove_media(mid);
        session.add_media(video(successor));
        session.update_no_twcc_pacing(expired + Duration::from_millis(501), 240_000, true);
        let pacing = session.no_twcc_pacing.as_ref().unwrap();
        assert_eq!(pacing.video_mids, [successor]);
        assert_eq!(pacing.nominal, None, "a successor must warm independently");
        assert_eq!(pacing.sampled_bytes, 0, "its first key sets only the observation clock");
    }

    #[test]
    fn legacy_recovery_requires_a_new_selected_send_after_bwe_reset() {
        let start = Instant::now();
        let seed = Bitrate::mbps(1);
        let config = RtcConfig::default().enable_bwe(Some(seed));
        let mut session = keyed_session_with_config(&config);
        let mid = "vid".into();
        let media = Media::from_direct_api(
            mid,
            0,
            crate::media::MediaKind::Video,
            session.exts.cloned_with_type(false),
        );
        let pt = Session::probe_pt(&media, &session.codec_config, None).unwrap();
        session.add_media(media);
        session.mark_new_egress_route(start);

        let mut receiver = TwccRecvRegister::new(8);
        let send_ack = |session: &mut Session, receiver: &mut TwccRecvRegister, at, video| {
            let seq = session.twcc;
            session.twcc += 1;
            let mut id = TwccPacketId::new(seq);
            if video {
                let codec = main_payload_params(&session.codec_config, pt)
                    .unwrap()
                    .spec();
                session
                    .egress_budget
                    .record_primary_send(mid, pt, codec, seq.into());
                id = id.with_primary_video(mid, pt);
            }
            session.twcc_tx_register.register_seq(id, at, 800);
            receiver.update_seq(seq.into(), at + Duration::from_millis(10));
            recovery_rtcp(
                session,
                at + Duration::from_millis(30),
                &[&receiver.build_report(80).unwrap()],
            );
        };

        let before_reset = start + Duration::from_millis(50);
        send_ack(&mut session, &mut receiver, start, true);
        assert!(session.can_request_video_recovery_probe(mid, pt, seed, start, before_reset));
        let route = session.egress_route_epoch();
        session.reset_bwe(seed);
        assert_eq!(session.egress_route_epoch(), route);

        let audio_send = start + Duration::from_millis(60);
        send_ack(&mut session, &mut receiver, audio_send, false);
        let after_audio = audio_send + Duration::from_millis(30);
        assert!(
            session
                .bwe
                .as_ref()
                .unwrap()
                .recovery_probe_target(seed, after_audio)
                .is_some()
        );
        assert!(
            session
                .twcc_tx_register
                .recent_primary_video_ack(
                    session.route_first_twcc.unwrap(),
                    start,
                    after_audio,
                    (mid, pt),
                )
                .is_some(),
            "the old selected ACK is still retained for ordinary TWCC"
        );
        assert!(!session.can_request_video_recovery_probe(mid, pt, seed, start, after_audio));

        let video_send = after_audio + Duration::from_millis(10);
        send_ack(&mut session, &mut receiver, video_send, true);
        assert!(session.can_request_video_recovery_probe(
            mid,
            pt,
            seed,
            start,
            video_send + Duration::from_millis(30),
        ));
    }

    #[test]
    fn legacy_recovery_admits_only_primary_from_a_scope_clean_report() {
        let start = Instant::now();
        let seed = Bitrate::mbps(1);
        for mixed in [false, true] {
            let config = RtcConfig::default().enable_bwe(Some(seed));
            let mut session = keyed_session_with_config(&config);
            let mid = Mid::from("vid");
            let media = Media::from_direct_api(
                mid,
                0,
                crate::media::MediaKind::Video,
                session.exts.cloned_with_type(false),
            );
            let pt = Session::probe_pt(&media, &session.codec_config, None).unwrap();
            let other = session
                .codec_config
                .params()
                .iter()
                .find(|params| {
                    params.pt() != pt
                        && Session::probe_pt(&media, &session.codec_config, Some(params.pt()))
                            .is_some()
                })
                .unwrap()
                .pt();
            let codec = main_payload_params(&session.codec_config, pt)
                .unwrap()
                .spec();
            session.add_media(media);
            session.mark_new_egress_route(start);
            let report = |session: &mut Session, sent, mixed| {
                let mut receiver = TwccRecvRegister::new(8);
                let first = session.twcc;
                session.twcc += 2;
                session
                    .egress_budget
                    .record_primary_send(mid, pt, codec, first.into());
                let selected = TwccPacketId::new(first).with_primary_video(mid, pt);
                let next = TwccPacketId::new(first + 1);
                // Model a late different-PT record without changing the current
                // send scope. The control keeps identical generic ACK input.
                let companion = if mixed {
                    next.with_primary_video(mid, other)
                } else {
                    next
                };
                let later = sent + Duration::from_millis(1);
                session.twcc_tx_register.register_seq(selected, sent, 800);
                session.twcc_tx_register.register_seq(companion, later, 800);
                receiver.update_seq(first.into(), sent + Duration::from_millis(10));
                receiver.update_seq((first + 1).into(), later + Duration::from_millis(10));
                let received = sent + Duration::from_millis(30);
                recovery_rtcp(session, received, &[&receiver.build_report(80).unwrap()]);
                assert!(
                    session
                        .twcc_tx_register
                        .recent_primary_video_ack(0u64.into(), sent, received, (mid, pt))
                        .is_some(),
                    "generic receipt must include the current selected ACK"
                );
                received
            };

            let admitted = report(&mut session, start, mixed);
            assert!(
                session
                    .bwe
                    .as_ref()
                    .unwrap()
                    .recovery_probe_target(seed, admitted)
                    .is_some()
            );
            assert_eq!(
                session.can_request_video_recovery_probe(mid, pt, seed, start, admitted),
                !mixed,
                "mixed={mixed}",
            );
            assert!(
                session
                    .recent_legacy_primary_ack(
                        (mid, pt),
                        start,
                        admitted - Duration::from_millis(1)
                    )
                    .is_none(),
                "proof must not be visible before the admitting receipt",
            );

            // Both arms arm with a clean witness. When it ages out, a raw
            // newer selected ACK cannot stage a train unless its report qualified.
            let armed = report(&mut session, start + Duration::from_millis(60), false);
            assert!(session.request_video_recovery_probe(mid, pt, seed, start, armed));
            let terminal = report(&mut session, start + Duration::from_millis(1_040), mixed);
            assert!(
                session
                    .bwe
                    .as_ref()
                    .unwrap()
                    .can_apply_recovery_rate(terminal)
            );
            session.stage_video_recovery(terminal, 1_200_000);
            assert_eq!(
                session.video_recovery_probe.unwrap().pending.is_some(),
                !mixed,
                "mixed={mixed}",
            );
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum RecoveryConfirmationCase {
        Clean,
        NearDeadline,
        Nack,
        Pli,
        Fir,
        ConfirmThenNack,
        CompoundAckThenNack,
        CompoundNackThenAck,
        Expired,
        NewRoute,
        LateTerminal,
        OffRoutePartial,
        DualClean,
        DualQueued,
        DualQueuedAfter,
        DualPastTail,
        DualQuietTemplate,
        DualSent,
        MissingPrimary,
        WrongPtAtAdmission,
        WrongPtAtTerminal,
        NewerUnrelatedPt,
    }

    #[test]
    fn bounded_saved_target_publishes_a_lower_independent_measurement_without_mutating_bwe() {
        use RecoveryConfirmationCase::*;
        for case in [Clean, Nack, Pli, CompoundAckThenNack, CompoundNackThenAck, Expired, NewRoute, OffRoutePartial] {
            recovery_confirmation_case(case, true);
        }
    }

    #[test]
    fn selected_verification_handles_two_negotiated_senders_and_cancels_competing_video() {
        use RecoveryConfirmationCase::*;
        for case in [DualClean, DualQueued, DualQueuedAfter, DualSent, DualPastTail, DualQuietTemplate] {
            recovery_confirmation_case(case, true);
        }
    }

    #[test]
    fn missing_primary_between_reports_revokes_pending_recovery() {
        recovery_confirmation_case(RecoveryConfirmationCase::MissingPrimary, true);
    }

    #[test]
    fn verification_size_rejects_impossible_40ms_train() {
        assert!(!Session::verification_train_fits(1122, Bitrate::bps(803323)));
        assert!(Session::verification_train_fits(1122, Bitrate::bps(1076000)));
    }

    #[test]
    fn legacy_recovery_requires_a_later_selected_primary_report() {
        for case in [
            RecoveryConfirmationCase::Clean,
            RecoveryConfirmationCase::NearDeadline,
            RecoveryConfirmationCase::Nack,
            RecoveryConfirmationCase::Pli,
            RecoveryConfirmationCase::Fir,
            RecoveryConfirmationCase::ConfirmThenNack,
            RecoveryConfirmationCase::CompoundAckThenNack,
            RecoveryConfirmationCase::CompoundNackThenAck,
            RecoveryConfirmationCase::Expired,
            RecoveryConfirmationCase::NewRoute,
            RecoveryConfirmationCase::OffRoutePartial,
            RecoveryConfirmationCase::LateTerminal,
        ] {
            recovery_confirmation_case(case, false);
        }
    }

    #[test]
    fn legacy_recovery_requires_selected_payload_type_at_admission_and_terminal() {
        use RecoveryConfirmationCase::*;
        for case in [WrongPtAtAdmission, WrongPtAtTerminal, NewerUnrelatedPt] {
            recovery_confirmation_case(case, false);
        }
    }

    fn recovery_confirmation_case(case: RecoveryConfirmationCase, bounded: bool) {
        use crate::media::MediaKind;
        use crate::rtp::RtpWrite;
        use crate::rtp_::{FirEntry, Nack as GenericNack, NackEntry};
        use RecoveryConfirmationCase::*;

        let start = Instant::now();
        let seed = if bounded { Bitrate::mbps(4) } else { Bitrate::kbps(640) };
        let config = RtcConfig::default().enable_bwe(Some(seed));
        let mut session = keyed_session_with_config(&config);
        if bounded {
            session.bwe.as_mut().unwrap().enable_bounded_probing();
            session.set_bwe_bitrate(Bitrate::ZERO, Bitrate::mbps(2));
        }
        let video = "vid".into();
        let audio = "aud".into();
        let video_ssrc = 4242.into();
        let video_rtx = 4243.into();
        let audio_ssrc = 4244.into();
        let exts = session.exts.cloned_with_type(false);
        let audio_exts = session.exts.cloned_with_type(true);
        session.add_media(Media::from_direct_api(
            video,
            0,
            MediaKind::Video,
            exts.clone(),
        ));
        session.add_media(Media::from_direct_api(
            audio,
            1,
            MediaKind::Audio,
            audio_exts,
        ));
        session
            .streams
            .declare_stream_tx(video_ssrc, Some(video_rtx), MidRid(video, None));
        session
            .streams
            .declare_stream_tx(audio_ssrc, None, MidRid(audio, None));
        let pt = session
            .codec_config
            .params()
            .iter()
            .find(|params| params.spec().codec == crate::format::Codec::Vp8)
            .unwrap()
            .pt();
        let other_pt = session
            .codec_config
            .params()
            .iter()
            .find(|params| {
                !params.spec().codec.is_audio() && params.pt() != pt && params.fb_transport_cc()
            })
            .unwrap()
            .pt();
        let dual = matches!(case, DualClean | DualQueued | DualQueuedAfter | DualSent | DualPastTail | DualQuietTemplate);
        let companion: Mid = "aux".into();
        let aux_ssrc: Ssrc = 7777.into();
        if dual {
            session.medias[0].set_remote_pts(vec![pt]);
            let mut m = Media::from_direct_api(companion, 2, MediaKind::Video, exts.clone());
            m.set_remote_pts(vec![other_pt]);
            session.add_media(m);
            session.streams.declare_stream_tx(aux_ssrc, Some(7778.into()), MidRid(companion,None));
            assert_eq!(session.sending_video_mids().count(), 2);
        }
        let queue_companion = |s: &mut Session, at| { s.streams.stream_tx(&aux_ssrc).unwrap().write_rtp(
            RtpWrite::new(other_pt, 1u64.into(), 9000, at, vec![1;800]).nackable(true)); };
        session.mark_new_egress_route(start);
        let camera_poll = |session: &Session, at| {
            let q = if dual { session.current_transport_video_egress_budget(at, start) }
                else { session.current_video_egress_evidence(at, start, video, Some(pt)) };
            q.filter(|sample| sample.evidence == crate::EgressEstimateEvidence::ProbeHeadroom)
        };
        let effective = |session: &Session| session.bwe.as_ref().unwrap().last_estimate().unwrap();
        let pending =
            |session: &Session| session.video_recovery_probe.and_then(|probe| probe.pending);
        let mut receiver = TwccRecvRegister::new(32);
        let report = |receiver: &mut TwccRecvRegister| receiver.build_report(100).unwrap();
        let new_primary = |session: &mut Session, receiver: &mut TwccRecvRegister, pt, sent| {
            let seq = session.twcc;
            session.twcc += 1;
            if bounded && pt != other_pt && session.verification_acked.is_none() {
                let selected = &session.medias[0];
                let stream = session.streams.stream_tx(&video_ssrc).unwrap();
                stream.write_rtp(RtpWrite::new(pt, 80u64.into(), 9_000, sent, vec![1; 1_020]).nackable(true));
                stream.handle_timeout(sent, || (selected, &session.codec_config));
                let mut expected_twcc = seq;
                let receipt = stream.poll_packet(sent, &exts, Some(&mut expected_twcc), session.codec_config.params(), &mut Vec::new()).unwrap();
                assert!(stream.bind_verification_original(receipt.seq_no, pt, seq.into(), dual.then_some(sent)));
                let rtx_ssrc = stream.rtx().unwrap();
                session.verification_sample = Some(VerificationOriginal {
                    epoch: session.egress_route_epoch().unwrap(), ssrc: video_ssrc, rtx_ssrc, seq: receipt.seq_no,
                    primary: PrimaryAck { seq: seq.into(), mid: video, pt, sent_at: sent },
                });
            }
            if pt != other_pt || case == WrongPtAtAdmission {
                let codec = main_payload_params(&session.codec_config, pt)
                    .unwrap()
                    .spec();
                session
                    .egress_budget
                    .record_primary_send(video, pt, codec, seq.into());
            }
            session.twcc_tx_register.register_seq(
                TwccPacketId::new(seq).with_primary_video(video, pt),
                sent,
                800,
            );
            receiver.update_seq(seq.into(), sent + Duration::from_millis(10));
        };

        // Deterministic test train: 240 bytes every 2ms, equivalent to 960 kb/s.
        let mut armed_at = start + Duration::from_millis(40);
        if case != WrongPtAtAdmission {
            new_primary(&mut session, &mut receiver, pt, start);
        }
        if matches!(case, WrongPtAtTerminal | NewerUnrelatedPt) {
            recovery_rtcp(
                &mut session,
                start + Duration::from_millis(18),
                &[&report(&mut receiver)],
            );
        }
        if matches!(
            case,
            WrongPtAtAdmission | WrongPtAtTerminal | NewerUnrelatedPt
        ) {
            new_primary(
                &mut session,
                &mut receiver,
                other_pt,
                start + Duration::from_millis(20),
            );
        }
        recovery_rtcp(&mut session, armed_at, &[&report(&mut receiver)]);
        let ceiling = Bitrate::mbps(2);
        if case == DualQuietTemplate {
            let late = start + Duration::from_secs(5);
            let template = session.verification_acked.unwrap();
            let stream = session.streams.stream_tx(&video_ssrc).unwrap();
            stream.write_rtp(RtpWrite::new(pt, 81u64.into(), 45_000, late, vec![2; 800]).nackable(true));
            stream.handle_timeout(late, || (&session.medias[0], &session.codec_config));
            let primary = stream.poll_packet(late, &exts, None, session.codec_config.params(), &mut Vec::new()).unwrap();
            assert_ne!(primary.seq_no, template.seq);
            assert!(stream.verification_body(template.seq, pt, template.primary.seq, None).is_none());
            assert!(!session.request_selected_bounded_video_verification(
                video, pt, Bitrate::kbps(700), ceiling, start, late + Duration::from_secs(1), late,
            ), "an acknowledged template cannot replace fresh ordinary feedback");
            new_primary(&mut session, &mut receiver, pt, late);
            armed_at = late + Duration::from_millis(40);
            recovery_rtcp(&mut session, armed_at, &[&report(&mut receiver)]);
            assert!(!session.request_selected_bounded_video_verification(
                video, pt, Bitrate::kbps(700), ceiling, late, armed_at + Duration::from_secs(1), armed_at,
            ), "an older owner's template cannot start a trial");
            assert!(session.video_recovery_retry_at.is_none());
        }
        let until = if bounded && case == Expired { armed_at + Duration::from_millis(250) } else { armed_at + Duration::from_secs(5) };
        if case == WrongPtAtAdmission {
            assert!(
                session.can_request_video_recovery_probe(video, other_pt, ceiling, start, armed_at)
            );
            assert!(!session.request_video_recovery_probe(video, pt, ceiling, start, armed_at));
            assert!(session.video_recovery_retry_at.is_none());
            return;
        }
        if bounded {
            assert!(!session.request_video_recovery_probe(video, pt, ceiling, start, armed_at));
            if dual {
                assert!(!session.request_bounded_video_verification(video, pt, Bitrate::kbps(700), ceiling, start, until, armed_at));
                if case == DualQueued { queue_companion(&mut session, armed_at); }
                if case == DualSent {
                    Session::record_primary_egress(&mut session.recent_primary_mids, companion, start);
                    Session::record_primary_egress(&mut session.recent_primary_mids, video, armed_at);
                }
                let scope = if case == DualPastTail {
                    let ttl = crate::bwe_::BOUNDED_PROBE_FEEDBACK_AGE;
                    let scope = start - ttl - Duration::from_millis(100);
                    let tail = armed_at - ttl + Duration::from_millis(5);
                    Session::record_primary_egress(&mut session.recent_primary_mids, companion, tail);
                    Session::record_primary_egress(&mut session.recent_primary_mids, video, start);
                    // Feedback has already arrived at this clock. The tail is still recent.
                    assert!(!session.request_selected_bounded_video_verification(
                        video, pt, Bitrate::kbps(700), ceiling, scope, until, armed_at));
                    armed_at += Duration::from_millis(10);
                    assert!(session.video_recovery_retry_at.is_none());
                    scope
                } else { start };
                let accepted = session.request_selected_bounded_video_verification(video, pt, Bitrate::kbps(700), ceiling, scope, until, armed_at);
                if case == DualQueued || case == DualSent {
                    assert!(!accepted && session.video_recovery_retry_at.is_none()); return;
                }
                assert!(accepted);
                if case == DualQuietTemplate {
                    let original = session.video_recovery_probe.unwrap().original.unwrap();
                    assert_eq!(original.primary.sent_at, start);
                    assert_eq!(session.video_recovery_probe.unwrap().witness.sent_at, start + Duration::from_secs(5));
                }
                if case == DualPastTail {
                    assert_eq!(session.video_recovery_probe.unwrap().not_before, armed_at - crate::bwe_::BOUNDED_PROBE_FEEDBACK_AGE);
                }
            } else { assert!(session.request_bounded_video_verification(video, pt, Bitrate::kbps(700), ceiling, start, until, armed_at)); }
        } else {
            assert!(session.request_video_recovery_probe(video, pt, ceiling, start, armed_at));
        }
        let cluster = session.video_recovery_probe.unwrap().cluster;
        const MEMBERS: u64 = 8;
        let receive_at = |index| armed_at + Duration::from_millis(20 + index * 2);
        for index in 0..MEMBERS {
            let seq = session.twcc;
            session.twcc += 1;
            let sent = armed_at + Duration::from_millis(index * 2);
            session.twcc_tx_register.register_seq(
                TwccPacketId::with_cluster(seq, cluster),
                sent,
                if bounded { 480 } else { 240 },
            );
            if index + 1 < MEMBERS {
                receiver.update_seq(seq.into(), receive_at(index));
            }
        }
        session.pacer.clear_probes();
        session.bwe.as_mut().unwrap().end_probe(
            armed_at + Duration::from_millis(16),
            cluster,
            MEMBERS as usize,
        );

        // An actual cacheable primary withholds TWCC so Generic NACK has a real target.
        let outstanding_at = armed_at + Duration::from_millis(25);
        let pid = 99u16;
        let mut rtp = Vec::new();
        let stream = session.streams.stream_tx(&video_ssrc).unwrap();
        let video_media = &session.medias[0];
        let codecs = &session.codec_config;
        stream.write_rtp(
            RtpWrite::new(
                pt,
                u64::from(pid).into(),
                90_000,
                outstanding_at,
                vec![1; 800],
            )
            .nackable(true),
        );
        stream.handle_timeout(outstanding_at, || (video_media, codecs));
        let outstanding_seq = session.twcc;
        let outstanding = stream
            .poll_packet(
                outstanding_at,
                &exts,
                Some(&mut session.twcc),
                codecs.params(),
                &mut rtp,
            )
            .unwrap();
        session.twcc_tx_register.register_seq(
            TwccPacketId::new(outstanding_seq).with_primary_video(video, pt),
            outstanding_at,
            outstanding.payload_size,
        );

        let partial_at = armed_at + Duration::from_millis(70);
        let partial = report(&mut receiver);
        test_rtcp(
            &mut session,
            partial_at,
            &[&partial],
            case != OffRoutePartial,
        );
        if case == OffRoutePartial {
            test_rtcp(
                &mut session,
                partial_at + Duration::from_millis(1),
                &[&partial],
                true,
            );
            assert!(!session.probe_proof_is_current(cluster));
        }
        assert!(camera_poll(&session, partial_at).is_none(), "{case:?}");
        let before = effective(&session);
        receiver.update_seq((outstanding_seq - 1).into(), receive_at(MEMBERS - 1));
        let measured_at = armed_at
            + Duration::from_millis(match case {
                NearDeadline => 950,
                WrongPtAtTerminal => 970,
                LateTerminal => 1_001,
                _ => 100,
            });
        recovery_rtcp(&mut session, measured_at, &[&report(&mut receiver)]);
        if case != MissingPrimary {
            // Withhold feedback for the cached primary, not the packet.
            // An actual gap must veto recovery on the next primary report.
            receiver.update_seq(outstanding_seq.into(), outstanding_at + Duration::from_millis(10));
            let withheld = report(&mut receiver);
            assert_eq!((withheld.base_seq, withheld.status_count), (outstanding_seq as u16, 1));
        }
        assert!(camera_poll(&session, measured_at).is_none(), "{case:?}");
        assert_eq!(effective(&session), before, "{case:?}");
        if case == OffRoutePartial {
            assert!(
                session
                    .bwe
                    .as_ref()
                    .unwrap()
                    .recovery_bitrate(crate::EgressEstimateEvidence::ProbeHeadroom)
                    .is_some(),
                "generic estimator must accept the completed train independently of its authority"
            );
            assert!(pending(&session).is_none());
            let later = measured_at + Duration::from_millis(20);
            new_primary(&mut session, &mut receiver, pt, later);
            recovery_rtcp(
                &mut session,
                later + Duration::from_millis(20),
                &[&report(&mut receiver)],
            );
            assert!(camera_poll(&session, later + Duration::from_millis(20)).is_none());
            assert!(pending(&session).is_none());
            return;
        }
        if case == WrongPtAtTerminal {
            // The settled terminal report is in time, but the selected ACK
            // has aged out while the newer other-PT ACK remains usable.
            let bwe = session.bwe.as_ref().unwrap();
            assert!(bwe.can_apply_recovery_rate(measured_at));
            assert!(
                bwe.recovery_bitrate(crate::EgressEstimateEvidence::ProbeHeadroom)
                    .is_some(),
                "the completed train must otherwise qualify"
            );
            assert!(
                session
                    .twcc_tx_register
                    .recent_primary_video_ack(
                        session.active_egress_first_twcc.unwrap(),
                        start,
                        measured_at,
                        (video, other_pt),
                    )
                    .is_some()
            );
            assert!(
                session
                    .recent_legacy_primary_ack((video, pt), start, measured_at)
                    .is_none()
            );
            assert!(pending(&session).is_none());
            return;
        }
        if case == LateTerminal {
            assert!(pending(&session).is_none());
            return;
        }
        assert_eq!(
            pending(&session).unwrap().measured_at,
            measured_at,
            "{case:?}"
        );
        if case == NewerUnrelatedPt {
            assert_eq!(
                pending(&session).unwrap().primary.sent_at,
                start,
                "terminal staging must retain the earlier selected ACK"
            );
        }
        if case == DualQueuedAfter {
            queue_companion(&mut session,measured_at);
            session.invalidate_changed_video_recovery_binding();
            assert!(session.video_recovery_probe.is_none());
            assert!(camera_poll(&session,measured_at).is_none()); return;
        }
        let expiry = if bounded { until.min(measured_at + EGRESS_EVIDENCE_MAX_AGE) } else { measured_at + EGRESS_EVIDENCE_MAX_AGE };
        assert_eq!(session.video_recovery_deadline(), Some(expiry));

        let nack = |ssrc| {
            let mut reports = ReportList::new();
            reports.push(NackEntry { pid, blp: 0 });
            GenericNack {
                sender_ssrc: 7642.into(),
                ssrc,
                reports,
            }
        };
        let selected_nack = nack(video_ssrc);
        let feedback_at = measured_at + Duration::from_millis(5);
        match case {
            Nack => recovery_rtcp(&mut session, feedback_at, &[&selected_nack]),
            Pli => recovery_rtcp(
                &mut session,
                feedback_at,
                &[&crate::rtp_::Pli {
                    sender_ssrc: 7642.into(),
                    ssrc: video_ssrc,
                }],
            ),
            Fir => {
                let mut reports = ReportList::new();
                reports.push(FirEntry {
                    ssrc: video_ssrc,
                    seq_no: 1,
                });
                recovery_rtcp(
                    &mut session,
                    feedback_at,
                    &[&crate::rtp_::Fir {
                        sender_ssrc: 7642.into(),
                        reports,
                    }],
                );
            }
            NewRoute => session.mark_new_egress_route(feedback_at),
            _ => {
                recovery_rtcp(&mut session, feedback_at, &[&nack(audio_ssrc)]);
                assert!(pending(&session).is_some(), "{case:?}");
            }
        }
        assert!(camera_poll(&session, feedback_at).is_none(), "{case:?}");
        assert_eq!(effective(&session), before, "{case:?}");

        if case == Nack {
            let repaired = session
                .streams
                .stream_tx(&video_ssrc)
                .unwrap()
                .poll_packet(
                    feedback_at,
                    &exts,
                    None,
                    session.codec_config.params(),
                    &mut rtp,
                )
                .expect("the selected NACK requested a cached repair");
            assert_eq!(repaired.header.ssrc, video_rtx);
            assert_eq!(&rtp[repaired.header.header_len..][..2], &pid.to_be_bytes());
        }
        if case == Clean {
            // A report for another PT on the same MID cannot confirm the train.
            new_primary(
                &mut session,
                &mut receiver,
                other_pt,
                measured_at + Duration::from_millis(10),
            );
            let other_at = measured_at + Duration::from_millis(40);
            recovery_rtcp(&mut session, other_at, &[&report(&mut receiver)]);
            assert!(pending(&session).is_some());
            assert!(camera_poll(&session, other_at).is_none());
            assert_eq!(effective(&session), before);
        }

        let confirmed_at = match case {
            NearDeadline => measured_at + Duration::from_millis(400),
            Expired => {
                session.expire_video_recovery_probe(expiry);
                assert!(pending(&session).is_none());
                expiry + Duration::from_millis(50)
            }
            _ => measured_at + Duration::from_millis(80),
        };
        let sent_at = if case == NearDeadline {
            measured_at + Duration::from_millis(20)
        } else {
            confirmed_at - Duration::from_millis(20)
        };
        new_primary(&mut session, &mut receiver, pt, sent_at);
        let selected = report(&mut receiver);
        match case {
            CompoundAckThenNack => {
                recovery_rtcp(&mut session, confirmed_at, &[&selected, &selected_nack])
            }
            CompoundNackThenAck => {
                recovery_rtcp(&mut session, confirmed_at, &[&selected_nack, &selected])
            }
            _ => recovery_rtcp(&mut session, confirmed_at, &[&selected]),
        }
        assert!(pending(&session).is_none(), "{case:?}");
        if case == MissingPrimary {
            assert_eq!(session.egress_loss_reported_at, Some(confirmed_at));
            assert!(camera_poll(&session, confirmed_at).is_none());
        }
        match case {
            Clean | NearDeadline | NewerUnrelatedPt | DualClean | DualPastTail | DualQuietTemplate => {
                let proof = camera_poll(&session, confirmed_at)
                    .expect("fresh selected primary confirms headroom");
                assert_eq!(proof.budget.measured_at, measured_at);
                if case == DualClean {
                    queue_companion(&mut session, confirmed_at);
                    assert!(!session.is_saved_verification(proof.budget.route_epoch,video,pt,measured_at));
                    assert!(camera_poll(&session,confirmed_at).is_none(), "queued companion hides the result even before the next RTC mutation");
                }

                if bounded {
                    assert!(u64::from(proof.budget.raw_rtp_payload_bps) < before.as_u64());
                    assert_eq!(effective(&session), before);
                } else { assert!(effective(&session)>before, "{case:?}"); }
                assert!(
                    camera_poll(&session, expiry).is_none(),
                    "confirmation must not renew proof age"
                );
            }
            ConfirmThenNack => {
                let confirmed_rate = effective(&session);
                assert!(confirmed_rate > before);
                let nack_at = confirmed_at + Duration::from_millis(1);
                recovery_rtcp(&mut session, nack_at, &[&selected_nack]);
                assert!(camera_poll(&session, nack_at).is_none());
                assert_eq!(effective(&session), confirmed_rate);
            }
            Expired | NewRoute => assert!(camera_poll(&session, confirmed_at).is_none(), "{case:?}"),
            _ => {
                assert!(camera_poll(&session, confirmed_at).is_none(), "{case:?}");
                assert_eq!(effective(&session), before, "{case:?}");
            }
        }
    }

    #[test]
    fn rtp_egress_metadata_keeps_the_extended_sequence_across_wire_wrap() {
        use crate::rtp::RtpWrite;

        let now = Instant::now();
        let mut session = keyed_session();
        let mid = Mid::from("vid");
        let ssrc = 42.into();
        let mut extensions = ExtensionMap::empty();
        extensions.set(3, Extension::TransportSequenceNumber);
        let media = Media::from_direct_api(mid, 0, crate::media::MediaKind::Video, extensions);
        let pt = Session::probe_pt(&media, &session.codec_config, None).unwrap();
        session.add_media(media);
        session.streams.declare_stream_tx(ssrc, None, MidRid(mid, None));
        session.twcc = u64::from(u16::MAX);
        session.start_egress_observation(now);
        let epoch = session.egress_route_epoch().unwrap();

        for index in 0..2u64 {
            let sent = now + Duration::from_millis(index * 20);
            let media = &session.medias[0];
            let codecs = &session.codec_config;
            let stream = session.streams.stream_tx(&ssrc).unwrap();
            stream.write_rtp(RtpWrite::new(
                pt,
                (index + 1).into(),
                (index * 1_800) as u32,
                sent,
                vec![1; 20],
            ));
            stream.handle_timeout(sent, || (media, codecs));
            session.update_queue_state(sent, None);
            let (packet, tag) = session.poll_packet(sent).unwrap();
            assert!(packet.len() > 20);
            let tag = tag.unwrap();
            assert_eq!(tag.route_epoch, epoch);
            assert_eq!(tag.kind, PacketKind::Video(mid));
            assert_eq!(tag.transport_sequence, Some(u64::from(u16::MAX) + index));
            let header = RtpHeader::parse(&packet, session.medias[0].remote_extmap()).unwrap();
            assert_eq!(header.ext_vals.transport_cc, Some(u16::MAX.wrapping_add(index as u16)));
            assert_eq!(tag.payload_bytes, 20);
            assert_eq!(tag.probe_cluster, None);
        }
        session.close_rtp();
        let (_, tag) = session.poll_datagram(now + Duration::from_millis(40)).unwrap();
        assert!(tag.is_none(), "RTCP must not be credited as RTP");
    }

    #[test]
    fn readiness_closed_session_timeout_preserves_pending_bye() {
        let now = Instant::now();
        let mut session = keyed_session();
        session
            .streams
            .declare_stream_tx(42.into(), None, MidRid("vid".into(), None));
        session.close_rtp();
        let before = session.poll_timeout();
        assert_eq!(before.1, Reason::Feedback);
        let mut readiness = Readiness::idle();
        session.handle_timeout(now, &mut readiness.wake()).unwrap();
        assert!(!readiness.wants_events());
        assert!(!readiness.wants_timeout());
        assert_eq!(session.poll_timeout(), before);
        assert!(
            session.poll_datagram(now).is_some(),
            "existing BYE must still drain"
        );
    }

    #[test]
    fn readiness_malformed_rtp_does_not_wake() {
        let mut session = keyed_session();
        let before = session.poll_timeout();
        let mut readiness = Readiness::idle();
        session.handle_rtp_receive(Instant::now(), &[0x80], &mut readiness.wake());
        assert!(!readiness.wants_events());
        assert!(!readiness.wants_timeout());
        assert_eq!(session.poll_timeout(), before);
        assert!(session.poll_event().is_none());
    }

    #[test]
    fn readiness_valid_rtp_header_keeps_wake_even_without_keys() {
        let mut session = Session::new(&RtcConfig::default());
        let mut readiness = Readiness::idle();
        // SSRC 0 creates a probe receive stream before the missing-key check.
        let packet = [0x80, 96, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        session.handle_rtp_receive(Instant::now(), &packet, &mut readiness.wake());
        assert!(session.streams.has_stream_rx(0.into()));
        assert!(readiness.wants_events());
        assert!(readiness.wants_timeout());
    }

    #[test]
    fn readiness_rejected_rtcp_does_not_wake() {
        for mut session in [Session::new(&RtcConfig::default()), keyed_session()] {
            let before = session.poll_timeout();
            let mut readiness = Readiness::idle();
            session.handle_rtcp_receive(Instant::now(), &[0; 32], true, None, &mut readiness.wake());
            assert!(!readiness.wants_events());
            assert!(!readiness.wants_timeout());
            assert_eq!(session.poll_timeout(), before);
            assert!(session.poll_event().is_none());
        }
    }

    #[test]
    fn readiness_rtcp_app_feedback_only_wakes_events() {
        for mixed in [false, true] {
            let now = Instant::now();
            let mut session = keyed_session();
            let before = session.poll_timeout();
            let feedback = crate::rtp_::AppSpecificFeedback {
                sender_ssrc: 1.into(),
                media_ssrc: 2.into(),
                payload: vec![1, 2, 3, 4].into(),
            };
            // Empty RR followed by application feedback, as sent by DirectApi.
            let mut buf = vec![0x80, 201, 0, 1, 0, 0, 0, 1];
            let mut packet = [0; 64];
            let len = feedback.write_to(&mut packet);
            buf.extend_from_slice(&packet[..len]);
            if mixed {
                let pli = Pli {
                    sender_ssrc: 1.into(),
                    ssrc: 2.into(),
                };
                let len = pli.write_to(&mut packet);
                buf.extend_from_slice(&packet[..len]);
            }
            // Equal key material lets the local transmit context act as the peer.
            let packet = session.srtp_tx.as_mut().unwrap().protect_rtcp(&buf);
            let mut readiness = Readiness::idle();
            session.handle_rtcp_receive(now, &packet, true, None, &mut readiness.wake());
            assert!(readiness.wants_events());
            assert_eq!(
                readiness.wants_timeout(),
                mixed,
                "other compound reports keep timer invalidation"
            );
            let Some(Event::AppSpecificFeedback(received)) = session.poll_event() else {
                panic!("feedback must remain observable immediately");
            };
            assert_eq!(received.payload, feedback.payload);
            assert_eq!(session.poll_timeout(), before);
        }
    }

    #[test]
    fn readiness_empty_rtcp_report_keeps_raw_packet_events() {
        let mut session = keyed_session();
        session.raw_packets = Some(VecDeque::new());
        let before = session.poll_timeout();
        let packet = session
            .srtp_tx
            .as_mut()
            .unwrap()
            .protect_rtcp(&[0x80, 201, 0, 1, 0, 0, 0, 1]);
        let mut readiness = Readiness::idle();
        session.handle_rtcp_receive(Instant::now(), &packet, true, None, &mut readiness.wake());
        assert!(readiness.wants_events());
        assert!(!readiness.wants_timeout());
        assert!(matches!(session.poll_event(), Some(Event::RawPacket(_))));
        assert_eq!(session.poll_timeout(), before);
    }

    #[test]
    fn session_mtu_matches_config() {
        let cfg = RtcConfig::default();
        let s = Session::new(&cfg);
        assert_eq!(s.mtu(), DATAGRAM_MTU_TARGET);

        let cfg = RtcConfig::default().set_mtu(900..=1280);
        let s = Session::new(&cfg);
        assert_eq!(s.mtu(), 900);
    }

    #[test]
    fn un_red_rejects_a_primary_payload_type_mismatch() {
        let expected_primary_pt = Pt::new_with_value(111);
        let data = RedEncoder::encode(0, &[1, 2, 3], &[]);
        let mut header = RtpHeader::default();

        assert!(
            un_red(&mut header, &data, expected_primary_pt).is_none(),
            "RED associated with Opus must not reinterpret a PCMU primary block as Opus"
        );
    }
}
