use std::collections::VecDeque;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use crate::config_mod::RtcpReportIntervals;
use crate::format::CodecConfig;
use crate::format::PayloadParams;
use crate::io::DATAGRAM_MAX_PACKET_SIZE;
use crate::io::MAX_RTP_OVERHEAD;
use crate::media::KeyframeRequestKind;
use crate::media::Media;
use crate::media::MediaKind;
use crate::pacer::QueuePriority;
use crate::pacer::QueueSnapshot;
use crate::pacer::QueueState;
use crate::packet::Vp8Patch;
use crate::rtp_::MidRid;
use crate::rtp_::{Bitrate, Descriptions, Extension, ExtensionMap, ExtensionValues, Frequency};
use crate::rtp_::{MAX_BLANK_PADDING_PAYLOAD_SIZE, Sdes, SdesType};
use crate::rtp_::{MediaTime, Mid, NackEntry, ReportList, Rtcp, RtpHeader};
use crate::rtp_::{Pt, Rid, RtcpFb, SenderInfo, SenderReport, Ssrc};
use crate::rtp_::{SRTP_BLOCK_SIZE, SeqNo};
use crate::session::PacketReceipt;
use crate::stats::StatsSnapshot;
use crate::util::value_history::ValueHistory;
use crate::util::{InstantExt, already_happened, not_happening};

use super::RtpPacket;
use super::rtx_cache::RtxCache;
use super::send_queue::SendQueue;
use super::send_stats::StreamTxStats;

/// The smallest size of padding for which we attempt to use a spurious resend. For padding
/// requests smaller than this we use blank packets instead.
const MIN_SPURIOUS_PADDING_SIZE: usize = 50;

// Separate the first two audio SRs by a little more than a receiver's
// nominal 1s synchronization polling interval.
const STARTUP_AUDIO_SR_INTERVAL: Duration = Duration::from_millis(1200);

pub const DEFAULT_RTX_CACHE_DURATION: Duration = Duration::from_secs(3);

pub const DEFAULT_RTX_RATIO_CAP: Option<f32> = Some(0.15f32);
const RTX_RATIO_INTERVAL: Duration = Duration::from_millis(50);

/// A recently sampled view of an outgoing stream's send queue.
///
/// str0m refreshes this information as part of its regular pacer and bandwidth-estimation
/// processing. Reading it does not cause a new value to be computed.
pub trait StreamTxQueueInfo {
    /// When this queue information was sampled.
    ///
    /// Compare this value between reads to determine whether str0m has computed a new sample.
    fn created_at(&self) -> Instant;

    /// Total number of bytes in the queue.
    fn byte_size(&self) -> usize;

    /// Total number of packets in the queue.
    fn packet_count(&self) -> usize;

    /// When the first packet still in the queue was enqueued.
    fn first_unsent(&self) -> Option<Instant>;
}

impl StreamTxQueueInfo for QueueSnapshot {
    fn created_at(&self) -> Instant {
        self.created_at
    }

    fn byte_size(&self) -> usize {
        self.byte_size
    }

    fn packet_count(&self) -> usize {
        self.packet_count as usize
    }

    fn first_unsent(&self) -> Option<Instant> {
        self.first_unsent
    }
}

/// Outgoing encoded stream.
///
/// A stream is a primary SSRC + optional RTX SSRC.
///
/// This is RTP level API. For frame level API see [`Rtc::writer`][crate::Rtc::writer].
#[derive(Debug)]
pub struct StreamTx {
    /// Unique identifier of the remote encoded stream.
    ssrc: Ssrc,

    /// Identifier of a resend (RTX) stream. If we are doing resends.
    rtx: Option<Ssrc>,

    /// The Media mid and rid this stream belongs to.
    midrid: MidRid,

    /// Set on first handle_timeout.
    kind: Option<MediaKind>,

    /// Set on first handle_timeout.
    cname: Option<String>,

    /// The last main payload clock rate that was sent.
    clock_rate: Option<Frequency>,

    /// If we are doing seq_no ourselves (frame mode or SSRC 0 probing).
    seq_no: SeqNo,

    /// If we are using RTX, this is the seq no counter.
    seq_no_rtx: SeqNo,

    /// The last seq_no that we sent, either by increasing seq_no ourselves (media API), or by
    /// direct RTP mode writing.
    last_sent_seq_no: SeqNo,
    /// Direct RTP writes can send older packets after newer ones.
    highest_primary_seq: Option<SeqNo>,
    partial_rtp_timestamp: Option<u32>,

    /// When we last sent something for this encoded stream, packet or RTCP.
    last_used: Instant,

    /// Last written media + wallclock time (legacy sender-report anchor).
    rtp_and_wallclock: Option<(u32, Instant)>,

    /// Exact clocked RTP time and media wallclock of the last successfully
    /// serialized regular packet in this SSRC epoch, for opt-in reports.
    serialized_sr_anchor: Option<(MediaTime, Instant)>,

    /// Queue of packets to send.
    ///
    /// The packets here do not have correct sequence numbers, header extension values etc.
    /// They must be updated when we are about to send.
    send_queue: SendQueue,

    /// The queue information sampled during the latest pacer update.
    queue_info: Option<QueueSnapshot>,

    /// Whether this sender is to be unpaced in BWE situations.
    ///
    /// Audio defaults to not being paced.
    unpaced: Option<bool>,

    /// Scheduled resends due to NACK.
    resends: VecDeque<Resend>,
    defer_repairs: bool,
    resend_retry_at: Option<Instant>,

    /// Requested padding, that has not been turned into packets yet.
    padding: usize,
    padding_blank_only: bool,

    /// Dummy packet for resends. Used between poll_packet and poll_packet_padding
    blank_packet: RtpPacket,

    /// Cache of sent packets to be able to answer to NACKs as well as
    /// sending spurious resends as padding.
    rtx_cache: RtxCache,

    /// Determines retransmitted bytes ratio value to clear queued resends.
    rtx_ratio_cap: Option<f32>,

    /// Last time we produced a SR.
    last_sender_report: Instant,

    /// Successfully serialized regular RTP packets in this SSRC epoch.
    regular_rtp_polls: u64,

    /// Valid startup audio SRs produced in this SSRC epoch (saturates at two).
    startup_audio_sr_count: u8,

    /// Regular RTP poll count at the last startup audio SR.
    startup_audio_sr_rtp_polls: u64,

    /// If we have a pending incoming keyframe request.
    pending_request_keyframe: Option<KeyframeRequestKind>,

    /// If we have a pending incoming remb request.
    pending_request_remb: Option<Bitrate>,

    /// Statistics of outgoing data.
    ///
    /// Stats are use to calculate the rtx ratio also when statistics events are disabled.
    stats: StreamTxStats,

    // downsampled rtx ratio (value, last calculation)
    rtx_ratio: (f32, Instant),

    // The _main_ PT to use for padding. This is main PT, since the poll_packet() loop
    // figures out the param.resend() RTX PT using main.
    pt_for_padding: Option<Pt>,

    /// Whether a receiver report has been received for this SSRC, thus acknowledging
    /// that the receiver has bound the Mid/Rid tuple to the SSRC and no longer
    /// needs to be sent on every packet
    remote_acked_ssrc: bool,

    // Same as `remote_acked_ssrc`, but for the RTX SSRC
    remote_acked_rtx_ssrc: bool,

    /// MTU warn threshold; used to cap spurious-padding RTX cache lookups.
    mtu_warn: usize,
}

/// RTP packet data to enqueue on a direct RTP send stream.
///
/// The payload is the RTP payload only, without the RTP header.
///
/// Optional RTP fields default to the common unmarked non-nackable packet with
/// no header extension values, no CSRC entries and no VP8 rewrite.
#[derive(Debug)]
pub struct RtpWrite {
    pt: Pt,
    seq_no: SeqNo,
    time: u32,
    wallclock: Instant,
    marker: bool,
    ext_vals: ExtensionValues,
    nackable: bool,
    payload: Arc<[u8]>,
    csrc_count: usize,
    csrc: [u32; 15],
    vp8_patch: Option<Vp8Patch>,
}

impl RtpWrite {
    /// Create a direct RTP write command.
    ///
    /// The `payload` argument is expected to be only the RTP payload, not the
    /// RTP packet header.
    ///
    /// * `pt` Payload type. Declared in the [`Media`][crate::media::Media] this
    ///        encoded stream belongs to.
    /// * `seq_no` Extended sequence number to use for this packet. Only the low
    ///            16 bits are carried in the RTP header. The upper bits
    ///            (`seq_no.roc()`) supply the SRTP rollover counter (ROC) used
    ///            for the per-packet IV and authentication. See below for
    ///            initializing a stream with a nonzero ROC.
    /// * `time` Time in whatever the clock rate is for the media in question
    ///          (normally 90_000 for video and 48_000 for audio).
    /// * `wallclock` Real world time that corresponds to the media time in the
    ///               RTP packet. For an SFU, this can be hard to know because
    ///               RTP packets typically only contain the media time (RTP
    ///               time). In the simplest SFU setup, the wallclock could
    ///               simply be the arrival time of the incoming RTP data. For
    ///               better synchronization the SFU probably needs to weigh in
    ///               clock drifts and data provided via the statistics, receiver
    ///               reports etc.
    /// * `payload` RTP packet payload, without header.
    ///
    /// Optional fields default to an unmarked packet with no header extension
    /// values, no CSRC entries, no VP8 patch and no NACK support.
    /// [`RtpWrite::marker`] for video frame boundaries,
    /// [`RtpWrite::ext_vals`] for RTP header extension values,
    /// [`RtpWrite::nackable`] for packets that may answer incoming NACKs,
    /// [`RtpWrite::csrc`] for contributing source identifiers,
    /// [`RtpWrite::vp8_patch`] to apply a prevalidated VP8 payload descriptor patch during RTP serialization.
    ///
    /// # Initializing the rollover counter
    ///
    /// The ROC is not carried in the RTP header or transmitted by str0m in the
    /// SRTP packet. A fresh receiver starts at ROC 0. To start a stream with a
    /// higher ROC, the application must communicate that ROC and the stream's
    /// SSRC to the receiver out of band, for example through its signaling
    /// channel, and initialize the receiver before sending media. Otherwise,
    /// sender and receiver use different packet indices and SRTP authentication
    /// fails. See [RFC 3711 section 3.3.1][roc].
    ///
    /// On the sender, the extended sequence number determines the ROC:
    ///
    /// ```
    /// # use std::time::Instant;
    /// # use str0m::media::Pt;
    /// # use str0m::rtp::{RtpWrite, SeqNo, StreamTx};
    /// # fn send(stream: &mut StreamTx, pt: Pt, wallclock: Instant, payload: &[u8]) {
    /// let seq_no: SeqNo = 100_000.into();
    /// assert_eq!(seq_no.roc(), 1);
    /// assert_eq!(seq_no.as_u16(), 34_464);
    ///
    /// // First communicate (stream.ssrc(), seq_no.roc()) out of band and
    /// // arrange for the receiver to initialize its ROC as shown below.
    /// stream.write_rtp(RtpWrite::new(pt, seq_no, 0, wallclock, payload));
    /// # }
    /// ```
    ///
    /// On a str0m receiver, use [`StreamRx::reset_roc`][crate::rtp::StreamRx::reset_roc]
    /// with the signaled ROC before handling the first SRTP packet. This example
    /// assumes the media identified by `mid` has already been declared:
    ///
    /// ```
    /// # use str0m::Rtc;
    /// # use str0m::media::Mid;
    /// # use str0m::rtp::Ssrc;
    /// # fn initialize_receiver(rtc: &mut Rtc, mid: Mid, ssrc: Ssrc, signaled_roc: u64) {
    /// // `ssrc` and `signaled_roc` come from the application's signaling channel.
    /// let mut direct = rtc.direct_api();
    /// let stream = direct.expect_stream_rx(ssrc, None, mid, None);
    /// stream.reset_roc(signaled_roc); // 1 for the sender example above.
    /// # }
    /// ```
    ///
    /// Continue supplying extended sequence numbers on the sender across
    /// rollovers; the receiver tracks subsequent rollovers automatically.
    /// Without out-of-band ROC initialization, start the outgoing stream with
    /// `seq_no < 65_536`. In particular, forwarding a long-running source's
    /// extended sequence numbers to a new receiver requires either signaling
    /// its initial ROC or rebasing the outgoing sequence numbers for that receiver.
    ///
    /// [roc]: https://www.rfc-editor.org/rfc/rfc3711.html#section-3.3.1
    pub fn new(
        pt: Pt,
        seq_no: SeqNo,
        time: u32,
        wallclock: Instant,
        payload: impl Into<Arc<[u8]>>,
    ) -> Self {
        Self {
            pt,
            seq_no,
            time,
            wallclock,
            marker: false,
            ext_vals: ExtensionValues::default(),
            nackable: false,
            payload: payload.into(),
            csrc_count: 0,
            csrc: [0; 15],
            vp8_patch: None,
        }
    }

    /// Set the RTP marker bit.
    pub fn marker(mut self, marker: bool) -> Self {
        self.marker = marker;
        self
    }

    /// Set RTP header extension values.
    pub fn ext_vals(mut self, ext_vals: ExtensionValues) -> Self {
        self.ext_vals = ext_vals;
        self
    }

    /// Set whether this RTP packet should respond to incoming NACKs.
    pub fn nackable(mut self, nackable: bool) -> Self {
        self.nackable = nackable;
        self
    }

    /// Set contributing source identifiers.
    ///
    /// # Panics
    ///
    /// Panics if more than 15 entries are supplied.
    pub fn csrc(mut self, csrc: &[u32]) -> Self {
        assert!(csrc.len() <= 15, "CSRC count must be <= 15");

        self.csrc = [0; 15];
        self.csrc[..csrc.len()].copy_from_slice(csrc);
        self.csrc_count = csrc.len();
        self
    }

    /// Apply a prevalidated VP8 payload descriptor patch during RTP serialization.
    ///
    /// Build the patch with [`Vp8Descriptor::patch`][crate::rtp::Vp8Descriptor::patch]
    /// when the caller already parsed the VP8 payload descriptor before
    /// constructing this write command.
    pub fn vp8_patch(mut self, patch: Vp8Patch) -> Self {
        self.vp8_patch = Some(patch);
        self
    }
}

impl StreamTx {
    pub(crate) fn new(
        ssrc: Ssrc,
        rtx: Option<Ssrc>,
        midrid: MidRid,
        enable_stats: bool,
        mtu_warn: usize,
    ) -> Self {
        debug!("Create StreamTx for SSRC: {}", ssrc);

        StreamTx {
            ssrc,
            rtx,
            midrid,
            kind: None,
            cname: None,
            clock_rate: None,
            seq_no: SeqNo::default(),
            seq_no_rtx: SeqNo::default(),
            last_sent_seq_no: SeqNo::default(),
            highest_primary_seq: None,
            partial_rtp_timestamp: None,
            last_used: already_happened(),
            rtp_and_wallclock: None,
            serialized_sr_anchor: None,
            send_queue: SendQueue::new(),
            queue_info: None,
            unpaced: None,
            resends: VecDeque::new(),
            defer_repairs: false,
            resend_retry_at: None,
            padding: 0,
            padding_blank_only: false,
            blank_packet: RtpPacket::blank(),
            rtx_cache: RtxCache::new(2000, DEFAULT_RTX_CACHE_DURATION),
            rtx_ratio_cap: DEFAULT_RTX_RATIO_CAP,
            last_sender_report: already_happened(),
            regular_rtp_polls: 0,
            startup_audio_sr_count: 0,
            startup_audio_sr_rtp_polls: 0,
            pending_request_keyframe: None,
            pending_request_remb: None,
            stats: StreamTxStats::new(enable_stats),
            rtx_ratio: (0.0, already_happened()),
            pt_for_padding: None,
            remote_acked_ssrc: false,
            remote_acked_rtx_ssrc: false,
            mtu_warn,
        }
    }

    pub(crate) fn new_probe(mtu_warn: usize) -> Self {
        let mut stream = Self::new(
            0.into(),
            None,
            MidRid(crate::media::MID_PROBE, None),
            false,
            mtu_warn,
        );
        stream.unpaced = Some(false);
        stream
    }

    pub(crate) fn set_probe_media(&mut self, mid: Mid, pt: Pt) {
        debug_assert!(self.ssrc.is_probe());
        self.midrid = MidRid(mid, None);
        self.pt_for_padding = Some(pt);
    }

    /// The (primary) SSRC of this encoded stream.
    pub fn ssrc(&self) -> Ssrc {
        self.ssrc
    }

    /// The resend (RTX) SSRC of this encoded stream.
    pub fn rtx(&self) -> Option<Ssrc> {
        self.rtx
    }

    /// Mid for this stream.
    ///
    /// In SDP this corresponds to m-line and "Media".
    pub fn mid(&self) -> Mid {
        self.midrid.mid()
    }

    /// Rid for this stream.
    ///
    /// This is used to separate streams with the same [`Mid`] when using simulcast.
    pub fn rid(&self) -> Option<Rid> {
        self.midrid.rid()
    }

    /// Information sampled during the latest pacer update for this stream's send queue.
    ///
    /// This is `None` until the pacer has observed the stream for the first time.
    /// Calling this method does not refresh the information; use
    /// [`StreamTxQueueInfo::created_at()`] to determine whether a new sample is available.
    pub fn queue_info(&self) -> Option<&dyn StreamTxQueueInfo> {
        self.queue_info
            .as_ref()
            .map(|info| info as &dyn StreamTxQueueInfo)
    }

    /// Configure the RTX (resend) cache.
    ///
    /// This determines how old incoming NACKs we can reply to.
    ///
    /// `rtx_ratio_cap` determines when to clear queued resends because of too many resends,
    /// i.e. if `tx_sum / (rtx_sum + tx_sum) > rtx_ratio_cap`. `None` disables this functionality
    /// so all queued resends will be sent.
    ///
    /// The default is 1024 packets over 3 seconds and RTX cache drop ratio of 0.15.
    pub fn set_rtx_cache(
        &mut self,
        max_packets: usize,
        max_age: Duration,
        rtx_ratio_cap: Option<f32>,
    ) {
        // Dump old cache to avoid having to deal with resizing logic inside the cache impl.
        self.rtx_cache = RtxCache::new(max_packets, max_age);
        self.resends.clear();
        self.resend_retry_at = None;
        if rtx_ratio_cap.is_some() {
            self.stats
                .bytes_transmitted
                .get_or_insert_with(ValueHistory::default);
            self.stats
                .bytes_retransmitted
                .get_or_insert_with(ValueHistory::default);
        } else {
            self.stats.bytes_transmitted = None;
            self.stats.bytes_retransmitted = None;
        }
        self.rtx_ratio_cap = rtx_ratio_cap;
    }

    /// Set whether this stream is unpaced or not.
    ///
    /// This is only relevant when BWE (Bandwidth Estimation) is enabled. By default, audio is unpaced
    /// thus not held to a steady send rate by the Pacer.
    ///
    /// This overrides the default behavior.
    pub fn set_unpaced(&mut self, unpaced: bool) {
        self.unpaced = Some(unpaced);
    }

    pub(crate) fn is_unpaced(&self) -> bool {
        self.unpaced.unwrap_or(true)
    }

    /// Write RTP packet to a send stream.
    ///
    /// The write command carries the RTP payload and optional RTP metadata.
    pub fn write_rtp(&mut self, rtp: RtpWrite) {
        let RtpWrite {
            pt,
            seq_no,
            time,
            wallclock,
            marker,
            ext_vals,
            nackable,
            payload,
            csrc_count,
            csrc,
            vp8_patch,
        } = rtp;

        let first_call = self.rtp_and_wallclock.is_none();

        if first_call && seq_no.roc() > 0 {
            // TODO: make it possible to supress this.
            warn!(
                "First SeqNo has non-zero ROC ({}), which needs out-of-band signalling \
                to remote peer",
                seq_no.roc()
            );
        }

        // This 1 in clock frequency will be fixed in poll_output.
        let media_time = MediaTime::from_secs(time as u64);
        self.rtp_and_wallclock = Some((time, wallclock));

        let header = RtpHeader {
            csrc_count,
            sequence_number: *seq_no as u16,
            marker,
            payload_type: pt,
            timestamp: time,
            ssrc: self.ssrc,
            csrc,
            ext_vals,
            ..Default::default()
        };

        let packet = RtpPacket {
            seq_no,
            time: media_time,
            header,
            payload,
            vp8_patch,
            nackable,
            // The overall idea for str0m is to only drive time forward from handle_input. If we
            // used a "now" argument to write_rtp(), we effectively get a second point that also need
            // to move time forward _for all of Rtc_ – that's too complicated.
            //
            // Instead we set a future timestamp here. When time moves forward in the "regular way",
            // in handle_timeout() we delegate to self.send_queue.handle_timeout() to mark the enqueued
            // timestamp of all packets that are about to be sent.
            timestamp: not_happening(),

            // This is only relevant for incoming RTP packets.
            last_sender_info: None,
        };

        self.send_queue.push(packet, wallclock);
    }

    fn padding_enabled(&self) -> bool {
        (self.ssrc.is_probe() || self.rtx.is_some()) && self.pt_for_padding.is_some()
    }

    pub(crate) fn poll_packet(
        &mut self,
        now: Instant,
        exts: &ExtensionMap,
        twcc: Option<&mut u64>,
        params: &[PayloadParams],
        buf: &mut Vec<u8>,
    ) -> Option<PacketReceipt> {
        self.poll_selected_packet(now, exts, twcc, params, buf, None)
    }

    pub(crate) fn bind_verification_original(
        &mut self, seq: SeqNo, pt: Pt, transport: crate::rtp_::TwccSeq, retain_at: Option<Instant>,
    ) -> bool {
        if !self.has_verification_original(seq, pt) { return false; }
        self.rtx_cache.bind_verification(seq, transport, retain_at);
        true
    }

    pub(crate) fn acknowledge_verification_original(&mut self, seq: SeqNo, transport: crate::rtp_::TwccSeq) -> bool {
        self.rtx_cache.acknowledge_verification(seq, transport)
    }

    fn can_send_verification_original(&self, seq: SeqNo, pt: Pt, retained: bool) -> bool {
        self.rtx.is_some() && self.pt_for_padding == Some(pt)
            && (!retained || self.highest_primary_seq.and_then(|highest| (*highest).checked_sub(*seq))
                .is_some_and(|age| age < (1 << 15)))
    }

    pub(crate) fn verification_body(
        &mut self, seq: SeqNo, pt: Pt, transport: crate::rtp_::TwccSeq, retained_at: Option<Instant>,
    ) -> Option<(usize, Instant)> {
        if !self.can_send_verification_original(seq, pt, retained_at.is_some()) { return None; }
        let max = self.mtu_warn.saturating_sub(MAX_RTP_OVERHEAD + 2);
        let packet = self.rtx_cache.verification_packet(seq, transport, retained_at)?;
        Self::is_verification_original(packet, pt, max).then_some((packet.payload.len() + 2, packet.timestamp))
    }

    fn has_verification_original(&mut self, seq: SeqNo, pt: Pt) -> bool {
        let max = self.mtu_warn.saturating_sub(MAX_RTP_OVERHEAD + 2);
        self.rtx.is_some() && self.pt_for_padding == Some(pt)
            && self.rtx_cache.get_cached_packet_by_seq_no(seq).is_some_and(|pkt|
                Self::is_verification_original(pkt, pt, max))
    }

    fn is_verification_original(pkt: &RtpPacket, pt: Pt, max: usize) -> bool {
        pkt.nackable && !pkt.header.marker && pkt.header.payload_type == pt
            && (1000..=max).contains(&pkt.payload.len())
    }

    pub(crate) fn poll_selected_packet(
        &mut self,
        now: Instant,
        exts: &ExtensionMap,
        twcc: Option<&mut u64>,
        params: &[PayloadParams],
        buf: &mut Vec<u8>,
        verification_original: Option<(SeqNo, Pt, crate::rtp_::TwccSeq, bool)>,
    ) -> Option<PacketReceipt> {
        let mid = self.midrid.mid();
        let rid = self.midrid.rid();
        let is_probe = self.ssrc.is_probe();
        if is_probe && twcc.is_none() {
            return None;
        }
        let ssrc_rtx = self.rtx;
        let remote_acked_ssrc = self.remote_acked_ssrc;
        let remote_acked_rtx_ssrc = self.remote_acked_rtx_ssrc;

        let (next, is_padding) = if let Some((original, pt, transport, retained)) = verification_original {
            if twcc.is_none() || !self.can_send_verification_original(original, pt, retained) { return None; }
            let max = self.mtu_warn.saturating_sub(MAX_RTP_OVERHEAD + 2);
            let pkt = self.rtx_cache.verification_packet(original, transport, retained.then_some(now))?;
            if !Self::is_verification_original(pkt, pt, max) { return None; }
            (NextPacket { kind: NextPacketKind::Resend(original), seq_no: self.seq_no_rtx.inc(), pkt }, true)
        } else if let Some(next) = self.poll_packet_resend(now) {
            (next, false)
        } else if let Some(next) = self.poll_packet_regular(now) {
            (next, false)
        } else {
            let next = self.poll_packet_padding(now)?;
            (next, true)
        };

        let pop_send_queue = next.kind == NextPacketKind::Regular;

        // Need the header for the receipt and modifications
        // TODO: Can we remove this?
        let header_ref = &mut next.pkt.header;

        // <https://webrtc.googlesource.com/src/+/refs/heads/main/modules/rtp_rtcp/source/rtp_sender.cc#537>
        // BUNDLE requires that the receiver "bind" the received SSRC to the values
        // in the MID and/or (R)RID header extensions if present. Therefore, the
        // sender can reduce overhead by omitting these header extensions once it
        // knows that the receiver has "bound" the SSRC.
        // <snip>
        // The algorithm here is fairly simple: Always attach a MID and/or RID (if
        // configured) to the outgoing packets until an RTCP receiver report comes
        // back for this SSRC. That feedback indicates the receiver must have
        // received a packet with the SSRC and header extension(s), so the sender
        // then stops attaching the MID and RID.
        if !remote_acked_ssrc {
            header_ref.ext_vals.mid = Some(mid);
            header_ref.ext_vals.rid = rid;
        }

        let pt_main = header_ref.payload_type;

        // The pt in next.pkt is the "main" pt, or a RED PT folded onto its primary codec.
        let Some(param) = params
            .iter()
            .find(|p| p.pt() == pt_main || p.red() == Some(pt_main))
        else {
            // PT does not exist in the connected media.
            warn!("Media is missing PT ({}) used in RTP packet", pt_main);

            // Get rid of this packet we can't send.
            if pop_send_queue {
                self.send_queue.pop(now);
            }

            return None;
        };

        let mut set_pt_for_padding = None;
        let mut set_cr = None;

        let mut header = match next.kind {
            NextPacketKind::Regular => {
                // A RED-wrapped packet (pt_main is the RED PT) must not be nackable: an RTX
                // resend carries the RTX PT with the primary codec's apt, so the peer would
                // parse the RED bytes as raw primary codec. RED carries its own redundancy, so
                // it does not need RTX anyway. Plain packets on this PT stay nackable.
                let is_red_packet = param.red() == Some(pt_main);
                let rtx_possible = param.resend().is_some() && !is_red_packet;

                if rtx_possible {
                    // Remember PT We want to set these directly on `self` here, but can't
                    // because we already have a mutable borrow. We are using pt_main
                    // since the above loop figuring out param needs to be correct also
                    // for the NextPacketKind::Blank case.
                    set_pt_for_padding = Some(pt_main);
                } else {
                    // If the PT we're sending on doesn't have a corresponding RTX PT,
                    // the packet is de-facto not nackable.
                    //
                    // This blocks incoming NACK requests and thus ensures there are no
                    // entries in self.retries without a RTX PT.
                    next.pkt.nackable = false;
                }

                let clock_rate = param.spec().rtp_clock_rate();
                set_cr = Some(clock_rate);

                // Modify the cached packet time. This is so write_rtp can use u32 media time without
                // worrying about lengthening or the clock rate.
                let time = MediaTime::new(next.pkt.time.numer(), clock_rate);
                next.pkt.time = time;

                // Modify the original (and also cached) header value.
                header_ref.ext_vals.rid_repair = None;

                header_ref.clone()
            }
            NextPacketKind::Blank(_) if is_probe => {
                // Non-media probes use their negotiated main PT and own sequence
                // counter, rather than rewriting the header for an RTX stream.
                let mut header = header_ref.clone();
                header.has_padding = true;
                header.ssrc = 0.into();
                header.sequence_number = *next.seq_no as u16;
                header
            }
            NextPacketKind::Resend(_) | NextPacketKind::Blank(_) => {
                // * For the Resend case, we will not have accepted/cached the packet unless
                //   we have a RTX PT (see logic setting next.pkt.nackable above).
                // * For the Blank case, we will only have produced blank packets if we
                //   got a "real" PTX RT, either via set_pt_for_padding above, or via
                //   the on_first_timeout() further down.
                // Either way, unwrapping this optional _should_ be correct.
                let pt_rtx = param.resend().expect("PT for resend or blank");

                // Clone header to not change the original (cached) header.
                let mut header = header_ref.clone();

                // Update clone of header (to not change the cached value).
                header.payload_type = pt_rtx;
                header.ssrc = ssrc_rtx.expect("Should have RTX SSRC for resends");
                header.sequence_number = *next.seq_no as u16;

                header.ext_vals.rid = None;
                header.ext_vals.rid_repair = rid;

                if !remote_acked_rtx_ssrc {
                    header.ext_vals.mid = Some(mid);
                }

                header
            }
        };

        // These need to match `Extension::is_supported()` so we are sending what we are
        // declaring we support.

        // Absolute Send Time might not be enabled for this m-line.
        if exts.id_of(Extension::AbsoluteSendTime).is_some() {
            header.ext_vals.abs_send_time = Some(now);
        }

        // TWCC might not be enabled for this m-line.
        if let Some(twcc) = twcc {
            header.ext_vals.transport_cc = Some(*twcc as u16);
            *twcc += 1;
        }

        buf.resize(DATAGRAM_MAX_PACKET_SIZE, 0);

        let header_len = header.write_to(buf, exts);
        assert!(header_len % 4 == 0, "RTP header must be multiple of 4");
        header.header_len = header_len;

        let mut body_out = &mut buf[header_len..];

        // For resends, the original seq_no is inserted before the payload.
        let mut original_seq_len = 0;
        if let NextPacketKind::Resend(orig_seq_no) = next.kind {
            original_seq_len = RtpHeader::write_original_sequence_number(body_out, orig_seq_no);
            body_out = &mut body_out[original_seq_len..];
        }

        let pkt = &next.pkt;

        let body_len = match next.kind {
            NextPacketKind::Regular | NextPacketKind::Resend(_) => {
                let body_len = pkt.payload.len();
                if let Some(patch) = pkt.vp8_patch.as_ref() {
                    patch.copy_to(pkt.payload.as_ref(), &mut body_out[..body_len]);
                } else {
                    body_out[..body_len].copy_from_slice(pkt.payload.as_ref());
                }

                // media packets are sent unpadded: the SRTP ciphers handle
                // arbitrary body lengths (the CTR scratch alignment is internal
                // to protect_rtp), and RTP-level padding breaks SFUs that
                // re-marshal forwarded packets without it while keeping the P
                // bit (observed with LiveKit -> Chrome, str0m issue #1014)
                body_len + original_seq_len
            }
            NextPacketKind::Blank(len) => {
                let len = RtpHeader::create_padding_packet(
                    &mut buf[..],
                    header_len,
                    len,
                    SRTP_BLOCK_SIZE,
                );

                if len == 0 {
                    return None;
                }

                len
            }
        };

        buf.truncate(header_len + body_len);

        #[cfg(feature = "_internal_dont_use_log_stats")]
        {
            let queued_at = match next.kind {
                NextPacketKind::Regular => Some(pkt.timestamp),
                _ => {
                    // TODO: We don't have queued at stats for Resends or blank padding.
                    None
                }
            };

            if let Some(delay) = queued_at.map(|i| now.duration_since(i)) {
                crate::log_stat!("QUEUE_DELAY", header.ssrc, delay.as_secs_f64() * 1000.0);
            }
        }

        let seq_no = next.seq_no;
        let kind = next.kind;
        if let NextPacketKind::Resend(original_seq_no) = kind
            && self.defer_repairs
            && !is_padding
        {
            self.rtx_cache.mark_repaired(original_seq_no, now);
        }
        if kind == NextPacketKind::Regular {
            self.last_sent_seq_no = seq_no;
            self.highest_primary_seq = Some(self.highest_primary_seq.map_or(seq_no, |highest| highest.max(seq_no)));
            self.partial_rtp_timestamp = (!header.marker).then_some(header.timestamp);
            self.regular_rtp_polls += 1;
        }

        self.last_used = now;

        // Padding comes in two forms, "spurious resends" of sent packets where
        // the remote side didn't ask for a resend. The other variant are blank
        // packets, containing nothing but zeroes. On media streams these use
        // _some_ RTX PT. A good pick is the RTX for the PT last used to send
        // regular media data.
        //
        // This is set here due to borrow checker.
        if set_pt_for_padding.is_some() && self.pt_for_padding != set_pt_for_padding {
            self.pt_for_padding = set_pt_for_padding;
        }

        if set_cr.is_some() && self.clock_rate != set_cr {
            self.clock_rate = set_cr;
        }

        if pop_send_queue {
            // poll_packet_regular leaves the packet in the head of the send_queue
            let (pkt, media_wallclock) = self
                .send_queue
                .pop(now)
                .expect("head of send_queue to be there");
            // Only this successful regular serialization may establish the
            // SR anchor. pkt.time has the actual negotiated RTP clock rate.
            self.serialized_sr_anchor = Some((pkt.time, media_wallclock));
            if pkt.nackable {
                self.rtx_cache.cache_sent_packet(pkt, now);
            } else {
                self.rtx_cache.forget_verification(pkt.seq_no);
            }
        }

        Some(PacketReceipt {
            header,
            seq_no,
            is_padding,
            payload_size: body_len,
        })
    }

    fn rtx_ratio_downsampled(&mut self, now: Instant) -> f32 {
        assert!(
            self.stats.bytes_transmitted.is_some(),
            "rtx_ratio_cap must be enabled"
        );
        assert!(
            self.stats.bytes_retransmitted.is_some(),
            "rtx_ratio_cap must be enabled"
        );

        let (value, ts) = self.rtx_ratio;
        if now - ts < RTX_RATIO_INTERVAL {
            // not worth re-evaluating, return the old value
            return value;
        }

        // bytes stats refer to the last second by default
        self.stats
            .bytes_transmitted
            .as_mut()
            .unwrap()
            .purge_old(now);
        self.stats
            .bytes_retransmitted
            .as_mut()
            .unwrap()
            .purge_old(now);

        let bytes_transmitted = self.stats.bytes_transmitted.as_mut().unwrap().sum();
        let bytes_retransmitted = self.stats.bytes_retransmitted.as_mut().unwrap().sum();
        let ratio = bytes_retransmitted as f32 / (bytes_retransmitted + bytes_transmitted) as f32;
        let ratio = if ratio.is_finite() { ratio } else { 0_f32 };
        self.rtx_ratio = (ratio, now);
        ratio
    }

    fn poll_packet_resend(&mut self, now: Instant) -> Option<NextPacket<'_>> {
        if self.resend_retry_at.is_some_and(|retry_at| now < retry_at) {
            return None;
        }
        self.resend_retry_at = None;
        if self.defer_repairs && !self.resends.is_empty() {
            self.rtx_cache.remove_old_packets(now);
        }
        // Refresh the history even without NACKs. Primary sends append
        // samples there on clean paths too.
        if self.repair_ratio_limited(now) {
            if self.defer_repairs {
                // Keep useful requests until the next budget check. The pacer
                // can continue serving primary media while repair is deferred.
                self.resend_retry_at =
                    (!self.resends.is_empty()).then_some(self.rtx_ratio.1 + RTX_RATIO_INTERVAL);
            } else {
                self.resends.clear();
            }
            return None;
        }

        let seq_no = loop {
            let resend = self.resends.pop_front()?;

            let pkt = match resend.ticket {
                Some(ticket) => self.rtx_cache.take_queued_repair(resend.seq_no, ticket),
                None => self.rtx_cache.get_cached_packet_by_seq_no(resend.seq_no),
            };

            // The seq_no could simply be too old to exist in the buffer, in which
            // case we will not do a resend.
            let Some(pkt) = pkt else {
                continue;
            };

            // Cached packets must be nackable. This is ensured before adding the
            // entry to the self.rtx_cache.
            assert!(pkt.nackable);

            break pkt.seq_no;
        };

        // Borrow checker gymnastics.
        let pkt = self.rtx_cache.get_cached_packet_by_seq_no(seq_no).unwrap();

        let len = pkt.payload.len() as u64;
        self.stats.update_packet_counts(len, true);
        if let Some(h) = &mut self.stats.bytes_retransmitted {
            h.push(now, len);
        }

        let seq_no = self.seq_no_rtx.inc();

        let orig_seq_no = pkt.seq_no;

        Some(NextPacket {
            kind: NextPacketKind::Resend(orig_seq_no),
            seq_no,
            pkt,
        })
    }

    fn repair_ratio_limited(&mut self, now: Instant) -> bool {
        self.rtx_ratio_cap
            .is_some_and(|cap| self.rtx_ratio_downsampled(now) > cap)
    }

    fn poll_packet_regular(&mut self, now: Instant) -> Option<NextPacket<'_>> {
        // exit via ? here is ok since that means there is nothing to send.
        // The packet remains in the head of the send queue until we
        // finish poll_packet, at which point we move it to the cache.
        let pkt = self.send_queue.peek()?;

        let len = pkt.payload.len() as u64;
        self.stats.update_packet_counts(len, false);
        if let Some(h) = &mut self.stats.bytes_transmitted {
            h.push(now, len)
        }

        let seq_no = pkt.seq_no;

        Some(NextPacket {
            kind: NextPacketKind::Regular,
            seq_no,
            pkt,
        })
    }

    fn poll_packet_padding(&mut self, _now: Instant) -> Option<NextPacket> {
        if !self.padding_enabled() {
            self.padding = 0;
            return None;
        }

        if self.padding == 0 {
            return None;
        }

        #[allow(clippy::unnecessary_operation)]
        'outer: {
            if !self.padding_blank_only && !self.ssrc.is_probe() && self.padding > MIN_SPURIOUS_PADDING_SIZE {
                // Find a historic packet that is smaller than this max size. The max size
                // is a headroom since we can accept slightly larger padding than asked for.
                let max_size = (self.padding * 2).min(self.mtu_warn - MAX_RTP_OVERHEAD);

                let Some(pkt) = self.rtx_cache.get_cached_packet_smaller_than(max_size) else {
                    // Couldn't find spurious packet, try a blank packet instead.
                    break 'outer;
                };

                let orig_seq_no = pkt.seq_no;
                let seq_no = self.seq_no_rtx.inc();

                self.padding = self.padding.saturating_sub(pkt.payload.len());

                return Some(NextPacket {
                    kind: NextPacketKind::Resend(orig_seq_no),
                    seq_no,
                    pkt,
                });
            }
        };

        let seq_no = if self.ssrc.is_probe() {
            self.seq_no.inc()
        } else {
            self.seq_no_rtx.inc()
        };

        let pkt = &mut self.blank_packet;
        pkt.seq_no = seq_no;
        // Unwrap here is correct because self.padding_enabled() above checks the we got the PT set.
        pkt.header.payload_type = self.pt_for_padding.unwrap();

        let len = self
            .padding
            .clamp(SRTP_BLOCK_SIZE, MAX_BLANK_PADDING_PAYLOAD_SIZE);
        assert!(len <= 255); // should fit in a byte

        let charged_len = if self.ssrc.is_probe() {
            len.div_ceil(SRTP_BLOCK_SIZE) * SRTP_BLOCK_SIZE
        } else {
            len
        };
        self.padding = self.padding.saturating_sub(charged_len);

        Some(NextPacket {
            kind: NextPacketKind::Blank(len as u8),
            seq_no,
            pkt,
        })
    }

    fn is_audio(&self) -> bool {
        self.kind.is_some_and(|kind| kind.is_audio())
    }

    pub(crate) fn sender_report_at(&self, intervals: RtcpReportIntervals) -> Instant {
        if self.kind.is_none() {
            // First handle_timeout sets the kind. No sender report until then.
            return not_happening();
        }
        let regular_deadline = self.last_sender_report + intervals.for_audio(self.is_audio());
        if !intervals.valid_startup_sender_reports {
            return regular_deadline;
        }

        // Writer::write alone only queues media. The clock rate is known after
        // successful regular packet serialization. Count that poll in this
        // SSRC epoch (not padding/RTX or a clock rate left from a prior SSRC).
        let Some(wallclock) = self.valid_sr_wallclock() else {
            return not_happening();
        };

        let deadline = match (self.is_audio(), self.startup_audio_sr_count) {
            // First useful report promptly after regular RTP is available.
            (true, 0) => already_happened(),
            // Do not spend the second early report on silence/muted media.
            (true, 1) if self.regular_rtp_polls == self.startup_audio_sr_rtp_polls => {
                return not_happening();
            }
            (true, 1) => self.last_sender_report + STARTUP_AUDIO_SR_INTERVAL,
            _ => regular_deadline,
        };
        // A future media wallclock is not a valid current RTP mapping. Schedule
        // a future wake instead of remaining immediately due and emitting zero.
        deadline.max(wallclock)
    }

    fn valid_sr_wallclock(&self) -> Option<Instant> {
        let (_, wallclock) = self.serialized_sr_anchor?;
        (self.kind.is_some() && self.regular_rtp_polls != 0).then_some(wallclock)
    }

    pub(crate) fn poll_keyframe_request(&mut self) -> Option<KeyframeRequestKind> {
        self.pending_request_keyframe.take()
    }

    pub(crate) fn poll_remb_request(&mut self) -> Option<Bitrate> {
        self.pending_request_remb.take()
    }

    pub(crate) fn handle_rtcp(
        &mut self,
        now: Instant,
        fb: RtcpFb,
        bounded_repair: bool,
        repair_rtt: Option<(Instant, Duration)>,
    ) {
        use RtcpFb::*;
        match fb {
            ReceptionReport(r) => {
                if let Some(rtx_ssrc) = self.rtx {
                    if rtx_ssrc == r.ssrc {
                        // Receiver has bound MidRid to RTX SSRC
                        self.remote_acked_rtx_ssrc = true;
                    }
                } else if r.ssrc == self.ssrc {
                    // Receiver has bound MidRid to SSRC
                    self.remote_acked_ssrc = true;
                }

                self.stats.update_with_rr(now, self.last_sent_seq_no, r)
            }
            Nack(_, list) => {
                self.stats.increase_nacks();
                let entries = list.into_iter();
                self.defer_repairs = bounded_repair && self.kind == Some(MediaKind::Video);
                self.handle_nack(entries, now, repair_rtt);
            }
            Pli(_) => {
                self.stats.increase_plis();
                self.pending_request_keyframe = Some(KeyframeRequestKind::Pli);
            }
            Fir(_) => {
                self.stats.increase_firs();
                self.pending_request_keyframe = Some(KeyframeRequestKind::Fir);
            }
            Remb(r) => {
                self.pending_request_remb = Some(Bitrate::from(r.bitrate as f64));
            }
            Twcc(_) => unreachable!("TWCC should be handled on session level"),
            _ => {}
        }
    }

    pub(crate) fn handle_nack(
        &mut self,
        entries: impl Iterator<Item = NackEntry>,
        now: Instant,
        repair_rtt: Option<(Instant, Duration)>,
    ) -> Option<()> {
        // Turning NackEntry into SeqNo we need to know a SeqNo "close by" to lengthen the 16 bit
        // sequence number into the 64 bit we have in SeqNo.
        let seq_no = self.rtx_cache.last_cached_seq_no()?;
        let iter = entries.flat_map(|n| n.into_iter(seq_no));

        if self.defer_repairs {
            self.rtx_cache.remove_old_packets(now);
        }
        for seq_no in iter {
            let scheduled = if self.defer_repairs {
                self.rtx_cache
                    .queue_repair(seq_no, now, repair_rtt)
                    .map(|(bytes, ticket)| (bytes, Some(ticket)))
            } else {
                self.rtx_cache
                    .get_cached_packet_by_seq_no(seq_no)
                    .map(|packet| (packet.payload.len(), None))
            };
            let Some((payload_size, ticket)) = scheduled else {
                continue;
            };
            let resend = Resend {
                seq_no,
                queued_at: now,
                payload_size,
                ticket,
            };
            self.resends.push_back(resend);
        }

        Some(())
    }

    pub(crate) fn need_sr(&self, now: Instant, intervals: RtcpReportIntervals) -> bool {
        now >= self.sender_report_at(intervals)
    }

    pub(crate) fn create_sr_and_update(
        &mut self,
        now: Instant,
        intervals: RtcpReportIntervals,
        feedback: &mut VecDeque<Rtcp>,
    ) {
        // One due stream causes its MID siblings to be co-reported. Validate
        // each sibling here as well as in its own scheduler. Do not consume
        // an audio stream's second startup report early via a sibling.
        let rtp_time = if intervals.valid_startup_sender_reports {
            if self.valid_sr_wallclock().is_none() {
                return;
            }
            if self.is_audio() && self.startup_audio_sr_count == 1 && !self.need_sr(now, intervals)
            {
                return;
            }
            let Some((rtp_time, wallclock)) = self.serialized_sr_anchor else {
                return;
            };
            let Some(rtp_time) = Self::serialized_rtp_time_at(now, rtp_time, wallclock) else {
                return;
            };
            rtp_time
        } else {
            self.current_rtp_time(now).unwrap_or(MediaTime::ZERO)
        };
        let sr = self.create_sender_report(now, rtp_time);

        trace!("Created feedback SR: {:?}", sr);
        feedback.push_back(Rtcp::SenderReport(sr));

        if let Some(ds) = self.create_sdes() {
            feedback.push_back(Rtcp::SourceDescription(ds));
        }

        // Update timestamp to move time when next is created.
        self.last_sender_report = now;
        if intervals.valid_startup_sender_reports
            && self.is_audio()
            && self.startup_audio_sr_count < 2
        {
            self.startup_audio_sr_count += 1;
            self.startup_audio_sr_rtp_polls = self.regular_rtp_polls;
        }
    }

    fn create_sender_report(&self, now: Instant, rtp_time: MediaTime) -> SenderReport {
        SenderReport {
            sender_info: self.sender_info(now, rtp_time),
            reports: ReportList::new(),
        }
    }

    fn create_sdes(&self) -> Option<Descriptions> {
        // CNAME is set on first handle_timeout. No SDES before that.
        let cname = self.cname.as_ref()?;
        let mut s = Sdes {
            ssrc: self.ssrc,
            values: ReportList::new(),
        };
        s.values.push((SdesType::CNAME, cname.to_string()));

        let mut d = Descriptions {
            reports: Box::new(ReportList::new()),
        };
        d.reports.push(s);

        Some(d)
    }

    fn sender_info(&self, now: Instant, rtp_time: MediaTime) -> SenderInfo {
        SenderInfo {
            ssrc: self.ssrc,
            ntp_time: now.to_system_time(),
            rtp_time,
            sender_packet_count: self.stats.packets as u32,
            sender_octet_count: self.stats.bytes as u32,
        }
    }

    fn current_rtp_time(&self, now: Instant) -> Option<MediaTime> {
        // This is the RTP time and the wallclock from the last written media.
        // We use that as an offset to current time (now), to calculate the
        // current RTP time.
        let (t_u32, w) = self.rtp_and_wallclock?;
        let clock_rate = self.clock_rate?;
        Self::rtp_time_at(now, MediaTime::new(t_u32 as u64, clock_rate), w)
    }

    fn rtp_time_at(now: Instant, t: MediaTime, w: Instant) -> Option<MediaTime> {
        // Wallclock needs to be in the past.
        if w > now {
            let delta = w - now;
            debug!("write_rtp wallclock is in the future: {:?}", delta);
            return None;
        }
        let offset = now - w;

        // This might be in the wrong base.
        let rtp_time = t + offset.into();

        Some(rtp_time.rebase(t.frequency()))
    }

    fn serialized_rtp_time_at(now: Instant, t: MediaTime, w: Instant) -> Option<MediaTime> {
        let offset = now.checked_duration_since(w)?;
        // Project in the packet's own RTP tick domain. Rebasing the anchor to
        // microseconds and back can discard a tick even for zero elapsed time
        // (e.g. near a 90kHz RTP wrap). The 32-bit SR wire value naturally wraps.
        let ticks = offset.as_nanos() * u128::from(t.denom()) / 1_000_000_000;
        let numer = u128::from(t.numer()) + ticks;
        Some(MediaTime::new(numer as u64, t.frequency()))
    }

    pub(crate) fn next_seq_no(&mut self) -> SeqNo {
        self.seq_no.inc()
    }

    pub(crate) fn last_packet(&self) -> Option<&[u8]> {
        if self.send_queue.is_empty() {
            self.rtx_cache.last_packet()
        } else {
            self.send_queue.last().map(|q| q.payload.as_ref())
        }
    }

    pub(crate) fn visit_stats(&mut self, snapshot: &mut StatsSnapshot, now: Instant) {
        self.stats.fill(snapshot, self.midrid, now);
    }

    pub(crate) fn queue_state(&mut self, now: Instant) -> QueueState {
        if self.resend_retry_at.is_some_and(|retry_at| now >= retry_at) {
            self.rtx_cache.remove_old_packets(now);
            self.resends.retain(|resend| match resend.ticket {
                Some(ticket) => self.rtx_cache.queued_repair_size(resend.seq_no, ticket).is_some(),
                None => self.rtx_cache.get_cached_packet_by_seq_no(resend.seq_no).is_some(),
            });
            self.resend_retry_at = (!self.resends.is_empty() && self.repair_ratio_limited(now))
                .then_some(self.rtx_ratio.1 + RTX_RATIO_INTERVAL);
        }
        // The unpaced flag is set to a default value on first handle_timeout. The
        // default is to not pace audio. We unwrap default to "true" here to not
        // apply any pacing until we know what kind of content we are sending.
        let unpaced = self.is_unpaced();

        // Padding needs a known PT and either RTX or the non-media probe SSRC.
        let use_for_padding = self.padding_enabled();

        let mut snapshot = self.send_queue.snapshot(now);

        if let Some(snapshot_resend) = self.queue_state_resend(now) {
            snapshot.merge(&snapshot_resend);
        }

        if let Some(snapshot_padding) = self.queue_state_padding(now) {
            snapshot.merge(&snapshot_padding);
        }

        self.queue_info = Some(snapshot);

        QueueState {
            midrid: self.midrid,
            unpaced,
            use_for_padding,
            snapshot,
        }
    }

    fn queue_state_resend(&mut self, now: Instant) -> Option<QueueSnapshot> {
        if self.resends.is_empty() || self.resend_retry_at.is_some() {
            return None;
        }

        let mut snapshot = QueueSnapshot::default();
        self.resends.retain(|resend| {
            let bytes = match resend.ticket {
                Some(ticket) => match self.rtx_cache.queued_repair_size(resend.seq_no, ticket) {
                    Some(bytes) => bytes,
                    None => return false,
                },
                None => resend.payload_size,
            };
            snapshot.total_queue_time_origin += now.duration_since(resend.queued_at);
            snapshot.byte_size += bytes;
            snapshot.packet_count += 1;
            snapshot.first_unsent = Some(
                snapshot.first_unsent.map_or(resend.queued_at, |at| at.min(resend.queued_at)),
            );
            true
        });
        if snapshot.packet_count == 0 {
            return None;
        }
        snapshot.created_at = now;
        snapshot.update_priority(QueuePriority::Media);

        Some(snapshot)
    }

    fn queue_state_padding(&self, now: Instant) -> Option<QueueSnapshot> {
        if self.padding == 0 {
            return None;
        }

        if self.ssrc.is_probe() {
            return Some(QueueSnapshot {
                created_at: now,
                byte_size: self.padding,
                packet_count: self.padding.div_ceil(MAX_BLANK_PADDING_PAYLOAD_SIZE) as u32,
                first_unsent: Some(now),
                last_emitted: (self.last_used != already_happened()).then_some(self.last_used),
                priority: QueuePriority::Padding,
                ..Default::default()
            });
        }

        // TODO: Be more scientific about these factors.
        const AVERAGE_PADDING_PACKET_SIZE: usize = 800;
        const FAKE_PADDING_DURATION_MILLIS: usize = 5;

        let fake_packets = self.padding.div_ceil(AVERAGE_PADDING_PACKET_SIZE);
        let fake_millis = fake_packets * FAKE_PADDING_DURATION_MILLIS;
        let fake_duration = Duration::from_millis(fake_millis as u64);

        Some(QueueSnapshot {
            created_at: now,
            byte_size: self.padding,
            packet_count: fake_packets as u32,
            total_queue_time_origin: fake_duration,
            priority: QueuePriority::Padding,
            ..Default::default()
        })
    }

    pub(crate) fn padding_pt(&self) -> Option<Pt> {
        self.pt_for_padding
    }

    pub(crate) fn generate_padding(&mut self, padding: usize, blank_only: bool) {
        if !self.padding_enabled() {
            return;
        }
        self.padding_blank_only = blank_only || (self.padding > 0 && self.padding_blank_only);
        self.padding += padding;
    }

    pub(crate) fn need_timeout(&self) -> bool {
        self.send_queue.need_timeout()
    }

    pub(crate) fn resend_retry_at(&self) -> Option<Instant> {
        self.resend_retry_at
    }

    pub(crate) fn handle_timeout<'a>(
        &mut self,
        now: Instant,
        get_media: impl FnOnce() -> (&'a Media, &'a CodecConfig),
    ) -> usize {
        // If kind is None, this is the first time we ever get a handle_timeout.
        if self.kind.is_none() {
            let (media, config) = get_media();
            self.on_first_timeout(media, config);
        }

        let admitted_bytes = self.send_queue.handle_timeout(now);
        if self.is_unpaced() {
            0
        } else {
            admitted_bytes
        }
    }

    fn on_first_timeout(&mut self, media: &Media, config: &CodecConfig) {
        // Always set on first timeout.
        self.kind = Some(media.kind());
        self.cname = Some(media.cname().to_string());

        // Set on first timeout, if not set already by configuration.
        if self.unpaced.is_none() {
            // Default audio to be unpaced.
            self.unpaced = Some(media.kind().is_audio());
        }

        // To allow for sending padding on a newly created StreamTx, before any regular
        // packet has been sent, we need any main PT that has associated RTX. This is
        // later be overwritten when we send the first regular packet.
        if self.rtx.is_some() && self.pt_for_padding.is_none() {
            if let Some(pt) = media.first_pt_with_rtx(config) {
                trace!(
                    "StreamTx {:?} PT {} before first regular packet",
                    self.midrid, pt
                );
                self.pt_for_padding = Some(pt);

                // Setting the pt_for_rtx should enable RTX.
                assert!(self.padding_enabled());
            }
        }
    }

    pub(crate) fn has_queued_primary(&self) -> bool { !self.send_queue.is_empty() }

    pub(crate) fn oldest_unpolled_enqueue_time(&self) -> Option<Instant> {
        self.send_queue.oldest_unpolled_enqueue_time()
    }

    pub(crate) fn discard_unpolled(&mut self) -> Option<(usize, usize)> {
        let last_serialized = (self.regular_rtp_polls != 0)
            .then_some((self.last_sent_seq_no, self.partial_rtp_timestamp));
        let (rewind, removed_bytes, kept_bytes) = self
            .send_queue
            .discard_unpolled_suffix(last_serialized, self.seq_no)?;
        self.queue_info = None;
        self.seq_no = rewind;
        Some((removed_bytes, kept_bytes))
    }

    pub(crate) fn reset_buffers(&mut self) {
        self.send_queue.clear();
        self.queue_info = None;
        self.rtx_cache.clear();
        self.resends.clear();
        self.resend_retry_at = None;
        self.padding = 0;
    }

    pub(crate) fn discard_padding(&mut self) {
        self.padding = 0;
    }

    /// Reset this stream to use a new SSRC and optionally a new RTX SSRC.
    ///
    /// This updates the SSRCs and resets all relevant internal fields.
    pub(crate) fn reset_ssrc(&mut self, new_ssrc: Ssrc, new_rtx: Option<Ssrc>) {
        // Update the SSRC and RTX
        self.ssrc = new_ssrc;
        self.rtx = new_rtx;

        // Reset sequence numbers
        self.seq_no = SeqNo::default();
        self.seq_no_rtx = SeqNo::default();
        self.highest_primary_seq = None;

        // Reset timing related fields
        self.last_used = already_happened();
        self.rtp_and_wallclock = None;
        self.serialized_sr_anchor = None;
        self.last_sender_report = already_happened();
        self.regular_rtp_polls = 0;
        self.partial_rtp_timestamp = None;
        self.startup_audio_sr_count = 0;
        self.startup_audio_sr_rtp_polls = 0;

        // Reset blank packet's SSRC
        self.blank_packet.header.ssrc = new_ssrc;

        // Clear any pending requests
        self.pending_request_keyframe = None;
        self.pending_request_remb = None;

        // Reset all statistics - preserve whether stats tracking is enabled
        let stats_enabled = self.stats.bytes_transmitted.is_some();
        self.stats = StreamTxStats::new(stats_enabled);
        self.rtx_ratio = (0.0, already_happened());
        self.remote_acked_ssrc = false;

        // Clear all buffers
        self.reset_buffers();
    }

    pub(crate) fn is_midrid(&self, midrid: MidRid) -> bool {
        midrid.special_equals(&self.midrid)
    }
}

struct NextPacket<'a> {
    kind: NextPacketKind,
    seq_no: SeqNo,
    pkt: &'a mut RtpPacket,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NextPacketKind {
    Regular,
    Resend(SeqNo),
    Blank(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Resend {
    seq_no: SeqNo,
    queued_at: Instant,
    payload_size: usize,
    ticket: Option<NonZeroU64>,
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn regular_padding_does_not_search_probe_negotiation() {
        let mut streams = crate::streams::Streams::new(false, 1200, Duration::from_millis(1500));
        let stream =
            streams.declare_stream_tx(42.into(), Some(44.into()), MidRid("vid".into(), None));
        stream.pt_for_padding = Some(96.into());
        let queues: Vec<_> = streams
            .send_queue_states(Instant::now(), |_, _| {
                panic!("ordinary padding must not check probe negotiation")
            })
            .collect();
        assert_eq!(queues.len(), 1);
        assert!(queues[0].use_for_padding);
    }

    #[test]
    fn probe_absolute_send_time_follows_negotiated_extensions() {
        let now = Instant::now();
        let codecs = CodecConfig::new_with_defaults();
        for negotiated in [false, true] {
            let mut exts = ExtensionMap::empty();
            exts.set(1, Extension::RtpMid);
            exts.set(3, Extension::TransportSequenceNumber);
            if negotiated {
                exts.set(2, Extension::AbsoluteSendTime);
            }
            let mut stream = StreamTx::new_probe(1200);
            stream.set_probe_media("aud".into(), 111.into());
            stream.generate_padding(240, false);
            let mut twcc = 42;
            let mut buf = vec![];
            let receipt = stream
                .poll_packet(now, &exts, Some(&mut twcc), codecs.params(), &mut buf)
                .unwrap();
            assert_eq!(
                receipt.header.ext_vals.abs_send_time,
                negotiated.then_some(now)
            );
            let header = RtpHeader::parse(&buf, &exts).unwrap();
            assert_eq!(header.ext_vals.abs_send_time.is_some(), negotiated);
            assert_eq!(header.ext_vals.transport_cc, Some(42));
            assert!(header.ssrc.is_probe());
            assert!(header.has_padding);
        }
    }

    #[test]
    fn queue_time_counts_only_unsent_packets_while_the_queue_never_empties() {
        let start = Instant::now();
        let codecs = CodecConfig::new_with_defaults();
        let pt = codecs.params()[0].pt();
        let exts = ExtensionMap::standard();
        let mut streams = crate::streams::Streams::new(false, 1200, Duration::from_millis(1500));
        let stream = streams.declare_stream_tx(42.into(), None, MidRid("vid".into(), None));
        let mut buf = vec![];
        let mut now = start;
        for i in 0..205_u64 {
            now = start + Duration::from_millis(i * 10);
            stream.write_rtp(RtpWrite::new(pt, i.into(), 0, now, vec![0_u8; 1000]));
            stream.send_queue.handle_timeout(now);
            if i >= 5 {
                stream
                    .poll_packet(now, &exts, None, codecs.params(), &mut buf)
                    .expect("a queued packet to send");
            }
        }
        let snapshot = stream.queue_state(now).snapshot;
        // The five queued packets are 0, 10, 20, 30 and 40 ms old.
        assert_eq!(snapshot.packet_count, 5);
        assert_eq!(snapshot.total_queue_time(now), Duration::from_millis(100));
    }

    #[test]
    fn padding_accounting_and_sequence_rollover() {
        let now = Instant::now();
        let mut sender = StreamTx::new_probe(1200);
        sender.set_probe_media("aud".into(), 111.into());
        sender.seq_no = 65_535.into();
        let codecs = CodecConfig::new_with_defaults();
        let mut twcc = 131_071;
        let mut buf = vec![];
        let exts = ExtensionMap::standard();
        sender.generate_padding(241, false);
        let first = sender
            .poll_packet(now, &exts, Some(&mut twcc), codecs.params(), &mut buf)
            .unwrap();
        assert_eq!(first.payload_size, 240);
        assert!(first.header.has_padding);
        assert_eq!(first.header.ext_vals.abs_send_time, Some(now));
        assert_eq!(*first.seq_no, 65_535);
        let second = sender
            .poll_packet(now, &exts, Some(&mut twcc), codecs.params(), &mut buf)
            .unwrap();
        assert_eq!(*second.seq_no, 65_536);
        assert_eq!(second.header.sequence_number, 0);
        assert_eq!(second.header.ext_vals.transport_cc, Some(0));
        assert_eq!(second.payload_size, SRTP_BLOCK_SIZE);
        assert_eq!(buf.len(), second.header.header_len + second.payload_size);
        assert!(
            RtpHeader::unpad_payload(&buf[second.header.header_len..])
                .unwrap()
                .is_empty()
        );
        assert_eq!(sender.queue_state(now).snapshot.packet_count, 0);
        assert_eq!(twcc, 131_073);
    }

    #[test]
    fn probe_stream_rebinding_preserves_srtp_sequence_and_discards_pending_padding() {
        use crate::media::MID_PROBE;
        use crate::rtp_::MidRid;
        use crate::streams::Streams;

        let now = Instant::now();
        let mut streams = Streams::new(false, 1200, Duration::from_millis(1500));
        let queue = MidRid(MID_PROBE, None);
        let mut twcc = 0;
        let mut buf = vec![];
        let exts = ExtensionMap::standard();
        let codecs = CodecConfig::new_with_defaults();
        streams.set_probe_media(Some(("aud".into(), 111.into())));
        let stream = streams.stream_tx_by_midrid(queue).unwrap();
        stream.generate_padding(480, false);
        let first = stream
            .poll_packet(now, &exts, Some(&mut twcc), codecs.params(), &mut buf)
            .unwrap();
        assert_eq!(first.header.ext_vals.mid, Some("aud".into()));

        // Ending a cluster must drop any unsent padding and remove its source
        // from selection, without resetting the SRTP index for the next cluster.
        streams.set_probe_media(None);
        assert!(streams.stream_tx_by_midrid(queue).is_none());
        assert_eq!(streams.send_queue_states(now, |_, _| true).count(), 0);
        streams.set_probe_media(Some(("vid".into(), 96.into())));
        assert_eq!(streams.streams_tx().count(), 0);
        let stream = streams.stream_tx_by_midrid(queue).unwrap();
        assert!(
            stream
                .poll_packet(now, &exts, Some(&mut twcc), codecs.params(), &mut buf)
                .is_none()
        );
        stream.generate_padding(240, false);
        let second = stream
            .poll_packet(now, &exts, Some(&mut twcc), codecs.params(), &mut buf)
            .unwrap();
        assert_eq!(*second.seq_no, *first.seq_no + 1);
        assert_eq!(second.header.ext_vals.transport_cc, Some(1));
        assert_eq!(second.header.ext_vals.mid, Some("vid".into()));
        assert_eq!(second.header.payload_type, 96.into());
    }

    #[test]
    fn repair_history_expires_even_on_a_clean_stream() {
        let start = Instant::now();
        let mut stream = StreamTx::new(
            42.into(),
            Some(43.into()),
            MidRid("v".into(), None),
            false,
            1200,
        );
        stream
            .stats
            .bytes_transmitted
            .as_mut()
            .unwrap()
            .push(start, 500);
        assert!(
            stream
                .poll_packet_resend(start + Duration::from_secs(2))
                .is_none()
        );
        assert_eq!(stream.stats.bytes_transmitted.as_ref().unwrap().sum(), 0);
    }

    #[test]
    fn verification_serializes_the_exact_bound_rtx_entry_without_dequeuing_a_nack() {
        let now = Instant::now();
        let mut stream = StreamTx::new(42.into(), Some(43.into()), MidRid("v".into(), None), false, 1280);
        stream.defer_repairs = true;
        let codecs = CodecConfig::new_with_defaults();
        let payload = codecs.params().iter().find(|p| p.resend().is_some()).unwrap();
        let pt = payload.pt();
        let osn: SeqNo = 44.into();
        let accepted = 55u64.into();
        let make = |byte| {
            let mut p = RtpPacket::blank();
            p.header.payload_type = pt;
            p.header.timestamp = 9000;
            p.header.marker = false;
            p.seq_no = osn;
            p.nackable = true;
            p.payload = vec![byte; 1080].into();
            p
        };
        stream.rtx_cache.cache_sent_packet(make(29), now);
        stream.pt_for_padding = Some(pt);
        stream.highest_primary_seq = Some(osn);
        assert!(stream.bind_verification_original(osn, pt, accepted, Some(now)));
        assert!(stream.acknowledge_verification_original(osn, accepted));
        stream.handle_nack(std::iter::once(crate::rtp_::NackEntry { pid: 44, blp: 0 }), now, None);
        let mut transport = 400u64;
        let mut buf = Vec::new();
        let receipt = stream.poll_selected_packet(now, &ExtensionMap::empty(), Some(&mut transport),
            codecs.params(), &mut buf, Some((osn, pt, accepted, false))).unwrap();
        assert!(receipt.is_padding && !receipt.header.has_padding);
        assert_eq!(receipt.header.ssrc, 43.into());
        assert_eq!(receipt.header.payload_type, payload.resend().unwrap());
        let body = &buf[receipt.header.header_len..];
        assert_eq!(&body[..2], &(44u16.to_be_bytes()));
        assert_eq!(&body[2..], &vec![29; 1080]);
        assert!(stream.poll_packet_resend(now).is_some(), "pending repair remains independent");

        let later = now + Duration::from_secs(5);
        stream.rtx_cache.remove_old_packets(later);
        assert!(stream.rtx_cache.get_cached_packet_by_seq_no(osn).is_none());
        assert!(stream.verification_body(osn, pt, accepted, None).is_none());
        let replay = stream.poll_selected_packet(later, &ExtensionMap::empty(), Some(&mut transport),
            codecs.params(), &mut buf, Some((osn, pt, accepted, true))).unwrap();
        assert_eq!(replay.header.timestamp, receipt.header.timestamp);
        assert_ne!(replay.header.sequence_number, receipt.header.sequence_number);
        assert_eq!(replay.header.ssrc, receipt.header.ssrc);
        let replay_body = &buf[replay.header.header_len..];
        assert_eq!(&replay_body[..2], &44u16.to_be_bytes());
        assert_eq!(&replay_body[2..], &vec![29; 1080]);
        assert!(stream.verification_body(osn, pt, accepted, Some(now + Duration::from_secs(15))).is_none());
        stream.last_sent_seq_no = osn;
        stream.highest_primary_seq = Some((*osn + (1 << 15)).into());
        assert!(stream.verification_body(osn, pt, accepted, Some(later)).is_none(),
            "the original OSN is ambiguous across half the sequence space");
        stream.highest_primary_seq = Some(osn);
        stream.rtx_cache.cache_sent_packet(make(31), later);
        assert!(stream.poll_selected_packet(later, &ExtensionMap::empty(), Some(&mut transport),
            codecs.params(), &mut buf, Some((osn, pt, accepted, true))).is_none(),
            "same extended RTP ID replacement invalidates the ACK");
    }

    #[test]
    fn full_probe_padding_serializes_one_blank_packet_with_cached_rtx() {
        let at = Instant::now();
        let mut stream = StreamTx::new(42.into(), Some(43.into()), MidRid("v".into(), None), false, 1200);
        let codecs = CodecConfig::new_with_defaults();
        let payload = codecs.params().iter().find(|params| params.resend().is_some()).unwrap();
        let mut packet = RtpPacket::blank();
        packet.header.payload_type = payload.pt();
        packet.seq_no = 44.into();
        packet.nackable = true;
        packet.payload = vec![1; 300].into();
        stream.rtx_cache.cache_sent_packet(packet, at);
        stream.pt_for_padding = Some(payload.pt());
        let exts = ExtensionMap::standard();
        let mut buf = Vec::new();

        stream.generate_padding(240, false);
        let control = stream.poll_packet(at, &exts, None, codecs.params(), &mut buf).unwrap();
        assert!(control.is_padding);
        assert_eq!(buf.len() - control.header.header_len, 302);
        assert_eq!(buf[0] & 0x20, 0);

        stream.generate_padding(240, true);
        // A later pacer state does not change this request's serialization.
        let treated = stream.poll_packet(at, &exts, None, codecs.params(), &mut buf).unwrap();
        assert!(treated.is_padding);
        assert_eq!(treated.header.ssrc, 43.into());
        assert_eq!(buf.len() - treated.header.header_len, 240);
        assert_eq!(buf[0] & 0x20, 0x20);
        assert_eq!(buf.last(), Some(&240));
        assert_eq!(stream.padding, 0);

        stream.generate_padding(240, false);
        let ordinary = stream.poll_packet(at, &exts, None, codecs.params(), &mut buf).unwrap();
        assert_eq!(buf.len() - ordinary.header.header_len, 302);
        assert_eq!(buf[0] & 0x20, 0);
    }

    #[test]
    fn rtx_padding_does_not_suppress_a_nack() {
        let start = Instant::now();
        let mut stream = StreamTx::new(
            42.into(),
            Some(43.into()),
            MidRid("v".into(), None),
            false,
            1200,
        );
        stream.defer_repairs = true;
        let codecs = CodecConfig::new_with_defaults();
        let payload = codecs
            .params()
            .iter()
            .find(|p| p.resend().is_some())
            .unwrap();
        let mut packet = RtpPacket::blank();
        packet.header.payload_type = payload.pt();
        packet.seq_no = 44.into();
        packet.nackable = true;
        packet.payload = vec![1; 100].into();
        stream.rtx_cache.cache_sent_packet(packet, start);
        stream.pt_for_padding = Some(payload.pt());
        stream.generate_padding(150, false);
        let at = start + Duration::from_millis(10);
        let receipt = stream
            .poll_packet(
                at,
                &ExtensionMap::standard(),
                None,
                codecs.params(),
                &mut vec![],
            )
            .unwrap();
        assert!(receipt.is_padding);
        assert!(
            !receipt.header.has_padding,
            "the probe repurposed a cached packet"
        );
        assert_eq!(receipt.header.ssrc, 43.into());
        let missing = NackEntry { pid: 44, blp: 0 };
        stream.handle_nack(
            [missing].into_iter(),
            at,
            Some((start, Duration::from_millis(100))),
        );
        assert_eq!(stream.resends.len(), 1);
    }

    #[test]
    fn ratio_limited_video_repair_stays_queued_and_expires_without_primary_traffic() {
        let start = Instant::now();
        for bounded in [false, true] {
            let mut stream = StreamTx::new(
                42.into(),
                Some(43.into()),
                MidRid("v".into(), None),
                false,
                1200,
            );
            stream.defer_repairs = bounded;
            let mut packet = RtpPacket::blank();
            packet.seq_no = 44.into();
            packet.nackable = true;
            packet.payload = vec![1; 100].into();
            stream.rtx_cache.cache_sent_packet(packet, start);
            let missing = NackEntry { pid: 44, blp: 0 };
            stream.handle_nack([missing, missing].into_iter(), start, None);
            assert_eq!(stream.resends.len(), if bounded { 1 } else { 2 });
            stream.rtx_ratio = (1.0, start);
            assert!(stream.poll_packet_resend(start).is_none());
            assert_eq!(stream.resends.len(), usize::from(bounded));
            assert_eq!(
                stream.resend_retry_at(),
                bounded.then_some(start + RTX_RATIO_INTERVAL)
            );
            assert_eq!(stream.queue_state(start).snapshot.packet_count, 0);

            if bounded {
                let retry_at = start + RTX_RATIO_INTERVAL;
                assert_eq!(stream.queue_state(retry_at).snapshot.packet_count, 1);
                assert!(stream.poll_packet_resend(retry_at).is_some());
                stream.handle_nack([missing].into_iter(), retry_at, None);
                stream.rtx_ratio = (1.0, retry_at);
                assert!(stream.poll_packet_resend(retry_at).is_none());
                assert_eq!(
                    stream
                        .queue_state(start + DEFAULT_RTX_CACHE_DURATION + RTX_RATIO_INTERVAL)
                        .snapshot
                        .packet_count,
                    0
                );
                assert!(stream.resends.is_empty());
                assert_eq!(stream.resend_retry_at(), None);
            }
        }
    }

    #[test]
    fn queue_info_is_cached_on_queue_state_update() {
        let mut stream = StreamTx::new(42.into(), None, MidRid(Mid::from("0"), None), false, 1200);

        assert!(stream.queue_info().is_none());

        let now = Instant::now();
        let first_unsent = now - Duration::from_millis(10);
        stream.resends.push_back(Resend {
            seq_no: 7.into(),
            queued_at: first_unsent,
            payload_size: 123,
            ticket: None,
        });
        stream.queue_state(now);

        let info = stream.queue_info().expect("queue info after pacer update");
        assert_eq!(info.created_at(), now);
        assert_eq!(info.byte_size(), 123);
        assert_eq!(info.packet_count(), 1);
        assert_eq!(info.first_unsent(), Some(first_unsent));

        stream.reset_buffers();
        assert!(stream.queue_info().is_none());
    }

    #[test]
    fn resend_queue_excludes_evicted_tickets() {
        let mut stream = StreamTx::new(42.into(), None, MidRid(Mid::from("0"), None), false, 1200);
        let now = Instant::now();
        stream.resends.push_back(Resend {
            seq_no: 7.into(),
            queued_at: now,
            payload_size: 900,
            ticket: Some(NonZeroU64::MIN),
        });
        let snapshot = stream.queue_state(now).snapshot;
        assert_eq!(snapshot.packet_count, 0);
        assert_eq!(snapshot.byte_size, 0);
        assert!(stream.resends.is_empty());
    }

    #[test]
    fn sub_average_padding_is_visible_to_the_pacer() {
        let mut stream = StreamTx::new(42.into(), None, MidRid(Mid::from("0"), None), false, 1200);
        stream.padding = 240;

        let snapshot = stream
            .queue_state_padding(Instant::now())
            .expect("nonzero padding must produce a queue snapshot");

        assert_eq!(snapshot.byte_size, 240);
        assert_eq!(snapshot.packet_count, 1);
    }

    fn startup_sr_intervals() -> RtcpReportIntervals {
        crate::RtcConfig::new()
            .set_valid_startup_sender_reports(true)
            .intervals
    }

    fn startup_sr_stream(kind: MediaKind) -> StreamTx {
        let mut stream = StreamTx::new(42.into(), None, MidRid("sr".into(), None), false, 1200);
        stream.kind = Some(kind);
        stream.cname = Some("startup-sr-test".into());
        stream
    }

    fn startup_sr_poll_regular(stream: &mut StreamTx, now: Instant) {
        let mut codecs = CodecConfig::new_with_defaults();
        codecs.enable_pcmu(true, false);
        let exts = ExtensionMap::standard();
        let mut buf = vec![];
        let prior = stream.regular_rtp_polls;
        let packet = stream
            .poll_packet(now, &exts, None, codecs.params(), &mut buf)
            .expect("regular RTP must be serialized");
        assert!(!packet.is_padding);
        assert_eq!(stream.regular_rtp_polls, prior + 1);
    }

    fn startup_sr_write(
        stream: &mut StreamTx,
        pt: Pt,
        seq: u64,
        timestamp: u32,
        wallclock: Instant,
        now: Instant,
    ) {
        stream.write_rtp(RtpWrite::new(
            pt,
            seq.into(),
            timestamp,
            wallclock,
            vec![1, 2, 3],
        ));
        stream.send_queue.handle_timeout(now);
    }

    fn startup_sr_create(
        stream: &mut StreamTx,
        now: Instant,
        intervals: RtcpReportIntervals,
    ) -> Option<SenderInfo> {
        let mut feedback = VecDeque::new();
        stream.create_sr_and_update(now, intervals, &mut feedback);
        let Some(Rtcp::SenderReport(report)) = feedback.pop_front() else {
            assert!(feedback.is_empty());
            return None;
        };
        assert!(matches!(
            feedback.pop_front(),
            Some(Rtcp::SourceDescription(_))
        ));
        assert!(feedback.is_empty());
        Some(report.sender_info)
    }

    #[test]
    fn startup_sender_reports_are_explicitly_opt_in() {
        let stock = crate::RtcConfig::new();
        let enabled = stock.clone().set_valid_startup_sender_reports(true);
        assert!(!stock.valid_startup_sender_reports());
        assert!(enabled.valid_startup_sender_reports());
        assert!(
            !enabled
                .clone()
                .set_valid_startup_sender_reports(false)
                .valid_startup_sender_reports()
        );
        let now = Instant::now();
        let mut stream = startup_sr_stream(MediaKind::Audio);
        // Preserve the existing default-off behavior exactly, including premedia SR.
        assert!(stream.need_sr(now, stock.intervals));
        let info = startup_sr_create(&mut stream, now, stock.intervals).unwrap();
        assert_eq!(info.rtp_time, MediaTime::ZERO);
        assert_eq!(info.sender_packet_count, 0);
        assert_eq!(
            stream.sender_report_at(stock.intervals),
            now + Duration::from_secs(5)
        );
        assert_eq!(stream.startup_audio_sr_count, 0);
    }

    #[test]
    fn startup_sender_reports_require_regular_rtp_and_two_audio_reports_only() {
        let intervals = startup_sr_intervals();
        let now = Instant::now();
        let mut stream = startup_sr_stream(MediaKind::Audio);
        assert_eq!(stream.sender_report_at(intervals), not_happening());
        assert!(startup_sr_create(&mut stream, now, intervals).is_none());

        // Queueing is not delivery; same-MID co-report cannot bypass the gate.
        startup_sr_write(&mut stream, 111.into(), 0, 4800, now, now);
        assert_eq!(stream.sender_report_at(intervals), not_happening());
        assert!(startup_sr_create(&mut stream, now, intervals).is_none());
        assert_eq!(stream.last_sender_report, already_happened());
        startup_sr_poll_regular(&mut stream, now);
        assert!(stream.need_sr(now, intervals));
        let first = startup_sr_create(&mut stream, now, intervals).unwrap();
        assert_eq!(first.rtp_time.numer(), 4800);
        assert_eq!(first.rtp_time.denom(), 48_000);
        assert_eq!(first.sender_packet_count, 1);
        assert_eq!(first.sender_octet_count, 3);
        assert_eq!(first.ntp_time, now.to_system_time());
        assert_eq!(stream.startup_audio_sr_count, 1);

        // Without intervening regular RTP, a mute/pause cannot consume report 2.
        assert_eq!(stream.sender_report_at(intervals), not_happening());
        assert!(startup_sr_create(&mut stream, now + Duration::from_secs(2), intervals).is_none());
        let later = now + Duration::from_millis(400);
        startup_sr_write(&mut stream, 111.into(), 1, 24_000, later, later);
        startup_sr_poll_regular(&mut stream, later);
        let expected = now + Duration::from_millis(1200);
        assert_eq!(stream.sender_report_at(intervals), expected);
        // A sibling that is due early must not steal this report's spacing.
        assert!(startup_sr_create(&mut stream, later, intervals).is_none());
        assert!(!stream.need_sr(expected - Duration::from_millis(1), intervals));
        assert!(stream.need_sr(expected, intervals));
        let second = startup_sr_create(&mut stream, expected, intervals).unwrap();
        assert_eq!(second.rtp_time.numer(), 62_400);
        assert_eq!(second.sender_packet_count, 2);
        assert_eq!(second.sender_octet_count, 6);
        assert_eq!(second.ntp_time, expected.to_system_time());
        assert_eq!(stream.startup_audio_sr_count, 2);

        // No recurring acceleration after exactly the first two reports.
        let third_at = expected + Duration::from_secs(5);
        assert_eq!(stream.sender_report_at(intervals), third_at);
        assert!(!stream.need_sr(third_at - Duration::from_millis(1), intervals));
        assert!(stream.need_sr(third_at, intervals));
        let third = startup_sr_create(&mut stream, third_at, intervals).unwrap();
        assert_eq!(third.rtp_time.numer(), 302_400);
        assert_eq!(stream.startup_audio_sr_count, 2);
        assert_eq!(
            stream.sender_report_at(intervals),
            third_at + Duration::from_secs(5)
        );

        stream.reset_ssrc(43.into(), None);
        assert_eq!(stream.startup_audio_sr_count, 0);
        assert_eq!(stream.sender_report_at(intervals), not_happening());
        startup_sr_write(&mut stream, 111.into(), 0, 9600, third_at, third_at);
        assert!(startup_sr_create(&mut stream, third_at, intervals).is_none());
        startup_sr_poll_regular(&mut stream, third_at);
        assert!(stream.need_sr(third_at, intervals));
        let rejoin = startup_sr_create(&mut stream, third_at, intervals).unwrap();
        assert_eq!(rejoin.ssrc, 43.into());
        assert_eq!(rejoin.rtp_time.numer(), 9600);
        assert_eq!(stream.startup_audio_sr_count, 1);
    }

    #[test]
    fn startup_sender_reports_future_anchor_wrap_and_ssrc_reset() {
        let intervals = startup_sr_intervals();
        let now = Instant::now();
        let mut stream = startup_sr_stream(MediaKind::Video);
        let anchor = now + Duration::from_millis(200);
        // Legitimate RTP timestamp zero, not a fabricated missing-time fallback.
        startup_sr_write(&mut stream, 96.into(), 0, 0, anchor, now);
        startup_sr_poll_regular(&mut stream, now);
        assert_eq!(stream.sender_report_at(intervals), anchor);
        assert!(!stream.need_sr(now, intervals));
        assert!(startup_sr_create(&mut stream, now, intervals).is_none());
        assert!(stream.need_sr(anchor, intervals));
        let first = startup_sr_create(&mut stream, anchor, intervals).unwrap();
        assert_eq!(first.rtp_time.numer(), 0);
        assert_eq!(first.rtp_time.denom(), 90_000);
        assert_eq!(first.sender_packet_count, 1);
        assert_eq!(first.ntp_time, anchor.to_system_time());
        assert_eq!(
            stream.sender_report_at(intervals),
            anchor + Duration::from_secs(1)
        );
        let second_at = anchor + Duration::from_secs(1);
        assert!(stream.need_sr(second_at, intervals));
        let second = startup_sr_create(&mut stream, second_at, intervals).unwrap();
        assert_eq!(second.rtp_time.numer(), 90_000);

        // A reused StreamTx cannot use its old clock/rate and queued anchor to
        // create a report before the first regular poll of the new SSRC epoch.
        stream.reset_ssrc(43.into(), None);
        assert_eq!(stream.sender_report_at(intervals), not_happening());
        startup_sr_write(
            &mut stream,
            96.into(),
            0,
            u32::MAX - 89_999,
            second_at,
            second_at,
        );
        assert!(startup_sr_create(&mut stream, second_at, intervals).is_none());
        startup_sr_poll_regular(&mut stream, second_at);
        assert!(stream.need_sr(second_at, intervals));
        let reset_first = startup_sr_create(&mut stream, second_at, intervals).unwrap();
        assert_eq!(reset_first.ssrc, 43.into());
        assert_eq!(reset_first.sender_packet_count, 1);
        assert_eq!(reset_first.rtp_time.numer() as u32, u32::MAX - 89_999);
        let exact_anchor = reset_first.rtp_time;
        assert_eq!(
            StreamTx::serialized_rtp_time_at(
                second_at + Duration::from_nanos(11_111),
                exact_anchor,
                second_at
            )
            .unwrap()
            .numer(),
            exact_anchor.numer()
        );
        assert_eq!(
            StreamTx::serialized_rtp_time_at(
                second_at + Duration::from_nanos(11_112),
                exact_anchor,
                second_at
            )
            .unwrap()
            .numer(),
            exact_anchor.numer() + 1
        );
        let wrapped_at = second_at + Duration::from_secs(1);
        assert!(stream.need_sr(wrapped_at, intervals));
        let wrapped = startup_sr_create(&mut stream, wrapped_at, intervals).unwrap();
        assert_eq!(wrapped.rtp_time.numer() as u32, 0);
        assert_eq!(wrapped.rtp_time.denom(), 90_000);
        assert_eq!(wrapped.ntp_time, wrapped_at.to_system_time());
    }

    #[test]
    fn startup_sender_reports_use_the_serialized_packets_own_clock() {
        let intervals = startup_sr_intervals();
        let now = Instant::now();
        let mut stream = startup_sr_stream(MediaKind::Audio);
        startup_sr_write(&mut stream, 111.into(), 0, 4800, now, now);
        startup_sr_poll_regular(&mut stream, now);
        let later = now + Duration::from_millis(20);
        // PT 0 maps to the 8kHz PCMU clock. A queued PT change cannot replace
        // the already serialized and valid 48kHz Opus anchor.
        startup_sr_write(&mut stream, 0.into(), 1, 800, later, later);
        assert!(stream.need_sr(later, intervals));
        let first = startup_sr_create(&mut stream, later, intervals).unwrap();
        assert_eq!(first.rtp_time.numer(), 5760);
        assert_eq!(first.rtp_time.denom(), 48_000);
        startup_sr_poll_regular(&mut stream, later);
        let second_at = later + Duration::from_millis(1200);
        assert!(stream.need_sr(second_at, intervals));
        let second = startup_sr_create(&mut stream, second_at, intervals).unwrap();
        assert_eq!(second.rtp_time.numer(), 10_400);
        assert_eq!(second.rtp_time.denom(), 8_000);
    }

    #[test]
    fn discard_video_suffix_preserves_serialized_packets_and_reuses_only_unpolled_sequences() {
        let now = Instant::now();
        let mut stream = startup_sr_stream(MediaKind::Video);
        stream.rtx = Some(43.into());
        stream.seq_no = 65_534.into();
        let pt = 96.into();

        for _ in 0..3 {
            let seq = stream.next_seq_no();
            stream.write_rtp(
                RtpWrite::new(pt, seq, 9_000, now, [1, 2, 3])
                    .nackable(true)
                    .marker(true),
            );
        }
        stream.send_queue.handle_timeout(now);

        let codecs = CodecConfig::new_with_defaults();
        let exts = ExtensionMap::standard();
        let mut twcc = 65_534;
        let mut buf = vec![];
        let serialized = stream
            .poll_packet(now, &exts, Some(&mut twcc), codecs.params(), &mut buf)
            .expect("one fragment was serialized before recovery");
        assert_eq!(serialized.header.sequence_number, 65_534);
        assert_eq!(serialized.header.ext_vals.transport_cc, Some(65_534));
        assert!(
            stream
                .rtx_cache
                .get_cached_packet_by_seq_no(serialized.seq_no)
                .is_some()
        );
        assert_eq!(stream.discard_unpolled(), Some((6, 0)));
        assert_eq!(stream.queue_state(now).snapshot.packet_count, 0);
        assert_eq!(stream.regular_rtp_polls, 1);
        assert!(
            stream
                .rtx_cache
                .get_cached_packet_by_seq_no(serialized.seq_no)
                .is_some()
        );
        assert_eq!(
            twcc, 65_535,
            "retired packets never consume transport sequences"
        );

        let replacement = stream.next_seq_no();
        startup_sr_write(&mut stream, pt, *replacement, 18_000, now, now);
        let next = stream
            .poll_packet(now, &exts, Some(&mut twcc), codecs.params(), &mut buf)
            .expect("replacement access unit is serialized");
        assert_eq!(*next.seq_no, 65_535);
        assert_eq!(next.header.sequence_number, 65_535);
        assert_eq!(next.header.timestamp, 18_000);
        assert_eq!(next.header.ext_vals.transport_cc, Some(65_535));
        let wrapped = stream.next_seq_no();
        startup_sr_write(&mut stream, pt, *wrapped, 27_000, now, now);
        let next = stream
            .poll_packet(now, &exts, Some(&mut twcc), codecs.params(), &mut buf)
            .expect("replacement crosses the sequence wrap");
        assert_eq!(*next.seq_no, 65_536);
        assert_eq!(next.header.sequence_number, 0);
        assert_eq!(next.header.ext_vals.transport_cc, Some(0));
        assert_eq!(stream.regular_rtp_polls, 3);
    }

    #[test]
    fn discard_video_suffix_keeps_the_serialized_frames_tail() {
        let now = Instant::now();
        let pt = 96.into();
        let mut stream = startup_sr_stream(MediaKind::Video);
        stream.seq_no = 65_534.into();
        for (timestamp, marker) in [
            (9_000, false),
            (9_000, false),
            (9_000, true),
            (18_000, true),
        ] {
            let seq = stream.next_seq_no();
            stream.write_rtp(RtpWrite::new(pt, seq, timestamp, now, [1, 2, 3]).marker(marker));
        }
        stream.send_queue.handle_timeout(now);
        startup_sr_poll_regular(&mut stream, now);
        assert_eq!(stream.discard_unpolled(), Some((3, 6)));
        let state = stream.queue_state(now);
        assert_eq!(state.snapshot.packet_count, 2);
        assert_eq!(state.snapshot.byte_size, 6);
        assert_eq!(stream.discard_unpolled(), Some((0, 6)));
        startup_sr_poll_regular(&mut stream, now);
        assert_eq!(stream.partial_rtp_timestamp, Some(9_000));
        startup_sr_poll_regular(&mut stream, now);
        assert!(stream.partial_rtp_timestamp.is_none());
        assert_eq!(
            *stream.next_seq_no(),
            65_537,
            "the retired AU number is reused after the preserved marker"
        );
    }

    #[test]
    fn discard_video_suffix_leaves_unproven_rtp_ownership_untouched() {
        let now = Instant::now();
        let mut stream = startup_sr_stream(MediaKind::Video);
        stream.seq_no = 20.into();
        let seq = stream.next_seq_no();
        startup_sr_write(&mut stream, 96.into(), *seq, 9_000, now, now);
        // The frame allocator does not own the next queued external RTP packet.
        startup_sr_write(&mut stream, 96.into(), 29, 9_000, now, now);

        assert_eq!(stream.discard_unpolled(), None);
        assert_eq!(stream.queue_state(now).snapshot.packet_count, 2);
        assert_eq!(*stream.next_seq_no(), 21);
    }

    #[test]
    fn discard_video_suffix_requires_both_allocator_and_serialized_adjacency() {
        let now = Instant::now();
        let pt = 96.into();
        let mut stream = startup_sr_stream(MediaKind::Video);
        stream.seq_no = 20.into();
        let sent = stream.next_seq_no();
        stream.write_rtp(RtpWrite::new(pt, sent, 9_000, now, [1, 2, 3]).marker(true));
        stream.send_queue.handle_timeout(now);
        startup_sr_poll_regular(&mut stream, now);
        let assigned_elsewhere = stream.next_seq_no();
        let queued = stream.next_seq_no();
        startup_sr_write(&mut stream, pt, *queued, 18_000, now, now);
        assert_eq!(*assigned_elsewhere, 21);
        assert_eq!(stream.discard_unpolled(), None, "missing front fence");
        assert_eq!(stream.queue_state(now).snapshot.packet_count, 1);

        let mut stream = startup_sr_stream(MediaKind::Video);
        stream.seq_no = 20.into();
        let queued = stream.next_seq_no();
        startup_sr_write(&mut stream, pt, *queued, 9_000, now, now);
        let _ = stream.next_seq_no();
        assert_eq!(stream.discard_unpolled(), None, "missing tail fence");
        assert_eq!(stream.queue_state(now).snapshot.packet_count, 1);
    }

    #[test]
    fn startup_sender_reports_ignore_unsent_and_dropped_same_pt_anchors() {
        let intervals = startup_sr_intervals();
        let now = Instant::now();
        let mut stream = startup_sr_stream(MediaKind::Video);
        // Queue distinct A and B before polling A. B has the same PT but a
        // completely different RTP time/future wallclock. A's anchor must be
        // taken from A, not from the latest write or B's queue timestamp.
        let a_wallclock = now - Duration::from_millis(100);
        startup_sr_write(&mut stream, 96.into(), 0, 9000, a_wallclock, now);
        startup_sr_write(
            &mut stream,
            96.into(),
            1,
            123_456_789,
            now + Duration::from_secs(10),
            now,
        );
        startup_sr_poll_regular(&mut stream, now);
        assert!(!stream.send_queue.is_empty());
        assert!(stream.need_sr(now, intervals));
        assert!(
            stream.current_rtp_time(now).is_none(),
            "legacy latest-write mapping still sees future B"
        );
        let first = startup_sr_create(&mut stream, now, intervals).unwrap();
        assert_eq!(first.rtp_time.numer(), 18_000);
        assert_eq!(first.sender_packet_count, 1);

        // Drop B without serializing it. It must never become the SR anchor.
        stream.reset_buffers();
        let second_at = now + Duration::from_secs(1);
        assert!(stream.need_sr(second_at, intervals));
        let second = startup_sr_create(&mut stream, second_at, intervals).unwrap();
        assert_eq!(second.rtp_time.numer(), 108_000);
        assert_eq!(second.sender_packet_count, 1);

        // The next regular packet C establishes its own mapping, even if D
        // with the same PT was queued subsequently and is still waiting.
        startup_sr_write(&mut stream, 96.into(), 2, 108_000, second_at, second_at);
        startup_sr_write(&mut stream, 96.into(), 3, 999_999, second_at, second_at);
        startup_sr_poll_regular(&mut stream, second_at);
        let third_at = second_at + Duration::from_secs(1);
        assert!(stream.need_sr(third_at, intervals));
        let third = startup_sr_create(&mut stream, third_at, intervals).unwrap();
        assert_eq!(third.rtp_time.numer(), 198_000);
        assert_eq!(third.sender_packet_count, 2);

        // A renegotiation can remove D's PT before its poll. Exercise the
        // real failed-serialization/drop path, not only reset_buffers().
        let mut buf = vec![];
        assert!(
            stream
                .poll_packet(third_at, &ExtensionMap::standard(), None, &[], &mut buf)
                .is_none()
        );
        assert!(stream.send_queue.is_empty());
        assert_eq!(stream.regular_rtp_polls, 2);
        let fourth_at = third_at + Duration::from_secs(1);
        assert!(stream.need_sr(fourth_at, intervals));
        let fourth = startup_sr_create(&mut stream, fourth_at, intervals).unwrap();
        assert_eq!(fourth.rtp_time.numer(), 288_000);
    }

    #[test]
    fn startup_sender_reports_padding_does_not_establish_media() {
        let intervals = startup_sr_intervals();
        let now = Instant::now();
        let codecs = CodecConfig::new_with_defaults();
        let mut stream = StreamTx::new_probe(1200);
        stream.set_probe_media("aud".into(), 111.into());
        // Even if a timeout initialized kind, probe padding isn't regular RTP.
        stream.kind = Some(MediaKind::Audio);
        stream.cname = Some("startup-sr-test".into());
        stream.generate_padding(240, false);
        let mut buf = vec![];
        let mut twcc = 0;
        let packet = stream
            .poll_packet(
                now,
                &ExtensionMap::standard(),
                Some(&mut twcc),
                codecs.params(),
                &mut buf,
            )
            .unwrap();
        assert!(packet.is_padding);
        assert_eq!(stream.regular_rtp_polls, 0);
        assert_eq!(stream.sender_report_at(intervals), not_happening());
        assert!(startup_sr_create(&mut stream, now, intervals).is_none());
    }

    #[test]
    fn startup_sender_reports_preserve_valid_mid_siblings_only() {
        use crate::streams::{StreamTimeoutConfig, Streams};

        let intervals = startup_sr_intervals();
        let now = Instant::now();
        let codecs = CodecConfig::new_with_defaults();
        let mut streams = Streams::new(false, 1200, Duration::from_millis(1500));
        for (ssrc, rid) in [(42_u32, "a"), (43, "b"), (44, "c")] {
            let stream =
                streams.declare_stream_tx(ssrc.into(), None, MidRid("sr".into(), Some(rid.into())));
            stream.kind = Some(MediaKind::Video);
            stream.cname = Some("startup-sr-test".into());
            if ssrc != 44 {
                startup_sr_write(stream, 96.into(), 0, 9000, now, now);
                startup_sr_poll_regular(stream, now);
            }
            if ssrc == 43 {
                // A valid sibling not due by its own timer is still co-reported.
                let previous = startup_sr_create(stream, now, intervals).unwrap();
                assert_eq!(previous.ssrc, 43.into());
                assert!(!stream.need_sr(now, intervals));
            }
        }
        let mut feedback = VecDeque::new();
        // Kind and CNAME were deliberately initialized above, so no Media
        // construction is needed to exercise the actual same-MID SR loop.
        streams.handle_timeout(
            now,
            42.into(),
            false,
            &[],
            StreamTimeoutConfig {
                codecs: &codecs,
                intervals,
            },
            &mut feedback,
        );
        let reports: Vec<_> = feedback
            .into_iter()
            .filter_map(|packet| {
                if let Rtcp::SenderReport(report) = packet {
                    Some(report.sender_info.ssrc)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(reports.len(), 2);
        assert!(reports.contains(&42.into()));
        assert!(reports.contains(&43.into()));
        assert!(!reports.contains(&44.into()));
    }

    #[test]
    fn sender_report_uses_supplied_intervals() {
        let mut stream = StreamTx::new(42.into(), None, MidRid(Mid::from("0"), None), false, 1200);
        let now = Instant::now();
        stream.kind = Some(MediaKind::Audio);
        stream.last_sender_report = now;

        assert_eq!(
            stream.sender_report_at(RtcpReportIntervals {
                audio: Duration::from_millis(750),
                video: Duration::from_millis(500),
                valid_startup_sender_reports: false,
            }),
            now + Duration::from_millis(750)
        );
    }
}
