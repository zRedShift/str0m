use std::num::NonZeroU64;
use std::time::Duration;
use std::time::Instant;

use crate::io::DATAGRAM_MAX_PACKET_SIZE;
use crate::rtp_::{SeqNo, TwccSeq};

use super::RtpPacket;
use super::rtx_cache_buf::EvictingBuffer;

const RTX_CACHE_SIZE_QUANTIZER: usize = 25;
const RTX_CACHE_QUANTIZE_SLOTS: usize = DATAGRAM_MAX_PACKET_SIZE / RTX_CACHE_SIZE_QUANTIZER;
pub(crate) const VERIFICATION_TEMPLATE_AGE: Duration = Duration::from_secs(15);

#[derive(Debug)]
pub(crate) struct RtxCache {
    // Data, new additions here probably need to be cleared in [`clear`].
    packet_by_seq_no: EvictingBuffer<CachedPacket>,
    next_repair_ticket: NonZeroU64,
    verification_entries: [Option<VerificationEntry>; 2],

    // Technically we want [Option<SeqNo>; X] to indicate the absence of
    // a SeqNo. However We can half the storage space by using the sentinel
    // values SeqNo::MAX to indicate None
    seq_no_by_quantized_size: [SeqNo; RTX_CACHE_QUANTIZE_SLOTS],
}

#[derive(Debug)]
struct CachedPacket {
    packet: RtpPacket,
    last_repair_at: Option<Instant>,
    repair_ticket: Option<NonZeroU64>,
}

#[derive(Debug)]
struct VerificationEntry {
    seq: SeqNo,
    twcc: TwccSeq,
    retained: Option<(Instant, Box<RtpPacket>)>,
}

impl RtxCache {
    pub fn new(max_packet_count: usize, max_packet_age: Duration) -> Self {
        Self {
            packet_by_seq_no: EvictingBuffer::new(10, max_packet_age, max_packet_count),
            next_repair_ticket: NonZeroU64::MIN,
            verification_entries: [None, None],
            seq_no_by_quantized_size: [SeqNo::MAX; RTX_CACHE_QUANTIZE_SLOTS],
        }
    }

    pub fn cache_sent_packet(&mut self, packet: RtpPacket, now: Instant) {
        assert!(packet.nackable);
        let seq_no = packet.seq_no;
        self.forget_verification(seq_no);
        let quantized_size = packet.payload.len() / RTX_CACHE_SIZE_QUANTIZER;
        // Direct RTP can send the same packet again. The outstanding
        // repair follows a replacement of a resident entry, including when
        // unsequenced direct writes have advanced or moved back the cursor.
        let repair_ticket = self
            .packet_by_seq_no
            .get(*seq_no)
            .and_then(|old| old.repair_ticket);
        let cached = CachedPacket {
            packet,
            last_repair_at: None,
            repair_ticket,
        };
        self.packet_by_seq_no.push(*seq_no, now, cached);
        self.seq_no_by_quantized_size[quantized_size] = seq_no;
        self.remove_old_packets(now);
    }

    pub fn last_cached_seq_no(&self) -> Option<SeqNo> {
        Some(self.packet_by_seq_no.last_position()?.into())
    }

    pub(super) fn bind_verification(&mut self, seq: SeqNo, twcc: TwccSeq, retain_at: Option<Instant>) {
        let retained = retain_at.and_then(|now| {
            let packet = &self.packet_by_seq_no.get(*seq)?.packet;
            Some((now, Box::new(packet.clone())))
        });
        self.verification_entries[0] = Some(VerificationEntry { seq, twcc, retained });
    }

    pub(super) fn acknowledge_verification(&mut self, seq: SeqNo, twcc: TwccSeq) -> bool {
        if !self.verification_entries[0].as_ref().is_some_and(|entry| entry.seq == seq && entry.twcc == twcc) {
            return false;
        }
        self.verification_entries[1] = self.verification_entries[0].take();
        true
    }

    pub(super) fn forget_verification(&mut self, seq: SeqNo) {
        for slot in &mut self.verification_entries {
            if slot.as_ref().is_some_and(|entry| entry.seq == seq) {
                *slot = None;
            }
        }
    }

    pub(super) fn verification_packet(
        &mut self,
        seq: SeqNo,
        twcc: TwccSeq,
        retained_at: Option<Instant>,
    ) -> Option<&mut RtpPacket> {
        let entry = self.verification_entries[1].as_mut()
            .filter(|entry| entry.seq == seq && entry.twcc == twcc)?;
        if let Some((at, packet)) = &mut entry.retained && let Some(now) = retained_at {
            return now.checked_duration_since(*at)
                .filter(|age| *age < VERIFICATION_TEMPLATE_AGE)
                .map(|_| packet.as_mut());
        }
        Some(&mut self.packet_by_seq_no.get_mut(*seq)?.packet)
    }

    pub fn get_cached_packet_by_seq_no(&mut self, seq_no: SeqNo) -> Option<&mut RtpPacket> {
        Some(&mut self.packet_by_seq_no.get_mut(*seq_no)?.packet)
    }

    pub(super) fn mark_repaired(&mut self, seq_no: SeqNo, now: Instant) {
        if let Some(cached) = self.packet_by_seq_no.get_mut(*seq_no) {
            cached.last_repair_at = Some(now);
        }
    }

    pub(super) fn queue_repair(
        &mut self,
        seq_no: SeqNo,
        now: Instant,
        route_rtt: Option<(Instant, Duration)>,
    ) -> Option<(usize, NonZeroU64)> {
        let cached = self.packet_by_seq_no.get_mut(*seq_no)?;
        if cached.repair_ticket.is_some()
            || cached.last_repair_at.zip(route_rtt).is_some_and(
                |(sent_at, (route_started_at, rtt))| {
                    // The old and new path may share one clock tick.
                    sent_at > route_started_at && now.saturating_duration_since(sent_at) < rtt
                },
            )
        {
            return None;
        }
        let ticket = self.next_repair_ticket;
        self.next_repair_ticket = ticket.checked_add(1).unwrap_or(NonZeroU64::MIN);
        cached.repair_ticket = Some(ticket);
        Some((cached.packet.payload.len(), ticket))
    }

    pub(super) fn queued_repair_size(&self, seq_no: SeqNo, ticket: NonZeroU64) -> Option<usize> {
        self.packet_by_seq_no
            .get(*seq_no)
            .filter(|cached| cached.repair_ticket == Some(ticket))
            .map(|cached| cached.packet.payload.len())
    }

    pub(super) fn take_queued_repair(
        &mut self,
        seq_no: SeqNo,
        ticket: NonZeroU64,
    ) -> Option<&mut RtpPacket> {
        let cached = self.packet_by_seq_no.get_mut(*seq_no)?;
        if cached.repair_ticket != Some(ticket) {
            return None;
        }
        cached.repair_ticket = None;
        Some(&mut cached.packet)
    }

    pub fn get_cached_packet_smaller_than(&mut self, max_size: usize) -> Option<&mut RtpPacket> {
        let quantized_size = max_size / RTX_CACHE_SIZE_QUANTIZER;

        let seq_no = self.seq_no_by_quantized_size[..quantized_size]
            .iter()
            .rev()
            .filter(|seq_no| !seq_no.is_max())
            .find(|seq_no| self.packet_by_seq_no.contains(***seq_no))?;

        self.get_cached_packet_by_seq_no(*seq_no)
    }

    pub(super) fn remove_old_packets(&mut self, now: Instant) {
        self.packet_by_seq_no.maybe_evict(now);
        for entry in self.verification_entries.iter_mut().flatten() {
            if entry.retained.as_ref().is_some_and(|(at, _)| now.saturating_duration_since(*at) >= VERIFICATION_TEMPLATE_AGE) {
                entry.retained = None;
            }
        }
    }

    pub(crate) fn last_packet(&self) -> Option<&[u8]> {
        let packet = self.packet_by_seq_no.last()?;
        Some(packet.packet.payload.as_ref())
    }

    pub(crate) fn clear(&mut self) {
        self.verification_entries = [None, None];
        self.packet_by_seq_no.clear();
        self.seq_no_by_quantized_size = [SeqNo::MAX; RTX_CACHE_QUANTIZE_SLOTS];
    }
}

#[cfg(test)]
mod test {
    use crate::rtp_::MediaTime;
    use crate::rtp_::RtpHeader;

    use super::*;

    fn after(now: Instant, millis: u64) -> Instant {
        now + Duration::from_millis(millis)
    }

    fn packet(now: Instant, seq_no: u64, millis: u64) -> RtpPacket {
        RtpPacket {
            header: RtpHeader::default(),
            seq_no: seq_no.into(),
            time: MediaTime::from_90khz(0),
            payload: millis.to_be_bytes().into(),
            vp8_patch: None,
            timestamp: after(now, millis),
            last_sender_info: None,
            nackable: true,
        }
    }

    #[test]
    fn unacknowledged_offers_cannot_replace_the_acknowledged_verification_template() {
        let start = Instant::now();
        let mut cache = RtxCache::new(20, Duration::from_secs(3));
        for (seq, millis) in [(1, 0), (2, 4_000), (3, 6_000)] {
            let now = after(start, millis);
            cache.cache_sent_packet(packet(start, seq, millis), now);
            cache.bind_verification(seq.into(), (seq + 100).into(), Some(now));
            if seq == 1 {
                assert!(cache.acknowledge_verification(seq.into(), (seq + 100).into()));
            }
        }
        let now = after(start, 6_100);
        assert!(cache.get_cached_packet_by_seq_no(1.into()).is_none());
        assert!(cache.verification_packet(1.into(), 101.into(), Some(now)).is_some());
        assert!(!cache.acknowledge_verification(2.into(), 102.into()));
        assert!(cache.acknowledge_verification(3.into(), 103.into()));
        assert!(cache.verification_packet(1.into(), 101.into(), Some(now)).is_none());
        assert!(cache.verification_packet(3.into(), 103.into(), Some(now)).is_some());
    }

    #[test]
    fn in_flight_repair_requires_recent_send_on_current_route() {
        let start = Instant::now();
        let mut cache = RtxCache::new(10, Duration::from_secs(3));
        let seq = 5.into();
        cache.cache_sent_packet(packet(start, 5, 0), start);
        let sent_at = after(start, 25);
        let rtt = Duration::from_millis(200);
        let (_, ticket) = cache
            .queue_repair(seq, sent_at, Some((start, rtt)))
            .unwrap();
        assert!(cache.queue_repair(seq, sent_at, None).is_none());
        cache.cache_sent_packet(packet(start, 5, 25), sent_at);
        assert!(cache.queue_repair(seq, sent_at, None).is_none());
        assert!(cache.take_queued_repair(seq, ticket).is_some());
        cache.mark_repaired(seq, sent_at);
        assert!(
            cache
                .queue_repair(seq, after(start, 224), Some((start, rtt)))
                .is_none()
        );
        let (_, ticket) = cache
            .queue_repair(seq, after(start, 225), Some((start, rtt)))
            .unwrap();
        assert!(cache.take_queued_repair(seq, ticket).is_some());
        assert!(
            cache
                .queue_repair(seq, after(start, 226), Some((sent_at, 2 * rtt)))
                .is_some()
        );
    }

    #[test]
    fn out_of_order_primary_replacement_keeps_queued_repair() {
        let start = Instant::now();
        let mut cache = RtxCache::new(10, Duration::from_secs(3));
        let repair_seq = 12.into();
        cache.cache_sent_packet(packet(start, 10, 0), start);
        cache.cache_sent_packet(packet(start, 12, 1), after(start, 1));
        cache.cache_sent_packet(packet(start, 11, 2), after(start, 2));
        let (_, ticket) = cache.queue_repair(repair_seq, after(start, 3), None).unwrap();

        cache.cache_sent_packet(packet(start, 12, 4), after(start, 4));
        assert!(cache.queue_repair(repair_seq, after(start, 5), None).is_none());
        assert_eq!(
            cache
                .take_queued_repair(repair_seq, ticket)
                .map(|packet| packet.timestamp),
            Some(after(start, 4))
        );
    }

    #[test]
    fn evicted_repair_cannot_consume_a_new_request_for_the_same_sequence() {
        let start = Instant::now();
        let mut cache = RtxCache::new(10, Duration::from_secs(3));
        let seq = 10.into();
        cache.cache_sent_packet(packet(start, 10, 0), start);
        let (_, old) = cache.queue_repair(seq, after(start, 1), None).unwrap();

        cache.cache_sent_packet(packet(start, 20, 2), after(start, 2));
        assert_eq!(cache.queued_repair_size(seq, old), None);
        cache.cache_sent_packet(packet(start, 10, 3), after(start, 3));
        let (_, current) = cache.queue_repair(seq, after(start, 4), None).unwrap();

        assert_eq!(cache.queued_repair_size(seq, old), None);
        assert!(cache.take_queued_repair(seq, old).is_none());
        assert_eq!(cache.queued_repair_size(seq, current), Some(8));
        let mut replacement = packet(start, 10, 5);
        replacement.payload = vec![7; 32].into();
        cache.cache_sent_packet(replacement, after(start, 5));
        assert_eq!(cache.queued_repair_size(seq, current), Some(32));
        assert!(cache.take_queued_repair(seq, current).is_some());
        assert!(cache.take_queued_repair(seq, current).is_none());
    }

    #[test]
    fn rtx_cache_0_sized() {
        let now = Instant::now();
        let mut rtx_cache = RtxCache::new(0, Duration::from_secs(3));
        rtx_cache.cache_sent_packet(packet(now, 1, 10), after(now, 10));
        assert_eq!(
            Some(&mut packet(now, 1, 10)),
            rtx_cache.get_cached_packet_by_seq_no(1.into())
        );
        assert_eq!(
            Some(&mut packet(now, 1, 10)),
            rtx_cache.get_cached_packet_smaller_than(1000)
        );
    }

    #[test]
    fn rtx_cache_0_duration() {
        let now = Instant::now();
        let mut rtx_cache = RtxCache::new(10, Duration::from_secs(0));
        rtx_cache.cache_sent_packet(packet(now, 1, 10), after(now, 10));
        assert_eq!(None, rtx_cache.get_cached_packet_by_seq_no(1.into()));
        assert_eq!(None, rtx_cache.get_cached_packet_smaller_than(1000));
    }

    #[test]
    fn rtx_cache_1_sized() {
        let now = Instant::now();
        let mut rtx_cache = RtxCache::new(1, Duration::from_secs(3));
        rtx_cache.cache_sent_packet(packet(now, 1, 10), after(now, 10));
        assert_eq!(
            Some(&mut packet(now, 1, 10)),
            rtx_cache.get_cached_packet_by_seq_no(1.into())
        );
        assert_eq!(
            Some(&mut packet(now, 1, 10)),
            rtx_cache.get_cached_packet_smaller_than(1000)
        );
        assert_eq!(
            Some(&mut packet(now, 1, 10)),
            rtx_cache.get_cached_packet_smaller_than(25)
        );
        assert_eq!(None, rtx_cache.get_cached_packet_smaller_than(24));
        rtx_cache.cache_sent_packet(packet(now, 2, 20), after(now, 20));
        assert_eq!(
            Some(&mut packet(now, 2, 20)),
            rtx_cache.get_cached_packet_by_seq_no(2.into())
        );
    }

    #[test]
    fn rtx_cache_100_sized_backwards() {
        let now = Instant::now();
        let mut rtx_cache = RtxCache::new(100, Duration::from_secs(3));

        for i in 1..=200 {
            let seq_no = 201 - i;
            let pkt = packet(now, seq_no, (201 - i) * 10);
            let now = after(now, i * 10);
            rtx_cache.cache_sent_packet(pkt, now);
        }

        assert_eq!(
            Some(&mut packet(now, 200, 2000)),
            rtx_cache.get_cached_packet_by_seq_no(200.into())
        );
        assert_eq!(None, rtx_cache.get_cached_packet_by_seq_no(100.into()));
        assert_eq!(None, rtx_cache.get_cached_packet_by_seq_no(101.into()));
    }

    #[test]
    fn rtx_cache_eviction() {
        let now = Instant::now();
        // Cache can take all entries
        let mut rtx_cache = RtxCache::new(400, Duration::from_secs(1));
        for i in 1..=200 {
            let seq_no = i;
            let pkt = packet(now, seq_no, i * 10);
            let now = after(now, i * 10);
            rtx_cache.cache_sent_packet(pkt, now);
        }

        assert_eq!(None, rtx_cache.get_cached_packet_by_seq_no(99.into()));

        assert_eq!(
            Some(&mut packet(now, 100, 1000)),
            rtx_cache.get_cached_packet_by_seq_no(100.into())
        );
        assert_eq!(
            Some(&mut packet(now, 200, 2000)),
            rtx_cache.get_cached_packet_by_seq_no(200.into())
        );
    }
}
