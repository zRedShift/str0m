use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::pacer::{QueuePriority, QueueSnapshot};
use crate::util::not_happening;

use super::RtpPacket;
use crate::rtp_::SeqNo;

#[derive(Debug)]
struct QueuedPacket {
    packet: RtpPacket,
    // Wallclock corresponding to this packet's RTP time, not its queue time.
    media_wallclock: Instant,
}

#[derive(Debug)]
pub(crate) struct SendQueue {
    queue: VecDeque<QueuedPacket>,
    total: TotalQueue,
    last_emitted: Option<Instant>,
}

impl SendQueue {
    pub fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            total: TotalQueue::default(),
            last_emitted: None,
        }
    }

    pub fn push(&mut self, mut packet: RtpPacket, media_wallclock: Instant) {
        // Every incoming packet must be timestamped withe a handle_timeout.
        // This sentinel value indicates it is needed.
        packet.timestamp = not_happening();

        self.queue.push_back(QueuedPacket {
            packet,
            media_wallclock,
        });
    }

    pub fn handle_timeout(&mut self, now: Instant) -> usize {
        let mut admitted_bytes = 0;
        for queued in self.queue.iter_mut().rev() {
            let pkt = &mut queued.packet;
            if pkt.timestamp != not_happening() {
                // all enqueued packets are timestamped.
                break;
            } else {
                pkt.timestamp = now;
                self.total.increase(now, pkt.payload.len());
                admitted_bytes += pkt.payload.len();
            }
        }
        admitted_bytes
    }

    pub fn need_timeout(&self) -> bool {
        // Packets are timestamped contiguously from the front,
        // so checking the tail summarizes the entire queue's state.
        self.queue
            .back()
            .map(|p| p.packet.timestamp == not_happening())
            .unwrap_or_default()
    }

    pub fn peek(&mut self) -> Option<&mut RtpPacket> {
        let peeked = &mut self.queue.front_mut()?.packet;
        if peeked.timestamp == not_happening() {
            None
        } else {
            Some(peeked)
        }
    }

    pub fn pop(&mut self, now: Instant) -> Option<(RtpPacket, Instant)> {
        // Don't release packets without a timestamp.
        self.peek()?;

        // Unwrap is OK, because peek() above must have returned a value
        // for us to be here.
        let QueuedPacket {
            packet,
            media_wallclock,
        } = self.queue.pop_front().unwrap();

        // Must be timestamped
        assert!(packet.timestamp != not_happening());

        let queue_time = now - packet.timestamp;
        self.total.decrease(now, packet.payload.len(), queue_time);
        self.last_emitted = Some(now);

        Some((packet, media_wallclock))
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn last(&self) -> Option<&RtpPacket> {
        self.queue.back().map(|q| &q.packet)
    }

    pub(crate) fn snapshot(&mut self, now: Instant) -> QueueSnapshot {
        self.total.move_time_forward(now);

        QueueSnapshot {
            created_at: now,
            byte_size: self.total.unsent_size,
            packet_count: self.total.unsent_count as u32,
            total_queue_time_origin: self.total.queue_time,
            last_emitted: self.last_emitted,
            first_unsent: self
                .queue
                .iter()
                .find(|p| p.packet.timestamp != not_happening())
                .map(|p| p.packet.timestamp),
            priority: if self.total.unsent_count > 0 {
                QueuePriority::Media
            } else {
                QueuePriority::Empty
            },
        }
    }

    pub(crate) fn oldest_unpolled_enqueue_time(&self) -> Option<Instant> {
        self.queue
            .front()
            .map(|queued| queued.packet.timestamp)
            .filter(|at| *at != not_happening())
    }

    pub(crate) fn discard_unpolled_suffix(
        &mut self,
        last_serialized: Option<(SeqNo, Option<u32>)>,
        next: SeqNo,
    ) -> Option<(SeqNo, usize, usize)> {
        if self.queue.is_empty() {
            return Some((next, 0, 0));
        }
        let first = self.queue.front()?.packet.seq_no;
        if last_serialized.is_some_and(|(last, _)| !last.is_next(first)) {
            return None;
        }

        let mut expected = *first;
        let mut partial_timestamp = last_serialized.and_then(|(_, timestamp)| timestamp);
        let mut kept = 0usize;
        let mut kept_bytes = 0usize;
        let mut removed_bytes = 0usize;
        for queued in &self.queue {
            let packet = &queued.packet;
            if *packet.seq_no != expected {
                return None;
            }
            expected = expected.checked_add(1)?;
            if let Some(timestamp) = partial_timestamp {
                // Never disguise a missing tail as the end of an intact AU.
                if packet.header.timestamp != timestamp {
                    return None;
                }
                kept += 1;
                kept_bytes = kept_bytes.saturating_add(packet.payload.len());
                if packet.header.marker {
                    partial_timestamp = None;
                }
            } else {
                removed_bytes = removed_bytes.saturating_add(packet.payload.len());
            }
        }
        if expected != *next || partial_timestamp.is_some() {
            return None;
        }
        let rewind = self
            .queue
            .get(kept)
            .map_or(next, |queued| queued.packet.seq_no);
        for queued in self.queue.drain(kept..) {
            let packet = queued.packet;
            if packet.timestamp != not_happening() {
                let accounted_at = self.total.last.expect("timestamped packet was accounted");
                self.total.decrease(
                    accounted_at,
                    packet.payload.len(),
                    accounted_at - packet.timestamp,
                );
            }
        }
        Some((rewind, removed_bytes, kept_bytes))
    }

    pub(crate) fn clear(&mut self) {
        self.queue.clear();
        self.total.clear();
        self.last_emitted = None;
    }
}

// Total queue time in buffer. This lovely drawing explains how to add more time.
//
// -time--------------------------------------------------------->
//
// +--------------+
// |              |
// +--------------+
//      +---------+                          Already
//      |         |                           queued
//      +---------+                         durations
//          +-----+
//          |     |
//          +-----+
//                       +-+
//                       | |         <-----  Add next
//                       +-+                  packet
//
//
//
// +--------------+--------+
// |              |@@@@@@@@|
// +--------------+--------+
//      +---------+--------+                 The @ is
//      |         |@@@@@@@@|                  what's
//      +---------+--------+                  added
//          +-----+--------+
//          |     |@@@@@@@@|
//          +-----+--------+
//                       +-+
//                       |@|
//                       +-+
#[derive(Debug, Default)]
struct TotalQueue {
    /// Number of unsent packets.
    unsent_count: usize,
    /// The data size (bytes) of the unsent packets.
    unsent_size: usize,
    // /// When we last added some value to `queue_time`.
    // last: Option<Instant>,
    /// The total queue time of all the unsent packets.
    queue_time: Duration,
    // Timestamp of the last added packet.
    last: Option<Instant>,
}

impl TotalQueue {
    fn move_time_forward(&mut self, now: Instant) {
        if let Some(last) = self.last {
            assert!(self.unsent_count > 0);
            let from_last = now - last;
            self.queue_time += from_last * (self.unsent_count as u32);
            self.last = Some(now);
        } else {
            assert!(self.unsent_count == 0);
            assert!(self.unsent_size == 0);
            assert!(self.queue_time == Duration::ZERO);
        }
    }

    fn increase(&mut self, now: Instant, size: usize) {
        self.move_time_forward(now);
        self.unsent_count += 1;
        self.unsent_size += size;
        self.last = Some(now);
    }

    fn decrease(&mut self, now: Instant, size: usize, queue_time: Duration) {
        self.move_time_forward(now);

        self.unsent_count -= 1;
        self.unsent_size -= size;

        self.queue_time -= queue_time;

        if self.unsent_count == 0 {
            assert!(self.unsent_size == 0);
            self.queue_time = Duration::ZERO;
            self.last = None;
        }
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod test {
    use crate::rtp_::MediaTime;
    use crate::rtp_::RtpHeader;

    use super::*;

    #[test]
    fn peek_pop_no_timestamp() {
        let mut queue = SendQueue::new();

        queue.push(
            RtpPacket {
                seq_no: 0.into(),
                time: MediaTime::from_90khz(10),
                header: RtpHeader::default(),
                payload: [].into(),
                vp8_patch: None,
                timestamp: Instant::now(),
                last_sender_info: None,
                nackable: true,
            },
            Instant::now(),
        );

        assert!(queue.peek().is_none());
        assert!(queue.pop(Instant::now()).is_none());
        assert!(queue.need_timeout());

        let snapshot_at = Instant::now() + Duration::from_secs(3);
        assert_eq!(
            queue.snapshot(snapshot_at),
            QueueSnapshot {
                created_at: snapshot_at,
                packet_count: 0,
                byte_size: 0,
                total_queue_time_origin: Duration::ZERO,
                first_unsent: None,
                priority: QueuePriority::Empty,
                ..Default::default()
            }
        );
    }

    #[test]
    fn peek_pop_after_timestamp() {
        let mut queue = SendQueue::new();

        let start = Instant::now();

        let media_wallclock = start - Duration::from_secs(1);
        queue.push(
            RtpPacket {
                seq_no: 0.into(),
                time: MediaTime::from_90khz(10),
                header: RtpHeader::default(),
                payload: [42, 42].into(),
                vp8_patch: None,
                timestamp: start,
                last_sender_info: None,
                nackable: true,
            },
            media_wallclock,
        );

        queue.handle_timeout(start);

        assert!(queue.peek().is_some());
        assert!(!queue.need_timeout());

        let snapshot_at = start + Duration::from_secs(3);
        assert_eq!(
            queue.snapshot(snapshot_at),
            QueueSnapshot {
                created_at: snapshot_at,
                packet_count: 1,
                byte_size: 2,
                total_queue_time_origin: Duration::from_secs(3),
                first_unsent: Some(start),
                priority: QueuePriority::Media,
                ..Default::default()
            }
        );

        let (packet, popped_wallclock) = queue.pop(Instant::now()).unwrap();
        assert_eq!(packet.timestamp, start);
        assert_eq!(popped_wallclock, media_wallclock);
    }

    #[test]
    fn untimed_packets_are_contiguous_at_tail() {
        let mut queue = SendQueue::new();
        let start = Instant::now();

        queue.push(
            RtpPacket {
                seq_no: 0.into(),
                time: MediaTime::from_90khz(10),
                header: RtpHeader::default(),
                payload: [0; 10].into(),
                vp8_patch: None,
                timestamp: start,
                last_sender_info: None,
                nackable: true,
            },
            start,
        );
        queue.push(
            RtpPacket {
                seq_no: 1.into(),
                time: MediaTime::from_90khz(20),
                header: RtpHeader::default(),
                payload: [1; 10].into(),
                vp8_patch: None,
                timestamp: start,
                last_sender_info: None,
                nackable: true,
            },
            start,
        );
        queue.push(
            RtpPacket {
                seq_no: 2.into(),
                time: MediaTime::from_90khz(20),
                header: RtpHeader::default(),
                payload: [1; 10].into(),
                vp8_patch: None,
                timestamp: start,
                last_sender_info: None,
                nackable: true,
            },
            start,
        );

        assert!(
            queue
                .queue
                .iter()
                .all(|q| q.packet.timestamp == not_happening()),
            "expect every new packet's timestamp to start with the sentinel value"
        );
        assert!(queue.need_timeout());

        let now = start + Duration::from_millis(10);
        queue.handle_timeout(now);

        assert!(
            queue
                .queue
                .iter()
                .all(|q| q.packet.timestamp != not_happening()),
            "expect handle_timeout to have timestamped every packet"
        );
        assert!(!queue.need_timeout());
    }

    #[test]
    fn total_queue() {
        let mut total_queue = TotalQueue::default();
        let now = Instant::now();
        total_queue.increase(now, 0);
        total_queue.increase(now, 1);
        total_queue.decrease(now, 1, Duration::ZERO);
        // Doesn't panic
        total_queue.move_time_forward(now + Duration::from_millis(1));
    }
}
