//! Isolated timing proof through the actual Rtc poll/RTCP path.
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use str0m::media::{Direction, MediaKind, MediaTime};
use str0m::rtp::RawPacket;
use str0m::rtp::rtcp::Rtcp;
use str0m::{Rtc, RtcError};

mod common;
use common::{Peer, TestRtc, init_crypto_default, negotiate, progress};

#[test]
fn valid_startup_audio_sr_reaches_peer_then_returns_to_regular_cadence() -> Result<(), RtcError> {
    init_crypto_default();
    let now = Instant::now();
    let mut l = TestRtc::new_with_rtc(
        Peer::Left.span(),
        Rtc::builder()
            .enable_raw_packets(true)
            .set_valid_startup_sender_reports(true)
            .build(now),
    );
    let mut r = TestRtc::new_with_rtc(
        Peer::Right.span(),
        Rtc::builder().enable_raw_packets(true).build(now),
    );
    l.set_forced_time_advance(Duration::from_millis(1));
    r.set_forced_time_advance(Duration::from_millis(1));
    l.set_record_actual_input_clock();
    r.set_record_actual_input_clock();
    l.add_host_candidate((Ipv4Addr::new(192, 0, 2, 1), 1000).into());
    r.add_host_candidate((Ipv4Addr::new(192, 0, 2, 2), 2000).into());

    let mid = negotiate(&mut l, &mut r, |change| {
        change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None)
    });
    for _ in 0..10_000 {
        if l.is_connected() && r.is_connected() {
            break;
        }
        progress(&mut l, &mut r)?;
    }
    assert!(l.is_connected() && r.is_connected());

    // No media for > one regular audio report interval after connecting. This
    // catches a pre-media SR even if it was scheduled before ICE/DTLS.
    let media_start = l.last.max(r.last) + Duration::from_secs(6);
    while l.last.min(r.last) < media_start {
        progress(&mut l, &mut r)?;
    }
    assert!(!l.events.iter().any(|(_, event)| matches!(
        event.as_raw_packet(),
        Some(RawPacket::RtcpTx(Rtcp::SenderReport(_)))
    )));

    let pt = l.params_opus().pt();
    let mut frame = 0_u64;
    let end = media_start + Duration::from_millis(12_500);
    while l.last.min(r.last) < end {
        let frame_ms = frame * 20;
        let wallclock = media_start + Duration::from_millis(frame_ms);
        if l.last >= wallclock {
            let media_time = MediaTime::from_millis(frame_ms + 100);
            l.writer(mid)
                .unwrap()
                .write(pt, wallclock, media_time, [1_u8; 80])?;
            frame += 1;
        }
        progress(&mut l, &mut r)?;
    }
    assert!(frame > 600);

    let (first_rtp_at, ssrc) = l
        .events
        .iter()
        .find_map(|(at, event)| match event.as_raw_packet() {
            Some(RawPacket::RtpTx(header, _)) if !header.has_padding => Some((*at, header.ssrc)),
            _ => None,
        })
        .expect("regular audio RTP was transmitted");
    let sent: Vec<_> = l
        .events
        .iter()
        .filter_map(|(at, event)| match event.as_raw_packet() {
            Some(RawPacket::RtcpTx(Rtcp::SenderReport(report)))
                if report.sender_info.ssrc == ssrc =>
            {
                Some((*at, report.sender_info))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        sent.len(),
        4,
        "expected startup 0/1.2s, then regular 6.2/11.2s"
    );
    assert!(sent[0].0 >= first_rtp_at);
    assert!(sent[0].0 - first_rtp_at < Duration::from_millis(100));
    assert!(sent[0].1.sender_packet_count > 0);
    assert!(sent[0].1.rtp_time.numer() >= 4800);
    for (pair, interval) in sent.windows(2).zip([1200, 5000, 5000]) {
        let elapsed = pair[1]
            .1
            .ntp_time
            .duration_since(pair[0].1.ntp_time)
            .unwrap();
        assert!(elapsed >= Duration::from_millis(interval));
        assert!(elapsed < Duration::from_millis(interval + 100));
        assert!(pair[1].1.rtp_time.numer() > pair[0].1.rtp_time.numer());
        assert!(pair[1].1.sender_packet_count > pair[0].1.sender_packet_count);
    }

    // Confirm actual SRTCP transport and parse, not just the creation queue.
    let received: Vec<_> = r
        .events
        .iter()
        .filter_map(|(_, event)| match event.as_raw_packet() {
            Some(RawPacket::RtcpRx(Rtcp::SenderReport(report)))
                if report.sender_info.ssrc == ssrc =>
            {
                Some(report.sender_info)
            }
            _ => None,
        })
        .collect();
    assert_eq!(received.len(), sent.len());
    for (remote, (_, local)) in received.iter().zip(&sent) {
        assert_eq!(
            remote.rtp_time.numer() as u32,
            local.rtp_time.numer() as u32
        );
        assert_eq!(remote.sender_packet_count, local.sender_packet_count);
        assert_eq!(remote.sender_octet_count, local.sender_octet_count);
    }
    Ok(())
}
