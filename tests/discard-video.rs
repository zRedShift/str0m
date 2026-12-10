use std::net::Ipv4Addr;
use std::time::Duration;

use str0m::media::{Direction, MediaKind, MediaTime, Rid, Simulcast, SimulcastLayer};
use str0m::net::Receive;
use str0m::rtp::{RawPacket, rtcp::Rtcp};
use str0m::{Event, Input, Output, RtcError};

mod common;
use common::{Peer, TestRtc, init_crypto_default, init_log, negotiate, progress};

#[test]
fn discard_packetized_and_pending_video_without_receiver_loss() -> Result<(), RtcError> {
    init_log();
    init_crypto_default();
    let mut l = TestRtc::new_with_config(Peer::Left, |c| c.enable_raw_packets(true));
    let mut r = TestRtc::new_with_config(Peer::Right, |c| c.enable_raw_packets(true));

    l.add_host_candidate((Ipv4Addr::new(1, 1, 1, 1), 1000).into());
    r.add_host_candidate((Ipv4Addr::new(2, 2, 2, 2), 2000).into());
    let (retired, retained, audio) = negotiate(&mut l, &mut r, |change| {
        let video = change.add_media(MediaKind::Video, Direction::SendOnly, None, None, None);
        let other = change.add_media(MediaKind::Video, Direction::SendOnly, None, None, None);
        let audio = change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
        (video, other, audio)
    });
    let connect_deadline = l.last + Duration::from_secs(2);
    while (!l.is_connected() || !r.is_connected()) && l.last < connect_deadline {
        progress(&mut l, &mut r)?;
    }
    assert!(l.is_connected() && r.is_connected());

    let pt = l.params_vp8().pt();
    let pt_audio = l.params_opus().pt();
    let frame = vec![0x10; 300];
    let prefix = vec![0x10; 4000];
    let wallclock = l.last.max(r.last);
    l.handle_input(Input::Timeout(wallclock))?;
    let old_sample_time = wallclock - Duration::from_secs(5);
    l.writer(retired).unwrap().write(
        pt,
        old_sample_time,
        MediaTime::from_90khz(4_500),
        prefix.clone(),
    )?;
    assert_eq!(
        l.oldest_unpolled_video_enqueue_time(retired, None),
        Some(wallclock)
    );
    l.handle_input(Input::Timeout(wallclock))?;
    let mut serialized_prefix = false;
    for _ in 0..32 {
        let output = l.poll_output()?;
        match output {
            Output::Transmit(transmit) => {
                let contents = transmit.contents.as_ref();
                let first_video = contents.len() >= 12
                    && contents[0] >> 6 == 2
                    && contents[1] & 0x7f == *pt
                    && contents[4..8] == 4_500_u32.to_be_bytes();
                r.handle_input(Input::Receive(
                    wallclock,
                    Receive {
                        proto: transmit.proto,
                        source: transmit.source,
                        destination: transmit.destination,
                        contents: contents.try_into()?,
                    },
                ))?;
                if first_video {
                    assert_eq!(contents[1] & 0x80, 0);
                    serialized_prefix = true;
                    break;
                }
            }
            Output::Timeout(_) => break,
            Output::Event(_) => {}
        }
    }
    assert!(
        serialized_prefix,
        "serialize only the beginning of the preceding AU"
    );
    l.last = wallclock;
    r.last = wallclock;
    let packetized_frame = vec![0x10; 4000];
    l.writer(retired).unwrap().write(
        pt,
        wallclock,
        MediaTime::from_90khz(9_000),
        packetized_frame,
    )?;
    // Packetize the AU without polling the resulting RTP output.
    l.handle_input(Input::Timeout(wallclock))?;
    assert!(
        l.direct_api()
            .stream_tx_by_mid(retired, None)
            .and_then(|stream| stream.queue_info())
            .is_some_and(|queue| queue.packet_count() >= 3),
        "the discarded prefix must already have RTP sequence numbers",
    );

    l.writer(retired).unwrap().write(
        pt,
        wallclock,
        MediaTime::from_90khz(13_500),
        frame.clone(),
    )?;
    l.writer(retained).unwrap().write(
        pt,
        wallclock,
        MediaTime::from_90khz(18_000),
        frame.clone(),
    )?;
    l.writer(audio)
        .unwrap()
        .write(pt_audio, wallclock, MediaTime::from_millis(20), [1_u8; 80])?;

    assert_eq!(l.oldest_unpolled_video_enqueue_time(audio, None), None);
    assert_eq!(
        l.oldest_unpolled_video_enqueue_time(retired, None),
        Some(wallclock)
    );
    assert_eq!(l.writer(audio).unwrap().discard_unsent_video(), None);
    assert!(
        l.writer(retired)
            .unwrap()
            .discard_unsent_video()
            .is_some_and(|(bytes, retained)| bytes >= 4300 && retained >= 2000),
        "retire both packetized RTP and the pending frame",
    );
    assert!(
        l.writer(retired)
            .unwrap()
            .discard_unsent_video()
            .is_some_and(|(bytes, retained)| bytes == 0 && retained >= 2000),
    );
    assert_eq!(
        l.oldest_unpolled_video_enqueue_time(retired, None),
        Some(wallclock)
    );
    assert_eq!(
        l.oldest_unpolled_video_enqueue_time(retained, None),
        Some(wallclock)
    );
    l.writer(retired)
        .unwrap()
        .write(pt, wallclock, MediaTime::from_90khz(27_000), frame)?;

    let until = l.last + Duration::from_secs(2);
    while l.last < until {
        progress(&mut l, &mut r)?;
    }
    let received: Vec<_> = r
        .events
        .iter()
        .filter_map(|(_, event)| match event {
            Event::MediaData(data) => Some(data),
            _ => None,
        })
        .collect();
    let video: Vec<_> = received.iter().filter(|data| data.mid == retired).collect();
    assert_eq!(video.len(), 2);
    assert_eq!(video[0].time.numer(), 4_500);
    assert_eq!(&*video[0].data, prefix);
    assert_eq!(video[1].time.numer(), 27_000);
    assert!(video[1].contiguous);
    assert!(
        video[0]
            .seq_range
            .end()
            .is_next(*video[1].seq_range.start())
    );
    assert_eq!(
        received.iter().filter(|data| data.mid == retained).count(),
        1
    );
    assert_eq!(received.iter().filter(|data| data.mid == audio).count(), 1);
    let mut reports = 0;
    for (_, event) in &r.events {
        match event.as_raw_packet() {
            Some(RawPacket::RtcpTx(Rtcp::Nack(_))) => panic!("discard caused a NACK"),
            Some(RawPacket::RtcpTx(Rtcp::Twcc(twcc))) => {
                for (_, _, arrival) in twcc.clone().into_iter(r.start, 0.into()) {
                    reports += 1;
                    assert!(arrival.is_some(), "discard caused a false TWCC loss");
                }
            }
            _ => {}
        }
    }
    assert!(reports >= 4, "all four packets should receive feedback");
    Ok(())
}

#[test]
fn discard_video_requires_exact_simulcast_rid() -> Result<(), RtcError> {
    init_crypto_default();
    let mut l = TestRtc::new_with_config(Peer::Left, |c| c);
    let mut r = TestRtc::new_with_config(Peer::Right, |c| c);
    l.add_host_candidate((Ipv4Addr::new(1, 1, 1, 1), 1000).into());
    r.add_host_candidate((Ipv4Addr::new(2, 2, 2, 2), 2000).into());
    let mut simulcast = Simulcast::new();
    simulcast.add_send_layer(SimulcastLayer::new("lo"));
    simulcast.add_send_layer(SimulcastLayer::new("hi"));
    let mid = negotiate(&mut l, &mut r, |change| {
        change.add_media(
            MediaKind::Video,
            Direction::SendOnly,
            None,
            None,
            Some(simulcast.clone()),
        )
    });
    let connect_deadline = l.last + Duration::from_secs(2);
    while (!l.is_connected() || !r.is_connected()) && l.last < connect_deadline {
        progress(&mut l, &mut r)?;
    }
    assert!(l.is_connected() && r.is_connected());
    let pt = l.params_vp8().pt();
    let wallclock = l.last;
    let low = Rid::from("lo");
    let high = Rid::from("hi");
    l.writer(mid).unwrap().rid(low).write(
        pt,
        wallclock,
        MediaTime::from_90khz(9_000),
        vec![0x10; 4000],
    )?;
    l.handle_input(Input::Timeout(wallclock))?;
    assert!(
        l.direct_api()
            .stream_tx_by_mid(mid, Some(low))
            .and_then(|stream| stream.queue_info())
            .is_some_and(|queue| queue.packet_count() >= 3),
    );
    l.writer(mid).unwrap().rid(high).write(
        pt,
        wallclock,
        MediaTime::from_90khz(9_000),
        vec![0x10; 300],
    )?;
    assert_eq!(l.writer(mid).unwrap().discard_unsent_video(), None);
    assert_eq!(
        l.writer(mid)
            .unwrap()
            .rid(Rid::from("other"))
            .discard_unsent_video(),
        None
    );
    assert_eq!(
        l.oldest_unpolled_video_enqueue_time(mid, Some(high)),
        Some(wallclock)
    );
    assert!(
        l.writer(mid)
            .unwrap()
            .rid(low)
            .discard_unsent_video()
            .is_some_and(|(bytes, retained)| bytes >= 4000 && retained == 0)
    );
    let until = l.last + Duration::from_millis(200);
    while l.last < until {
        progress(&mut l, &mut r)?;
    }
    let layers: Vec<_> = r
        .events
        .iter()
        .filter_map(|(_, event)| match event {
            Event::MediaData(data) => data.rid,
            _ => None,
        })
        .collect();
    assert_eq!(layers, [high]);
    Ok(())
}
