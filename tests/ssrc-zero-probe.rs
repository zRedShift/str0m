use std::time::{Duration, Instant};

use str0m::bwe::{Bitrate, BweKind};
use str0m::media::{Direction, MediaKind};
use str0m::rtp::{ExtensionMap, RawPacket, RtpWrite};
use str0m::{EgressEstimateEvidence, Event, Rtc, RtcError};

mod common;
use common::{TestRtc, connect_l_r_with_rtc, init_crypto_default, progress};

#[test]
fn ordinary_pacing_ceiling_requires_an_open_nomination() -> Result<(), RtcError> {
    init_crypto_default();
    let now = Instant::now();
    let mut sender = Rtc::builder()
        .enable_bwe(Some(Bitrate::mbps(2)))
        .set_bounded_bwe_probing(true)
        .build(now);
    let cap = Some(Bitrate::kbps(550));
    assert!(!sender.bwe().set_ordinary_pacing_ceiling(1, cap));
    let (mut sender, mut receiver) = connect_l_r_with_rtc(sender, Rtc::new(now));
    run(&mut sender, &mut receiver, Duration::from_millis(250))?;
    let epoch = sender.egress_route_epoch().expect("installed live nomination");
    assert!(sender.bwe().set_ordinary_pacing_ceiling(epoch, cap));
    sender.close()?;
    assert!(!sender.bwe().set_ordinary_pacing_ceiling(epoch, cap));
    sender.disconnect();
    assert!(!sender.bwe().set_ordinary_pacing_ceiling(epoch, None));
    Ok(())
}

#[test]
fn direct_audio_only_before_media() -> Result<(), RtcError> {
    let (mut l, mut r) = peers(true);
    l.direct_api().declare_media("aud".into(), MediaKind::Audio);
    r.direct_api().declare_media("aud".into(), MediaKind::Audio);
    run(&mut l, &mut r, Duration::from_secs(2))?;
    assert_feedback_and_no_media(&l, &r);
    Ok(())
}

#[test]
fn sdp_before_media_and_after_video_removal() -> Result<(), RtcError> {
    let (mut l, mut r) = peers(false);
    let mut change = l.sdp_api();
    let mid = change.add_media(MediaKind::Video, Direction::SendOnly, None, None, None);
    let (offer, pending) = change.apply().unwrap();
    let answer = r.sdp_api().accept_offer(offer)?;
    l.sdp_api().accept_answer(pending, answer)?;
    // SDP creates a send stream eagerly. Probing must also work without it.
    let initial_ssrc = l.direct_api().stream_tx_by_mid(mid, None).unwrap().ssrc();
    l.direct_api().remove_stream_tx(initial_ssrc);
    run(&mut l, &mut r, Duration::from_secs(2))?;
    assert_feedback_and_no_media(&l, &r);

    // Start a fresh stream only after measuring capacity, with no RTX/padding setup.
    let pt = l.params_vp8().pt();
    let ssrc = 4242.into();
    let now = l.last;
    l.direct_api()
        .declare_stream_tx(ssrc, None, mid, None)
        .write_rtp(RtpWrite::new(pt, 1.into(), 90000, now, vec![1; 1000]));
    run(&mut l, &mut r, Duration::from_millis(200))?;
    assert!(r.events.iter().any(|(_, event)| matches!(event,
        Event::RtpPacket(p) if p.header.ssrc == ssrc && p.payload.len() == 1000
    )));
    assert!(l.direct_api().remove_stream_tx(ssrc));
    l.events.clear();
    r.events.clear();
    run(&mut l, &mut r, Duration::from_secs(12))?;
    assert!(probes(&l) >= 5, "probing must survive video stream removal");
    assert!(
        !r.events
            .iter()
            .any(|(_, event)| matches!(event, Event::RtpPacket(_) | Event::MediaData(_)))
    );
    Ok(())
}

#[test]
fn missing_feedback_keeps_probes_bounded() -> Result<(), RtcError> {
    let (mut l, mut r) = peers(false);
    l.direct_api().declare_media("aud".into(), MediaKind::Audio);
    r.direct_api().declare_media("aud".into(), MediaKind::Audio);
    run(&mut l, &mut r, Duration::from_secs(30))?;
    let count = probes(&l);
    assert!(count >= 5, "initial probes must not require feedback first");
    assert!(
        count < 400,
        "missing feedback caused unbounded padding: {count}"
    );
    assert!(
        !l.events.iter().any(|(_, event)| matches!(event,
            Event::Probe(probe) if probe.is_alr_probe()
        )),
        "periodic ALR probes must wait for transport feedback"
    );
    r.direct_api().enable_twcc_feedback();
    run(&mut l, &mut r, Duration::from_secs(12))?;
    assert_feedback_and_no_media(&l, &r);
    assert!(
        l.events.iter().any(|(_, event)| matches!(event,
            Event::Probe(probe) if probe.is_alr_probe()
        )),
        "ALR probing should start once feedback arrives"
    );
    Ok(())
}

#[test]
fn no_twcc_extension_no_probes() -> Result<(), RtcError> {
    common::init_log();
    init_crypto_default();
    let now = Instant::now();
    let rtc = Rtc::builder()
        .enable_bwe(Some(Bitrate::kbps(300)))
        .set_extension_map(ExtensionMap::empty())
        .enable_raw_packets(true)
        .build(now);
    let (mut l, mut r) = connect_l_r_with_rtc(rtc, Rtc::builder().build(now));
    l.direct_api().declare_media("aud".into(), MediaKind::Audio);
    r.direct_api().declare_media("aud".into(), MediaKind::Audio);
    run(&mut l, &mut r, Duration::from_secs(2))?;
    assert_eq!(probes(&l), 0);
    assert_no_twcc_estimates(&l);
    Ok(())
}

#[test]
fn bounded_video_without_twcc_paces_offered_demand_and_resumes_feedback() -> Result<(), RtcError> {
    bounded_video_without_twcc(false)
}

#[test]
fn bounded_video_without_twcc_paces_through_unpaced_audio_twcc_and_remb() -> Result<(), RtcError> {
    bounded_video_without_twcc(true)
}

fn bounded_video_without_twcc(audio_twcc: bool) -> Result<(), RtcError> {
    common::init_log();
    init_crypto_default();
    let start = Instant::now();
    let sender = Rtc::builder()
        .set_rtp_mode(true)
        .enable_raw_packets(true)
        .enable_bwe(Some(Bitrate::kbps(950)))
        .set_bounded_bwe_probing(true)
        .set_bwe_pacing_factor(1.0)
        .build(start);
    let receiver = Rtc::builder().set_rtp_mode(true).build(start);
    let (mut l, mut r) = connect_l_r_with_rtc(sender, receiver);
    l.set_forced_time_advance(Duration::from_micros(100));
    l.set_record_actual_input_clock();
    let mut change = l.sdp_api();
    let video = change.add_media(MediaKind::Video, Direction::SendOnly, None, None, None);
    let audio = audio_twcc.then(|| {
        change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None)
    });
    let (offer, pending) = change.apply().unwrap();
    let answer = r.sdp_api().accept_offer(offer)?;
    let mut audio_line = false;
    let answer = answer
        .to_sdp_string()
        .lines()
        .filter(|line| {
            if line.starts_with("m=") {
                audio_line = line.starts_with("m=audio");
            }
            !line.contains("transport-wide-cc") || (audio_twcc && audio_line)
        })
        .collect::<Vec<_>>()
        .join("\r\n")
        + "\r\n";
    l.sdp_api()
        .accept_answer(pending, str0m::change::SdpAnswer::from_sdp_string(&answer).unwrap())?;
    r.direct_api().enable_twcc_feedback();
    run(&mut l, &mut r, Duration::from_millis(100))?;
    let pt = l.params_vp8().pt();
    let audio_pt = l.params_opus().pt();
    let original_ssrc = l.direct_api().stream_tx_by_mid(video, None).unwrap().ssrc();
    let write = |l: &mut TestRtc, mid, first_seq: u64, count: u32, size, timestamp| {
        let now = l.last;
        let mut api = l.direct_api();
        let stream = api.stream_tx_by_mid(mid, None).unwrap();
        for index in 0..count {
            let seq = (first_seq + u64::from(index)).into();
            stream.write_rtp(
                RtpWrite::new(pt, seq, timestamp, now, vec![1; size]).marker(index + 1 == count),
            );
        }
    };
    let write_audio = |l: &mut TestRtc, seq: u32| {
        if let Some(audio) = audio {
            let now = l.last;
            // Synthetic 480 kb/s primary payload deliberately exceeds the
            // mixed arm's video REMB and makes shared-debt starvation visible.
            l.direct_api().stream_tx_by_mid(audio, None).unwrap().write_rtp(
                RtpWrite::new(audio_pt, u64::from(seq).into(), seq * 480, now, vec![1; 600]),
            );
        }
    };
    let sent_bytes = |l: &TestRtc, ssrc, lo, hi| {
        l.events.iter().filter_map(|(at, event)| {
            let Event::RawPacket(packet) = event else { return None };
            let RawPacket::RtpTx(header, packet) = packet.as_ref() else { return None };
            (*at >= lo && *at < hi && header.ssrc == ssrc)
                .then_some(packet.len() - header.header_len)
        }).sum::<usize>()
    };

    let first = l.last;
    write(&mut l, video, 1, 60, 1_200, 0);
    run(&mut l, &mut r, Duration::from_millis(100))?;
    let key_bytes = sent_bytes(&l, original_ssrc, first, first + Duration::from_millis(100));
    assert!((2_400..18_000).contains(&key_bytes), "one keyframe must still use the conservative seed: {key_bytes}");
    let key_sends: Vec<_> = l.events.iter().filter_map(|(at, event)| {
        matches!(event, Event::RawPacket(packet) if matches!(packet.as_ref(),
            RawPacket::RtpTx(header, _) if header.ssrc == original_ssrc && header.timestamp == 0
        )).then_some(*at)
    }).collect();
    assert!(key_sends.windows(2).any(|pair| pair[1] - pair[0] >= Duration::from_millis(3)));

    let source_start = l.last;
    for frame in 1..=170 {
        write(&mut l, video, 61 + u64::from(frame - 1) * 4, 4, 950, frame * 900);
        write_audio(&mut l, frame);
        run(&mut l, &mut r, Duration::from_millis(10))?;
    }
    let measured = sent_bytes(
        &l,
        original_ssrc,
        source_start + Duration::from_millis(900),
        source_start + Duration::from_millis(1_600),
    );
    assert!((244_000..300_000).contains(&measured), "3 Mb/s video must continue above the seed: {measured}");
    assert_eq!(probes(&l), 0);
    let unpaced_ssrc = audio.map(|mid| l.direct_api().stream_tx_by_mid(mid, None).unwrap().ssrc());
    if let Some(ssrc) = unpaced_ssrc {
        assert!(l.events.iter().any(|(_, event)| matches!(event, Event::RawPacket(packet)
            if matches!(packet.as_ref(), RawPacket::RtpTx(header, _)
                if header.ssrc == ssrc && header.ext_vals.transport_cc.is_some())
        )));
        assert!(l.events.iter().any(|(_, event)| matches!(event, Event::RawPacket(packet)
            if matches!(packet.as_ref(), RawPacket::RtcpRx(str0m::rtp::rtcp::Rtcp::Twcc(_)))
        )));
    } else {
        assert_no_twcc_estimates(&l);
    }
    assert!(!l.events.iter().any(|(_, event)| matches!(event, Event::RawPacket(packet)
        if matches!(packet.as_ref(), RawPacket::RtpTx(header, _)
            if header.has_padding || (header.ssrc == original_ssrc && header.ext_vals.transport_cc.is_some()))
    )));

    let cap = Bitrate::kbps(if audio_twcc { 32 } else { 500 });
    r.direct_api().stream_rx_by_mid(video, None).unwrap().request_remb(cap);
    run(&mut l, &mut r, Duration::from_millis(100))?;
    assert!(l.events.iter().any(|(_, event)| matches!(event,
        Event::EgressBitrateEstimate(BweKind::Remb { estimate, mid })
            if *estimate == cap && *mid == video
    )));
    let capped = l.last;
    // Enqueue more media to keep the pacer from emptying while measuring REMB.
    write(&mut l, video, 741, 45, 950, 171 * 900);
    if let Some(ssrc) = unpaced_ssrc {
        for seq in 171..301 {
            write_audio(&mut l, seq);
            run(&mut l, &mut r, Duration::from_millis(10))?;
        }
        let until = capped + Duration::from_millis(1_300);
        let video_bytes = sent_bytes(&l, original_ssrc, capped, until);
        let audio_bytes = sent_bytes(&l, ssrc, capped, until);
        assert!((1_900..7_000).contains(&video_bytes), "32 kb/s REMB must pace video without starving it: {video_bytes}");
        assert!(audio_bytes >= 72_000, "unpaced Opus must continue under a video REMB: {audio_bytes}");
    } else {
        run(&mut l, &mut r, Duration::from_millis(250))?;
        let capped_bytes = sent_bytes(&l, original_ssrc, capped, capped + Duration::from_millis(250));
        assert!((9_000..20_000).contains(&capped_bytes), "fresh scoped REMB must cap paced media: {capped_bytes}");
    }
    l.events.clear();

    let mut change = l.sdp_api();
    change.set_direction(video, Direction::Inactive);
    let feedback_video = change.add_media(MediaKind::Video, Direction::SendOnly, None, None, None);
    let (offer, pending) = change.apply().unwrap();
    let answer = r.sdp_api().accept_offer(offer)?;
    l.sdp_api().accept_answer(pending, answer)?;
    let feedback_ssrc = l.direct_api().stream_tx_by_mid(feedback_video, None).unwrap().ssrc();
    for frame in 1..=12 {
        write(&mut l, feedback_video, u64::from(frame), 1, 950, frame * 3_000);
        run(&mut l, &mut r, Duration::from_millis(35))?;
    }
    assert!(l.events.iter().any(|(_, event)| matches!(event, Event::RawPacket(packet)
        if matches!(packet.as_ref(), RawPacket::RtpTx(header, _)
            if header.ssrc == feedback_ssrc && header.ext_vals.transport_cc.is_some())
    )));
    assert!(l.events.iter().any(|(_, event)| matches!(event, Event::RawPacket(packet)
        if matches!(packet.as_ref(), RawPacket::RtcpRx(str0m::rtp::rtcp::Rtcp::Twcc(_)))
    )));
    Ok(())
}

#[test]
fn idle_capacity_collapse_and_recovery() -> Result<(), RtcError> {
    let (mut l, mut r) = peers(true);
    l.direct_api().declare_media("aud".into(), MediaKind::Audio);
    r.direct_api().declare_media("aud".into(), MediaKind::Audio);
    r.set_netem(
        netem::NetemConfig::new()
            .link(Bitrate::mbps(2), netem::DataSize::kbytes(10))
            .seed(42),
    );
    run(&mut l, &mut r, Duration::from_secs(3))?;
    assert_feedback_and_no_media(&l, &r);
    l.events.clear();
    r.set_netem(
        netem::NetemConfig::new()
            .link(Bitrate::kbps(10), netem::DataSize::kbytes(1))
            .seed(42),
    );
    run(&mut l, &mut r, Duration::from_secs(15))?;
    assert!(
        probes(&l) < 2000,
        "capacity collapse must not cause continuous probing"
    );
    l.events.clear();
    r.set_netem(
        netem::NetemConfig::new()
            .link(Bitrate::mbps(2), netem::DataSize::kbytes(10))
            .seed(42),
    );
    run(&mut l, &mut r, Duration::from_secs(20))?;
    assert_feedback_and_no_media(&l, &r);
    Ok(())
}

#[test]
fn sdp_without_transport_sequence_extension_does_not_probe() -> Result<(), RtcError> {
    let (mut l, mut r) = peers(false);
    let mut change = l.sdp_api();
    change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
    let (offer, pending) = change.apply().unwrap();
    let answer = r.sdp_api().accept_offer(offer)?;
    let sdp = answer
        .to_sdp_string()
        .lines()
        .filter(|s| !s.contains("transport-wide-cc"))
        .collect::<Vec<_>>()
        .join("\r\n")
        + "\r\n";
    l.sdp_api().accept_answer(
        pending,
        str0m::change::SdpAnswer::from_sdp_string(&sdp).unwrap(),
    )?;
    run(&mut l, &mut r, Duration::from_secs(2))?;
    assert_eq!(probes(&l), 0);
    assert_no_twcc_estimates(&l);
    Ok(())
}

#[test]
fn sdp_without_transport_feedback_does_not_probe() -> Result<(), RtcError> {
    let (mut l, mut r) = peers(false);
    let mut change = l.sdp_api();
    change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
    let (offer, pending) = change.apply().unwrap();
    let answer = r.sdp_api().accept_offer(offer)?;
    let sdp = answer
        .to_sdp_string()
        .lines()
        .filter(|s| !s.contains("transport-cc"))
        .collect::<Vec<_>>()
        .join("\r\n")
        + "\r\n";
    l.sdp_api().accept_answer(
        pending,
        str0m::change::SdpAnswer::from_sdp_string(&sdp).unwrap(),
    )?;
    run(&mut l, &mut r, Duration::from_secs(2))?;
    assert_eq!(probes(&l), 0);
    assert_no_twcc_estimates(&l);
    Ok(())
}

#[test]
fn probes_continue_while_sending_only_audio() -> Result<(), RtcError> {
    let (mut l, mut r) = peers(true);
    let mid = "aud".into();
    l.direct_api().declare_media(mid, MediaKind::Audio);
    r.direct_api().declare_media(mid, MediaKind::Audio);
    let ssrc = 4242.into();
    l.direct_api().declare_stream_tx(ssrc, None, mid, None);
    let pt = l.params_opus().pt();
    for seq in 0..400u64 {
        let now = l.last;
        l.direct_api()
            .stream_tx(&ssrc)
            .unwrap()
            .write_rtp(RtpWrite::new(
                pt,
                seq.into(),
                seq as u32 * 960,
                now,
                vec![1; 80],
            ));
        run(&mut l, &mut r, Duration::from_millis(20))?;
    }
    assert!(probes(&l) >= 5);
    assert!(r.events.iter().any(|(_, event)| matches!(event,
        Event::RtpPacket(p) if p.header.ssrc == ssrc && p.payload.len() == 80
    )));
    assert!(!r.events.iter().any(|(_, event)| matches!(event,
        Event::RtpPacket(p) if *p.header.ssrc == 0
    )));
    Ok(())
}

#[test]
fn legacy_recovery_requires_current_video_and_carries_measured_headroom() -> Result<(), RtcError> {
    legacy_recovery_revocation(false)
}

#[test]
fn legacy_recovery_withdraws_headroom_on_selected_video_pli() -> Result<(), RtcError> {
    legacy_recovery_revocation(true)
}

#[test]
fn legacy_recovery_sends_a_dedicated_train_while_video_is_backlogged() -> Result<(), RtcError> {
    let (mut l, mut r) = connected_peers();
    r.direct_api().enable_twcc_feedback();
    let audio = "aud".into();
    let video = "vid".into();
    for (mid, kind) in [(audio, MediaKind::Audio), (video, MediaKind::Video)] {
        l.direct_api().declare_media(mid, kind);
        r.direct_api().declare_media(mid, kind);
    }
    let video_ssrc = 4_243.into();
    let audio_ssrc = 4_242.into();
    l.direct_api().declare_stream_tx(video_ssrc, None, video, None);
    l.direct_api().declare_stream_tx(audio_ssrc, None, audio, None);
    let video_pt = l.params_vp8().pt();
    let audio_pt = l.params_opus().pt();
    let start = l.last;
    for seq in 1..=10u64 {
        let now = l.last;
        l.direct_api().stream_tx(&video_ssrc).unwrap().write_rtp(RtpWrite::new(
            video_pt, seq.into(), seq as u32 * 3_000, now, vec![1; 200],
        ));
        run(&mut l, &mut r, Duration::from_millis(35))?;
    }

    l.events.clear();
    let now = l.last;
    assert!(l.bwe().request_video_recovery_probe(video, video_pt, Bitrate::mbps(2), start, now));
    for seq in 11..=42u64 {
        l.direct_api().stream_tx(&video_ssrc).unwrap().write_rtp(RtpWrite::new(
            video_pt, seq.into(), seq as u32 * 3_000, now, vec![1; 1_000],
        ));
    }
    l.direct_api().stream_tx(&audio_ssrc).unwrap().write_rtp(RtpWrite::new(
        audio_pt, 1.into(), 960, now, vec![1; 80],
    ));
    run(&mut l, &mut r, Duration::from_millis(400))?;

    let sent: Vec<_> = l
        .events
        .iter()
        .filter_map(|(at, event)| {
            let Event::RawPacket(packet) = event else { return None };
            let RawPacket::RtpTx(header, _) = packet.as_ref() else { return None };
            Some((at, header.ssrc))
        })
        .collect();
    let pads: Vec<_> = sent
        .iter()
        .enumerate()
        .filter_map(|(idx, (_, ssrc))| (**ssrc == 0).then_some(idx))
        .collect();
    assert!(pads.len() >= 5, "the recovery train must complete with ordinary media queued");
    let (first, last) = (pads[0], *pads.last().unwrap());
    assert!(sent[..first].iter().any(|(_, ssrc)| *ssrc == audio_ssrc), "ready audio first");
    assert!(sent[first..=last].iter().all(|(_, ssrc)| *ssrc != video_ssrc), "one paced grant");
    assert!(sent[last + 1..].iter().any(|(_, ssrc)| *ssrc == video_ssrc), "ordinary media resumes");
    assert!(*sent[last].0 - *sent[first].0 < Duration::from_millis(40));
    assert!(
        l.current_video_egress_evidence(l.last, start, video)
            .is_some_and(|sample| sample.evidence == EgressEstimateEvidence::ProbeHeadroom),
        "the train must provide complete feedback and a subsequent primary ACK"
    );
    Ok(())
}

fn legacy_recovery_revocation(request_keyframe: bool) -> Result<(), RtcError> {
    let (mut l, mut r) = connected_peers();
    r.direct_api().enable_twcc_feedback();
    let audio = "aud".into();
    let video = "vid".into();
    for (mid, kind) in [(audio, MediaKind::Audio), (video, MediaKind::Video)] {
        l.direct_api().declare_media(mid, kind);
        r.direct_api().declare_media(mid, kind);
    }
    let audio_ssrc = 4242.into();
    let video_ssrc = 4243.into();
    l.direct_api().declare_stream_tx(audio_ssrc, None, audio, None);
    l.direct_api().declare_stream_tx(video_ssrc, None, video, None);
    let audio_pt = l.params_opus().pt();
    let video_pt = l.params_vp8().pt();
    let start = l.last;
    for seq in 1..=10u64 {
        let now = l.last;
        l.direct_api().stream_tx(&audio_ssrc).unwrap().write_rtp(RtpWrite::new(
            audio_pt, seq.into(), seq as u32 * 960, now, vec![1; 80],
        ));
        run(&mut l, &mut r, Duration::from_millis(20))?;
    }
    assert_eq!(probes(&l), 0);
    let now = l.last;
    assert!(!l.bwe().request_video_recovery_probe(video, video_pt, Bitrate::mbps(2), start, now));
    assert!(!l.bwe().request_video_recovery_probe(audio, audio_pt, Bitrate::mbps(2), start, now));
    for seq in 1..=10u64 {
        let now = l.last;
        l.direct_api().stream_tx(&video_ssrc).unwrap().write_rtp(RtpWrite::new(
            video_pt, seq.into(), seq as u32 * 3_000, now, vec![1; 200],
        ));
        run(&mut l, &mut r, Duration::from_millis(35))?;
    }
    let now = l.last;
    assert_eq!(probes(&l), 0, "legacy must not initiate startup probes");
    assert!(!l.bwe().request_video_recovery_probe(video, video_pt, Bitrate::mbps(2), now, now));
    assert!(!l.bwe().request_video_recovery_probe(video, audio_pt, Bitrate::mbps(2), start, now));
    assert!(l.bwe().request_video_recovery_probe(video, video_pt, Bitrate::mbps(2), start, now));
    assert!(!l.bwe().request_video_recovery_probe(video, video_pt, Bitrate::mbps(2), start, now));
    run(&mut l, &mut r, Duration::from_millis(400))?;
    assert!(probes(&l) >= 5, "selected recovery cluster was not transmitted");
    assert!(r.events.iter().any(|(_, event)| matches!(event,
        Event::RawPacket(packet) if matches!(packet.as_ref(), RawPacket::RtpRx(header, _)
            if *header.ssrc == 0 && header.ext_vals.mid == Some(video) && header.payload_type == video_pt)
    )));
    assert!(!l.current_video_egress_evidence(l.last, start, video).is_some_and(|sample| {
        sample.evidence == EgressEstimateEvidence::ProbeHeadroom
    }), "padding feedback must wait for a new selected primary ACK");
    let now = l.last;
    l.direct_api().stream_tx(&video_ssrc).unwrap().write_rtp(RtpWrite::new(
        video_pt, 11u64.into(), 33_000, now, vec![1; 200],
    ));
    run(&mut l, &mut r, Duration::from_millis(100))?;
    let now = l.last;
    let measured = l.current_video_egress_evidence(now, start, video).unwrap();
    assert_eq!(measured.evidence, EgressEstimateEvidence::ProbeHeadroom);
    if request_keyframe {
        let receiver = 7642.into();
        r.direct_api().send_pli_feedback(receiver, audio_ssrc);
        run(&mut l, &mut r, Duration::from_millis(100))?;
        assert!(l.current_video_egress_evidence(l.last, start, video).is_some_and(|sample| {
            sample.evidence == EgressEstimateEvidence::ProbeHeadroom
        }), "feedback for another MID must not revoke the video proof");

        r.direct_api().send_pli_feedback(receiver, video_ssrc);
        run(&mut l, &mut r, Duration::from_millis(100))?;
        assert!(l.events.iter().any(|(_, event)| matches!(
            event, Event::KeyframeRequest(request) if request.mid == video
        )));
    } else {
        l.bwe().cancel_video_recovery_probe();
    }
    let now = l.last;
    assert!(!l.current_video_egress_evidence(now, start, video).is_some_and(|sample| {
        sample.evidence == EgressEstimateEvidence::ProbeHeadroom
    }));
    assert!(!l.bwe().request_video_recovery_probe(video, video_pt, Bitrate::mbps(2), start, now),
        "cancel must preserve the route's probe cooldown");
    Ok(())
}

#[test]
fn renegotiating_inactive_signals_probe_state_transitions() -> Result<(), RtcError> {
    let (mut l, mut r) = peers(true);
    let mut change = l.sdp_api();
    let mid = change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
    let (offer, pending) = change.apply().unwrap();
    let answer = r.sdp_api().accept_offer(offer)?;
    l.sdp_api().accept_answer(pending, answer)?;
    run(&mut l, &mut r, Duration::from_secs(2))?;
    assert!(probes(&l) > 0);
    let last_estimate = l
        .events
        .iter()
        .rev()
        .find_map(|(_, event)| match event {
            Event::EgressBitrateEstimate(BweKind::Twcc {
                estimate,
                can_probe: true,
            }) => Some(*estimate),
            _ => None,
        })
        .unwrap();
    assert!(last_estimate > Bitrate::kbps(300));

    let mut change = l.sdp_api();
    change.set_direction(mid, Direction::Inactive);
    let (offer, pending) = change.apply().unwrap();
    let answer = r.sdp_api().accept_offer(offer)?;
    l.sdp_api().accept_answer(pending, answer)?;
    l.events.clear();
    run(&mut l, &mut r, Duration::from_secs(2))?;
    assert_eq!(probes(&l), 0);
    let estimates: Vec<_> = l
        .events
        .iter()
        .filter_map(|(_, event)| match event {
            Event::EgressBitrateEstimate(kind) => Some(kind),
            _ => None,
        })
        .collect();
    assert_eq!(
        estimates,
        vec![&BweKind::Twcc {
            estimate: last_estimate,
            can_probe: false,
        }]
    );
    l.events.clear();

    let mut change = l.sdp_api();
    change.set_direction(mid, Direction::SendOnly);
    let (offer, pending) = change.apply().unwrap();
    let answer = r.sdp_api().accept_offer(offer)?;
    l.sdp_api().accept_answer(pending, answer)?;
    run(&mut l, &mut r, Duration::from_millis(10))?;
    assert!(l.events.iter().any(|(_, event)| matches!(
        event,
        Event::EgressBitrateEstimate(BweKind::Twcc {
            can_probe: true,
            ..
        })
    )));
    Ok(())
}

#[test]
fn video_padding_before_srtp_does_not_spin() -> Result<(), RtcError> {
    init_crypto_default();
    let now = Instant::now();
    let mut l = Rtc::builder()
        .enable_bwe(Some(Bitrate::kbps(300)))
        .build(now);
    let mut r = Rtc::builder().build(now);
    let mut change = l.sdp_api();
    change.add_media(MediaKind::Video, Direction::SendOnly, None, None, None);
    let (offer, pending) = change.apply().unwrap();
    let answer = r.sdp_api().accept_offer(offer)?;
    l.sdp_api().accept_answer(pending, answer)?;
    l.bwe().set_bitrate(Bitrate::mbps(1), Bitrate::mbps(2));

    // Drain immediate work without advancing the supplied clock. There are no
    // SRTP keys yet, so unsendable padding must not keep the deadline at `now`.
    for _ in 0..100 {
        l.handle_input(str0m::Input::Timeout(now))?;
        match l.poll_output()? {
            str0m::Output::Timeout(deadline) if deadline > now => return Ok(()),
            str0m::Output::Event(Event::EgressBitrateEstimate(BweKind::Twcc { .. })) => {
                panic!("TWCC estimate before SRTP readiness")
            }
            str0m::Output::Transmit(_) => panic!("no candidates or keys have been installed"),
            _ => {}
        }
    }
    panic!("padding before SRTP readiness kept requesting immediate timeouts");
}

#[test]
fn video_without_twcc_does_not_hide_audio_probe_source() -> Result<(), RtcError> {
    for remove_extension in [false, true] {
        let (mut l, mut r) = peers(false);
        let mut change = l.sdp_api();
        change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
        change.add_media(MediaKind::Video, Direction::SendOnly, None, None, None);
        let (offer, pending) = change.apply().unwrap();
        let answer = r.sdp_api().accept_offer(offer)?;
        let mut video = false;
        let sdp = answer
            .to_sdp_string()
            .lines()
            .filter(|line| {
                if line.starts_with("m=") {
                    video = line.starts_with("m=video");
                }
                // Keep RTX negotiated for video, but negotiate TWCC feedback only on audio.
                !(video
                    && (line.contains("transport-cc")
                        || (remove_extension && line.contains("transport-wide-cc"))))
            })
            .collect::<Vec<_>>()
            .join("\r\n")
            + "\r\n";
        l.sdp_api().accept_answer(
            pending,
            str0m::change::SdpAnswer::from_sdp_string(&sdp).unwrap(),
        )?;
        run(&mut l, &mut r, Duration::from_secs(2))?;
        assert!(
            l.events.iter().any(|(_, event)| matches!(event,
                Event::EgressBitrateEstimate(BweKind::Twcc { estimate: rate, can_probe: true })
            if *rate > Bitrate::kbps(300)
            )),
            "video RTX without TWCC must not prevent capacity discovery on audio"
        );
        assert_feedback_and_no_media(&l, &r);
    }
    Ok(())
}

#[test]
fn negotiated_video_rtx_remains_preferred_over_audio_fallback() -> Result<(), RtcError> {
    let (mut l, mut r) = peers(false);
    let mut change = l.sdp_api();
    change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
    change.add_media(MediaKind::Video, Direction::SendOnly, None, None, None);
    let (offer, pending) = change.apply().unwrap();
    let answer = r.sdp_api().accept_offer(offer)?;
    l.sdp_api().accept_answer(pending, answer)?;
    run(&mut l, &mut r, Duration::from_secs(2))?;
    assert_eq!(
        probes(&l),
        0,
        "negotiated video RTX should supply probe padding"
    );
    assert!(l.events.iter().any(|(_, event)| matches!(event,
        Event::EgressBitrateEstimate(BweKind::Twcc { estimate: rate, can_probe: true })
            if *rate > Bitrate::kbps(300)
    )));
    Ok(())
}

#[test]
fn readiness_emits_initial_estimate_without_feedback() -> Result<(), RtcError> {
    let (mut l, mut r) = peers(false);
    run(&mut l, &mut r, Duration::from_secs(1))?;
    assert_no_twcc_estimates(&l);
    l.direct_api().declare_media("aud".into(), MediaKind::Audio);
    r.direct_api().declare_media("aud".into(), MediaKind::Audio);
    run(&mut l, &mut r, Duration::from_millis(10))?;
    let first = l.events.iter().find_map(|(_, event)| match event {
        Event::EgressBitrateEstimate(BweKind::Twcc {
            estimate: rate,
            can_probe: true,
        }) => Some(*rate),
        _ => None,
    });
    assert_eq!(first, Some(Bitrate::kbps(300)));
    Ok(())
}

fn assert_no_twcc_estimates(rtc: &TestRtc) {
    assert!(
        !rtc.events
            .iter()
            .any(|(_, event)| matches!(event, Event::EgressBitrateEstimate(BweKind::Twcc { .. })))
    );
}

fn peers(feedback: bool) -> (TestRtc, TestRtc) {
    let (mut l, mut r) = connected_peers();
    l.bwe().set_bitrate(Bitrate::ZERO, Bitrate::mbps(2));
    if feedback {
        r.direct_api().enable_twcc_feedback();
    }
    (l, r)
}

fn connected_peers() -> (TestRtc, TestRtc) {
    common::init_log();
    init_crypto_default();
    let now = Instant::now();
    let l = Rtc::builder()
        .set_rtp_mode(true)
        .enable_raw_packets(true)
        .enable_bwe(Some(Bitrate::kbps(300)))
        .build(now);
    let r = Rtc::builder()
        .set_rtp_mode(true)
        .enable_raw_packets(true)
        .build(now);
    let (mut l, mut r) = connect_l_r_with_rtc(l, r);
    l.set_forced_time_advance(Duration::from_micros(100));
    r.set_forced_time_advance(Duration::from_micros(100));
    (l, r)
}

fn run(l: &mut TestRtc, r: &mut TestRtc, duration: Duration) -> Result<(), RtcError> {
    let end = l.last + duration;
    let mut iterations = 0;
    while l.last < end {
        progress(l, r)?;
        iterations += 1;
        assert!(
            iterations < 100_000,
            "empty queues must not spin on an expired timeout"
        );
    }
    Ok(())
}

fn probes(rtc: &TestRtc) -> usize {
    rtc.events
        .iter()
        .filter(|(_, event)| {
            matches!(event,
                Event::RawPacket(p) if matches!(p.as_ref(), RawPacket::RtpTx(h, _) if *h.ssrc == 0)
            )
        })
        .count()
}

fn assert_feedback_and_no_media(l: &TestRtc, r: &TestRtc) {
    assert!(probes(l) >= 5, "SSRC 0 probe cluster was not sent");
    assert!(
        l.events.iter().any(|(_, event)| matches!(event,
            Event::EgressBitrateEstimate(BweKind::Twcc { estimate: rate, can_probe: true })
            if *rate > Bitrate::kbps(300)
        )),
        "probe feedback should measure capacity above the initial estimate"
    );
    assert!(r.events.iter().any(|(_, event)| matches!(event,
        Event::RawPacket(p) if matches!(p.as_ref(), RawPacket::RtpRx(h, payload)
            if *h.ssrc == 0 && h.has_padding && h.ext_vals.transport_cc.is_some() && payload.is_empty())
    )), "receiver must decrypt and strip probe padding");
    assert!(
        !r.events
            .iter()
            .any(|(_, event)| matches!(event, Event::RtpPacket(_) | Event::MediaData(_))),
        "probes must not be delivered as media"
    );
}
