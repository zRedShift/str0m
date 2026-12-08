use std::time::Instant;
use str0m::Rtc;
use str0m::media::{Direction, Media, MediaKind, Mid};

fn assert_media_sdp(sdp: &str, media: &Media) {
    let section = sdp
        .split("\r\nm=")
        .find(|s| s.lines().any(|l| l == format!("a=mid:{}", media.mid())))
        .unwrap();
    let msid = format!("{} {}", media.stream_id(), media.track_id());
    assert!(section.lines().any(|l| l == format!("a=msid:{msid}")));
    assert!(
        section
            .lines()
            .any(|line| line.starts_with("a=ssrc:") && line.contains(&format!(" msid:{msid}")))
    );
    assert!(
        section.lines().any(|line| line.starts_with("a=ssrc:")
            && line.contains(&format!(" cname:{}", media.cname())))
    );
}

fn assert_stream_group(group: bool) {
    let mut offering = Rtc::new(Instant::now());
    let mut answerer = Rtc::new(Instant::now());
    let mut change = offering.sdp_api();
    let audio = change.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
    let video = change.add_media(MediaKind::Video, Direction::RecvOnly, None, None, None);
    let other = change.add_media(MediaKind::Video, Direction::RecvOnly, None, None, None);
    let inbound = change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
    let (offer, pending) = change.apply().unwrap();
    let answer = if group {
        answerer
            .sdp_api()
            .accept_offer_with_local_stream_group(
                offer,
                &[Mid::from("absent"), audio, video, inbound, audio],
            )
            .unwrap()
    } else {
        answerer.sdp_api().accept_offer(offer).unwrap()
    };
    let audio_media = answerer.media(audio).unwrap();
    let video_media = answerer.media(video).unwrap();
    let other_media = answerer.media(other).unwrap();
    let inbound_media = answerer.media(inbound).unwrap();
    assert_eq!(audio_media.stream_id() == video_media.stream_id(), group);
    assert_ne!(audio_media.track_id(), video_media.track_id());
    assert_ne!(audio_media.stream_id(), other_media.stream_id());
    assert_ne!(audio_media.stream_id(), inbound_media.stream_id());
    assert!(audio_media.direction().is_sending() && video_media.direction().is_sending());
    assert!(!inbound_media.direction().is_sending());
    let sdp = answer.to_sdp_string();
    for media in [audio_media, video_media, other_media] {
        assert_media_sdp(&sdp, media);
    }
    offering.sdp_api().accept_answer(pending, answer).unwrap();
}

#[test]
fn default_answer_streams_remain_distinct() {
    assert_stream_group(false);
}
#[test]
fn opt_in_groups_selected_local_senders_only() {
    assert_stream_group(true);
}

#[test]
fn reoffer_groups_existing_senders_preserving_track_and_cname() {
    let mut offering = Rtc::new(Instant::now());
    let mut answerer = Rtc::new(Instant::now());
    let mut change = offering.sdp_api();
    let audio = change.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
    let video = change.add_media(MediaKind::Video, Direction::RecvOnly, None, None, None);
    let (offer, pending) = change.apply().unwrap();
    let answer = answerer.sdp_api().accept_offer(offer).unwrap();
    offering.sdp_api().accept_answer(pending, answer).unwrap();
    let old_audio = answerer.media(audio).unwrap();
    let a_track = old_audio.track_id().to_owned();
    let a_cname = old_audio.cname().to_owned();
    let old_video = answerer.media(video).unwrap();
    let v_track = old_video.track_id().to_owned();
    let v_cname = old_video.cname().to_owned();
    let group_id = old_video.stream_id().to_owned();
    assert_ne!(old_audio.stream_id(), group_id);
    let mut change = offering.sdp_api();
    let extra = change.add_media(MediaKind::Video, Direction::RecvOnly, None, None, None);
    let (offer, pending) = change.apply().unwrap();
    let answer = answerer
        .sdp_api()
        .accept_offer_with_local_stream_group(offer, &[video, audio])
        .unwrap();
    let a = answerer.media(audio).unwrap();
    let v = answerer.media(video).unwrap();
    let e = answerer.media(extra).unwrap();
    assert_eq!(a.stream_id(), group_id);
    assert_eq!(v.stream_id(), group_id);
    assert_ne!(e.stream_id(), group_id);
    assert_eq!(
        (a.track_id(), a.cname()),
        (a_track.as_str(), a_cname.as_str())
    );
    assert_eq!(
        (v.track_id(), v.cname()),
        (v_track.as_str(), v_cname.as_str())
    );
    let sdp = answer.to_sdp_string();
    for m in [a, v, e] {
        assert_media_sdp(&sdp, m)
    }
    offering.sdp_api().accept_answer(pending, answer).unwrap();
    let mut change = offering.sdp_api();
    change.add_media(MediaKind::Video, Direction::RecvOnly, None, None, None);
    let (offer, pending) = change.apply().unwrap();
    let answer = answerer.sdp_api().accept_offer(offer).unwrap();
    assert_eq!(answerer.media(audio).unwrap().stream_id(), group_id);
    assert_eq!(answerer.media(video).unwrap().stream_id(), group_id);
    offering.sdp_api().accept_answer(pending, answer).unwrap();
}

#[test]
fn rejected_first_mid_cannot_anchor_group() {
    use str0m::format::Codec;
    let mut offering = Rtc::new(Instant::now());
    let mut answerer = Rtc::builder()
        .clear_codecs()
        .enable_opus(true, false)
        .enable_h264(true)
        .build(Instant::now());
    let vp8 = offering
        .codec_config()
        .params()
        .iter()
        .find(|p| p.spec().codec == Codec::Vp8)
        .unwrap()
        .pt();
    let mut change = offering.sdp_api();
    let rejected = change.add_media(MediaKind::Video, Direction::RecvOnly, None, None, None);
    let audio = change.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
    let video = change.add_media(MediaKind::Video, Direction::RecvOnly, None, None, None);
    let (mut offer, _pending) = change.apply().unwrap();
    offer.retain_media_payload_types(rejected, &[vp8]).unwrap();
    let answer = answerer
        .sdp_api()
        .accept_offer_with_local_stream_group(offer, &[rejected, audio, video])
        .unwrap();
    let a = answerer.media(audio).unwrap();
    let v = answerer.media(video).unwrap();
    assert_eq!(a.stream_id(), v.stream_id());
    if let Some(r) = answerer.media(rejected) {
        assert_ne!(a.stream_id(), r.stream_id());
    }
    let sdp = answer.to_sdp_string();
    let section = sdp
        .split("\r\nm=")
        .find(|s| s.lines().any(|l| l == format!("a=mid:{rejected}")))
        .unwrap();
    assert_eq!(
        section.lines().next().unwrap().split_whitespace().nth(1),
        Some("0")
    );
}
