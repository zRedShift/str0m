use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::format::Codec;
use crate::rtp_::{Mid, Pt};

mod data;
#[cfg(test)]
pub(crate) use data::RtpMap;
pub(crate) use data::is_no_stream;
pub(crate) use data::{FormatParam, Sdp, Session, SessionAttribute, Setup};
pub(crate) use data::{MediaAttribute, MediaLine, MediaType, Msid, Proto};
pub(crate) use data::{RestrictionId, Simulcast, SimulcastGroups, SimulcastLayer};

mod parser;

mod error;
pub use error::SdpError;

#[derive(Debug, PartialEq, Eq)]
/// SDP offer. Offers can be serialized via serde.
pub struct SdpOffer(Sdp);

impl SdpOffer {
    /// Takes the SDP string without any JSON wrapping and makes an `Offer`.
    pub fn from_sdp_string(input: &str) -> Result<Self, SdpError> {
        let sdp = Sdp::parse(input)?;
        Ok(SdpOffer(sdp))
    }

    /// Turns this offer into an SDP string, without any JSON wrapping.
    pub fn to_sdp_string(&self) -> String {
        self.0.to_string()
    }

    /// ICE username fragment for the transport that would accept this offer.
    ///
    /// Use the same BUNDLE tag and session defaults as negotiation when
    /// matching signaled candidates to an ICE generation.
    pub fn effective_ice_ufrag(&self) -> Result<Option<String>, SdpError> {
        self.0.assert_consistency()?;
        Ok(self.0.ice_creds().map(|c| c.ufrag))
    }

    /// RTP sections usable for offer-side capability selection, in wire order.
    ///
    /// Port zero stays disabled unless the offer explicitly marks a bundled
    /// secondary (RFC 9143 section 7.1). Never reinterpret an answer or mutate
    /// the parsed port. Validate all MIDs before calling `MediaLine::mid`.
    pub fn active_rtp_media(&self) -> Result<impl Iterator<Item = &MediaLine>, SdpError> {
        self.0.assert_consistency()?;
        let markers = |line: &MediaLine| {
            line.attrs
                .iter()
                .filter(|a| matches!(a, MediaAttribute::Unused(v) if v == "bundle-only"))
                .count()
        };
        let mids = self.0.bundle_mids().unwrap_or_default();
        let valid_tag = self
            .0
            .media_lines
            .iter()
            .any(|line| !line.disabled && mids.first() == Some(&line.mid()));
        let unique_group = self
            .0
            .session
            .attrs
            .iter()
            .filter(|a| matches!(a, SessionAttribute::Group { typ, .. } if typ == "BUNDLE"))
            .count()
            == 1;
        for line in &self.0.media_lines {
            let count = markers(line);
            if count != 0
                && (count != 1
                    || !line.disabled
                    || !unique_group
                    || !valid_tag
                    || !mids.contains(&line.mid())
                    || (line.typ.is_media() && line.pts.is_empty()))
            {
                return Err(SdpError::Inconsistent(
                    "invalid bundle-only media section".into(),
                ));
            }
        }
        Ok(self.0.media_lines.iter().filter(move |line| {
            line.typ.is_media()
                && line.proto == Proto::Srtp
                && (!line.disabled || markers(line) == 1)
        }))
    }

    /// Locate the sole active receive-capable audio and video RTP MIDs, in
    /// audio/video order. A missing or ambiguous media kind is not a group.
    /// This is independent of any RTP header extension or codec choice.
    ///
    /// The answerer must still know that its selected outbound media share a
    /// source clock, and use the accepted media when generating an answer.
    pub fn single_receiving_av_mids(&self) -> Option<[Mid; 2]> {
        let mut audio = None;
        let mut video = None;
        for media in self.active_rtp_media().ok()? {
            if !media.direction().is_receiving() {
                continue;
            }
            let slot = match media.typ {
                MediaType::Audio => &mut audio,
                MediaType::Video => &mut video,
                _ => continue,
            };
            if slot.replace(media.mid()).is_some() {
                return None;
            }
        }
        let (audio, video) = (audio?, video?);
        (audio != video).then_some([audio, video])
    }

    /// Narrow one active RTP media section to the specified offered payload types.
    ///
    /// Retains their original order and removes the corresponding excluded
    /// rtpmap, fmtp and RTCP feedback attributes. Pass the primary payload
    /// type(s) and any required associated RTX/RED payload types explicitly.
    /// Other media sections, session attributes and non-payload attributes are
    /// unchanged.
    ///
    /// Returns an error without changing the offer if the MID is not an active
    /// RTP section, the list is empty or contains an unoffered PT, or the
    /// selection leaves inconsistent dependent payloads or explicit RID PT
    /// restrictions. This does not silently broaden a RID's allowed codecs.
    ///
    /// In particular, filtering the m-line's numerical PT list alone is not
    /// sufficient: the RTP parameter parser also reads the scoped attributes.
    pub fn retain_media_payload_types(
        &mut self,
        mid: Mid,
        permitted: &[Pt],
    ) -> Result<(), SdpError> {
        let invalid = |why: &str| SdpError::Inconsistent(format!("mid {mid}: {why}"));
        if !self.active_rtp_media()?.any(|line| line.mid() == mid) {
            return Err(invalid("not an active RTP media section"));
        }
        let media = self
            .0
            .media_lines
            .iter_mut()
            .find(|line| line.mid() == mid)
            .ok_or_else(|| invalid("unknown media"))?;
        if permitted.is_empty() || permitted.iter().any(|p| !media.pts.contains(p)) {
            return Err(invalid("empty or unoffered payload selection"));
        }

        // Validate on a private copy so that errors leave the original offer
        // unchanged, including all non-PT attributes.
        let mut retained = media.clone();
        retained.pts.retain(|pt| permitted.contains(pt));
        retained.attrs.retain(|attr| match attr {
            MediaAttribute::RtpMap { pt, .. }
            | MediaAttribute::Fmtp { pt, .. }
            | MediaAttribute::RtcpFb { pt, .. } => permitted.contains(pt),
            _ => true,
        });

        let params = retained.rtp_params();
        if params.is_empty() {
            return Err(invalid("selection has no primary payload"));
        }
        for attr in &retained.attrs {
            match attr {
                MediaAttribute::RtpMap { pt, value }
                    if matches!(value.codec, Codec::Rtx | Codec::Red) =>
                {
                    let linked_primary = params
                        .iter()
                        .any(|primary| primary.resend() == Some(*pt) || primary.red() == Some(*pt));
                    if !linked_primary {
                        return Err(invalid("retained repair payload lacks its primary payload"));
                    }
                }
                MediaAttribute::Rid { pt, .. } if pt.iter().any(|p| !permitted.contains(p)) => {
                    return Err(invalid(
                        "selection conflicts with an explicit RID payload list",
                    ));
                }
                _ => {}
            }
        }
        if let Some(error) = retained.check_consistent() {
            return Err(SdpError::Inconsistent(error));
        }

        *media = retained;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn into_inner(self) -> Sdp {
        self.0
    }
}

#[derive(Debug, PartialEq, Eq)]
/// SDP answer. Answers can be serialized via serde.
pub struct SdpAnswer(Sdp);

impl SdpAnswer {
    /// Takes the SDP string without any JSON wrapping and makes an `Answer`.
    pub fn from_sdp_string(input: &str) -> Result<Self, SdpError> {
        let sdp = Sdp::parse(input)?;
        Ok(SdpAnswer(sdp))
    }

    /// Turns this answer into an SDP string, without any JSON wrapping.
    pub fn to_sdp_string(&self) -> String {
        self.0.to_string()
    }
}

impl Deref for SdpOffer {
    type Target = Sdp;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Deref for SdpAnswer {
    type Target = Sdp;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<Sdp> for SdpOffer {
    fn from(v: Sdp) -> Self {
        SdpOffer(v)
    }
}

impl From<Sdp> for SdpAnswer {
    fn from(v: Sdp) -> Self {
        SdpAnswer(v)
    }
}

impl fmt::Display for SdpOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", **self)
    }
}

impl fmt::Display for SdpAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", **self)
    }
}

macro_rules! sdp_ser {
    ($Struct:tt, $Name:literal, $LCName:literal) => {
        impl Serialize for $Struct {
            fn serialize<S>(&self, s: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                #[derive(Serialize)]
                struct Data {
                    r#type: &'static str,
                    sdp: String,
                }

                Data {
                    r#type: $LCName,
                    sdp: self.0.to_string(),
                }
                .serialize(s)
            }
        }

        impl<'de> Deserialize<'de> for $Struct {
            fn deserialize<D>(d: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                #[derive(Deserialize)]
                struct Data {
                    r#type: String,
                    sdp: String,
                }

                let data = Data::deserialize(d)?;

                if data.r#type != $LCName {
                    return Err(de::Error::custom(format!(
                        "Expected SDP type '{}', got '{}'",
                        $LCName, data.r#type
                    )));
                }

                let sdp = Sdp::parse(&data.sdp)
                    .map_err(|err| de::Error::custom(format!("Failed to parse SDP: {:?}", err)))?;

                Ok(Self(sdp))
            }
        }
    };
}

sdp_ser!(SdpOffer, "Offer", "offer");
sdp_ser!(SdpAnswer, "Answer", "answer");

#[cfg(test)]
mod test {
    use crate::VERSION;
    use crate::rtp_::SessionId;

    use super::*;

    fn sdp() -> Sdp {
        Sdp {
            session: Session {
                id: SessionId::from(123_u64),
                attrs: vec![],
                bw: None,
            },
            media_lines: vec![],
        }
    }

    #[test]
    fn serialize_deserialize_offer() {
        let offer = SdpOffer(sdp());
        let json = serde_json::to_string(&offer).unwrap();

        let expected = format!(
            "{{\"type\":\"offer\",\"sdp\":\
             \"v=0\\r\\no=str0m-{VERSION} 123 2 \
             IN IP4 0.0.0.0\\r\\ns=-\\r\\nt=0 0\\r\\n\"}}"
        );
        assert_eq!(json, expected);

        let offer2: SdpOffer = serde_json::from_str(&json).unwrap();

        assert_eq!(offer, offer2);
    }

    #[test]
    fn serialize_deserialize_answer() {
        let answer = SdpAnswer(sdp());
        let json = serde_json::to_string(&answer).unwrap();

        let expected = format!(
            "{{\"type\":\"answer\",\"sdp\":\
             \"v=0\\r\\no=str0m-{VERSION} 123 2 \
             IN IP4 0.0.0.0\\r\\ns=-\\r\\nt=0 0\\r\\n\"}}"
        );
        assert_eq!(json, expected);

        let answer2: SdpAnswer = serde_json::from_str(&json).unwrap();

        assert_eq!(answer, answer2);
    }

    fn multi_media_offer() -> SdpOffer {
        SdpOffer::from_sdp_string(concat!(
            "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n",
            "a=group:BUNDLE 0 1 2\r\n",
            "m=video 9 UDP/TLS/RTP/SAVPF 96 97 98 99\r\n",
            "c=IN IP4 0.0.0.0\r\na=mid:0\r\na=recvonly\r\na=rtcp-mux\r\n",
            "a=rtpmap:96 H264/90000\r\na=fmtp:96 profile-level-id=640028;packetization-mode=1\r\n",
            "a=rtcp-fb:96 nack pli\r\n",
            "a=rtpmap:97 rtx/90000\r\na=fmtp:97 apt=96\r\n",
            "a=rtpmap:98 H265/90000\r\na=fmtp:98 profile-id=1;tier-flag=0;level-id=150\r\n",
            "a=rtcp-fb:98 transport-cc\r\n",
            "a=rtpmap:99 rtx/90000\r\na=fmtp:99 apt=98\r\n",
            "m=video 9 UDP/TLS/RTP/SAVPF 96 97 98 99\r\n",
            "c=IN IP4 0.0.0.0\r\na=mid:1\r\na=recvonly\r\na=rtcp-mux\r\n",
            "a=rtpmap:96 H264/90000\r\na=fmtp:96 profile-level-id=640028;packetization-mode=1\r\n",
            "a=rtcp-fb:96 nack pli\r\n",
            "a=rtpmap:97 rtx/90000\r\na=fmtp:97 apt=96\r\n",
            "a=rtpmap:98 H265/90000\r\na=fmtp:98 profile-id=1;tier-flag=0;level-id=150\r\n",
            "a=rtcp-fb:98 transport-cc\r\n",
            "a=rtpmap:99 rtx/90000\r\na=fmtp:99 apt=98\r\n",
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
            "c=IN IP4 0.0.0.0\r\na=mid:2\r\na=sctp-port:5000\r\n",
        ))
        .unwrap()
    }

    fn max_bundle_offer() -> &'static str {
        concat!(
            "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n",
            "a=group:BUNDLE a v\r\n",
            "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n",
            "c=IN IP4 0.0.0.0\r\na=mid:a\r\na=recvonly\r\na=rtcp-mux\r\n",
            "a=rtpmap:111 opus/48000/2\r\n",
            "m=video 0 UDP/TLS/RTP/SAVPF 96 98 99\r\n",
            "c=IN IP4 0.0.0.0\r\na=mid:v\r\na=bundle-only\r\na=recvonly\r\na=rtcp-mux\r\n",
            "a=rtpmap:96 H264/90000\r\na=fmtp:96 profile-level-id=640028;packetization-mode=1\r\n",
            "a=rtpmap:98 H265/90000\r\na=fmtp:98 profile-id=1;tier-flag=0;level-id=150\r\n",
            "a=rtpmap:99 rtx/90000\r\na=fmtp:99 apt=98\r\n",
        )
    }

    #[test]
    fn max_bundle_group_and_payload_selection_preserve_secondary_transport() {
        let mut offer = SdpOffer::from_sdp_string(max_bundle_offer()).unwrap();
        let mids = ["a".into(), "v".into()];
        assert_eq!(offer.single_receiving_av_mids(), Some(mids));
        let audio = offer.media_lines[0].clone();
        offer
            .retain_media_payload_types(mids[1], &[98.into(), 99.into()])
            .unwrap();
        assert_eq!(
            offer.media_lines[1].rtp_params()[0].resend(),
            Some(99.into())
        );
        let wire = offer.to_sdp_string();
        assert!(wire.contains("m=video 0 UDP/TLS/RTP/SAVPF 98 99\r\n"));
        assert!(wire.contains("a=bundle-only\r\n"));
        let mut reparsed = SdpOffer::from_sdp_string(&wire).unwrap();
        assert_eq!(reparsed.single_receiving_av_mids(), Some(mids));
        reparsed
            .retain_media_payload_types(mids[1], &[98.into()])
            .unwrap();
        assert_eq!(reparsed.media_lines[1].pts, [98.into()]);
        assert_eq!(reparsed.media_lines[1].rtp_params()[0].resend(), None);
        assert_eq!(reparsed.media_lines[0], audio);
    }

    #[test]
    fn max_bundle_never_promotes_rejected_or_unidentified_sections() {
        let original = max_bundle_offer();
        for bad in [
            original.replace("a=bundle-only\r\n", ""),
            original.replace("a=bundle-only\r\n", "a=bundle-only\r\na=bundle-only\r\n"),
            original.replace("BUNDLE a v", "BUNDLE a"),
            original
                .replace("BUNDLE a v", "BUNDLE a")
                .replace("a=bundle-only\r\n", ""),
            original.replace("BUNDLE a v", "BUNDLE v a"),
            original.replace("BUNDLE a v", "BUNDLE a v\r\na=group:BUNDLE a v"),
            original.replace("m=audio 9", "m=audio 0"),
            original.replace("a=group:BUNDLE a v", "a=group:LS a v"),
            original.replace("a=bundle-only\r\n", "a=bundle-only:1\r\n"),
            original.replace("a=mid:v", "a=mid:unknown"),
            original.replace("a=mid:v", "a=mid:a"),
        ] {
            let mut offer = SdpOffer::from_sdp_string(&bad).unwrap();
            let saved = (*offer).clone();
            assert!(offer.single_receiving_av_mids().is_none());
            assert!(
                offer
                    .retain_media_payload_types("v".into(), &[98.into()])
                    .is_err()
            );
            assert_eq!(*offer, saved);
        }
    }

    #[test]
    fn max_bundle_checks_mids_on_programmatic_offers_before_reading_them() {
        let offer = SdpOffer::from_sdp_string(max_bundle_offer()).unwrap();
        for index in [0, 1] {
            let mut invalid = (*offer).clone();
            invalid.media_lines[index]
                .attrs
                .retain(|a| !matches!(a, MediaAttribute::Mid(_)));
            let mut offer = SdpOffer::from(invalid);
            assert!(offer.single_receiving_av_mids().is_none());
            assert!(
                offer
                    .retain_media_payload_types("v".into(), &[98.into()])
                    .is_err()
            );
        }
    }

    #[test]
    fn retain_media_payload_types_prunes_scoped_attributes_and_preserves_other_mids() {
        let mut offer = multi_media_offer();
        let original = (*offer).clone();
        assert_eq!(offer.media_lines[0].rtp_params().len(), 2);
        // Intentionally reverse the allow-list order, since original SDP
        // preference order should be left intact.
        offer
            .retain_media_payload_types("0".into(), &[99.into(), 98.into()])
            .unwrap();
        let retained = &offer.media_lines[0];
        assert_eq!(retained.pts, vec![98.into(), 99.into()]);
        let params = retained.rtp_params();
        assert_eq!(
            params.len(),
            1,
            "no disallowed primary may survive rtpmap parsing"
        );
        assert_eq!(params[0].spec().codec, Codec::H265);
        assert_eq!(params[0].pt(), 98.into());
        assert_eq!(params[0].resend(), Some(99.into()));
        assert!(params[0].fb_transport_cc());
        assert!(!retained.attrs.iter().any(|a| matches!(a,
            MediaAttribute::RtpMap { pt, .. } | MediaAttribute::Fmtp { pt, .. }
                | MediaAttribute::RtcpFb { pt, .. } if *pt == 96.into() || *pt == 97.into())));
        let non_payload = |line: &MediaLine| {
            line.attrs
                .iter()
                .filter(|attr| {
                    !matches!(
                        attr,
                        MediaAttribute::RtpMap { .. }
                            | MediaAttribute::Fmtp { .. }
                            | MediaAttribute::RtcpFb { .. }
                    )
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(non_payload(retained), non_payload(&original.media_lines[0]));
        assert_eq!(offer.media_lines[1..], original.media_lines[1..]);
        assert_eq!(offer.session, original.session);
        let roundtrip = SdpOffer::from_sdp_string(&offer.to_sdp_string()).unwrap();
        assert_eq!(roundtrip, offer);

        // Removing the optional RTX is a valid explicit primary-only choice.
        offer
            .retain_media_payload_types("0".into(), &[98.into()])
            .unwrap();
        assert_eq!(offer.media_lines[0].rtp_params()[0].resend(), None);
    }

    #[test]
    fn retain_media_payload_types_rejects_invalid_selection_atomically() {
        let mut offer = multi_media_offer();
        let original = (*offer).clone();
        for (mid, permitted) in [
            ("missing", vec![96.into()]),
            ("2", vec![96.into()]),
            ("0", vec![]),
            ("0", vec![100.into()]),
            ("0", vec![96.into(), 99.into()]), // RTX links to the excluded HEVC
            ("0", vec![97.into()]),            // no primary
        ] {
            assert!(
                offer
                    .retain_media_payload_types(mid.into(), &permitted)
                    .is_err()
            );
            assert_eq!(*offer, original, "failed narrowing must not edit the offer");
        }
    }
}
