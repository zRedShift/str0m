use crate::rtp_::Bitrate;

/// Automatic padding target when media is active. This maintains NAT bindings, RTX state,
/// and allows ALR periodic probes to discover higher bandwidth.
const PADDING_TARGET: Bitrate = Bitrate::bps(50_000);

pub(crate) struct PacingResult {
    /// The bitrate at which the pacer may emit padding **when there is no media queued**.
    ///
    /// This value is intentionally an *absolute* target used by the pacer, not a “delta to add
    /// on top of current media”. In practice the **effective padding** over time is the
    /// difference between this target and the media actually sent, because padding is only used
    /// to fill gaps (empty queues), not to continuously top-up while media is flowing.
    pub padding_rate: Bitrate,
    pub pacing_rate: Bitrate,
}

impl PacingResult {
    pub fn limit(self, ceiling: Option<Bitrate>) -> Self {
        let Some(ceiling) = ceiling else { return self };
        Self {
            padding_rate: self.padding_rate.min(ceiling),
            pacing_rate: self.pacing_rate.min(ceiling),
        }
    }
}

/// Controls the pacing and padding rates.
pub(crate) struct PacerControl {
    factor: f64,
}

impl PacerControl {
    pub(crate) const DEFAULT_FACTOR: f64 = 1.1;

    pub fn new(factor: f64) -> Self {
        Self { factor }
    }

    pub fn calculate(
        &self,
        has_active_media: bool,
        estimate: Bitrate,
        is_overuse: bool,
        minimum: Bitrate,
    ) -> PacingResult {
        let padding_rate = if is_overuse {
            // No padding during overuse
            Bitrate::ZERO
        } else if has_active_media {
            // Sustain the requested minimum without exceeding estimated capacity.
            // Keep the automatic target for NAT bindings and RTX state.
            PADDING_TARGET.max(minimum).min(estimate)
        } else {
            // No padding when no media is being sent
            Bitrate::ZERO
        };

        // Set pacing rate to smooth out media transmission (burst avoidance).
        // Must be at least the current BWE estimate * factor, but also high enough
        // to allow the padding we want to send.
        let min_pacing_rate = estimate * self.factor;
        let pacing_rate = min_pacing_rate.max(padding_rate);

        PacingResult {
            padding_rate,
            pacing_rate,
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn padding_enabled_with_active_media() {
        let c = PacerControl::new(PacerControl::DEFAULT_FACTOR);
        let estimate = Bitrate::kbps(1_000);

        let r = c.calculate(true, estimate, false, Bitrate::ZERO);

        assert_eq!(r.padding_rate, PADDING_TARGET);
    }

    #[test]
    fn no_padding_without_active_media() {
        let c = PacerControl::new(PacerControl::DEFAULT_FACTOR);
        let estimate = Bitrate::kbps(1_000);

        let r = c.calculate(false, estimate, false, Bitrate::mbps(2));

        assert_eq!(r.padding_rate, Bitrate::ZERO);
    }

    #[test]
    fn ordinary_ceiling_only_lowers_pacing_and_padding() {
        let control = PacerControl::new(1.0);
        let ceiling = Some(Bitrate::kbps(320));
        let paced = control.calculate(true, Bitrate::kbps(450), false, Bitrate::kbps(350)).limit(ceiling);
        assert_eq!(paced.pacing_rate, Bitrate::kbps(320));
        assert_eq!(paced.padding_rate, Bitrate::kbps(320));

        let paced = control.calculate(true, Bitrate::kbps(180), true, Bitrate::kbps(350)).limit(ceiling);
        assert_eq!(paced.pacing_rate, Bitrate::kbps(180));
        assert_eq!(paced.padding_rate, Bitrate::ZERO);
    }

    #[test]
    fn overuse_suppresses_padding() {
        let c = PacerControl::new(PacerControl::DEFAULT_FACTOR);
        let estimate = Bitrate::mbps(40);

        let r = c.calculate(true, estimate, true, Bitrate::mbps(2));
        assert_eq!(r.padding_rate, Bitrate::ZERO);
    }

    #[test]
    fn minimum_tracks_estimate_without_exceeding_target() {
        let c = PacerControl::new(PacerControl::DEFAULT_FACTOR);
        let minimum = Bitrate::kbps(800);
        // Both increasing and decreasing estimates must immediately change the cap.
        for (estimate, expected) in [(450, 450), (700, 700), (1000, 800), (300, 300)] {
            let result = c.calculate(true, Bitrate::kbps(estimate), false, minimum);
            assert_eq!(result.padding_rate, Bitrate::kbps(expected));
            assert_eq!(
                result.pacing_rate,
                Bitrate::kbps(estimate) * PacerControl::DEFAULT_FACTOR
            );
        }
    }

    #[test]
    fn configured_factor_changes_only_pacing_rate() {
        let normal = PacerControl::new(PacerControl::DEFAULT_FACTOR);
        let faster = PacerControl::new(2.0);
        for overuse in [false, true] {
            let estimate = Bitrate::mbps(1);
            let a = normal.calculate(true, estimate, overuse, Bitrate::ZERO);
            let b = faster.calculate(true, estimate, overuse, Bitrate::ZERO);
            assert_eq!(a.padding_rate, b.padding_rate);
            assert_eq!(a.pacing_rate, estimate * 1.1);
            assert_eq!(b.pacing_rate, estimate * 2.0);
        }
    }

    #[test]
    fn automatic_padding_is_also_capped_by_estimate() {
        let c = PacerControl::new(PacerControl::DEFAULT_FACTOR);
        for estimate in [Bitrate::ZERO, Bitrate::kbps(20)] {
            let result = c.calculate(true, estimate, false, Bitrate::ZERO);
            assert_eq!(result.padding_rate, estimate);
        }
    }
}
