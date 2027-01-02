//! Audio-anchored playback clock with 1-second wall-clock failover and click-free gain ramping.

use interlinked_model::Tick;

/// Elapsed wall time in milliseconds without external audio progress before failing over
/// from `ClockSource::AudioExternal` to `ClockSource::WallFallback`.
pub const AUDIO_STALL_FAILOVER_MS: u64 = 1_000;

/// Default click-free linear gain ramp length in samples.
pub const DEFAULT_GAIN_RAMP_SAMPLES: u32 = 256;

/// Active timing source driving [`PlaybackClock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClockSource {
    /// Clock is slaved directly to hardware audio sample playback.
    AudioExternal,
    /// Audio device stalled for at least [`AUDIO_STALL_FAILOVER_MS`]; clock advances
    /// smoothly from the last audio tick using monotonic wall-clock milliseconds.
    WallFallback,
}

/// Rational-tick (`254.016 GHz`) playback clock anchored to an external audio stream
/// with automatic stall failover and seamless recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaybackClock {
    sample_rate_hz: u32,
    source: ClockSource,
    current_tick: Tick,
    last_audio_tick: Tick,
    last_played_samples: u64,
    last_audio_progress_wall_ms: Option<u64>,
}

impl PlaybackClock {
    /// Creates a new playback clock anchored to `sample_rate_hz` (clamped to at least 1 Hz).
    #[must_use]
    pub fn new(sample_rate_hz: u32) -> Self {
        Self {
            sample_rate_hz: sample_rate_hz.max(1),
            source: ClockSource::AudioExternal,
            current_tick: Tick::ZERO,
            last_audio_tick: Tick::ZERO,
            last_played_samples: 0,
            last_audio_progress_wall_ms: None,
        }
    }

    /// Returns the clock's configured sample rate in Hz.
    #[inline]
    #[must_use]
    pub const fn sample_rate_hz(&self) -> u32 {
        self.sample_rate_hz
    }

    /// Synchronizes the clock with an external audio sample counter at monotonic `wall_ms`.
    ///
    /// Whenever `played_samples` advances beyond the previous reading (or on the initial sync),
    /// the clock locks onto `ClockSource::AudioExternal` and updates its rational [`Tick`].
    /// If `played_samples` has not advanced, this delegates to [`Self::advance_wall`] so a
    /// stalled audio counter triggers failover after [`AUDIO_STALL_FAILOVER_MS`].
    pub fn sync_external(&mut self, played_samples: u64, wall_ms: u64) {
        let is_initial = self.last_audio_progress_wall_ms.is_none();
        let has_progressed = played_samples > self.last_played_samples;

        if is_initial || has_progressed {
            let tick = samples_to_tick(played_samples, self.sample_rate_hz);
            self.source = ClockSource::AudioExternal;
            self.last_played_samples = played_samples;
            self.last_audio_tick = tick;
            self.current_tick = tick;
            self.last_audio_progress_wall_ms = Some(wall_ms);
        } else {
            self.advance_wall(wall_ms);
        }
    }

    /// Advances wall time to `wall_ms` without new audio sample progress.
    ///
    /// If wall time has elapsed by at least [`AUDIO_STALL_FAILOVER_MS`] since the last
    /// audio progress, the clock transitions to [`ClockSource::WallFallback`] and advances
    /// smoothly from the last known audio tick without a discontinuity jump.
    pub fn advance_wall(&mut self, wall_ms: u64) {
        let Some(last_progress_ms) = self.last_audio_progress_wall_ms else {
            self.last_audio_progress_wall_ms = Some(wall_ms);
            return;
        };

        let stalled_ms = wall_ms.saturating_sub(last_progress_ms);
        if stalled_ms < AUDIO_STALL_FAILOVER_MS {
            return;
        }

        self.source = ClockSource::WallFallback;
        let fallback_elapsed_ms = stalled_ms.saturating_sub(AUDIO_STALL_FAILOVER_MS);
        let delta_tick = millis_to_tick(fallback_elapsed_ms);
        let candidate = self
            .last_audio_tick
            .checked_add(delta_tick)
            .unwrap_or(Tick(i64::MAX));
        if candidate > self.current_tick {
            self.current_tick = candidate;
        }
    }

    /// Returns the current universal rational [`Tick`].
    #[inline]
    #[must_use]
    pub const fn current_tick(&self) -> Tick {
        self.current_tick
    }

    /// Returns the currently active [`ClockSource`].
    #[inline]
    #[must_use]
    pub const fn source(&self) -> ClockSource {
        self.source
    }
}

fn samples_to_tick(samples: u64, sample_rate_hz: u32) -> Tick {
    let clamped = i64::try_from(samples).unwrap_or(i64::MAX);
    Tick::from_audio_samples(clamped, sample_rate_hz).unwrap_or(Tick(i64::MAX))
}

fn millis_to_tick(ms: u64) -> Tick {
    let clamped = i64::try_from(ms).unwrap_or(i64::MAX);
    Tick::from_rational(clamped, 1_000).unwrap_or(Tick(i64::MAX))
}

/// Click-free linear gain ramp (default [`DEFAULT_GAIN_RAMP_SAMPLES`] = 256 samples).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GainRamp {
    current: f32,
    target: f32,
    step: f32,
    remaining: u32,
    ramp_samples: u32,
}

impl GainRamp {
    /// Creates a gain ramp settled at `initial` with transitions spanning `ramp_samples`.
    #[must_use]
    pub fn new(initial: f32, ramp_samples: u32) -> Self {
        Self {
            current: initial,
            target: initial,
            step: 0.0,
            remaining: 0,
            ramp_samples,
        }
    }

    /// Sets a new target gain, linearly ramping from the current gain over `ramp_samples`.
    pub fn set_target(&mut self, target: f32) {
        self.target = target;
        if self.ramp_samples == 0 || (target - self.current).abs() <= f32::EPSILON {
            self.current = target;
            self.step = 0.0;
            self.remaining = 0;
        } else {
            self.remaining = self.ramp_samples;
            self.step = (target - self.current) / (self.ramp_samples as f32);
        }
    }

    /// Advances the ramp by one sample and returns the resulting gain value.
    #[inline]
    pub fn next_gain(&mut self) -> f32 {
        if self.remaining > 0 {
            self.remaining -= 1;
            if self.remaining == 0 {
                self.current = self.target;
                self.step = 0.0;
            } else {
                self.current += self.step;
            }
        }
        self.current
    }

    /// Applies the smoothed gain in place to `samples`.
    pub fn apply_in_place(&mut self, samples: &mut [f32]) {
        if self.remaining == 0 {
            let gain = self.current;
            for sample in samples.iter_mut() {
                *sample *= gain;
            }
            return;
        }
        for sample in samples.iter_mut() {
            *sample *= self.next_gain();
        }
    }

    /// Returns the current instantaneous gain.
    #[inline]
    #[must_use]
    pub const fn current(&self) -> f32 {
        self.current
    }

    /// Returns the configured target gain.
    #[inline]
    #[must_use]
    pub const fn target(&self) -> f32 {
        self.target
    }

    /// Returns `true` while a gain transition is still in progress.
    #[inline]
    #[must_use]
    pub const fn is_ramping(&self) -> bool {
        self.remaining > 0
    }
}
