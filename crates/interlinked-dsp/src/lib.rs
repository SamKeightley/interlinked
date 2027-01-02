//! Ring-1 Sans-I/O pure-Rust DSP primitives and wait-free audio synchronization for Interlinked.
//!
//! - [`ring`]: FilmCraft `#![forbid(unsafe_code)]` wait-free SPSC `AtomicU32` audio ring.
//! - [`clock`]: Universal rational-tick (`254.016 GHz`) [`PlaybackClock`] with 1-second
//!   stall failover and click-free [`GainRamp`].
//! - [`synth_filter`]: Zero-dependency [`PolyBlepOsc`], Cytomic [`TptSvf`], RBJ [`Biquad`],
//!   iterative Cooley-Tukey [`fft_radix2_in_place`], and BS.1770 [`LoudnessMeter`].

#![forbid(unsafe_code)]

pub mod clock;
pub mod ring;
pub mod synth_filter;

pub use clock::{
    AUDIO_STALL_FAILOVER_MS, ClockSource, DEFAULT_GAIN_RAMP_SAMPLES, GainRamp, PlaybackClock,
};
pub use ring::AudioRing;
pub use synth_filter::{
    Biquad, DspError, LoudnessMeter, PolyBlepOsc, TptSvf, WaveShape, fft_radix2_in_place,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "interlinked-dsp"
}

#[cfg(test)]
mod tests {
    use std::f32::consts::TAU;

    use interlinked_model::{TICKS_PER_SECOND, Tick};

    use super::*;

    #[test]
    fn crate_id_matches() {
        assert_eq!(crate_id(), "interlinked-dsp");
    }

    #[test]
    fn audio_ring_spsc_wraparound_and_underrun_phase_lock() {
        let ring = AudioRing::new(5);
        assert_eq!(ring.capacity(), 8);
        assert_eq!(ring.available_read(), 0);
        assert_eq!(ring.available_write(), 8);

        // Push 6 samples, pop 4, then push 6 more to force index wraparound across boundary.
        let batch1 = [1.0f32, 2.0, 3.0, 4.0, 5.0, 6.0];
        assert_eq!(ring.push_slice(&batch1), 6);
        assert_eq!(ring.available_read(), 6);
        assert_eq!(ring.available_write(), 2);

        let mut out = [0.0f32; 4];
        assert_eq!(ring.pop_slice_or_silence(&mut out), 4);
        assert_eq!(out, [1.0, 2.0, 3.0, 4.0]);
        assert_eq!(ring.take_missing_frames(), 0);

        let batch2 = [7.0f32, 8.0, 9.0, 10.0, 11.0, 12.0];
        assert_eq!(ring.push_slice(&batch2), 6);
        assert_eq!(ring.available_read(), 8);
        assert_eq!(ring.available_write(), 0);
        // Full ring rejects extra writes without overwriting.
        assert_eq!(ring.push_slice(&[99.0]), 0);

        // Pop 10 samples from 8 available: tail zero-filled, missing_frames incremented by 2.
        let mut underrun_out = [42.0f32; 10];
        let read_count = ring.pop_slice_or_silence(&mut underrun_out);
        assert_eq!(read_count, 8);
        assert_eq!(
            underrun_out,
            [5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 0.0, 0.0]
        );
        assert_eq!(ring.take_missing_frames(), 2);
        assert_eq!(ring.take_missing_frames(), 0);
    }

    #[test]
    fn playback_clock_stall_failover_and_recovery() {
        let mut clock = PlaybackClock::new(48_000);
        assert_eq!(clock.source(), ClockSource::AudioExternal);
        assert_eq!(clock.current_tick(), Tick::ZERO);

        // Initial external sync at 1.0 s (48_000 samples).
        clock.sync_external(48_000, 1_000);
        assert_eq!(clock.source(), ClockSource::AudioExternal);
        assert_eq!(clock.current_tick(), Tick(TICKS_PER_SECOND));

        // 500 ms without audio progress stays on AudioExternal.
        clock.advance_wall(1_500);
        assert_eq!(clock.source(), ClockSource::AudioExternal);
        assert_eq!(clock.current_tick(), Tick(TICKS_PER_SECOND));

        // At exactly 1_000 ms stall, failover switches smoothly without jumping.
        clock.advance_wall(2_000);
        assert_eq!(clock.source(), ClockSource::WallFallback);
        assert_eq!(clock.current_tick(), Tick(TICKS_PER_SECOND));

        // Further wall time advances smoothly at 1.0x from the last audio tick (+250 ms).
        clock.advance_wall(2_250);
        assert_eq!(clock.source(), ClockSource::WallFallback);
        let expected_fallback = Tick(TICKS_PER_SECOND + TICKS_PER_SECOND / 4);
        assert_eq!(clock.current_tick(), expected_fallback);

        // Audio resumes at 60_000 samples (1.25 s): seamlessly recovers to AudioExternal.
        clock.sync_external(60_000, 2_300);
        assert_eq!(clock.source(), ClockSource::AudioExternal);
        assert_eq!(clock.current_tick(), expected_fallback);
    }

    #[test]
    fn gain_ramp_click_free_linear_transition() {
        let mut ramp = GainRamp::new(0.0, DEFAULT_GAIN_RAMP_SAMPLES);
        assert!(!ramp.is_ramping());
        ramp.set_target(1.0);
        assert!(ramp.is_ramping());

        let mut buf = [1.0f32; 260];
        ramp.apply_in_place(&mut buf);
        assert!(!ramp.is_ramping());
        assert!((ramp.current() - 1.0).abs() <= f32::EPSILON);

        let expected_step = 1.0 / (DEFAULT_GAIN_RAMP_SAMPLES as f32);
        let mut prev = 0.0f32;
        for &s in &buf[..256] {
            let delta = (s - prev).abs();
            assert!(delta <= expected_step + 1e-5);
            assert!(s >= prev - 1e-6);
            prev = s;
        }
        for &s in &buf[256..] {
            assert!((s - 1.0).abs() <= f32::EPSILON);
        }
    }

    #[test]
    fn poly_blep_osc_bounded_and_finite() -> Result<(), DspError> {
        for shape in [WaveShape::Sine, WaveShape::Saw, WaveShape::Square] {
            let mut osc = PolyBlepOsc::new(48_000.0, 440.0, shape)?;
            let mut min_v = f32::INFINITY;
            let mut max_v = f32::NEG_INFINITY;
            for _ in 0..4_800 {
                let s = osc.next_sample();
                assert!(s.is_finite());
                assert!((-1.05..=1.05).contains(&s));
                min_v = min_v.min(s);
                max_v = max_v.max(s);
            }
            assert!(min_v < -0.9);
            assert!(max_v > 0.9);

            osc.set_freq(8_000.0);
            for _ in 0..512 {
                let s = osc.next_sample();
                assert!(s.is_finite());
                assert!((-1.15..=1.15).contains(&s));
            }
        }
        assert!(matches!(
            PolyBlepOsc::new(0.0, 440.0, WaveShape::Sine),
            Err(DspError::InvalidSampleRate(_))
        ));
        assert!(matches!(
            PolyBlepOsc::new(48_000.0, 24_000.0, WaveShape::Saw),
            Err(DspError::InvalidCutoff(_))
        ));
        Ok(())
    }

    #[test]
    fn tpt_svf_and_biquad_stability_and_response() -> Result<(), DspError> {
        // TPT SVF DC steady state: lp -> 1.0, bp -> 0.0, hp -> 0.0.
        let mut svf = TptSvf::new(48_000.0, 1_000.0, 0.707_106_77)?;
        let mut last = (0.0, 0.0, 0.0);
        for _ in 0..2_000 {
            last = svf.process(1.0);
            assert!(last.0.is_finite() && last.1.is_finite() && last.2.is_finite());
        }
        assert!((last.0 - 1.0).abs() < 1e-3);
        assert!(last.1.abs() < 1e-3);
        assert!(last.2.abs() < 1e-3);

        // RBJ Biquad: lowpass passes DC, highpass blocks DC, peaking at 0 dB is unity.
        let mut lp = Biquad::lowpass(48_000.0, 1_000.0, 0.707_106_77)?;
        let mut hp = Biquad::highpass(48_000.0, 1_000.0, 0.707_106_77)?;
        let mut pk = Biquad::peaking(48_000.0, 1_000.0, 1.0, 0.0)?;
        let mut lp_out = 0.0;
        let mut hp_out = 0.0;
        for _ in 0..2_000 {
            lp_out = lp.process(1.0);
            hp_out = hp.process(1.0);
            let pk_out = pk.process(0.75);
            assert!((pk_out - 0.75).abs() < 1e-5);
        }
        assert!((lp_out - 1.0).abs() < 1e-3);
        assert!(hp_out.abs() < 1e-3);

        assert!(matches!(
            Biquad::lowpass(48_000.0, 30_000.0, 0.707),
            Err(DspError::InvalidCutoff(_))
        ));
        Ok(())
    }

    #[test]
    fn fft_round_trip_and_parseval_energy() -> Result<(), DspError> {
        let n = 256usize;
        let mut original = Vec::with_capacity(n);
        for i in 0..n {
            let t = (i as f32) / (n as f32);
            let re = (TAU * 5.0 * t).sin() + 0.5 * (TAU * 19.0 * t).cos();
            let im = 0.25 * (TAU * 11.0 * t).sin();
            original.push((re, im));
        }

        let time_energy: f64 = original
            .iter()
            .map(|&(r, i)| f64::from(r) * f64::from(r) + f64::from(i) * f64::from(i))
            .sum();

        let mut buf = original.clone();
        fft_radix2_in_place(&mut buf, false)?;

        let freq_energy: f64 = buf
            .iter()
            .map(|&(r, i)| f64::from(r) * f64::from(r) + f64::from(i) * f64::from(i))
            .sum::<f64>()
            / (n as f64);
        assert!((time_energy - freq_energy).abs() < 1e-3);

        fft_radix2_in_place(&mut buf, true)?;
        for (a, b) in original.iter().zip(buf.iter()) {
            assert!((a.0 - b.0).abs() < 1e-4);
            assert!((a.1 - b.1).abs() < 1e-4);
        }

        let mut bad = [(0.0f32, 0.0f32); 6];
        assert_eq!(
            fft_radix2_in_place(&mut bad, false),
            Err(DspError::NonPowerOfTwoFftLen(6))
        );
        let mut empty: [(f32, f32); 0] = [];
        assert_eq!(
            fft_radix2_in_place(&mut empty, false),
            Err(DspError::NonPowerOfTwoFftLen(0))
        );
        Ok(())
    }

    #[test]
    fn loudness_meter_full_scale_sine_lufs() -> Result<(), DspError> {
        let sr = 48_000.0f32;
        let mut stereo_meter = LoudnessMeter::new(sr)?;
        assert!(stereo_meter.momentary_lufs().is_infinite());

        let mut mono_meter = LoudnessMeter::new(sr)?;
        // Feed 1.0 second of full-scale 1 kHz sine (covers the 400 ms BS.1770 window).
        for n in 0..48_000usize {
            let s = (TAU * 1_000.0 * (n as f32) / sr).sin();
            stereo_meter.push_stereo(s, s);
            mono_meter.push_stereo(s, 0.0);
        }

        // EBU Tech 3341 calibration:
        // 0 dBFS peak 1 kHz stereo sine -> ~0.0 LUFS; single-channel -> ~-3.01 LUFS.
        let stereo_lufs = stereo_meter.momentary_lufs();
        let mono_lufs = mono_meter.momentary_lufs();
        assert!(
            stereo_lufs.abs() < 0.15,
            "expected ~0.0 LUFS for full-scale stereo 1 kHz sine, got {stereo_lufs}"
        );
        assert!(
            (mono_lufs - (-3.010_3)).abs() < 0.15,
            "expected ~-3.01 LUFS for full-scale mono 1 kHz sine, got {mono_lufs}"
        );

        assert!(matches!(
            LoudnessMeter::new(1_000.0),
            Err(DspError::InvalidSampleRate(_))
        ));
        Ok(())
    }
}
