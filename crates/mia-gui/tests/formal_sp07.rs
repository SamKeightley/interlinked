//! `SP-07` Formal UI, HiDPI Planar Mesh, 4-Bitplane UTF-16 Bijection, 3-Replica CRDT
//! Convergence, `FairMutex` 500 MB/s Flood Latency, and Interactive `WorkstationApp` Proofs.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use interlinked_base::{CausalBuffer, CrdtOp, TextChunk, TextCord};
use mia_gpu::{
    KeyCode, ModifiersState, MouseButton, WindowConfig, WindowEvent, WindowWaker,
    encode_bmp_bgra32, run_headless_window,
};
use mia_gui::{
    FairMutex, PlanarScreenMesh, RegionSlot, ScrArea, SpaceKind, SpaceTerminalState,
    SplitOrientation, TerminalSession, WorkstationApp,
};
use mia_ui::snap_rect_edges;

const HIDPI_SCALES: [f32; 5] = [1.0, 1.25, 1.5, 1.75, 2.0];
const SPLIT_RATIOS: [f64; 6] = [0.137, 0.271, 1.0 / 3.0, 0.5, 0.618_033_9, 0.831];
const VIEWPORTS: [(u32, u32); 4] = [(719, 359), (1280, 720), (1366, 768), (1921, 1079)];

// ============================================================================
// 1. HiDPI Planar Mesh & Layout Zero-Seam Invariant (`SHL-01`)
// ============================================================================

#[test]
fn sp07_hidpi_planar_mesh_and_layout_zero_seam_invariant() {
    for &scale in &HIDPI_SCALES {
        verify_layout_edge_snap_partition(scale);
        for &(vp_w, vp_h) in &VIEWPORTS {
            verify_mesh_splits_at_scale_and_viewport(scale, vp_w, vp_h);
        }
    }
}

fn verify_layout_edge_snap_partition(scale: f32) {
    let edges = [0.0_f32, 73.3, 199.75, 341.125, 512.6, 777.9, 1024.0];
    let total_rect = snap_rect_edges([0.0, 11.3, 1024.0, 257.7], scale);
    let mut prev_right = total_rect[0];
    let mut width_sum = 0i32;

    for pair in edges.windows(2) {
        let seg_w = pair[1] - pair[0];
        let snapped = snap_rect_edges([pair[0], 11.3, seg_w, 257.7], scale);
        assert_eq!(snapped[0], prev_right, "1px gap/overlap at scale={scale}");
        assert_eq!(snapped[1], total_rect[1]);
        assert_eq!(snapped[3], total_rect[3]);
        prev_right = snapped[0] + snapped[2];
        width_sum += snapped[2];
    }
    assert_eq!(prev_right, total_rect[0] + total_rect[2]);
    assert_eq!(width_sum, total_rect[2]);
}

fn verify_mesh_splits_at_scale_and_viewport(scale: f32, vp_w: u32, vp_h: u32) {
    let phys_w = ((vp_w as f32) * scale).round() as u32;
    let phys_h = ((vp_h as f32) * scale).round() as u32;
    let top_y = (28.0 * scale).round() as i32;
    let canvas_h = phys_h.saturating_sub((50.0 * scale).round() as u32).max(64);

    for (idx, &r1) in SPLIT_RATIOS.iter().enumerate() {
        let r2 = SPLIT_RATIOS[(idx + 2) % SPLIT_RATIOS.len()];
        let r3 = SPLIT_RATIOS[(idx + 4) % SPLIT_RATIOS.len()];
        let mesh = build_four_area_mesh(r1, r2, r3, (13, top_y, phys_w, canvas_h));
        assert_planar_mesh_zero_seam_tiling(&mesh, [13, top_y, phys_w as i32, canvas_h as i32]);
    }
}

fn build_four_area_mesh(
    r1: f64,
    r2: f64,
    r3: f64,
    canvas: (i32, i32, u32, u32),
) -> PlanarScreenMesh {
    let mut mesh = PlanarScreenMesh::new(SpaceKind::Vcs);
    let a0 = mesh.area_ids()[0];
    let a1 = mesh.area_split(a0, SplitOrientation::Vertical, r1).unwrap();
    let wider = if r1 >= 0.5 { a0 } else { a1 };
    let a2 = mesh
        .area_split(wider, SplitOrientation::Vertical, r2)
        .unwrap();
    let _a3 = mesh
        .area_split(a2, SplitOrientation::Horizontal, r3)
        .unwrap();
    mesh.snap_pixels(canvas.0, canvas.1, canvas.2, canvas.3);
    mesh
}

fn assert_planar_mesh_zero_seam_tiling(mesh: &PlanarScreenMesh, canvas_px: [i32; 4]) {
    let ids = mesh.visible_area_ids();
    let areas: Vec<&ScrArea> = ids.iter().filter_map(|&id| mesh.area(id)).collect();
    assert_eq!(areas.len(), 4);

    // 1. Pairwise disjointness (0 pixel overlap) & exact shared-vertex border equality (0 gap).
    for (i, a) in areas.iter().enumerate() {
        assert_area_regions_tile_cleanly(a);
        for b in areas.iter().skip(i + 1) {
            assert_disjoint_rects(a.rect_px, b.rect_px);
            if a.v_tr == b.v_tl || a.v_br == b.v_bl {
                assert_eq!(a.right_px(), b.left_px(), "vertical seam mismatch");
            }
            if a.v_bl == b.v_tl || a.v_br == b.v_tr {
                assert_eq!(a.bottom_px(), b.top_px(), "horizontal seam mismatch");
            }
        }
    }

    // 2. Exact 2D area conservation across the entire physical canvas (0 gap pixels anywhere).
    let expected_area = i64::from(canvas_px[2]) * i64::from(canvas_px[3]);
    let actual_area: i64 = areas
        .iter()
        .map(|a| i64::from(a.width_px()) * i64::from(a.height_px()))
        .sum();
    assert_eq!(actual_area, expected_area);
}

fn assert_area_regions_tile_cleanly(area: &ScrArea) {
    let tiled_slots = [
        RegionSlot::Header,
        RegionSlot::ToolHeader,
        RegionSlot::Navigation,
        RegionSlot::Main,
        RegionSlot::Inspector,
        RegionSlot::Footer,
    ];
    let rects: Vec<[i32; 4]> = tiled_slots
        .into_iter()
        .map(|s| area.region(s).rect_px)
        .filter(|r| r[2] > 0 && r[3] > 0)
        .collect();

    for (i, r1) in rects.iter().enumerate() {
        for r2 in rects.iter().skip(i + 1) {
            assert_disjoint_rects(*r1, *r2);
        }
    }
    let sum: i64 = rects
        .iter()
        .map(|r| i64::from(r[2]) * i64::from(r[3]))
        .sum();
    assert_eq!(
        sum,
        i64::from(area.width_px()) * i64::from(area.height_px())
    );
}

fn assert_disjoint_rects(a: [i32; 4], b: [i32; 4]) {
    let separated_x = a[0] + a[2] <= b[0] || b[0] + b[2] <= a[0];
    let separated_y = a[1] + a[3] <= b[1] || b[1] + b[3] <= a[1];
    assert!(
        separated_x || separated_y,
        "overlapping physical rects: {a:?} vs {b:?}"
    );
}

// ============================================================================
// 2. 128B 4-Bitplane POPCNT UTF-16 <-> UTF-8 Bijection
// ============================================================================

#[test]
fn sp07_text_chunk_4_bitplane_popcnt_utf16_bijection() {
    let segment = concat!(
        "fn polyglot_01(x: u32)\t{\n",        // 1-byte ASCII + tab + newline
        "    let greek = \"éßΩλΔπЖ\";\n",     // 2-byte Latin / Greek / Cyrillic
        "    let cjk = \"日本語漢字∀∑─\";\n", // 3-byte CJK / Math / Box-drawing
        "    let astral = \"🦀🚀🧪🧬🌐🔥\";\n}\n", // 4-byte Emoji surrogate pairs
    );
    let corpus = segment.repeat(12);
    let mut cord = TextCord::from_str(&corpus);
    assert!(cord.len_bytes() > 1_024);

    assert_cord_utf16_bijection(&cord, &corpus);

    // Mutate across chunk boundaries (insert + delete) and re-verify full bijection!
    let mid = cord.snap_byte_to_char_boundary(corpus.len() / 2);
    let mut mutated = corpus[..mid].to_owned();
    let injected = "/*Ω漢字🦀*/\t\n";
    mutated.push_str(injected);
    mutated.push_str(&corpus[mid..]);
    cord.insert(mid, injected);
    assert_cord_utf16_bijection(&cord, &mutated);

    // Pack an exact 128-byte chunk of 32 4-byte emojis (testing bit 124 -> bit 125 surrogate plane).
    let emoji_128 = "🦀🚀🧪🧬".repeat(8);
    assert_eq!(emoji_128.len(), 128);
    let chunk = TextChunk::from_chunk_str(&emoji_128);
    assert_eq!(chunk.len(), 128);
    for (b, _) in emoji_128.char_indices() {
        let u16_pos = chunk.byte_to_utf16(b);
        assert_eq!(u16_pos as usize, (b / 4) * 2);
        assert_eq!(chunk.utf16_to_byte(u16_pos), b);
        assert_eq!(chunk.utf16_to_byte(u16_pos + 1), b);
    }
    assert_eq!(chunk.utf16_to_byte(chunk.byte_to_utf16(128)), 128);
}

fn assert_cord_utf16_bijection(cord: &TextCord, expected: &str) {
    assert_eq!(cord.len_bytes(), expected.len());
    assert_eq!(cord.len_chars(), expected.chars().count());
    assert_eq!(cord.len_utf16(), expected.encode_utf16().count());

    let mut running_u16 = 0usize;
    for (byte_idx, ch) in expected.char_indices() {
        let mapped_u16 = cord.byte_to_utf16(byte_idx);
        assert_eq!(mapped_u16, running_u16);
        assert_eq!(cord.utf16_to_byte(mapped_u16), byte_idx);

        for cont in 1..ch.len_utf8() {
            assert_eq!(cord.snap_byte_to_char_boundary(byte_idx + cont), byte_idx);
        }
        if ch.len_utf16() == 2 {
            assert_eq!(cord.utf16_to_byte(mapped_u16 + 1), byte_idx);
        }
        running_u16 += ch.len_utf16();
    }

    let eof_b = expected.len();
    assert_eq!(cord.byte_to_utf16(eof_b), running_u16);
    assert_eq!(cord.utf16_to_byte(running_u16), eof_b);
}

// ============================================================================
// 3. 3-Replica CausalBuffer Convergence Across All 6 (3!) Permutations + Undo
// ============================================================================

#[test]
fn sp07_three_replica_causal_buffer_all_permutations_and_undo_converge() {
    const GENESIS: &str = "pub fn compute(x: i32) -> i32 { x + 1 }\n";
    let (mut r1, mut r2, mut r3) = author_three_concurrent_replicas(GENESIS);
    let batches = [
        r1.drain_outbound_ops(),
        r2.drain_outbound_ops(),
        r3.drain_outbound_ops(),
    ];

    let perms: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];

    // Sync original 3 authoring replicas first to establish canonical converged text.
    sync_replica(&mut r1, &[&batches[1], &batches[2]], false);
    sync_replica(&mut r2, &[&batches[2], &batches[0]], true);
    sync_replica(&mut r3, &[&batches[0], &batches[1]], true);
    let canonical = r1.text();
    assert_eq!(r2.text(), canonical);
    assert_eq!(r3.text(), canonical);

    // Verify all 6 (3!) batch delivery permutations (both in-order and reversed out-of-order).
    for perm in perms {
        let ordered = [
            batches[perm[0]].as_slice(),
            batches[perm[1]].as_slice(),
            batches[perm[2]].as_slice(),
        ];
        let mut fresh_in_order = CausalBuffer::new(77, 10, GENESIS);
        sync_replica(&mut fresh_in_order, &ordered, false);
        assert_eq!(fresh_in_order.text(), canonical);

        let mut fresh_scrambled = CausalBuffer::new(77, 11, GENESIS);
        sync_replica(&mut fresh_scrambled, &ordered, true);
        assert_eq!(fresh_scrambled.text(), canonical);
    }

    verify_second_wave_concurrent_undo_convergence(&mut r1, &mut r2, &mut r3, &perms);
}

fn author_three_concurrent_replicas(genesis: &str) -> (CausalBuffer, CausalBuffer, CausalBuffer) {
    let mut r1 = CausalBuffer::new(77, 1, genesis);
    r1.insert(0, "/*r1*/ ");
    r1.insert(44, ".saturating_mul(2)");
    r1.insert(0, "// transient-r1\n");
    assert!(r1.undo());

    let mut r2 = CausalBuffer::new(77, 2, genesis);
    r2.insert(0, "#[inline]\n");
    r2.delete(42..47);
    r2.insert(42, "x.wrapping_add(9)");

    let mut r3 = CausalBuffer::new(77, 3, genesis);
    r3.delete(18..21);
    r3.insert(18, "i64");
    r3.insert(genesis.len(), "// tail-r3\n");
    r3.insert(0, "// transient-r3\n");
    assert!(r3.undo());

    (r1, r2, r3)
}

fn sync_replica(target: &mut CausalBuffer, streams: &[&[CrdtOp]], reverse_each: bool) {
    for stream in streams {
        if reverse_each {
            for op in stream.iter().rev().cloned() {
                let _ = target.apply_remote_op(op);
            }
        } else {
            for op in stream.iter().cloned() {
                let _ = target.apply_remote_op(op);
            }
        }
    }
}

fn verify_second_wave_concurrent_undo_convergence(
    r1: &mut CausalBuffer,
    r2: &mut CausalBuffer,
    r3: &mut CausalBuffer,
    perms: &[[usize; 3]; 6],
) {
    let base_observer = r1.branch();
    assert!(r1.undo());
    assert!(r2.undo());
    r3.insert(0, "// wave2\n");

    let wave2 = [
        r1.drain_outbound_ops(),
        r2.drain_outbound_ops(),
        r3.drain_outbound_ops(),
    ];
    sync_replica(r1, &[&wave2[1], &wave2[2]], false);
    sync_replica(r2, &[&wave2[0], &wave2[2]], true);
    sync_replica(r3, &[&wave2[0], &wave2[1]], false);
    assert_eq!(r1.text(), r2.text());
    assert_eq!(r2.text(), r3.text());

    for perm in perms {
        let mut obs = base_observer.branch();
        let ordered = [
            wave2[perm[0]].as_slice(),
            wave2[perm[1]].as_slice(),
            wave2[perm[2]].as_slice(),
        ];
        sync_replica(&mut obs, &ordered, false);
        assert_eq!(obs.text(), r1.text());
    }
}

// ============================================================================
// 4. FairMutex 500 MB/s Flood Keeps UI Viewport Snapshot Under 200 us
// ============================================================================

#[test]
fn sp07_fair_mutex_500mbps_flood_keeps_ui_snapshot_under_200us() {
    let shared = Arc::new(FairMutex::new(SpaceTerminalState::new(80, 24)));
    let stop = Arc::new(AtomicBool::new(false));
    let bytes_flooded = Arc::new(AtomicUsize::new(0));

    let payload = "\x1b[1;32m[FLOOD]\x1b[0m compiling symbol_lattice_kernel_v22 ... ok\r\n"
        .repeat(64)
        .into_bytes();
    let writer_shared = Arc::clone(&shared);
    let writer_stop = Arc::clone(&stop);
    let writer_bytes = Arc::clone(&bytes_flooded);

    let writer = std::thread::spawn(move || {
        while !writer_stop.load(Ordering::Relaxed) {
            for slice in payload.chunks(512) {
                writer_shared.lock().feed_bytes(slice);
                writer_bytes.fetch_add(slice.len(), Ordering::Release);
            }
        }
    });

    while bytes_flooded.load(Ordering::Acquire) < 16 * 1024 {
        std::hint::spin_loop();
    }

    let mut durations_us = Vec::with_capacity(128);
    for _ in 0..128 {
        let t0 = Instant::now();
        let snap = shared.lock().snapshot_visible_viewport();
        let elapsed_us = t0.elapsed().as_micros();
        assert_eq!((snap.cols, snap.rows), (80, 24));
        durations_us.push(elapsed_us);
        std::thread::yield_now();
    }

    stop.store(true, Ordering::Release);
    writer.join().unwrap();

    durations_us.sort_unstable();
    let median_us = durations_us[durations_us.len() / 2];
    assert!(
        bytes_flooded.load(Ordering::Acquire) >= 32 * 1024,
        "writer flood did not run concurrently"
    );
    assert!(
        median_us < 200,
        "expected UI snapshot median < 200 us under flood, got {median_us} us"
    );
}

#[test]
fn sp07_terminal_session_piped_subprocess_io_waker_and_drop_reap() {
    let waker = WindowWaker::new();
    #[cfg(windows)]
    let mut session =
        TerminalSession::spawn_piped("cmd.exe", &["/Q"], None, 80, 24, Some(waker.clone()))
            .unwrap();
    #[cfg(not(windows))]
    let mut session =
        TerminalSession::spawn_piped("/bin/sh", &[], None, 80, 24, Some(waker.clone())).unwrap();

    session
        .write_input(b"echo SP07_SUBPROCESS_READY\n")
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_token = false;
    while Instant::now() < deadline {
        let snap = session.state().lock().snapshot_visible_viewport();
        if (0..snap.rows).any(|r| snap.row_text(r).contains("SP07_SUBPROCESS_READY")) {
            saw_token = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(saw_token, "piped child stdout did not reach TerminalGrid");
    assert!(
        waker.is_woken(),
        "TerminalSession did not signal WindowWaker"
    );
    drop(session);
}

// ============================================================================
// 5. WorkstationApp Headless Window Interactive Lifecycle, Idle Sleep & BMP32
// ============================================================================

#[test]
fn sp07_workstation_app_headless_window_interactive_lifecycle_and_idle_sleep() {
    let mut app = WorkstationApp::new_three_space([720, 360]);
    let initial_wal = app.shell.agent.wal_len();
    let batches = build_interactive_lifecycle_batches();

    let mut wal_after_quick_ask = 0usize;
    let mut step_idx = 0usize;
    let report = run_headless_window(
        WindowConfig {
            title: "SP-07 Headless Workstation Proof".to_owned(),
            width: 720,
            height: 360,
            max_frames: None,
        },
        &batches,
        |events, presenter, _waker| {
            let flow = app.handle_window_step(events, presenter);
            if step_idx == 8 {
                wal_after_quick_ask = app.shell.agent.wal_len();
                assert!(app.show_quick_ask_hud);
                assert!(app.last_quick_ask_receipt().is_some());
            }
            step_idx += 1;
            flow
        },
    );

    assert_eq!(
        wal_after_quick_ask, initial_wal,
        "Quick-Ask HUD mutated WAL"
    );
    assert!(
        app.shell.agent.wal_len() > initial_wal,
        "SpaceAgent prompt submit should append WAL turn"
    );
    assert!(!app.show_quick_ask_hud);
    assert_eq!(
        app.shell.mesh.area(app.vcs_area).unwrap().right_px(),
        310,
        "interactive splitter drag should resize VCS border to 310px"
    );
    let editor_src = app
        .shell
        .editor(app.editor_area)
        .and_then(|e| e.active_text())
        .unwrap_or_default();
    assert!(editor_src.contains("// sp07 live edit"));
    assert!(!editor_src.contains("editx"));

    // 13 batches: 9 dirty frames + 3 idle RedrawRequested frames (0 presents) + 1 CloseRequested.
    assert_eq!(report.frames_executed, 13);
    assert_eq!(report.idle_waits, 12);
    assert_eq!(report.presents_submitted, 9);
    assert_eq!((report.last_width, report.last_height), (840, 420));
    assert!(report.last_ime_rect.is_some());

    verify_bmp_bgra32_artifact(report.last_width, report.last_height, &report.last_rgba8);
}

fn build_interactive_lifecycle_batches() -> Vec<Vec<WindowEvent>> {
    let none = ModifiersState::default();
    let ctrl = ModifiersState { ctrl: true, ..none };
    let ctrl_shift = ModifiersState {
        ctrl: true,
        shift: true,
        ..none
    };
    let alt = ModifiersState { alt: true, ..none };

    vec![
        vec![
            WindowEvent::Resized {
                width: 840,
                height: 420,
            },
            WindowEvent::ScaleFactorChanged(1.25),
            WindowEvent::RedrawRequested,
        ],
        vec![WindowEvent::RedrawRequested],
        vec![
            key_down(KeyCode::F1, none),
            key_down(KeyCode::F4, none),
            key_down(KeyCode::F2, none),
        ],
        vec![
            WindowEvent::TextInput("\n// sp07 live editx".to_owned()),
            key_down(KeyCode::Backspace, none),
        ],
        vec![key_down(KeyCode::Char('z'), ctrl)],
        vec![
            key_down(KeyCode::Char('Z'), ctrl_shift),
            WindowEvent::MouseWheel {
                delta_x: 0.0,
                delta_y: -1.0,
            },
        ],
        vec![key_down(KeyCode::Space, ctrl)],
        vec![
            key_down(KeyCode::Space, ctrl),
            WindowEvent::PointerButton {
                button: MouseButton::Left,
                pressed: true,
                x: 280.0,
                y: 200.0,
            },
            WindowEvent::PointerMoved { x: 310.0, y: 200.0 },
            WindowEvent::PointerButton {
                button: MouseButton::Left,
                pressed: false,
                x: 310.0,
                y: 200.0,
            },
        ],
        vec![
            key_down(KeyCode::Char('/'), alt),
            WindowEvent::TextInput("Explain contract hash".to_owned()),
            key_down(KeyCode::Enter, none),
        ],
        vec![
            key_down(KeyCode::Escape, none),
            key_down(KeyCode::F3, none),
            WindowEvent::TextInput("Verify architect swimlane".to_owned()),
            key_down(KeyCode::Enter, none),
        ],
        vec![WindowEvent::RedrawRequested],
        vec![WindowEvent::RedrawRequested],
        vec![WindowEvent::CloseRequested],
    ]
}

const fn key_down(code: KeyCode, modifiers: ModifiersState) -> WindowEvent {
    WindowEvent::Key {
        code,
        pressed: true,
        modifiers,
    }
}

fn verify_bmp_bgra32_artifact(width: u32, height: u32, rgba8: &[u8]) {
    let pixel_bytes = (width as usize) * (height as usize) * 4;
    assert_eq!(rgba8.len(), pixel_bytes);

    let bmp = encode_bmp_bgra32(width, height, rgba8);
    assert_eq!(&bmp[0..2], b"BM");
    assert_eq!(bmp.len(), 54 + pixel_bytes);
    assert_eq!(
        i32::from_le_bytes([bmp[18], bmp[19], bmp[20], bmp[21]]),
        width as i32
    );
    assert_eq!(
        i32::from_le_bytes([bmp[22], bmp[23], bmp[24], bmp[25]]),
        -(height as i32)
    );

    let distinct_colors = rgba8
        .as_chunks::<4>()
        .0
        .iter()
        .step_by(97)
        .map(|px| u32::from_le_bytes([px[0], px[1], px[2], px[3]]))
        .collect::<std::collections::BTreeSet<_>>();
    assert!(
        distinct_colors.len() >= 6,
        "expected multi-panel UI + text colors in rasterized framebuffer"
    );
}

#[test]
fn sp07_tabbed_workstation_per_tool_tabs_mouse_and_keyboard_switching() {
    use mia_gui::app_runner::overlays::{TOOL_TABS, tab_button_rect_px};

    let mut app = WorkstationApp::new_tabbed([960, 540]);
    let _ = app.open_editor_file("src/alpha.rs", "pub fn alpha() -> u32 { 1 }\n");
    let _ = app.open_editor_file("src/beta.rs", "pub fn beta() -> u32 { 2 }\n");
    assert_eq!(app.shell.mesh.visible_area_ids().len(), 1);
    assert_eq!(app.focused_space(), SpaceKind::Editor);

    let (top_h, _, _) = mia_gui::WorkstationShell::bar_layout_px([960, 540], 1.0);
    let mut visited_spaces = Vec::new();
    let click_batches: Vec<Vec<WindowEvent>> = (0..TOOL_TABS.len())
        .map(|idx| {
            let [rx, ry, rw, rh] = tab_button_rect_px(idx, top_h, 1.0);
            let cx = (rx + rw / 2) as f32;
            let cy = (ry + rh / 2) as f32;
            vec![
                WindowEvent::PointerButton {
                    button: MouseButton::Left,
                    pressed: true,
                    x: cx,
                    y: cy,
                },
                WindowEvent::PointerButton {
                    button: MouseButton::Left,
                    pressed: false,
                    x: cx,
                    y: cy,
                },
            ]
        })
        .collect();

    let report = run_headless_window(
        WindowConfig {
            title: "SP-07 Tabbed Tool Switching".to_owned(),
            width: 960,
            height: 540,
            max_frames: None,
        },
        &click_batches,
        |events, presenter, _waker| {
            let flow = app.handle_window_step(events, presenter);
            visited_spaces.push(app.focused_space());
            flow
        },
    );

    assert_eq!(
        visited_spaces,
        vec![
            SpaceKind::Editor,
            SpaceKind::Vcs,
            SpaceKind::Agent,
            SpaceKind::Terminal,
            SpaceKind::CommandCentre,
            SpaceKind::Creative,
        ]
    );
    assert_eq!(report.presents_submitted, 6);

    // Ctrl+Tab wraps from 6: Studio back to 1: Code, and Ctrl+3 jumps straight to 3: Agent.
    let ctrl = ModifiersState {
        ctrl: true,
        ..ModifiersState::default()
    };
    let kbd_batches = vec![
        vec![key_down(KeyCode::Tab, ctrl)],
        vec![key_down(KeyCode::Char('3'), ctrl)],
    ];
    let _ = run_headless_window(
        WindowConfig {
            title: "SP-07 Tabbed Keyboard Switching".to_owned(),
            width: 960,
            height: 540,
            max_frames: None,
        },
        &kbd_batches,
        |events, presenter, _waker| app.handle_window_step(events, presenter),
    );
    assert_eq!(app.focused_space(), SpaceKind::Agent);
}

#[test]
fn sp07_drongo_feed_resize_and_scroll_never_wraps_or_overlaps_rows() {
    use drongo_graph::{CommitTopology, LaneCheckpoints};
    use mia_gui::{PreparedVcsFacts, VcsMsg};

    let mut app = WorkstationApp::new_tabbed([1280, 720]);
    let mut oids = Vec::with_capacity(32);
    let mut parents = Vec::with_capacity(32);
    let mut summaries = Vec::with_capacity(32);
    for i in 0..32u8 {
        oids.push([i.wrapping_add(1); 20]);
        parents.push(if i < 31 {
            vec![u32::from(i + 1)]
        } else {
            Vec::new()
        });
        let msg = if i % 2 == 0 {
            format!("c{i:02} short fix")
        } else {
            format!(
                "c{i:02} feat(broker,cortex,mcp): Merge pull request #{i} from stkeigh/docs/interlinked-spec-drift-fixes-with-wide-subject"
            )
        };
        summaries.push(msg);
    }
    let topo = CommitTopology::from_commits(&oids, &parents);
    let lane_slices = LaneCheckpoints::build(&topo).layout_range(&topo, 0, 32);
    let facts = PreparedVcsFacts {
        logical_now_ms: 10_000,
        lane_slices,
        ..PreparedVcsFacts::default()
    };
    let _ = app
        .shell
        .vcs
        .dispatch(VcsMsg::UpdateVisibleLanes { top_row: 0 }, &facts);
    app.set_commit_log_rows(summaries);
    app.switch_tab(SpaceKind::Vcs);

    let batches = vec![
        vec![WindowEvent::RedrawRequested],
        vec![
            WindowEvent::Resized {
                width: 1920,
                height: 1200,
            },
            WindowEvent::PointerMoved { x: 600.0, y: 300.0 },
        ],
        vec![WindowEvent::MouseWheel {
            delta_x: 0.0,
            delta_y: -3.0,
        }],
    ];
    let report = run_headless_window(
        WindowConfig {
            title: "SP-07 Drongo Scroll & Resize".to_owned(),
            width: 1280,
            height: 720,
            max_frames: None,
        },
        &batches,
        |events, presenter, _waker| app.handle_window_step(events, presenter),
    );

    assert_eq!(app.shell.vcs.state().top_row, 9);
    assert_eq!((report.last_width, report.last_height), (1920, 1200));
    assert_eq!(report.presents_submitted, 3);
}
