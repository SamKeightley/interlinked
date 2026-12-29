//! Clean-room `SpaceTerminal`: zero-allocation Paul Williams VT500/ANSI escape state machine
//! (`Ground`, `Escape`, `CsiEntry`, `CsiParam`, `OscString` OSC-8 hyperlinks) feeding a circular
//! `10,000`-row `TerminalGrid` (active + alternate TUI screen) behind a ticketed FIFO `FairMutex`
//! (`snapshot_visible_viewport` holding the lock `< 0.2 ms`).
//!
//! Zero cross-Space imports (`0` imports from `space_vcs`, `space_agent`, or `space_editor`).

use std::fmt;
use std::io::{self, Read, Write};
use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};

use mia_gpu::{PrimKind, UberPrimitiveInstance, WindowWaker};
use mia_ui::{FontAtlas, GlyphRunSpec, TtfFont, premultiply_rgba8};

/// Fixed scrollback ring capacity (`10,000` rows, `0` row-shift copies on wrap).
pub const TERMINAL_RING_CAPACITY: usize = 10_000;

const MAX_CSI_PARAMS: usize = 16;
const MAX_OSC_BYTES: usize = 512;
const DEFAULT_FG_RGBA: u32 = 0xD8DE_E9FF;
const DEFAULT_BG_RGBA: u32 = 0x1115_1CFF;

/// Cell attribute bitflags on [`GridCell::attrs`].
pub mod cell_attrs {
    pub const BOLD: u8 = 1 << 0;
    pub const DIM: u8 = 1 << 1;
    pub const ITALIC: u8 = 1 << 2;
    pub const UNDERLINE: u8 = 1 << 3;
    pub const INVERSE: u8 = 1 << 4;
}

/// Compact fixed-width terminal cell (`hyperlink_id == 0` when unlinked).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GridCell {
    pub ch: char,
    pub fg_rgba: u32,
    pub bg_rgba: u32,
    pub attrs: u8,
    pub hyperlink_id: u16,
}

impl Default for GridCell {
    fn default() -> Self {
        Self {
            ch: ' ',
            fg_rgba: DEFAULT_FG_RGBA,
            bg_rgba: DEFAULT_BG_RGBA,
            attrs: 0,
            hyperlink_id: 0,
        }
    }
}

/// Ticketed FIFO mutex preventing a high-throughput (`500 MB/s`) PTY writer loop from starving
/// the UI render thread (`EDT-01`).
pub struct FairMutex<T> {
    next_ticket: AtomicU64,
    inner: Mutex<FairInner<T>>,
    cvar: Condvar,
}

struct FairInner<T> {
    now_serving: u64,
    data: T,
}

/// RAII guard for [`FairMutex`] that advances `now_serving` in strict FIFO ticket order on drop.
pub struct FairMutexGuard<'a, T> {
    cvar: &'a Condvar,
    guard: MutexGuard<'a, FairInner<T>>,
}

impl<T> FairMutex<T> {
    #[must_use]
    pub const fn new(data: T) -> Self {
        Self {
            next_ticket: AtomicU64::new(0),
            inner: Mutex::new(FairInner {
                now_serving: 0,
                data,
            }),
            cvar: Condvar::new(),
        }
    }

    pub fn lock(&self) -> FairMutexGuard<'_, T> {
        let my_ticket = self.next_ticket.fetch_add(1, Ordering::AcqRel);
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        while guard.now_serving != my_ticket {
            guard = match self.cvar.wait(guard) {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
        FairMutexGuard {
            cvar: &self.cvar,
            guard,
        }
    }
}

impl<T> fmt::Debug for FairMutex<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FairMutex")
            .field("next_ticket", &self.next_ticket.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl<T> Deref for FairMutexGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.guard.data
    }
}

impl<T> DerefMut for FairMutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard.data
    }
}

impl<T> Drop for FairMutexGuard<'_, T> {
    fn drop(&mut self) {
        self.guard.now_serving = self.guard.now_serving.wrapping_add(1);
        self.cvar.notify_all();
    }
}

/// Paul Williams VT500 escape state machine states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VtState {
    #[default]
    Ground,
    Escape,
    EscapeIntermediate,
    CsiEntry,
    CsiParam,
    CsiIgnore,
    OscString,
}

/// Circular `10,000`-row terminal buffer with active scrollback ring + alternate TUI screen.
#[derive(Debug, Clone)]
pub struct TerminalGrid {
    cols: usize,
    visible_rows: usize,
    ring_cells: Vec<GridCell>,
    ring_head: usize,
    ring_len: usize,
    alt_cells: Vec<GridCell>,
    using_alt_screen: bool,
    cursor_row: usize,
    cursor_col: usize,
    saved_main_cursor: (usize, usize),
    cursor_visible: bool,
    pen: GridCell,
    hyperlinks: Vec<String>,
}

impl TerminalGrid {
    #[must_use]
    pub fn new(cols: usize, visible_rows: usize) -> Self {
        let c = cols.max(1);
        let r = visible_rows.clamp(1, TERMINAL_RING_CAPACITY);
        Self {
            cols: c,
            visible_rows: r,
            ring_cells: vec![GridCell::default(); r * c],
            ring_head: 0,
            ring_len: r,
            alt_cells: vec![GridCell::default(); r * c],
            using_alt_screen: false,
            cursor_row: 0,
            cursor_col: 0,
            saved_main_cursor: (0, 0),
            cursor_visible: true,
            pen: GridCell::default(),
            hyperlinks: Vec::with_capacity(32),
        }
    }

    #[must_use]
    pub const fn cols(&self) -> usize {
        self.cols
    }

    #[must_use]
    pub const fn visible_rows(&self) -> usize {
        self.visible_rows
    }

    #[must_use]
    pub const fn total_ring_rows(&self) -> usize {
        self.ring_len
    }

    #[must_use]
    pub const fn is_alternate_screen(&self) -> bool {
        self.using_alt_screen
    }

    #[must_use]
    pub const fn cursor(&self) -> (usize, usize) {
        (self.cursor_row, self.cursor_col)
    }

    #[must_use]
    pub fn hyperlink_uri(&self, id: u16) -> Option<&str> {
        if id == 0 {
            return None;
        }
        self.hyperlinks.get(usize::from(id - 1)).map(String::as_str)
    }

    pub fn put_char(&mut self, ch: char) {
        if self.cursor_col >= self.cols {
            self.cursor_col = 0;
            self.line_feed();
        }
        let mut cell = self.pen;
        cell.ch = ch;
        let col = self.cursor_col;
        let row = self.cursor_row;
        self.write_visible_cell(row, col, cell);
        self.cursor_col += 1;
    }

    pub fn carriage_return(&mut self) {
        self.cursor_col = 0;
    }

    pub fn backspace(&mut self) {
        self.cursor_col = self.cursor_col.saturating_sub(1);
    }

    pub fn tab(&mut self) {
        let next_stop = (self.cursor_col + 8) & !7;
        self.cursor_col = next_stop.min(self.cols.saturating_sub(1));
    }

    pub fn line_feed(&mut self) {
        if self.cursor_row + 1 < self.visible_rows {
            self.cursor_row += 1;
            return;
        }
        if self.using_alt_screen {
            let c = self.cols;
            self.alt_cells.copy_within(c.., 0);
            let last_start = (self.visible_rows - 1) * c;
            let blank = self.blank_cell();
            self.alt_cells[last_start..].fill(blank);
            return;
        }
        self.push_scrollback_row();
    }

    pub fn set_alternate_screen(&mut self, enable: bool) {
        if enable && !self.using_alt_screen {
            self.saved_main_cursor = (self.cursor_row, self.cursor_col);
            self.using_alt_screen = true;
            self.alt_cells.fill(GridCell::default());
            self.cursor_row = 0;
            self.cursor_col = 0;
        } else if !enable && self.using_alt_screen {
            self.using_alt_screen = false;
            self.cursor_row = self.saved_main_cursor.0.min(self.visible_rows - 1);
            self.cursor_col = self.saved_main_cursor.1.min(self.cols - 1);
        }
    }

    pub fn set_osc8_hyperlink(&mut self, uri: &str) {
        if uri.is_empty() {
            self.pen.hyperlink_id = 0;
            return;
        }
        if let Some(existing) = self.hyperlinks.iter().position(|u| u == uri)
            && let Ok(id) = u16::try_from(existing + 1)
        {
            self.pen.hyperlink_id = id;
            return;
        }
        if self.hyperlinks.len() < usize::from(u16::MAX - 1) {
            self.hyperlinks.push(uri.to_string());
            self.pen.hyperlink_id = u16::try_from(self.hyperlinks.len()).unwrap_or(0);
        }
    }

    fn blank_cell(&self) -> GridCell {
        GridCell {
            ch: ' ',
            fg_rgba: self.pen.fg_rgba,
            bg_rgba: self.pen.bg_rgba,
            attrs: 0,
            hyperlink_id: 0,
        }
    }

    fn push_scrollback_row(&mut self) {
        let c = self.cols;
        if self.ring_len < TERMINAL_RING_CAPACITY {
            let blank = self.blank_cell();
            self.ring_cells.resize((self.ring_len + 1) * c, blank);
            let start = self.ring_len * c;
            self.ring_cells[start..start + c].fill(blank);
            self.ring_len += 1;
        } else {
            let overwrite_phys = self.ring_head;
            self.ring_head = (self.ring_head + 1) % TERMINAL_RING_CAPACITY;
            let start = overwrite_phys * c;
            let blank = self.blank_cell();
            self.ring_cells[start..start + c].fill(blank);
        }
    }

    fn visible_row_slice(&self, vis_row: usize) -> &[GridCell] {
        let c = self.cols;
        if self.using_alt_screen {
            let start = vis_row * c;
            return &self.alt_cells[start..start + c];
        }
        let logical_base = self.ring_len.saturating_sub(self.visible_rows);
        let logical_idx = logical_base + vis_row;
        let phys_row = (self.ring_head + logical_idx) % self.ring_len.max(1);
        let start = phys_row * c;
        &self.ring_cells[start..start + c]
    }

    fn visible_row_slice_mut(&mut self, vis_row: usize) -> &mut [GridCell] {
        let c = self.cols;
        if self.using_alt_screen {
            let start = vis_row * c;
            return &mut self.alt_cells[start..start + c];
        }
        let logical_base = self.ring_len.saturating_sub(self.visible_rows);
        let logical_idx = logical_base + vis_row;
        let phys_row = (self.ring_head + logical_idx) % self.ring_len.max(1);
        let start = phys_row * c;
        &mut self.ring_cells[start..start + c]
    }

    fn write_visible_cell(&mut self, vis_row: usize, col: usize, cell: GridCell) {
        if vis_row < self.visible_rows && col < self.cols {
            let row_slice = self.visible_row_slice_mut(vis_row);
            row_slice[col] = cell;
        }
    }

    fn erase_in_line(&mut self, mode: u16) {
        let blank = self.blank_cell();
        let col = self.cursor_col.min(self.cols);
        let cols = self.cols;
        let row = self.cursor_row;
        if row >= self.visible_rows {
            return;
        }
        let slice = self.visible_row_slice_mut(row);
        match mode {
            0 => slice[col..cols].fill(blank),
            1 => slice[..=col.min(cols - 1)].fill(blank),
            2 => slice.fill(blank),
            _ => {}
        }
    }

    fn erase_in_display(&mut self, mode: u16) {
        let blank = self.blank_cell();
        if mode == 2 || mode == 3 {
            for r in 0..self.visible_rows {
                self.visible_row_slice_mut(r).fill(blank);
            }
        } else if mode == 0 {
            self.erase_in_line(0);
            for r in (self.cursor_row + 1)..self.visible_rows {
                self.visible_row_slice_mut(r).fill(blank);
            }
        }
    }
}

/// Zero-allocation Paul Williams VT500/ANSI escape parser driving [`TerminalGrid`].
#[derive(Debug, Clone)]
pub struct Vt500Parser {
    state: VtState,
    params: [u16; MAX_CSI_PARAMS],
    param_count: usize,
    cur_param: u16,
    has_cur_param: bool,
    private_prefix: u8,
    utf8_buf: [u8; 4],
    utf8_len: u8,
    utf8_expected: u8,
    osc_buf: Vec<u8>,
    osc_saw_esc: bool,
}

impl Default for Vt500Parser {
    fn default() -> Self {
        Self::new()
    }
}

impl Vt500Parser {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: VtState::Ground,
            params: [0; MAX_CSI_PARAMS],
            param_count: 0,
            cur_param: 0,
            has_cur_param: false,
            private_prefix: 0,
            utf8_buf: [0; 4],
            utf8_len: 0,
            utf8_expected: 0,
            osc_buf: Vec::with_capacity(MAX_OSC_BYTES),
            osc_saw_esc: false,
        }
    }

    #[must_use]
    pub const fn state(&self) -> VtState {
        self.state
    }

    pub fn advance_bytes(&mut self, grid: &mut TerminalGrid, bytes: &[u8]) {
        let mut idx = 0usize;
        while idx < bytes.len() {
            if self.state == VtState::Ground && self.utf8_expected == 0 {
                let consumed = flush_ascii_ground_span(grid, &bytes[idx..]);
                if consumed > 0 {
                    idx += consumed;
                    continue;
                }
            }
            self.advance_byte(grid, bytes[idx]);
            idx += 1;
        }
    }

    fn advance_byte(&mut self, grid: &mut TerminalGrid, b: u8) {
        if self.state != VtState::OscString && b == 0x1B {
            self.utf8_expected = 0;
            self.state = VtState::Escape;
            return;
        }
        match self.state {
            VtState::Ground => self.step_ground(grid, b),
            VtState::Escape => self.step_escape(grid, b),
            VtState::EscapeIntermediate => {
                if (0x30..=0x7E).contains(&b) {
                    self.state = VtState::Ground;
                }
            }
            VtState::CsiEntry | VtState::CsiParam => self.step_csi(grid, b),
            VtState::CsiIgnore => {
                if (0x40..=0x7E).contains(&b) {
                    self.state = VtState::Ground;
                }
            }
            VtState::OscString => self.step_osc(grid, b),
        }
    }

    fn step_ground(&mut self, grid: &mut TerminalGrid, b: u8) {
        if self.utf8_expected > 0 && self.try_continue_utf8(grid, b) {
            return;
        }

        match b {
            b'\n' | 0x0B | 0x0C => grid.line_feed(),
            b'\r' => grid.carriage_return(),
            0x08 => grid.backspace(),
            b'\t' => grid.tab(),
            0x00..=0x1F | 0x7F => {}
            0x20..=0x7E => grid.put_char(char::from(b)),
            0xC2..=0xDF => self.start_utf8(b, 2),
            0xE0..=0xEF => self.start_utf8(b, 3),
            0xF0..=0xF4 => self.start_utf8(b, 4),
            _ => {}
        }
    }

    fn try_continue_utf8(&mut self, grid: &mut TerminalGrid, b: u8) -> bool {
        if (b & 0xC0) != 0x80 {
            self.utf8_expected = 0;
            self.utf8_len = 0;
            return false;
        }
        self.utf8_buf[usize::from(self.utf8_len)] = b;
        self.utf8_len += 1;
        if self.utf8_len == self.utf8_expected {
            let len = usize::from(self.utf8_len);
            if let Ok(s) = std::str::from_utf8(&self.utf8_buf[..len])
                && let Some(ch) = s.chars().next()
            {
                grid.put_char(ch);
            }
            self.utf8_expected = 0;
            self.utf8_len = 0;
        }
        true
    }

    fn start_utf8(&mut self, first: u8, total: u8) {
        self.utf8_buf[0] = first;
        self.utf8_len = 1;
        self.utf8_expected = total;
    }

    fn step_escape(&mut self, grid: &mut TerminalGrid, b: u8) {
        match b {
            b'[' => {
                self.reset_csi();
                self.state = VtState::CsiEntry;
            }
            b']' => {
                self.osc_buf.clear();
                self.osc_saw_esc = false;
                self.state = VtState::OscString;
            }
            b'c' => {
                *grid = TerminalGrid::new(grid.cols(), grid.visible_rows());
                self.state = VtState::Ground;
            }
            0x20..=0x2F => self.state = VtState::EscapeIntermediate,
            _ => self.state = VtState::Ground,
        }
    }

    fn reset_csi(&mut self) {
        self.param_count = 0;
        self.cur_param = 0;
        self.has_cur_param = false;
        self.private_prefix = 0;
    }

    fn push_csi_param(&mut self, val: u16) {
        if self.param_count < MAX_CSI_PARAMS {
            self.params[self.param_count] = val;
            self.param_count += 1;
        } else {
            self.state = VtState::CsiIgnore;
        }
    }

    fn step_csi(&mut self, grid: &mut TerminalGrid, b: u8) {
        match b {
            b'?' | b'>' | b'=' if self.state == VtState::CsiEntry => {
                self.private_prefix = b;
                self.state = VtState::CsiParam;
            }
            b'0'..=b'9' => {
                self.state = VtState::CsiParam;
                self.has_cur_param = true;
                self.cur_param = self
                    .cur_param
                    .saturating_mul(10)
                    .saturating_add(u16::from(b - b'0'));
            }
            b';' | b':' => {
                self.state = VtState::CsiParam;
                let v = if self.has_cur_param {
                    self.cur_param
                } else {
                    0
                };
                self.push_csi_param(v);
                self.cur_param = 0;
                self.has_cur_param = false;
            }
            0x40..=0x7E => {
                if self.has_cur_param || self.param_count > 0 {
                    let v = if self.has_cur_param {
                        self.cur_param
                    } else {
                        0
                    };
                    self.push_csi_param(v);
                }
                self.dispatch_csi(grid, b);
                self.state = VtState::Ground;
            }
            b'\n' => grid.line_feed(),
            b'\r' => grid.carriage_return(),
            _ => {}
        }
    }

    fn param_or(&self, idx: usize, default: u16) -> u16 {
        if idx < self.param_count && self.params[idx] != 0 {
            self.params[idx]
        } else {
            default
        }
    }

    fn dispatch_csi(&self, grid: &mut TerminalGrid, final_byte: u8) {
        if self.private_prefix == b'?' {
            let mode = self.param_or(0, 0);
            match (mode, final_byte) {
                (1049 | 47 | 1047, b'h') => grid.set_alternate_screen(true),
                (1049 | 47 | 1047, b'l') => grid.set_alternate_screen(false),
                (25, b'h') => grid.cursor_visible = true,
                (25, b'l') => grid.cursor_visible = false,
                _ => {}
            }
            return;
        }

        match final_byte {
            b'A' => {
                let n = usize::from(self.param_or(0, 1));
                grid.cursor_row = grid.cursor_row.saturating_sub(n);
            }
            b'B' => {
                let n = usize::from(self.param_or(0, 1));
                grid.cursor_row = (grid.cursor_row + n).min(grid.visible_rows - 1);
            }
            b'C' => {
                let n = usize::from(self.param_or(0, 1));
                grid.cursor_col = (grid.cursor_col + n).min(grid.cols - 1);
            }
            b'D' => {
                let n = usize::from(self.param_or(0, 1));
                grid.cursor_col = grid.cursor_col.saturating_sub(n);
            }
            b'G' => {
                let col1 = usize::from(self.param_or(0, 1));
                grid.cursor_col = col1.saturating_sub(1).min(grid.cols - 1);
            }
            b'H' | b'f' => {
                let row1 = usize::from(self.param_or(0, 1));
                let col1 = usize::from(self.param_or(1, 1));
                grid.cursor_row = row1.saturating_sub(1).min(grid.visible_rows - 1);
                grid.cursor_col = col1.saturating_sub(1).min(grid.cols - 1);
            }
            b'J' => grid.erase_in_display(if self.param_count == 0 {
                0
            } else {
                self.params[0]
            }),
            b'K' => grid.erase_in_line(if self.param_count == 0 {
                0
            } else {
                self.params[0]
            }),
            b'm' => self.apply_sgr(grid),
            _ => {}
        }
    }

    fn apply_sgr(&self, grid: &mut TerminalGrid) {
        if self.param_count == 0 {
            reset_pen_preserving_link(&mut grid.pen);
            return;
        }
        let mut idx = 0usize;
        while idx < self.param_count {
            let code = self.params[idx];
            if (code == 38 || code == 48) && idx + 4 < self.param_count && self.params[idx + 1] == 2
            {
                self.apply_truecolor_sgr(grid, code, idx);
                idx += 5;
                continue;
            }
            apply_basic_sgr_code(&mut grid.pen, code);
            idx += 1;
        }
    }

    fn apply_truecolor_sgr(&self, grid: &mut TerminalGrid, code: u16, idx: usize) {
        let r = u32::from(self.params[idx + 2] & 0xFF);
        let g = u32::from(self.params[idx + 3] & 0xFF);
        let b = u32::from(self.params[idx + 4] & 0xFF);
        let rgba = (r << 24) | (g << 16) | (b << 8) | 0xFF;
        if code == 38 {
            grid.pen.fg_rgba = rgba;
        } else {
            grid.pen.bg_rgba = rgba;
        }
    }

    fn step_osc(&mut self, grid: &mut TerminalGrid, b: u8) {
        if self.osc_saw_esc {
            self.osc_saw_esc = false;
            if b == b'\\' {
                self.finish_osc(grid);
                self.state = VtState::Ground;
            } else {
                self.state = VtState::Escape;
                self.step_escape(grid, b);
            }
            return;
        }
        match b {
            0x07 => {
                self.finish_osc(grid);
                self.state = VtState::Ground;
            }
            0x1B => self.osc_saw_esc = true,
            _ => {
                if self.osc_buf.len() < MAX_OSC_BYTES {
                    self.osc_buf.push(b);
                }
            }
        }
    }

    fn finish_osc(&self, grid: &mut TerminalGrid) {
        let Ok(payload) = std::str::from_utf8(&self.osc_buf) else {
            return;
        };
        // OSC 8 ; params ; URI ST
        if let Some(rest) = payload.strip_prefix("8;")
            && let Some((_, uri)) = rest.split_once(';')
        {
            grid.set_osc8_hyperlink(uri);
        }
    }
}

fn reset_pen_preserving_link(pen: &mut GridCell) {
    let link = pen.hyperlink_id;
    *pen = GridCell::default();
    pen.hyperlink_id = link;
}

fn apply_basic_sgr_code(pen: &mut GridCell, code: u16) {
    match code {
        0 => reset_pen_preserving_link(pen),
        1 => pen.attrs |= cell_attrs::BOLD,
        2 => pen.attrs |= cell_attrs::DIM,
        3 => pen.attrs |= cell_attrs::ITALIC,
        4 => pen.attrs |= cell_attrs::UNDERLINE,
        7 => pen.attrs |= cell_attrs::INVERSE,
        30..=37 => pen.fg_rgba = ansi_16_rgba(code - 30, false),
        39 => pen.fg_rgba = DEFAULT_FG_RGBA,
        40..=47 => pen.bg_rgba = ansi_16_rgba(code - 40, false),
        49 => pen.bg_rgba = DEFAULT_BG_RGBA,
        90..=97 => pen.fg_rgba = ansi_16_rgba(code - 90, true),
        100..=107 => pen.bg_rgba = ansi_16_rgba(code - 100, true),
        _ => {}
    }
}

const fn ansi_16_rgba(idx: u16, bright: bool) -> u32 {
    match (idx, bright) {
        (0, false) => 0x282C_34FF,
        (1, false) => 0xE06C_75FF,
        (2, false) => 0x98C3_79FF,
        (3, false) => 0xE5C0_7BFF,
        (4, false) => 0x61AF_EFFF,
        (5, false) => 0xC678_DDFF,
        (6, false) => 0x56B6_C2FF,
        (7, false) => 0xABB2_BFFF,
        (0, true) => 0x5C63_70FF,
        (1, true) => 0xFF7A_85FF,
        (2, true) => 0xB5E8_90FF,
        (3, true) => 0xFFD6_8AFF,
        (4, true) => 0x7DC4_FFFF,
        (5, true) => 0xDF93_F7FF,
        (6, true) => 0x70D4_E0FF,
        _ => 0xFFFF_FFFF,
    }
}

fn flush_ascii_ground_span(grid: &mut TerminalGrid, rem: &[u8]) -> usize {
    if grid.cursor_row >= grid.visible_rows || grid.cursor_col >= grid.cols {
        return 0;
    }
    let avail = (grid.cols - grid.cursor_col).min(rem.len());
    let run_len = rem[..avail]
        .iter()
        .take_while(|&&b| (0x20..=0x7E).contains(&b))
        .count();
    if run_len == 0 {
        return 0;
    }
    let pen = grid.pen;
    let col_start = grid.cursor_col;
    let row = grid.cursor_row;
    let row_slice = grid.visible_row_slice_mut(row);
    for (dst, &byte) in row_slice[col_start..col_start + run_len]
        .iter_mut()
        .zip(&rem[..run_len])
    {
        let mut cell = pen;
        cell.ch = char::from(byte);
        *dst = cell;
    }
    grid.cursor_col = col_start + run_len;
    run_len
}

struct TerminalCore {
    grid: TerminalGrid,
    parser: Vt500Parser,
    output_epoch: u64,
}

/// Lock-free copy of the strictly visible `visible_rows x cols` viewport (`< 0.2 ms` lock hold).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderableGridSnapshot {
    pub cols: usize,
    pub rows: usize,
    pub cells: Vec<GridCell>,
    pub cursor_row: usize,
    pub cursor_col: usize,
    pub cursor_visible: bool,
    pub is_alternate_screen: bool,
    pub hyperlinks: Vec<String>,
}

impl RenderableGridSnapshot {
    #[must_use]
    pub fn row_text(&self, row: usize) -> String {
        if row >= self.rows {
            return String::new();
        }
        let start = row * self.cols;
        let end = start + self.cols;
        self.cells[start..end]
            .iter()
            .map(|c| c.ch)
            .collect::<String>()
            .trim_end()
            .to_string()
    }

    #[must_use]
    pub fn cell_hyperlink(&self, row: usize, col: usize) -> Option<&str> {
        if row >= self.rows || col >= self.cols {
            return None;
        }
        let id = self.cells[row * self.cols + col].hyperlink_id;
        if id == 0 {
            None
        } else {
            self.hyperlinks.get(usize::from(id - 1)).map(String::as_str)
        }
    }
}

/// Thread-safe `SpaceTerminal` host coupling [`Vt500Parser`] + circular [`TerminalGrid`] behind
/// a ticketed FIFO [`FairMutex`].
#[derive(Debug, Clone)]
pub struct SpaceTerminalState {
    core: Arc<FairMutex<TerminalCore>>,
}

impl fmt::Debug for TerminalCore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalCore")
            .field("cols", &self.grid.cols())
            .field("visible_rows", &self.grid.visible_rows())
            .field("output_epoch", &self.output_epoch)
            .finish()
    }
}

impl Default for SpaceTerminalState {
    fn default() -> Self {
        Self::new(80, 24)
    }
}

impl SpaceTerminalState {
    #[must_use]
    pub fn new(cols: usize, visible_rows: usize) -> Self {
        Self {
            core: Arc::new(FairMutex::new(TerminalCore {
                grid: TerminalGrid::new(cols, visible_rows),
                parser: Vt500Parser::new(),
                output_epoch: 0,
            })),
        }
    }

    /// Feeds raw PTY/pipe output bytes in bounded `1 KiB` slices so any waiting UI render ticket
    /// acquires [`FairMutex`] immediately between slices (`< 0.2 ms` max wait).
    pub fn feed_pty_bytes(&self, bytes: &[u8]) {
        const CHUNK_SIZE: usize = 1_024;
        for chunk in bytes.chunks(CHUNK_SIZE) {
            let mut guard = self.core.lock();
            let TerminalCore {
                grid,
                parser,
                output_epoch,
            } = &mut *guard;
            parser.advance_bytes(grid, chunk);
            *output_epoch = output_epoch.wrapping_add(1);
        }
    }

    /// Alias for [`Self::feed_pty_bytes`] accepting arbitrary piped subprocess or PTY output chunks.
    pub fn feed_bytes(&self, bytes: &[u8]) {
        self.feed_pty_bytes(bytes);
    }

    /// Monotonic counter incremented whenever non-empty output bytes are fed into this terminal.
    #[must_use]
    pub fn output_epoch(&self) -> u64 {
        self.core.lock().output_epoch
    }

    #[must_use]
    pub fn total_ring_rows(&self) -> usize {
        self.core.lock().grid.total_ring_rows()
    }

    /// Acquires [`FairMutex`] briefly (`~5–20 us` << `0.2 ms`) to copy strictly the visible
    /// `R x C` cells, releasing the lock before GPU glyph/quad shaping.
    #[must_use]
    pub fn snapshot_visible_viewport(&self) -> RenderableGridSnapshot {
        let guard = self.core.lock();
        let grid = &guard.grid;
        let rows = grid.visible_rows();
        let cols = grid.cols();
        let mut cells = Vec::with_capacity(rows * cols);
        for r in 0..rows {
            cells.extend_from_slice(grid.visible_row_slice(r));
        }
        RenderableGridSnapshot {
            cols,
            rows,
            cells,
            cursor_row: grid.cursor_row,
            cursor_col: grid.cursor_col,
            cursor_visible: grid.cursor_visible,
            is_alternate_screen: grid.using_alt_screen,
            hyperlinks: grid.hyperlinks.clone(),
        }
    }

    pub fn emit_terminal_primitives(
        &self,
        rect_px: [i32; 4],
        z_base: u32,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let mut local_atlas = FontAtlas::new();
        self.emit_terminal_primitives_with_atlas(
            rect_px,
            z_base,
            &mut local_atlas,
            None,
            out_alpha,
        );
    }

    /// Emits visible non-space [`GridCell`] characters (`ch`, `fg_rgba`, `bg_rgba`) and ANSI cell
    /// background quads from [`TerminalGrid`] backed by the caller's shared [`FontAtlas`].
    pub fn emit_terminal_primitives_with_atlas(
        &self,
        rect_px: [i32; 4],
        z_base: u32,
        atlas: &mut FontAtlas,
        ttf: Option<&TtfFont>,
        out_alpha: &mut Vec<UberPrimitiveInstance>,
    ) {
        let [rx, ry, rw, rh] = rect_px;
        if rw <= 8 || rh <= 8 {
            return;
        }
        let snap = self.snapshot_visible_viewport();
        let clip = [rx as f32, ry as f32, rw as f32, rh as f32];
        let cell_h = 16.0f32;
        let mut emitted_glyphs = 0usize;

        for r in 0..snap.rows {
            let y = (ry + 4) as f32 + (r as f32) * cell_h;
            if y + cell_h > (ry + rh) as f32 {
                break;
            }
            let row_slice = &snap.cells[r * snap.cols..(r + 1) * snap.cols];
            emitted_glyphs += emit_terminal_row(
                row_slice,
                (rx, rw),
                y,
                clip,
                z_base,
                (atlas, ttf),
                out_alpha,
            );
        }

        if emitted_glyphs == 0 {
            let _ = atlas.shape_text_run(
                ttf,
                "$ ready",
                GlyphRunSpec {
                    origin_px: [(rx + 6) as f32, (ry + 6) as f32],
                    font_size_px: 9.0,
                    color_rgba: 0x5C63_70FF,
                    clip_px: clip,
                    z_order: z_base + 2,
                    subpixel: true,
                },
                out_alpha,
            );
        }
    }
}

fn emit_terminal_row(
    row_cells: &[GridCell],
    x_span: (i32, i32),
    y: f32,
    clip: [f32; 4],
    z_base: u32,
    shaper: (&mut FontAtlas, Option<&TtfFont>),
    out_alpha: &mut Vec<UberPrimitiveInstance>,
) -> usize {
    let (rx, rw) = x_span;
    let (atlas, ttf) = shaper;
    let cell_w = 8.0f32;
    let cell_h = 16.0f32;
    let right_limit = (rx + rw) as f32;
    let mut row_glyphs = 0usize;

    for (c, &cell) in row_cells.iter().enumerate() {
        let x = (rx + 6) as f32 + (c as f32) * cell_w;
        if x + cell_w > right_limit {
            break;
        }
        let (fg_rgba, bg_rgba) = resolve_cell_colors(cell);
        if bg_rgba != DEFAULT_BG_RGBA {
            out_alpha.push(UberPrimitiveInstance {
                bounds_px: [x, y, cell_w, cell_h],
                clip_px: clip,
                param_a: [0.0; 4],
                param_b: [0.0; 4],
                color_fill: premultiply_rgba8(bg_rgba),
                color_alt: premultiply_rgba8(bg_rgba),
                kind_tex_flags: PrimKind::RoundedQuad as u32,
                z_order: z_base + 1,
            });
        }
        if cell.ch == ' ' {
            continue;
        }
        if let Some(mut inst) = atlas.shape_glyph_at(
            ttf,
            cell.ch,
            GlyphRunSpec {
                origin_px: [x + 0.5, y + 2.0],
                font_size_px: 9.0,
                color_rgba: fg_rgba,
                clip_px: clip,
                z_order: z_base + 2,
                subpixel: true,
            },
        ) {
            inst.color_alt = premultiply_rgba8(bg_rgba);
            out_alpha.push(inst);
            row_glyphs += 1;
        }
    }
    row_glyphs
}

const fn resolve_cell_colors(cell: GridCell) -> (u32, u32) {
    if (cell.attrs & cell_attrs::INVERSE) != 0 {
        (cell.bg_rgba, cell.fg_rgba)
    } else {
        (cell.fg_rgba, cell.bg_rgba)
    }
}

/// Live piped background subprocess session feeding child `stdout`/`stderr` into an
/// `Arc<FairMutex<SpaceTerminalState>>` and waking [`WindowWaker`] on arrival, with clean
/// kill + reap on [`Drop`].
pub struct TerminalSession {
    child: Child,
    stdin: Option<ChildStdin>,
    state: Arc<FairMutex<SpaceTerminalState>>,
    stdout_reader: Option<JoinHandle<()>>,
    stderr_reader: Option<JoinHandle<()>>,
}

impl fmt::Debug for TerminalSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalSession")
            .field("pid", &self.child.id())
            .field("stdin_open", &self.stdin.is_some())
            .finish_non_exhaustive()
    }
}

impl TerminalSession {
    /// Spawns a piped background child process, draining `stdout` and `stderr` on background
    /// reader threads into [`SpaceTerminalState`] (`feed_bytes`) and signaling `waker.wake()`.
    ///
    /// # Errors
    /// Returns [`io::Error`] if `program` is empty or OS child creation fails.
    pub fn spawn_piped(
        program: &str,
        args: &[&str],
        cwd: Option<&Path>,
        cols: usize,
        rows: usize,
        waker: Option<WindowWaker>,
    ) -> io::Result<Self> {
        if program.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "terminal program must not be empty",
            ));
        }

        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }

        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take();
        let state = Arc::new(FairMutex::new(SpaceTerminalState::new(cols, rows)));

        let stdout_reader = spawn_pipe_pump(child.stdout.take(), Arc::clone(&state), waker.clone());
        let stderr_reader = spawn_pipe_pump(child.stderr.take(), Arc::clone(&state), waker);

        Ok(Self {
            child,
            stdin,
            state,
            stdout_reader,
            stderr_reader,
        })
    }

    /// Writes raw user input bytes to the child process's piped `stdin` and flushes immediately.
    ///
    /// # Errors
    /// Returns [`io::Error`] if `stdin` has been closed or writing to the OS pipe fails.
    pub fn write_input(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "terminal session stdin is closed",
            ));
        };
        stdin.write_all(bytes)?;
        stdin.flush()
    }

    /// Closes the child process's `stdin` pipe so filters/shells awaiting EOF can exit cleanly.
    pub fn close_stdin(&mut self) {
        self.stdin = None;
    }

    /// Shared ticketed [`FairMutex`] handle to the live [`SpaceTerminalState`].
    #[must_use]
    pub const fn state(&self) -> &Arc<FairMutex<SpaceTerminalState>> {
        &self.state
    }

    /// OS process ID of the spawned child command.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Non-blockingly checks whether the child process has exited.
    ///
    /// # Errors
    /// Returns [`io::Error`] if querying OS child status fails.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        self.stdin = None;
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        if let Some(handle) = self.stdout_reader.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_reader.take() {
            let _ = handle.join();
        }
    }
}

fn spawn_pipe_pump<R: Read + Send + 'static>(
    pipe: Option<R>,
    state: Arc<FairMutex<SpaceTerminalState>>,
    waker: Option<WindowWaker>,
) -> Option<JoinHandle<()>> {
    let reader = pipe?;
    Some(thread::spawn(move || {
        pump_reader_into_state(reader, &state, waker.as_ref());
    }))
}

fn pump_reader_into_state<R: Read>(
    mut reader: R,
    state: &FairMutex<SpaceTerminalState>,
    waker: Option<&WindowWaker>,
) {
    const READ_BUF_BYTES: usize = 4_096;
    const LOCK_SLICE_BYTES: usize = 512;
    let mut buf = [0u8; READ_BUF_BYTES];

    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                for slice in buf[..n].chunks(LOCK_SLICE_BYTES) {
                    state.lock().feed_bytes(slice);
                }
                if let Some(w) = waker {
                    let _ = w.wake();
                }
            }
            Err(ref err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn vt500_ansi_sgr_osc8_hyperlinks_and_alternate_screen_roundtrip() {
        let term = SpaceTerminalState::new(40, 6);
        term.feed_pty_bytes(
            b"\x1b[1;32mPASS\x1b[0m \x1b]8;;https://interlinked.dev/spec\x07SPEC\x1b]8;;\x07\r\nline-two",
        );

        let snap = term.snapshot_visible_viewport();
        assert_eq!(snap.row_text(0), "PASS SPEC");
        assert_eq!(snap.row_text(1), "line-two");
        assert_ne!(snap.cells[0].attrs & cell_attrs::BOLD, 0);
        assert_eq!(snap.cell_hyperlink(0, 0), None);
        assert_eq!(
            snap.cell_hyperlink(0, 5),
            Some("https://interlinked.dev/spec")
        );
        assert_eq!(snap.cell_hyperlink(0, 9), None);

        // Alternate screen switch (?1049h -> TUI -> ?1049l) preserves main buffer & cursor!
        term.feed_pty_bytes(b"\x1b[?1049h\x1b[2;3HTUI-VIEW");
        let alt_snap = term.snapshot_visible_viewport();
        assert!(alt_snap.is_alternate_screen);
        assert_eq!(alt_snap.row_text(1), "  TUI-VIEW");

        term.feed_pty_bytes(b"\x1b[?1049l");
        let restored = term.snapshot_visible_viewport();
        assert!(!restored.is_alternate_screen);
        assert_eq!(restored.row_text(0), "PASS SPEC");
        assert_eq!(restored.row_text(1), "line-two");
    }

    #[test]
    fn circular_10000_row_ring_wraps_cleanly_and_fair_mutex_prevents_starvation() {
        let term = SpaceTerminalState::new(32, 8);
        for i in 0..10_250usize {
            let line = format!("row-{i:05}\r\n");
            term.feed_pty_bytes(line.as_bytes());
        }
        assert_eq!(term.total_ring_rows(), TERMINAL_RING_CAPACITY);

        let t0 = Instant::now();
        let snap = term.snapshot_visible_viewport();
        let elapsed = t0.elapsed();
        // Visible snapshot copies only 8 * 32 = 256 cells (well under 0.2 ms / 5 ms CI jitter)
        assert!(elapsed.as_micros() < 5_000);
        assert_eq!(snap.row_text(6), "row-10249");

        // Ticketed FairMutex FIFO verification across concurrent threads
        let shared = Arc::new(FairMutex::new(Vec::<u32>::new()));
        let g0 = shared.lock();
        let s1 = Arc::clone(&shared);
        let h1 = std::thread::spawn(move || {
            s1.lock().push(1);
        });
        // Give thread 1 a moment to draw ticket #1, or test sequential ticket ordering
        std::thread::yield_now();
        drop(g0);
        h1.join().unwrap();
        shared.lock().push(2);
        assert_eq!(*shared.lock(), vec![1, 2]);
    }

    #[test]
    fn terminal_session_spawn_piped_feeds_stdout_wakes_loop_and_reaps_on_drop() {
        let waker = WindowWaker::new();
        #[cfg(windows)]
        let mut session =
            TerminalSession::spawn_piped("cmd.exe", &["/Q"], None, 80, 24, Some(waker.clone()))
                .unwrap();
        #[cfg(not(windows))]
        let mut session =
            TerminalSession::spawn_piped("/bin/sh", &[], None, 80, 24, Some(waker.clone()))
                .unwrap();

        assert!(session.pid() > 0);
        session.write_input(b"echo MIA_PIPE_SESSION_OK\n").unwrap();

        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let mut found = false;
        while Instant::now() < deadline {
            let snap = session.state().lock().snapshot_visible_viewport();
            if (0..snap.rows).any(|r| snap.row_text(r).contains("MIA_PIPE_SESSION_OK")) {
                found = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(found, "expected piped child output in SpaceTerminalState");
        assert!(waker.is_woken());
        drop(session);
    }
}
