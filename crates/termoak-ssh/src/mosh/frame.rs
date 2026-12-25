//! The screen the host sends, as a state: each state is an earlier one plus
//! some terminal output, and any of them can be the start of the next. So a
//! [`Frame`] is cheap to copy (its rows are shared), it can take terminal
//! output, and [`paint`] writes the output that goes from one to another.
//!
//! It is not a general terminal emulator: `mosh-server` runs the real one
//! and only sends a small, regular set of sequences.

use std::sync::Arc;

use unicode_width::UnicodeWidthChar;

/// Size of the first state of a session without a terminal behind.
pub(super) const FIRST_SIZE: (u16, u16) = (80, 24);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Color {
    #[default]
    Default,
    Indexed(u8),
    Rgb(u8, u8, u8),
}

/// Attributes, by their SGR number (bold is bit 1, and so on).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Style {
    attributes: u16,
    foreground: Color,
    background: Color,
    /// Hyperlink (OSC 8): what goes between `8;` and the end.
    link: Option<Arc<str>>,
}

const UNDERLINE: u16 = 4;

impl Style {
    fn is_plain(&self) -> bool {
        *self == Style::default()
    }

    /// Of the cells an erase leaves: only the background stays.
    fn erased(&self) -> Style {
        Style {
            background: self.background,
            ..Default::default()
        }
    }

    pub fn underlined(&self) -> Style {
        Style {
            attributes: self.attributes | 1 << UNDERLINE,
            ..self.clone()
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        let mut s = String::from("\x1b[0");
        for n in 1..10u16 {
            if self.attributes & 1 << n != 0 {
                s.push_str(&format!(";{n}"));
            }
        }
        for (color, base) in [(self.foreground, 30u16), (self.background, 40)] {
            match color {
                Color::Default => {}
                Color::Indexed(n @ 0..=7) => s.push_str(&format!(";{}", base + u16::from(n))),
                Color::Indexed(n) => s.push_str(&format!(";{};5;{n}", base + 8)),
                Color::Rgb(r, g, b) => s.push_str(&format!(";{};2;{r};{g};{b}", base + 8)),
            }
        }
        s.push('m');
        out.extend_from_slice(s.as_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Cell {
    /// A blank is a space.
    pub ch: char,
    /// Combining characters on it.
    marks: Option<Arc<str>>,
    /// Columns: 1, 2, or 0 for the second half of a wide one.
    pub width: u8,
    pub style: Style,
}

impl Cell {
    pub fn new(ch: char, width: u8, style: Style) -> Self {
        Self {
            ch,
            marks: None,
            width,
            style,
        }
    }

    fn blank(style: Style) -> Self {
        Self::new(' ', 1, style)
    }

    pub fn is_blank(&self) -> bool {
        self.ch == ' ' && self.marks.is_none()
    }

    /// Nothing to draw: a blank of the default style (not half of a wide
    /// character).
    fn is_empty(&self) -> bool {
        self.width > 0 && self.is_blank() && self.style.is_plain()
    }

    /// The same text, whatever its colours.
    pub fn same_text(&self, other: &Cell) -> bool {
        self.ch == other.ch && self.marks == other.marks
    }
}

type Row = Arc<Vec<Cell>>;

/// The switches of the terminal the host uses.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Modes {
    cursor_visible: bool,
    reverse: bool,
    bracketed_paste: bool,
    focus: bool,
    /// 0, or 9, 1000–1003.
    mouse: u16,
    /// 0, or 1005, 1006, 1015.
    mouse_encoding: u16,
}

impl Default for Modes {
    fn default() -> Self {
        Self {
            cursor_visible: true,
            reverse: false,
            bracketed_paste: false,
            focus: false,
            mouse: 0,
            mouse_encoding: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct Frame {
    cols: usize,
    rows: Vec<Row>,
    /// Column and row from 0.
    pub cursor: (usize, usize),
    /// A character was written in the last column: the next one wraps.
    wrap: bool,
    /// The style of what is written next.
    style: Style,
    /// Scrolling region (first and last row).
    region: (usize, usize),
    modes: Modes,
    bells: u32,
    icon: Option<Arc<str>>,
    title: Option<Arc<str>>,
    /// What the host last asked to copy (`c;<base64>`), and how many times.
    clipboard: Option<Arc<str>>,
}

impl Frame {
    pub fn new(cols: u16, rows: u16) -> Self {
        let cols = usize::from(cols.max(1));
        let rows = usize::from(rows.max(1));
        let blank = Arc::new(vec![Cell::blank(Style::default()); cols]);
        Self {
            cols,
            rows: vec![blank; rows],
            cursor: (0, 0),
            wrap: false,
            style: Style::default(),
            region: (0, rows - 1),
            modes: Modes::default(),
            bells: 0,
            icon: None,
            title: None,
            clipboard: None,
        }
    }

    pub fn size(&self) -> (u16, u16) {
        (self.cols as u16, self.rows.len() as u16)
    }

    pub fn cell(&self, col: usize, row: usize) -> Option<&Cell> {
        self.rows.get(row)?.get(col)
    }

    pub fn set_cell(&mut self, col: usize, row: usize, cell: Cell) {
        if let Some(c) = self
            .rows
            .get_mut(row)
            .and_then(|r| Arc::make_mut(r).get_mut(col))
        {
            *c = cell;
        }
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        let (cols, rows) = (usize::from(cols.max(1)), usize::from(rows.max(1)));
        if cols != self.cols {
            for r in &mut self.rows {
                Arc::make_mut(r).resize(cols, Cell::blank(Style::default()));
            }
            self.cols = cols;
        }
        self.rows
            .resize_with(rows, || Arc::new(vec![Cell::blank(Style::default()); cols]));
        self.region = (0, rows - 1);
        self.cursor = (self.cursor.0.min(cols - 1), self.cursor.1.min(rows - 1));
        self.wrap = false;
    }

    /// Takes terminal output of the host.
    pub fn write(&mut self, output: &[u8]) {
        vte::Parser::new().advance(self, output);
    }

    // ----- What the sequences do -----

    fn go(&mut self, col: usize, row: usize) {
        self.cursor = (col.min(self.cols - 1), row.min(self.rows.len() - 1));
        self.wrap = false;
    }

    /// Moves rows `top..=bottom` up by `n`, with blanks below.
    fn scroll_up(&mut self, top: usize, bottom: usize, n: usize) {
        let n = n.min(bottom + 1 - top);
        self.rows[top..=bottom].rotate_left(n);
        let blank = Arc::new(vec![Cell::blank(self.style.erased()); self.cols]);
        for r in &mut self.rows[bottom + 1 - n..=bottom] {
            *r = blank.clone();
        }
    }

    fn line_feed(&mut self) {
        self.wrap = false;
        if self.cursor.1 == self.region.1 {
            self.scroll_up(self.region.0, self.region.1, 1);
        } else if self.cursor.1 + 1 < self.rows.len() {
            self.cursor.1 += 1;
        }
    }

    /// Erases columns `from..to` of a row.
    fn erase(&mut self, row: usize, from: usize, to: usize) {
        let blank = Cell::blank(self.style.erased());
        let to = to.min(self.cols);
        if from < to {
            Arc::make_mut(&mut self.rows[row])[from..to].fill(blank);
            self.mend(row, from, to);
        }
    }

    /// Wide characters cut by a change of columns `from..to` lose the half
    /// that was left.
    fn mend(&mut self, row: usize, from: usize, to: usize) {
        let cols = self.cols;
        let r = Arc::make_mut(&mut self.rows[row]);
        if from > 0 && r[from - 1].width == 2 {
            r[from - 1] = Cell::blank(Style::default());
        }
        if to < cols && r[to].width == 0 {
            r[to] = Cell::blank(Style::default());
        }
    }

    fn select_style(&mut self, params: &vte::Params) {
        let mut it = params.iter();
        let s = &mut self.style;
        while let Some(p) = it.next() {
            match p[0] {
                0 => {
                    // The link is not an attribute.
                    *s = Style {
                        link: s.link.take(),
                        ..Default::default()
                    }
                }
                n @ 1..=9 => s.attributes |= 1 << n,
                22 => s.attributes &= !(1 << 1 | 1 << 2),
                n @ 23..=29 if n != 26 => s.attributes &= !(1 << (n - 20)),
                n @ 30..=37 => s.foreground = Color::Indexed(n as u8 - 30),
                n @ 40..=47 => s.background = Color::Indexed(n as u8 - 40),
                n @ 90..=97 => s.foreground = Color::Indexed(n as u8 - 90 + 8),
                n @ 100..=107 => s.background = Color::Indexed(n as u8 - 100 + 8),
                39 => s.foreground = Color::Default,
                49 => s.background = Color::Default,
                n @ (38 | 48) => {
                    // `38;5;n` and `38;2;r;g;b`, also with colons.
                    let list: Vec<u16> = if p.len() > 1 {
                        p[1..].to_vec()
                    } else {
                        let mut v = Vec::new();
                        if let Some(kind) = it.next().map(|p| p[0]) {
                            v.push(kind);
                            let more = match kind {
                                5 => 1,
                                2 => 3,
                                _ => 0,
                            };
                            v.extend(it.by_ref().take(more).map(|p| p[0]));
                        }
                        v
                    };
                    let color = match list[..] {
                        [5, n] => Color::Indexed(n as u8),
                        [2, r, g, b] | [2, _, r, g, b] => Color::Rgb(r as u8, g as u8, b as u8),
                        _ => continue,
                    };
                    if n == 38 {
                        s.foreground = color;
                    } else {
                        s.background = color;
                    }
                }
                _ => {}
            }
        }
    }

    fn set_mode(&mut self, mode: u16, on: bool) {
        let m = &mut self.modes;
        match mode {
            5 => m.reverse = on,
            25 => m.cursor_visible = on,
            1004 => m.focus = on,
            2004 => m.bracketed_paste = on,
            9 | 1000..=1003 => {
                if on {
                    m.mouse = mode;
                } else if m.mouse == mode {
                    m.mouse = 0;
                }
            }
            1005 | 1006 | 1015 => {
                if on {
                    m.mouse_encoding = mode;
                } else if m.mouse_encoding == mode {
                    m.mouse_encoding = 0;
                }
            }
            _ => {}
        }
    }
}

impl vte::Perform for Frame {
    fn print(&mut self, ch: char) {
        let width = ch.width().unwrap_or(0);
        if width == 0 {
            // On the character before: the last one if it was in the last column.
            let (col, row) = self.cursor;
            let col = if self.wrap {
                col
            } else {
                col.saturating_sub(1)
            };
            let cells = Arc::make_mut(&mut self.rows[row]);
            let col = if cells[col].width == 0 { col - 1 } else { col };
            let mut marks = cells[col].marks.as_deref().unwrap_or_default().to_string();
            if marks.len() < 64 {
                marks.push(ch);
                cells[col].marks = Some(marks.into());
            }
            return;
        }
        if self.wrap || self.cursor.0 + width > self.cols {
            self.cursor.0 = 0;
            self.line_feed();
        }
        if width > self.cols {
            return;
        }
        let (col, row) = self.cursor;
        let style = self.style.clone();
        let cells = Arc::make_mut(&mut self.rows[row]);
        if width == 2 {
            cells[col + 1] = Cell::new(' ', 0, style.clone());
        }
        cells[col] = Cell::new(ch, width as u8, style);
        self.mend(row, col, col + width);
        if col + width >= self.cols {
            self.cursor.0 = self.cols - 1;
            self.wrap = true;
        } else {
            self.cursor.0 += width;
        }
    }

    fn execute(&mut self, byte: u8) {
        match byte {
            0x07 => self.bells = self.bells.wrapping_add(1),
            0x08 => {
                self.wrap = false;
                self.cursor.0 = self.cursor.0.saturating_sub(1);
            }
            b'\t' => self.go((self.cursor.0 / 8 + 1) * 8, self.cursor.1),
            b'\n' | 0x0b | 0x0c => self.line_feed(),
            b'\r' => self.go(0, self.cursor.1),
            _ => {}
        }
    }

    fn csi_dispatch(&mut self, params: &vte::Params, marks: &[u8], ignore: bool, action: char) {
        if ignore {
            return;
        }
        let arg = |i: usize, default: u16| {
            usize::from(
                params
                    .iter()
                    .nth(i)
                    .map(|p| p[0])
                    .filter(|v| *v != 0)
                    .unwrap_or(default),
            )
        };
        let (col, row) = self.cursor;
        let (cols, rows) = (self.cols, self.rows.len());
        match (marks, action) {
            ([b'?'], 'h' | 'l') => {
                for p in params.iter() {
                    self.set_mode(p[0], action == 'h');
                }
            }
            ([], 'H' | 'f') => self.go(arg(1, 1) - 1, arg(0, 1) - 1),
            ([], 'A') => self.go(col, row.saturating_sub(arg(0, 1))),
            ([], 'B') => self.go(col, row + arg(0, 1)),
            ([], 'C') => self.go(col + arg(0, 1), row),
            ([], 'D') => self.go(col.saturating_sub(arg(0, 1)), row),
            ([], 'G') => self.go(arg(0, 1) - 1, row),
            ([], 'd') => self.go(col, arg(0, 1) - 1),
            ([], 'J') => match arg(0, 0) {
                0 => {
                    self.erase(row, col, cols);
                    (row + 1..rows).for_each(|r| self.erase(r, 0, cols));
                }
                1 => {
                    (0..row).for_each(|r| self.erase(r, 0, cols));
                    self.erase(row, 0, col + 1);
                }
                2 => (0..rows).for_each(|r| self.erase(r, 0, cols)),
                _ => {}
            },
            ([], 'K') => match arg(0, 0) {
                0 => self.erase(row, col, cols),
                1 => self.erase(row, 0, col + 1),
                2 => self.erase(row, 0, cols),
                _ => {}
            },
            ([], 'X') => self.erase(row, col, col + arg(0, 1)),
            ([], 'S') => self.scroll_up(self.region.0, self.region.1, arg(0, 1)),
            ([], 'm') => self.select_style(params),
            ([], 'r') => {
                let (top, bottom) = (arg(0, 1) - 1, arg(1, rows as u16).min(rows) - 1);
                if top < bottom {
                    self.region = (top, bottom);
                }
                self.go(0, 0);
            }
            _ => {}
        }
    }

    fn osc_dispatch(&mut self, params: &[&[u8]], _bell: bool) {
        // `;` also separates inside a title or an address.
        let rest = |from: usize| -> Arc<str> {
            String::from_utf8_lossy(&params[from.min(params.len())..].join(&b';')).into()
        };
        match params.first().copied() {
            Some(b"0") => {
                self.icon = Some(rest(1));
                self.title = Some(rest(1));
            }
            Some(b"1") => self.icon = Some(rest(1)),
            Some(b"2") => self.title = Some(rest(1)),
            Some(b"8") => {
                let link = rest(1);
                // Without an address, the link ends.
                self.style.link = (params.len() > 2 && !link.ends_with(';')).then_some(link);
            }
            Some(b"52") => self.clipboard = Some(rest(1)),
            _ => {}
        }
    }
}

// ----- Painting -----

struct Painter {
    out: Vec<u8>,
    style: Option<Style>,
}

impl Painter {
    fn text(&mut self, s: &str) {
        self.out.extend_from_slice(s.as_bytes());
    }

    fn go(&mut self, col: usize, row: usize) {
        self.text(&format!("\x1b[{};{}H", row + 1, col + 1));
    }

    fn style(&mut self, style: &Style) {
        if self.style.as_ref() == Some(style) {
            return;
        }
        let link = self.style.as_ref().map(|s| s.link.clone());
        if link.as_ref() != Some(&style.link) {
            let link = style.link.clone().unwrap_or_else(|| ";".into());
            self.text(&format!("\x1b]8;{link}\x07"));
        }
        style.write(&mut self.out);
        self.style = Some(style.clone());
    }

    fn cell(&mut self, cell: &Cell) {
        if cell.width == 0 {
            return;
        }
        self.style(&cell.style);
        let mut buf = [0u8; 4];
        self.out
            .extend_from_slice(cell.ch.encode_utf8(&mut buf).as_bytes());
        if let Some(m) = &cell.marks {
            self.out.extend_from_slice(m.as_bytes());
        }
    }

    fn mode(&mut self, mode: u16, on: bool) {
        self.text(&format!("\x1b[?{mode}{}", if on { 'h' } else { 'l' }));
    }

    /// Row `y`, which shows `from`, becomes `to`.
    fn row(&mut self, y: usize, from: &Row, to: &Row) {
        if Arc::ptr_eq(from, to) {
            return;
        }
        let differs = |x: &usize| from[*x] != to[*x];
        let Some(mut first) = (0..to.len()).find(differs) else {
            return;
        };
        let last = (0..to.len()).rev().find(differs).unwrap_or(first);
        // Not from the middle of a wide character.
        while first > 0 && (to[first].width == 0 || from[first].width == 0) {
            first -= 1;
        }
        // Where the text of the row ends: what follows is erased at once.
        let end = to.iter().rposition(|c| !c.is_empty()).map_or(0, |x| x + 1);
        self.go(first, y);
        to[first..end.min(last + 1).max(first)]
            .iter()
            .for_each(|c| self.cell(c));
        if last >= end {
            self.style(&Style::default());
            if end > first {
                self.go(end, y);
            }
            self.text("\x1b[K");
        }
    }
}

/// How far up the screen moved between two: rows scrolled, and rows that
/// moved together (from the top).
fn scrolled(from: &[Row], to: &[Row]) -> Option<(usize, usize)> {
    let same = |a: &Row, b: &Row| Arc::ptr_eq(a, b) || a == b;
    if same(&from[0], &to[0]) {
        return None;
    }
    (1..from.len()).find_map(|n| {
        let moved = (0..from.len() - n)
            .take_while(|i| same(&to[*i], &from[i + n]))
            .count();
        // Blank rows look all alike.
        let text = to[..moved].iter().any(|r| r.iter().any(|c| !c.is_empty()));
        (moved > 0 && text).then_some((n, moved))
    })
}

/// The output that makes a terminal showing `from` show `to`. Without
/// `from` (or of another size) everything is painted again, without pushing
/// anything into the scrollback of the terminal.
///
/// It leaves the terminal as output of the host over `to` expects it: the
/// cursor, the style of what comes next and the modes.
pub(super) fn paint(from: Option<&Frame>, to: &Frame) -> Vec<u8> {
    let from = from.filter(|f| f.size() == to.size());
    let mut p = Painter {
        out: Vec::new(),
        style: from.map(|f| f.style.clone()),
    };
    let height = to.rows.len();

    if from.is_some_and(|f| f.bells != to.bells) {
        p.text("\x07");
    }
    if let Some(copied) = &to.clipboard {
        // Not again what was copied before this terminal looked.
        if from.is_some_and(|f| f.clipboard.as_ref() != Some(copied)) {
            p.text(&format!("\x1b]52;{copied}\x07"));
        }
    }
    for (code, new, old) in [
        (1, &to.icon, from.map(|f| &f.icon)),
        (2, &to.title, from.map(|f| &f.title)),
    ] {
        if let Some(text) = new
            && old != Some(new)
        {
            p.text(&format!("\x1b]{code};{text}\x07"));
        }
    }

    // Without the cursor jumping around meanwhile.
    p.mode(25, false);
    let mut shown: Vec<Row>;
    match from {
        Some(f) => {
            shown = f.rows.clone();
            if let Some((n, moved)) = scrolled(&f.rows, &to.rows) {
                p.style(&Style::default());
                // A line at the bottom that stays (a status bar) is not moved.
                let bottom = if shown[height - 1] == to.rows[height - 1] {
                    n + moved - 1
                } else {
                    height - 1
                };
                if bottom < height - 1 {
                    p.text(&format!("\x1b[1;{}r", bottom + 1));
                }
                p.go(0, bottom);
                p.out.extend(std::iter::repeat_n(b'\n', n));
                if bottom < height - 1 {
                    p.text("\x1b[r");
                }
                shown[..=bottom].rotate_left(n);
                let blank = Frame::new(to.cols as u16, 1).rows[0].clone();
                shown[bottom + 1 - n..=bottom].fill(blank);
            }
        }
        None => {
            p.text("\x1b[r");
            p.style(&Style::default());
            p.text("\x1b[H\x1b[J");
            shown = Frame::new(to.cols as u16, height as u16).rows;
        }
    }
    for (y, (old, new)) in shown.iter().zip(&to.rows).enumerate() {
        p.row(y, old, new);
    }

    let (was, now) = (from.map(|f| &f.modes), &to.modes);
    let changed = |get: fn(&Modes) -> u16| was.is_none_or(|w| get(w) != get(now));
    if changed(|m| m.reverse.into()) {
        p.mode(5, now.reverse);
    }
    if changed(|m| m.bracketed_paste.into()) {
        p.mode(2004, now.bracketed_paste);
    }
    if changed(|m| m.focus.into()) {
        p.mode(1004, now.focus);
    }
    for (get, all) in [
        (
            (|m: &Modes| m.mouse) as fn(&Modes) -> u16,
            &[9, 1000, 1001, 1002, 1003][..],
        ),
        (|m: &Modes| m.mouse_encoding, &[1005, 1006, 1015]),
    ] {
        if !changed(get) {
            continue;
        }
        match was.map(get) {
            Some(0) => {}
            Some(old) => p.mode(old, false),
            None => all.iter().for_each(|m| p.mode(*m, false)),
        }
        if get(now) != 0 {
            p.mode(get(now), true);
        }
    }

    p.go(to.cursor.0, to.cursor.1);
    p.style(&to.style);
    if now.cursor_visible {
        p.mode(25, true);
    }
    p.out
}

#[cfg(test)]
impl Frame {
    /// The text of a row, without the blanks at its end.
    pub fn text(&self, row: usize) -> String {
        let mut s = String::new();
        for c in self.rows[row].iter().filter(|c| c.width > 0) {
            s.push(c.ch);
            s.push_str(c.marks.as_deref().unwrap_or_default());
        }
        s.trim_end().to_string()
    }

    /// What someone looking at it, and the next output, can tell apart.
    pub fn assert_shows(&self, other: &Frame) {
        assert_eq!(self.size(), other.size());
        for y in 0..self.rows.len() {
            assert_eq!(self.rows[y], other.rows[y], "row {y}");
        }
        assert_eq!(self.cursor, other.cursor, "cursor");
        assert_eq!(self.style, other.style, "style");
        assert_eq!(self.modes, other.modes, "modes");
        assert_eq!(self.region, other.region, "region");
        // A title is never taken back.
        if other.title.is_some() {
            assert_eq!(self.title, other.title, "title");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn screen(cols: u16, rows: u16, output: &str) -> Frame {
        let mut f = Frame::new(cols, rows);
        f.write(output.as_bytes());
        f
    }

    /// Painting from one to the other gives the other, and from nothing too.
    fn check(from: &Frame, to: &Frame) -> String {
        let bytes = paint(Some(from), to);
        let mut shown = from.clone();
        shown.write(&bytes);
        shown.assert_shows(to);
        let mut fresh = Frame::new(to.size().0, to.size().1);
        fresh.write(b"\x1b[31mleftovers\x1b[5;9r\x1b[?1002h\x1b[?1006h");
        fresh.write(&paint(None, to));
        fresh.icon = to.icon.clone();
        fresh.assert_shows(to);
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn writes_text() {
        let f = screen(10, 3, "hello\r\n\x1b[1;32mgreen\x1b[0m\x1b[3;8Hxyz!");
        assert_eq!(
            (f.text(0), f.text(1), f.text(2)),
            ("green".into(), "       xyz".into(), "!".into())
        );
        assert_eq!(f.cursor, (1, 2));
        // Colours, erasing with a background and wide characters.
        let f = screen(8, 2, "\x1b[44m\x1b[K漢字\x1b[1;2Hx");
        assert_eq!(f.text(0), " x字");
        assert_eq!(f.cell(7, 0).unwrap().style.background, Color::Indexed(4));
        let f = screen(
            8,
            1,
            "e\u{301}\x1b[38;5;200ma\x1b[38;2;1;2;3mb\x1b[38:2::4:5:6mc",
        );
        assert_eq!(f.text(0), "e\u{301}abc");
        assert_eq!(f.cell(1, 0).unwrap().style.foreground, Color::Indexed(200));
        assert_eq!(f.cell(2, 0).unwrap().style.foreground, Color::Rgb(1, 2, 3));
        assert_eq!(f.cell(3, 0).unwrap().style.foreground, Color::Rgb(4, 5, 6));
    }

    #[test]
    fn scrolls_a_region() {
        let mut f = screen(5, 5, "1\r\n2\r\n3\r\n4\r\n5");
        f.write(b"\x1b[1;3r\x1b[3;1H\n\n\x1b[r");
        let rows: Vec<_> = (0..5).map(|r| f.text(r)).collect();
        assert_eq!(rows, ["3", "", "", "4", "5"]);
        assert_eq!(f.cursor, (0, 0));
    }

    #[test]
    fn paints_only_what_changed() {
        let a = screen(20, 5, "$ ls\r\na  b  c\r\n$ ");
        let mut b = a.clone();
        b.write(b"echo hi");
        let out = check(&a, &b);
        assert!(!out.contains("ls") && out.contains("echo hi"), "{out:?}");
        let out = check(&b, &a);
        assert!(out.contains("\x1b[K"), "{out:?}");
        // Nothing to paint: only the cursor.
        assert!(check(&a, &a).len() < 30);
    }

    #[test]
    fn a_scroll_keeps_the_history() {
        let mut a = screen(20, 6, "");
        for i in 0..6 {
            a.write(format!("{}line {i}", if i > 0 { "\r\n" } else { "" }).as_bytes());
        }
        let mut b = a.clone();
        b.write(b"\r\nline 6\r\nline 7");
        let out = check(&a, &b);
        assert!(out.contains("\n\n"), "{out:?}");
        assert!(
            !out.contains("line 5") && !out.contains("\x1b[1;"),
            "{out:?}"
        );
        // Under a status bar that stays.
        let mut c = screen(20, 6, "a\r\nb\r\nc\r\nd\r\ne\r\n[status]");
        let from = c.clone();
        c.write(b"\x1b[1;5r\x1b[5;1H\nf\x1b[r\x1b[6;1H");
        let out = check(&from, &c);
        assert!(!out.contains("status"), "{out:?}");
    }

    #[test]
    fn styles_modes_and_titles() {
        let a = screen(30, 4, "plain");
        let b = screen(
            30,
            4,
            "\x1b]0;user@host; ~\x07\x1b[?1002h\x1b[?1006h\x1b[?2004h\x1b[?1004h\x1b[?25l\
             \x1b[1;3;4;38;5;208;48;2;1;2;3mfancy\x1b[0m \x1b]8;id=1;https://example.com/a;b\x07link\x1b]8;;\x07\
             \r\n漢字 e\u{301}\x1b[7m tail ",
        );
        assert_eq!(b.title.as_deref(), Some("user@host; ~"));
        assert_eq!(b.modes.mouse, 1002);
        let out = check(&a, &b);
        assert!(
            out.contains("\x1b]8;id=1;https://example.com/a;b\x07"),
            "{out:?}"
        );
        let back = check(&b, &a);
        assert!(back.contains("\x1b[?1002l") && back.contains("\x1b[?25h"));
        // Another mouse mode turns off the one before.
        let mut c = b.clone();
        c.write(b"\x1b[?1002l\x1b[?1003h");
        assert_eq!(c.modes.mouse, 1003);
        check(&b, &c);
    }

    #[test]
    fn bells_and_copies_happen_once() {
        let a = screen(10, 2, "");
        let mut b = a.clone();
        b.write(b"\x07\x1b]52;c;aGk=\x07");
        let out = check(&a, &b);
        assert!(out.contains('\x07') && out.contains("\x1b]52;c;aGk=\x07"));
        assert!(!check(&b, &b).contains("52"));
        // Not when everything is painted again.
        assert!(!String::from_utf8(paint(None, &b)).unwrap().contains("52"));
    }

    #[test]
    fn a_full_paint_leaves_no_history() {
        let f = screen(10, 3, "a\r\nb\r\nc");
        let out = String::from_utf8(paint(None, &f)).unwrap();
        assert!(!out.contains('\n') && !out.contains("\x1b[2J"), "{out:?}");
    }

    #[test]
    fn any_pair_of_screens() {
        // Random output of the kinds the host sends.
        let mut seed = 7u32;
        let mut rnd = move |n: u32| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 16) % n
        };
        let mut frames = vec![Frame::new(12, 6)];
        for _ in 0..1500 {
            let mut f = frames[rnd(frames.len() as u32) as usize].clone();
            for _ in 0..rnd(8) + 1 {
                let s = match rnd(14) {
                    0 => format!("\x1b[{};{}H", rnd(6) + 1, rnd(12) + 1),
                    1 => "\r\n".into(),
                    2 => "\n\n".into(),
                    3 => format!("\x1b[0;{}m", 30 + rnd(8)),
                    4 => format!("\x1b[0;1;4{}m", rnd(8)),
                    5 => "\x1b[0m".into(),
                    6 => "\x1b[K".into(),
                    7 => format!("\x1b[{}X", rnd(9) + 1),
                    8 => "漢字".into(),
                    9 => "e\u{301}".into(),
                    10 => format!("\x1b[1;{}r\x1b[{};1H\n\x1b[r", 3 + rnd(3), 3),
                    11 => "\x08\x08".into(),
                    12 => format!("\x1b[?25{}", if rnd(2) == 0 { 'h' } else { 'l' }),
                    _ => "abcdefgh"[rnd(8) as usize..].into(),
                };
                f.write(s.as_bytes());
            }
            let other = &frames[rnd(frames.len() as u32) as usize];
            check(other, &f);
            check(&f, other);
            frames.push(f);
            if frames.len() > 40 {
                frames.remove(0);
            }
        }
    }

    #[test]
    fn hostile_output_does_not_break_it() {
        let mut f = Frame::new(1, 1);
        f.write(
            "漢\u{301}\x1b[999;999H\x1b[0;0r\x1b[65535X\x1b[65535S\x1b[J\x1b[1J\n\n\t\x08"
                .as_bytes(),
        );
        f.write(&[
            0xff, 0xfe, 0x1b, b'[', b'3', b'8', b'm', 0x1b, b'[', b'3', b'8', b';', b'5', b'm',
        ]);
        f.resize(200, 60);
        f.write(b"\x1b[60;200Hx\x1b[31;");
        f.resize(3, 2);
        f.write("\u{301}\u{301}ab漢\x1b[r".as_bytes());
        paint(None, &f);
    }
}
