//! Local echo: what is typed is shown at once, before the host answers,
//! when it is likely that the host will show it too.
//!
//! Nothing is guessed about programs: a guess is only shown after an
//! earlier one of the same batch turned out right, and Enter, Escape and
//! the other control keys start a new batch. So what is typed at a prompt
//! that does not echo (a password) never appears, and a wrong guess goes
//! away as soon as the host's screen arrives.

use unicode_width::UnicodeWidthChar;

use super::frame::{Cell, Frame};
use super::ssp::Millis;

/// Round trip over which guesses are shown (and under which they stop).
const SHOW: (f64, f64) = (30.0, 20.0);
/// Round trip over which they are underlined (and under which they stop).
const MARK: (f64, f64) = (80.0, 50.0);
/// A guess that waits this long is shown, and marked, on any network.
const SLOW: Millis = 250;
/// Much text at once is a paste: it is not guessed.
const MAX_AT_ONCE: usize = 32;

struct Guess {
    col: usize,
    row: usize,
    cell: Cell,
    /// What was there: guessing the same thing proves nothing.
    before: Cell,
    batch: u64,
    /// The version of what is typed that carries its key.
    version: u64,
    at: Millis,
}

struct CursorGuess {
    col: usize,
    row: usize,
    batch: u64,
    version: u64,
    /// Another key came after it: it stays there until the host answers,
    /// but it is no proof of anything.
    stale: bool,
}

/// Where the bytes of an escape sequence of a key are.
#[derive(Clone, Copy, PartialEq)]
enum Key {
    Ground,
    Escape,
    Sequence,
}

pub(super) struct Predictor {
    guesses: Vec<Guess>,
    cursor: Option<CursorGuess>,
    batch: u64,
    /// Guesses up to this batch have proved right.
    confirmed: u64,
    /// No guesses until the host has seen this version (where the cursor
    /// will be is not known).
    lost_until: Option<u64>,
    key: Key,
    /// Bytes of a character that has not arrived whole.
    partial: Vec<u8>,
    showing: bool,
    marking: bool,
}

impl Predictor {
    pub fn new() -> Self {
        Self {
            guesses: Vec::new(),
            cursor: None,
            batch: 1,
            confirmed: 0,
            lost_until: None,
            key: Key::Ground,
            partial: Vec::new(),
            showing: false,
            marking: false,
        }
    }

    /// Forgets all guesses (another window size, a paste...).
    pub fn reset(&mut self) {
        self.guesses.clear();
        self.cursor = None;
        self.batch += 1;
    }

    /// A key after which nothing is known until the host answers.
    fn lose(&mut self, version: u64) {
        if let Some(c) = &mut self.cursor {
            c.stale = true;
        }
        self.batch += 1;
        self.lost_until = Some(version);
    }

    /// The user typed `bytes`, which will travel in `version`, over `screen`
    /// (the newest one).
    pub fn typed(&mut self, bytes: &[u8], screen: &Frame, version: u64, now: Millis) {
        if bytes.len() > MAX_AT_ONCE {
            self.reset();
            self.lose(version);
            return;
        }
        for b in bytes {
            match self.key {
                Key::Escape => {
                    self.key = match b {
                        b'[' | b'O' => Key::Sequence,
                        _ => {
                            self.lose(version);
                            Key::Ground
                        }
                    };
                    continue;
                }
                Key::Sequence => {
                    if (0x40..=0x7e).contains(b) {
                        self.key = Key::Ground;
                        match b {
                            b'C' => self.move_cursor(1, screen, version),
                            b'D' => self.move_cursor(-1, screen, version),
                            _ => self.lose(version),
                        }
                    }
                    continue;
                }
                Key::Ground => {}
            }
            match b {
                0x1b => self.key = Key::Escape,
                0x7f | 0x08 => self.erase(screen, version, now),
                0..=0x1f => self.lose(version),
                _ => {
                    self.partial.push(*b);
                    match std::str::from_utf8(&self.partial) {
                        Ok(s) => {
                            let ch = s.chars().next();
                            self.partial.clear();
                            if let Some(ch) = ch {
                                self.insert(ch, screen, version, now);
                            }
                        }
                        Err(e) if e.error_len().is_some() => {
                            self.partial.clear();
                            self.lose(version);
                        }
                        Err(_) => {}
                    }
                }
            }
        }
    }

    /// Where the cursor will be, if known.
    fn position(&self, screen: &Frame) -> Option<(usize, usize)> {
        if self.lost_until.is_some() {
            return None;
        }
        Some(match &self.cursor {
            Some(c) => (c.col, c.row),
            None => screen.cursor,
        })
    }

    fn place_cursor(&mut self, col: usize, row: usize, version: u64) {
        self.cursor = Some(CursorGuess {
            col,
            row,
            batch: self.batch,
            version,
            stale: false,
        });
    }

    fn move_cursor(&mut self, by: isize, screen: &Frame, version: u64) {
        let Some((col, row)) = self.position(screen) else {
            return;
        };
        match col.checked_add_signed(by) {
            Some(col) if col < usize::from(screen.size().0) => {
                self.place_cursor(col, row, version);
            }
            _ => self.lose(version),
        }
    }

    /// The cell that will be there, with the guesses made so far.
    fn cell(&self, screen: &Frame, col: usize, row: usize) -> Option<Cell> {
        self.guesses
            .iter()
            .rev()
            .find(|g| (g.col, g.row) == (col, row))
            .map(|g| g.cell.clone())
            .or_else(|| screen.cell(col, row).cloned())
    }

    fn guess(&mut self, screen: &Frame, at: (usize, usize), cell: Cell, version: u64, now: Millis) {
        let (col, row) = at;
        let Some(before) = screen.cell(col, row).cloned() else {
            return;
        };
        self.guesses.retain(|g| (g.col, g.row) != at);
        self.guesses.push(Guess {
            col,
            row,
            cell,
            before,
            batch: self.batch,
            version,
            at: now,
        });
    }

    /// The columns from `col` to the end of the text of the row.
    fn tail(&self, screen: &Frame, col: usize, row: usize) -> Vec<Cell> {
        let mut cells: Vec<Cell> = (col..usize::from(screen.size().0))
            .map_while(|x| self.cell(screen, x, row))
            .collect();
        while cells.last().is_some_and(Cell::is_blank) {
            cells.pop();
        }
        cells
    }

    fn insert(&mut self, ch: char, screen: &Frame, version: u64, now: Millis) {
        let Some((col, row)) = self.position(screen) else {
            return;
        };
        let cols = usize::from(screen.size().0);
        let tail = self.tail(screen, col, row);
        // Where a line wraps depends on the program; nor are wide characters
        // guessed next to others.
        let wide = tail.iter().any(|c| c.width != 1);
        if ch.width() != Some(1) || wide || col + tail.len() + 2 > cols {
            self.lose(version);
            return;
        }
        let style = col
            .checked_sub(1)
            .and_then(|c| self.cell(screen, c, row))
            .filter(|c| !c.is_blank())
            .map(|c| c.style)
            .unwrap_or_default();
        self.guess(screen, (col, row), Cell::new(ch, 1, style), version, now);
        // The text behind the cursor moves.
        for (i, c) in tail.into_iter().enumerate() {
            self.guess(screen, (col + 1 + i, row), c, version, now);
        }
        self.place_cursor(col + 1, row, version);
    }

    fn erase(&mut self, screen: &Frame, version: u64, now: Millis) {
        let Some((col, row)) = self.position(screen) else {
            return;
        };
        let Some(to) = col.checked_sub(1) else {
            self.lose(version);
            return;
        };
        let mut tail = self.tail(screen, col, row);
        if tail.iter().any(|c| c.width != 1)
            || self.cell(screen, to, row).is_none_or(|c| c.width != 1)
        {
            self.lose(version);
            return;
        }
        tail.push(Cell::new(' ', 1, Default::default()));
        for (i, c) in tail.into_iter().enumerate() {
            self.guess(screen, (to + i, row), c, version, now);
        }
        self.place_cursor(to, row, version);
    }

    /// The newest screen arrived: it shows what was typed up to `echo_ack`.
    pub fn check(&mut self, screen: &Frame, echo_ack: u64) {
        if self.lost_until.is_some_and(|v| echo_ack >= v) {
            self.lost_until = None;
        }
        let mut wrong: Option<u64> = None;
        let mut confirmed = self.confirmed;
        self.guesses.retain(|g| {
            if g.version > echo_ack {
                return true;
            }
            match screen.cell(g.col, g.row) {
                Some(c) if c.same_text(&g.cell) => {
                    if !g.before.same_text(&g.cell) {
                        confirmed = confirmed.max(g.batch);
                    }
                }
                _ => wrong = Some(wrong.map_or(g.batch, |w| w.min(g.batch))),
            }
            false
        });
        if let Some(c) = self.cursor.take_if(|c| c.version <= echo_ack)
            && !c.stale
            && (c.col, c.row) != screen.cursor
        {
            wrong = Some(wrong.map_or(c.batch, |w| w.min(c.batch)));
        }
        match wrong {
            // Shown and wrong: start again.
            Some(batch) if batch <= confirmed => self.reset(),
            // Never shown: only that batch, and what was built on it.
            Some(batch) => {
                self.guesses.retain(|g| g.batch < batch);
                self.cursor.take_if(|c| c.batch >= batch);
                self.batch += 1;
            }
            None => {}
        }
        self.confirmed = confirmed;
    }

    /// Decides whether to show guesses on this network, now.
    pub fn pace(&mut self, round_trip: Option<f64>, now: Millis) {
        let rtt = round_trip.unwrap_or(0.0);
        let slow = self
            .guesses
            .iter()
            .any(|g| now.saturating_sub(g.at) >= SLOW);
        let busy = !self.guesses.is_empty() || self.cursor.is_some();
        // Not while there are guesses on the screen: they would jump.
        self.showing = slow || rtt > SHOW.0 || (self.showing && (rtt > SHOW.1 || busy));
        self.marking = slow || rtt > MARK.0 || (self.marking && rtt > MARK.1);
    }

    /// When a guess will have waited too long, to look again.
    pub fn wait(&self, now: Millis) -> Option<Millis> {
        self.guesses
            .iter()
            .map(|g| (g.at + SLOW).saturating_sub(now))
            .filter(|w| *w > 0)
            .min()
    }

    /// The screen with the guesses to show (`None`: as it is).
    pub fn over(&self, screen: &Frame) -> Option<Frame> {
        if !self.showing {
            return None;
        }
        let mut shown: Option<Frame> = None;
        for g in self.guesses.iter().filter(|g| g.batch <= self.confirmed) {
            let mut cell = g.cell.clone();
            if self.marking && !cell.is_blank() {
                cell.style = cell.style.underlined();
            }
            shown
                .get_or_insert_with(|| screen.clone())
                .set_cell(g.col, g.row, cell);
        }
        if let Some(c) = self.cursor.as_ref().filter(|c| c.batch <= self.confirmed)
            && (c.col, c.row) != screen.cursor
        {
            shown.get_or_insert_with(|| screen.clone()).cursor = (c.col, c.row);
        }
        shown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A user with a shell some time away.
    struct Shell {
        screen: Frame,
        predictor: Predictor,
        version: u64,
        now: Millis,
        rtt: f64,
    }

    impl Shell {
        fn new(rtt: f64) -> Self {
            let mut screen = Frame::new(20, 4);
            screen.write(b"$ ");
            Self {
                screen,
                predictor: Predictor::new(),
                version: 0,
                now: 1000,
                rtt,
            }
        }

        fn types(&mut self, text: &str) -> String {
            for b in text.bytes() {
                self.version += 1;
                self.predictor
                    .typed(&[b], &self.screen, self.version, self.now);
            }
            self.shown()
        }

        fn shown(&mut self) -> String {
            self.predictor.pace(Some(self.rtt), self.now);
            let f = self.predictor.over(&self.screen);
            let f = f.as_ref().unwrap_or(&self.screen);
            format!("{}|{}", f.text(f.cursor.1), f.cursor.0)
        }

        /// The host's screen changed with `output`, having seen everything
        /// typed up to `behind` keys ago.
        fn answers(&mut self, output: &str, behind: u64) -> String {
            self.screen.write(output.as_bytes());
            self.predictor.check(&self.screen, self.version - behind);
            self.shown()
        }
    }

    #[test]
    fn shows_after_the_first_proof() {
        let mut s = Shell::new(200.0);
        // Not yet: this may be a prompt that does not echo.
        assert_eq!(s.types("ls"), "$|2");
        assert_eq!(s.answers("l", 1), "$ ls|4");
        assert_eq!(s.types(" -a"), "$ ls -a|7");
        assert_eq!(s.answers("s", 3), "$ ls -a|7");
        assert_eq!(s.answers(" -a", 0), "$ ls -a|7");
        assert!(s.predictor.over(&s.screen).is_none());
        // Backspace, and typing in the middle of the line.
        assert_eq!(s.types("\x7f\x7f"), "$ ls|5");
        assert_eq!(s.answers("\x08 \x08\x08 \x08", 0), "$ ls|5");
        assert_eq!(s.types("\x1b[D\x1bOD\x1b[D"), "$ ls|2");
        assert_eq!(s.types("e"), "$ els|3");
        assert_eq!(s.types("\x1b[C\x7f"), "$ es|3");
    }

    #[test]
    fn passwords_are_never_shown() {
        let mut s = Shell::new(300.0);
        s.types("su");
        s.answers("su", 0);
        assert_eq!(s.types("\r"), "$ su|4");
        // Typed before the prompt arrives, and after.
        assert_eq!(s.types("hun"), "$ su|4");
        assert_eq!(s.answers("\r\nPassword: ", 3), "Password:|10");
        assert_eq!(s.types("ter2"), "Password:|10");
        s.now += 5000;
        assert_eq!(s.shown(), "Password:|10");
        assert_eq!(s.answers("", 0), "Password:|10");
        assert_eq!(s.types("more"), "Password:|10");
        s.types("\r");
        // The next prompt echoes again.
        assert_eq!(s.answers("\r\n# ", 0), "#|2");
        assert_eq!(s.types("id"), "#|2");
        assert_eq!(s.answers("i", 1), "# id|4");
    }

    #[test]
    fn a_wrong_guess_goes_away() {
        let mut s = Shell::new(200.0);
        s.types("a");
        s.answers("a", 0);
        assert_eq!(s.types("bc"), "$ abc|5");
        // The program did something else with the keys.
        assert_eq!(s.answers("\r\x1b[Kmenu", 1), "menu|4");
        // And until it proves right again nothing is shown.
        assert_eq!(s.types("x"), "menu|4");
        assert_eq!(s.answers("x", 0), "menux|5");
        assert_eq!(s.types("y"), "menuxy|6");
    }

    #[test]
    fn only_when_the_network_is_slow() {
        let mut s = Shell::new(5.0);
        s.types("a");
        s.answers("a", 0);
        assert_eq!(s.types("b"), "$ a|3");
        assert_eq!(s.predictor.wait(s.now), Some(SLOW));
        // It got stuck: shown and marked.
        s.now += SLOW;
        assert_eq!(s.shown(), "$ ab|4");
        let f = s.predictor.over(&s.screen).unwrap();
        assert_ne!(f.cell(3, 0).unwrap().style, Default::default());
        assert_eq!(s.answers("b", 0), "$ ab|4");
        assert!(s.predictor.over(&s.screen).is_none());
        // Marked only on slow ones.
        let mut s = Shell::new(50.0);
        s.types("a");
        s.answers("a", 0);
        s.types("b");
        let f = s.predictor.over(&s.screen).unwrap();
        assert_eq!(f.cell(3, 0).unwrap().style, Default::default());
    }

    #[test]
    fn not_at_the_edge_nor_in_a_paste() {
        let mut s = Shell::new(200.0);
        s.types("a");
        s.answers("a", 0);
        s.types("0123456789012345678");
        let shown = s.shown();
        assert_eq!(shown, "$ a0123456789012345|19");
        let mut s = Shell::new(200.0);
        s.types("a");
        s.answers("a", 0);
        s.version += 1;
        s.predictor.typed(&[b'x'; 200], &s.screen, s.version, s.now);
        assert_eq!(s.shown(), "$ a|3");
        assert_eq!(s.types("b"), "$ a|3");
    }
}
