//! SQL injection: a small SQL tokenizer plus token-sequence rules, in the spirit of libinjection
//! (own implementation). The value is tokenized three times: as-is, and as if it started inside a
//! `'` or `"` string literal (the usual injection point). Rules then look for what only makes sense
//! as SQL after a break-out: tautologies, UNION SELECT, stacked statements, truncating comments,
//! time/error-based functions, catalog access and obfuscation.

use super::Hit;
use super::rules::Rule;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum T {
    Str,
    Num,
    Word,
    Kw,
    Func,
    Op,
    Cmp,
    Logic,
    LParen,
    RParen,
    Comma,
    Semi,
    Comment,
    Var,
    Dot,
    Other,
}

#[derive(Clone, Copy, Debug)]
struct Tok {
    t: T,
    s: usize,
    e: usize,
    /// Unterminated string literal (runs to the end of the input).
    open: bool,
    /// Comment that runs to the end of the input (`--`, `#`, unclosed `/*`).
    trailing: bool,
}

const MAX_TOKENS: usize = 160;

const fn word_table() -> [bool; 256] {
    let mut t = [false; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        t[i] = b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80;
        i += 1;
    }
    t
}
static WORD: [bool; 256] = word_table();

/// Identifier byte (a table lookup: the tokenizer spends most of its time in word runs).
fn is_word_byte(b: u8) -> bool {
    WORD[b as usize]
}

fn classify(w: &str) -> T {
    match w {
        "and" | "or" | "xor" => T::Logic,
        "like" | "rlike" | "regexp" | "in" | "is" | "between" | "sounds" | "glob" => T::Cmp,
        "div" | "mod" | "not" => T::Op,
        "select" | "union" | "all" | "distinct" | "from" | "where" | "insert" | "into"
        | "values" | "update" | "set" | "delete" | "drop" | "table" | "database" | "schema"
        | "exec" | "execute" | "declare" | "waitfor" | "delay" | "shutdown" | "create"
        | "alter" | "truncate" | "grant" | "having" | "order" | "group" | "by" | "limit"
        | "offset" | "null" | "true" | "false" | "case" | "when" | "then" | "else" | "end"
        | "as" | "join" | "exists" | "procedure" | "outfile" | "dumpfile" | "infile" | "load"
        | "data" => T::Kw,
        _ => T::Word,
    }
}

/// Words that are functions even when separated from `(` by whitespace.
fn known_func(w: &str) -> bool {
    matches!(
        w,
        "sleep"
            | "benchmark"
            | "pg_sleep"
            | "extractvalue"
            | "updatexml"
            | "char"
            | "chr"
            | "concat"
            | "group_concat"
            | "substring"
            | "substr"
            | "ascii"
            | "load_file"
            | "version"
            | "database"
            | "user"
            | "exists"
            | "count"
            | "if"
            | "convert"
            | "cast"
            | "randomblob"
            | "unhex"
            | "hex"
    )
}

fn tokenize(src: &str, quote: u8) -> Vec<Tok> {
    let b = src.as_bytes();
    let n = b.len();
    let mut toks: Vec<Tok> = Vec::with_capacity(24);
    let mut i = 0;
    let mk = |t: T, s: usize, e: usize| Tok {
        t,
        s,
        e,
        open: false,
        trailing: false,
    };

    let scan_string = |start: usize, q: u8| -> (usize, bool) {
        // Returns (index after closing quote, unterminated).
        let mut j = start;
        while j < n {
            let c = b[j];
            if c == b'\\' {
                j += 2;
                continue;
            }
            if c == q {
                if j + 1 < n && b[j + 1] == q {
                    j += 2;
                    continue;
                }
                return (j + 1, false);
            }
            j += 1;
        }
        (n, true)
    };

    if quote != 0 {
        let (end, open) = scan_string(0, quote);
        if open {
            return Vec::new();
        }
        toks.push(mk(T::Str, 0, end - 1));
        i = end;
    }

    while i < n && toks.len() < MAX_TOKENS {
        let c = b[i];
        match c {
            b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c => {
                i += 1;
            }
            b'\'' | b'"' => {
                let (end, open) = scan_string(i + 1, c);
                toks.push(Tok {
                    t: T::Str,
                    s: i,
                    e: end,
                    open,
                    trailing: false,
                });
                i = end;
            }
            b'`' => {
                let end = b[i + 1..]
                    .iter()
                    .position(|&x| x == b'`')
                    .map(|p| i + 2 + p)
                    .unwrap_or(n);
                toks.push(mk(T::Word, i, end));
                i = end;
            }
            b'0'..=b'9' => {
                let s = i;
                if c == b'0' && i + 1 < n && (b[i + 1] == b'x' || b[i + 1] == b'b') {
                    i += 2;
                    while i < n && b[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                } else {
                    while i < n && (b[i].is_ascii_digit() || b[i] == b'.') {
                        i += 1;
                    }
                    if i < n
                        && b[i] == b'e'
                        && i + 1 < n
                        && (b[i + 1].is_ascii_digit() || b[i + 1] == b'-' || b[i + 1] == b'+')
                    {
                        i += 2;
                        while i < n && b[i].is_ascii_digit() {
                            i += 1;
                        }
                    }
                }
                toks.push(mk(T::Num, s, i));
            }
            b'.' if i + 1 < n && b[i + 1].is_ascii_digit() => {
                let s = i;
                i += 1;
                while i < n && b[i].is_ascii_digit() {
                    i += 1;
                }
                toks.push(mk(T::Num, s, i));
            }
            b'@' => {
                let s = i;
                i += 1;
                if i < n && b[i] == b'@' {
                    i += 1;
                }
                while i < n && (is_word_byte(b[i]) || b[i] == b'.') {
                    i += 1;
                }
                toks.push(mk(if i - s > 1 { T::Var } else { T::Other }, s, i));
            }
            b'-' if i + 1 < n && b[i + 1] == b'-' => {
                let end = b[i..]
                    .iter()
                    .position(|&x| x == b'\n')
                    .map(|p| i + p)
                    .unwrap_or(n);
                toks.push(Tok {
                    t: T::Comment,
                    s: i,
                    e: end,
                    open: false,
                    trailing: end == n,
                });
                i = end;
            }
            b'#' => {
                let end = b[i..]
                    .iter()
                    .position(|&x| x == b'\n')
                    .map(|p| i + p)
                    .unwrap_or(n);
                toks.push(Tok {
                    t: T::Comment,
                    s: i,
                    e: end,
                    open: false,
                    trailing: end == n,
                });
                i = end;
            }
            b'/' if i + 1 < n && b[i + 1] == b'*' => {
                if i + 2 < n && b[i + 2] == b'!' {
                    // MySQL versioned comment: the body is executed, keep tokenizing it.
                    i += 3;
                    while i < n && b[i].is_ascii_digit() {
                        i += 1;
                    }
                    continue;
                }
                let end = memchr::memmem::find(&b[i + 2..], b"*/").map(|p| i + 2 + p + 2);
                match end {
                    Some(e) => {
                        let trailing = b[e..].iter().all(|x| x.is_ascii_whitespace());
                        toks.push(Tok {
                            t: T::Comment,
                            s: i,
                            e,
                            open: false,
                            trailing,
                        });
                        i = e;
                    }
                    None => {
                        toks.push(Tok {
                            t: T::Comment,
                            s: i,
                            e: n,
                            open: false,
                            trailing: true,
                        });
                        i = n;
                    }
                }
            }
            b'*' if i + 1 < n && b[i + 1] == b'/' => {
                i += 2;
            }
            b'(' => {
                toks.push(mk(T::LParen, i, i + 1));
                i += 1;
            }
            b')' => {
                toks.push(mk(T::RParen, i, i + 1));
                i += 1;
            }
            b',' => {
                toks.push(mk(T::Comma, i, i + 1));
                i += 1;
            }
            b';' => {
                toks.push(mk(T::Semi, i, i + 1));
                i += 1;
            }
            b'.' => {
                toks.push(mk(T::Dot, i, i + 1));
                i += 1;
            }
            b'=' | b'<' | b'>' | b'!' => {
                let s = i;
                i += 1;
                while i < n && i - s < 3 && matches!(b[i], b'=' | b'<' | b'>') {
                    i += 1;
                }
                let t = if c == b'!' && i - s == 1 {
                    T::Op
                } else {
                    T::Cmp
                };
                toks.push(mk(t, s, i));
            }
            b'|' | b'&' => {
                if i + 1 < n && b[i + 1] == c {
                    toks.push(mk(T::Logic, i, i + 2));
                    i += 2;
                } else {
                    toks.push(mk(T::Op, i, i + 1));
                    i += 1;
                }
            }
            b'+' | b'-' | b'*' | b'/' | b'%' | b'^' | b'~' | b':' => {
                toks.push(mk(T::Op, i, i + 1));
                i += 1;
            }
            _ if is_word_byte(c) => {
                let s = i;
                while i < n && is_word_byte(b[i]) {
                    i += 1;
                }
                let w = &src[s..i];
                let mut t = classify(w);
                let mut j = i;
                while j < n && (b[j] == b' ' || b[j] == b'\t') {
                    j += 1;
                }
                let paren_follows = j < n && b[j] == b'(';
                if paren_follows
                    && (j == i || known_func(w))
                    && !matches!(t, T::Logic | T::Cmp)
                    && !matches!(
                        w,
                        "select"
                            | "union"
                            | "from"
                            | "where"
                            | "values"
                            | "into"
                            | "all"
                            | "distinct"
                            | "as"
                            | "by"
                    )
                {
                    t = T::Func;
                }
                toks.push(mk(t, s, i));
            }
            _ => {
                toks.push(mk(T::Other, i, i + 1));
                i += 1;
            }
        }
    }
    toks
}

struct Seq<'a> {
    src: &'a str,
    toks: Vec<Tok>,
    /// Indices into `toks` of non-comment tokens.
    sig: Vec<usize>,
    quote: u8,
}

impl<'a> Seq<'a> {
    fn new(src: &'a str, quote: u8) -> Option<Self> {
        let toks = tokenize(src, quote);
        if toks.is_empty() {
            return None;
        }
        let sig = toks
            .iter()
            .enumerate()
            .filter(|(_, t)| t.t != T::Comment)
            .map(|(i, _)| i)
            .collect();
        Some(Seq {
            src,
            toks,
            sig,
            quote,
        })
    }
    fn len(&self) -> usize {
        self.sig.len()
    }
    fn tok(&self, k: usize) -> Option<&Tok> {
        self.sig.get(k).map(|&i| &self.toks[i])
    }
    fn t(&self, k: usize) -> Option<T> {
        self.tok(k).map(|t| t.t)
    }
    fn text(&self, k: usize) -> &'a str {
        match self.tok(k) {
            Some(t) => &self.src[t.s..t.e],
            None => "",
        }
    }
    fn is(&self, k: usize, w: &str) -> bool {
        self.text(k) == w
    }
    /// Is the significant token `k` directly followed (in the raw stream) by a trailing comment?
    fn trailing_comment_after(&self, k: usize) -> bool {
        match self.sig.get(k) {
            Some(&i) => self
                .toks
                .get(i + 1)
                .is_some_and(|t| t.t == T::Comment && t.trailing),
            None => false,
        }
    }
    fn span(&self, a: usize, b: usize) -> (usize, usize) {
        let s = self.tok(a).map(|t| t.s).unwrap_or(0);
        let e = self
            .tok(b.min(self.len().saturating_sub(1)))
            .map(|t| t.e)
            .unwrap_or(self.src.len());
        (s, e.max(s))
    }
    fn skip(&self, mut k: usize, t: T) -> usize {
        while self.t(k) == Some(t) {
            k += 1;
        }
        k
    }
    /// Skip a balanced parenthesised group starting at `k` (which must be `(`).
    fn skip_group(&self, k: usize) -> usize {
        let mut depth = 0i32;
        let mut j = k;
        while j < self.len() {
            match self.t(j) {
                Some(T::LParen) => depth += 1,
                Some(T::RParen) => {
                    depth -= 1;
                    if depth <= 0 {
                        return j + 1;
                    }
                }
                _ => {}
            }
            j += 1;
        }
        j
    }
}

/// Parsed operand: where it ends and whether it was a subquery.
struct Operand {
    next: usize,
    subquery: bool,
    first: usize,
}

fn operand(q: &Seq, k: usize) -> Option<Operand> {
    let mut j = k;
    let mut opened = 0;
    while q.t(j) == Some(T::LParen) {
        opened += 1;
        j += 1;
    }
    if opened > 0 && q.is(j, "select") {
        let mut e = q.skip_group(k);
        if e > q.len() {
            e = q.len();
        }
        return Some(Operand {
            next: e,
            subquery: true,
            first: j,
        });
    }
    // Unary operators.
    while q.t(j) == Some(T::Op) && matches!(q.text(j), "-" | "+" | "~" | "!" | "not") {
        j += 1;
    }
    let first = j;
    let mut next = match q.t(j)? {
        T::Num | T::Str | T::Var | T::Word => j + 1,
        T::Kw if matches!(q.text(j), "null" | "true" | "false") => j + 1,
        T::Func => {
            if q.t(j + 1) == Some(T::LParen) {
                q.skip_group(j + 1)
            } else {
                j + 1
            }
        }
        _ => return None,
    };
    // `a.b` qualified names.
    while q.t(next) == Some(T::Dot) && matches!(q.t(next + 1), Some(T::Word) | Some(T::Func)) {
        next = if q.t(next + 1) == Some(T::Func) && q.t(next + 2) == Some(T::LParen) {
            q.skip_group(next + 2)
        } else {
            next + 2
        };
    }
    // Arithmetic chains: 1*1, 'a'||'b' is handled as logic.
    let mut chain = 0;
    while chain < 3
        && q.t(next) == Some(T::Op)
        && matches!(
            q.text(next),
            "+" | "-" | "*" | "/" | "%" | "^" | "div" | "mod"
        )
    {
        match operand(q, next + 1) {
            Some(o) => next = o.next,
            None => break,
        }
        chain += 1;
    }
    while opened > 0 && q.t(next) == Some(T::RParen) {
        opened -= 1;
        next += 1;
    }
    Some(Operand {
        next,
        subquery: false,
        first,
    })
}

fn is_term(q: &Seq, k: usize) -> bool {
    if k >= q.len() {
        return true;
    }
    if k > 0 && q.trailing_comment_after(k - 1) {
        return true;
    }
    let tok = q.tok(k).unwrap();
    match tok.t {
        T::Logic | T::Semi | T::RParen => true,
        T::Str => tok.open && q.quote != 0,
        T::Kw => matches!(
            q.text(k),
            "limit" | "order" | "group" | "union" | "having" | "procedure" | "into"
        ),
        T::Cmp => matches!(q.text(k), "in" | "like"),
        _ => false,
    }
}

/// Position right after the break-out prefix, or None when the sequence does not start like an injection.
/// Returns (pos, strong) where strong means a quote break-out (any comparison is suspicious).
fn breakout(q: &Seq) -> Option<(usize, bool)> {
    let first = q.t(0)?;
    if q.quote != 0 {
        // Token 0 is the string we broke out of.
        return Some((q.skip(1, T::RParen), true));
    }
    match first {
        T::Num => Some((q.skip(1, T::RParen), false)),
        T::Str if !q.tok(0).unwrap().open => Some((q.skip(1, T::RParen), false)),
        T::RParen => Some((q.skip(0, T::RParen), false)),
        T::Logic => Some((0, false)),
        _ => None,
    }
}

/// Complete SQL statements that only appear in exploitation: error-based `select case when ...
/// then ... else ... end`, PostgreSQL `copy ... to program`, `create [or replace] function ...
/// returns ... as $$`.
fn statements(q: &Seq, out: &mut Vec<Hit>) {
    for k in 0..q.len() {
        let rule = if q.is(k, "case")
            && q.is(k + 1, "when")
            && k > 0
            && q.is(k - 1, "select")
            && (k + 2..q.len()).any(|j| q.is(j, "then"))
            && (k + 2..q.len()).any(|j| q.is(j, "end"))
        {
            Some(Rule::SqliErrorBased)
        } else if q.is(k, "to")
            && q.is(k + 1, "program")
            && q.t(k + 2) == Some(T::Str)
            && (0..k).any(|j| q.is(j, "copy"))
        {
            Some(Rule::SqliFileAccess)
        } else if q.is(k, "create")
            && (q.is(k + 1, "function") || q.is(k + 1, "or") && q.is(k + 2, "replace"))
            && (k + 2..q.len()).any(|j| q.is(j, "returns"))
        {
            Some(Rule::SqliStacked)
        } else {
            None
        };
        if let Some(rule) = rule {
            let (s, e) = q.span(k, k + 3);
            out.push(Hit {
                rule,
                start: s,
                end: e,
            });
            return;
        }
    }
}

fn tautology(q: &Seq, decoded: bool, out: &mut Vec<Hit>) {
    let Some((p, strong)) = breakout(q) else {
        return;
    };
    // `' or 1 limit 1 --`, `' or 1 order by 2#`: a truthy literal after a quote break-out, then a
    // clause keyword or a truncating comment.
    if strong
        && q.t(p) == Some(T::Logic)
        && matches!(q.t(p + 1), Some(T::Num | T::Str))
        && (matches!(q.text(p + 2), "limit" | "order" | "group" | "having")
            || q.t(p + 2).is_none() && q.trailing_comment_after(p + 1))
    {
        let (s, e) = q.span(p, p + 2);
        out.push(Hit {
            rule: Rule::SqliTautology,
            start: s,
            end: e,
        });
        return;
    }
    // `1 rlike (select ...)`, `1=(select ...)`: comparison against a subquery right after the break-out.
    if q.t(p) == Some(T::Cmp) && p > 0 {
        if let Some(b) = operand(q, p + 1)
            && b.subquery
        {
            let (s, e) = q.span(p, b.next);
            out.push(Hit {
                rule: Rule::SqliTautology,
                start: s,
                end: e,
            });
        }
        return;
    }
    if q.t(p) != Some(T::Logic) {
        return;
    }
    let logic = q.text(p);
    let k = p + 1;
    let hit = |out: &mut Vec<Hit>, end: usize| {
        let (s, e) = q.span(p, end);
        out.push(Hit {
            rule: Rule::SqliTautology,
            start: s,
            end: e,
        });
    };
    // Subquery or EXISTS right after the logic operator.
    let mut j = q.skip(k, T::LParen);
    if q.t(j) == Some(T::Op) && q.is(j, "not") {
        j += 1;
    }
    if q.is(j, "select") || (q.t(j) == Some(T::Func) && q.is(j, "exists")) {
        hit(out, j);
        return;
    }
    let Some(a) = operand(q, k) else { return };
    let mut c = a.next;
    if q.t(c) == Some(T::Op) && q.is(c, "not") {
        c += 1;
    }
    if q.t(c) == Some(T::Cmp) {
        let cmp = q.text(c);
        let mut bpos = c + 1;
        if cmp == "sounds" && q.is(bpos, "like") {
            bpos += 1;
        }
        if cmp == "is" && q.t(bpos) == Some(T::Op) && q.is(bpos, "not") {
            bpos += 1;
        }
        // SQL `IS` only takes NULL / TRUE / FALSE / UNKNOWN / DISTINCT FROM: "it is like (" is
        // English.
        if cmp == "is"
            && !matches!(
                q.text(bpos),
                "null" | "true" | "false" | "unknown" | "distinct"
            )
        {
            return;
        }
        if matches!(q.t(bpos), Some(T::Cmp)) && q.is(bpos, "like") {
            bpos += 1;
        }
        let Some(b) = operand(q, bpos) else {
            // `in (` list.
            if cmp == "in" && q.t(bpos) == Some(T::LParen) {
                let e = q.skip_group(bpos);
                if is_term(q, e) && (strong || q.trailing_comment_after(e.saturating_sub(1))) {
                    hit(out, e);
                }
            }
            return;
        };
        let mut end = b.next;
        if cmp == "between" && q.is(end, "and") {
            match operand(q, end + 1) {
                Some(c2) => end = c2.next,
                None => return,
            }
        }
        if !is_term(q, end) {
            return;
        }
        if strong || decoded || b.subquery {
            hit(out, end);
            return;
        }
        // Unquoted context: demand a literal tautology/probe, an OR, or a truncating terminator.
        let same =
            q.text(a.first) == q.text(b.first) && a.next - a.first == 1 && b.next - b.first == 1;
        let terminated = end < q.len() && q.t(end) == Some(T::Semi)
            || end > 0 && q.trailing_comment_after(end - 1);
        if same
            || terminated
            || matches!(logic, "or" | "xor" | "||") && end >= q.len() && q.len() <= 8
        {
            hit(out, end);
        }
        return;
    }
    // `' or 1--`, `' or true#`: a bare truthy literal followed by a truncation.
    let lit = matches!(q.t(a.first), Some(T::Num)) || q.is(a.first, "true");
    if lit
        && a.next == a.first + 1
        && (q.trailing_comment_after(a.first) || q.t(a.next) == Some(T::Semi))
    {
        hit(out, a.next);
    }
}

fn union_select(q: &Seq, out: &mut Vec<Hit>) {
    for k in 0..q.len() {
        if !q.is(k, "union") {
            continue;
        }
        let mut j = k + 1;
        if q.is(j, "all") || q.is(j, "distinct") {
            j += 1;
        }
        j = q.skip(j, T::LParen);
        if !q.is(j, "select") {
            continue;
        }
        for m in j + 1..(j + 7).min(q.len() + 1) {
            // Column names are ASCII identifiers: "union select 关键字" is a search phrase.
            if q.t(m) == Some(T::Word) && !q.text(m).is_ascii() {
                break;
            }
            let ok = match q.t(m) {
                None => m > j + 1 && q.trailing_comment_after(m - 1),
                Some(T::Num | T::Str | T::Var | T::Func | T::Comma | T::LParen) => true,
                Some(T::Op) => q.is(m, "*"),
                Some(T::Kw) => matches!(q.text(m), "null" | "from" | "all" | "distinct"),
                _ => false,
            };
            if ok {
                let (s, e) = q.span(k, m);
                out.push(Hit {
                    rule: Rule::SqliUnion,
                    start: s,
                    end: e,
                });
                return;
            }
        }
    }
}

fn statement(q: &Seq, k: usize) -> bool {
    let next = q.text(k + 1);
    match q.text(k) {
        "drop" | "create" | "alter" => matches!(
            next,
            "table"
                | "database"
                | "schema"
                | "user"
                | "view"
                | "index"
                | "procedure"
                | "function"
                | "trigger"
                | "login"
        ),
        "delete" => next == "from",
        "insert" => next == "into",
        "truncate" => next == "table",
        "update" => q.is(k + 2, "set"),
        "select" => match q.t(k + 1) {
            Some(T::Num | T::Str | T::Var | T::Func | T::LParen) => true,
            Some(T::Op) => next == "*",
            Some(T::Kw) => next == "null",
            Some(T::Word) => matches!(q.t(k + 2), Some(T::Comma)) || q.is(k + 2, "from"),
            _ => false,
        },
        "exec" | "execute" => matches!(q.t(k + 1), Some(T::Word | T::Var | T::Func | T::LParen)),
        "declare" | "set" => q.t(k + 1) == Some(T::Var),
        "shutdown" => k + 1 >= q.len() || q.is(k + 1, "with") || q.trailing_comment_after(k),
        "waitfor" => matches!(next, "delay" | "time"),
        _ => false,
    }
}

fn stacked(q: &Seq, out: &mut Vec<Hit>) {
    // `;` must come right after the break-out operand (+ closing parens).
    let p = if q.quote != 0 {
        q.skip(1, T::RParen)
    } else {
        match q.t(0) {
            Some(T::Semi) => 0,
            Some(T::Num | T::Word) => q.skip(1, T::RParen),
            Some(T::Str) if !q.tok(0).unwrap().open => q.skip(1, T::RParen),
            _ => return,
        }
    };
    if q.t(p) == Some(T::Semi) && statement(q, p + 1) {
        let (s, e) = q.span(p, p + 3);
        out.push(Hit {
            rule: Rule::SqliStacked,
            start: s,
            end: e,
        });
    }
}

fn comment_trunc(q: &Seq, out: &mut Vec<Hit>) {
    if q.quote == 0 {
        return;
    }
    let mut i = 1;
    while i < q.toks.len() && matches!(q.toks[i].t, T::RParen | T::Semi) {
        i += 1;
    }
    let Some(c) = q.toks.get(i) else { return };
    if c.t != T::Comment {
        return;
    }
    let text = &q.src[c.s..c.e];
    let body = text
        .trim_start_matches(['-', '#', '/', '*'])
        .trim_end_matches(['*', '/']);
    let body = body.trim();
    let benign_text = body.bytes().filter(|b| b.is_ascii_alphanumeric()).count() > 2;
    if !benign_text {
        out.push(Hit {
            rule: Rule::SqliCommentTrunc,
            start: q.toks[0].e.saturating_sub(1),
            end: c.e,
        });
    }
}

fn functions(q: &Seq, out: &mut Vec<Hit>) {
    for k in 0..q.len() {
        let Some(t) = q.t(k) else { break };
        let w = q.text(k);
        let push = |out: &mut Vec<Hit>, r: Rule, end: usize| {
            let (s, e) = q.span(k, end);
            out.push(Hit {
                rule: r,
                start: s,
                end: e,
            });
        };
        match t {
            T::Func => {
                let lp = q.t(k + 1) == Some(T::LParen);
                match w {
                    "sleep" | "pg_sleep" | "benchmark" | "randomblob" if lp => {
                        let a = q.t(k + 2);
                        let after = q.t(k + 3);
                        if matches!(a, Some(T::LParen) | Some(T::Var))
                            || a == Some(T::Num)
                                && matches!(
                                    after,
                                    Some(T::RParen) | Some(T::Comma) | Some(T::Op) | None
                                )
                        {
                            push(out, Rule::SqliTimeBased, k + 3);
                        }
                    }
                    "receive_message" if lp => push(out, Rule::SqliTimeBased, k + 2),
                    "extractvalue" | "updatexml" | "xmltype" | "gtid_subset" | "gtid_subtract"
                    | "name_const" | "geometrycollection" | "multipoint" | "multipolygon"
                    | "multilinestring" | "linestring" | "polygon"
                        if lp =>
                    {
                        if w.len() > 8
                            || matches!(q.t(k + 2), Some(T::LParen) | Some(T::Func) | Some(T::Kw))
                        {
                            push(out, Rule::SqliErrorBased, k + 2);
                        }
                    }
                    "exp" if lp && q.t(k + 2) == Some(T::Op) && q.is(k + 2, "~") => {
                        push(out, Rule::SqliErrorBased, k + 3)
                    }
                    "floor" if lp && q.is(k + 2, "rand") => push(out, Rule::SqliErrorBased, k + 3),
                    "convert" if lp && q.is(k + 2, "int") && q.t(k + 3) == Some(T::Comma) => {
                        push(out, Rule::SqliErrorBased, k + 4)
                    }
                    "cast"
                        if lp
                            && (q.t(k + 2) == Some(T::Var)
                                || q.t(k + 2) == Some(T::LParen) && q.is(k + 3, "select")) =>
                    {
                        push(out, Rule::SqliErrorBased, k + 3)
                    }
                    "load_file" if lp => push(out, Rule::SqliFileAccess, k + 2),
                    "char" | "chr" | "nchar" if lp => {
                        let mut nums = 0;
                        let mut j = k + 2;
                        while q.t(j) == Some(T::Num) {
                            nums += 1;
                            if q.t(j + 1) == Some(T::Comma) {
                                j += 2;
                            } else {
                                break;
                            }
                        }
                        let chained = q.t(k + 3) == Some(T::Num)
                            && q.t(k + 4) == Some(T::RParen)
                            && matches!(q.t(k + 5), Some(T::Logic) | Some(T::Op))
                            && matches!(q.text(k + 6), "char" | "chr" | "nchar");
                        if nums >= 2 || chained {
                            push(out, Rule::SqliObfuscation, j);
                        }
                    }
                    "group_concat" | "concat_ws" | "unhex" if lp => {
                        push(out, Rule::SqliObfuscation, k + 2)
                    }
                    "concat" if lp => {
                        let end = q.skip_group(k + 1);
                        let suspicious = (k + 2..end).any(|j| {
                            matches!(q.t(j), Some(T::Var))
                                || q.t(j) == Some(T::Num) && q.text(j).starts_with("0x")
                                || q.is(j, "select")
                                || matches!(
                                    q.text(j),
                                    "char" | "chr" | "version" | "database" | "user"
                                )
                        });
                        if suspicious {
                            push(out, Rule::SqliObfuscation, end);
                        }
                    }
                    _ => {}
                }
                if w.starts_with("xp_")
                    || w.starts_with("sp_oa")
                    || matches!(
                        w,
                        "sp_executesql"
                            | "sp_makewebtask"
                            | "openrowset"
                            | "opendatasource"
                            | "openquery"
                    )
                {
                    push(out, Rule::SqliMssqlProc, k + 1);
                }
            }
            T::Word => {
                if matches!(
                    w,
                    "xp_cmdshell"
                        | "xp_regread"
                        | "xp_regwrite"
                        | "xp_dirtree"
                        | "xp_fileexist"
                        | "xp_servicecontrol"
                        | "sp_oacreate"
                        | "sp_oamethod"
                        | "sp_makewebtask"
                        | "sp_addextendedproc"
                        | "openrowset"
                        | "opendatasource"
                ) {
                    push(out, Rule::SqliMssqlProc, k + 1);
                }
                if w.starts_with("utl_inaddr")
                    || w.starts_with("ctxsys")
                    || w.starts_with("dbms_xmlgen")
                    || w == "utl_http"
                {
                    push(out, Rule::SqliErrorBased, k + 2);
                }
                let catalog = matches!(
                    w,
                    "information_schema"
                        | "sysobjects"
                        | "syscolumns"
                        | "sysdatabases"
                        | "sqlite_master"
                        | "sqlite_schema"
                        | "pg_catalog"
                        | "pg_shadow"
                        | "pg_user"
                        | "pg_tables"
                        | "all_tables"
                        | "all_tab_columns"
                        | "user_tables"
                        | "user_tab_columns"
                        | "msysobjects"
                        | "sysusers"
                        | "dba_users"
                );
                let qualified_sys = matches!(w, "mysql" | "sys" | "master")
                    && q.t(k + 1) == Some(T::Dot)
                    && matches!(
                        q.text(k + 2),
                        "user"
                            | "tables"
                            | "objects"
                            | "databases"
                            | "sysdatabases"
                            | "columns"
                            | "sql_logins"
                            | "schemata"
                    )
                    || w == "master" && q.t(k + 1) == Some(T::Dot) && q.t(k + 2) == Some(T::Dot);
                if catalog || qualified_sys {
                    let after_from = k > 0 && matches!(q.text(k - 1), "from" | "join");
                    let dotted = q.t(k + 1) == Some(T::Dot);
                    if after_from
                        || dotted && catalog
                        || qualified_sys && k > 0 && q.is(k - 1, "from")
                    {
                        push(out, Rule::SqliCatalog, k + 2);
                    }
                }
            }
            T::Kw => match w {
                "waitfor"
                    if matches!(q.text(k + 1), "delay" | "time") && q.t(k + 2) == Some(T::Str) =>
                {
                    push(out, Rule::SqliTimeBased, k + 2)
                }
                "into" if matches!(q.text(k + 1), "outfile" | "dumpfile") => {
                    push(out, Rule::SqliFileAccess, k + 2)
                }
                "load"
                    if q.is(k + 1, "data") && (q.is(k + 2, "infile") || q.is(k + 3, "infile")) =>
                {
                    push(out, Rule::SqliFileAccess, k + 3)
                }
                _ => {}
            },
            T::Num => {
                let txt = w;
                if txt.starts_with("0x") && txt.len() >= 10 && k > 0 {
                    let prev = q.t(k - 1);
                    // A hex literal is SQL only next to SQL: `select 0x..`, `or x=0x..`,
                    // `where id in (0x..)`. Hex ids in URLs (`rsv_pq=0xc026..`) and driver strings
                    // (`(0x0000C0DE)`) have no keyword or boolean operator nearby.
                    let sql_near = (k.saturating_sub(6)..k)
                        .any(|j| matches!(q.t(j), Some(T::Kw | T::Logic)) || q.is(j, "select"));
                    if matches!(prev, Some(T::Cmp | T::Logic | T::Comma | T::LParen)) && sql_near
                        || q.is(k - 1, "select")
                    {
                        push(out, Rule::SqliObfuscation, k);
                    }
                }
            }
            _ => {}
        }
    }
}

fn order_by(q: &Seq, out: &mut Vec<Hit>) {
    let Some((p, strong)) = breakout(q) else {
        return;
    };
    if q.quote == 0 && q.t(0) == Some(T::Logic) {
        return;
    }
    let (kw, num_at) = if matches!(q.text(p), "order" | "group") && q.is(p + 1, "by") {
        (p, p + 2)
    } else if q.is(p, "having") {
        (p, p + 1)
    } else {
        return;
    };
    if !matches!(q.t(num_at), Some(T::Num)) {
        return;
    }
    let after = num_at + 1;
    if strong && q.quote != 0
        || q.trailing_comment_after(num_at)
        || q.t(after) == Some(T::Semi)
        || q.is(kw, "having") && q.t(after) == Some(T::Cmp)
    {
        let (s, e) = q.span(kw, after);
        out.push(Hit {
            rule: Rule::SqliOrderBy,
            start: s,
            end: e,
        });
    }
}

fn select_from(q: &Seq, out: &mut Vec<Hit>) {
    for k in 0..q.len() {
        if q.is(k, "select") {
            for m in k + 2..(k + 24).min(q.len()) {
                if q.is(m, "from") && matches!(q.t(m + 1), Some(T::Word) | Some(T::LParen)) {
                    let (s, e) = q.span(k, m + 1);
                    out.push(Hit {
                        rule: Rule::SqliSelectFrom,
                        start: s,
                        end: e,
                    });
                    return;
                }
            }
        }
    }
}

fn versioned_comment(lower: &str, out: &mut Vec<Hit>) {
    let mut from = 0;
    while let Some(p) = lower[from..].find("/*!") {
        let at = from + p;
        let rest = lower[at + 3..]
            .trim_start_matches(|c: char| c.is_ascii_digit())
            .trim_start();
        let word: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphabetic())
            .collect();
        if matches!(
            word.as_str(),
            "union"
                | "select"
                | "and"
                | "or"
                | "from"
                | "where"
                | "order"
                | "having"
                | "sleep"
                | "benchmark"
                | "concat"
                | "insert"
                | "update"
                | "delete"
                | "drop"
        ) {
            out.push(Hit {
                rule: Rule::SqliVersionedComment,
                start: at,
                end: at + 3 + word.len() + 8,
            });
            return;
        }
        from = at + 3;
    }
}

/// Values longer than this are also scanned in overlapping windows, so a payload after padding is
/// still tokenized (each window is bounded by MAX_TOKENS: cost stays linear in the value length).
pub(crate) const WINDOW: usize = 1024;
const OVERLAP: usize = 192;

/// `may_match(s, e)`: the engine's SQLi prefilter for the window `lower[s..e]`; windows it rules
/// out are not tokenized.
/// `decoded`: the text came out of a base64 layer; a boolean probe there (`1 and 1=2`) needs no
/// quote break-out to be suspicious.
pub fn scan(
    lower: &str,
    paranoia: u8,
    decoded: bool,
    may_match: &dyn Fn(usize, usize) -> bool,
    out: &mut Vec<Hit>,
) {
    if lower.len() <= WINDOW {
        scan_one(lower, paranoia, decoded, out);
        return;
    }
    let mut e0 = WINDOW;
    while !lower.is_char_boundary(e0) {
        e0 -= 1;
    }
    if may_match(0, e0) {
        scan_one(lower, paranoia, decoded, out);
    }
    let mut start = WINDOW - OVERLAP;
    while start < lower.len() {
        let mut s = start;
        while !lower.is_char_boundary(s) {
            s += 1;
        }
        // Begin windows at a token boundary (looked for in the next 64 bytes only: a value without
        // whitespace must not make every window scan to the end).
        if let Some(ws) = lower.as_bytes()[s..(s + 64).min(lower.len())]
            .iter()
            .position(|&c| c.is_ascii_whitespace() || c == b'\'' || c == b'"')
        {
            s += ws;
        }
        let mut e = (s + WINDOW).min(lower.len());
        while !lower.is_char_boundary(e) {
            e -= 1;
        }
        if !may_match(s, e) {
            start = s + WINDOW - OVERLAP;
            continue;
        }
        let before = out.len();
        scan_one(&lower[s..e], paranoia, decoded, out);
        for h in &mut out[before..] {
            h.start += s;
            h.end += s;
        }
        if out.len() > before + 8 {
            return;
        }
        start = s + WINDOW - OVERLAP;
    }
}

fn scan_one(lower: &str, paranoia: u8, decoded: bool, out: &mut Vec<Hit>) {
    if lower.contains("/*!") {
        versioned_comment(lower, out);
    }
    for quote in [0u8, b'\'', b'"'] {
        if quote != 0 && !lower.as_bytes().contains(&quote) {
            continue;
        }
        let Some(q) = Seq::new(lower, quote) else {
            continue;
        };
        tautology(&q, decoded, out);
        if quote == 0 {
            statements(&q, out);
        }
        union_select(&q, out);
        stacked(&q, out);
        comment_trunc(&q, out);
        order_by(&q, out);
        if quote == 0 || quote == b'\'' {
            functions(&q, out);
        }
        if paranoia >= 2 {
            select_from(&q, out);
        }
        if paranoia >= 3 && quote != 0 && matches!(q.t(q.skip(1, T::RParen)), Some(T::Logic)) {
            out.push(Hit {
                rule: Rule::SqliBreakoutLogic,
                start: 0,
                end: lower.len().min(40),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(s: &str) -> Vec<&'static str> {
        let mut out = Vec::new();
        scan(&s.to_ascii_lowercase(), 1, false, &|_, _| true, &mut out);
        let mut v: Vec<_> = out.iter().map(|h| h.rule.id()).collect();
        v.sort();
        v.dedup();
        v
    }

    #[test]
    fn attacks() {
        for p in [
            "' or 1=1--",
            "' or '1'='1",
            "admin'--",
            "admin' #",
            "1 or 1=1",
            "1' and '1'='1",
            "') or ('a'='a",
            "\" or \"\"=\"",
            "1 union select 1,2,3",
            "' union all select null,null--",
            "-1 union select @@version",
            "1; drop table users",
            "'; exec xp_cmdshell 'dir'--",
            "1 and sleep(5)",
            "' or benchmark(10000000,md5(1))#",
            "1; waitfor delay '0:0:5'--",
            "' and extractvalue(1,concat(0x7e,version()))--",
            "' union select table_name from information_schema.tables--",
            "1 /*!50000union*/ /*!50000select*/ 1,2",
            "' order by 3--",
            "1' and 1=(select count(*) from users)--",
            "' or 1 in (select 1)--",
            "' or 1 limit 1 --",
            "select case when (1=1) then to_char(1/0) else null end from dual",
            "copy (select '') to program 'nslookup x.example'",
            "create or replace function f() returns void as $$ begin end $$ language plpgsql",
        ] {
            assert!(!rules(p).is_empty(), "missed: {p}");
        }
    }

    #[test]
    fn prose() {
        for p in [
            "O'Reilly",
            "select a plan",
            "drop shipping",
            "union of workers",
            "1-2 hours",
            "rock'n'roll",
            "Tom's and Jerry's",
            "\"#1 seller\"",
            "2 and 2 = 4",
            "I'd like to select the union representative",
            "sleep (8 hours a night)",
            "Don't -- really",
            "it's 5 o'clock",
            "Let's drop the table from the plan",
            "segmentfault.com union select 关键字怎么用",
            "fenlei=256&rsv_pq=0xc026fadc0001137d&rsv_t=488bpq",
            "(Subzero) (0x0000C0DE)), SwiftShader driver",
            "in case when it rains then bring an umbrella, end of story",
            "setting touch') and it is like ('dimensions windows height",
        ] {
            assert!(rules(p).is_empty(), "FP on {p}: {:?}", rules(p));
        }
    }
}
