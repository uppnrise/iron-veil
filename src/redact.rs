//! Helpers that keep real data out of logs served by the management API.

const REDACTED_SQL_MAX_CHARS: usize = 200;
const FULL_SQL_MAX_CHARS: usize = 4096;
/// Only the beginning of a statement is ever logged, so never scan more than this.
const SCAN_LIMIT_CHARS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlDialect {
    Postgres,
    MySql,
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() > max {
        let mut out: String = s.chars().take(max).collect();
        out.push_str("...");
        out
    } else {
        s.to_string()
    }
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// Skips a quoted run starting at `i` (which points at the opening quote).
/// `backslash_escapes` selects MySQL-style `\x` escapes; doubled quotes always escape.
/// Returns the index just past the closing quote (or the end if unterminated).
fn skip_quoted(chars: &[char], mut i: usize, backslash_escapes: bool) -> usize {
    let quote = chars[i];
    i += 1;
    while i < chars.len() {
        if backslash_escapes && chars[i] == '\\' {
            i += 2;
        } else if chars[i] == quote {
            if chars.get(i + 1) == Some(&quote) {
                i += 2;
            } else {
                return i + 1;
            }
        } else {
            i += 1;
        }
    }
    chars.len()
}

/// Returns a log-safe SQL string.
///
/// When `include_full` is false, string literals (single-quoted, MySQL double-quoted,
/// PostgreSQL dollar-quoted, `E''` strings) and numeric literals are replaced with `?`,
/// comments are removed, and the text is capped at 200 characters. Identifiers
/// (including `"quoted"` PostgreSQL and `` `backtick` `` MySQL ones) are kept.
/// Quoting rules follow the dialect, because the same bytes mean different things:
/// `'C:\'` is complete in PostgreSQL but unterminated in MySQL.
pub fn redact_sql(sql: &str, dialect: SqlDialect, include_full: bool) -> String {
    if include_full {
        return truncate_chars(sql, FULL_SQL_MAX_CHARS);
    }

    let pg = dialect == SqlDialect::Postgres;
    let chars: Vec<char> = sql.chars().take(SCAN_LIMIT_CHARS).collect();
    let mut out = String::new();
    let mut out_chars = 0usize;
    let mut i = 0;
    // True while the scanner is inside an identifier (letters/underscore start it).
    let mut in_ident = false;

    while i < chars.len() && out_chars <= REDACTED_SQL_MAX_CHARS {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        let was_ident = std::mem::replace(&mut in_ident, false);
        let before = |k: usize| {
            if k == 0 {
                None
            } else {
                chars.get(k - 1).copied()
            }
        };
        let emit = |s: &str, out: &mut String, n: &mut usize| {
            out.push_str(s);
            *n += s.chars().count();
        };
        match c {
            '-' if next == Some('-')
                && (pg
                    || chars
                        .get(i + 2)
                        .is_none_or(|c| c.is_whitespace() || c.is_control())) =>
            {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                emit(" ", &mut out, &mut out_chars);
            }
            '#' if !pg => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                emit(" ", &mut out, &mut out_chars);
            }
            '/' if next == Some('*') => {
                let mut depth = 1;
                i += 2;
                while i < chars.len() && depth > 0 {
                    if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                        depth -= 1;
                        i += 2;
                    } else if pg && chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                        depth += 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                emit(" ", &mut out, &mut out_chars);
            }
            '\'' => {
                // PostgreSQL: backslash escapes only inside E'...' strings.
                let escapes = !pg
                    || matches!(before(i), Some('e' | 'E'))
                        && !before(i - 1).is_some_and(is_ident_char);
                i = skip_quoted(&chars, i, escapes);
                emit("?", &mut out, &mut out_chars);
            }
            '"' if !pg => {
                // MySQL: double quotes delimit strings (default sql_mode).
                i = skip_quoted(&chars, i, true);
                emit("?", &mut out, &mut out_chars);
            }
            '"' => {
                // PostgreSQL identifier: keep, but never interpret its contents.
                let end = skip_quoted(&chars, i, false);
                let ident: String = chars[i..end].iter().collect();
                emit(&ident, &mut out, &mut out_chars);
                i = end;
            }
            '`' if !pg => {
                let end = skip_quoted(&chars, i, false);
                let ident: String = chars[i..end].iter().collect();
                emit(&ident, &mut out, &mut out_chars);
                i = end;
            }
            '$' if pg && !was_ident && next.is_some_and(|n| n.is_ascii_digit()) => {
                // Positional parameter $N: keep it and do not treat it as an identifier prefix.
                let mut j = i + 1;
                while j < chars.len() && chars[j].is_ascii_digit() {
                    j += 1;
                }
                let param: String = chars[i..j].iter().collect();
                emit(&param, &mut out, &mut out_chars);
                i = j;
            }
            '$' if pg && !was_ident => {
                // Dollar-quoted string: $tag$ ... $tag$ (tag may be empty, must not start with a digit)
                let mut j = i + 1;
                if j < chars.len() && !chars[j].is_ascii_digit() {
                    while j < chars.len() && (chars[j].is_alphanumeric() || chars[j] == '_') {
                        j += 1;
                    }
                }
                if j < chars.len() && chars[j] == '$' {
                    let tag: Vec<char> = chars[i..=j].to_vec();
                    let mut k = j + 1;
                    let mut closed = false;
                    while k + tag.len() <= chars.len() {
                        if chars[k..k + tag.len()] == tag[..] {
                            k += tag.len();
                            closed = true;
                            break;
                        }
                        k += 1;
                    }
                    i = if closed { k } else { chars.len() };
                    emit("?", &mut out, &mut out_chars);
                } else {
                    emit("$", &mut out, &mut out_chars);
                    i += 1;
                }
            }
            d if d.is_ascii_digit() && !was_ident => {
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || chars[i] == '.' || chars[i] == '_')
                {
                    i += 1;
                }
                emit("?", &mut out, &mut out_chars);
            }
            _ => {
                in_ident = c.is_alphabetic()
                    || c == '_'
                    || (was_ident && (c.is_alphanumeric() || c == '$'));
                let mut buf = [0u8; 4];
                emit(c.encode_utf8(&mut buf), &mut out, &mut out_chars);
                i += 1;
            }
        }
    }

    truncate_chars(out.trim(), REDACTED_SQL_MAX_CHARS)
}

/// Preview of an original (unmasked) value for the log details.
/// Redacted unless `include` is set; even then limited to 50 characters.
pub fn original_preview(val: &[u8], include: bool) -> String {
    if !include {
        return "[redacted]".to_string();
    }
    let text = String::from_utf8_lossy(val);
    truncate_chars(&text, 50)
}

#[cfg(test)]
mod tests {
    use super::SqlDialect::{MySql, Postgres};
    use super::*;

    fn pg(s: &str) -> String {
        redact_sql(s, Postgres, false)
    }
    fn my(s: &str) -> String {
        redact_sql(s, MySql, false)
    }

    #[test]
    fn redacts_string_and_numeric_literals() {
        let q = "SELECT * FROM u WHERE email='a@b.com' AND id=42";
        assert_eq!(pg(q), "SELECT * FROM u WHERE email=? AND id=?");
        assert_eq!(my(q), "SELECT * FROM u WHERE email=? AND id=?");
    }

    #[test]
    fn redacts_escaped_and_unterminated_strings() {
        assert_eq!(pg("SELECT 'it''s secret'"), "SELECT ?");
        assert_eq!(pg("SELECT 'abc"), "SELECT ?");
        assert_eq!(my(r"SELECT 'a\'b secret'"), "SELECT ?");
        assert_eq!(pg(r"SELECT E'a\'b secret'"), "SELECT E?");
    }

    #[test]
    fn postgres_standard_string_may_end_in_backslash() {
        assert_eq!(pg(r"SELECT 'C:\' , 'SECRET4'"), "SELECT ? , ?");
    }

    #[test]
    fn mysql_backslash_escapes_and_double_quoted_strings() {
        assert_eq!(my(r#"SELECT "se\"cret", 'x'"#), "SELECT ?, ?");
        assert_eq!(my(r"SELECT 'C:\\' , 'SECRET4'"), "SELECT ? , ?");
    }

    #[test]
    fn backtick_identifiers_do_not_flip_quote_parity() {
        assert_eq!(
            my("SELECT `a'b` FROM t WHERE x='SECRET1'"),
            "SELECT `a'b` FROM t WHERE x=?"
        );
    }

    #[test]
    fn postgres_double_quoted_identifiers_are_kept_and_not_escaped() {
        assert_eq!(
            pg(r#"SELECT "a\" FROM t WHERE x='SECRET5'"#),
            r#"SELECT "a\" FROM t WHERE x=?"#
        );
    }

    #[test]
    fn dollar_quoting_with_digits_and_unicode_tags() {
        assert_eq!(pg("SELECT $$sec ret$$ FROM t"), "SELECT ? FROM t");
        assert_eq!(pg("SELECT $tag$sec'ret$tag$"), "SELECT ?");
        assert_eq!(pg("SELECT $a1$SECRET2$a1$"), "SELECT ?");
        assert_eq!(pg("SELECT $é1$SECRET$é1$"), "SELECT ?");
        assert_eq!(pg("SELECT $1, $2"), "SELECT $1, $2");
        assert_eq!(pg("SELECT $$unterminated secret"), "SELECT ?");
    }

    #[test]
    fn nested_block_comments_in_postgres() {
        let out = pg("SELECT /* a /* b */ SECRET3 */ 1");
        assert!(!out.contains("SECRET3"), "{out}");
    }

    #[test]
    fn strips_comments_containing_data() {
        for f in [pg, my] {
            let out = f("SELECT 1 -- it's 'secret'\nFROM t /* pw='x' */");
            assert!(!out.contains("secret") && !out.contains("pw"), "{out}");
        }
        assert!(!my("SELECT 1 # secret\nFROM t").contains("secret"));
    }

    #[test]
    fn postgres_hash_operator_is_not_a_comment() {
        assert_eq!(
            pg("SELECT data #>> '{k}' FROM t WHERE n='SECRET10'"),
            "SELECT data #>> ? FROM t WHERE n=?"
        );
    }

    #[test]
    fn keeps_identifiers_with_digits_and_multibyte_text() {
        assert_eq!(pg("SELECT col1, t2.c FROM t2"), "SELECT col1, t2.c FROM t2");
        assert!(pg("SELECT ürün FROM müşteri WHERE a='é'").contains("ürün"));
    }

    #[test]
    fn caps_length_and_scan_cost() {
        let long = format!("SELECT {}", "a, ".repeat(1000));
        assert!(pg(&long).chars().count() <= REDACTED_SQL_MAX_CHARS + 3);
        let huge = "x".repeat(5_000_000);
        assert!(redact_sql(&huge, Postgres, true).chars().count() <= FULL_SQL_MAX_CHARS + 3);
        assert!(pg(&huge).chars().count() <= REDACTED_SQL_MAX_CHARS + 3);
    }

    #[test]
    fn include_full_returns_text() {
        assert_eq!(redact_sql("SELECT 'a'", Postgres, true), "SELECT 'a'");
    }

    #[test]
    fn unterminated_openers_never_leak_what_follows() {
        for opener in ["'", "$$", "$t1$", "/*", "E'", "e'\\", "1$$", "$1$$"] {
            let out = pg(&format!("SELECT {opener}SECRET"));
            assert!(!out.contains("SECRET"), "pg {opener:?} -> {out:?}");
        }
        for opener in ["'", "\"", "/*", "'\\", "# ", "-- ", "--\t"] {
            let out = my(&format!("SELECT {opener}SECRET"));
            assert!(!out.contains("SECRET"), "mysql {opener:?} -> {out:?}");
        }
    }

    #[test]
    fn mysql_double_dash_without_space_is_not_a_comment() {
        // MySQL parses `--'` as two minus signs and the start of a string.
        let out = my("SELECT 1--'\nSECRET'");
        assert!(!out.contains("SECRET"), "{out:?}");
        assert!(!my("SELECT 1 -- SECRET\nFROM t").contains("SECRET"));
    }

    #[test]
    fn postgres_dollar_quote_after_number_or_parameter() {
        for q in [
            "SELECT 1$$SECRET$$",
            "SELECT $1$$SECRET$$",
            "SELECT $1$a$SECRET$a$",
        ] {
            let out = pg(q);
            assert!(!out.contains("SECRET"), "{q:?} -> {out:?}");
        }
        assert_eq!(pg("SELECT $1, $2"), "SELECT $1, $2");
        assert_eq!(pg("SELECT col1$x FROM t"), "SELECT col1$x FROM t");
    }

    #[test]
    fn never_panics_on_odd_input() {
        for s in [
            "", "'", "\"", "$", "$$", "/*", "--", "\\", "'\\", "$a", "1", "é'", "'''", "`", "E'",
            "e'\\",
        ] {
            for d in [Postgres, MySql] {
                let _ = redact_sql(s, d, false);
            }
        }
    }

    #[test]
    fn original_preview_redacts_by_default() {
        assert_eq!(original_preview(b"john@example.com", false), "[redacted]");
    }

    #[test]
    fn original_preview_included_is_truncated() {
        assert_eq!(
            original_preview(b"john@example.com", true),
            "john@example.com"
        );
        let long = "a".repeat(80);
        assert_eq!(
            original_preview(long.as_bytes(), true),
            format!("{}...", "a".repeat(50))
        );
        assert_eq!(original_preview(&[0xff, 0xfe], true).chars().count(), 2);
    }
}
