//! End-to-end encrypted rich messaging payload schemas, safe markdown subset
//! parsing, SSRF URL validation for link previews, and causal conflict
//! resolution (`plan.md` §5.2, §6.5).
//!
//! All payloads defined in this module travel strictly inside
//! `SendRequest.ciphertext` / `Deliver.ciphertext`. The Stentor server never
//! inspects message bodies, reactions, edits, deletes, polls, link previews,
//! stories, broadcast lists, or account-data sync state.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default time window after message send during which the original sender may edit it (15 minutes).
pub const DEFAULT_EDIT_WINDOW_MS: u64 = 15 * 60 * 1000;

/// Maximum group member count for per-account delivered/read receipts.
/// Above this threshold individual receipts are disabled to prevent O(N²) mailbox amplification.
pub const GROUP_RECEIPT_CAP: usize = 64;

/// Default lifetime of a 24-hour status/story entry in milliseconds.
pub const STORY_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Hard upper bound on markdown parser input size in bytes.
pub const MAX_MARKDOWN_INPUT_BYTES: usize = 64 * 1024;

/// Hard upper bound on poll options per poll message.
pub const MAX_POLL_OPTIONS: usize = 16;

/// Hard upper bound on URL length accepted by [`validate_preview_url`].
pub const MAX_PREVIEW_URL_BYTES: usize = 2048;

/// Hard upper bound on reactions retained per message.
pub const MAX_REACTIONS_PER_MESSAGE: usize = 256;

// ---------------------------------------------------------------------------
// Safe markdown subset AST & parser (NO raw HTML pass-through)
// ---------------------------------------------------------------------------

/// Safe AST node produced by [`parse_safe_markdown`].
///
/// Raw HTML tags (e.g. `<script>`, `<img onerror=...>`) are never interpreted
/// as markup; they are emitted verbatim inside [`MarkdownNode::Text`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MarkdownNode {
    /// Plain escaped text content.
    Text {
        /// Literal text value.
        text: String,
    },
    /// Bold (`**text**`) span.
    Bold {
        /// Nested inline nodes.
        children: Vec<MarkdownNode>,
    },
    /// Italic (`*text*` or `_text_`) span.
    Italic {
        /// Nested inline nodes.
        children: Vec<MarkdownNode>,
    },
    /// Strikethrough (`~~text~~`) span.
    Strike {
        /// Nested inline nodes.
        children: Vec<MarkdownNode>,
    },
    /// Inline monospace code (`` `code` ``).
    InlineCode {
        /// Literal code content.
        code: String,
    },
    /// Fenced monospace code block (```` ```lang\ncode\n``` ````).
    CodeBlock {
        /// Optional language hint.
        lang: Option<String>,
        /// Literal code content.
        code: String,
    },
    /// Safe `http://` or `https://` hyperlink.
    Link {
        /// Display label.
        label: String,
        /// Validated `http`/`https` destination URL.
        url: String,
    },
    /// Account mention (`@handle`).
    Mention {
        /// Handle without the leading `@`.
        handle: String,
    },
    /// Blockquote line (`> quote`).
    Quote {
        /// Nested inline nodes.
        children: Vec<MarkdownNode>,
    },
    /// Unordered list item (`- item` or `* item`).
    BulletItem {
        /// Nested inline nodes.
        children: Vec<MarkdownNode>,
    },
    /// Ordered list item (`1. item`).
    OrderedItem {
        /// Item number parsed from source line.
        index: u32,
        /// Nested inline nodes.
        children: Vec<MarkdownNode>,
    },
    /// Explicit line break between block lines.
    LineBreak,
}

/// Parse a safe markdown subset into a [`MarkdownNode`] AST.
///
/// Supports bold, italic, strikethrough, inline code, fenced code blocks,
/// unordered/ordered lists, blockquotes, `@mentions`, and `http`/`https` links.
/// Never passes through raw HTML and rejects `javascript:`, `data:`, `file:`,
/// and `vbscript:` link schemes (leaving them as literal text).
#[must_use]
pub fn parse_safe_markdown(input: &str) -> Vec<MarkdownNode> {
    let capped = truncate_utf8_bytes(input, MAX_MARKDOWN_INPUT_BYTES);
    let mut nodes = Vec::new();
    let lines: Vec<&str> = capped.split('\n').collect();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i].strip_suffix('\r').unwrap_or(lines[i]);

        // Fenced code block: ```lang
        if let Some(rest) = line.strip_prefix("```") {
            let lang_trimmed = rest.trim();
            let lang = if lang_trimmed.is_empty() {
                None
            } else {
                Some(lang_trimmed.chars().take(32).collect())
            };
            let mut code_lines = Vec::new();
            i += 1;
            while i < lines.len() {
                let inner = lines[i].strip_suffix('\r').unwrap_or(lines[i]);
                if inner.trim_end() == "```" {
                    i += 1;
                    break;
                }
                code_lines.push(inner);
                i += 1;
            }
            nodes.push(MarkdownNode::CodeBlock {
                lang,
                code: code_lines.join("\n"),
            });
            continue;
        }

        if let Some(rest) = line.strip_prefix("> ") {
            nodes.push(MarkdownNode::Quote {
                children: parse_inline(rest),
            });
        } else if line == ">" {
            nodes.push(MarkdownNode::Quote {
                children: Vec::new(),
            });
        } else if let Some(rest) = line.strip_prefix("- ").or_else(|| line.strip_prefix("* ")) {
            nodes.push(MarkdownNode::BulletItem {
                children: parse_inline(rest),
            });
        } else if let Some((index, rest)) = parse_ordered_prefix(line) {
            nodes.push(MarkdownNode::OrderedItem {
                index,
                children: parse_inline(rest),
            });
        } else {
            nodes.extend(parse_inline(line));
            if i + 1 < lines.len() {
                nodes.push(MarkdownNode::LineBreak);
            }
        }

        i += 1;
    }

    nodes
}

fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

fn parse_ordered_prefix(line: &str) -> Option<(u32, &str)> {
    let dot_pos = line.find(". ")?;
    let digits = &line[..dot_pos];
    if digits.is_empty() || digits.len() > 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let index = digits.parse::<u32>().ok()?;
    Some((index, &line[dot_pos + 2..]))
}

fn is_safe_link_scheme(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    (lower.starts_with("https://") || lower.starts_with("http://")) && trimmed.len() > 8
}

fn is_mention_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'
}

fn flush_text(out: &mut Vec<MarkdownNode>, buf: &mut String) {
    if !buf.is_empty() {
        out.push(MarkdownNode::Text {
            text: std::mem::take(buf),
        });
    }
}

fn parse_inline(input: &str) -> Vec<MarkdownNode> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let rest = &input[i..];

        // Inline code: `code`
        if rest.starts_with('`')
            && let Some(end) = rest[1..].find('`')
            && end > 0
        {
            flush_text(&mut out, &mut buf);
            out.push(MarkdownNode::InlineCode {
                code: rest[1..1 + end].to_string(),
            });
            i += end + 2;
            continue;
        }

        // Bold: **text**
        if rest.starts_with("**")
            && let Some(end) = rest[2..].find("**")
            && end > 0
        {
            flush_text(&mut out, &mut buf);
            out.push(MarkdownNode::Bold {
                children: parse_inline(&rest[2..2 + end]),
            });
            i += end + 4;
            continue;
        }

        // Strikethrough: ~~text~~
        if rest.starts_with("~~")
            && let Some(end) = rest[2..].find("~~")
            && end > 0
        {
            flush_text(&mut out, &mut buf);
            out.push(MarkdownNode::Strike {
                children: parse_inline(&rest[2..2 + end]),
            });
            i += end + 4;
            continue;
        }

        // Italic: *text* or _text_
        if let Some(delim) = rest
            .starts_with('*')
            .then_some('*')
            .or_else(|| rest.starts_with('_').then_some('_'))
        {
            let prev_is_word = i > 0
                && input[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric());
            if !prev_is_word
                && let Some(end) = rest[1..].find(delim)
                && end > 0
                && !rest[1..1 + end].starts_with(' ')
                && !rest[1..1 + end].ends_with(' ')
            {
                flush_text(&mut out, &mut buf);
                out.push(MarkdownNode::Italic {
                    children: parse_inline(&rest[1..1 + end]),
                });
                i += end + 2;
                continue;
            }
        }

        // Markdown link: [label](url)
        if rest.starts_with('[')
            && let Some(close_bracket) = rest.find("](")
            && close_bracket > 1
            && let Some(close_paren) = rest[close_bracket + 2..].find(')')
        {
            let label = &rest[1..close_bracket];
            let url = &rest[close_bracket + 2..close_bracket + 2 + close_paren];
            if is_safe_link_scheme(url) {
                flush_text(&mut out, &mut buf);
                out.push(MarkdownNode::Link {
                    label: label.to_string(),
                    url: url.trim().to_string(),
                });
                i += close_bracket + 2 + close_paren + 1;
                continue;
            }
        }

        // Bare http(s) URL
        if rest.starts_with("https://") || rest.starts_with("http://") {
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\''))
                .unwrap_or(rest.len());
            let trimmed = rest[..end].trim_end_matches(['.', ',', ';', ')', ']', '!']);
            if is_safe_link_scheme(trimmed) {
                flush_text(&mut out, &mut buf);
                out.push(MarkdownNode::Link {
                    label: trimmed.to_string(),
                    url: trimmed.to_string(),
                });
                i += trimmed.len();
                continue;
            }
        }

        // @mention (only at start or after non-alphanumeric separator)
        if let Some(after_at) = rest.strip_prefix('@') {
            let prev_is_word = i > 0
                && input[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric());
            if !prev_is_word {
                let handle_len = after_at
                    .char_indices()
                    .take_while(|(_, c)| is_mention_char(*c))
                    .map(|(idx, c)| idx + c.len_utf8())
                    .last()
                    .unwrap_or(0);
                let handle = after_at[..handle_len].trim_end_matches('.');
                if !handle.is_empty() && handle.len() <= 64 {
                    flush_text(&mut out, &mut buf);
                    out.push(MarkdownNode::Mention {
                        handle: handle.to_string(),
                    });
                    i += 1 + handle.len();
                    continue;
                }
            }
        }

        if let Some(ch) = rest.chars().next() {
            buf.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    flush_text(&mut out, &mut buf);
    out
}

/// Flatten a [`MarkdownNode`] AST into plain searchable text.
#[must_use]
pub fn extract_plain_text(nodes: &[MarkdownNode]) -> String {
    let mut out = String::new();
    collect_plain_text(nodes, &mut out);
    out
}

fn collect_plain_text(nodes: &[MarkdownNode], out: &mut String) {
    for node in nodes {
        match node {
            MarkdownNode::Text { text } => out.push_str(text),
            MarkdownNode::Bold { children }
            | MarkdownNode::Italic { children }
            | MarkdownNode::Strike { children } => collect_plain_text(children, out),
            MarkdownNode::Quote { children }
            | MarkdownNode::BulletItem { children }
            | MarkdownNode::OrderedItem { children, .. } => {
                collect_plain_text(children, out);
                out.push('\n');
            }
            MarkdownNode::InlineCode { code } | MarkdownNode::CodeBlock { code, .. } => {
                out.push_str(code);
                out.push(' ');
            }
            MarkdownNode::Link { label, .. } => out.push_str(label),
            MarkdownNode::Mention { handle } => {
                out.push('@');
                out.push_str(handle);
            }
            MarkdownNode::LineBreak => out.push('\n'),
        }
    }
}

/// Collect unique `@mention` handles referenced inside a [`MarkdownNode`] AST.
#[must_use]
pub fn extract_mentions(nodes: &[MarkdownNode]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    collect_mentions(nodes, &mut seen);
    seen.into_iter().collect()
}

fn collect_mentions(nodes: &[MarkdownNode], seen: &mut BTreeSet<String>) {
    for node in nodes {
        match node {
            MarkdownNode::Mention { handle } => {
                seen.insert(handle.to_ascii_lowercase());
            }
            MarkdownNode::Bold { children }
            | MarkdownNode::Italic { children }
            | MarkdownNode::Strike { children }
            | MarkdownNode::Quote { children }
            | MarkdownNode::BulletItem { children }
            | MarkdownNode::OrderedItem { children, .. } => collect_mentions(children, seen),
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// SSRF validation for link previews (sender-side default + optional proxy)
// ---------------------------------------------------------------------------

/// Validation result for an outbound link-preview URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedUrl {
    /// Normalized URL string suitable for fetching or re-validation.
    pub normalized: String,
    /// Scheme (`"http"` or `"https"`).
    pub scheme: String,
    /// Lowercased host (without brackets for IPv6).
    pub host: String,
    /// Explicit or default port (`80` or `443`).
    pub port: u16,
    /// Path and optional query portion.
    pub path_and_query: String,
}

/// Rejection reason returned by [`validate_preview_url`] or [`validate_resolved_ip`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SsrfError {
    /// URL is malformed, empty, oversized, or contains control characters.
    #[error("invalid preview URL")]
    InvalidUrl,
    /// Only `http` and `https` schemes are permitted.
    #[error("disallowed URL scheme (only http/https allowed)")]
    DisallowedScheme,
    /// Embedded `user:pass@` userinfo is blocked to prevent parser confusion.
    #[error("URL userinfo is not allowed")]
    UserinfoNotAllowed,
    /// URL host is missing or empty.
    #[error("missing URL host")]
    MissingHost,
    /// Hostname resolves to a reserved/local/metadata domain or obfuscated IP literal.
    #[error("blocked host: {0}")]
    BlockedHost(String),
    /// Resolved or literal IP address falls inside a private/reserved range.
    #[error("blocked IP address: {0}")]
    BlockedIp(IpAddr),
    /// Port is malformed or outside permitted preview ports.
    #[error("disallowed or invalid port")]
    InvalidPort,
}

/// Validate a link-preview URL against SSRF rules.
///
/// Blocks non-`http`/`https` schemes, userinfo, non-standard ports (unless using
/// [`validate_preview_url_with_ports`]), localhost/internal/metadata hostnames,
/// obfuscated numeric/hex/octal IPv4 encodings, and all private/reserved IP
/// ranges (loopback, RFC 1918, link-local `169.254.0.0/16` including cloud
/// metadata `169.254.169.254`, CGNAT `100.64.0.0/10`, IPv6 ULA/link-local,
/// NAT64, and IPv4-mapped IPv6 `::ffff:...`).
///
/// Any optional server-side preview proxy MUST also pin resolved IPs against
/// DNS rebinding via [`validate_resolved_ip`] and re-run this validator on
/// every HTTP redirect hop.
pub fn validate_preview_url(raw_url: &str) -> Result<ValidatedUrl, SsrfError> {
    validate_preview_url_with_ports(raw_url, false)
}

/// Validate a link-preview URL with optional permission for non-80/443 ports.
pub fn validate_preview_url_with_ports(
    raw_url: &str,
    allow_custom_ports: bool,
) -> Result<ValidatedUrl, SsrfError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PREVIEW_URL_BYTES {
        return Err(SsrfError::InvalidUrl);
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return Err(SsrfError::InvalidUrl);
    }

    let (scheme_raw, after_scheme) = trimmed.split_once("://").ok_or(SsrfError::InvalidUrl)?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80u16,
        "https" => 443u16,
        _ => return Err(SsrfError::DisallowedScheme),
    };

    // Strip fragment before parsing authority/path.
    let without_fragment = after_scheme
        .split_once('#')
        .map_or(after_scheme, |(before, _)| before);

    let (authority, path_and_query) = if let Some(pos) = without_fragment.find(['/', '?']) {
        (&without_fragment[..pos], &without_fragment[pos..])
    } else {
        (without_fragment, "/")
    };

    if authority.is_empty() {
        return Err(SsrfError::MissingHost);
    }
    if authority.contains('@') {
        return Err(SsrfError::UserinfoNotAllowed);
    }

    let (host, port) = parse_authority(authority, default_port)?;
    if !allow_custom_ports && port != 80 && port != 443 {
        return Err(SsrfError::InvalidPort);
    }

    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err(SsrfError::MissingHost);
    }

    // Reject IPv6 zone IDs (e.g. fe80::1%eth0).
    if host_lower.contains('%') {
        return Err(SsrfError::BlockedHost(host_lower));
    }

    // Try standard IP literal parsing first.
    if let Ok(ip) = host_lower.parse::<IpAddr>() {
        validate_resolved_ip(ip)?;
    } else if let Some(ip) = parse_obfuscated_ipv4(&host_lower) {
        validate_resolved_ip(IpAddr::V4(ip))?;
        return Err(SsrfError::BlockedIp(IpAddr::V4(ip)));
    } else {
        if is_blocked_hostname(&host_lower) {
            return Err(SsrfError::BlockedHost(host_lower));
        }
        // Reject bare integer/hex single-label hostnames even if malformed.
        if looks_numeric_single_label(&host_lower) {
            return Err(SsrfError::BlockedHost(host_lower));
        }
    }

    let normalized_host = if host_lower.contains(':') {
        format!("[{host_lower}]")
    } else {
        host_lower.clone()
    };
    let normalized = if port == default_port {
        format!("{scheme}://{normalized_host}{path_and_query}")
    } else {
        format!("{scheme}://{normalized_host}:{port}{path_and_query}")
    };

    Ok(ValidatedUrl {
        normalized,
        scheme,
        host: host_lower,
        port,
        path_and_query: path_and_query.to_string(),
    })
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(&str, u16), SsrfError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']').ok_or(SsrfError::InvalidUrl)?;
        let host = &after_open[..close];
        let rest = &after_open[close + 1..];
        let port = if rest.is_empty() {
            default_port
        } else if let Some(port_str) = rest.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err(SsrfError::InvalidUrl);
        };
        Ok((host, port))
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        // Unbracketed IPv6 literal contains more than one ':'.
        if host.contains(':') {
            return Err(SsrfError::InvalidUrl);
        }
        Ok((host, parse_port(port_str)?))
    } else {
        Ok((authority, default_port))
    }
}

fn parse_port(port_str: &str) -> Result<u16, SsrfError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SsrfError::InvalidPort);
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| SsrfError::InvalidPort)?;
    if port == 0 {
        return Err(SsrfError::InvalidPort);
    }
    Ok(port)
}

fn is_blocked_hostname(host: &str) -> bool {
    matches!(
        host,
        "localhost"
            | "ip6-localhost"
            | "ip6-loopback"
            | "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
    ) || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".arpa")
}

fn looks_numeric_single_label(host: &str) -> bool {
    !host.contains('.')
        && (host.bytes().all(|b| b.is_ascii_digit())
            || host.starts_with("0x")
            || host.starts_with("0X"))
}

fn parse_obfuscated_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals = Vec::with_capacity(parts.len());
    for part in &parts {
        let v = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            u32::from_str_radix(hex, 16).ok()?
        } else if part.len() > 1 && part.starts_with('0') {
            u32::from_str_radix(part, 8).ok()?
        } else {
            part.parse::<u32>().ok()?
        };
        vals.push(v);
    }
    let addr = match vals.as_slice() {
        [a] => *a,
        [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => (*a << 24) | *b,
        [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => (*a << 24) | (*b << 16) | *c,
        [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
            (*a << 24) | (*b << 16) | (*c << 8) | *d
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(addr))
}

/// Reject any IP address inside private, loopback, link-local, CGNAT, cloud
/// metadata, multicast, reserved, or embedded-IPv4 transition prefixes.
pub fn validate_resolved_ip(ip: IpAddr) -> Result<(), SsrfError> {
    if is_blocked_ip(ip) {
        Err(SsrfError::BlockedIp(ip))
    } else {
        Ok(())
    }
}

/// Return `true` when `ip` must be blocked from outbound link-preview fetches.
#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8 (this network / unspecified)
    o[0] == 0
        // 10.0.0.0/8 (RFC 1918)
        || o[0] == 10
        // 100.64.0.0/10 (CGNAT, RFC 6598)
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // 127.0.0.0/8 (loopback)
        || o[0] == 127
        // 169.254.0.0/16 (link-local, incl. 169.254.169.254 metadata)
        || (o[0] == 169 && o[1] == 254)
        // 172.16.0.0/12 (RFC 1918)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        // 192.0.0.0/24 (IETF protocol assignments)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 192.0.2.0/24 (TEST-NET-1)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        // 192.168.0.0/16 (RFC 1918)
        || (o[0] == 192 && o[1] == 168)
        // 198.18.0.0/15 (benchmarking)
        || (o[0] == 198 && (18..=19).contains(&o[1]))
        // 198.51.100.0/24 (TEST-NET-2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        // 203.0.113.0/24 (TEST-NET-3)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + broadcast)
        || o[0] >= 224
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    // Check IPv4-mapped (::ffff:a.b.c.d) and deprecated IPv4-compatible (::a.b.c.d).
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped);
    }
    let segs = ip.segments();
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let embedded = Ipv4Addr::from((u32::from(segs[6]) << 16) | u32::from(segs[7]));
        return is_blocked_ipv4(embedded);
    }
    // NAT64 well-known prefix 64:ff9b::/96.
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let embedded = Ipv4Addr::from((u32::from(segs[6]) << 16) | u32::from(segs[7]));
        return is_blocked_ipv4(embedded);
    }
    // Unique local address fc00::/7.
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local fe80::/10.
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Deprecated site-local fec0::/10.
    if (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // Documentation 2001:db8::/32.
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return true;
    }
    // Discard-only 100::/64.
    if segs[0] == 0x0100 && segs[1..4] == [0, 0, 0] {
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// E2EE application payload schemas
// ---------------------------------------------------------------------------

/// Quoted reply reference carried inside an E2EE message payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyQuote {
    /// Target message identifier being quoted.
    pub target_msg_id: String,
    /// Original sender account ID of the quoted message.
    pub sender_account: String,
    /// Truncated plaintext snippet for instant preview without reloading history.
    pub snippet: String,
}

/// Sender-fetched E2EE link preview metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkPreview {
    /// Validated `http`/`https` destination URL.
    pub url: String,
    /// Optional page title.
    pub title: Option<String>,
    /// Optional short description.
    pub description: Option<String>,
    /// Optional site name.
    pub site_name: Option<String>,
    /// Optional encrypted preview thumbnail blob ID.
    pub thumbnail_blob_id: Option<String>,
}

/// Media attachment reference carried inside rich messaging payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RichMediaRef {
    /// Opaque server-assigned blob identifier.
    pub blob_id: String,
    /// Category (`image`, `video`, `audio`, `voice_note`, `document`).
    pub kind: String,
    /// Client-side MIME type.
    pub mime_type: String,
    /// Client-side filename.
    pub file_name: String,
    /// Plaintext byte length.
    pub size_bytes: u64,
    /// Optional width in pixels.
    pub width: Option<u32>,
    /// Optional height in pixels.
    pub height: Option<u32>,
    /// Optional duration in milliseconds.
    pub duration_ms: Option<u64>,
    /// Optional quantized voice-note waveform samples.
    pub waveform: Option<Vec<u8>>,
    /// Optional BlurHash preview string.
    pub blurhash: Option<String>,
    /// Optional base64-encoded encrypted/inlined thumbnail.
    pub thumbnail_b64: Option<String>,
    /// Whether this media reference was forwarded by reference (reusing `blob_id`).
    pub forwarded: bool,
    /// View-once honor-system flag.
    ///
    /// Recipients may still capture screenshots or save decrypted media outside
    /// the client, and view-once content is in tension with server-side franking.
    pub view_once: bool,
}

impl RichMediaRef {
    /// Clone this media reference for forwarding by reference without re-uploading
    /// or re-encrypting the underlying ciphertext blob.
    #[must_use]
    pub fn forward_by_reference(&self) -> Self {
        let mut copy = self.clone();
        copy.forwarded = true;
        copy
    }
}

#[cfg(feature = "e2ee")]
impl From<&crate::media::MediaAttachment> for RichMediaRef {
    fn from(att: &crate::media::MediaAttachment) -> Self {
        let kind = match att.kind {
            crate::media::MediaKind::Image => "image",
            crate::media::MediaKind::Video => "video",
            crate::media::MediaKind::Audio => "audio",
            crate::media::MediaKind::VoiceNote => "voice_note",
            crate::media::MediaKind::Document => "document",
        };
        Self {
            blob_id: att.blob_id.clone(),
            kind: kind.to_string(),
            mime_type: att.mime_type.clone(),
            file_name: att.file_name.clone(),
            size_bytes: att.plaintext_len,
            width: att.width,
            height: att.height,
            duration_ms: att.duration_ms,
            waveform: att.waveform.clone(),
            blurhash: att.blurhash.clone(),
            thumbnail_b64: att.thumbnail_b64.clone(),
            forwarded: att.forwarded,
            view_once: false,
        }
    }
}

/// Option inside a [`RichPayload::PollCreate`] message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollOption {
    /// Stable option identifier unique within the poll.
    pub id: String,
    /// Display text for the option.
    pub label: String,
}

/// Tagged E2EE application payload riding inside `SendRequest.ciphertext` / `Deliver.ciphertext`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RichPayload {
    /// Text message with optional markdown, mentions, quote reply, link preview, and TTL.
    Text {
        /// Raw safe-markdown message body.
        body: String,
        /// Mentioned account handles.
        #[serde(default)]
        mentions: Vec<String>,
        /// Optional quoted reply reference.
        #[serde(default)]
        reply_to: Option<ReplyQuote>,
        /// Optional sender-fetched link preview.
        #[serde(default)]
        link_preview: Option<LinkPreview>,
        /// True when forwarded from another conversation.
        #[serde(default)]
        forwarded: bool,
        /// Optional disappearing-message TTL in milliseconds.
        /// Client-enforced honor system; see [`RichTimelineEngine::prune_expired`].
        #[serde(default)]
        disappearing_ttl_ms: Option<u64>,
    },
    /// Encrypted media attachment message.
    Media {
        /// Media attachment reference.
        attachment: RichMediaRef,
        /// Optional caption text.
        #[serde(default)]
        caption: Option<String>,
        /// Optional quoted reply reference.
        #[serde(default)]
        reply_to: Option<ReplyQuote>,
        /// True when forwarded by reference.
        #[serde(default)]
        forwarded: bool,
        /// True for view-once media (client-enforced honor system).
        #[serde(default)]
        view_once: bool,
        /// Optional disappearing-message TTL in milliseconds.
        #[serde(default)]
        disappearing_ttl_ms: Option<u64>,
    },
    /// Reaction add/remove operation targeting an earlier message.
    Reaction {
        /// Message ID being reacted to.
        target_msg_id: String,
        /// Emoji glyph string.
        emoji: String,
        /// True to remove the sender's reaction.
        #[serde(default)]
        remove: bool,
    },
    /// Time-boxed edit operation from the original sender.
    Edit {
        /// Message ID being edited.
        target_msg_id: String,
        /// Replacement safe-markdown body.
        new_body: String,
        /// Updated mention list.
        #[serde(default)]
        mentions: Vec<String>,
    },
    /// Signed tombstone deleting a message for everyone.
    DeleteForEveryone {
        /// Target message ID to tombstone permanently.
        target_msg_id: String,
        /// Base64-encoded sender/admin signature over the tombstone.
        signature_b64: String,
        /// Optional machine-readable reason.
        #[serde(default)]
        reason: Option<String>,
    },
    /// Poll creation message.
    PollCreate {
        /// Poll question text.
        question: String,
        /// Poll choices (capped at [`MAX_POLL_OPTIONS`]).
        options: Vec<PollOption>,
        /// Whether a voter may select multiple options.
        #[serde(default)]
        allows_multiple: bool,
        /// Optional closing timestamp in milliseconds.
        #[serde(default)]
        closes_at_ms: Option<u64>,
    },
    /// Poll vote (deduplicated per `sender_account`; latest sequence wins).
    PollVote {
        /// Message ID of the target poll.
        poll_msg_id: String,
        /// Selected option IDs.
        option_ids: Vec<String>,
    },
    /// Static or live geographic location share.
    Location {
        /// Latitude in decimal degrees (`-90.0..=90.0`).
        latitude: f64,
        /// Longitude in decimal degrees (`-180.0..=180.0`).
        longitude: f64,
        /// Optional human-readable label.
        #[serde(default)]
        label: Option<String>,
        /// True for live location sharing.
        #[serde(default)]
        live: bool,
        /// Optional expiry timestamp in milliseconds for live shares.
        #[serde(default)]
        expires_at_ms: Option<u64>,
        /// Optional accuracy radius in meters.
        #[serde(default)]
        accuracy_m: Option<f32>,
    },
    /// Shareable encrypted contact card.
    ContactCard {
        /// Display name of the shared contact.
        display_name: String,
        /// Optional handle/username.
        #[serde(default)]
        handle: Option<String>,
        /// Optional account UUID string.
        #[serde(default)]
        account_id: Option<String>,
        /// Optional user note.
        #[serde(default)]
        note: Option<String>,
    },
    /// Sticker payload referencing an encrypted blob.
    Sticker {
        /// Encrypted sticker blob ID.
        blob_id: String,
        /// Sticker pack identifier.
        pack_id: String,
        /// Accessible emoji fallback text.
        emoji_alt: String,
        /// True for animated stickers.
        #[serde(default)]
        animated: bool,
        /// Intrinsic width in pixels.
        width: u32,
        /// Intrinsic height in pixels.
        height: u32,
    },
    /// Animated GIF/clip payload referencing an encrypted blob.
    Gif {
        /// Encrypted GIF/clip blob ID.
        blob_id: String,
        /// Intrinsic width in pixels.
        width: u32,
        /// Intrinsic height in pixels.
        height: u32,
        /// Accessible alt description.
        alt_text: String,
        /// Loop count (`0` = infinite).
        #[serde(default)]
        loop_count: u32,
    },
    /// Ephemeral 24-hour status/story entry.
    Story {
        /// Unique story identifier.
        story_id: String,
        /// Optional text body.
        #[serde(default)]
        body: Option<String>,
        /// Optional encrypted media attachment.
        #[serde(default)]
        media: Option<RichMediaRef>,
        /// Optional theme background token name.
        #[serde(default)]
        background_token: Option<String>,
        /// Expiry timestamp in milliseconds.
        expires_at_ms: u64,
    },
    /// Broadcast wrapper identifying a client-side broadcast list fan-out.
    Broadcast {
        /// Source broadcast list identifier.
        list_id: String,
        /// Underlying message payload delivered individually to each recipient.
        inner_payload: Box<RichPayload>,
    },
    /// Self-addressed E2EE account-data synchronization delta.
    AccountDataSync {
        /// Delta patch merged using per-key LWW timestamps.
        state: AccountDataPatch,
    },
}

/// Complete decrypted rich-message envelope fed into [`RichTimelineEngine`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RichEnvelope {
    /// Unique message identifier (UUIDv7).
    pub msg_id: String,
    /// Conversation or group identifier.
    pub conversation_id: String,
    /// Sending account identifier.
    pub sender_account: String,
    /// Monotonic sender sequence number for deterministic causal ordering.
    pub sender_seq: u64,
    /// Sender-reported timestamp in milliseconds since Unix epoch.
    pub client_ts_ms: u64,
    /// Optional MLS epoch under which the envelope was decrypted.
    #[serde(default)]
    pub mls_epoch: Option<u64>,
    /// Application payload.
    pub payload: RichPayload,
}

// ---------------------------------------------------------------------------
// Media reference counting for forward-by-reference
// ---------------------------------------------------------------------------

/// Tracks how many messages reference each encrypted `blob_id`.
///
/// Forwarding by reference increments the count instead of duplicating or
/// re-uploading ciphertext; deleting a message decrements the count and signals
/// when the underlying blob has zero remaining references.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaRefCountLedger {
    counts: BTreeMap<String, u64>,
}

impl MediaRefCountLedger {
    /// Create an empty reference-count ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Increment reference count for `blob_id` and return the new count.
    pub fn increment(&mut self, blob_id: &str) -> u64 {
        let entry = self.counts.entry(blob_id.to_string()).or_insert(0);
        *entry = entry.saturating_add(1);
        *entry
    }

    /// Decrement reference count for `blob_id`.
    /// Returns `true` when the count reaches zero (safe to garbage-collect).
    pub fn decrement(&mut self, blob_id: &str) -> bool {
        let Some(entry) = self.counts.get_mut(blob_id) else {
            return true;
        };
        if *entry <= 1 {
            self.counts.remove(blob_id);
            true
        } else {
            *entry -= 1;
            false
        }
    }

    /// Return current reference count for `blob_id`.
    #[must_use]
    pub fn count(&self, blob_id: &str) -> u64 {
        self.counts.get(blob_id).copied().unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// View-once media state machine (client-enforced honor system)
// ---------------------------------------------------------------------------

/// State of a view-once media message.
///
/// **Honest limitation:** View-once is a client-enforced honor system. A
/// recipient can capture screenshots, record the screen, or save decrypted
/// bytes outside the application. In addition, ephemeral/view-once content
/// creates a fundamental tension with server-side message franking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ViewOnceState {
    /// Not yet opened by this client.
    Unopened,
    /// Opened once; subsequent opens must be refused.
    Opened {
        /// Timestamp in milliseconds when first opened.
        opened_at_ms: u64,
        /// Account that opened the item.
        opened_by: String,
    },
    /// Consumed and purged from local display/cache.
    Expired,
}

/// Errors produced by [`ViewOnceTracker`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ViewOnceError {
    /// The view-once item has already been opened once.
    #[error("view-once media already opened")]
    AlreadyOpened,
    /// The view-once item has already expired/been purged.
    #[error("view-once media expired")]
    Expired,
}

/// Local state machine preventing repeat opens of view-once media inside the client.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewOnceTracker {
    states: BTreeMap<String, ViewOnceState>,
}

impl ViewOnceTracker {
    /// Create a new tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a newly received view-once message as [`ViewOnceState::Unopened`].
    pub fn register(&mut self, msg_id: impl Into<String>) {
        self.states
            .entry(msg_id.into())
            .or_insert(ViewOnceState::Unopened);
    }

    /// Return the current state of `msg_id`.
    #[must_use]
    pub fn state(&self, msg_id: &str) -> ViewOnceState {
        self.states
            .get(msg_id)
            .cloned()
            .unwrap_or(ViewOnceState::Unopened)
    }

    /// Transition an unopened view-once item to [`ViewOnceState::Opened`].
    pub fn open(
        &mut self,
        msg_id: &str,
        opened_by: &str,
        now_ms: u64,
    ) -> Result<(), ViewOnceError> {
        match self.states.get(msg_id) {
            None | Some(ViewOnceState::Unopened) => {
                self.states.insert(
                    msg_id.to_string(),
                    ViewOnceState::Opened {
                        opened_at_ms: now_ms,
                        opened_by: opened_by.to_string(),
                    },
                );
                Ok(())
            }
            Some(ViewOnceState::Opened { .. }) => Err(ViewOnceError::AlreadyOpened),
            Some(ViewOnceState::Expired) => Err(ViewOnceError::Expired),
        }
    }

    /// Mark a view-once item as expired and purged from local UI.
    pub fn mark_expired(&mut self, msg_id: &str) {
        self.states
            .insert(msg_id.to_string(), ViewOnceState::Expired);
    }
}

// ---------------------------------------------------------------------------
// Message info & GROUP_RECEIPT_CAP = 64
// ---------------------------------------------------------------------------

/// Per-account delivery/read receipt entry displayed in message info.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptEntry {
    /// Recipient account identifier.
    pub account_id: String,
    /// Delivery timestamp in milliseconds, if delivered.
    pub delivered_at_ms: Option<u64>,
    /// Read timestamp in milliseconds, if read.
    pub read_at_ms: Option<u64>,
}

/// Message-info summary respecting [`GROUP_RECEIPT_CAP`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageInfo {
    /// Target message identifier.
    pub msg_id: String,
    /// Total member count in the conversation.
    pub member_count: usize,
    /// True when per-account receipts are enabled (`member_count <= GROUP_RECEIPT_CAP`).
    pub receipts_enabled: bool,
    /// Per-account receipts (always empty when `member_count > GROUP_RECEIPT_CAP`).
    pub receipts: Vec<ReceiptEntry>,
    /// Explanatory notice when receipts are suppressed above the cap.
    pub notice: Option<String>,
}

/// Build a [`MessageInfo`] summary enforcing [`GROUP_RECEIPT_CAP`].
#[must_use]
pub fn build_message_info(
    msg_id: impl Into<String>,
    member_count: usize,
    receipts: Vec<ReceiptEntry>,
) -> MessageInfo {
    if member_count > GROUP_RECEIPT_CAP {
        MessageInfo {
            msg_id: msg_id.into(),
            member_count,
            receipts_enabled: false,
            receipts: Vec::new(),
            notice: Some(format!(
                "Individual receipts are disabled for groups above {GROUP_RECEIPT_CAP} members to avoid O(N²) mailbox amplification."
            )),
        }
    } else {
        MessageInfo {
            msg_id: msg_id.into(),
            member_count,
            receipts_enabled: true,
            receipts,
            notice: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Encrypted account-data sync state (pins, stars, archive, mute, labels, drafts)
// ---------------------------------------------------------------------------

/// Last-write-wins value ordered by `(sender_seq, client_ts_ms)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LwwFlag<T> {
    /// Current winning value.
    pub value: T,
    /// Sender sequence number of this write.
    pub sender_seq: u64,
    /// Client timestamp in milliseconds.
    pub client_ts_ms: u64,
}

impl<T: Clone> LwwFlag<T> {
    /// Create a new LWW value.
    #[must_use]
    pub fn new(value: T, sender_seq: u64, client_ts_ms: u64) -> Self {
        Self {
            value,
            sender_seq,
            client_ts_ms,
        }
    }

    /// Merge `candidate` into `self` if its causal key `(sender_seq, client_ts_ms)` is strictly newer.
    pub fn merge(&mut self, candidate: &Self) -> bool {
        if (candidate.sender_seq, candidate.client_ts_ms) > (self.sender_seq, self.client_ts_ms) {
            *self = candidate.clone();
            true
        } else {
            false
        }
    }
}

fn merge_lww_map<T: Clone>(
    target: &mut BTreeMap<String, LwwFlag<T>>,
    patch: &BTreeMap<String, LwwFlag<T>>,
) {
    for (k, v) in patch {
        match target.get_mut(k) {
            Some(existing) => {
                existing.merge(v);
            }
            None => {
                target.insert(k.clone(), v.clone());
            }
        }
    }
}

/// Self-addressed E2EE account-data state synced across a user's linked devices.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDataState {
    /// Pinned conversation IDs.
    pub pinned_conversations: BTreeMap<String, LwwFlag<bool>>,
    /// Pinned messages keyed by `"{conversation_id}:{msg_id}"`.
    pub pinned_messages: BTreeMap<String, LwwFlag<bool>>,
    /// Starred message IDs.
    pub starred_messages: BTreeMap<String, LwwFlag<bool>>,
    /// Archived conversation IDs.
    pub archived_conversations: BTreeMap<String, LwwFlag<bool>>,
    /// Muted conversations mapped to mute-until timestamp (`None` = unmuted).
    pub muted_until_ms: BTreeMap<String, LwwFlag<Option<u64>>>,
    /// Conversation ID mapped to assigned label names.
    pub labels: BTreeMap<String, LwwFlag<Vec<String>>>,
    /// Unsent composer drafts mapped by conversation ID (`None` = cleared).
    pub drafts: BTreeMap<String, LwwFlag<Option<String>>>,
}

/// Partial delta applied to [`AccountDataState`] via LWW merge.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDataPatch {
    /// Updated pinned conversation flags.
    #[serde(default)]
    pub pinned_conversations: BTreeMap<String, LwwFlag<bool>>,
    /// Updated pinned message flags.
    #[serde(default)]
    pub pinned_messages: BTreeMap<String, LwwFlag<bool>>,
    /// Updated starred message flags.
    #[serde(default)]
    pub starred_messages: BTreeMap<String, LwwFlag<bool>>,
    /// Updated archive flags.
    #[serde(default)]
    pub archived_conversations: BTreeMap<String, LwwFlag<bool>>,
    /// Updated mute timers.
    #[serde(default)]
    pub muted_until_ms: BTreeMap<String, LwwFlag<Option<u64>>>,
    /// Updated conversation label sets.
    #[serde(default)]
    pub labels: BTreeMap<String, LwwFlag<Vec<String>>>,
    /// Updated composer drafts.
    #[serde(default)]
    pub drafts: BTreeMap<String, LwwFlag<Option<String>>>,
}

impl AccountDataState {
    /// Merge an incoming [`AccountDataPatch`] using deterministic LWW ordering.
    pub fn apply_patch(&mut self, patch: &AccountDataPatch) {
        merge_lww_map(&mut self.pinned_conversations, &patch.pinned_conversations);
        merge_lww_map(&mut self.pinned_messages, &patch.pinned_messages);
        merge_lww_map(&mut self.starred_messages, &patch.starred_messages);
        merge_lww_map(
            &mut self.archived_conversations,
            &patch.archived_conversations,
        );
        merge_lww_map(&mut self.muted_until_ms, &patch.muted_until_ms);
        merge_lww_map(&mut self.labels, &patch.labels);
        merge_lww_map(&mut self.drafts, &patch.drafts);
    }
}

// ---------------------------------------------------------------------------
// Broadcast lists & 24-hour status/stories
// ---------------------------------------------------------------------------

/// Client-side broadcast list fanning out individual E2EE messages to recipients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BroadcastList {
    /// Unique broadcast list ID.
    pub id: String,
    /// Display name (stored strictly client-side / in account-data sync).
    pub name: String,
    /// Recipient account IDs.
    pub recipient_accounts: Vec<String>,
    /// Creation timestamp in milliseconds.
    pub created_at_ms: u64,
    /// Last modification timestamp in milliseconds.
    pub updated_at_ms: u64,
}

impl BroadcastList {
    /// Expand `payload` into one [`RichEnvelope`] per unique recipient in the list.
    #[must_use]
    pub fn expand_envelopes(
        &self,
        sender_account: &str,
        base_seq: u64,
        client_ts_ms: u64,
        payload: &RichPayload,
        msg_id_for_recipient: impl Fn(usize, &str) -> String,
    ) -> Vec<RichEnvelope> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for (idx, recipient) in self.recipient_accounts.iter().enumerate() {
            if !seen.insert(recipient.as_str()) {
                continue;
            }
            out.push(RichEnvelope {
                msg_id: msg_id_for_recipient(idx, recipient),
                conversation_id: recipient.clone(),
                sender_account: sender_account.to_string(),
                sender_seq: base_seq.saturating_add(idx as u64),
                client_ts_ms,
                mls_epoch: None,
                payload: RichPayload::Broadcast {
                    list_id: self.id.clone(),
                    inner_payload: Box::new(payload.clone()),
                },
            });
        }
        out
    }
}

/// Active 24-hour status/story entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoryEntry {
    /// Unique story identifier.
    pub story_id: String,
    /// Author account identifier.
    pub author_account: String,
    /// Optional text caption.
    pub body: Option<String>,
    /// Optional encrypted media attachment.
    pub media: Option<RichMediaRef>,
    /// Optional background theme token.
    pub background_token: Option<String>,
    /// Creation timestamp in milliseconds.
    pub created_at_ms: u64,
    /// Expiry timestamp in milliseconds (typically `created_at_ms + STORY_TTL_MS`).
    pub expires_at_ms: u64,
    /// Accounts known to have viewed this story.
    pub viewed_by: BTreeSet<String>,
}

/// Client-side store for 24-hour ephemeral stories with expiry pruning.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StoryStore {
    stories: BTreeMap<String, StoryEntry>,
}

impl StoryStore {
    /// Create an empty story store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace a story if it has not already expired at `now_ms`.
    pub fn add(&mut self, entry: StoryEntry, now_ms: u64) -> bool {
        if entry.expires_at_ms <= now_ms {
            return false;
        }
        self.stories.insert(entry.story_id.clone(), entry);
        true
    }

    /// Record that `viewer_account` viewed `story_id`.
    pub fn mark_viewed(&mut self, story_id: &str, viewer_account: &str) -> bool {
        let Some(entry) = self.stories.get_mut(story_id) else {
            return false;
        };
        entry.viewed_by.insert(viewer_account.to_string())
    }

    /// Return all non-expired stories ordered by creation time descending.
    #[must_use]
    pub fn active_stories(&self, now_ms: u64) -> Vec<StoryEntry> {
        let mut active: Vec<StoryEntry> = self
            .stories
            .values()
            .filter(|s| s.expires_at_ms > now_ms)
            .cloned()
            .collect();
        active.sort_by_key(|a| std::cmp::Reverse(a.created_at_ms));
        active
    }

    /// Remove all stories expired at or before `now_ms`, returning their IDs.
    pub fn prune_expired(&mut self, now_ms: u64) -> Vec<String> {
        let expired: Vec<String> = self
            .stories
            .iter()
            .filter(|(_, s)| s.expires_at_ms <= now_ms)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &expired {
            self.stories.remove(id);
        }
        expired
    }
}

// ---------------------------------------------------------------------------
// Causal conflict resolution engine (§6.5)
// ---------------------------------------------------------------------------

/// Outcome returned by [`RichTimelineEngine::apply_envelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ApplyOutcome {
    /// New message or event was applied.
    Applied {
        /// Affected message ID.
        msg_id: String,
    },
    /// Existing message or aggregate state was updated (edit/reaction/poll vote/sync).
    Updated {
        /// Affected message ID.
        msg_id: String,
    },
    /// Message was permanently tombstoned via `delete_for_everyone`.
    Tombstoned {
        /// Tombstoned message ID.
        msg_id: String,
    },
    /// Envelope was ignored due to authorization, edit window, causal order, or tombstone precedence.
    Ignored {
        /// Short machine-readable reason.
        reason: String,
    },
}

/// Tombstone record emitted when a message is deleted for everyone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneRecord {
    /// Account that issued the tombstone (original sender or authorized group admin).
    pub deleted_by: String,
    /// Signature verifying the tombstone.
    pub signature_b64: String,
    /// Causal sequence number.
    pub sender_seq: u64,
    /// Client timestamp in milliseconds.
    pub client_ts_ms: u64,
    /// Optional reason.
    pub reason: Option<String>,
}

/// Resolved reaction count bucket returned inside [`ResolvedMessage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactionSummary {
    /// Emoji glyph.
    pub emoji: String,
    /// Active senders who currently hold this reaction.
    pub senders: Vec<String>,
}

/// Resolved poll option tally returned inside [`ResolvedMessage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollOptionTally {
    /// Option identifier.
    pub id: String,
    /// Option display label.
    pub label: String,
    /// Accounts whose winning vote selected this option.
    pub voters: Vec<String>,
}

/// Resolved message view exposed to UI and WASM consumers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedMessage {
    /// Unique message identifier.
    pub msg_id: String,
    /// Conversation identifier.
    pub conversation_id: String,
    /// Original sender account ID.
    pub sender_account: String,
    /// Original sender sequence number.
    pub sender_seq: u64,
    /// Original send timestamp in milliseconds.
    pub sent_ts_ms: u64,
    /// Optional MLS epoch.
    pub mls_epoch: Option<u64>,
    /// True if message has been permanently tombstoned.
    pub tombstoned: bool,
    /// Tombstone metadata when `tombstoned` is `true`.
    pub tombstone: Option<TombstoneRecord>,
    /// True when at least one valid edit superseded the original body.
    pub edited: bool,
    /// Timestamp of the winning edit, if edited.
    pub edited_at_ms: Option<u64>,
    /// True when forwarded from another message/conversation.
    pub forwarded: bool,
    /// Optional disappearing-message expiry timestamp in milliseconds.
    pub expires_at_ms: Option<u64>,
    /// Current winning payload (`None` when tombstoned).
    pub payload: Option<RichPayload>,
    /// Active aggregated reactions.
    pub reactions: Vec<ReactionSummary>,
    /// Poll tallies when this message is a poll.
    pub poll_tallies: Vec<PollOptionTally>,
}

#[derive(Debug, Clone)]
struct ReactionRecord {
    remove: bool,
    sender_seq: u64,
    client_ts_ms: u64,
}

#[derive(Debug, Clone)]
struct PollVoteRecord {
    option_ids: Vec<String>,
    sender_seq: u64,
    client_ts_ms: u64,
}

#[derive(Debug, Clone)]
struct StoredMessage {
    msg_id: String,
    conversation_id: String,
    sender_account: String,
    sender_seq: u64,
    sent_ts_ms: u64,
    mls_epoch: Option<u64>,
    forwarded: bool,
    expires_at_ms: Option<u64>,
    payload: RichPayload,
    edit_seq: u64,
    edit_ts_ms: Option<u64>,
}

/// Deterministic causal conflict resolution engine implementing `plan.md` §6.5.
///
/// Enforces:
/// - Reactions: LWW per `(sender_account, target_msg_id, emoji)` ordered by `(sender_seq, client_ts_ms)`.
/// - Edits: original sender only, within `edit_window_ms` (default 15 min), highest `(sender_seq, client_ts_ms)` wins.
/// - Deletes: `delete_for_me` hides locally; `delete_for_everyone` signed tombstone ALWAYS overrides edits/forwards.
/// - Polls: votes deduplicated per `sender_account`, latest `(sender_seq, client_ts_ms)` wins.
/// - Disappearing messages: client-enforced TTL expiry via [`Self::prune_expired`].
///   (Honest limitation: recipients may still capture/save content outside the app.)
#[derive(Debug, Clone)]
pub struct RichTimelineEngine {
    edit_window_ms: u64,
    group_admins: BTreeSet<String>,
    messages: BTreeMap<String, StoredMessage>,
    tombstones: BTreeMap<String, TombstoneRecord>,
    local_hidden_ids: BTreeSet<String>,
    // Key: (target_msg_id, sender_account, emoji)
    reactions: BTreeMap<(String, String, String), ReactionRecord>,
    // Key: (poll_msg_id, sender_account)
    poll_votes: BTreeMap<(String, String), PollVoteRecord>,
    /// Atomic-style local media reference counter for `forward_by_reference`.
    pub media_refs: MediaRefCountLedger,
    /// Self-addressed E2EE account-data state.
    pub account_data: AccountDataState,
    /// Active 24-hour status/stories.
    pub stories: StoryStore,
    /// Local view-once tracker.
    pub view_once: ViewOnceTracker,
}

impl Default for RichTimelineEngine {
    fn default() -> Self {
        Self::new(DEFAULT_EDIT_WINDOW_MS)
    }
}

impl RichTimelineEngine {
    /// Construct a new conflict-resolution engine with the given edit window in milliseconds.
    #[must_use]
    pub fn new(edit_window_ms: u64) -> Self {
        Self {
            edit_window_ms,
            group_admins: BTreeSet::new(),
            messages: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            local_hidden_ids: BTreeSet::new(),
            reactions: BTreeMap::new(),
            poll_votes: BTreeMap::new(),
            media_refs: MediaRefCountLedger::new(),
            account_data: AccountDataState::default(),
            stories: StoryStore::new(),
            view_once: ViewOnceTracker::new(),
        }
    }

    /// Authorize an account as a group admin permitted to issue `delete_for_everyone` tombstones.
    pub fn add_group_admin(&mut self, account_id: impl Into<String>) {
        self.group_admins.insert(account_id.into());
    }

    /// Revoke group-admin tombstone authorization for an account.
    pub fn remove_group_admin(&mut self, account_id: &str) {
        self.group_admins.remove(account_id);
    }

    /// Return `true` if `msg_id` has been permanently tombstoned.
    #[must_use]
    pub fn is_tombstoned(&self, msg_id: &str) -> bool {
        self.tombstones.contains_key(msg_id)
    }

    /// Hide a message strictly on this local client (`delete_for_me`).
    pub fn delete_for_me(&mut self, msg_id: impl Into<String>) {
        self.local_hidden_ids.insert(msg_id.into());
    }

    /// Apply a forwarded copy of `source_msg_id` if it has not been tombstoned.
    /// Reuses the underlying `blob_id` via [`MediaRefCountLedger`] when media is attached.
    pub fn apply_forward(
        &mut self,
        source_msg_id: &str,
        mut new_envelope: RichEnvelope,
    ) -> ApplyOutcome {
        if self.tombstones.contains_key(source_msg_id) {
            return ApplyOutcome::Ignored {
                reason: "source_tombstoned".into(),
            };
        }
        match &mut new_envelope.payload {
            RichPayload::Text { forwarded, .. } => *forwarded = true,
            RichPayload::Media {
                forwarded,
                attachment,
                ..
            } => {
                *forwarded = true;
                attachment.forwarded = true;
            }
            _ => {}
        }
        self.apply_envelope(new_envelope)
    }

    /// Apply a decrypted [`RichEnvelope`] and resolve conflicts deterministically.
    pub fn apply_envelope(&mut self, env: RichEnvelope) -> ApplyOutcome {
        match env.payload {
            RichPayload::Reaction {
                target_msg_id,
                emoji,
                remove,
            } => self.apply_reaction(
                target_msg_id,
                env.sender_account,
                emoji,
                remove,
                env.sender_seq,
                env.client_ts_ms,
            ),
            RichPayload::Edit {
                target_msg_id,
                new_body,
                mentions,
            } => self.apply_edit(
                target_msg_id,
                env.sender_account,
                new_body,
                mentions,
                env.sender_seq,
                env.client_ts_ms,
            ),
            RichPayload::DeleteForEveryone {
                target_msg_id,
                signature_b64,
                reason,
            } => self.apply_delete_for_everyone(
                target_msg_id,
                env.sender_account,
                signature_b64,
                reason,
                env.sender_seq,
                env.client_ts_ms,
            ),
            RichPayload::PollVote {
                poll_msg_id,
                option_ids,
            } => self.apply_poll_vote(
                poll_msg_id,
                env.sender_account,
                option_ids,
                env.sender_seq,
                env.client_ts_ms,
            ),
            RichPayload::AccountDataSync { state } => {
                self.account_data.apply_patch(&state);
                ApplyOutcome::Updated { msg_id: env.msg_id }
            }
            RichPayload::Story {
                story_id,
                body,
                media,
                background_token,
                expires_at_ms,
            } => {
                let entry = StoryEntry {
                    story_id: story_id.clone(),
                    author_account: env.sender_account,
                    body,
                    media,
                    background_token,
                    created_at_ms: env.client_ts_ms,
                    expires_at_ms,
                    viewed_by: BTreeSet::new(),
                };
                if self.stories.add(entry, env.client_ts_ms.saturating_sub(1)) {
                    ApplyOutcome::Applied { msg_id: story_id }
                } else {
                    ApplyOutcome::Ignored {
                        reason: "story_expired".into(),
                    }
                }
            }
            payload => self.apply_base_message(
                env.msg_id,
                env.conversation_id,
                env.sender_account,
                env.sender_seq,
                env.client_ts_ms,
                env.mls_epoch,
                payload,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_base_message(
        &mut self,
        msg_id: String,
        conversation_id: String,
        sender_account: String,
        sender_seq: u64,
        client_ts_ms: u64,
        mls_epoch: Option<u64>,
        payload: RichPayload,
    ) -> ApplyOutcome {
        // Tombstone ALWAYS overrides late-arriving message payloads.
        if self.tombstones.contains_key(&msg_id) {
            return ApplyOutcome::Ignored {
                reason: "already_tombstoned".into(),
            };
        }
        // Idempotent duplicate delivery check.
        if self.messages.contains_key(&msg_id) {
            return ApplyOutcome::Ignored {
                reason: "duplicate_msg_id".into(),
            };
        }

        let (forwarded, expires_at_ms) = match &payload {
            RichPayload::Text {
                forwarded,
                disappearing_ttl_ms,
                ..
            } => (
                *forwarded,
                disappearing_ttl_ms
                    .filter(|&ttl| ttl > 0)
                    .map(|ttl| client_ts_ms.saturating_add(ttl)),
            ),
            RichPayload::Media {
                forwarded,
                attachment,
                view_once,
                disappearing_ttl_ms,
                ..
            } => {
                self.media_refs.increment(&attachment.blob_id);
                if *view_once || attachment.view_once {
                    self.view_once.register(msg_id.clone());
                }
                (
                    *forwarded || attachment.forwarded,
                    disappearing_ttl_ms
                        .filter(|&ttl| ttl > 0)
                        .map(|ttl| client_ts_ms.saturating_add(ttl)),
                )
            }
            RichPayload::PollCreate { options, .. } if options.len() > MAX_POLL_OPTIONS => {
                return ApplyOutcome::Ignored {
                    reason: "too_many_poll_options".into(),
                };
            }
            _ => (false, None),
        };

        self.messages.insert(
            msg_id.clone(),
            StoredMessage {
                msg_id: msg_id.clone(),
                conversation_id,
                sender_account,
                sender_seq,
                sent_ts_ms: client_ts_ms,
                mls_epoch,
                forwarded,
                expires_at_ms,
                payload,
                edit_seq: sender_seq,
                edit_ts_ms: None,
            },
        );
        ApplyOutcome::Applied { msg_id }
    }

    fn apply_reaction(
        &mut self,
        target_msg_id: String,
        sender_account: String,
        emoji: String,
        remove: bool,
        sender_seq: u64,
        client_ts_ms: u64,
    ) -> ApplyOutcome {
        if self.tombstones.contains_key(&target_msg_id) {
            return ApplyOutcome::Ignored {
                reason: "target_tombstoned".into(),
            };
        }
        let key = (target_msg_id.clone(), sender_account, emoji);
        let incoming_order = (sender_seq, client_ts_ms);
        if let Some(existing) = self.reactions.get(&key) {
            if incoming_order <= (existing.sender_seq, existing.client_ts_ms) {
                return ApplyOutcome::Ignored {
                    reason: "stale_reaction".into(),
                };
            }
        } else {
            let current_count = self
                .reactions
                .keys()
                .filter(|(mid, _, _)| mid == &target_msg_id)
                .count();
            if current_count >= MAX_REACTIONS_PER_MESSAGE {
                return ApplyOutcome::Ignored {
                    reason: "reaction_cap_reached".into(),
                };
            }
        }
        self.reactions.insert(
            key,
            ReactionRecord {
                remove,
                sender_seq,
                client_ts_ms,
            },
        );
        ApplyOutcome::Updated {
            msg_id: target_msg_id,
        }
    }

    fn apply_edit(
        &mut self,
        target_msg_id: String,
        editor_account: String,
        new_body: String,
        mentions: Vec<String>,
        sender_seq: u64,
        edit_ts_ms: u64,
    ) -> ApplyOutcome {
        // Tombstone ALWAYS overrides subsequent edits regardless of sequence number.
        if self.tombstones.contains_key(&target_msg_id) {
            return ApplyOutcome::Ignored {
                reason: "target_tombstoned".into(),
            };
        }
        let Some(msg) = self.messages.get_mut(&target_msg_id) else {
            return ApplyOutcome::Ignored {
                reason: "target_not_found".into(),
            };
        };
        if msg.sender_account != editor_account {
            return ApplyOutcome::Ignored {
                reason: "unauthorized_editor".into(),
            };
        }
        if edit_ts_ms < msg.sent_ts_ms
            || edit_ts_ms.saturating_sub(msg.sent_ts_ms) > self.edit_window_ms
        {
            return ApplyOutcome::Ignored {
                reason: "edit_window_expired".into(),
            };
        }
        // Highest sender_seq wins on concurrent edit race (client_ts_ms breaks ties).
        let current_ts = msg.edit_ts_ms.unwrap_or(msg.sent_ts_ms);
        if (sender_seq, edit_ts_ms) <= (msg.edit_seq, current_ts) {
            return ApplyOutcome::Ignored {
                reason: "stale_edit".into(),
            };
        }

        match &mut msg.payload {
            RichPayload::Text {
                body,
                mentions: existing_mentions,
                ..
            } => {
                *body = new_body;
                *existing_mentions = mentions;
            }
            RichPayload::Media { caption, .. } => {
                *caption = Some(new_body);
            }
            _ => {
                return ApplyOutcome::Ignored {
                    reason: "payload_not_editable".into(),
                };
            }
        }
        msg.edit_seq = sender_seq;
        msg.edit_ts_ms = Some(edit_ts_ms);
        ApplyOutcome::Updated {
            msg_id: target_msg_id,
        }
    }

    fn apply_delete_for_everyone(
        &mut self,
        target_msg_id: String,
        sender_account: String,
        signature_b64: String,
        reason: Option<String>,
        sender_seq: u64,
        client_ts_ms: u64,
    ) -> ApplyOutcome {
        if signature_b64.trim().is_empty() {
            return ApplyOutcome::Ignored {
                reason: "missing_tombstone_signature".into(),
            };
        }
        let authorized = match self.messages.get(&target_msg_id) {
            Some(msg) => {
                msg.sender_account == sender_account || self.group_admins.contains(&sender_account)
            }
            // Out-of-order tombstone before original message: accept signed tombstone
            // (admins or unknown sender pending verification at crypto layer).
            None => true,
        };
        if !authorized {
            return ApplyOutcome::Ignored {
                reason: "unauthorized_delete".into(),
            };
        }

        if let Some(removed) = self.messages.get(&target_msg_id)
            && let RichPayload::Media { attachment, .. } = &removed.payload
        {
            self.media_refs.decrement(&attachment.blob_id);
        }
        // Clear reactions & votes for tombstoned message.
        self.reactions
            .retain(|(mid, _, _), _| mid != &target_msg_id);
        self.poll_votes.retain(|(pid, _), _| pid != &target_msg_id);

        self.tombstones
            .entry(target_msg_id.clone())
            .or_insert(TombstoneRecord {
                deleted_by: sender_account,
                signature_b64,
                sender_seq,
                client_ts_ms,
                reason,
            });

        ApplyOutcome::Tombstoned {
            msg_id: target_msg_id,
        }
    }

    fn apply_poll_vote(
        &mut self,
        poll_msg_id: String,
        voter_account: String,
        option_ids: Vec<String>,
        sender_seq: u64,
        client_ts_ms: u64,
    ) -> ApplyOutcome {
        if self.tombstones.contains_key(&poll_msg_id) {
            return ApplyOutcome::Ignored {
                reason: "poll_tombstoned".into(),
            };
        }
        let Some(poll_msg) = self.messages.get(&poll_msg_id) else {
            return ApplyOutcome::Ignored {
                reason: "poll_not_found".into(),
            };
        };
        let RichPayload::PollCreate {
            options,
            allows_multiple,
            closes_at_ms,
            ..
        } = &poll_msg.payload
        else {
            return ApplyOutcome::Ignored {
                reason: "target_not_poll".into(),
            };
        };
        if let Some(close_ts) = closes_at_ms
            && client_ts_ms > *close_ts
        {
            return ApplyOutcome::Ignored {
                reason: "poll_closed".into(),
            };
        }

        let valid_ids: BTreeSet<&str> = options.iter().map(|o| o.id.as_str()).collect();
        let mut deduped = BTreeSet::new();
        let mut filtered = Vec::new();
        for oid in option_ids {
            if valid_ids.contains(oid.as_str()) && deduped.insert(oid.clone()) {
                filtered.push(oid);
                if !*allows_multiple {
                    break;
                }
            }
        }

        let key = (poll_msg_id.clone(), voter_account);
        if let Some(existing) = self.poll_votes.get(&key)
            && (sender_seq, client_ts_ms) <= (existing.sender_seq, existing.client_ts_ms)
        {
            return ApplyOutcome::Ignored {
                reason: "stale_poll_vote".into(),
            };
        }

        self.poll_votes.insert(
            key,
            PollVoteRecord {
                option_ids: filtered,
                sender_seq,
                client_ts_ms,
            },
        );
        ApplyOutcome::Updated {
            msg_id: poll_msg_id,
        }
    }

    /// Prune disappearing messages expired at or before `now_ms`.
    ///
    /// Returns the removed message IDs so callers can purge them from
    /// [`crate::search::LocalSearchIndex`] and local storage.
    pub fn prune_expired(&mut self, now_ms: u64) -> Vec<String> {
        let expired: Vec<String> = self
            .messages
            .iter()
            .filter(|(_, m)| m.expires_at_ms.is_some_and(|exp| exp <= now_ms))
            .map(|(id, _)| id.clone())
            .collect();
        for id in &expired {
            if let Some(msg) = self.messages.remove(id)
                && let RichPayload::Media { attachment, .. } = &msg.payload
            {
                self.media_refs.decrement(&attachment.blob_id);
            }
            self.reactions.retain(|(mid, _, _), _| mid != id);
            self.poll_votes.retain(|(pid, _), _| pid != id);
        }
        expired
    }

    /// Build the chronologically ordered resolved timeline for `conversation_id` at `now_ms`.
    ///
    /// Excludes locally hidden (`delete_for_me`) and expired disappearing messages,
    /// while rendering `delete_for_everyone` items as tombstones.
    #[must_use]
    pub fn resolved_timeline(&self, conversation_id: &str, now_ms: u64) -> Vec<ResolvedMessage> {
        let mut out = Vec::new();
        for msg in self.messages.values() {
            if msg.conversation_id != conversation_id {
                continue;
            }
            if self.local_hidden_ids.contains(&msg.msg_id) {
                continue;
            }
            if msg.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
                continue;
            }

            if let Some(tombstone) = self.tombstones.get(&msg.msg_id) {
                out.push(ResolvedMessage {
                    msg_id: msg.msg_id.clone(),
                    conversation_id: msg.conversation_id.clone(),
                    sender_account: msg.sender_account.clone(),
                    sender_seq: msg.sender_seq,
                    sent_ts_ms: msg.sent_ts_ms,
                    mls_epoch: msg.mls_epoch,
                    tombstoned: true,
                    tombstone: Some(tombstone.clone()),
                    edited: false,
                    edited_at_ms: None,
                    forwarded: msg.forwarded,
                    expires_at_ms: msg.expires_at_ms,
                    payload: None,
                    reactions: Vec::new(),
                    poll_tallies: Vec::new(),
                });
                continue;
            }

            let reactions = self.aggregate_reactions(&msg.msg_id);
            let poll_tallies = self.aggregate_poll(&msg.msg_id, &msg.payload);

            out.push(ResolvedMessage {
                msg_id: msg.msg_id.clone(),
                conversation_id: msg.conversation_id.clone(),
                sender_account: msg.sender_account.clone(),
                sender_seq: msg.sender_seq,
                sent_ts_ms: msg.sent_ts_ms,
                mls_epoch: msg.mls_epoch,
                tombstoned: false,
                tombstone: None,
                edited: msg.edit_ts_ms.is_some(),
                edited_at_ms: msg.edit_ts_ms,
                forwarded: msg.forwarded,
                expires_at_ms: msg.expires_at_ms,
                payload: Some(msg.payload.clone()),
                reactions,
                poll_tallies,
            });
        }

        out.sort_by_key(|m| (m.sent_ts_ms, m.sender_seq));
        out
    }

    fn aggregate_reactions(&self, msg_id: &str) -> Vec<ReactionSummary> {
        let mut by_emoji: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for ((mid, sender, emoji), rec) in &self.reactions {
            if mid == msg_id && !rec.remove {
                by_emoji
                    .entry(emoji.clone())
                    .or_default()
                    .push(sender.clone());
            }
        }
        by_emoji
            .into_iter()
            .map(|(emoji, senders)| ReactionSummary { emoji, senders })
            .collect()
    }

    fn aggregate_poll(&self, msg_id: &str, payload: &RichPayload) -> Vec<PollOptionTally> {
        let RichPayload::PollCreate { options, .. } = payload else {
            return Vec::new();
        };
        let mut tallies: Vec<PollOptionTally> = options
            .iter()
            .map(|o| PollOptionTally {
                id: o.id.clone(),
                label: o.label.clone(),
                voters: Vec::new(),
            })
            .collect();
        for ((pid, voter), vote) in &self.poll_votes {
            if pid != msg_id {
                continue;
            }
            for t in &mut tallies {
                if vote.option_ids.iter().any(|oid| oid == &t.id) {
                    t.voters.push(voter.clone());
                }
            }
        }
        tallies
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn text_env(
        msg_id: &str,
        sender: &str,
        seq: u64,
        ts: u64,
        body: &str,
        ttl: Option<u64>,
    ) -> RichEnvelope {
        RichEnvelope {
            msg_id: msg_id.into(),
            conversation_id: "conv-1".into(),
            sender_account: sender.into(),
            sender_seq: seq,
            client_ts_ms: ts,
            mls_epoch: Some(14),
            payload: RichPayload::Text {
                body: body.into(),
                mentions: Vec::new(),
                reply_to: None,
                link_preview: None,
                forwarded: false,
                disappearing_ttl_ms: ttl,
            },
        }
    }

    #[test]
    fn markdown_blocks_raw_html_and_unsafe_schemes() {
        let ast = parse_safe_markdown(
            "**bold** *ital* ~~strike~~ `code` @alice [ok](https://example.com) [bad](javascript:alert(1)) <script>alert(1)</script>",
        );
        // No HTML node exists in AST; raw script tag stays literal Text.
        assert!(ast.iter().any(|n| matches!(n, MarkdownNode::Text { text } if text.contains("<script>alert(1)</script>"))));
        assert!(
            ast.iter().any(
                |n| matches!(n, MarkdownNode::Link { url, .. } if url == "https://example.com")
            )
        );
        assert!(
            !ast.iter().any(
                |n| matches!(n, MarkdownNode::Link { url, .. } if url.contains("javascript:"))
            )
        );
        assert_eq!(extract_mentions(&ast), vec!["alice".to_string()]);
    }

    #[test]
    fn markdown_parses_blocks_and_lists() {
        let ast = parse_safe_markdown("> quote\n- one\n2. two\n```rs\nfn main() {}\n```");
        assert!(matches!(ast[0], MarkdownNode::Quote { .. }));
        assert!(matches!(ast[1], MarkdownNode::BulletItem { .. }));
        assert!(matches!(ast[2], MarkdownNode::OrderedItem { index: 2, .. }));
        assert!(
            matches!(ast[3], MarkdownNode::CodeBlock { ref lang, .. } if lang.as_deref() == Some("rs"))
        );
        assert!(extract_plain_text(&ast).contains("fn main() {}"));
    }

    #[test]
    fn ssrf_matrix_blocks_internal_and_allows_public() {
        let blocked = [
            "http://127.0.0.1/",
            "https://localhost/secret",
            "http://sub.localhost/",
            "http://printer.local/",
            "http://service.internal/",
            "http://10.0.0.1/",
            "http://172.16.5.4/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.0.1/",
            "http://100.64.0.1/",
            "http://100.127.255.254/",
            "http://0.0.0.0/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://[::1]/",
            "http://[fc00::1]/",
            "http://[fd12:3456::1]/",
            "http://[fe80::1]/",
            "http://[fe80::1%eth0]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[::ffff:10.0.0.1]/",
            "http://[64:ff9b::127.0.0.1]/",
            "ftp://example.com/",
            "file:///etc/passwd",
            "https://user:pass@example.com/",
            "https://example.com:8443/",
            "http://metadata.google.internal/computeMetadata/v1/",
        ];
        for url in blocked {
            assert!(
                validate_preview_url(url).is_err(),
                "expected SSRF block for {url}"
            );
        }

        // Public IPv4/IPv6 & normal domains pass.
        assert!(validate_preview_url("https://example.com/article?id=1").is_ok());
        assert!(validate_preview_url("http://93.184.216.34/hello").is_ok());
        assert!(validate_preview_url("https://[2606:2800:220:1:248:1893:25c8:1946]/").is_ok());
        assert!(validate_resolved_ip(IpAddr::from_str("100.64.1.1").unwrap()).is_err());
        assert!(validate_resolved_ip(IpAddr::from_str("100.128.0.1").unwrap()).is_ok());
    }

    #[test]
    fn reaction_lww_handles_out_of_order_add_and_remove() {
        let mut engine = RichTimelineEngine::default();
        engine.apply_envelope(text_env("m1", "alice", 1, 1000, "hi", None));

        // Remove arrives BEFORE add, with higher seq=3 -> must win!
        engine.apply_envelope(RichEnvelope {
            msg_id: "r2".into(),
            conversation_id: "conv-1".into(),
            sender_account: "bob".into(),
            sender_seq: 3,
            client_ts_ms: 1200,
            mls_epoch: None,
            payload: RichPayload::Reaction {
                target_msg_id: "m1".into(),
                emoji: "👍".into(),
                remove: true,
            },
        });
        let outcome = engine.apply_envelope(RichEnvelope {
            msg_id: "r1".into(),
            conversation_id: "conv-1".into(),
            sender_account: "bob".into(),
            sender_seq: 2,
            client_ts_ms: 1100,
            mls_epoch: None,
            payload: RichPayload::Reaction {
                target_msg_id: "m1".into(),
                emoji: "👍".into(),
                remove: false,
            },
        });
        assert!(matches!(outcome, ApplyOutcome::Ignored { .. }));
        let timeline = engine.resolved_timeline("conv-1", 2000);
        assert!(timeline[0].reactions.is_empty());

        // Re-adding at seq=4 restores the reaction.
        engine.apply_envelope(RichEnvelope {
            msg_id: "r3".into(),
            conversation_id: "conv-1".into(),
            sender_account: "bob".into(),
            sender_seq: 4,
            client_ts_ms: 1300,
            mls_epoch: None,
            payload: RichPayload::Reaction {
                target_msg_id: "m1".into(),
                emoji: "👍".into(),
                remove: false,
            },
        });
        let timeline = engine.resolved_timeline("conv-1", 2000);
        assert_eq!(timeline[0].reactions.len(), 1);
        assert_eq!(timeline[0].reactions[0].senders, vec!["bob".to_string()]);
    }

    #[test]
    fn edit_window_sender_check_and_race_resolution() {
        let mut engine = RichTimelineEngine::new(15 * 60 * 1000);
        engine.apply_envelope(text_env("m1", "alice", 1, 10_000, "v1", None));

        // Unauthorized editor ignored.
        let unauth = engine.apply_envelope(RichEnvelope {
            msg_id: "e0".into(),
            conversation_id: "conv-1".into(),
            sender_account: "bob".into(),
            sender_seq: 99,
            client_ts_ms: 11_000,
            mls_epoch: None,
            payload: RichPayload::Edit {
                target_msg_id: "m1".into(),
                new_body: "hacked".into(),
                mentions: vec![],
            },
        });
        assert!(
            matches!(unauth, ApplyOutcome::Ignored { ref reason } if reason == "unauthorized_editor")
        );

        // Edit outside 15m window ignored.
        let late = engine.apply_envelope(RichEnvelope {
            msg_id: "e1".into(),
            conversation_id: "conv-1".into(),
            sender_account: "alice".into(),
            sender_seq: 5,
            client_ts_ms: 10_000 + 15 * 60 * 1000 + 1,
            mls_epoch: None,
            payload: RichPayload::Edit {
                target_msg_id: "m1".into(),
                new_body: "too late".into(),
                mentions: vec![],
            },
        });
        assert!(
            matches!(late, ApplyOutcome::Ignored { ref reason } if reason == "edit_window_expired")
        );

        // Concurrent edits: seq=3 arrives before seq=2 -> seq=3 wins.
        engine.apply_envelope(RichEnvelope {
            msg_id: "e3".into(),
            conversation_id: "conv-1".into(),
            sender_account: "alice".into(),
            sender_seq: 3,
            client_ts_ms: 20_000,
            mls_epoch: None,
            payload: RichPayload::Edit {
                target_msg_id: "m1".into(),
                new_body: "v3".into(),
                mentions: vec![],
            },
        });
        let stale = engine.apply_envelope(RichEnvelope {
            msg_id: "e2".into(),
            conversation_id: "conv-1".into(),
            sender_account: "alice".into(),
            sender_seq: 2,
            client_ts_ms: 25_000,
            mls_epoch: None,
            payload: RichPayload::Edit {
                target_msg_id: "m1".into(),
                new_body: "v2".into(),
                mentions: vec![],
            },
        });
        assert!(matches!(stale, ApplyOutcome::Ignored { ref reason } if reason == "stale_edit"));
        let timeline = engine.resolved_timeline("conv-1", 30_000);
        assert!(
            matches!(timeline[0].payload, Some(RichPayload::Text { ref body, .. }) if body == "v3")
        );
        assert!(timeline[0].edited);
    }

    #[test]
    fn tombstone_always_overrides_edits_and_forwards() {
        let mut engine = RichTimelineEngine::default();
        engine.add_group_admin("admin");
        engine.apply_envelope(text_env("m1", "alice", 1, 1000, "secret", None));

        // Non-admin non-sender cannot tombstone.
        let denied = engine.apply_envelope(RichEnvelope {
            msg_id: "d0".into(),
            conversation_id: "conv-1".into(),
            sender_account: "mallory".into(),
            sender_seq: 1,
            client_ts_ms: 1500,
            mls_epoch: None,
            payload: RichPayload::DeleteForEveryone {
                target_msg_id: "m1".into(),
                signature_b64: "sig".into(),
                reason: None,
            },
        });
        assert!(
            matches!(denied, ApplyOutcome::Ignored { ref reason } if reason == "unauthorized_delete")
        );

        // Admin tombstones m1.
        let del = engine.apply_envelope(RichEnvelope {
            msg_id: "d1".into(),
            conversation_id: "conv-1".into(),
            sender_account: "admin".into(),
            sender_seq: 2,
            client_ts_ms: 2000,
            mls_epoch: None,
            payload: RichPayload::DeleteForEveryone {
                target_msg_id: "m1".into(),
                signature_b64: "valid-sig".into(),
                reason: Some("moderator".into()),
            },
        });
        assert!(matches!(del, ApplyOutcome::Tombstoned { .. }));

        // Subsequent higher-seq edit MUST be ignored.
        let edit_after = engine.apply_envelope(RichEnvelope {
            msg_id: "e1".into(),
            conversation_id: "conv-1".into(),
            sender_account: "alice".into(),
            sender_seq: 999,
            client_ts_ms: 2100,
            mls_epoch: None,
            payload: RichPayload::Edit {
                target_msg_id: "m1".into(),
                new_body: "resurrect".into(),
                mentions: vec![],
            },
        });
        assert!(
            matches!(edit_after, ApplyOutcome::Ignored { ref reason } if reason == "target_tombstoned")
        );

        // Forward of tombstoned source MUST be ignored.
        let fwd_after = engine.apply_forward("m1", text_env("m2", "bob", 1, 2200, "secret", None));
        assert!(
            matches!(fwd_after, ApplyOutcome::Ignored { ref reason } if reason == "source_tombstoned")
        );

        let timeline = engine.resolved_timeline("conv-1", 3000);
        assert!(timeline[0].tombstoned);
        assert!(timeline[0].payload.is_none());
    }

    #[test]
    fn poll_votes_deduplicate_per_sender_latest_wins() {
        let mut engine = RichTimelineEngine::default();
        engine.apply_envelope(RichEnvelope {
            msg_id: "p1".into(),
            conversation_id: "conv-1".into(),
            sender_account: "alice".into(),
            sender_seq: 1,
            client_ts_ms: 1000,
            mls_epoch: None,
            payload: RichPayload::PollCreate {
                question: "Window Sat?".into(),
                options: vec![
                    PollOption {
                        id: "a".into(),
                        label: "Morning".into(),
                    },
                    PollOption {
                        id: "b".into(),
                        label: "Evening".into(),
                    },
                ],
                allows_multiple: false,
                closes_at_ms: Some(10_000),
            },
        });
        // Latest vote seq=5 arrives before stale seq=2.
        engine.apply_envelope(RichEnvelope {
            msg_id: "v2".into(),
            conversation_id: "conv-1".into(),
            sender_account: "bob".into(),
            sender_seq: 5,
            client_ts_ms: 2000,
            mls_epoch: None,
            payload: RichPayload::PollVote {
                poll_msg_id: "p1".into(),
                option_ids: vec!["b".into(), "a".into()],
            },
        });
        engine.apply_envelope(RichEnvelope {
            msg_id: "v1".into(),
            conversation_id: "conv-1".into(),
            sender_account: "bob".into(),
            sender_seq: 2,
            client_ts_ms: 1500,
            mls_epoch: None,
            payload: RichPayload::PollVote {
                poll_msg_id: "p1".into(),
                option_ids: vec!["a".into()],
            },
        });
        let tl = engine.resolved_timeline("conv-1", 3000);
        let tallies = &tl[0].poll_tallies;
        assert!(tallies[0].voters.is_empty());
        assert_eq!(tallies[1].voters, vec!["bob".to_string()]);
    }

    #[test]
    fn disappearing_messages_prune_and_view_once_single_open() {
        let mut engine = RichTimelineEngine::default();
        engine.apply_envelope(text_env("d1", "alice", 1, 1000, "ephemeral", Some(500)));
        assert_eq!(engine.resolved_timeline("conv-1", 1499).len(), 1);
        assert!(engine.resolved_timeline("conv-1", 1500).is_empty());
        assert_eq!(engine.prune_expired(1500), vec!["d1".to_string()]);

        engine.view_once.register("vo1");
        assert!(engine.view_once.open("vo1", "bob", 1000).is_ok());
        assert_eq!(
            engine.view_once.open("vo1", "bob", 1001),
            Err(ViewOnceError::AlreadyOpened)
        );
        engine.view_once.mark_expired("vo1");
        assert_eq!(
            engine.view_once.open("vo1", "bob", 1002),
            Err(ViewOnceError::Expired)
        );
    }

    #[test]
    fn receipt_cap_enforced_at_64() {
        let r = vec![ReceiptEntry {
            account_id: "bob".into(),
            delivered_at_ms: Some(100),
            read_at_ms: Some(200),
        }];
        let ok = build_message_info("m1", GROUP_RECEIPT_CAP, r.clone());
        assert!(ok.receipts_enabled);
        assert_eq!(ok.receipts.len(), 1);

        let capped = build_message_info("m1", GROUP_RECEIPT_CAP + 1, r);
        assert!(!capped.receipts_enabled);
        assert!(capped.receipts.is_empty());
        assert!(capped.notice.is_some());
    }

    #[test]
    fn account_data_lww_stories_and_media_refcount() {
        let mut state = AccountDataState::default();
        let mut p1 = AccountDataPatch::default();
        p1.pinned_conversations
            .insert("c1".into(), LwwFlag::new(true, 10, 100));
        state.apply_patch(&p1);
        let mut p_stale = AccountDataPatch::default();
        p_stale
            .pinned_conversations
            .insert("c1".into(), LwwFlag::new(false, 5, 999));
        state.apply_patch(&p_stale);
        assert!(state.pinned_conversations["c1"].value);

        let mut stories = StoryStore::new();
        stories.add(
            StoryEntry {
                story_id: "s1".into(),
                author_account: "alice".into(),
                body: Some("hi".into()),
                media: None,
                background_token: None,
                created_at_ms: 1000,
                expires_at_ms: 1000 + STORY_TTL_MS,
                viewed_by: BTreeSet::new(),
            },
            1000,
        );
        assert_eq!(stories.active_stories(1500).len(), 1);
        assert_eq!(
            stories.prune_expired(1000 + STORY_TTL_MS),
            vec!["s1".to_string()]
        );

        let mut refs = MediaRefCountLedger::new();
        assert_eq!(refs.increment("blob-1"), 1);
        assert_eq!(refs.increment("blob-1"), 2);
        assert!(!refs.decrement("blob-1"));
        assert!(refs.decrement("blob-1"));
    }
}
