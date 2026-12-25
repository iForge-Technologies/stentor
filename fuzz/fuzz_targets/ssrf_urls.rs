#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use libfuzzer_sys::fuzz_target;
use stentor::server::push_providers::http_client::{parse_push_url, validate_registration_url};
use stentor::server::webhooks::{is_forbidden_webhook_ip, parse_webhook_url, validate_webhook_url};

fn fuzz_url_str(input: &str) {
    let _ = parse_webhook_url(input);
    let _ = validate_webhook_url(input, false);
    let _ = validate_webhook_url(input, true);

    let _ = parse_push_url(input);
    let _ = validate_registration_url(input, false);
    let _ = validate_registration_url(input, true);

    // Direct IP literal classification (covers IPv4, IPv6, and IPv4-mapped IPv6).
    if let Ok(ip) = input.trim().parse::<IpAddr>() {
        let _ = is_forbidden_webhook_ip(ip);
    }

    // Simulate redirect Location header validation against both webhook and push policies.
    if let Some(loc) = input.strip_prefix("Location:").or(Some(input)) {
        let _ = validate_webhook_url(loc, false);
        let _ = validate_registration_url(loc, false);
    }
}

fuzz_target!(|data: &[u8]| {
    // 1. Valid UTF-8 input.
    if let Ok(s) = std::str::from_utf8(data) {
        fuzz_url_str(s);
    }

    // 2. Lossy UTF-8 conversion to exercise arbitrary byte sequences (percent/control/high bytes).
    let lossy = String::from_utf8_lossy(data);
    fuzz_url_str(&lossy);

    // 3. Raw IPv4 / IPv6 address classification.
    if data.len() >= 4 {
        let v4 = Ipv4Addr::new(data[0], data[1], data[2], data[3]);
        let _ = is_forbidden_webhook_ip(IpAddr::V4(v4));
    }
    if data.len() >= 16 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&data[..16]);
        let v6 = Ipv6Addr::from(octets);
        let _ = is_forbidden_webhook_ip(IpAddr::V6(v6));
    }
});
