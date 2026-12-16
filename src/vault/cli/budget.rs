//! Cache budgets use binary units, including Go's short forms (e.g. 1.5G).
pub(super) fn parse(input: &str) -> Result<i64, String> {
    let input = input.trim().to_ascii_lowercase();
    if input == "none" {
        return Ok(0);
    }
    let (number, unit) = input.split_at(
        input
            .find(|c: char| c.is_ascii_alphabetic())
            .unwrap_or(input.len()),
    );
    let shift = match unit {
        "" | "b" => 0,
        "k" | "kb" | "kib" => 10,
        "m" | "mb" | "mib" => 20,
        "g" | "gb" | "gib" => 30,
        "t" | "tb" | "tib" => 40,
        _ => return Err("expected bytes, K, M, G, T or none".into()),
    };
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    if whole.is_empty()
        || !number.bytes().all(|c| c.is_ascii_digit() || c == b'.')
        || fraction.len() > 18
    {
        return Err("invalid cache budget".into());
    }
    let n = format!("{whole}{fraction}")
        .parse::<u128>()
        .map_err(|_| "invalid cache budget")?;
    let bytes = n.checked_mul(1u128 << shift).ok_or("budget too large")?
        / 10u128.pow(fraction.len() as u32);
    if bytes == 0 && n != 0 {
        return Err("minimum budget is one byte".into());
    }
    i64::try_from(bytes).map_err(|_| "budget too large".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_binary_sizes_without_rounding_overflow() {
        for (input, n) in [
            ("none", 0),
            ("0", 0),
            ("512", 512),
            ("20GiB", 20 << 30),
            ("1.5g", 3 << 29),
            ("300MB", 300 << 20),
            ("2T", 2 << 40),
            ("9223372036854775807", i64::MAX),
        ] {
            assert_eq!(parse(input), Ok(n));
        }
        for bad in [
            "",
            "-1G",
            "lots",
            "G",
            "1e30T",
            "0.1",
            "9223372036854775808",
            "1..2K",
        ] {
            assert!(parse(bad).is_err());
        }
    }
}
