//! One-time access codes shown on the host screen for attended sessions.
//!
//! 8 Crockford-base32 characters = 40 bits. Displayed as `XXXX-XXXX`.
//! Because the code is only ever used as a PAKE password, an attacker gets
//! exactly one online guess per connection attempt; hosts additionally
//! rate-limit attempts and rotate the code after use.

use zeroize::Zeroizing;

pub const CODE_LEN: usize = 8;
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Generate a fresh random code in canonical (undashed) form.
pub fn generate() -> Zeroizing<String> {
    use rand::RngExt;
    let mut rng = rand::rng();
    let mut s = Zeroizing::new(String::with_capacity(CODE_LEN));
    for _ in 0..CODE_LEN {
        s.push(ALPHABET[rng.random_range(0..32usize)] as char);
    }
    s
}

/// `ABCD1234` -> `ABCD-1234`
pub fn display(code: &str) -> String {
    if code.len() == CODE_LEN {
        format!("{}-{}", &code[..4], &code[4..])
    } else {
        code.to_string()
    }
}

/// Normalize user input: uppercase, drop separators, map look-alikes
/// (O->0, I/L->1, U->V). Returns `None` if the result is not a valid code.
pub fn normalize(input: &str) -> Option<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::with_capacity(CODE_LEN));
    for c in input.chars() {
        let c = match c.to_ascii_uppercase() {
            ' ' | '-' | '_' => continue,
            'O' => '0',
            'I' | 'L' => '1',
            'U' => 'V',
            c => c,
        };
        if !c.is_ascii() || !ALPHABET.contains(&(c as u8)) {
            return None;
        }
        out.push(c);
    }
    (out.len() == CODE_LEN).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_is_valid() {
        for _ in 0..100 {
            let c = generate();
            assert_eq!(c.len(), CODE_LEN);
            assert_eq!(
                normalize(&c).as_deref().map(|s| s.as_str()),
                Some(c.as_str())
            );
        }
    }

    #[test]
    fn normalize_lookalikes() {
        assert_eq!(normalize("abcd-o1il").unwrap().as_str(), "ABCD0111");
        assert!(normalize("ABCD-123").is_none());
        assert!(normalize("ABCD-123!").is_none());
        assert_eq!(display("ABCD0111"), "ABCD-0111");
    }
}
