//! Built-in detection rules shipped with the device agent.

use korpus_domain::detection::{DetectionSet, Rule, RuleSet};
use korpus_domain::shared::{FileHash, RuleId};

/// Identifier of the built-in EICAR test-file rule.
const EICAR_RULE_ID: &str = "korpus_eicar_test_file";

/// SHA-256 digest of the EICAR test file, as 64 lowercase hexadecimal
/// characters.
const EICAR_HASH_HEX: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

/// YARA source for the built-in test-file rule.
///
/// The test signature is expressed as a hexadecimal byte pattern so the
/// contiguous signature text never appears as a literal in this crate.
const EICAR_RULE_SOURCE: &str = r#"
rule korpus_eicar_test_file {
    strings:
        $e = { 58 35 4f 21 50 25 40 41 50 5b 34 5c 50 5a 58 35 34 28 50 5e 29 37 43 43 29 37 7d 24 45 49 43 41 52 2d 53 54 41 4e 44 41 52 44 2d 41 4e 54 49 56 49 52 55 53 2d 54 45 53 54 2d 46 49 4c 45 21 24 48 2b 48 2a }
    condition:
        $e
}
"#;

/// Builds the baseline rule set: one test-file signature rule plus its digest.
///
/// The rule set is compiled by [`crate::ScanEngine::new`]; the digest is
/// matched directly without reading rule source.
#[must_use]
pub fn baseline_rule_set() -> RuleSet {
    let mut digest = [0u8; 32];
    hex::decode_to_slice(EICAR_HASH_HEX, &mut digest)
        .expect("the built-in digest is valid hexadecimal");
    let rule_id = RuleId::parse(EICAR_RULE_ID).expect("the built-in rule id is valid");
    RuleSet::new(
        vec![Rule::new(rule_id, EICAR_RULE_SOURCE)],
        DetectionSet::new(vec![FileHash::from_bytes(digest)]),
    )
}
