//! Configuration file — `/etc/tfps/config.json`.
//!
//! **Every field is optional and the system works without the file.** That is not a
//! convenience: it is constraint 1 of the project. What lives here is **installation**
//! configuration (where to look, how to read the numbers) plus optional integrations —
//! never **policy** configuration, which would say what fraud is. The fourteen knobs of the
//! 2023 `defines.m4` have no equivalent.
//!
//! Precedence: **command line beats the file, which beats the built-in default.**
//!
//! ```json
//! {
//!   "ports": [5060, 5061],
//!   "intl_prefixes": ["+", "00", "011", "9011"],
//!   "peers": { "10.0.0.5": { "intl_prefixes": ["9011"], "bare_e164": false } },
//!   "signatures": ["MyLocalScanner", "=sipsak"],
//!   "injection": ["xp_cmdshell"],
//!   "ignoreip": ["10.0.0.0/8", "203.0.113.7"],
//!   "home_countries": ["BR"],
//!   "behavioural": false,
//!   "enforce_behavioural": false,
//!   "no_enforce_one_way": false,
//!   "apiban_key": "...",
//!   "learn_days": 30,
//!   "block_ttl": 3600
//! }
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

pub const DEFAULT_PATH: &str = "/etc/tfps/config.json";

/// A PBX's dial plan.
///
/// Declaring beats learning because it holds on that peer's **very first** call instead of
/// waiting for convergence — and 20.3% of destinations do not resolve to a country without
/// correct prefix stripping. Learning keeps running in parallel, and disagreement becomes
/// an alarm.
#[derive(Debug, Clone, Deserialize)]
pub struct PeerConfig {
    /// That PBX's international dialling prefixes, e.g. `["9011", "011"]`.
    #[serde(default)]
    pub intl_prefixes: Vec<String>,
    /// The PBX sends plain E.164 with no prefix. Common in wholesale.
    ///
    /// An explicit flag rather than an empty prefix, because the semantics are dangerous:
    /// with it on, `2125551234` is Morocco; with it off, it is a domestic US number.
    #[serde(default)]
    pub bare_e164: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub ports: Option<Vec<u16>>,
    /// Default prefixes, used for peers with no declared plan.
    pub intl_prefixes: Option<Vec<String>>,
    /// Per-PBX plan, keyed by source IP.
    #[serde(default)]
    pub peers: BTreeMap<String, PeerConfig>,
    /// User-agent signatures that **add** to the built-in ones.
    ///
    /// Prefix by default; `=text` matches exactly. They never replace: a file that replaced
    /// would make someone who writes three lines silently lose the 18 shipped ones.
    #[serde(default)]
    pub signatures: Vec<String>,
    /// URI injection patterns that add to the built-in ones.
    #[serde(default)]
    pub injection: Vec<String>,
    /// Scanner identity markers (domains or tool names) that **add** to the built-in list,
    /// matched in the From/To/Contact/Request-URI — e.g. a new research scanner's domain.
    #[serde(default)]
    pub scanners: Vec<String>,
    /// Sources never enforced against, e.g. `["10.0.0.0/8"]`. Named after `fail2ban`'s
    /// field of the same purpose.
    ///
    /// The host's own addresses are always exempt and need no entry here. This is for
    /// trusted carriers and management ranges. An exempt source is still evaluated,
    /// counted and reported — the entry changes **enforcement scope**, never a verdict,
    /// which is what keeps it inside `SPEC.md` §11.
    #[serde(default, alias = "ignore")]
    pub ignoreip: Vec<String>,
    /// The operator's own country/countries, ISO labels (`+1` is `NANP`). A destination
    /// resolving to one of these is national, not international, and is excluded from the
    /// behavioural layer — this is what stops an inbound call to your own E.164 DID from
    /// being judged as an international destination.
    #[serde(default)]
    pub home_countries: Vec<String>,
    /// Turn on behavioural fraud detection (dialling-prefix and destination-range novelty). **Off by
    /// default**: the product is noise reduction, and the behavioural layer is an opt-in
    /// extra most installs will not need.
    #[serde(default)]
    pub behavioural: bool,
    /// Enforce a behavioural `Block` by writing the source into XDP for `block_ttl`.
    /// **Off by default**: the behavioural verdict is report-only unless the operator opts
    /// in. It requires `behavioural: true`; learning mode still never blocks.
    #[serde(default)]
    pub enforce_behavioural: bool,
    /// Do not enforce **one-way** perimeter evidence: user-agent noise, scanner identity,
    /// Request-URI injection, duplicate singleton headers, registration scanning and the
    /// auth-volume backstop. Those verdicts are still reported, but nothing is written to
    /// the block map. Response-based evidence (a rejected credential) and the APIBAN feed
    /// keep enforcing. Off by default: the current product blocks one-way evidence.
    #[serde(default)]
    pub no_enforce_one_way: bool,
    pub apiban_key: Option<String>,
    pub learn_days: Option<u32>,
    pub block_ttl: Option<u64>,
    pub stats_every: Option<u64>,
    pub checkpoint_every: Option<u64>,
    pub iface: Option<String>,
    pub db: Option<PathBuf>,
    /// Where `tfps_ctl` keeps its record of manual bans and unbans. Absent: the
    /// database's directory.
    pub manual_log_dir: Option<PathBuf>,
    /// Re-apply unexpired manual bans from that record when the daemon starts,
    /// through the same guard a manual ban passes. Off unless set: a restart has
    /// always started from an empty block map, and an operator who relies on
    /// that must not find old bans back without asking for them.
    #[serde(default)]
    pub reapply_manual_bans: bool,
    pub xdp_obj: Option<PathBuf>,
    /// A pinned map another XDP program enforces, to write blocks into instead of
    /// loading our own program. Never assumed: unset means our own.
    pub drop_map: Option<PathBuf>,
}

/// The read result, so the configuration's origin shows up in the startup report. The
/// operator needs to know whether the file was read, absent, or broken.
pub enum Loaded {
    /// File read successfully.
    File(Box<Config>, PathBuf),
    /// Absent — normal and expected.
    Absent,
    /// Present but unreadable. **Never silent**: broken configuration ignored quietly
    /// makes the operator believe they declared something that does not apply.
    Broken(String),
}

/// Can anyone but the owner read or write this file? It may hold the APIBAN key.
pub fn is_exposed(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0)
}

pub fn load(path: &Path) -> Loaded {
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Loaded::Absent,
        Err(e) => Loaded::Broken(format!("reading {}: {e}", path.display())),
        Ok(txt) => match serde_json::from_str::<Config>(&txt) {
            Ok(c) => Loaded::File(Box::new(c), path.to_path_buf()),
            Err(e) => Loaded::Broken(format!("{}: {e}", path.display())),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<Config, String> {
        serde_json::from_str(s).map_err(|e| e.to_string())
    }

    #[test]
    fn an_empty_file_is_valid() {
        // The core promise: nothing is mandatory.
        let c = parse("{}").expect("an empty object must be accepted");
        assert!(c.ports.is_none());
        assert!(c.signatures.is_empty());
        assert!(c.peers.is_empty());
    }

    #[test]
    fn parses_the_readme_example() {
        let c = parse(
            r#"{
              "ports": [5060, 5061],
              "intl_prefixes": ["+", "00"],
              "peers": { "10.0.0.5": { "intl_prefixes": ["9011"], "bare_e164": false } },
              "signatures": ["MyLocalScanner", "=sipsak"],
              "injection": ["xp_cmdshell"],
              "ignoreip": ["10.0.0.0/8"],
              "apiban_key": "abc",
              "learn_days": 30,
              "block_ttl": 3600
            }"#,
        )
        .expect("the documented example must parse");
        assert_eq!(c.ports.as_deref(), Some(&[5060u16, 5061][..]));
        assert_eq!(c.peers["10.0.0.5"].intl_prefixes, ["9011"]);
        assert_eq!(c.signatures.len(), 2);
        assert_eq!(c.ignoreip, ["10.0.0.0/8"]);
        assert_eq!(c.apiban_key.as_deref(), Some("abc"));
    }

    #[test]
    fn a_config_from_the_previous_version_still_loads() {
        // The field was renamed `ignore` -> `ignoreip`. With `deny_unknown_fields` and no
        // alias, an existing config would fail to parse and the daemon would fall back to
        // built-in defaults — silently dropping the operator's apiban_key, ports and
        // exemptions. The alias is what stops a rename from erasing a live configuration.
        let c = parse(r#"{"ignore": ["10.0.0.0/8"], "ports": [5060]}"#)
            .expect("a config written by the previous version must still load");
        assert_eq!(c.ignoreip, ["10.0.0.0/8"]);
    }

    #[test]
    fn an_unknown_field_is_an_error_not_silence() {
        // A typo that got ignored would make the operator believe APIBAN was enabled when
        // it was not. `deny_unknown_fields` refuses and names the offending field.
        let e = parse(r#"{"apiban_kei": "x"}"#).unwrap_err();
        assert!(
            e.contains("apiban_kei"),
            "the error must name the offending field: {e}"
        );
        // And the correct field still works, obviously.
        assert_eq!(
            parse(r#"{"apiban_key": "x"}"#)
                .unwrap()
                .apiban_key
                .as_deref(),
            Some("x")
        );
    }

    #[test]
    fn broken_json_becomes_a_readable_error_not_a_panic() {
        assert!(parse("{").is_err());
        assert!(parse("").is_err());
        assert!(parse(r#"{"ports": "not a list"}"#).is_err());
    }

    #[test]
    fn an_absent_file_is_not_an_error() {
        let p = std::path::Path::new("/path/that/does/not/exist/config.json");
        assert!(matches!(load(p), Loaded::Absent));
    }

    #[test]
    fn behavioural_enforcement_is_off_by_default_and_opt_in() {
        assert!(!parse("{}").expect("empty").enforce_behavioural);
        assert!(
            parse(r#"{"enforce_behavioural": true}"#)
                .expect("parses")
                .enforce_behavioural
        );
    }

    #[test]
    fn one_way_enforcement_is_off_by_default_and_opt_in() {
        assert!(
            !parse("{}").expect("empty").no_enforce_one_way,
            "the current product still enforces one-way evidence"
        );
        assert!(
            parse(r#"{"no_enforce_one_way": true}"#)
                .expect("parses")
                .no_enforce_one_way
        );
    }

    #[test]
    fn the_manual_action_record_can_be_moved_and_is_beside_the_database_by_default() {
        let c = parse(r#"{"manual_log_dir": "/srv/tfps/manual"}"#).expect("parses");
        assert_eq!(
            c.manual_log_dir.as_deref(),
            Some(std::path::Path::new("/srv/tfps/manual"))
        );
        assert!(parse("{}").expect("empty").manual_log_dir.is_none());
    }

    #[test]
    fn re_applying_manual_bans_at_startup_is_off_unless_asked_for() {
        assert!(!parse("{}").expect("empty").reapply_manual_bans);
        assert!(
            parse(r#"{"reapply_manual_bans": true}"#)
                .expect("parses")
                .reapply_manual_bans
        );
    }
}
