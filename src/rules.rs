use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::collections::HashSet;

pub const DEFAULT_RULES_JSON: &str = include_str!("../rules/default.json");

#[derive(Debug, Clone, Deserialize)]
pub struct RuleDef {
    pub id: u32,
    pub name: String,
    /// Rust `regex` syntax. Wazuh-style PCRE lookarounds are not supported.
    pub pattern: String,
    #[serde(default = "default_severity")]
    pub severity: u8,
    #[serde(default)]
    pub tags: Vec<String>,
    /// When set, the rule only applies to sources carrying this tag.
    #[serde(default)]
    pub source_tag: Option<String>,
    #[serde(default)]
    pub ignore_case: bool,
}

fn default_severity() -> u8 {
    5
}

#[derive(Clone)]
pub struct Rule {
    pub def: RuleDef,
    re: Regex,
}

#[derive(Debug, Clone)]
pub struct RuleSet {
    rules: Vec<Rule>,
}

impl std::fmt::Debug for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rule")
            .field("id", &self.def.id)
            .field("name", &self.def.name)
            .finish()
    }
}

impl RuleSet {
    /// Compile every rule once at startup and reject duplicates/bad patterns,
    /// so a bad ruleset fails fast instead of silently never matching.
    pub fn build(defs: Vec<RuleDef>) -> Result<Self, String> {
        let mut seen = HashSet::new();
        let mut rules = Vec::with_capacity(defs.len());
        for def in defs {
            if !seen.insert(def.id) {
                return Err(format!("duplicate rule id {}", def.id));
            }
            if def.severity > 15 {
                return Err(format!(
                    "rule {}: severity {} out of range 0-15",
                    def.id, def.severity
                ));
            }
            let re = RegexBuilder::new(&def.pattern)
                .case_insensitive(def.ignore_case)
                .build()
                .map_err(|e| format!("rule {}: invalid pattern: {e}", def.id))?;
            rules.push(Rule { def, re });
        }
        Ok(Self { rules })
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// All rules matching a line, restricted to rules whose `source_tag` is
    /// present on the source.
    pub fn matches<'a>(&'a self, line: &str, source_tags: &[String]) -> Vec<&'a Rule> {
        self.rules
            .iter()
            .filter(|r| match &r.def.source_tag {
                None => true,
                Some(tag) => source_tags.iter().any(|t| t == tag),
            })
            .filter(|r| r.re.is_match(line))
            .collect()
    }
}

pub fn default_rules() -> Result<Vec<RuleDef>, String> {
    serde_json::from_str(DEFAULT_RULES_JSON)
        .map_err(|e| format!("built-in rules/default.json is invalid: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defs(json: &str) -> Vec<RuleDef> {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn builtin_rules_compile_and_match_known_attacks() {
        let set = RuleSet::build(default_rules().unwrap()).unwrap();
        assert!(set.len() >= 8);

        let auth = vec!["auth".to_string()];
        let cases = [
            ("Failed password for invalid user admin from 10.0.0.5", 1001),
            ("Failed password for root from 10.0.0.5 port 22", 1006),
            ("Invalid user oracle from 10.0.0.9", 1002),
            ("Accepted publickey for deploy from 10.0.0.7", 1003),
            (
                "pam_unix(sudo:auth): authentication failure; logname=root",
                1004,
            ),
            ("GET /wp-admin/setup.php HTTP/1.1", 1007),
            ("GET /index.php?id=1 UNION SELECT password FROM users", 1008),
            ("GET /../../etc/passwd HTTP/1.1", 1009),
            ("exec /tmp/xmrig --donate-level 1", 1010),
        ];
        for (line, id) in cases {
            let hit = set.matches(line, &auth).into_iter().any(|r| r.def.id == id);
            assert!(hit, "rule {id} did not match {line:?}");
        }
        assert!(set.matches("normal healthy log line", &auth).is_empty());
    }

    #[test]
    fn source_tag_restricts_rules() {
        let set = RuleSet::build(defs(
            r#"[{"id":1,"name":"auth only","pattern":"boom","source_tag":"auth"}]"#,
        ))
        .unwrap();
        assert!(set.matches("boom", &["web".into()]).is_empty());
        assert_eq!(set.matches("boom", &["auth".into()]).len(), 1);
    }

    #[test]
    fn duplicate_ids_and_bad_patterns_are_rejected() {
        let dup = defs(r#"[{"id":1,"name":"a","pattern":"x"},{"id":1,"name":"b","pattern":"y"}]"#);
        assert!(
            RuleSet::build(dup)
                .unwrap_err()
                .contains("duplicate rule id 1")
        );

        let bad = defs(r#"[{"id":2,"name":"a","pattern":"("}]"#);
        assert!(RuleSet::build(bad).unwrap_err().contains("invalid pattern"));

        let sev = defs(r#"[{"id":3,"name":"a","pattern":"x","severity":99}]"#);
        assert!(RuleSet::build(sev).unwrap_err().contains("out of range"));
    }
}
