use crate::alert::{Alert, Msg, rule_alert};
use crate::anomaly::Detector;
use crate::config::Config;
use crate::rules::RuleSet;
use crate::util;

/// Turns collector messages into alerts: rule matching, statistical anomaly
/// detection and severity filtering. Shared by `run` and `tui` so both behave
/// identically.
pub struct Engine {
    ruleset: RuleSet,
    detector: Option<Detector>,
    min_severity: u8,
    anomaly_z: f64,
}

impl Engine {
    pub fn new(cfg: &Config, ruleset: RuleSet) -> Self {
        let detector = cfg.anomaly.enabled.then(|| {
            Detector::new(
                cfg.anomaly.z,
                cfg.anomaly.min_samples,
                cfg.anomaly.bucket_secs,
            )
        });
        Self {
            ruleset,
            detector,
            min_severity: cfg.min_severity,
            anomaly_z: cfg.anomaly.z,
        }
    }

    pub fn handle(&mut self, msg: Msg, now: i64) -> Vec<Alert> {
        match msg {
            Msg::Alert(a) => vec![a],
            Msg::Line { source, tags, line } => {
                let mut out = Vec::new();
                for rule in self.ruleset.matches(&line, &tags) {
                    let sev = rule.def.severity;
                    if sev >= self.min_severity {
                        out.push(rule_alert(sev, rule.def.id, &rule.def.name, &source, &line));
                    }
                    if let Some(det) = self.detector.as_mut()
                        && let Some(spike) = det.observe(rule.def.id, now)
                    {
                        let sev = (sev + 2).min(15);
                        if sev >= self.min_severity {
                            out.push(Alert {
                                ts: util::iso8601(now),
                                kind: "anomaly",
                                severity: sev,
                                rule_id: rule.def.id,
                                name: format!("Burst of rule {} ({})", rule.def.id, rule.def.name),
                                source: source.clone(),
                                line: None,
                                detail: Some(format!(
                                    "count={} mean={:.2} stddev={:.2} z={}",
                                    spike.count, spike.mean, spike.stddev, self.anomaly_z
                                )),
                            });
                        }
                    }
                }
                out
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules;

    fn config(extra: &str) -> Config {
        let json = format!(r#"{{"sources":[{{"path":"/tmp/x.log"}}]{extra}}}"#);
        let cfg: Config = serde_json::from_str(&json).unwrap();
        cfg.validate().unwrap();
        cfg
    }

    fn engine(cfg: &Config) -> Engine {
        let mut defs = rules::default_rules().unwrap();
        defs.extend(cfg.rules.clone());
        Engine::new(cfg, RuleSet::build(defs).unwrap())
    }

    fn line(text: &str) -> Msg {
        Msg::Line {
            source: "/tmp/x.log".into(),
            tags: vec!["auth".into()],
            line: text.into(),
        }
    }

    #[test]
    fn line_produces_rule_alerts() {
        let cfg = config("");
        let mut eng = engine(&cfg);
        let alerts = eng.handle(
            line("Failed password for root from 10.0.0.5"),
            1_700_000_000,
        );
        let ids: Vec<u32> = alerts.iter().map(|a| a.rule_id).collect();
        assert_eq!(ids, vec![1001, 1006]);
        assert!(alerts.iter().all(|a| a.kind == "rule"));
        assert!(alerts.iter().all(|a| !a.ts.is_empty()));
    }

    #[test]
    fn min_severity_filters_rule_alerts() {
        let cfg = config(r#","min_severity":8"#);
        let mut eng = engine(&cfg);
        let alerts = eng.handle(
            line("Failed password for root from 10.0.0.5"),
            1_700_000_000,
        );
        let ids: Vec<u32> = alerts.iter().map(|a| a.rule_id).collect();
        assert_eq!(ids, vec![1006]);
    }

    #[test]
    fn fim_alerts_pass_through() {
        let cfg = config("");
        let mut eng = engine(&cfg);
        let a = Alert {
            ts: "t".into(),
            kind: "fim",
            severity: 9,
            rule_id: 2002,
            name: "modified".into(),
            source: "/etc/x".into(),
            line: None,
            detail: None,
        };
        assert_eq!(eng.handle(Msg::Alert(a), 0).len(), 1);
    }

    #[test]
    fn burst_produces_anomaly_alert_after_baseline() {
        let cfg = config(r#","anomaly":{"enabled":true,"z":3.0,"min_samples":5,"bucket_secs":60}"#);
        let mut eng = engine(&cfg);
        // 8 quiet minutes with a single "Invalid user" event each.
        for minute in 0..8i64 {
            let t = minute * 60 + 1;
            let a = eng.handle(line("Invalid user bob from 10.0.0.1"), t);
            assert!(
                !a.iter().any(|a| a.kind == "anomaly"),
                "no anomaly during baseline (minute {minute})"
            );
        }
        // Burst in minute 8: anomaly alert appears once.
        let mut anomaly_alerts = 0;
        for _ in 0..10 {
            let t = 8 * 60 + 1;
            let a = eng.handle(line("Invalid user bob from 10.0.0.1"), t);
            anomaly_alerts += a.iter().filter(|a| a.kind == "anomaly").count();
        }
        assert_eq!(anomaly_alerts, 1);
    }
}
