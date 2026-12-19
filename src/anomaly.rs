use std::collections::HashMap;

/// The "AI" layer: an unsupervised online anomaly detector over per-rule event
/// rates. For each rule it keeps a Welford running mean/variance of events per
/// time bucket (no training file, no model, O(1) memory per rule) and alerts
/// when the current bucket exceeds mean + z*stddev.
///
/// This is a statistical baseline rather than a learned model, which is what
/// keeps the tool light; it learns each host's normal rhythm as it runs.
pub struct Detector {
    z: f64,
    min_samples: u64,
    bucket_secs: i64,
    buckets: HashMap<u32, Bucket>,
}

struct Bucket {
    bucket: i64,
    count: u64,
    samples: u64,
    mean: f64,
    m2: f64,
    spiked: bool,
}

impl Bucket {
    fn new(bucket: i64) -> Self {
        Self {
            bucket,
            count: 0,
            samples: 0,
            mean: 0.0,
            m2: 0.0,
            spiked: false,
        }
    }

    /// Welford update with the completed bucket's count.
    fn finish_bucket(&mut self) {
        self.samples += 1;
        let n = self.samples as f64;
        let delta = self.count as f64 - self.mean;
        self.mean += delta / n;
        self.m2 += delta * (self.count as f64 - self.mean);
    }
}

pub struct Spike {
    pub count: u64,
    pub mean: f64,
    pub stddev: f64,
}

impl Detector {
    pub fn new(z: f64, min_samples: u64, bucket_secs: i64) -> Self {
        Self {
            z,
            min_samples,
            bucket_secs,
            buckets: HashMap::new(),
        }
    }

    /// Record one event for `rule_id` at `now_secs`. Returns a Spike at most
    /// once per bucket, when the bucket's count is anomalous.
    pub fn observe(&mut self, rule_id: u32, now_secs: i64) -> Option<Spike> {
        let bucket = now_secs.div_euclid(self.bucket_secs);
        let entry = self
            .buckets
            .entry(rule_id)
            .or_insert_with(|| Bucket::new(bucket));

        if entry.bucket != bucket {
            entry.finish_bucket();
            entry.bucket = bucket;
            entry.count = 0;
            entry.spiked = false;
        }
        entry.count += 1;

        if entry.spiked || entry.samples < self.min_samples {
            return None;
        }
        let stddev = (entry.m2 / entry.samples as f64).sqrt();
        // Floor of 1.0 so a perfectly regular rule (zero variance) needs at
        // least a couple of events above its mean before firing.
        let threshold = entry.mean + self.z * stddev.max(1.0);
        if entry.count as f64 > threshold {
            entry.spiked = true;
            return Some(Spike {
                count: entry.count,
                mean: entry.mean,
                stddev,
            });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed_minutes(det: &mut Detector, rule: u32, minutes: &[u64]) -> Vec<Spike> {
        let mut spikes = Vec::new();
        for (minute, &count) in minutes.iter().enumerate() {
            let t = minute as i64 * 60 + 1;
            for _ in 0..count {
                if let Some(s) = det.observe(rule, t) {
                    spikes.push(s);
                }
            }
        }
        spikes
    }

    #[test]
    fn quiet_baseline_never_alerts() {
        let mut det = Detector::new(3.0, 5, 60);
        let quiet: Vec<u64> = (0..20).map(|i| 1 + i % 2).collect();
        let spikes = feed_minutes(&mut det, 1001, &quiet);
        assert!(spikes.is_empty());
    }

    #[test]
    fn burst_alerts_once_per_bucket() {
        let mut det = Detector::new(3.0, 5, 60);
        // 10 quiet minutes at 1-2 events, then a 30-event burst.
        let mut minutes: Vec<u64> = (0..10).map(|i| 1 + i % 2).collect();
        minutes.push(30);
        let spikes = feed_minutes(&mut det, 1001, &minutes);
        assert_eq!(spikes.len(), 1, "one alert per bucket, not one per event");
        let s = &spikes[0];
        // Fires the moment the bucket crosses mean + 3*std (threshold 4.5).
        assert_eq!(s.count, 5);
        assert!(s.count as f64 > s.mean);
    }

    #[test]
    fn rules_are_tracked_independently() {
        let mut det = Detector::new(3.0, 5, 60);
        // Build baseline only for rule 1.
        for minute in 0..12i64 {
            det.observe(1, minute * 60 + 1);
        }
        // Rule 2's first burst must not inherit rule 1's baseline.
        let mut spikes = 0;
        for _ in 0..50 {
            if det.observe(2, 12 * 60 + 1).is_some() {
                spikes += 1;
            }
        }
        assert_eq!(spikes, 0);
        // Rule 1 bursting in the same minute does alert.
        let mut rule1_spikes = 0;
        for _ in 0..50 {
            if det.observe(1, 12 * 60 + 2).is_some() {
                rule1_spikes += 1;
            }
        }
        assert_eq!(rule1_spikes, 1);
    }

    #[test]
    fn zero_variance_baseline_needs_real_burst() {
        let mut det = Detector::new(3.0, 5, 60);
        // Exactly 1 event per minute for 10 minutes.
        for minute in 0..10i64 {
            assert!(det.observe(7, minute * 60 + 5).is_none());
        }
        // 2 events in the next minute: mean 1, stddev 0 -> floor 1, threshold 4.
        assert!(det.observe(7, 10 * 60 + 1).is_none());
        assert!(det.observe(7, 10 * 60 + 2).is_none());
        assert!(det.observe(7, 10 * 60 + 3).is_none());
        assert!(det.observe(7, 10 * 60 + 4).is_none());
        assert!(det.observe(7, 10 * 60 + 5).is_some());
    }
}
