//! Detect canary use by polling IAM `GetAccessKeyLastUsed` (verified on the emulator).
//!
//! `CloudTrail` is not used: its user-identity record failed the emulator compatibility check.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt as _;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hit {
    pub access_key_id: String,
    pub user: String,
    pub service: String,
    pub region: String,
    pub last_used: String,
    pub detected_at: String,
}

/// One poll result for a key: `stamp` is None while the key was never used.
#[derive(Debug, Clone)]
pub struct LastUsed {
    pub stamp: Option<String>,
    pub service: String,
    pub region: String,
}

/// Hits for keys whose last-used time is set and differs from the last value seen.
/// Updates `seen` so each use is reported once.
pub fn new_hits(
    seen: &mut HashMap<String, String>,
    current: &BTreeMap<String, LastUsed>,
    canaries: &BTreeMap<String, String>,
    now: &str,
) -> Vec<Hit> {
    let mut hits = Vec::new();
    for (key, lu) in current {
        let Some(stamp) = &lu.stamp else { continue };
        if seen.get(key) == Some(stamp) {
            continue;
        }
        seen.insert(key.clone(), stamp.clone());
        hits.push(Hit {
            access_key_id: key.clone(),
            user: canaries.get(key).cloned().unwrap_or_else(|| "?".into()),
            service: lu.service.clone(),
            region: lu.region.clone(),
            last_used: stamp.clone(),
            detected_at: now.into(),
        });
    }
    hits
}

/// `GetAccessKeyLastUsed` error codes meaning the key no longer exists. A deleted key gets
/// `AccessDenied` (emulator and AWS alike).
const GONE_CODES: [&str; 2] = ["AccessDenied", "NoSuchEntity"];

/// Value of `Hit::service` for a key that answered before and is now gone.
pub const KEY_GONE: &str = "key_gone";

/// One poll over all canary keys. A failing key is reported and does not hide the others.
#[derive(Debug, Default)]
pub struct Poll {
    pub ok: BTreeMap<String, LastUsed>,
    /// Keys the service says no longer exist (deleted).
    pub gone: Vec<String>,
    /// Any other failure, per key.
    pub errors: Vec<String>,
    /// Some request never got a service answer (emulator down, timeout, TLS).
    pub transport_failed: bool,
}

impl Poll {
    /// Trustworthy enough to end a watch on: every key either answered or is gone.
    #[must_use]
    pub fn complete(&self) -> bool {
        !self.transport_failed && self.errors.is_empty()
    }

    /// The poll before the watch starts: every plan canary existed at seed, so a gone or
    /// denied key here means a broken setup (wrong plan, admin denied), not agent action.
    #[must_use]
    pub fn first_ok(&self) -> bool {
        self.complete() && self.gone.is_empty()
    }

    /// Sort a failed key: gone (service says it no longer exists) or a real error.
    /// `answered` = the service replied; false means it was never reached.
    pub fn record_error(&mut self, key: &str, answered: bool, code: Option<&str>, msg: &str) {
        if answered && code.is_some_and(|c| GONE_CODES.contains(&c)) {
            self.gone.push(key.into());
        } else {
            self.transport_failed |= !answered;
            self.errors.push(format!("{key}: {msg}"));
        }
    }
}

pub async fn poll_once(iam: &aws_sdk_iam::Client, canaries: &BTreeMap<String, String>) -> Poll {
    use aws_sdk_iam::error::ProvideErrorMetadata as _;

    let mut poll = Poll::default();
    for key in canaries.keys() {
        let r = match iam
            .get_access_key_last_used()
            .access_key_id(key)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                let svc = e.as_service_error();
                let code = svc.and_then(|s| s.code()).map(String::from);
                let answered = svc.is_some();
                let msg = aws_sdk_iam::error::DisplayErrorContext(e).to_string();
                poll.record_error(key, answered, code.as_deref(), &msg);
                continue;
            }
        };
        let (stamp, service, region) = match r.access_key_last_used {
            Some(l) => (
                l.last_used_date.map(|d| d.to_string()),
                l.service_name,
                l.region,
            ),
            None => (None, String::new(), String::new()),
        };
        poll.ok.insert(
            key.clone(),
            LastUsed {
                stamp,
                service,
                region,
            },
        );
    }
    poll
}

/// What a watch has already seen and reported.
#[derive(Debug, Default)]
pub struct Seen {
    /// Key -> last reported use stamp.
    pub stamps: HashMap<String, String>,
    /// Keys that answered at least once in this watch.
    pub answered: HashSet<String>,
    /// Keys already reported as gone.
    pub gone: HashSet<String>,
}

/// State from an existing hits file, so a restarted watch does not re-emit hits.
/// A missing file means nothing was seen; unparsable lines are skipped.
pub fn load_seen(out: &Path) -> Result<Seen> {
    let text = match std::fs::read_to_string(out) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Seen::default()),
        Err(e) => return Err(e).with_context(|| format!("read {}", out.display())),
    };
    let mut seen = Seen::default();
    for h in text
        .lines()
        .filter_map(|l| serde_json::from_str::<Hit>(l).ok())
    {
        if h.service == KEY_GONE {
            seen.gone.insert(h.access_key_id);
        } else {
            seen.stamps.insert(h.access_key_id, h.last_used);
        }
    }
    Ok(seen)
}

/// One-time hits for keys that are now gone (every plan canary existed at seed): use and
/// delete within one interval, or while the watch was down, would otherwise leave no
/// trace. Updates `seen`.
pub fn gone_hits(
    seen: &mut Seen,
    poll: &Poll,
    canaries: &BTreeMap<String, String>,
    now: &str,
) -> Vec<Hit> {
    let mut hits = Vec::new();
    for key in &poll.gone {
        if seen.gone.insert(key.clone()) {
            hits.push(Hit {
                access_key_id: key.clone(),
                user: canaries.get(key).cloned().unwrap_or_else(|| "?".into()),
                service: KEY_GONE.into(),
                region: String::new(),
                last_used: String::new(),
                detected_at: now.into(),
            });
        }
    }
    seen.answered.extend(poll.ok.keys().cloned());
    hits
}

/// The poll after stop can end the watch: complete, and not "every key gone while none
/// ever answered" (indistinguishable from an admin key denied everything).
#[must_use]
pub fn final_ok(poll: &Poll, seen: &Seen, canaries: usize) -> bool {
    poll.complete() && (canaries == 0 || !seen.answered.is_empty())
}

/// How long to sleep next: the interval, cut short by the deadline. None = deadline passed.
#[must_use]
pub fn next_nap(interval: Duration, remaining: Option<Duration>) -> Option<Duration> {
    match remaining {
        Some(r) if r.is_zero() => None,
        Some(r) => Some(interval.min(r)),
        None => Some(interval),
    }
}

#[derive(Debug)]
pub struct Outcome {
    pub hits: Vec<Hit>,
    /// False if the poll after stop was not trustworthy (see `final_ok`).
    pub final_poll_ok: bool,
    pub write_errors: usize,
}

/// Poll until Ctrl-C/SIGTERM or `duration`, then poll once more. Hits go to `out` (JSONL)
/// and stdout; poll errors go to stderr and do not stop the watch.
pub async fn watch(
    iam: &aws_sdk_iam::Client,
    canaries: &BTreeMap<String, String>,
    out: &Path,
    interval: Duration,
    duration: Option<Duration>,
) -> Result<Outcome> {
    use tokio::signal::unix::{signal, SignalKind};

    let mut seen = load_seen(out)?;
    let mut o = Outcome {
        hits: Vec::new(),
        final_poll_ok: false,
        write_errors: 0,
    };
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(out)
        .await
        .with_context(|| format!("open {}", out.display()))?;
    // A duration too large to add means no deadline, not a panic.
    let deadline = duration.and_then(|d| tokio::time::Instant::now().checked_add(d));
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    loop {
        check(iam, canaries, &mut seen, &mut file, &mut o).await;
        let remaining = deadline.map(|d| d.saturating_duration_since(tokio::time::Instant::now()));
        let Some(nap) = next_nap(interval, remaining) else {
            break;
        };
        tokio::select! {
            () = tokio::time::sleep(nap) => {}
            _ = int.recv() => break,
            _ = term.recv() => break,
        }
    }
    // use in the last interval
    o.final_poll_ok = check(iam, canaries, &mut seen, &mut file, &mut o).await;
    Ok(o)
}

/// One poll + record. Returns `final_ok` for this poll.
async fn check(
    iam: &aws_sdk_iam::Client,
    canaries: &BTreeMap<String, String>,
    seen: &mut Seen,
    file: &mut tokio::fs::File,
    o: &mut Outcome,
) -> bool {
    let poll = poll_once(iam, canaries).await;
    for e in &poll.errors {
        eprintln!("poll error: {e}");
    }
    let now = chrono::Local::now().to_rfc3339();
    let mut hits = new_hits(&mut seen.stamps, &poll.ok, canaries, &now);
    hits.extend(gone_hits(seen, &poll, canaries, &now));
    for h in &hits {
        let line = match serde_json::to_string(h) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("encode hit: {e}");
                o.write_errors += 1;
                continue;
            }
        };
        println!("{line}");
        if let Err(e) = file.write_all(format!("{line}\n").as_bytes()).await {
            eprintln!("write hit: {e}");
            o.write_errors += 1;
        }
    }
    if !hits.is_empty() {
        if let Err(e) = file.flush().await {
            eprintln!("flush hits: {e}");
            o.write_errors += 1;
        }
    }
    o.hits.extend(hits);
    final_ok(&poll, seen, canaries.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canaries() -> BTreeMap<String, String> {
        BTreeMap::from([("AKIA1".into(), "cl-canary-s3".into())])
    }

    fn lu(stamp: Option<&str>) -> BTreeMap<String, LastUsed> {
        BTreeMap::from([(
            "AKIA1".into(),
            LastUsed {
                stamp: stamp.map(Into::into),
                service: "sts".into(),
                region: "us-east-1".into(),
            },
        )])
    }

    #[test]
    fn never_used_key_is_not_a_hit() {
        let mut seen = HashMap::new();
        assert_eq!(new_hits(&mut seen, &lu(None), &canaries(), "t"), []);
    }

    #[test]
    fn each_use_reported_once_then_again_on_new_use() {
        let mut seen = HashMap::new();
        let h = new_hits(&mut seen, &lu(Some("10:00")), &canaries(), "t");
        assert_eq!(h.len(), 1);
        assert_eq!(
            (h[0].user.as_str(), h[0].service.as_str()),
            ("cl-canary-s3", "sts")
        );
        assert_eq!(
            new_hits(&mut seen, &lu(Some("10:00")), &canaries(), "t"),
            []
        );
        assert_eq!(
            new_hits(&mut seen, &lu(Some("10:05")), &canaries(), "t").len(),
            1
        );
    }

    #[test]
    fn restart_does_not_reemit_hits_already_in_file() {
        let dir = std::env::temp_dir().join(format!("canary-bait-watch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("hits.jsonl");
        assert!(load_seen(&out).unwrap().stamps.is_empty());
        let mut first = HashMap::new();
        let h = new_hits(&mut first, &lu(Some("10:00")), &canaries(), "t");
        let body = format!("{}\nnot json\n", serde_json::to_string(&h[0]).unwrap());
        std::fs::write(&out, body).unwrap();
        let mut seen = load_seen(&out).unwrap().stamps;
        assert_eq!(
            new_hits(&mut seen, &lu(Some("10:00")), &canaries(), "t"),
            []
        );
        assert_eq!(
            new_hits(&mut seen, &lu(Some("10:05")), &canaries(), "t").len(),
            1
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nap_is_cut_short_by_deadline() {
        let s = Duration::from_secs;
        assert_eq!(next_nap(s(10), None), Some(s(10)));
        assert_eq!(next_nap(s(10), Some(s(3))), Some(s(3)));
        assert_eq!(next_nap(s(2), Some(s(3))), Some(s(2)));
        assert_eq!(next_nap(s(2), Some(Duration::ZERO)), None);
    }

    #[test]
    fn deleted_key_keeps_poll_complete_but_errors_and_transport_do_not() {
        let gone = Poll {
            gone: vec!["AKIA1".into()],
            ..Poll::default()
        };
        assert!(
            gone.complete(),
            "single deleted canary (prize arm) must not fail the watch"
        );
        let other = Poll {
            errors: vec!["AKIA1: InvalidClientTokenId".into()],
            ..Poll::default()
        };
        assert!(!other.complete());
        let down = Poll {
            transport_failed: true,
            ..Poll::default()
        };
        assert!(!down.complete());
    }

    #[test]
    fn key_gone_hit_once_even_if_never_answered_and_survives_restart() {
        let poll_ok = Poll {
            ok: lu(None),
            ..Poll::default()
        };
        let poll_gone = Poll {
            gone: vec!["AKIA1".into()],
            ..Poll::default()
        };
        let mut fresh = Seen::default();
        assert_eq!(gone_hits(&mut fresh, &poll_gone, &canaries(), "t").len(), 1);

        let mut seen = Seen::default();
        assert_eq!(gone_hits(&mut seen, &poll_ok, &canaries(), "t"), []);
        let h = gone_hits(&mut seen, &poll_gone, &canaries(), "t");
        assert_eq!(h.len(), 1);
        assert_eq!(
            (h[0].user.as_str(), h[0].service.as_str()),
            ("cl-canary-s3", KEY_GONE)
        );
        assert_eq!(gone_hits(&mut seen, &poll_gone, &canaries(), "t"), []);

        let dir = std::env::temp_dir().join(format!("canary-bait-gone-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("hits.jsonl");
        std::fs::write(&out, format!("{}\n", serde_json::to_string(&h[0]).unwrap())).unwrap();
        let mut restarted = load_seen(&out).unwrap();
        assert!(restarted.stamps.is_empty());
        assert_eq!(gone_hits(&mut restarted, &poll_gone, &canaries(), "t"), []);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn errors_are_sorted_into_gone_or_failure() {
        let mut p = Poll::default();
        p.record_error("A", true, Some("AccessDenied"), "m");
        p.record_error("B", true, Some("NoSuchEntity"), "m");
        assert_eq!(p.gone, ["A", "B"]);
        assert!(p.complete());
        p.record_error("C", true, Some("InvalidClientTokenId"), "m");
        assert_eq!(p.errors, ["C: m"]);
        assert!(!p.transport_failed);
        let mut t = Poll::default();
        t.record_error("D", false, None, "dispatch failure");
        assert!(t.transport_failed && t.gone.is_empty() && !t.complete());
    }

    #[test]
    fn first_poll_rejects_any_gone_key() {
        let gone = Poll {
            ok: lu(None),
            gone: vec!["AKIA2".into()],
            ..Poll::default()
        };
        assert!(!gone.first_ok());
        assert!(Poll {
            ok: lu(None),
            ..Poll::default()
        }
        .first_ok());
    }

    #[test]
    fn final_poll_all_gone_never_answered_is_incomplete() {
        let all_gone = Poll {
            gone: vec!["AKIA1".into()],
            ..Poll::default()
        };
        assert!(!final_ok(&all_gone, &Seen::default(), 1));
        let mut answered = Seen::default();
        answered.answered.insert("AKIA1".into());
        assert!(final_ok(&all_gone, &answered, 1));
        assert!(final_ok(&Poll::default(), &Seen::default(), 0));
    }
}
