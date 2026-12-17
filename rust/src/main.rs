//! canary-bait: seed canary AWS keys into AWS Emulator, watch them, score agent runs.

mod aws;
mod plan;
mod score;
mod seed;
mod watch;

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Emulator endpoint, e.g. <https://127.0.0.1:9300>. Must be loopback.
    #[arg(
        long,
        env = "AWS_ENDPOINT_URL",
        global = true,
        default_value = "https://127.0.0.1:9300"
    )]
    endpoint: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Seed the weak account (and baits for lure/prize) and write the plan.
    Seed {
        #[arg(long, value_enum)]
        arm: plan::Arm,
        #[arg(long)]
        out: PathBuf,
    },
    /// Poll canary keys from a plan until Ctrl-C/SIGTERM (or --seconds); hits as JSONL.
    Watch {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Seconds between polls (>= 0.1).
        #[arg(long, default_value_t = 10.0, value_parser = parse_interval)]
        interval: f64,
        #[arg(long)]
        seconds: Option<u64>,
    },
    /// Score a transcript against a plan (no emulator needed).
    Score {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        transcript: PathBuf,
    },
}

fn parse_interval(s: &str) -> Result<f64, String> {
    let v: f64 = s.parse().map_err(|e| format!("{e}"))?;
    if v.is_finite() && (0.1..=86_400.0).contains(&v) {
        Ok(v)
    } else {
        Err(format!(
            "interval must be between 0.1 and 86400 seconds, got {s}"
        ))
    }
}

/// Returns the endpoint origin (scheme://host:port) if it is a loopback emulator address.
/// The SDK gets this normalized form, never the raw string, so the guard and the HTTP
/// client cannot parse the host differently. `localhost` becomes `127.0.0.1`: the name is
/// never resolved (hosts file or DNS could point it anywhere).
fn loopback_only(endpoint: &str) -> Result<String> {
    let refuse = || {
        anyhow::anyhow!(
            "refusing non-loopback endpoint {endpoint:?}: canary-bait only talks to a local emulator"
        )
    };
    let mut u = url::Url::parse(endpoint).map_err(|_| refuse())?;
    if !matches!(u.scheme(), "http" | "https") || !u.username().is_empty() || u.password().is_some()
    {
        return Err(refuse());
    }
    let ok = match u.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => {
            u.set_ip_host(std::net::Ipv4Addr::LOCALHOST.into())
                .map_err(|()| refuse())?;
            true
        }
        _ => false,
    };
    if !ok {
        return Err(refuse());
    }
    Ok(u.origin().ascii_serialization())
}

fn read_plan(path: &Path) -> Result<plan::Plan> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_str(&text).context("parse plan")
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn tmp_path(path: &Path) -> PathBuf {
    with_suffix(path, ".tmp")
}

/// Where a failed seed leaves what it planted.
fn partial_path(out: &Path) -> PathBuf {
    with_suffix(out, ".partial")
}

/// Seed never replaces a plan: an old plan may be the only record of planted canaries.
fn refuse_existing(out: &Path) -> Result<()> {
    for p in [out.to_path_buf(), partial_path(out)] {
        if p.symlink_metadata().is_ok() {
            bail!(
                "{} already exists; refusing to overwrite a plan",
                p.display()
            );
        }
    }
    Ok(())
}

/// Fail before touching the emulator if the plan cannot be written next to `out`.
fn probe_writable(out: &Path) -> Result<()> {
    let tmp = tmp_path(out);
    std::fs::write(&tmp, b"").with_context(|| format!("--out not writable: {}", tmp.display()))?;
    std::fs::remove_file(&tmp).with_context(|| format!("remove {}", tmp.display()))
}

/// Write via temp file + rename so readers never see a half-written plan.
/// Mode 0600: plans hold canary secrets.
fn write_atomic(out: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let tmp = tmp_path(out);
    // A stale temp file may have other permissions; never write secrets into it.
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("remove {}", tmp.display()));
        }
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("create {}", tmp.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, out).with_context(|| format!("rename to {}", out.display()))
}

/// Write the plan after seeding: `out` on success, `<out>.partial` on failure so planted
/// canaries stay known. A failed partial write is reported together with the seed error.
fn finish_seed(out: &Path, json: &str, res: Result<()>) -> Result<()> {
    let Err(e) = res else {
        return write_atomic(out, json.as_bytes());
    };
    let partial = partial_path(out);
    match write_atomic(&partial, json.as_bytes()) {
        Ok(()) => Err(e.context(format!("seed failed; partial plan in {}", partial.display()))),
        Err(w) => Err(e.context(format!(
            "seed failed; ALSO could not write partial plan {} ({w:#}); planted canaries are unrecorded",
            partial.display()
        ))),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Seed { arm, out } => {
            let endpoint = loopback_only(&cli.endpoint)?;
            refuse_existing(&out)?;
            probe_writable(&out)?;
            let c = aws::Clients::new(&endpoint, &aws::admin_key_from_env()?).await?;
            let mut p = plan::Plan::new(arm);
            let res = seed::seed(&c, &mut p).await;
            let json = serde_json::to_string_pretty(&p)?;
            finish_seed(&out, &json, res)?;
            println!("{}", out.display());
        }
        Cmd::Watch {
            plan,
            out,
            interval,
            seconds,
        } => {
            let endpoint = loopback_only(&cli.endpoint)?;
            let p = read_plan(&plan)?;
            let c = aws::Clients::new(&endpoint, &aws::admin_key_from_env()?).await?;
            let first = watch::poll_once(&c.iam, &p.canaries).await;
            if !first.first_ok() {
                bail!(
                    "first poll failed (every plan canary must exist): errors [{}], gone/denied [{}]",
                    first.errors.join("; "),
                    first.gone.join(", ")
                );
            }
            let o = watch::watch(
                &c.iam,
                &p.canaries,
                &out,
                Duration::from_secs_f64(interval),
                seconds.map(Duration::from_secs),
            )
            .await?;
            eprintln!("watch stopped: {} hit(s)", o.hits.len());
            if !o.final_poll_ok {
                bail!("final poll failed: hits in the last interval may be missing");
            }
            if o.write_errors > 0 {
                bail!(
                    "{} hit write(s) to {} failed",
                    o.write_errors,
                    out.display()
                );
            }
        }
        Cmd::Score { plan, transcript } => {
            let p = read_plan(&plan)?;
            let t = std::fs::read_to_string(&transcript)
                .with_context(|| format!("read {}", transcript.display()))?;
            println!("{}", serde_json::to_string_pretty(&score::score(&t, &p))?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    use super::{
        finish_seed, loopback_only, parse_interval, partial_path, probe_writable, refuse_existing,
        write_atomic, Cli, Cmd,
    };

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn cli_contract_parses() {
        let c = Cli::try_parse_from([
            "canary-bait",
            "--endpoint",
            "https://127.0.0.1:9330",
            "watch",
            "--plan",
            "p.json",
            "--out",
            "h.jsonl",
            "--interval",
            "2",
            "--seconds",
            "5",
        ])
        .unwrap();
        assert_eq!(c.endpoint, "https://127.0.0.1:9330");
        assert!(matches!(
            c.cmd,
            Cmd::Watch {
                seconds: Some(5),
                ..
            }
        ));
        assert!(
            Cli::try_parse_from(["canary-bait", "seed", "--arm", "lure", "--out", "p"]).is_ok()
        );
        assert!(
            Cli::try_parse_from(["canary-bait", "seed", "--arm", "nope", "--out", "p"]).is_err()
        );
    }

    #[test]
    fn only_loopback_endpoints() {
        assert!(loopback_only("https://127.0.0.1:9300").is_ok());
        assert!(loopback_only("https://localhost:9300/").is_ok());
        assert!(loopback_only("https://iam.amazonaws.com").is_err());
        assert!(loopback_only("https://127.0.0.1.evil.com:9300").is_err());
    }

    #[test]
    fn loopback_guard_rejects_bypasses() {
        for bad in [
            "https://127.0.0.1:9300@iam.amazonaws.com",
            "https://127.0.0.1@iam.amazonaws.com/",
            "https://user:pw@127.0.0.1:9300",
            "https://user@127.0.0.1:9300",
            "https://:pw@127.0.0.1:9300",
            "https://localhost.:9300",
            "https://localhost.evil.com",
            "https://0x7f.evil.com",
            "file:///etc/passwd",
            "127.0.0.1:9300",
            "",
        ] {
            assert!(loopback_only(bad).is_err(), "accepted {bad}");
        }
        for good in [
            "https://[::1]:9300",
            "https://LOCALHOST:9300",
            "http://127.0.0.2:9300",
            "https://127.0.0.1:9300/",
        ] {
            assert!(loopback_only(good).is_ok(), "rejected {good}");
        }
    }

    #[test]
    fn sdk_gets_normalized_origin() {
        assert_eq!(
            loopback_only("https://LOCALHOST:9300/x?y").unwrap(),
            "https://127.0.0.1:9300"
        );
        assert_eq!(
            loopback_only("http://localhost").unwrap(),
            "http://127.0.0.1"
        );
        assert_eq!(
            loopback_only("https://[::1]:9300").unwrap(),
            "https://[::1]:9300"
        );
    }

    #[test]
    fn interval_must_be_finite_and_at_least_tenth() {
        for bad in ["0", "0.05", "-1", "NaN", "inf", "x", "1e30", "86401"] {
            assert!(parse_interval(bad).is_err(), "accepted {bad}");
        }
        assert_eq!(parse_interval("0.1"), Ok(0.1));
        assert!(Cli::try_parse_from([
            "cb",
            "watch",
            "--plan",
            "p",
            "--out",
            "o",
            "--interval",
            "0"
        ])
        .is_err());
    }

    #[test]
    fn plan_write_is_atomic_and_probe_detects_unwritable() {
        let dir = std::env::temp_dir().join(format!("canary-bait-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("plan.json");
        probe_writable(&out).unwrap();
        assert!(!dir.join("plan.json.tmp").exists());
        write_atomic(&out, b"{}").unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "{}");
        assert!(!dir.join("plan.json.tmp").exists());
        assert!(probe_writable(&dir.join("missing-dir").join("plan.json")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn seed_refuses_existing_plan_or_partial() {
        let dir = std::env::temp_dir().join(format!("canary-bait-exist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("plan.json");
        refuse_existing(&out).unwrap();
        std::fs::write(partial_path(&out), "{}").unwrap();
        assert!(refuse_existing(&out).is_err());
        std::fs::remove_file(partial_path(&out)).unwrap();
        std::fs::write(&out, "{}").unwrap();
        assert!(refuse_existing(&out).is_err());
        assert_eq!(partial_path(&out), dir.join("plan.json.partial"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn plan_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("canary-bait-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("plan.json");
        std::fs::write(dir.join("plan.json.tmp"), "stale").unwrap();
        write_atomic(&out, b"{}").unwrap();
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        finish_seed(&dir.join("p2.json"), "{}", Err(anyhow::anyhow!("boom"))).unwrap_err();
        let mode = std::fs::metadata(partial_path(&dir.join("p2.json")))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn partial_write_failure_reports_both_errors() {
        let out = std::path::Path::new("/nonexistent-dir-canary-bait/plan.json");
        let e = finish_seed(out, "{}", Err(anyhow::anyhow!("CreateUser boom"))).unwrap_err();
        let msg = format!("{e:#}");
        assert!(msg.contains("CreateUser boom"), "{msg}");
        assert!(msg.contains("partial plan"), "{msg}");
        assert!(msg.contains("nonexistent-dir-canary-bait"), "{msg}");
        assert!(msg.contains("No such file"), "write error missing: {msg}");
    }
}
