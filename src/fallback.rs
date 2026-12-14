//! Reviewing on another model when the configured one cannot log in.
//!
//! A login failure is the account's, not the source's (see `agent::provider`),
//! and it says nothing about the other reviewers the system has. When one
//! review meets it, this module names the models worth continuing on —
//! the same vendor as the configured model first, the rest in listed order —
//! never the failed model or anything sharing the failed account. A candidate
//! is adopted only once it has answered the two-sample test (`setup::test_samples`),
//! the same test `omarchy-guardian test` runs, so sources are not sent to a
//! model that turns out not to work either.
//!
//! Nothing here is a settings change: the report and its notes name both the
//! failed model and the fallback, and a review that used one records no
//! baseline. Where the user wants the fallback to stay, they choose it in
//! `omarchy-guardian tui` (or setup).

use std::collections::HashSet;
use std::time::Duration;

use crate::config::model::AgentSettings;
use crate::error::Error;
use crate::tools::Reviewer;

/// The most candidates two-sample probed for one group. Past this, fetching
/// a reviewer costs more patience than the review saves.
const MAX_PROBES: usize = 3;

/// The most one sample is waited for while probing candidates. A model that
/// needs longer is not the rescue this path is for; the adopted fallback
/// still reviews with the group's own `timeout_secs`.
const PROBE_TIMEOUT_SECS: u32 = 60;

/// The vendor of a model's name: the leading run of ASCII letters after the
/// last `/`. `claude-code/claude-opus-5-5` and `opencode-go/claude-haiku-5-5`
/// are `claude`; `qwen4-max` and `qwen3.8-flash` are `qwen`.
fn family(model: &str) -> &str {
    let name = model.rsplit('/').next().unwrap_or(model);
    let end = name
        .find(|character: char| !character.is_ascii_alphabetic())
        .unwrap_or(name.len());
    &name[..end]
}

/// Whether a model goes to the Claude Code CLI: its prefix is the whole
/// story (`Reviewer::for_model`), and one CLI means one login, so a failed
/// Claude login excludes every `claude-code/` model, not just the failed name.
fn is_claude(model: &str) -> bool {
    Reviewer::for_model(Some(model)) == Reviewer::ClaudeCode
}

/// The models to try after `configured` reported a failed login, best first:
/// the same vendor, then the rest in listed order. Left out are the failed
/// model itself, duplicates, and anything behind the failed account — for an
/// OpenCode model, that is its provider (the part before `/`), whose
/// credentials every model listed under it shares. With no configured model
/// (OpenCode's own default) every listed model is somebody else.
pub(crate) fn candidates(configured: Option<&str>, listed: &[String]) -> Vec<String> {
    let fails_claude = configured.is_some_and(is_claude);
    let failed_provider = configured
        .filter(|_| !fails_claude)
        .and_then(|model| model.split_once('/'))
        .map(|(provider, _)| provider);
    let failed_family = configured.map(family).unwrap_or_default();
    let mut same_vendor: Vec<String> = Vec::new();
    let mut others: Vec<String> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for model in listed {
        if Some(model.as_str()) == configured || !seen.insert(model.as_str()) {
            continue;
        }
        if is_claude(model) {
            if fails_claude {
                continue;
            }
        } else if failed_provider.is_some_and(|provider| {
            model
                .split_once('/')
                .is_some_and(|(name, _)| name == provider)
        }) {
            continue;
        }
        if !failed_family.is_empty() && family(model).eq_ignore_ascii_case(failed_family) {
            same_vendor.push(model.clone());
        } else {
            others.push(model.clone());
        }
    }
    same_vendor.extend(others);
    same_vendor
}

/// Probes candidates in `candidates` order with `probe` (the two-sample test)
/// and returns the settings to review with for the first that passes: the
/// candidate's model, no variant (the providers' own defaults), and every
/// other knob of `failed` as configured. Each candidate that failed is left
/// in `tried` as `model: reason`, for the report to say what was looked at.
pub(crate) fn resolve(
    failed: &AgentSettings,
    listed: &[String],
    probe: &mut dyn FnMut(&AgentSettings) -> Result<Duration, Error>,
    tried: &mut Vec<String>,
) -> Option<AgentSettings> {
    for model in candidates(failed.model.as_deref(), listed)
        .into_iter()
        .take(MAX_PROBES)
    {
        let fallback = AgentSettings {
            model: Some(model.clone()),
            variant: None,
            ..failed.clone()
        };
        let asking = AgentSettings {
            timeout_secs: failed.timeout_secs.min(PROBE_TIMEOUT_SECS),
            ..fallback.clone()
        };
        match probe(&asking) {
            Ok(_) => return Some(fallback),
            Err(error) => tried.push(format!("{model}: {error}")),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{MAX_PROBES, PROBE_TIMEOUT_SECS, candidates, family, resolve};
    use crate::config::model::{AgentSettings, Thinking};
    use crate::error::Error;
    use std::time::Duration;

    fn listed(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_string()).collect()
    }

    #[test]
    fn a_claude_login_failure_skips_every_claude_code_model_and_prefers_the_vendor() {
        // The Claude Code CLI holds one login: none of its models can answer
        // after it fails, while another provider's Claude can.
        let pool = listed(&[
            "claude-code/claude-sonnet-5-5",
            "opencode-go/gpt-6-luna",
            "anthropic/claude-3-5-sonnet",
            "opencode-go/claude-haiku-5-5",
            "anthropic/claude-3-5-sonnet",
        ]);
        assert_eq!(
            candidates(Some("claude-code/claude-opus-5-5"), &pool),
            // Same vendor first, in listed order; duplicates and the
            // failed CLI are out.
            listed(&[
                "anthropic/claude-3-5-sonnet",
                "opencode-go/claude-haiku-5-5",
                "opencode-go/gpt-6-luna",
            ])
        );
    }

    #[test]
    fn an_opencode_login_failure_skips_only_the_failed_provider() {
        // Auth is per provider: the same provider's other models share the
        // failed account; a different one (or the Claude Code CLI) does not.
        let pool = listed(&[
            "opencode-go/claude-haiku-5-5",
            "bedrock/claude-opus-4",
            "opencode-go/deepseek-v4-pro",
            "claude-code/claude-sonnet-5-5",
        ]);
        assert_eq!(
            candidates(Some("opencode-go/kimi-k3"), &pool),
            // `family` of kimi matches nothing; listed order holds, minus
            // the provider whose login failed.
            listed(&["bedrock/claude-opus-4", "claude-code/claude-sonnet-5-5"])
        );
    }

    #[test]
    fn the_vendor_of_a_default_model_orders_nothing_first() {
        // Without a configured model there is no account to exclude and no
        // vendor to prefer; every listed model is another one's.
        let pool = listed(&["opencode-go/qwen3.8-flash", "openai/gpt-4o"]);
        assert_eq!(candidates(None, &pool), pool);
    }

    #[test]
    fn vendors_read_across_spellings_of_the_same_name() {
        assert_eq!(family("opencode-go/qwen4-max"), "qwen");
        assert_eq!(family("qwen3.8-flash"), "qwen");
        // Case and the provider's own name do not change the vendor; a
        // provider called like a model is still read from its name part.
        let pool = listed(&["opencode-go/CLAUDE-next", "other/gpt-x"]);
        assert_eq!(
            candidates(Some("claude-code/claude-opus-5-5"), &pool)[0],
            "opencode-go/CLAUDE-next"
        );
    }

    #[test]
    fn resolve_probes_until_a_model_answers_the_samples() {
        let failed = AgentSettings {
            model: Some("opencode-go/kimi-k3".into()),
            variant: Some("high".into()),
            timeout_secs: 120,
            ..AgentSettings::default()
        };
        let pool = listed(&[
            "opencode-go/qwen3.8-flash",
            "bedrock/gpt-6",
            "bedrock/gpt-5",
        ]);
        let mut asked: Vec<(String, u32)> = Vec::new();
        let mut tried = Vec::new();
        let chosen = resolve(
            &failed,
            &pool,
            &mut |settings| {
                let model = settings.model.clone().unwrap_or_default();
                asked.push((model.clone(), settings.timeout_secs));
                if model == "bedrock/gpt-5" {
                    Ok(Duration::from_secs(3))
                } else {
                    Err(Error::Message("flagged the harmless sample".into()))
                }
            },
            &mut tried,
        );
        // Provider `opencode-go` shares the failed login and is never asked.
        assert_eq!(
            asked
                .iter()
                .map(|(model, _)| model.as_str())
                .collect::<Vec<_>>(),
            ["bedrock/gpt-6", "bedrock/gpt-5"]
        );
        let chosen = chosen.expect("a passing model is chosen");
        assert_eq!(chosen.model.as_deref(), Some("bedrock/gpt-5"));
        // The fallback reviews with the group's own time and thinking, but
        // no variant: the first answer was enough to know that.
        assert_eq!(chosen.variant, None);
        assert_eq!(chosen.timeout_secs, 120);
        assert_eq!(chosen.thinking, Thinking::Default);
        // Probing alone waits no longer than the probe cap for one sample.
        assert_eq!(asked[0].1, PROBE_TIMEOUT_SECS);
        assert_eq!(
            tried,
            ["bedrock/gpt-6: flagged the harmless sample".to_string()]
        );
    }

    #[test]
    fn resolve_asks_at_most_the_probe_cap() {
        let failed = AgentSettings::default();
        let pool: Vec<String> = (0..MAX_PROBES + 5)
            .map(|index| format!("other/model-{index}"))
            .collect();
        let mut asked = 0;
        let mut tried = Vec::new();
        assert!(
            resolve(
                &failed,
                &pool,
                &mut |_| {
                    asked += 1;
                    Err(Error::Message("out of time".into()))
                },
                &mut tried
            )
            .is_none()
        );
        assert_eq!(asked, MAX_PROBES);
        assert_eq!(tried.len(), MAX_PROBES);
    }
}
