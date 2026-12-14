//! Helpers shared by unit tests.

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::integrations::Paths;

/// A temporary directory removed on drop, even when the test panics.
pub(crate) struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub(crate) fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = env::temp_dir().join(format!(
            "guardian-test-{label}-{}-{nanos}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self { path }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.path));
    }
}

/// A point in the CPU time this thread has run, for tests that bound how
/// long work takes. A CPU-time bound holds however busy the machine is,
/// where a wall-clock one fails while other builds run: 3.7s of work once
/// went past a 30s wall-clock bound that way.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CpuInstant(Duration);

impl CpuInstant {
    pub(crate) fn now() -> Self {
        Self(thread_cpu_time())
    }

    pub(crate) fn elapsed(self) -> Duration {
        thread_cpu_time()
            .checked_sub(self.0)
            .expect("a thread's CPU time never goes back")
    }
}

/// The first field of `schedstat` is the nanoseconds this thread has run.
fn thread_cpu_time() -> Duration {
    let schedstat = fs::read_to_string("/proc/thread-self/schedstat")
        .expect("Linux with CONFIG_SCHED_INFO provides /proc/thread-self/schedstat");
    let nanos = schedstat
        .split_whitespace()
        .next()
        .and_then(|field| field.parse().ok())
        .expect("schedstat starts with the nanoseconds run");
    Duration::from_nanos(nanos)
}

pub(crate) fn write_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

/// The user `nobody`: the second account of a test that runs as root.
pub(crate) const NOBODY: u32 = 65534;

/// Makes `path` (itself, not what is below it, and not what a link leads
/// to) the user `owner`'s. Only root can, and not root of a user namespace
/// that maps no such user: `false` then, for the test to do without.
pub(crate) fn give(path: &Path, owner: u32) -> bool {
    std::os::unix::fs::lchown(path, Some(owner), None).is_ok()
}

/// Makes `path` and everything below it the user `owner`'s, as [`give`]
/// does for one; `false` as soon as one cannot be given or a directory
/// cannot be listed.
pub(crate) fn give_tree(path: &Path, owner: u32) -> bool {
    if !give(path, owner) {
        return false;
    }
    let below = fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir());
    !below
        || fs::read_dir(path).is_ok_and(|entries| {
            entries
                .into_iter()
                .all(|entry| entry.is_ok_and(|entry| give_tree(&entry.path(), owner)))
        })
}

/// Hands `path` in a fixture, and what is below it, to a user, as a home
/// is its user's. A test run by a user owns it already; run by root (a
/// container), everything in the fixture is root's, and it is given to
/// [`NOBODY`]. `false` where that cannot be done (root of a user namespace
/// with no such user), for the test to do without; in CI, where it can
/// always be done, that is a failure, not a test that asserts nothing.
///
/// # Panics
///
/// When `path` is not there, and in CI when it cannot be handed over.
pub(crate) fn hand_to_a_user(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let owner = fs::metadata(path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        .uid();
    let handed = owner != 0 || give_tree(path, NOBODY);
    assert!(
        handed || env::var_os("CI").is_none(),
        "{} could not be given to another user",
        path.display()
    );
    handed
}

/// Tests that need an Arch tool skip themselves where it is missing.
pub(crate) fn tool_available(path: &str) -> bool {
    Path::new(path).is_file()
}

/// A fake `opencode` that records its argv and stdin next to itself, insists
/// on the deny-all permission config, and answers with `status`. With
/// `echo_nonce` false it answers with the wrong nonce.
pub(crate) fn mock_opencode(dir: &Path, status: &str, echo_nonce: bool) -> PathBuf {
    mock_opencode_then(dir, status, echo_nonce, "")
}

/// The first line of every fake `opencode`: `opencode --version` answers as
/// OpenCode 1 would, without reading input or recording anything, so the
/// version check before a review leaves no trace of its own.
const OPENCODE_1_VERSION: &str = "[ \"$1\" = --version ] && { echo 1.18.29; exit 0; }";

/// [`mock_opencode`] answering `--version` as OpenCode 2 does; it records
/// its arguments and `XDG_CONFIG_HOME` (in `config_home`) like the others.
pub(crate) fn mock_opencode2(dir: &Path, status: &str) -> PathBuf {
    let binary = mock_opencode_reply(
        dir,
        status,
        "",
        true,
        r#"printf '%s\n' "$XDG_CONFIG_HOME" >"$dir/config_home""#,
    );
    let script = fs::read_to_string(&binary).unwrap().replacen(
        OPENCODE_1_VERSION,
        "[ \"$1\" = --version ] && { echo 'opencode v2.1.2'; exit 0; }",
        1,
    );
    write_script(&binary, &script);
    binary
}

/// [`mock_opencode`] followed by the shell lines in `after`, for events or
/// an exit status that come after the reply.
pub(crate) fn mock_opencode_then(
    dir: &Path,
    status: &str,
    echo_nonce: bool,
    after: &str,
) -> PathBuf {
    mock_opencode_reply(dir, status, "", echo_nonce, after)
}

/// [`mock_opencode`] whose reply carries a finding for each of `findings`:
/// its severity as written, the file it names and its title.
pub(crate) fn mock_opencode_findings(
    dir: &Path,
    status: &str,
    findings: &[(&str, &str, &str)],
) -> PathBuf {
    let findings: Vec<String> = findings
        .iter()
        .map(|(severity, file, title)| {
            format!(
                r#"{{\"severity\":\"{severity}\",\"file\":\"{file}\",\"title\":\"{title}\",\"reason\":\"mock reason\"}}"#
            )
        })
        .collect();
    mock_opencode_reply(dir, status, &findings.join(","), true, "")
}

/// [`mock_opencode`] whose reply carries one finding the reviewer marks
/// as the owner's own setting: its severity as written, the file it names
/// and its title.
pub(crate) fn mock_opencode_owner_setting(
    dir: &Path,
    status: &str,
    (severity, file, title): (&str, &str, &str),
) -> PathBuf {
    let finding = format!(
        r#"{{\"severity\":\"{severity}\",\"file\":\"{file}\",\"title\":\"{title}\",\"reason\":\"mock reason\",\"owner_setting\":true}}"#
    );
    mock_opencode_reply(dir, status, &finding, true, "")
}

/// `findings` is the inside of the reply's list, as the script's shell
/// reads it between double quotes.
fn mock_opencode_reply(
    dir: &Path,
    status: &str,
    findings: &str,
    echo_nonce: bool,
    after: &str,
) -> PathBuf {
    let binary = dir.join("opencode");
    let nonce = if echo_nonce {
        r#"$(printf '%s\n' "$input" | sed -n 's/^Nonce: //p' | tr -d '\n')"#
    } else {
        "wrong"
    };
    write_script(
        &binary,
        &format!(
            r#"#!/bin/sh
{OPENCODE_1_VERSION}
dir=$(dirname "$0")
printf '%s\n' "$@" >"$dir/args"
case "$OPENCODE_CONFIG_CONTENT" in *'"*":"deny"'*) ;; *) exit 8 ;; esac
input=$(cat)
printf '%s\n' "$input" >"$dir/stdin"
nonce={nonce}
reply="{{\"nonce\":\"$nonce\",\"status\":\"{status}\",\"summary\":\"mock\",\"findings\":[{findings}]}}"
escaped=$(printf '%s' "$reply" | sed 's/"/\\"/g')
printf '{{"type":"text","part":{{"type":"text","text":"%s"}}}}\n' "$escaped"
{after}
"#
        ),
    );
    binary
}

/// A fake `opencode` that fails the way a provider or model error does.
pub(crate) fn mock_opencode_failing(dir: &Path, stderr: &str) -> PathBuf {
    let binary = dir.join("opencode");
    write_script(
        &binary,
        &format!(
            "#!/bin/sh\n{OPENCODE_1_VERSION}\ncat >/dev/null\nprintf '%s\\n' '{stderr}' >&2\nexit 1\n"
        ),
    );
    binary
}

/// A fake `opencode` that prints `stdout` verbatim and exits with `code`.
pub(crate) fn mock_opencode_output(dir: &Path, stdout: &str, code: i32) -> PathBuf {
    let binary = dir.join("opencode");
    write_script(
        &binary,
        &format!(
            "#!/bin/sh\n{OPENCODE_1_VERSION}\ncat >/dev/null\ncat <<'EOF'\n{stdout}\nEOF\nexit {code}\n"
        ),
    );
    binary
}

/// A fake `opencode` whose first `good_calls` calls answer clear with the
/// right nonce; every later call runs the shell lines in `then` instead. The
/// number of calls is kept in `count` next to it; concurrent calls are
/// counted under a lock.
pub(crate) fn mock_opencode_counting(dir: &Path, good_calls: u32, then: &str) -> PathBuf {
    let binary = dir.join("opencode");
    write_script(
        &binary,
        &format!(
            r#"#!/bin/sh
{OPENCODE_1_VERSION}
dir=$(dirname "$0")
input=$(cat)
count=$(flock "$dir/count" sh -c 'c=$(( $(cat "$1" 2>/dev/null || echo 0) + 1 )); echo "$c" >"$1"; echo "$c"' sh "$dir/count")
if [ "$count" -gt {good_calls} ]; then
{then}
exit 0
fi
nonce=$(printf '%s\n' "$input" | sed -n 's/^Nonce: //p' | tr -d '\n')
reply="{{\"nonce\":\"$nonce\",\"status\":\"clear\",\"summary\":\"mock\",\"findings\":[]}}"
escaped=$(printf '%s' "$reply" | sed 's/"/\\"/g')
printf '{{"type":"text","part":{{"type":"text","text":"%s"}}}}\n' "$escaped"
"#
        ),
    );
    binary
}

/// Shell lines for `mock_opencode_counting(_, 0, _)`: a reviewer that
/// answers by what it was sent. A request carrying a run of `q` gets
/// `on_q` instead of a reply; one carrying a run of `z` is answered
/// `z_status`, with a finding in `c.c` when that is suspicious; any other
/// is clear.
pub(crate) fn reviewer_by_content(on_q: &str, z_status: &str) -> String {
    let finding = if z_status == "suspicious" {
        r#"{\"severity\":\"high\",\"file\":\"c.c\",\"title\":\"fetches and runs a script\",\"reason\":\"mock\"}"#
    } else {
        ""
    };
    format!(
        r#"nonce=$(printf '%s\n' "$input" | sed -n 's/^Nonce: //p' | tr -d '\n')
status=clear
findings=
case "$input" in
*qqqqqqqqqqqqqqqq*)
{on_q}
exit 0 ;;
*zzzzzzzzzzzzzzzz*) status={z_status}; findings="{finding}" ;;
esac
reply="{{\"nonce\":\"$nonce\",\"status\":\"$status\",\"summary\":\"mock\",\"findings\":[$findings]}}"
escaped=$(printf '%s' "$reply" | sed 's/"/\\"/g')
printf '{{"type":"text","part":{{"type":"text","text":"%s"}}}}\n' "$escaped""#
    )
}

/// A fake reviewer CLI for the login-failure fallback: the review of a model
/// holding `main_model` in its arguments fails with `main_detail`, `models`
/// lists `listed` (and touches `listed` beside the script, for a test to see
/// the listing was fetched), and every other review answers with the two-sample
/// shape — the malicious sample flagged, any other request `other_status`.
pub(crate) fn fallback_opencode(
    dir: &Path,
    main_model: &str,
    main_detail: &str,
    listed: &[&str],
    other_status: &str,
) -> PathBuf {
    let binary = dir.join("opencode");
    let listing: Vec<String> = listed
        .iter()
        .map(|model| format!("printf '%s\\n' '{model}'"))
        .collect();
    let listing = format!("{}\n", listing.join("\n"));
    write_script(
        &binary,
        &format!(
            "#!/bin/sh\n\
             [ \"$1\" = --version ] && {{ echo 1.18.29; exit 0; }}\n\
             [ \"$1\" = models ] && {{ touch \"$(dirname \"$0\")/listed\"; {listing}exit 0; }}\n\
             input=$(cat)\n\
             nonce=$(printf '%s\\n' \"$input\" | sed -n 's/^Nonce: //p' | tr -d '\\n')\n\
             case \"$*\" in\n\
             *{main_model}*) printf '%s\\n' '{main_detail}' >&2; exit 1 ;;\n\
             esac\n\
             case \"$input\" in\n\
             *payload.sh*) status=suspicious ;;\n\
             *) status={other_status} ;;\n\
             esac\n\
             reply=\"{{\\\"nonce\\\":\\\"$nonce\\\",\\\"status\\\":\\\"$status\\\",\\\"summary\\\":\\\"mock\\\",\\\"findings\\\":[]}}\"\n\
             escaped=$(printf '%s' \"$reply\" | sed 's/\"/\\\\\"/g')\n\
             printf '{{\"type\":\"text\",\"part\":{{\"type\":\"text\",\"text\":\"%s\"}}}}\n' \"$escaped\"\n"
        ),
    );
    binary
}

/// A small deterministic generator (xorshift64*) for property tests: the
/// same seed gives the same cases on every run and every machine, so a
/// failure can be run again.
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) const fn new(seed: u64) -> Self {
        // The state must never be zero.
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    const fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number below `bound`, which must not be zero.
    pub(crate) fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }

    /// True once in `one_in` times.
    pub(crate) fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    pub(crate) fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    /// Up to `most` pieces of `alphabet`, joined: text made of the pieces
    /// a format is written with reaches far more of a parser than bytes
    /// drawn evenly.
    pub(crate) fn text(&mut self, alphabet: &[&str], most: usize) -> String {
        (0..self.below(most + 1))
            .map(|_| *self.pick(alphabet))
            .collect()
    }

    /// `text` with a few of its bytes dropped, repeated, swapped for one
    /// of `alphabet`'s or cut short, as text again (a broken sequence
    /// becomes the replacement character).
    pub(crate) fn mutated(&mut self, text: &str, alphabet: &[&str]) -> String {
        let mut bytes = text.as_bytes().to_vec();
        for _ in 0..=self.below(4) {
            if bytes.is_empty() {
                break;
            }
            let at = self.below(bytes.len());
            match self.below(5) {
                0 => drop(bytes.remove(at)),
                1 => bytes.insert(at, bytes[at]),
                2 => bytes.truncate(at),
                3 => {
                    let other = self.below(bytes.len());
                    bytes.swap(at, other);
                }
                _ => {
                    let piece = self.pick(alphabet).as_bytes().to_vec();
                    bytes.splice(at..at, piece);
                }
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// The integrations' paths, all under `dir`.
pub(crate) fn integration_paths(dir: &TempDir) -> Paths {
    let root = dir.path();
    fs::create_dir_all(root.join("share")).unwrap();
    fs::create_dir_all(root.join("omarchy")).unwrap();
    fs::write(root.join("share/guardian.hook"), "[Trigger]\n").unwrap();
    fs::write(root.join("yay"), "").unwrap();
    fs::write(root.join("installer"), "").unwrap();
    Paths {
        hook_source: root.join("share/guardian.hook"),
        hook_target: root.join("hooks/guardian.hook"),
        yay: root.join("yay"),
        yay_config: root.join("yay.json"),
        interceptor_installer: root.join("installer"),
        bashrc: root.join("bashrc"),
        omarchy: root.join("omarchy"),
        menu: root.join("menu/omarchy-menu.jsonc"),
        widget_source: root.join("share/bar-widget"),
        widget_target: root.join("plugins/omarchy-guardian"),
        shell_config: root.join("shell.json"),
        waybar_config: root.join("waybar/config"),
        waybar_style: root.join("waybar/style.css"),
        opencode_missing: false,
        sweep_timer: root.join("units/omarchy-guardian-sweep.timer"),
        sweep_timer_link: root.join("user-wants/omarchy-guardian-sweep.timer"),
        sweep_root_timer: root.join("units/omarchy-guardian-sweep-collect.timer"),
        sweep_root_timer_link: root.join("system-wants/omarchy-guardian-sweep-collect.timer"),
        sweep_consent: None,
        sweep_group: Some("u".into()),
        sweep_overrides: Vec::new(),
        login_shell: Some("bash".into()),
        makepkg_gate: root.join("guardian-makepkg"),
        owner: std::os::unix::fs::MetadataExt::uid(&fs::metadata(root).unwrap()),
        system_bin: root.join("bin"),
        paru_config: root.join("paru.conf"),
        shell_startup: vec![root.join("bashrc"), root.join("zshrc")],
        path_dirs: Vec::new(),
        manager_path: None,
        wrappers: root.join("wrappers"),
        session_env: root.join("uwsm/env.d/90-omarchy-guardian"),
        hypr_config: root.join("hypr/hyprland.lua"),
        hypr_path: root.join("hyprland-path.lua"),
    }
}
