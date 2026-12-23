#!/usr/bin/env python3
"""The interactive default grant and the net-access component, with mutants.

Host tests of the decisions slice 2a adds: which policy an operator session
gets (the stored interactive default, an image's own file, an older installation's
file, or none), migration to the default only from no policy at all, who the
default serves and on which ports, the public-answers filter under `any`,
revocation through the configuration fence including the command that was
running, the five-component snapshot wire against four-component peers, and
an absent component denying.

Also the trust statement that https-fetch(1) takes from sshd (appnet TRUST):
what sshd states from its own /etc, that a statement is answered outside the
broker and only when well formed, and that the client proceeds only on an
identical statement.

Without --mutants it runs those tests on private copies of served-core/, net/, fsd/
and tls/. With --mutants each altered copy must be rejected by the named
test; the checkout itself is never altered. The tests live in
served-core/src/config_apply_tests.rs (mod net_access),
served-core/src/appnet_session_tests.rs (mod interactive_default, and the trust
statement tests), fsd/src/tests.rs and tls/src/fetch/tests.rs. The tls copy
needs the ring stage linked at tls/tree/ring
(scripts/stage-native-tls-fixture.py).
"""
import argparse, hashlib, json, os, shutil, subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SSH_A = "config_apply_tests::net_access::"
SSH_I = "appnet_session::tests::interactive_default::"
SSH_T = "appnet_session::tests::"
TLS_T = "fetch::tests::"

# (name, file, old, new, workspace, test)
MUTANTS = [
    # Which policy a session gets.
    ("absent-component-falls-back-to-the-default", "served-core/src/appnet_session.rs",
     'return (Policy::deny_all(), format!("no {POLICY_PATH}: every request refused"));',
     "return (Policy::parse(appnet::interactive_default(Some(appnet::QEMU_USER_RESOLVER)).as_bytes()).unwrap(), String::new());",
     "served-core", SSH_I + "a_machine_without_the_component_refuses_everything"),
    ("invalid-policy-falls-back-to-the-default", "served-core/src/appnet_session.rs",
     'Err(e) => (Policy::deny_all(), format!("{POLICY_PATH} line {}: invalid; every request refused", e.line)),',
     "Err(_) => (Policy::parse(appnet::interactive_default(Some(appnet::QEMU_USER_RESOLVER)).as_bytes()).unwrap(), String::new()),",
     "served-core", SSH_A + "an_invalid_image_policy_denies_and_is_reported_invalid"),
    ("default-without-revocable-storage", "served-core/src/config_owner.rs",
     "if owner.state.is_none_or(|state| state.good == 0) && !brought {", "if false {",
     "served-core", SSH_A + "storage_that_does_not_take_the_default_leaves_no_grant"),
    ("oversized-image-file-gets-the-default", "served-core/src/config_owner.rs",
     "let brought = file_exists || !legacy.0[NET_ACCESS].is_empty();", "let brought = !legacy.0[NET_ACCESS].is_empty();",
     "served-core", SSH_A + "an_oversized_image_policy_is_left_out_and_does_not_break_the_other_four"),
    ("empty-policy-file-counts-as-no-file", "served-core/src/config_owner.rs",
     "let brought = file_exists || !legacy.0[NET_ACCESS].is_empty();", "let brought = !legacy.0[NET_ACCESS].is_empty();",
     "served-core", SSH_A + "an_empty_policy_file_is_an_explicit_refusal_not_a_missing_file"),
    ("unusable-legacy-file-is-migratable", "served-core/src/config_owner.rs",
     "owner.legacy_explicit = brought;", "owner.legacy_explicit = !owner.legacy_net_access.is_empty();",
     "served-core", SSH_A + "migrate_refuses_an_empty_or_oversized_legacy_file"),
    ("store-lets-a-write-drop-a-stored-policy", "fsd/src/config.rs",
     "if (REQUIRED..COMPONENTS.len()).any(|i| !good.0[i].is_empty() && snapshot.0[i].is_empty()) {", "if false {",
     "fsd", "tests::net_access_is_staged_selected_and_dropped_with_its_generation"),
    ("default-overrides-the-image-file", "served-core/src/config_owner.rs",
     "if !brought {\n            legacy.0[NET_ACCESS] = default.to_vec();",
     "if true {\n            legacy.0[NET_ACCESS] = default.to_vec();",
     "served-core", SSH_A + "an_image_policy_file_replaces_the_default_whole"),
    ("old-generation-reads-as-incomplete", "fsd/src/config.rs",
     "Err(Error::NotFound) if COMPONENTS[index].optional => Vec::new(),", "",
     "served-core", SSH_A + "a_generation_without_the_component_denies_and_is_never_given_the_default"),
    # Migration and the states it tells apart.
    ("migrate-overwrites-a-stored-policy", "served-core/src/config_owner.rs",
     "if !self.desired.0[NET_ACCESS].is_empty() {\n            return Err(\"net-access already", "if false {\n            return Err(\"net-access already",
     "served-core", SSH_A + "migrate_refuses_an_explicit_refusal_and_never_overwrites_a_policy"),
    ("migrate-overwrites-the-machine's-own-file", "served-core/src/config_owner.rs",
     "if self.legacy_explicit {\n            return Err(", "if false {\n            return Err(",
     "served-core", SSH_A + "an_older_installation_keeps_its_own_policy_file_as_it_is"),
    ("legacy-policy-yields-before-the-apply-is-active", "served-core/src/config_owner.rs",
     "if self.active.0[NET_ACCESS].is_empty() {\n            &self.legacy_net_access", "if self.desired.0[NET_ACCESS].is_empty() {\n            &self.legacy_net_access",
     "served-core", SSH_A + "the_legacy_policy_stays_in_force_until_a_net_access_apply_commits"),
    ("upgrade-gives-a-legacy-machine-the-default", "served-core/src/config_owner.rs",
     "owner.legacy_net_access = file;", "owner.legacy_net_access = default.to_vec();",
     "served-core", SSH_A + "a_more_restrictive_legacy_policy_is_never_widened_by_upgrade_or_migration"),
    ("upgrade-drops-the-machine's-own-file", "served-core/src/config_owner.rs",
     "owner.legacy_net_access = file;", "owner.legacy_net_access = Vec::new();",
     "served-core", SSH_A + "an_older_installation_keeps_its_own_policy_file_as_it_is"),
    ("store-hides-the-machine's-own-file", "fsd/src/server.rs",
     "if !(crate::config::optional(path) && self.fs.stat(&mapped)==Err(Error::NotFound)) {return mapped;}", "return mapped;",
     "fsd", "tests::a_generation_staged_without_net_access_reads_absent_and_leaves_the_image_file_in_force"),
    ("show-reports-no-policy-as-explicit", "served-core/src/config_owner.rs",
     "Some(NET_ACCESS) if self.desired.0[NET_ACCESS].is_empty() => {", "Some(NET_ACCESS) if false => {",
     "served-core", SSH_A + "migrate_installs_the_default_only_where_there_is_no_policy_at_all"),
    # Who the default serves, and what.
    ("default-serves-every-context", "net/src/appnet/policy.rs",
     r"{resolver}allow any 80 443 for remote\nallow any 80 443 for local\nbytes", r"{resolver}allow any 80 443\nbytes",
     "served-core", SSH_I + "services_and_boot_get_nothing_from_the_default"),
    ("default-opens-another-port", "net/src/appnet/policy.rs",
     r"{resolver}allow any 80 443 for remote\nallow any 80 443 for local\nbytes",
     r"{resolver}allow any 22 80 443 for remote\nallow any 22 80 443 for local\nbytes",
     "served-core", SSH_I + "the_default_is_ports_80_and_443_and_no_other"),
    ("default-drops-port-80", "net/src/appnet/policy.rs",
     r"{resolver}allow any 80 443 for remote\nallow any 80 443 for local\nbytes",
     r"{resolver}allow any 443 for remote\nallow any 443 for local\nbytes",
     "served-core", SSH_I + "the_default_is_ports_80_and_443_and_no_other"),
    ("any-covers-literal-addresses", "net/src/appnet/policy.rs",
     "Target::Address(_) => serving(target),", "Target::Address(_) => serving(target).or_else(|| serving(&Target::Any)),",
     "served-core", SSH_I + "the_default_covers_names_and_never_a_literal_address"),
    ("any-skips-the-public-answers-filter", "net/src/appnet/policy.rs",
     "!nonpublic || self.private_answers", "!nonpublic || self.private_answers || rule.target == Target::Any",
     "served-core", SSH_I + "the_default_keeps_the_public_answers_filter"),
    ("any-may-take-a-private-range", "net/src/appnet/policy.rs",
     '"in" if range.is_none() && matches!(target, Target::Name(_)) => {',
     '"in" if range.is_none() && !matches!(target, Target::Address(_)) => {',
     "served-core", SSH_A + "a_policy_cannot_give_any_a_private_range"),
    # Revocation through the fence.
    ("policy-change-does-not-retire-scopes", "served-core/src/appnet_session.rs",
     "if std::mem::take(&mut self.policy_changed) {", "if std::mem::take(&mut self.policy_changed) && false {",
     "served-core", SSH_I + "revoking_the_default_fences_the_grant_and_the_running_command_gets_nothing_more"),
    ("retire-keeps-the-old-policy", "net/src/appnet/broker.rs",
     "scope.policy = Policy::deny_all();", "let _ = Policy::deny_all();",
     "served-core", SSH_I + "revoking_the_default_fences_the_grant_and_the_running_command_gets_nothing_more"),
    ("retire-strips-only-the-first-command-of-a-session", "net/src/appnet/broker.rs",
     "for scope in &mut principal.scopes {\n                scope.policy = Policy::deny_all();",
     "for scope in principal.scopes.iter_mut().take(1) {\n                scope.policy = Policy::deny_all();",
     "served-core", SSH_I + "a_policy_change_retires_every_running_command_of_every_session"),
    ("retire-strips-only-the-first-session", "net/src/appnet/broker.rs",
     "for principal in self.principals.iter_mut().flatten() {\n            for scope in &mut principal.scopes {\n                scope.policy = Policy::deny_all();",
     "for principal in self.principals.iter_mut().flatten().take(1) {\n            for scope in &mut principal.scopes {\n                scope.policy = Policy::deny_all();",
     "served-core", SSH_I + "a_policy_change_retires_every_running_command_of_every_session"),
    ("policy-change-is-not-counted", "served-core/src/config_owner.rs",
     "self.net_access_epoch += 1;", "self.net_access_epoch += 0;",
     "served-core", SSH_A + "the_shell_revokes_the_default_through_the_fence_and_the_real_store"),
    ("owner-admits-a-net-access-trial", "served-core/src/config_owner.rs",
     "if component == NET_ACCESS {", "if false {",
     "served-core", SSH_A + "net_access_changes_are_checked_and_never_trialled"),
    ("store-admits-a-net-access-trial", "fsd/src/config.rs",
     "if snapshot.0[2] != good.0[2] || snapshot.0[NET_ACCESS] != good.0[NET_ACCESS] {", "if snapshot.0[2] != good.0[2] {",
     "served-core", SSH_A + "the_store_itself_refuses_a_trial_that_changes_net_access"),
    ("invalid-policy-is-stored", "served-core/src/config_owner.rs",
     "absd_net::appnet::Policy::parse(bytes).err().map(|error| {", "None::<absd_net::appnet::PolicyError>.map(|error| {",
     "served-core", SSH_A + "net_access_changes_are_checked_and_never_trialled"),
    # The wire and the store beside the first four.
    ("snapshot-always-writes-five-entries", "fsd/src/config.rs",
     "for file in &self.0[..REQUIRED + self.optional_entries()] {", "for file in &self.0[..] {",
     "served-core", SSH_A + "the_snapshot_wire_reads_and_writes_the_four_entry_form"),
    ("empty-fifth-entry-is-accepted", "fsd/src/config.rs",
     "if last == Some(true) {", "if false {",
     "served-core", SSH_A + "the_snapshot_wire_reads_and_writes_the_four_entry_form"),
    ("absent-component-is-staged-as-an-empty-file", "fsd/src/config.rs",
     "if COMPONENTS[index].optional && bytes.is_empty() {", "if false {",
     "fsd", "tests::a_generation_staged_without_net_access_reads_absent_and_leaves_the_image_file_in_force"),
    ("open-net-access-file-does-not-hold-its-generation", "fsd/src/server.rs",
     "(0..crate::config::COMPONENTS.len()).filter_map(", "(0..4).filter_map(",
     "fsd", "tests::an_open_net_access_file_holds_its_generation_like_the_other_four"),
    ("absent-component-breaks-the-etc-listing", "fsd/src/server.rs",
     "if attr==Err(Error::NotFound) && crate::config::COMPONENTS[index].optional {continue;}", "",
     "fsd", "tests::a_generation_staged_without_net_access_reads_absent_and_leaves_the_image_file_in_force"),
    # What net-status is told.
    ("source-reports-any-policy-as-the-default", "served-core/src/appnet_session.rs",
     "} else if appnet::is_interactive_default(component) {", "} else if true {",
     "served-core", SSH_A + "an_image_policy_file_replaces_the_default_whole"),
    # The trust statement: what sshd states.
    ("trust-one-file-states-the-root-store", "net/src/appnet.rs",
     "            (Some(profile), Some(issuer)) => Some(Self::Pinned { profile, issuer }),\n            _ => None,",
     "            (Some(profile), Some(issuer)) => Some(Self::Pinned { profile, issuer }),\n            _ => Some(Self::RootStore),",
     "served-core", SSH_T + "trust_is_stated_from_both_files_or_neither_and_never_from_a_failed_read"),
    ("trust-failed-read-counts-as-absent", "served-core/src/appnet_session.rs",
     "        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),\n        Err(_) => Err(()),",
     "        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),\n        Err(_) => Ok(None),",
     "served-core", SSH_T + "trust_is_stated_from_both_files_or_neither_and_never_from_a_failed_read"),
    ("trust-empty-or-oversized-file-is-digested", "served-core/src/appnet_session.rs",
     "Ok(bytes) if !bytes.is_empty() && bytes.len() <= TRUST_FILE_BYTES =>", "Ok(bytes) if bytes.len() <= usize::MAX =>",
     "served-core", SSH_T + "trust_is_stated_from_both_files_or_neither_and_never_from_a_failed_read"),
    # How it is answered.
    ("trust-other-version-is-answered", "served-core/src/appnet_session.rs",
     "is_some_and(|(_, payload)| payload == [appnet::TRUST_STATEMENT]);", "is_some_and(|(_, payload)| payload.len() == 1);",
     "served-core", SSH_T + "the_issuer_states_trust_from_its_own_source_and_grants_nothing_by_it"),
    ("trust-goes-through-the-broker", "served-core/src/appnet_session.rs",
     "        if frame[1] == appnet::TRUST {", "        if false {",
     "served-core", SSH_T + "the_issuer_states_trust_from_its_own_source_and_grants_nothing_by_it"),
    ("trust-is-read-for-every-request-of-a-scope", "served-core/src/appnet_session.rs",
     "} else if std::mem::replace(&mut channel.trust_stated, true) {", "} else if false {",
     "served-core", SSH_T + "a_scope_gets_one_trust_statement_and_the_files_are_read_only_for_it"),
    # What the client does with it.
    ("trust-client-accepts-any-statement", "tls/src/fetch.rs",
     "            (claim, stated) if claim == stated => Ok(()),", "            (_, _) if true => Ok(()),",
     "tls", TLS_T + "the_issuer_states_the_trust_mode_and_a_different_local_view_refuses"),
    ("trust-no-statement-proceeds-on-the-root-store", "tls/src/fetch.rs",
     "    let stated = client.trust().map_err(|error| match error {",
     "    let stated = client.trust().or(Ok::<_, appnet::Error>(appnet::Trust::RootStore)).map_err(|error| match error {",
     "tls", TLS_T + "no_statement_from_the_issuer_is_never_taken_as_the_root_store"),
    ("trust-fetch-does-not-ask", "tls/src/fetch.rs",
     "        confirm(&mut client, &self.trust)?;\n", "",
     "tls", TLS_T + "a_fetch_asks_the_issuer_before_its_first_lookup"),
    ("trust-statement-with-a-trailing-byte-decodes", "net/src/appnet.rs",
     "            [TRUST_STATEMENT, 1] => Some(Self::RootStore),", "            [TRUST_STATEMENT, 1, ..] => Some(Self::RootStore),",
     "tls", TLS_T + "no_statement_from_the_issuer_is_never_taken_as_the_root_store"),
]
PRODUCTION = {
    "served-core": sorted({m[5] for m in MUTANTS if m[4] == "served-core"} | {
        SSH_A + "the_component_is_the_policy_path_and_keeps_the_first_four_in_place",
        SSH_A + "a_fresh_machine_stores_the_interactive_default_and_shows_it",
        SSH_A + "a_generation_without_the_component_denies_and_is_never_given_the_default",
        SSH_A + "an_older_fsd_keeps_the_first_four_working_and_gets_no_default",
        SSH_I + "a_session_of_a_fresh_machine_reaches_port_443_of_a_public_name",
        SSH_I + "the_sample_names_the_policy_source_and_counts_live_grants",
        SSH_I + "a_change_to_another_component_fences_but_keeps_the_policy_for_a_running_command",
        SSH_T + "the_statement_is_the_same_under_a_policy_that_refuses_everything"}),
    "tls": sorted({m[5] for m in MUTANTS if m[4] == "tls"}),
    "fsd": sorted({m[5] for m in MUTANTS if m[4] == "fsd"} | {
        "tests::component_declaration_keeps_wire_indices_while_ssh_becomes_optional",
        "tests::snapshot_wire_is_the_four_entry_form_until_an_optional_component_is_present",
        "tests::store_refuses_a_snapshot_with_an_unknown_sixth_entry_before_any_effect",
        "tests::net_access_is_staged_selected_and_dropped_with_its_generation",
        "tests::net_access_cannot_change_in_a_timed_trial",
        "tests::a_revocation_interrupted_at_any_write_selects_the_whole_old_or_the_whole_new_snapshot",
        "tests::an_interrupted_first_net_access_apply_leaves_the_legacy_file_or_the_whole_new_policy"}),
}
COMMAND = {
    "served-core": ["cargo", "+1.95.0", "test", "--offline", "--locked", "--release", "--target", "x86_64-unknown-linux-gnu",
            "--lib", "--no-default-features", "--features", "ssh"],
    "fsd": ["cargo", "+1.95.0", "test", "--offline", "--release", "--target", "x86_64-unknown-linux-gnu",
            "-p", "absd-fsd", "--lib"],
    "tls": ["cargo", "+1.95.0", "test", "--offline", "--locked", "--target", "x86_64-unknown-linux-gnu", "--lib"],
}

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--work", type=Path, required=True)
p.add_argument("--mutants", action="store_true")
a = p.parse_args()
work = a.work.resolve()
shutil.rmtree(work / "src", ignore_errors=True)
work.mkdir(parents=True, exist_ok=True)

# Private copies of mutable sources. The relative links through tree/
# and tls/tree/ resolve to these copies. Other staged inputs stay shared.
PRIVATE = ("served-core", "net", "fsd", "tls", "tree")
# The tls tests need the patched ring stage. The mutant sweep requires it.
# Without --mutants its absence is reported and the tls tests are left to
# scripts/test-https-fetch-peer.py, which stages ring itself and runs them.
TLS_STAGED = (ROOT / "tls/tree/ring/Cargo.toml").is_file()
if a.mutants and not TLS_STAGED:
    raise SystemExit("tls/tree/ring is not staged: run scripts/stage-native-tls-fixture.py first")
for name in PRIVATE:
    shutil.copytree(ROOT / name, work / "src" / name, symlinks=True, ignore=shutil.ignore_patterns("target"))
for entry in ROOT.iterdir():
    if entry.name not in PRIVATE + (".git",):
        (work / "src" / entry.name).symlink_to(entry.resolve())
sources = sorted({m[1] for m in MUTANTS})
production = {name: (work / "src" / name).read_text() for name in sources}
(work / "SOURCE.json").write_text(json.dumps({
    "scope": __doc__.splitlines()[0],
    "revision": subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip(),
    "sources": {str(f.relative_to(ROOT)): hashlib.sha256(f.read_bytes()).hexdigest()
                for f in [ROOT / name for name in sources] + [Path(__file__).resolve()]},
}, indent=2) + "\n")
for name, file, old, new, _, _ in MUTANTS:
    assert production[file].count(old) == 1, f"{name}: the mutated text must occur exactly once in {file}"
    assert old != new, name

env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_TARGET_DIR")}


def run(label, workspace, tests):
    with tempfile.TemporaryDirectory(prefix=f"target-{label}-", dir=work) as target:
        command = COMMAND[workspace] + ["--target-dir", target,
                                        "--", "--exact", "--test-threads=1"] + tests
        done = subprocess.run(command, cwd=work / "src" / workspace, env=env, capture_output=True, text=True, timeout=1800)
    (work / (label + ".log")).write_text(done.stdout + done.stderr)
    return done.returncode, done.stdout + done.stderr


for workspace, tests in PRODUCTION.items():
    if workspace == "tls" and not TLS_STAGED:
        print(f"NOT_RUN production tls: {len(tests)} tests (tls/tree/ring is not staged)", flush=True)
        continue
    code, output = run("production-" + workspace, workspace, tests)
    if code or f"{len(tests)} passed" not in output or " 0 failed" not in output:
        raise SystemExit(f"production {workspace} tests failed (see production-{workspace}.log)")
    print(f"PASS production {workspace}: {len(tests)} tests", flush=True)
for name, file, old, new, workspace, test in (MUTANTS if a.mutants else []):
    path = work / "src" / file
    path.write_text(production[file].replace(old, new, 1))
    try:
        code, output = run(name, workspace, [test])
    finally:
        path.write_text(production[file])
    if code != 101 or "panicked at" not in output or "1 failed" not in output:
        raise SystemExit(f"{name} was not assertion-rejected by {test} (see {name}.log)")
    print(f"RED {name}: {test}", flush=True)
if a.mutants:
    print(f"NET DEFAULT GRANT MUTANTS OK mutants={len(MUTANTS)}", flush=True)
