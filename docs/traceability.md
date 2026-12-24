# Traceability of papaia Connect 0.1.0

This page lists the platform requirements the connection registry answers for
in release 0.1.0 and, per requirement, the test that proves it: a test of this
repository (`tests/<file>.py::<test>`) or a case of the joint test of the
platform core, papaia Me and papaia Connect (`joint:<case>`).

The release of papaia Connect is gated by that joint test: the release
candidates of the three repositories are installed together with the real
installer, with real sign-in and real calls between them, and are backed up,
restored, switched off and upgraded. The run cited below passed on the
candidates named in it.

`make check-traceability` (part of `make lint`, and a unit test of `make
test`) checks this page: every requirement row names at least one test that
exists or a case of the cited run, the citation has run id, date, result, the
digest of the report and the candidate commits, every case of the run passed
with its correlation id, and no line holds a path, a URL, a host name or an
address.

## Joint test of the release candidates

| Field | Value |
|---|---|
| Run id | `joint-cme-20261127T025203Z` |
| Protocol | `joint-cme-20261127-0351` |
| Date | 2026-11-27 |
| Duration | 544 s |
| Result | passed: 27 passed, 0 failed, 0 skipped, 0 open; 2 cases struck (see below) |
| Report sha256 | `c20cc625b8a69ffdce84a879b86018374b4519028640678a6b5f46838063aca8` |
| Bill of materials sha256 | `1c1ab093fc5e978768dd1530e076a32bf54ffc8e4277c2fedff25c51e331b07a` |
| papaia | `2165772cde0c16d31363c891f26d06b273699584` (1.10.0-rc.1) |
| papaia-me | `47ebc9eb292f826a36da6b46d9c75baf8553dff2` |
| papaia-connect | `120b4e7c9cd7b279ea1468840140b5b6efe1c414` |

The report is kept by the release team; its sha256 above identifies it. The
bill of materials of the candidates is signed with a test key (scope `test`,
the candidates are pre-releases). The upgrade cases start from an earlier
pre-release of the core (1.10.0-rc.0) and upgrade to the candidate.

The cited run tested commit `120b4e7` of this repository, before the module
was renamed from papaia-connections to papaia-connect (package, image,
audience, role, error codes, variables, services, sealing context and key
labels; the cases keep the names of that run). The release with the new
names is covered by the tests of this repository; the joint run of the next
core release candidate installs the image of this release with the renamed
core profile.

Struck in this run, each with its reason in the report: `connections-mandate-ends`
(a mandate started and ended by the person, and the ended mandate staying ended,
needs Flow as a real, declared caller of the registry) and `deletion-replay`
(deletes records of modules that are not part of this run). Both run in the
full joint test with Flow and the Assistant; the ended mandate staying ended is
proven in this repository (row PLT-58).

### Cases of the run

| Case | Result | Correlation id |
|---|---|---|
| `install-setup` | passed | `01a21aea-c7e8-7811-957a-76c39ec11365` |
| `install-me` | passed | `01a21aeb-0081-7f59-b058-412a2c258fe9` |
| `install-start` | passed | `01a21aeb-1a9a-7c0c-b6cd-ae4e10eb5edb` |
| `install-healthy` | passed | `01a21aec-1dbe-7e7b-84a1-075677095f32` |
| `me-sign-in` | passed | `01a21aec-2cbf-78f6-96ec-5bbc6e37df6b` |
| `me-no-rights-refused` | passed | `01a21aec-2fec-7aa2-bbb4-5f5a89c95591` |
| `pairings-confirmed` | passed | `01a21aeb-12ff-773d-85e1-47343009b4f2` |
| `me-prefs-write-approved` | passed | `01a21aeb-1699-74d7-b3d1-e6ce4d7e14f1` |
| `me-connections-delete-approved` | passed | `01a21aeb-18ae-76be-88e4-4e3c87ef0f73` |
| `rs-host-bounds` | passed | `01a21aec-1b69-7f21-a163-bd1e01344acd` |
| `me-prefs-assigned` | passed | `01a21aec-334b-7b2a-b9f8-1587df1bcf23` |
| `me-prefs-saves` | passed | `01a21aec-2321-7eac-8858-e35513ac41f2` |
| `me-prefs-foreign-write` | passed | `01a21aec-2b5b-7d87-a580-c78ba74a2038` |
| `me-prefs-unpaired-refused` | passed | `01a21aec-334b-7b2a-b9f8-1587df1bcf23` |
| `me-audit-assigned` | passed | `01a21aec-334b-7b2a-b9f8-1587df1bcf23` |
| `me-audit-unpaired-refused` | passed | `01a21aec-334b-7b2a-b9f8-1587df1bcf23` |
| `me-connections-reads-granted` | passed | `01a21aec-334b-7b2a-b9f8-1587df1bcf23` |
| `me-connections-not-yet-paired` | passed | `01a21aec-334b-7b2a-b9f8-1587df1bcf23` |
| `backup` | passed | `01a21aec-39ad-799f-8716-57f07d241467` |
| `restore-me` | passed | `01a21aec-e610-7f5a-842f-fd3fcdd45c0d` |
| `restore-connections` | passed | `01a21aed-798c-7f5e-853e-307164399f81` |
| `me-prefs-after-restore` | passed | `01a21aee-07f0-7422-b078-74eb6b199ae6` |
| `uninstall-connections` | passed | `01a21aee-14a7-727b-812e-4d183216989c` |
| `me-consistent-without-connections` | passed | `01a21aee-3070-729a-9b9e-c7c880d477a3` |
| `upgrade-released-core` | passed | `01a21aef-90b9-7b15-9604-9b54360b5272` |
| `upgrade-enable-modules` | passed | `01a21af1-57ce-7219-ad10-e9aa2737015d` |
| `up-host-bounds` | passed | `01a21af2-e8a9-7231-853f-986fb545de81` |

The six audience cases share one correlation id: they are read from the
running realm in one observation.

## Requirements

| Requirement | The module answers for | Proof |
|---|---|---|
| PLT-07 | Common error model: every refusal and failure in the error envelope of the platform, with codes of the kit list | `tests/test_error_model.py::test_every_status_of_the_registry_is_allowed_for_the_class_of_its_code`, `tests/test_error_model.py::test_unknown_routes_and_methods_answer_with_the_envelope`, `tests/test_error_codes.py::test_the_server_code_emits_only_codes_of_the_kit_list` |
| PLT-12 | Naming rule: callers are registered service accounts and gates of the naming register | `tests/test_service_accounts.py::test_the_service_clients_of_the_installation_are_checked_against_the_register`, `tests/test_service_accounts.py::test_the_registry_does_not_start_with_an_unregistered_caller`, `tests/test_service_accounts.py::test_an_unregistered_client_is_refused_and_leaves_no_journal_entry`, `tests/test_installed_addons.py::test_an_installed_account_belongs_to_its_add_on_only`, `tests/test_installed_addons.py::test_an_unknown_or_foreign_client_still_stops_the_start`, `tests/test_installed_addons.py::test_a_register_the_kit_refuses_is_refused_as_a_whole` |
| PLT-19 | Audit of every use, write, delete and refusal with the correlation id | `tests/test_audit.py::test_every_use_leaves_one_row_with_the_correlation_id`, `tests/test_audit.py::test_a_use_that_cannot_be_recorded_does_not_happen`, `tests/test_audit.py::test_a_refused_call_leaves_a_denied_row`, `tests/test_service_accounts.py::test_every_journal_row_names_a_registered_service_account_or_a_person`, `tests/test_installed_addons.py::test_an_installed_add_on_gets_its_own_keys`, `tests/test_remove_service.py::test_the_journal_holds_one_entry_without_any_secret` |
| PLT-32 | Installation with the real installer, without manual steps, switched off and on again | `joint:install-setup`, `joint:install-start`, `joint:install-healthy`, `joint:pairings-confirmed`, `joint:uninstall-connections`, `joint:upgrade-enable-modules` |
| PLT-35 | Backup and restore of the registry within the platform | `joint:backup`, `joint:restore-connections`, `joint:me-consistent-without-connections` |
| PLT-36 | Pinned image, scanned and published only with the recorded digest | `tests/test_release.py::test_publish_refuses_to_push_before_the_built_digest_matches_the_recorded_one`, `tests/test_ci_pipeline.py::test_every_container_image_is_pinned_by_digest`, `tests/test_scan_gate.py::test_fixable_critical_and_high_findings_fail_and_are_named`, `tests/test_image_packages.py::test_the_final_stage_upgrades_only_recorded_packages_in_their_exact_version` |
| PLT-37 | Release, tag and the entry in the bill of materials | `tests/test_release.py::test_a_tag_of_the_project_version_passes_the_version_and_changelog_checks`, `tests/test_release.py::test_the_recorded_digest_is_read_from_the_annotated_tag`, `tests/test_ci_pipeline.py::test_the_vendored_kit_matches_kit_lock_and_uv_lock`; the candidate is part of the bill of materials cited above |
| PLT-38 | Green CI with every mandatory check | `tests/test_ci_pipeline.py::test_every_mandatory_check_is_a_job_running_its_make_target`, `tests/test_ci_pipeline.py::test_the_live_suites_are_jobs_on_every_release_push_and_pull_request`, `tests/test_ci_local.py::test_a_run_is_green_only_on_a_clean_commit` |
| PLT-39 | Joint end-to-end test of the pairing papaia Me to papaia Connect: positive and negative case, all cases passed, report with digests, duration and correlation ids | `joint:me-connections-reads-granted`, `joint:me-connections-not-yet-paired`, `joint:me-connections-delete-approved`, `tests/test_traceability.py::test_the_document_cites_the_passing_joint_run_of_the_release_candidates` |
| PLT-40 | Licenses of dependencies and images | `tests/test_ci_pipeline.py::test_the_license_is_decided`, `tests/test_ci_pipeline.py::test_the_kit_is_listed_under_its_license_without_a_notice_duty`, `tests/test_ci_pipeline.py::test_the_image_ships_license_and_notice_files` |
| PLT-53 | One source of stored credentials: write-only, used without viewing, the person's mandates listed and ended through Mein Bereich | `tests/test_secret_standard.py::test_no_route_returns_the_clear_value_to_any_role`, `tests/test_catalog.py::test_no_operation_returns_a_credential_and_only_one_takes_it`, `tests/test_use_without_viewing.py::test_the_value_is_in_no_answer_log_or_record`, `tests/test_owner_login.py::test_the_service_refuses_to_hold_the_owner_dsn`, `tests/test_api.py::test_a_person_lists_and_ends_mandates`, `joint:me-connections-reads-granted`, `joint:restore-connections`; Mein Bereich listing and ending a person's mandates: `P31-me-lists-and-ends`, which needs Flow and the Assistant as callers of the registry and runs in the full joint test, not in the run cited here |
| PLT-58 | Mandates: given by choosing a service, limited in time, ended by the person, an ended mandate stays ended | `tests/test_registry.py::test_a_mandate_runs_out_unless_the_person_is_active`, `tests/test_registry.py::test_the_person_ends_the_mandate_but_keeps_the_service`, `tests/test_registry.py::test_an_ended_mandate_stays_ended_when_the_person_comes_back`, `tests/test_api.py::test_an_ended_mandate_stays_ended_after_the_persons_next_request`, `tests/test_db_live.py::test_an_ended_mandate_stays_ended_in_the_database` |
| PLT-65 | Minimum standard of the credential store | `tests/test_secret_standard.py::test_a_key_change_reencrypts_and_the_old_key_opens_nothing`, `tests/test_secret_standard.py::test_an_unknown_field_is_refused`, `tests/test_crypto.py::test_values_open_only_for_their_account_and_target`, `tests/test_catalog.py::test_the_secret_stores_and_their_volumes_are_declared` |
| PLT-70 | Storage statement with retention, categories, controller and legal basis | `tests/test_storage_statement.py::test_the_statement_passes_the_manifest_suite_of_the_kit`, `tests/test_storage_statement.py::test_the_journal_is_kept_180_days_with_its_reason`, `tests/test_storage_statement.py::test_every_category_names_the_operator_as_controller` |
| OPS-08 | Removal of a person who left, by the operator, without her account | `tests/test_remove_person.py::test_the_removal_takes_exactly_the_person_and_her_own_accounts`, `tests/test_remove_person.py::test_the_journal_holds_one_entry_without_any_secret`, `tests/test_db_live.py::test_remove_person_in_the_database` |
| OPS-18 | Approval of targets by the platform's four-eyes setting | `tests/test_four_eyes.py::test_catalog_on_the_proposer_is_refused_and_a_second_person_approves`, `tests/test_four_eyes.py::test_kritis_refuses_the_proposer_with_the_catalog_off`, `tests/test_four_eyes.py::test_a_missing_or_invalid_catalog_means_four_eyes_on` |
| FLO-33 | Use without viewing for the services of the platform (registry side) | `tests/test_sealing.py::test_only_the_key_of_the_call_opens_the_values`, `tests/test_client.py::test_a_service_lists_and_fetches_an_account`, `tests/test_use_without_viewing.py::test_the_hand_over_opens_only_for_the_calling_service` |
| ME-13 | Accounts and mandates managed by the person in Mein Bereich (registry side: listing and ending through papaia Me) | `tests/test_api.py::test_a_person_lists_and_ends_mandates`, `tests/test_registry.py::test_ending_a_mandate_the_account_does_not_have_changes_nothing`, `joint:me-connections-reads-granted`, `joint:me-connections-delete-approved`; the page side, `P31-me-lists-and-ends`, needs Flow and the Assistant as callers of the registry and runs in the full joint test, not in the run cited here |
