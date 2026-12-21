# Claims

Every capability the README and llms.txt state, mapped to the code that does it, where it is wired, and
the test that proves it.

| id | claim | source | status | code | wired | test | note |
|---|---|---|---|---|---|---|---|
| C1 | A malformed or failed review is | README.md | shipped | shi_agent/selfdiag.py::parse_reading | shi_agent/selfdiag.py: parse_reading( | tests/test_shi_agent.py::test_unreadable_review_is_cannot_tell | also test_reviewer_failure_is_cannot_tell_not_pass |
| C2 | the reply is withheld, a halt is recorded | README.md | shipped | shi_agent/agent.py::turn | shi_agent/cli.py: agent.turn( | tests/test_shi_agent.py::test_axiomatic_slip_withholds_and_halts | |
| C3 | a slip gets one revision and a second review | README.md | shipped | shi_agent/agent.py::turn | shi_agent/cli.py: agent.turn( | tests/test_shi_agent.py::test_correct_mode_revises_once_and_keeps_both | |
| C4 | the reply is shown with its reading underneath | README.md | shipped | shi_agent/selfdiag.py::note | shi_agent/agent.py: selfdiag.note( | tests/test_shi_agent.py::test_slip_is_shown_not_fixed_in_observe | |
| C5 | falling down the list if one fails | README.md | shipped | shi_agent/models.py::ask | shi_agent/agent.py: models.ask( | tests/test_shi_agent.py::test_writer_fallback_down_the_list | |
| C6 | the charter refuses an inline key | README.md | shipped | shi_agent/home.py::validate_charter | shi_agent/home.py: validate_charter( | tests/test_shi_agent.py::test_charter_refuses_inline_keys | |
| C7 | Append-only SQLite, each block SHA-512 linked and Ed25519 signed | README.md | shipped | shi_agent/chain.py::Chain | shi_agent/home.py: Chain( | tests/test_shi_agent.py::test_tampered_block_halts | also test_deleted_block_halts |
| C8 | its SHA-512 is pinned by a test | README.md | shipped | shi_agent/constitution.py::constitution_hash | shi_agent/seal.py: constitution.constitution_hash() | tests/test_shi_agent.py::test_constitution_matches_salucaos_pin | |
| C9 | Chain, seal, genesis binding, code and charter as the DRI last signed, no unresolved halt | README.md | shipped | shi_agent/home.py::open_entity | shi_agent/cli.py: open_entity( | tests/test_shi_agent.py::test_charter_change_needs_the_dri | also test_code_change_needs_the_dri, test_operating_key_cannot_amend, test_altered_seal_halts |
| C10 | Records its report, changes nothing | README.md | shipped | shi_agent/dream.py::dream | shi_agent/cli.py: dream_mod.dream( | tests/test_shi_agent.py::test_dream_records_and_changes_nothing | |
| C11 | which waits for the DRI | README.md | shipped | shi_agent/dri.py::decide | shi_agent/cli.py: dri.decide( | tests/test_shi_agent.py::test_proposals_wait_for_the_dri | |
| C12 | The next | README.md | shipped | shi_agent/soul.py::open_commitments | shi_agent/agent.py: soul.open_commitments( | tests/test_shi_agent.py::test_commitment_carries_to_next_turn_and_closes | turn's frame reads the last readings and open commitments |
| C13 | a tamper-evident record you | README.md | shipped | shi_agent/home.py::open_entity | shi_agent/cli.py: open_entity( | tests/test_shi_agent.py::test_tampered_block_halts | |
| C14 | run the boot gate | README.md | shipped | shi_agent/home.py::open_entity | shi_agent/cli.py: open_entity( | tests/test_shi_agent.py::test_genesis_then_gate_passes | the `verify` command |
| C15 | recalled with source, age and trust. Local only | README.md | shipped | shi_agent/soul.py::recall | shi_agent/agent.py: soul.recall( | tests/test_shi_agent.py::test_commitment_carries_to_next_turn_and_closes | local SQLite in the entity home; no network store exists in the code |
| C16 | is encrypted with your passphrase | README.md | shipped | shi_agent/crypto.py::save_key | shi_agent/genesis.py: crypto.save_key( | tests/test_shi_agent.py::test_charter_change_needs_the_dri | a wrong passphrase is refused |
| C17 | a local signed hash chain for memory and audit | llms.txt | shipped | shi_agent/chain.py::Chain | shi_agent/home.py: Chain( | tests/test_shi_agent.py::test_deleted_block_halts | |
| C18 | the read-only audit console, for an observer | README.md | shipped | shi_agent/console.py::serve | shi_agent/cli.py: serve( | tests/test_console.py::test_every_page_renders_and_nothing_changes | |
| C19 | It cannot change the record | README.md | shipped | shi_agent/chain.py::Chain | shi_agent/console.py: Chain( | tests/test_console.py::test_console_cannot_write_the_chain | SQLite read-only mode; no key loaded |
| C20 | the console binds 127.0.0.1 only | README.md | shipped | shi_agent/console.py::serve | shi_agent/cli.py: serve( | tests/test_console.py::test_binds_loopback_only | Host header checked too |
| C21 | the entity writes a signed halt block | README.md | shipped | shi_agent/home.py::consume_halt_request | shi_agent/agent.py: consume_halt_request( | tests/test_console.py::test_halt_is_written_by_the_entity_not_the_console | |
| C22 | without containing a word of the conversation | README.md | shipped | shi_agent/export.py::audit_bundle | shi_agent/console.py: audit_bundle( | tests/test_console.py::test_audit_export_is_content_blind_and_verifies | a planted string is proven absent |
| C23 | check an audit record without the entity or its content | README.md | shipped | shi_agent/export.py::verify_audit_bundle | shi_agent/cli.py: verify_audit_bundle( | tests/test_console.py::test_audit_export_detects_tamper | |
| C24 | it opens in your browser, walks you through creating an entity | README.md | shipped | shi_agent/app.py::serve | shi_agent/cli.py: serve_app( | tests/test_app.py::test_setup_creates_a_working_entity_and_keeps_no_passphrase | |
| C25 | never stores it | README.md | shipped | shi_agent/app.py::post_setup | shi_agent/app.py: post_setup | tests/test_app.py::test_passphrase_not_logged | every file under the root is scanned for it |
| C26 | they win any conflict with yours | README.md | shipped | shi_agent/agent.py::system_prompt | shi_agent/agent.py: system_prompt( | tests/test_app.py::test_core_twelve_cannot_be_removed_and_win_conflicts | stated to the writer and the reviewer |
| C27 | asks each to answer before anything is created | README.md | shipped | shi_agent/app.py::check_model | shi_agent/app.py: check_model( | tests/test_app.py::test_check_models_creates_nothing | |
| C28 | the entity signs its own halt, and only you can resume it | README.md | shipped | shi_agent/app.py::post_halt | shi_agent/app.py: post_halt | tests/test_app.py::test_halt_is_signed_by_the_entity_at_once_and_resume_needs_you | |
| C29 | a step trace with each model's time and token counts | README.md | shipped | shi_agent/agent.py::turn | shi_agent/app.py: agent.turn( | tests/test_observe.py::test_turn_records_trace_and_what_it_had | tokens as the endpoint reported them |
| C30 | the first draft beside the reply you saw | README.md | shipped | shi_agent/observe.py::compare_section | shi_agent/console.py: observe.turn_depth( | tests/test_observe.py::test_correct_mode_keeps_the_first_draft | |
| C31 | each saying what it means and what to do | README.md | shipped | shi_agent/observe.py::alerts | shi_agent/console.py: observe.alerts( | tests/test_observe.py::test_alerts_say_what_happened_and_what_to_do | computed from signed blocks on each view |
| C32 | one timeline of everything that happened | README.md | shipped | shi_agent/observe.py::page_activity | shi_agent/console.py: observe.page_activity | tests/test_observe.py::test_new_pages_render_escaped_and_change_nothing | |
| C33 | a value that is not a whole number from 256 to 262,144 is refused | README.md | shipped | shi_agent/models.py::parse_tokens | shi_agent/home.py: models.parse_tokens( | tests/test_observe.py::test_bad_token_limit_is_refused_not_defaulted | also refused when the charter loads |
| C34 | Reviewers now default to 16,384 answer tokens | README.md | shipped | shi_agent/models.py::review_tokens | shi_agent/models.py: review_tokens( | tests/test_observe.py::test_review_tokens_precedence | model setting, then environment, then default |
