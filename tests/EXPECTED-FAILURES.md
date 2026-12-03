# Known failures on production base `ea023673`

Each row is one test method with one failing case. Set `GHM_XFAIL_OFF=1` to run the assertions as ordinary tests. An unexpected success fails the default suite.

| Test id | Case | Issue | Observed behavior | Remove the marker when |
| --- | --- | --- | --- | --- |
| `test_policy.PolicyTests.test_T30_tree_order_must_be_canonical` | Entries `z-last` then `a-first` | `ISSUE-DRAFT-03` | The keyed parser accepts an unsorted tree. | The parser raises `ObjectError` for unsorted entries. |
| `test_policy.PolicyTests.test_T32_space_indented_agent_trailer_is_refused` | Space before `Agent:` | `ISSUE-DRAFT-06` | Metadata validation accepts the body. | Validation refuses the indented trailer. |
| `test_policy.PolicyTests.test_T32_tab_indented_agent_trailer_is_refused` | Tab before `Agent:` | `ISSUE-DRAFT-06` | Metadata validation accepts the body. | Validation refuses the indented trailer. |
| `test_policy.PolicyTests.test_T32_space_indented_forge_action_trailer_is_refused` | Space before `Forge-Action:` | `ISSUE-DRAFT-06` | Metadata validation accepts the body. | Validation refuses the indented trailer. |
| `test_policy.PolicyTests.test_T32_tab_indented_forge_action_trailer_is_refused` | Tab before `Forge-Action:` | `ISSUE-DRAFT-06` | Metadata validation accepts the body. | Validation refuses the indented trailer. |
| `test_requests.RequestTests.test_T33_source_owner_change_fails_constant_check` | Patch `constants.OWNER` and call `assert_constants()` | `ISSUE-DRAFT-07` | The check succeeds using the imported owner. | The check raises `MintError` when the source owner changes. |
| `test_requests.RequestTests.test_T33_source_permissions_change_fails_constant_check` | Patch `constants.TOKEN_PERMISSIONS` and call `assert_constants()` | `ISSUE-DRAFT-07` | The check succeeds using the imported permissions. | The check raises `MintError` when the source permissions change. |
| `test_requests.RequestTests.test_T33_source_owner_change_blocks_token_post` | Patch `constants.OWNER` and submit a request | `ISSUE-DRAFT-07` | The request makes one token POST. | The request raises `MintError` before any token POST. |
| `test_requests.RequestTests.test_T33_source_permissions_change_blocks_token_post` | Patch `constants.TOKEN_PERMISSIONS` and submit a request | `ISSUE-DRAFT-07` | The request makes one token POST. | The request raises `MintError` before any token POST. |
| `test_unpacker.GitBundleTests.test_T35_unpacker_rejects_symlink` | `fixture-link` (mode `120000`) | `ISSUE-DRAFT-08` | The unpacker publishes a manifest. | The unpacker publishes a refusal instead of a manifest for this mode. |
| `test_unpacker.GitBundleTests.test_T35_unpacker_rejects_gitlink` | `fixture-reference` (mode `160000`) | `ISSUE-DRAFT-08` | The unpacker publishes a manifest. | The unpacker publishes a refusal instead of a manifest for this mode. |
| `test_unpacker.GitBundleTests.test_T35_unpacker_rejects_case_collision` | `Note.txt` and `note.txt` | `ISSUE-DRAFT-08` | The unpacker publishes a manifest. | The unpacker publishes a refusal for the case collision. |
| `test_unpacker.HandoffTests.test_T36_no_symlinked_objects_directory` | Symlink at `out/<id>/objects` | `ISSUE-DRAFT-09` | The reader follows the directory symlink and returns the blob. | The reader raises `Refuse("handoff_file")` on the directory symlink. |
