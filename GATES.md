# Acceptance gates: an MCP server behind a cloud identity provider

Ledger for [mcp-gate-lab](README.md). Write-up: https://chapter87.net/blog/an-mcp-server-that-checks-who-is-holding-the-token/

Every gate is a command whose output has to contain a success token that only a passing run
prints (exit 0 **and** the expected text). No hand-ticked boxes. **22/22 met** in the lab's own
ledger, each with a signed receipt; the table below is that ledger with the lab paths taken out.

The detection gates are positive controls: they do the thing the rule is meant to catch, against
throwaway users, and then require the alert in the SIEM.

| # | Outcome | Check | Success token | Met |
|---|---------|-------|---------------|-----|
| G0 | this ledger states outcomes that can fail | `gate-lint GATES.md` | `LINT OK` | yes |
| G1 | the MCP server answers, refuses a request without a token, names its identity provider in its resource metadata, and lists three tools to an authorized agent | `./chk.sh health` | `MCPGATE_HEALTH_OK tools=3 unauthenticated=401 metadata=names_the_identity_provider` | yes |
| G2 | every decision the gate makes passes its offline tests, and every bug planted in the gate is caught by a test | `./chk.sh tests` | `/GATE_TESTS_OK ran=\d+ planted_bugs_caught=(\d+)\/\1/` | yes |
| G3 | measured: the SDK's bearer authentication alone runs the tool for a token issued for another resource (default settings) and for a stolen key-bound token (any settings); behind the gate both are refused and the owner still gets in | `./chk.sh sdk-alone` | `SDK_ALONE_MEASURED sdk_default_other_audience=ran sdk_resource_check_other_audience=refused sdk_resource_check_stolen_bound_token=ran with_gate_stolen_bound_token=refused with_gate_owner=ran` | yes |
| G4 | the identity provider gives the reader agent one scope and refuses everything else it asks for, gives the responder two, issues 5-minute tokens, and will not issue a token without a proof-of-possession key | `./chk.sh idp-policy` | `/IDP_POLICY_OK reader_scopes=1 reader_asked_for_more=refused_5_of_5 responder_scopes=2 token_lifetime=300s key_bound=yes token_without_key=40[01]/` | yes |
| G5 | the SDK's own MCP client initializes, lists tools and calls one through the gate with a key-bound token | `./chk.sh sdk-client` | `SDK_CLIENT_OK official_client=initialize+list_tools+call_tool key_bound_token=accepted audit=100781` | yes |
| G6 | the chain: six pushes raise the previous build's 100763, the reader agent sees exactly six through MCP (100781), the responder agent disables the token through MCP (100782), and the next push is not sent | `./chk.sh wz-chain` | `WZ_CHAIN_OK pressure=100763 reader_saw_pushes=6 audit_read=100781 responder_disabled=1 audit_write=100782 push_after_response=not_sent alerts_name_each_agent=yes` | yes |
| G7 | a request with no token is refused and raises Wazuh rule 100783 | `./chk.sh wz-no-token` | `WZ_NO_TOKEN_OK http=401 rule=100783` | yes |
| G8 | the reader agent calling the write tool is refused, the token it aimed at stays active, and Wazuh rule 100784 names the agent and the tool | `./chk.sh wz-scope` | `WZ_SCOPE_OK tool=refused token_still_active=yes rule=100784 names_agent_and_tool=yes scope_at_idp=refused` | yes |
| G9 | a valid token without its key is refused three ways (as bearer, without a proof, with the thief's own key), raises Wazuh rule 100785 naming whose token it was, and the owner is not locked out | `./chk.sh wz-stolen` | `WZ_STOLEN_OK as_bearer=401 without_proof=401 thiefs_own_key=401 rule=100785 names_victim_client=yes owner_still_works=yes` | yes |
| G10 | a captured proof is refused when sent twice, when made for another server, and when old, raising Wazuh rule 100786 | `./chk.sh wz-replay` | `WZ_REPLAY_OK same_proof_twice=401 proof_for_another_server=401 old_proof=401 rule=100786` | yes |
| G11 | a valid token the same tenant issued to the same client for another resource, with a valid proof, is refused and raises Wazuh rule 100787 | `./chk.sh wz-other` | `/WZ_OTHER_RESOURCE_OK http=401 reason=wrong-(issuer\|audience) rule=100787 same_tenant=yes same_client=yes valid_proof=yes/` | yes |
| G12 | self-signed, unsigned and scope-edited tokens are refused and raise Wazuh rule 100788 | `./chk.sh wz-forged` | `WZ_FORGED_OK self_signed=401 unsigned=401 scope_edited=401 rule=100788` | yes |
| G13 | a token is accepted when fresh and refused once its five minutes are over (rule 100788) | `./chk.sh wz-expired` | `WZ_EXPIRED_OK fresh=200 after_five_minutes=401 rule=100788 lifetime=300s` | yes |
| G14 | ten refusals from one address raise the probing rule 100789 | `./chk.sh wz-probe` | `WZ_PROBE_OK refusals=10 rule=100789` | yes |
| G15 | the server's container is read-only, unprivileged, holds one mount and none of seven foreign secrets; its database role reads four columns; its MFA admin account can disable a token and is refused ten other actions | `./chk.sh isolation` | `/MCPGATE_ISOLATED container=read-only,no_capabilities,not_root,1_mount,loopback_port foreign_secrets=0_of_7 db_role=4_columns_read_only mfa_admin=disable_only\(10_other_actions_refused,0_tokens_listable\)/` | yes |
| G16 | no token, proof or downstream password used in this run is in the SIEM's alerts or the server's log | `./chk.sh no-secrets` | `MCPGATE_NO_SECRETS_OK searched=8 values hits=0 jwt_shaped_strings=0 places=siem_alerts,server_log control_search=found` | yes |
| G17 | after its container is killed the service comes back by itself, and a proof captured before the restart is refused after it | `./chk.sh restart` | `MCPGATE_RESTART_OK came_back_by_itself=yes proof_from_before_restart=401 fresh_request=200 rule=100786` | yes |
| G18 | fireup.sh starts the build and re-runs this ledger, the bring-up really runs, and its status shows the server healthy | `./chk.sh fireup` | `MCPGATE_IN_FIREUP rows_ok=1 start=wired verify=wired bring_up=MCPGATE_UP` | yes |
| G19 | the earlier builds still pass, the lab administrator kept its rights after admin policies were introduced, and nothing is left behind | `./chk.sh regress` | `MCPGATE_REGRESS_OK privacyidea_own_check=ok push_lab=ok lab_admin_rights=intact admin_policies=2 leftover_tokens=0 leftover_users=0` | yes |
| G20 | the public repository is PUBLIC and a fresh anonymous clone carries none of the lab's private markers, in files or history | `publish-check.sh repo chapter87/mcp-gate-lab` | `/REPO_OPSEC_CLEAN chapter87\/mcp-gate-lab files=\d+ marker_classes_checked=14 history_hits=0 secret_files_tracked=0 commits_searched=\d+ binary_files=0/` | yes |
| G21 | the blog post is live and its source carries none of the lab's private markers | `publish-check.sh blog an-mcp-server-that-checks-who-is-holding-the-token an-mcp-server-that-checks-who-is-holding-the-token.md` | `/BLOG_LIVE_CLEAN \/blog\/an-mcp-server-that-checks-who-is-holding-the-token\/ http=200 marker_classes_checked=14/` | yes |
