# Differences from ace3's reference dumps

`tests/reference.rs` runs the RDAP module on the domain and the IP address that `tools/ace3/dumps/reference/rdap_analyzer/` has dumps for, with ace3's recorded HTTP exchanges replayed on 127.0.0.1, at the time ace3 ran each lookup. It puts both results into the normal form `ace_testkit::reference` describes, and fails on any difference this table doesn't list, or on a row that no longer matches anything. The dumps were made with ace3 at commit 844e3584.

`rdap_raw_json` is compared as JSON rather than as text: ace3 writes it with Python's `json.dumps` (`", "` and `": "` between items, non-ASCII escaped) and ace-rs with serde_json, and the two hold the same response.

| Dumps | Path | Why |
|---|---|---|
| `*` | `/details/rdap_data` | whoisit's parse of the response, which ace3 stores beside the response itself. Nothing in ace3 reads it but its tests: the summary, the template and the other fields come from the fields the module extracts, which match. ace-rs keeps the response in `rdap_raw_json` and doesn't store a second copy in whoisit's shape. |
| `*` | `/details/whois_data` | python-whois's raw parsed dict, which ace3 stores beside the extracted fields. Nothing in ace3 reads it but its tests: the summary, the template and the other fields come from the extracted fields (`domain_name`, `registrar`, `name_servers`, `emails`, dates), which match. Both dumps have it null. |
| `*` | `/details/whois_raw_text` | Raw WHOIS text, which ace3 stores only on WHOIS fallback; ace-rs populates the shared registration fields without adding a separate raw-text field to `RdapAnalysis`. Both dumps have it null. |
| `*` | `/details/not_found` | ace3 added the key after these dumps were made (`2b9fcd2c`, where a registry's "domain not found" stopped being an error): its details now hold `not_found`, null unless the registry said the domain doesn't exist. The port writes it, null on both lookups, and the dumps, made at `844e3584`, have no such key. The dumps aren't remade: `tools/ace3/trees/make-trees` replays their recording to every sample, and a new one would move every tree's lookup. `tests/lookups.rs` checks the answer for a domain the registry doesn't know, and the trees compare the key on every sample. |
| `*` | `/details/error` | ace3 moved the key out of its details after these dumps were made (`2b9fcd2c`): a failed lookup's reason is `Analysis.error` now, and the result's error here. The dumps, made at `844e3584`, still hold `error` in their details, null on both lookups; the port's details have no such key, and neither result has an error. The dumps aren't remade, for the reason in the row above. `tests/lookups.rs` checks a failed lookup's error, and the trees compare it on every sample. |

## Behaviour the dumps don't exercise

These depart from ace3:

- When an RDAP server or bootstrap cannot be reached, or answers 429, 502, 503 or 504, ace-rs tries WHOIS fallback first (when enabled for a domain); if WHOIS also cannot answer, the task fails as unavailable so it runs again later (PLAN.md 1.20), whereas ace3 records the combined error on the analysis.
- WHOIS fallback uses a bounded port-43 client (RFC 3912) instead of python-whois, and skips WHOIS on IP addresses (all five RIRs serve RDAP). `tests/whois.rs` covers `.edu`, `.de`, thin-registry `.com` referrals, authoritative not-found, and combined failures offline.
- whoisit picks one of a TLD's RDAP servers at random; ace-rs takes the first HTTPS one, as icann-rdap-common's `get_preferred_url` does.
- When a response has no `self` link, ace3 names the registry instead (`rir`, from the bootstrap data); ace-rs leaves `rdap_service_url` empty.
- The public suffix list is the snapshot tldextract 5.4.0 ships (2025-04-07). ace3's tldextract fetched the live list when the dumps were made.
- Dates are read as RFC 3339, with or without an offset. whoisit uses dateutil's fuzzy parser, which reads more forms.
