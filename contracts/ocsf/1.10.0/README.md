# OCSF 1.10.0, vendored subset

Read by `tools/test_ocsf_strict.py` and `tools/ocsf_server_crosscheck.py`. Written only by
`tools/ocsf_schema_pin.py --update`; do not edit by hand, the test pins the sha256 of both files.

| File | From | Changed |
|---|---|---|
| `schema-export-v2.json` | <https://schema.ocsf.io/1.10.0/export/v2/schema> | a subset, keys sorted |
| `data-types.json` | <https://schema.ocsf.io/1.10.0/api/data_types> | keys sorted |

The subset holds the classes that the frozen
[WP0 table](../../../docs/design/proposals/2026-12-ocsf-conformance/wp0-mapping.md) names, today and proposed, and every
object they reach. Each class and object in it is unchanged; the other classes and objects, the attribute dictionary and
the categories are left out.

## Is it the schema of the 2026-12-04 measurement?

| Download | sha256 of the bytes, 2026-12-04 | sha256 of the bytes, 2026-12-24 | sha256 of the content (sorted keys), 2026-12-24 |
|---|---|---|---|
| export | `66bfcbc7d92861b2c5614526317d73f389928747edbe420f4ff24bc43dc042ec` | `023056505936867068131190ae07fd6d77275beed507b4c96d3b077140025295` | `2cc1dd82e83a823b113142a0d513ddb9832d2b45478be40083634b4f292e5e7e` |
| data types | `3cf2f5f4823cfcc4be50f09cd3c2a805212f84c941bf41ed4d2bbd82032f31cb` | `5f44e63153f8158e102670031cb952ba8823ef6399c16a5446dd6bac234d13f2` | `05ba586cc9ba389778165cc345e5231104bc94188c2201874baf2d114eecf600` |

The official server writes JSON keys in an order that is not fixed, so the bytes changed.

- **Data types: the same content, proven.** Written without spaces and in the key order below, the 2026-12-24 content has
  exactly the sha256 of 2026-12-04. `tools/test_ocsf_strict.py` repeats this from the vendored file on every run
  (`types_2026_12_04` in `tools/ocsf_schema_pin.py`).
  - Types: `boolean_t`, `float_t`, `integer_t`, `json_t`, `long_t`, `string_t`, `bytestring_t`, `datetime_t`, `email_t`,
    `file_hash_t`, `file_name_t`, `file_path_t`, `hostname_t`, `ip_t`, `mac_t`, `port_t`, `process_name_t`,
    `resource_uid_t`, `subnet_t`, `timestamp_t`, `url_t`, `username_t`, `uuid_t`, `reg_key_path_t`.
  - Keys inside each type: `values`, `type`, `description`, `url`, `range`, `regex`, `extension`, `references`,
    `extension_id`, `caption`, `max_len`, `type_name`, `observable`.
- **Export: the same for FENGARDE's events, not proven beyond them.** `measure_gaps.py` with the 2026-12-24 files gives
  exactly the committed results of 2026-12-04 (on `c77b5fb2`) and 2026-12-23 (on `891030c6`), attribute by attribute.
  Whoever still has the file of 2026-12-04 can settle it: `python tools/ocsf_schema_pin.py --from-files EXPORT
  DATA_TYPES` refuses other content and otherwise writes these two files again, byte for byte.

## Licence

OCSF is Copyright © OCSF a Series of LF Projects, LLC and licensed under Apache-2.0, like this repository (`LICENSE`).
`NOTICE` is the file of that name from <https://github.com/ocsf/ocsf-schema> at tag `1.10`. FENGARDE is not affiliated
with or endorsed by OCSF. That this schema is here is no claim that FENGARDE's events are valid against it: see
[ocsf-classes.md](../../ocsf-classes.md).
