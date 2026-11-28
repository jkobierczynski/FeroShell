# Patched dependencies

Only used by the phase 2 gpui prototype (`crates/spike-gpui`). Remove this
directory and the `[patch.crates-io]` section if gpui is not chosen.

## xattr 0.2.3 (MIT OR Apache-2.0)

Pulled in by `gpui 0.2.2` → `gpui_http_client` → `zed-async-tar`. It does not
compile with libc ≥ 0.2.181, which removed the deprecated Linux alias
`libc::ENOATTR`. The only change is in `src/sys/mod.rs`: on Linux and Android
use `libc::ENODATA` (the value the alias always had); other platforms are
unchanged. Upstream `xattr` 1.x has the fix but is semver-incompatible.
