# Releasing FeroShell

## The update key (once)

Help › Check for updates trusts only update files signed with the
project's Ed25519 key. Until the key exists, the menu items are greyed out
and releases carry no update file. To make the key, on your own computer
(OpenSSL 3):

```sh
openssl genpkey -algorithm ed25519 -out feroshell-update-key.pem
openssl pkey -in feroshell-update-key.pem -pubout -outform DER | tail -c 32 | base64
```

1. Put the whole contents of `feroshell-update-key.pem` (the `-----BEGIN
   PRIVATE KEY-----` block) in the repository secret
   `UPDATE_SIGNING_KEY` (Settings › Secrets and variables › Actions).
2. Put the base64 line the second command printed in
   `crates/update/update-key.pub` and commit it.
3. Keep the `.pem` file offline (a password manager): with it anyone can
   sign an update file that FeroShell trusts. A lost key means a new one
   and a release with the new public key; older releases then no longer
   see updates.

## A release

1. Bump `version` in the root `Cargo.toml` (`[workspace.package]`) and
   update `Cargo.lock` (`cargo update -w`).
2. Merge, then tag the merge commit `vX.Y.Z` and push the tag.

The release workflow builds Linux, macOS and Windows, checks the tag
against the version, and publishes the GitHub release with the downloads,
`SHA256SUMS` and, with the key set, `update.txt` and `update.txt.sig`:

```text
FeroShell update 1
version X.Y.Z
released YYYY-MM-DD
url https://github.com/jkobierczynski/FeroShell/releases/tag/vX.Y.Z
```

It checks the signature with the public key in the tree before it
publishes (`cargo run -p feroshell-update --example verify -- update.txt
update.txt.sig`), so a key and public key that do not match fail the
release instead of reaching users.
