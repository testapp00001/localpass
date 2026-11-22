# LocalPass KeePass parser patch

This is the source from the crates.io `keepass` 0.15.2 archive, SHA-256
`83630a8882d1f2a8c03ee00911b67904c1b878daf1d51efe3fed133d20fc9b87`.
The MIT license is included. The workspace's Cargo patch selects this copy.

The changes cap input, KDF work, aggregate decompression (including KDBX3
attachments), XML depth and record counts. When updating, compare against the
new registry archive, reapply the limits still needed, and run `cargo test -p
lp-import`. Review upstream KeePass advisories when updating project dependencies
because the lockfile identifies this copy as a path dependency.
