# Legacy slug fixture

A slug in Grafeo's WAL-directory format, as written by Grafeo 0.5.42. Grafeo 0.6 cannot create this format, so the
`storage_migration` tests copy it.

It holds a `_registry.db` with two layers, `shared` and `alice`, whose filenames are rewritten to the `.db` form. It also
holds the two `<md5>.db` layer databases, each with one `Memory` node, and a `_timeline.db` with one entry.

It was made by running elastane's registry code against `grafeo =0.5.42`, with `GrafeoDB::open` on each `.db` path and a
clean drop. Only the `wal/wal_00000000.log` files are kept. Empty `.spill` directories were left out.
