# Sync schema migration v1 to v2

Sync is object-level E2EE. SQLite files, WAL files, and runtime caches are not valid object types. Adjacent migrations preserve the object id and version vector and re-encrypt payloads when the algorithm changes.
