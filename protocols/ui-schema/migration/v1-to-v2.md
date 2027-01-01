# UI schema migration v1 to v2

The v1 semantic primitive set and token fields are immutable. Future migrations add a new version and map each primitive explicitly. Unknown primitives are rendered by the runtime as an accessible fallback and are never executed as arbitrary markup.
