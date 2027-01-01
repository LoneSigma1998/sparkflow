# Control plane migration v1 to v2

Version negotiation is explicit. A peer must select a common major version and a supported minor version. Session tokens are single-use and scoped to one launch. New fields must use a new protocol version when their semantics cannot be safely ignored.
