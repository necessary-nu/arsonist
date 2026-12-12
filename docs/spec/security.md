# Security maintenance

## Rust dependency advisories

> [spec:ars:req:security.dependencies]
> The locked production Rust dependency graph MUST contain no known RustSec
> vulnerability or yanked release. CI MUST run an advisory check against the
> lockfile. An exception for an unreachable or development-only advisory MUST
> name the advisory, dependency edge, affected build conditions, enforced
> workaround and removal condition; a broad exclusion of development
> dependencies is not sufficient.

## Cryptography provider

> [spec:ars:req:security.ring-ban]
> The production dependency graph MUST NOT contain the `ring` crate on any
> target; aws-lc-rs is the only cryptography provider. CI MUST enforce this
> against the lockfile.

> [spec:ars:req:security.licenses]
> Every dependency MUST be usable under a permissive licence: one that
> allows use, modification and redistribution without a copyleft
> obligation. A GPL-family licence (GPL, LGPL, AGPL) MAY appear only as one
> alternative of a choice that also offers a permissive one. CI MUST
> enforce this against the lockfile.
