# Security maintenance

## Rust dependency advisories

> [spec:ars:req:security.dependencies]
> The locked production Rust dependency graph MUST contain no known RustSec
> vulnerability or yanked release. CI MUST run an advisory check against the
> lockfile. An exception for an unreachable or development-only advisory MUST
> name the advisory, dependency edge, affected build conditions, enforced
> workaround and removal condition; a broad exclusion of development
> dependencies is not sufficient.
