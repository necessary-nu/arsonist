# Crabapple: macOS execution backend

These are planned requirements. The Linux implementation does not satisfy
them. Arsonist remains the CI orchestrator; Crabapple is its Apple VM
executor. Only macOS guests on Apple silicon hosts are in scope.

The companion [design](../design/crabapple.md) records component ownership,
unresolved platform questions and the evidence needed to choose confinement.

## Ownership and host integration

> [spec:ars:req:crabapple.boundary]
> Arsonist MUST retain ownership of pools, scheduling successive slot boots, image
> provisioning and publication, host/guest compatibility policy, network
> isolation policy, cache policy and credential brokering. Crabapple MUST
> consume one prepared boot and execute its VM using Virtualization.framework.
> It MUST NOT operate a separate image registry, scheduler or credential store.

> [spec:ars:req:crabapple.host.platform]
> The Apple backend MUST run on supported Apple silicon macOS hosts and boot
> macOS guests. Arsonist MUST select the backend explicitly from validated
> configuration and reject unavailable backends. Platform separation MUST
> preserve existing Linux configuration defaults and Firecracker job behavior.

> [spec:ars:req:crabapple.host.compatibility]
> Arsonist MUST check a prepared macOS image's recorded hardware model and
> OS requirements against the host before exposing a worker for a job.
> Crabapple MUST also validate the concrete VM configuration, including CPU,
> memory and devices, through the framework before starting it. Unsupported
> combinations MUST report an actionable failure without weakening isolation.

> [spec:ars:req:crabapple.host.service]
> Arsonist MUST supervise Apple slots noninteractively through the installed
> macOS service configuration, including boot-time startup, logs, configuration
> reload, slot removal and binary replacement between jobs. Installation and
> reconciliation MUST be repeatable and preserve an active job's pinned inputs.

## Provisioned images

> [spec:ars:req:crabapple.images.bundle]
> Arsonist's image pipeline MUST publish an immutable, complete macOS image
> generation containing its boot disk, compatible auxiliary-storage template,
> serialized hardware model and provenance/compatibility metadata. Publication
> MUST expose a generation only after validation succeeds. Running boots MUST
> retain their selected generation when the current image changes.

> [spec:ars:req:crabapple.images.clone]
> For each boot, Arsonist MUST prepare private writable copies of the macOS
> boot disk and auxiliary storage from one consistent image generation, and
> supply that VM's distinct machine identifier. Writes MUST preserve the
> published source and sibling boots. Copy-on-write cloning MAY be used when
> supported; a copy fallback MUST preserve the same ownership and isolation.
> Hardware model, identity and auxiliary storage MUST remain consistent for
> the lifetime of that VM.

## Executor and guest contract

> [spec:ars:req:crabapple.executor.process]
> One Crabapple process MUST own at most one VM and one boot identity. It MUST
> run without an interactive UI and terminate after that VM reaches a terminal
> state. It MUST NOT recycle a running process into the next job's executor.

> [spec:ars:req:crabapple.executor.config]
> Crabapple MUST accept a bounded, versioned configuration identifying the
> prepared boot, its resource limits, approved disk resources, platform data
> and communication endpoints. It MUST reject malformed configuration,
> unsupported versions, missing resources and unapproved device attachments
> before starting the VM. Resource access MUST be restricted to the resources
> assigned by Arsonist and the documented framework runtime dependencies.

> [spec:ars:req:crabapple.executor.control]
> Each control session and event MUST identify its boot and authenticate its
> endpoint using host-issued boot-scoped authority or an equivalent trusted
> endpoint binding. A boot identifier alone MUST NOT grant access. The protocol MUST
> distinguish VM startup, guest readiness, job completion and VM termination,
> and expose errors to Arsonist. A stale event or command from another boot
> MUST NOT authorize work or mutate the current boot. Replayed messages and
> copied boot identifiers MUST be rejected. A VM-start callback alone
> MUST NOT make a worker ready for CI.

> [spec:ars:req:crabapple.guest.protocol]
> A macOS guest bootstrap component MUST establish a versioned, boot-bound
> control channel before accepting job configuration. Arsonist MUST validate
> its readiness, authenticated endpoint binding and supported protocol before
> releasing guest-intended credentials. Shared images MUST NOT contain reusable
> bootstrap authority. The transport MUST work for the supported macOS guest versions;
> generic framework socket availability alone is insufficient validation.

> [spec:ars:req:crabapple.guest.job]
> The macOS guest MUST run one Buildkite agent with disconnect-after-job
> behavior, the configured environment and arguments, and the intended cache
> and file inputs. It MUST report readiness, agent completion and startup
> errors separately. The managed bootstrap MUST launch that agent only once
> per boot identity, including across guest reboots or bootstrap restarts,
> reject settings that spawn additional workers or defeat one-job operation,
> and support Arsonist's drain request. Buildkite dispatches the job. This
> contract does not claim that arbitrary job code holding a reusable CI token
> is prevented from registering another agent independently.

## Confinement and isolation

> [spec:ars:req:crabapple.confinement.identity]
> Arsonist MUST launch Crabapple under an unprivileged slot identity with an
> enforced, documented confinement policy before processing guest-controlled
> input. Launch MUST fail closed if signing, required entitlements, identity
> setup or confinement cannot be established. Virtualization permission alone
> MUST NOT be accepted as proof of confinement.

> [spec:ars:req:crabapple.confinement.resources]
> A compromised executor MUST be denied access to Arsonist's host credentials,
> sibling slots' private files and processes, and host data outside its approved
> resources. It MUST NOT acquire an independent network path that bypasses
> Arsonist's policy. Environment, inherited descriptors, temporary files and
> framework helpers MUST be included in the documented boundary. Every grant
> needed by the installed headless service MUST be justified and tested.

> [spec:ars:req:crabapple.isolation.network]
> Arsonist MUST enforce the configured guest network policy before the VM
> starts sending traffic. Default policy MUST permit intended egress while
> denying new guest connections to the host and sibling guests. Egress MUST
> be restricted to the selected uplink; other host routes, such as a VPN,
> MUST NOT become implicitly reachable. Crabapple
> MUST attach only the endpoint assigned to its boot; it MUST NOT create
> independent NAT or bridged networking. Address spoofing and IPv6 MUST NOT
> provide a bypass; unsupported network families MUST be denied explicitly.

> [spec:ars:req:crabapple.isolation.freshness]
> A subsequent job MUST NOT observe the preceding boot's mutable root,
> auxiliary state, bootstrap secrets, temporary files or executor state.
> Sibling VMs MUST NOT modify or inspect each other's private state. This
> includes writable state outside the VM bundle, such as a sandbox container.
> Explicitly configured caches are the sole persistence exception defined here.

> [spec:ars:req:crabapple.isolation.signing]
> OpenBao authentication material and host signing authority MUST remain in
> Arsonist's host broker, outside both the executor and the guest. The optional
> guest signing channel MUST be bound to the current boot and revoked when it
> ends or loses ownership. The broker MUST authenticate the boot's endpoint
> binding; a supplied boot identifier is insufficient. Already-connected channels MUST NOT remain usable
> by a terminated boot or authorize its replacement. This does not prohibit
> guest-intended CI credentials explicitly supplied for that job.

> [spec:ars:req:crabapple.isolation.cache]
> Persistent caches MUST be explicit, separately owned resources governed by
> Arsonist's cache policy. The backend MUST preserve configured reset behavior
> and prevent access from other slots. The configuration and documentation
> MUST identify the jobs sharing a cache as a trust boundary: persisted cache
> contents are not fresh job state and can carry malicious modifications.

## Ending a boot

> [spec:ars:req:crabapple.lifecycle.drain]
> The first graceful stop MUST prevent further job acceptance and let the
> current job finish through the guest agent's drain mechanism. A forced stop
> MUST terminate the VM without waiting for that job. VM power-off and guest
> drain MUST be distinct operations. A stop observed before launch MUST suppress
> that launch. Stop requests and guest responses MUST apply only to their boot.

> [spec:ars:req:crabapple.lifecycle.recovery]
> Loss of the controlling session, executor failure, startup timeout or host
> supervisor restart MUST trigger reconciliation of the affected boot. Arsonist
> MUST revoke its network and broker grants under Arsonist's control and terminate or prove the
> absence of its executor and VM before reusing the slot. Ambiguous ownership
> MUST quarantine the slot. Delayed cleanup MUST NOT delete a replacement
> boot's resources.

> [spec:ars:req:crabapple.lifecycle.dispose]
> Before releasing a slot for its next job, Arsonist MUST establish that the
> old VM and executor have stopped, revoke their communication grants, and
> remove their private job-visible writable state. The immutable image generation
> and explicitly retained cache resources MAY survive. Supervisor-owned logs,
> ownership/cleanup records and service identities MAY persist when they contain
> no bootstrap secrets and cannot be accessed by jobs. Failed disposal MUST
> keep the slot unavailable until reconciliation succeeds. Disposal MUST be
> safe to retry after interruption.

Grant revocation is limited to authority controlled by Arsonist. It does not
claim to revoke external uses of a reusable CI credential already copied by
job code; credential lifetime and scope remain explicit provisioning policy.

## Verification standard

All tests run as the current unprivileged user. The test workflow must not
request administrator authentication, run as root, create system accounts,
or install system services. A property that cannot be exercised within
those permissions remains unverified; privileges must not be expanded to
obtain a passing result.

Every `crabapple.confinement.*`, `crabapple.isolation.*` and
`crabapple.lifecycle.*` rule requires `/test/e2e` assertions against real
macOS VMs on Apple silicon. Run the installed, signed headless service under
its actual identity and grants. Unit tests, mocked framework callbacks,
Linux guests and tests skipped because hardware is unavailable do not meet
this requirement.

Exercise simultaneous siblings and sequential jobs, boot disk and auxiliary
storage writes, host-secret and process-access probes, stale control events,
existing signing connections, allowed egress controls, denied host/sibling
traffic, graceful and forced stops, control loss, executor death, and
supervisor restart. Record the host/guest OS and hardware model, executable
identity, entitlements, confinement grants, actual assertions and cleanup
observations. Include a reachable non-uplink destination, replayed readiness,
copied boot identifiers and bootstrap restart in the assertions. An annotated
test that did not run is not an execution result.
