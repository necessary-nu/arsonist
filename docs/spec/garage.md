# Garage

Garage is an S3 object store that runs as one node or as a cluster of
nodes in several zones. Arsonist ships Garage as stacks with a setup job
beside them, so that any application on arsonist can have an object store
without setting Garage up itself. The Garage-specific logic, such as
layouts, keys and buckets, lives in a setup program of its own, built into
its own image. The arsonist binary never calls Garage's admin API. The
[design](../design/garage.md) describes the mechanics, and the
[decision](../../plan/decisions/garage.md) records why.

## The setup program

> [spec:ars:def:garage.setup]
> `garage-setup` is a program built from `crates/garage-setup`, apart from
> arsonist and never linked into it. Its `setup` command runs as a job
> beside one Garage node. It holds that node's admin token and reaches that
> node's admin API alone. Its `node-key` command makes a node's key on a
> host before the node first starts.

A deployment states what it wants of Garage in one setup file, the same
on every host of a cluster. The file lists the cluster's nodes, the S3
keys, and the buckets with the rights each key holds on them. A single
node lists no nodes, because it lays itself out.

> [spec:ars:syn:garage.setup.file]
> The setup file is TOML with three optional parts:
> - `[[node]]` tables, one for each node of a cluster, in order, each with
>   `name`, `id`, `zone` and `capacity`;
> - `[keys.<name>]` tables, each with `id_file` and `secret_file`;
> - `[buckets.<name>]` tables, each mapping key names to lists of rights,
>   drawn from `read`, `write` and `owner`.
>
> A relative `id_file` or `secret_file` resolves against the setup file's
> directory. A `capacity` is a whole number of bytes, or a whole number
> with a decimal unit (K, M, G, T) or a binary one (Ki, Mi, Gi, Ti), each
> with or without a trailing B.

> [spec:ars:req:garage.setup.file]
> `setup` MUST refuse a setup file, before it calls Garage, when:
> - it has an unknown field;
> - a node's name is not a pool name, or its `id` is not 64 lowercase hex
>   digits;
> - two nodes share a name or an ID;
> - a zone is empty or holds a control character;
> - a capacity is under 1024 bytes or has another unit;
> - a key's name is not a pool name, or two keys have one key ID;
> - a key's ID file is empty;
> - a key's secret file is empty, or is not a regular file private to its
>   owner;
> - a bucket's name is not 3 to 63 lowercase letters, digits and hyphens,
>   beginning and ending with a letter or digit;
> - a bucket gives a key no right, gives an unknown right, or names a key
>   the file has no table for.
>
> It MUST equally refuse an admin token file that is empty or not private.
> No refusal, output or log line of `garage-setup` may carry a secret or
> the admin token.

> [spec:ars:req:garage.setup.node-key]
> `garage-setup node-key FILE` MUST make a node key in FILE when no file is
> there: an Ed25519 key as Garage keeps it, 32 random bytes of seed and
> then their public key, in a new file private to its owner. When FILE
> exists, it MUST read the key and MUST NOT change the file. Either way it
> MUST print the node's ID, the public key in lowercase hex. It MUST refuse
> a file that others may read, or whose public half is not its seed's.

A cluster's nodes each run a setup job. Two nodes that each applied a
first layout would leave the cluster with two layouts of one version,
which Garage never reconciles. Two nodes that each created one global
bucket name would race. So only the node the file lists first writes what
the whole cluster shares. Garage's configuration names no peer, so each
job connects its node to the others.

> [spec:ars:req:garage.setup.cluster]
> With `[[node]]` tables, `setup` MUST:
> - refuse, before any change, when its node's ID is not one the file
>   lists;
> - connect its node to every other node at `<id>@<name>:<rpc port>`, and
>   dial again those it has not reached while it waits;
> - on the first-listed node, when Garage holds no layout, stage exactly
>   the file's nodes, zones and capacities and apply them as layout
>   version 1, refusing first any staged change the file does not ask for;
> - on every other node, wait until a layout has reached its node, and
>   write no layout, key, bucket or right;
> - refuse, before it changes a key or bucket, a layout Garage holds that
>   has other nodes, zones or capacities than the file's, and never change
>   a layout Garage holds;
> - wait until every partition has a write quorum, then, on the
>   first-listed node alone, set up the keys and buckets as
>   garage.setup.keys requires;
> - fail, naming the nodes it has not reached, when the layout or the
>   quorum has not come within its wait, 900 seconds by default.

> [spec:ars:req:garage.setup.single]
> With no `[[node]]` table, `setup` MUST wait until Garage holds a layout,
> MUST refuse, before any change, a layout that is not of its own node
> alone, and once every partition has a write quorum MUST set up the keys
> and buckets as garage.setup.keys requires. It MUST NOT dial any node or
> write a layout.

The setup file is the whole truth about the keys and buckets it names. A
key it names that holds a right somewhere else serves something the file
does not know of, so the setup stops rather than guess. It leaves keys
and buckets that the file does not name alone.

> [spec:ars:req:garage.setup.keys]
> Setting up the keys and buckets MUST bring Garage to this state, writing
> only what is missing:
> - every key the file names is held with its secret, imported under its
>   name when Garage holds no key with its ID, and may not create buckets;
> - every bucket the file names exists under that global name;
> - on each such bucket, every key the file lists holds exactly its
>   listed rights, and no other key holds any.
>
> Before it writes anything, it MUST refuse when Garage holds a key the
> file names with another secret, or when such a key holds a right on a
> bucket the file does not name. It MUST fail, naming the key, when Garage
> will not take a key's ID because it deleted that key once. When all of
> that already holds, a run MUST change nothing.

> [spec:ars:req:garage.setup.image]
> `garage-setup` MUST build from `crates/garage-setup` alone into a static
> binary, and into an image that holds that binary and nothing else and
> runs it as UID and GID 65532. CI MUST build that image for linux/amd64
> and linux/arm64 and push it to
> `ghcr.io/necessary-nu/arsonist-garage-setup` on every change to the
> program on main, tagged `latest` and with the commit. Each arsonist
> release MUST carry the static binary for x86_64 and aarch64 Linux, so
> that a host can run `node-key` without the image.

## The stacks

Arsonist ships Garage as two stack files, both named `garage`, in
`stacks/garage`. A deployment picks one when it starts, because Garage
has no way to change a running cluster's replication factor. Either file
is complete as it ships and names nothing of a deployment. A deployment
copies it unchanged beside its own secrets and setup file.

> [spec:ars:req:garage.stacks+1]
> `stacks/garage` MUST ship `garage.stack.toml`, a single node, and
> `garage-cluster.stack.toml`, one node of a cluster of three in three
> zones, each with Garage's configuration for it. Every unit's image MUST
> be pinned by digest. In each stack:
> - Garage is the service `object-store`, with no published port: member
>   `garage` of the network `s3`, serving 3900/tcp alone there, and no
>   other network serves 3900/tcp;
> - the job `setup` runs `garage-setup setup` once `object-store` is ready,
>   links to `object-store`'s 3903/tcp alone, and joins no network;
> - `object-store` and `setup` alone receive the admin token, and no
>   network serves 3903/tcp.
>
> The single node MUST run `garage server --single-node` with
> replication factor 1, MUST join no network but `s3`, and MUST bind its
> RPC to loopback. A cluster node MUST run with replication factor 3 in
> consistent mode, MUST advertise no RPC address, MUST be member `garage`
> of the network `garage` serving 3901/tcp alone there, MUST link to
> 3901/tcp of `garage-1`, `garage-2` and `garage-3` on that network, and
> MUST have a host secret bound as its node key at Garage's
> `metadata_dir/node_key`.
