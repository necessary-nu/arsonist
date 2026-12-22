# Garage

Arsonist ships Garage, an S3 object store, as stacks with a setup job
beside them ([decision](../../plan/decisions/garage.md),
[requirements](../spec/garage.md)). The arsonist binary knows nothing of
Garage. All of Garage's own logic, such as layouts, keys, buckets and node
keys, is in `garage-setup`, a program in `crates/garage-setup` that is a
Cargo workspace of its own. Its image holds the static binary alone and
runs it as 65532:65532. The workflow `.github/workflows/garage-setup.yml`
checks every change to it, and on main pushes the image for linux/amd64
and linux/arm64 to `ghcr.io/necessary-nu/arsonist-garage-setup`, tagged
`latest` and with the commit. Releases carry the binary too, for hosts to
run `garage-setup node-key`.

## The setup file

A deployment says what it wants of Garage in one TOML file, the same on
every host of a cluster:

```toml
# A cluster's nodes, in order: the first one lays the cluster out and sets
# up the keys and buckets. A single node lists none.
[[node]]
name = "garage-1"       # the name the network maps to the node's member
id = "<64 hex digits>"  # from `garage-setup node-key`
zone = "dc1"
capacity = "100G"

# Each key, by the name Garage keeps it under. Relative paths resolve
# beside this file. The secret file is private to its owner.
[keys.app]
id_file = "keys/app.id"
secret_file = "keys/app.secret"

[keys.backups]
id_file = "keys/backups.id"
secret_file = "keys/backups.secret"

# Each bucket, by its global name, with each key's rights on it.
[buckets.app]
app = ["read", "write", "owner"]

[buckets.app-backups]
backups = ["read", "write"]
```

On each bucket the file names, the keys it lists hold exactly their
rights, and every other key loses whatever it held there. A key the file
names may not create buckets, and its secret is the file's: Garage never
takes another secret for a key ID it holds, so a run that finds one stops.
So does a run that finds a key the file names holding a right on a bucket
the file does not name, since that key serves something the file does not
know of. Keys and buckets the file does not name are left alone.

To move a client to a new key, list both keys on the bucket, move the
client, then drop the old key from the file. Its rights on the bucket go
at the next run; the key itself stays in Garage, unused.

## A run

The setup job runs at every boot, once Garage serves S3, and reaches its
own node's admin API over a link inside its stack. It reads the setup file
and every key file first, so a mistake in them stops it before it calls
Garage.

In a cluster, the run asks Garage for its node ID and finds the node in the
file. It dials every other node at `<id>@<name>:3901`, because Garage's
configuration names no peer, and keeps dialing those it has not reached
while it waits. On the first-listed node, when Garage holds no layout, it
stages exactly the file's nodes, zones and capacities, with zone
redundancy as high as the zones allow, and applies them as version 1. Only
that node writes what the cluster shares. Two nodes that each applied a
first layout would leave two layouts of one version, which Garage never
reconciles, and two creators of one global bucket name would race. The
other nodes wait until the layout reaches them.

A single node's Garage runs `server --single-node`, which lays a lone node
out by itself at its first start. Its run dials nobody and writes no
layout: it waits for that layout and refuses one holding other nodes.

Either way, the run then waits until every partition has a write quorum,
and on the first-listed node or the single node it brings the keys and
buckets to the file's. A run never changes a layout Garage holds: it
refuses one that differs from the file. Changing a running cluster's layout
is `garage.layout`'s work. A run that has nothing to change writes
nothing, so the job's log at every later boot reads "nothing to change".

## Node keys

Garage keeps its node key in `node_key` in its metadata directory: an
Ed25519 key as libsodium writes it, the 32-byte seed and then the public
key, whose hex is the node's ID. Garage makes one at its first start.
A cluster needs every ID in the setup file before any node starts, so the
cluster's stack binds a host secret there instead, made by `garage-setup
node-key`. A node that loses its metadata volume comes back under the same
ID.

## The stacks

`stacks/garage` ships two stack files, both named `garage`, with Garage's
configuration for each: `garage.stack.toml` and `garage.toml` for a single
node, `garage-cluster.stack.toml` and `garage-cluster.toml` for one node of
a cluster of three in three zones. `setup.example.toml` is an example
setup file. A deployment copies the files it picks, unchanged, into a
directory such as `/etc/garage`, and puts its own beside them:

```
/etc/garage/
  garage-cluster.stack.toml     shipped
  garage-cluster.toml           shipped
  secrets/garage-rpc-secret     64 hex digits, the same on every node
  secrets/garage-admin-token    each node's own
  secrets/garage-node-key       a cluster node's key, from node-key
  garage-setup/setup.toml       the setup file
  garage-setup/keys/...         the key files it names
```

The host grants the stack that one directory. In both stacks Garage is
the service `object-store`, with nothing published, and member `garage` of
the network `s3`, serving S3 on 3900/tcp alone. Clients join `s3` and name
the store `s3`, which the host's `[networks.s3] names` maps to Garage's
member. Neither the name nor the network says the store is Garage, so
another S3 store's stack can take its place on `s3` and its clients change
nothing. The job `setup` runs from the setup image once Garage serves S3. It receives
the admin token and the `garage-setup` directory as UID 65532, and reaches
Garage's admin port over a link inside the stack, since no network serves
that port. The directory's entries keep their host modes, so a key's
secret file stays private to the job.

A single node runs `garage server --single-node` with replication
factor 1. It has no peers, so its RPC binds to loopback and it joins no
network but `s3`. A cluster node runs with replication factor 3 in
consistent mode. It is also member `garage` of the network `garage`,
serving RPC on 3901/tcp, and links to 3901/tcp of `garage-1`, `garage-2`
and `garage-3`, one of which is itself
([spec:ars:req:network.self-link]). `s3` can list all three nodes, as a
[balanced name](stack-networks.md#balanced-names), so that clients outlive
the loss of any one. A node advertises no RPC address.
Garage's autodetection would advertise the VM's stack address, which no
other host reaches, so `rpc_public_addr_subnet` names a subnet no
interface carries. Peers then call the node back at the source address of
its connections, which arsonist makes its address on the network. That is
Garage's behaviour as of v2.6.0 rather than a documented setting. The
cluster stack binds the host's node key at `metadata_dir/node_key`, so a
node keeps its ID if its metadata volume is lost.

### Moving a running cluster onto these stacks

A cluster that already runs under a stack named `garage`, with the same
unit and volume names, node keys, replication factor and Garage version,
moves over one host at a time and keeps its layout and data. Wait for
three nodes up between hosts, so that two always agree.

- Leave the running `[networks.garage]` as it is on every host. Its digest
  covers its subnet, transport, hosts and names, so changing any of them
  on one host stops Garage's RPC between it and the others
  ([spec:ars:req:network.agreement+1]). Names the stack does not use do no
  harm. Change it later on all hosts together, if at all.
- Add `[networks.s3]` beside it, on a subnet of its own.
- Give the setup file the running layout's node IDs, zones and capacities.
  Setup refuses a layout that differs, and changes nothing.
- Look at which keys hold rights on the buckets the setup file names. Setup
  takes them from every key the file does not list.
- End long-lived S3 sessions that use another name for the store, such as
  a continuous backup, before the last host moves.
