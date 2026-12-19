#!/usr/bin/env bash
# garage-setup against real Garage, in Docker rather than arsonist stacks:
# the image builds from crates/garage-setup alone and holds the binary
# alone, run as 65532:65532; node keys made by `garage-setup node-key` are
# the node IDs Garage reports; a three-node cluster is laid out once by its
# first node and joined by the others; a single node started with
# `server --single-node` gets its keys and buckets; each key reaches its
# own bucket over S3 and no other; reruns change nothing; and a foreign
# secret is refused without being printed. Run it as a user in the docker
# group, from a checkout:
#
#   scripts/garage-docker-test.sh [--keep]
#
# Everything runs on a Docker network of its own, garage-setup-test-<pid>,
# and in containers named after it, all removed at the end unless --keep.
# Nothing here runs arsonist: the shipped stacks' own proof boots them under
# arsonist.
set -euo pipefail

GARAGE="dxflrs/garage:v2.6.0@sha256:4b5a318fc9fe2fbec5d3af590eeafe05d83492e6411266fa0b9e215c20264013"
IMAGE="arsonist-garage-setup:test-$$"
NET="garage-setup-test-$$"
KEEP=0
[[ "${1:-}" == "--keep" ]] && KEEP=1

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/garage-setup-test.XXXXXX")
passed=0
failed=0

pass() { echo "PASS $1"; passed=$((passed + 1)); }
fail() { echo "FAIL $1${2:+: $2}"; failed=$((failed + 1)); }
check() { local what=$1; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }

cleanup() {
	if [[ $KEEP == 1 ]]; then
		echo "kept network $NET, its containers, image $IMAGE and $work"
		return
	fi
	docker ps -aq --filter "name=^$NET-" | xargs -r docker rm -f >/dev/null
	docker network rm "$NET" >/dev/null 2>&1 || true
	docker image rm "$IMAGE" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

hex() { od -An -tx1 -N"$1" /dev/urandom | tr -d ' \n'; }

# == the image
# [spec:ars:def:garage.setup/test]
# [spec:ars:req:garage.setup.image/test]
docker build -q -t "$IMAGE" "$root/crates/garage-setup" >/dev/null
check "the image runs as 65532:65532" \
	test "$(docker image inspect -f '{{.Config.User}}' "$IMAGE")" = 65532:65532
cid=$(docker create "$IMAGE")
files=$(docker export "$cid" | tar -t | grep -v '/$' | grep -Ev '^(\.dockerenv|etc/(hostname|hosts|resolv\.conf|mtab)|proc|sys|dev)' || true)
docker rm "$cid" >/dev/null
check "the image holds the binary alone (got: $files)" test "$files" = garage-setup

docker network create "$NET" >/dev/null
docker pull -q "$GARAGE" >/dev/null

# garage-setup as the stack's job runs it, as this user so that its private
# files stay private, on the test's network.
setup() {
	local node=$1 dir=$2
	shift 2
	docker run --rm --network "$NET" --user "$(id -u):$(id -g)" \
		-v "$dir/setup:/run/garage-setup:ro" \
		-v "$dir/admin-token:/run/secrets/garage-admin-token:ro" \
		"$IMAGE" setup --admin-url "http://$node:3903" \
		--admin-token-file /run/secrets/garage-admin-token \
		--file /run/garage-setup/setup.toml "$@"
}

admin() { # NODE-IP TOKEN ENDPOINT [JSON]
	if [[ $# == 4 ]]; then
		curl -sf -H "Authorization: Bearer $2" -H 'Content-Type: application/json' -d "$4" "http://$1:3903/v2/$3"
	else
		curl -sf -H "Authorization: Bearer $2" "http://$1:3903/v2/$3"
	fi
}

ip_of() { docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$1"; }

s3() { # IP KEY-ID SECRET METHOD BUCKET/OBJECT: prints the HTTP status
	local data=()
	[[ $4 == PUT ]] && data=(--data-binary "object at $5")
	curl -s -o /dev/null -w '%{http_code}' -X "$4" "${data[@]}" \
		--aws-sigv4 "aws:amz:garage:s3" --user "$2:$3" "http://$1:3900/$5"
}

# A node's files: Garage's configuration, its secrets, and the setup
# directory with its setup file and the keys'.
make_node_dir() { # DIR RPC-SECRET REPLICATION
	local dir=$1
	mkdir -p "$dir/setup/keys"
	printf '%s' "$2" >"$dir/rpc-secret"
	hex 32 >"$dir/admin-token"
	chmod 600 "$dir/rpc-secret" "$dir/admin-token"
	cat >"$dir/garage.toml" <<-EOF
		metadata_dir = "/var/lib/garage/meta"
		data_dir = "/var/lib/garage/data"
		db_engine = "sqlite"
		replication_factor = $3
		consistency_mode = "consistent"
		rpc_bind_addr = "0.0.0.0:3901"
		rpc_public_addr_subnet = "0.0.0.0/32"
		rpc_secret_file = "/run/secrets/garage-rpc-secret"
		[s3_api]
		s3_region = "garage"
		api_bind_addr = "[::]:3900"
		root_domain = ".s3.garage"
		[admin]
		api_bind_addr = "[::]:3903"
		admin_token_file = "/run/secrets/garage-admin-token"
	EOF
}

start_garage() { # NAME DIR [GARAGE SERVER ARGS...]
	local name=$1 dir=$2
	shift 2
	local key=()
	[[ -f $dir/node_key ]] && key=(-v "$dir/node_key:/var/lib/garage/meta/node_key:ro")
	docker run -d --name "$NET-$name" --network "$NET" --network-alias "$name" \
		--tmpfs /var/lib/garage/meta --tmpfs /var/lib/garage/data \
		-v "$dir/garage.toml:/etc/garage.toml:ro" \
		-v "$dir/rpc-secret:/run/secrets/garage-rpc-secret:ro" \
		-v "$dir/admin-token:/run/secrets/garage-admin-token:ro" \
		"${key[@]}" "$GARAGE" /garage -c /etc/garage.toml server "$@" >/dev/null
}

wait_admin() { # IP TOKEN
	for _ in $(seq 60); do
		admin "$1" "$2" GetNodeInfo?node=self >/dev/null 2>&1 && return 0
		sleep 1
	done
	return 1
}

write_keys() { # DIR: the app's and the backups' keys, and a setup file's tail
	local dir=$1
	printf 'GK%s\n' "$(hex 12)" >"$dir/setup/keys/app.id"
	hex 32 >"$dir/setup/keys/app.secret"
	printf 'GK%s\n' "$(hex 12)" >"$dir/setup/keys/backups.id"
	hex 32 >"$dir/setup/keys/backups.secret"
	chmod 600 "$dir/setup/keys/"*.secret
	cat <<-EOF
		[keys.app]
		id_file = "keys/app.id"
		secret_file = "keys/app.secret"

		[keys.backups]
		id_file = "keys/backups.id"
		secret_file = "keys/backups.secret"

		[buckets.app]
		app = ["read", "write", "owner"]

		[buckets.app-backups]
		backups = ["read", "write"]
	EOF
}

# == node keys
# [spec:ars:req:garage.setup.node-key/test]
key_bin() { docker run --rm --user "$(id -u):$(id -g)" -v "$1:/out" "$IMAGE" node-key /out/node_key; }
rpc=$(hex 32)
declare -A ids
for n in 1 2 3; do
	make_node_dir "$work/n$n" "$rpc" 3
	ids[$n]=$(key_bin "$work/n$n")
	again=$(key_bin "$work/n$n")
	check "node-key prints garage-$n's ID again on a second run" test "$again" = "${ids[$n]}"
done
check "node-key's file is private" test "$(stat -c %a "$work/n1/node_key")" = 600

# == a three-node cluster
# [spec:ars:req:garage.setup.cluster/test]
# [spec:ars:req:garage.setup.keys/test]
tail=$(write_keys "$work/n1")
for n in 2 3; do cp -a "$work/n1/setup/keys" "$work/n$n/setup/"; done
for n in 1 2 3; do
	{
		for m in 1 2 3; do
			printf '[[node]]\nname = "garage-%s"\nid = "%s"\nzone = "dc%s"\ncapacity = "1G"\n\n' "$m" "${ids[$m]}" "$m"
		done
		echo "$tail"
	} >"$work/n$n/setup/setup.toml"
	start_garage "garage-$n" "$work/n$n"
done
for n in 1 2 3; do
	ip[$n]=$(ip_of "$NET-garage-$n")
	wait_admin "${ip[$n]}" "$(cat "$work/n$n/admin-token")" || fail "garage-$n's admin API answers"
	got=$(admin "${ip[$n]}" "$(cat "$work/n$n/admin-token")" GetNodeInfo?node=self | python3 -c 'import json,sys; print(*json.load(sys.stdin)["success"])')
	check "Garage reports garage-$n's ID as node-key printed it" test "$got" = "${ids[$n]}"
done
for n in 3 2 1; do
	setup "garage-$n" "$work/n$n" --wait-secs 120 >"$work/setup-$n.out" 2>&1 &
	pids[$n]=$!
done
for n in 1 2 3; do
	if wait "${pids[$n]}"; then pass "garage-$n's setup succeeds"; else fail "garage-$n's setup succeeds" "$(cat "$work/setup-$n.out")"; fi
done
check "garage-1 applies the first layout" grep -q '^applied layout version 1: garage-1 in dc1' "$work/setup-1.out"
check "garage-1 imports the keys and makes the buckets" \
	bash -c "grep -q '^imported key GK.* as app\$' '$work/setup-1.out' && grep -q '^created bucket app-backups\$' '$work/setup-1.out'"
for n in 2 3; do
	check "garage-$n joins the layout and writes no key" \
		bash -c "grep -q 'layout version 1 is the setup file' '$work/setup-$n.out' && grep -q 'garage-1 (.*) sets up the cluster' '$work/setup-$n.out' && ! grep -q '^imported' '$work/setup-$n.out'"
done
for n in 1 2 3; do
	setup "garage-$n" "$work/n$n" --wait-secs 60 >"$work/again-$n.out" 2>&1 || fail "garage-$n's rerun succeeds" "$(cat "$work/again-$n.out")"
done
check "a rerun on garage-1 changes nothing" grep -q '^nothing to change: 2 keys and 2 buckets' "$work/again-1.out"

keys=$work/n1/setup/keys
app_id=$(cat "$keys/app.id") app_secret=$(cat "$keys/app.secret")
backups_id=$(cat "$keys/backups.id") backups_secret=$(cat "$keys/backups.secret")
check "the app's key writes its bucket on garage-2" test "$(s3 "${ip[2]}" "$app_id" "$app_secret" PUT app/one)" = 200
check "the app's key reads it on garage-3" test "$(s3 "${ip[3]}" "$app_id" "$app_secret" GET app/one)" = 200
check "the backups' key writes their bucket" test "$(s3 "${ip[1]}" "$backups_id" "$backups_secret" PUT app-backups/one)" = 200
check "the backups' key cannot read the app's bucket" test "$(s3 "${ip[1]}" "$backups_id" "$backups_secret" GET app/one)" = 403
check "the app's key cannot read the backups' bucket" test "$(s3 "${ip[1]}" "$app_id" "$app_secret" GET app-backups/one)" = 403

# A key that may create buckets loses that right; a stranger's right on a
# bucket the file names goes; a key whose secret differs is refused and its
# secret is not printed.
token1=$(cat "$work/n1/admin-token")
admin "${ip[1]}" "$token1" UpdateKey?id="$app_id" '{"allow": {"createBucket": true}}' >/dev/null
stranger=$(admin "${ip[1]}" "$token1" CreateKey '{"name": "stranger"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["accessKeyId"])')
app_bucket=$(admin "${ip[1]}" "$token1" GetBucketInfo?globalAlias=app | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
admin "${ip[1]}" "$token1" AllowBucketKey "{\"bucketId\": \"$app_bucket\", \"accessKeyId\": \"$stranger\", \"permissions\": {\"read\": true}}" >/dev/null
setup garage-1 "$work/n1" --wait-secs 60 >"$work/converge.out" 2>&1 || fail "the converging run succeeds" "$(cat "$work/converge.out")"
check "the app's key loses the right to create buckets" grep -q "^took from key $app_id the right to create buckets" "$work/converge.out"
check "the stranger loses its read on app" grep -q "^revoked read on app from key $stranger" "$work/converge.out"
creates=$(admin "${ip[1]}" "$token1" "GetKeyInfo?id=$app_id" | python3 -c 'import json,sys; print(json.load(sys.stdin)["permissions"]["createBucket"])')
check "Garage says the app's key may not create buckets" test "$creates" = False

cp -a "$work/n1/setup" "$work/n1/setup-foreign"
foreign=$(hex 32)
printf '%s\n' "$foreign" >"$work/n1/setup-foreign/keys/app.secret"
if docker run --rm --network "$NET" --user "$(id -u):$(id -g)" \
	-v "$work/n1/setup-foreign:/run/garage-setup:ro" -v "$work/n1/admin-token:/run/secrets/garage-admin-token:ro" \
	"$IMAGE" setup --admin-url http://garage-1:3903 --admin-token-file /run/secrets/garage-admin-token \
	--file /run/garage-setup/setup.toml --wait-secs 60 >"$work/foreign.out" 2>&1; then
	fail "a key with another secret is refused" "$(cat "$work/foreign.out")"
else
	check "a key with another secret is refused" grep -q 'with another secret than the file' "$work/foreign.out"
	check "the refusal does not print either secret" \
		bash -c "! grep -q -e '$foreign' -e '$app_secret' '$work/foreign.out'"
fi

# == a single node
# [spec:ars:req:garage.setup.single/test]
make_node_dir "$work/single" "$(hex 32)" 1
{ write_keys "$work/single"; } >"$work/single/setup/setup.toml"
start_garage single "$work/single" --single-node
sip=$(ip_of "$NET-single")
wait_admin "$sip" "$(cat "$work/single/admin-token")" || fail "the single node's admin API answers"
if setup single "$work/single" --wait-secs 60 >"$work/single.out" 2>&1; then
	pass "the single node's setup succeeds"
else
	fail "the single node's setup succeeds" "$(cat "$work/single.out")"
fi
check "the single node lays itself out" grep -q '^layout version 1 holds this node alone' "$work/single.out"
check "the single node's setup dials nobody" bash -c "! grep -q '^reached' '$work/single.out'"
skeys=$work/single/setup/keys
check "the single node's app key writes its bucket" \
	test "$(s3 "$sip" "$(cat "$skeys/app.id")" "$(cat "$skeys/app.secret")" PUT app/one)" = 200
check "the single node's backups' key cannot read the app's bucket" \
	test "$(s3 "$sip" "$(cat "$skeys/backups.id")" "$(cat "$skeys/backups.secret")" GET app/one)" = 403
setup single "$work/single" --wait-secs 60 >"$work/single-again.out" 2>&1 || fail "the single node's rerun succeeds"
check "a rerun on the single node changes nothing" grep -q '^nothing to change: 2 keys and 2 buckets' "$work/single-again.out"
# The single node's setup file run against a cluster node is refused.
cp -a "$work/single/setup" "$work/n2/setup-single"
docker run --rm --network "$NET" --user "$(id -u):$(id -g)" \
	-v "$work/n2/setup-single:/run/garage-setup:ro" -v "$work/n2/admin-token:/run/secrets/garage-admin-token:ro" \
	"$IMAGE" setup --admin-url http://garage-2:3903 --admin-token-file /run/secrets/garage-admin-token \
	--file /run/garage-setup/setup.toml --wait-secs 30 >"$work/misplaced.out" 2>&1 && fail "a setup file without nodes is refused on a cluster node"
check "a setup file without nodes is refused on a cluster node" grep -q 'a setup file without \[\[node\]\] sets up a single node' "$work/misplaced.out"

echo "$passed passed, $failed failed"
[[ $failed == 0 ]]
