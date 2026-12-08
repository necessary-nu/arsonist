#!/usr/bin/env bash
# One-command fetcher + headless KVM builder (+ optional MAP_PRIVATE warm-snapshot
# RAM benchmark) for Arsonist's Windows Server 2025 LTSC Server Core UVM image.
#
# Usage:
#   scripts/build-win2025-uvm.sh [options]
#
# Options:
#   --output-dir <dir>        Output directory (default: /data/arsonist-win2025-uvm or /var/tmp/...)
#   --cache-dir <dir>         ISO cache directory (default: /data/arsonist-iso-cache or /var/tmp/...)
#   --work-root <dir>         Temp working root (default: /data/tmp or /var/tmp)
#   --arsonist-exe <path>     Optional Windows arsonist.exe to install as ArsonistGuest
#   --arrowslit-exe <path>    Optional Windows arrowslit.exe to bundle in the UVM
#   --cpus <N>                vCPUs during build (default: 8)
#   --memory <MB>             Build RAM in MiB (default: 4096)
#   --bench-memory <MB>       VM RAM in MiB during --benchmark (default: 1024)
#   --bench-settle <sec>      Cold-boot settle time before snapshot (default: 90)
#   --benchmark               After building, measure MAP_PRIVATE warm snapshot RAM
#                             for 1 VM vs 2 concurrent VMs via /proc/<pid>/smaps_rollup
#   --skip-build              Skip image build (use existing --output-dir for --benchmark)
#   --oci-tar                 Also emit oci-image.tar in --output-dir
#   -h, --help                Show help

set -euo pipefail

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
WIN2025_EVAL_URL="https://go.microsoft.com/fwlink/?linkid=2293312&clcid=0x409&culture=en-us&country=us"
VIRTIO_STABLE_URL="https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso"

if [[ -d /data && -w /data ]]; then
  BASE_DIR="/data"
else
  BASE_DIR="/var/tmp"
fi

OUTPUT_DIR="${BASE_DIR}/arsonist-win2025-uvm"
CACHE_DIR="${BASE_DIR}/arsonist-iso-cache"
WORK_ROOT="${BASE_DIR}/tmp"
ARSONIST_EXE=""
ARROWSLIT_EXE=""
CPUS="8"
MEMORY="4096"
BENCH_MEMORY="1024"
BENCH_SETTLE="90"
BENCHMARK=0
SKIP_BUILD=0
OCI_TAR=0

log() { printf '[build-win2025-uvm] %s\n' "$*"; }
die() { printf '[build-win2025-uvm] ERROR: %s\n' "$*" >&2; exit 1; }

while (($# > 0)); do
  case "$1" in
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --cache-dir) CACHE_DIR="$2"; shift 2 ;;
    --work-root) WORK_ROOT="$2"; shift 2 ;;
    --arsonist-exe) ARSONIST_EXE="$2"; shift 2 ;;
    --arrowslit-exe) ARROWSLIT_EXE="$2"; shift 2 ;;
    --cpus) CPUS="$2"; shift 2 ;;
    --memory) MEMORY="$2"; shift 2 ;;
    --bench-memory) BENCH_MEMORY="$2"; shift 2 ;;
    --bench-settle) BENCH_SETTLE="$2"; shift 2 ;;
    --benchmark) BENCHMARK=1; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --oci-tar) OCI_TAR=1; shift ;;
    -h|--help)
      sed -n '2,23p' "$0" | sed 's/^# \?//'
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

fetch_iso() {
  local url="$1"
  local dest="$2"
  local min_bytes="$3"
  mkdir -p "$(dirname "$dest")"
  if [[ -f "$dest" ]] && (($(stat -c '%s' "$dest") >= min_bytes)); then
    log "Using cached ISO: $dest ($(du -h "$dest" | cut -f1))"
    return 0
  fi
  log "Downloading $url -> $dest"
  curl -fSL -C - --retry 3 -o "${dest}.part" "$url"
  mv -f "${dest}.part" "$dest"
  log "Downloaded $dest ($(du -h "$dest" | cut -f1))"
}

run_build() {
  local win_iso="${CACHE_DIR}/win2025-eval.iso"
  local virtio_iso="${CACHE_DIR}/virtio-win.iso"

  fetch_iso "$VIRTIO_STABLE_URL" "$virtio_iso" 500000000 &
  local p1=$!
  fetch_iso "$WIN2025_EVAL_URL" "$win_iso" 4000000000 &
  local p2=$!
  wait "$p1"
  wait "$p2"

  local args=(
    "${REPO_ROOT}/scripts/build-windows-kvm-uvm.sh"
    --windows-iso "$win_iso"
    --virtio-iso "$virtio_iso"
    --output-dir "$OUTPUT_DIR"
    --image-index 1
    --os-build 26100
    --cpus "$CPUS"
    --memory "$MEMORY"
  )
  if [[ -n "$ARSONIST_EXE" ]]; then
    args+=(--arsonist-exe "$ARSONIST_EXE")
  else
    args+=(--allow-missing-arsonist)
  fi
  if [[ -n "$ARROWSLIT_EXE" ]]; then
    args+=(--arrowslit-exe "$ARROWSLIT_EXE")
  fi
  if [[ "$OCI_TAR" -eq 1 ]]; then
    args+=(--oci-tar)
  fi

  mkdir -p "${WORK_ROOT}"
  log "Building Windows Server 2025 LTSC Server Core UVM in ${OUTPUT_DIR} (TMPDIR=${WORK_ROOT})..."
  if [[ ! -w /dev/kvm ]]; then
    sudo env TMPDIR="${WORK_ROOT}" bash "${args[@]}"
  else
    TMPDIR="${WORK_ROOT}" bash "${args[@]}"
  fi

  log "Build artifacts:"
  ls -lh "${OUTPUT_DIR}"
  qemu-img info "${OUTPUT_DIR}/disk.qcow2"
}

run_benchmark() {
  local disk="${OUTPUT_DIR}/disk.qcow2"
  local vars="${OUTPUT_DIR}/ovmf_vars.fd"
  [[ -f "$disk" ]] || die "Missing ${disk}"
  [[ -f "$vars" ]] || die "Missing ${vars}"

  local ovmf_code=""
  for c in /usr/share/OVMF/OVMF_CODE_4M.secboot.fd /usr/share/OVMF/OVMF_CODE_4M.fd; do
    if [[ -f "$c" ]]; then ovmf_code="$c"; break; fi
  done
  [[ -n "$ovmf_code" ]] || die "OVMF code firmware not found"

  local sudo_prefix=()
  if [[ ! -w /dev/kvm ]]; then
    sudo_prefix=(sudo)
  fi

  mkdir -p "${WORK_ROOT}"
  log "Running MAP_PRIVATE warm-snapshot RAM benchmark (${BENCH_MEMORY} MiB guest RAM, settle=${BENCH_SETTLE}s, work=${WORK_ROOT})..."
  "${sudo_prefix[@]}" python3 - "$disk" "$ovmf_code" "$vars" "$BENCH_MEMORY" "$WORK_ROOT" "$BENCH_SETTLE" <<'PY'
import json, os, shutil, socket, subprocess, sys, tempfile, time

base_disk, ovmf_code, ovmf_vars, mem_mib, work_root, settle_secs = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5], int(sys.argv[6])
mem_bytes = mem_mib * 1024 * 1024
work = tempfile.mkdtemp(prefix="arsonist-uvm-bench-", dir=work_root)

class Qmp:
    def __init__(self, sock_path, proc, timeout=60):
        self.proc = proc
        deadline = time.time() + 15
        s = None
        while time.time() < deadline:
            try:
                s = socket.socket(socket.AF_UNIX)
                s.connect(sock_path)
                break
            except OSError:
                s.close(); s = None; time.sleep(0.05)
        if s is None:
            raise RuntimeError(f"QMP connect failed: {sock_path}")
        s.settimeout(timeout)
        self.s = s
        self.f = s.makefile("rwb", buffering=0)
        self.f.readline()
        self.call({"execute": "qmp_capabilities"})

    def call(self, cmd):
        try:
            self.f.write((json.dumps(cmd) + "\n").encode())
            while True:
                line = self.f.readline()
                if not line:
                    raise ConnectionResetError("EOF from QMP")
                r = json.loads(line.decode())
                if "event" in r:
                    continue
                if "error" in r:
                    raise RuntimeError(f"{cmd} -> {r}")
                return r["return"]
        except Exception as exc:
            err = ""
            if self.proc is not None:
                try:
                    self.proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
                if self.proc.poll() is not None and self.proc.stderr is not None:
                    err = self.proc.stderr.read().decode(errors="replace")
            raise RuntimeError(f"QMP error on {cmd} ({exc}); qemu rc={self.proc.poll() if self.proc else None} stderr:\n{err}") from exc

    def wait_migrate(self):
        for _ in range(600):
            res = self.call({"execute": "query-migrate"})
            if res["status"] == "completed":
                return
            if res["status"] in ("failed", "cancelled"):
                raise RuntimeError(f"migrate failed: {res}")
            time.sleep(0.05)
        raise RuntimeError("migrate timed out")

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass

def read_smaps(pid):
    stats = {}
    with open(f"/proc/{pid}/smaps_rollup") as fh:
        for line in fh:
            if ":" in line:
                k, v = line.split(":", 1)
                parts = v.strip().split()
                if parts and parts[0].isdigit():
                    stats[k] = int(parts[0]) # KiB
    return stats

def fmt_mib(kib):
    return f"{kib / 1024:.1f} MiB"

procs = []
try:
    # 1. Cold boot into warm snapshot (share=on)
    snap_disk = os.path.join(work, "snap.qcow2")
    subprocess.run(["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", base_disk, snap_disk], check=True, stdout=subprocess.DEVNULL)
    snap_vars = os.path.join(work, "snap_vars.fd")
    shutil.copy2(ovmf_vars, snap_vars)
    snap_mem = os.path.join(work, "snapshot.mem")
    with open(snap_mem, "wb") as f:
        f.truncate(mem_bytes)
    snap_state = os.path.join(work, "device.state")
    qmp1 = os.path.join(work, "qmp-cap.sock")

    t0 = time.time()
    p1 = subprocess.Popen([
        "qemu-system-x86_64", "-nodefaults", "-display", "none", "-enable-kvm",
        "-machine", "q35,accel=kvm,sata=off,smbus=off,hpet=off,vmport=off,usb=off,i8042=off,graphics=off,smm=on,memory-backend=ram0",
        "-cpu", "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_vpindex,hv_synic,hv_stimer,hv_tlbflush,hv_ipi,hv_time",
        "-smp", "2", "-m", f"{mem_mib}M",
        "-object", f"memory-backend-file,id=ram0,mem-path={snap_mem},size={mem_bytes},share=on",
        "-global", "driver=cfi.pflash01,property=secure,value=on",
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive", f"if=pflash,format=raw,file={snap_vars}",
        "-vga", "none",
        "-device", "virtio-scsi-pci,id=scsi0",
        "-blockdev", f"driver=qcow2,node-name=osdisk,file.driver=file,file.filename={snap_disk}",
        "-device", "scsi-hd,id=os0,bus=scsi0.0,lun=0,drive=osdisk,bootindex=1",
        "-device", "virtio-rng-pci",
        "-qmp", f"unix:{qmp1},server=on,wait=off",
    ], stderr=subprocess.PIPE)
    procs.append(p1)
    print(f"Cold-booting Server 2025 UVM for {settle_secs}s to settle at idle...")
    time.sleep(settle_secs)
    cold_smaps = read_smaps(p1.pid)
    print(f"Cold idle VM (pid {p1.pid}): Rss={fmt_mib(cold_smaps['Rss'])}, Pss={fmt_mib(cold_smaps['Pss'])}, Private_Dirty={fmt_mib(cold_smaps['Private_Dirty'])}, Shared_Dirty={fmt_mib(cold_smaps['Shared_Dirty'])}")

    q1 = Qmp(qmp1, p1)
    q1.call({"execute": "stop"})
    q1.call({"execute": "migrate-set-capabilities", "arguments": {"capabilities": [{"capability": "x-ignore-shared", "state": True}]}})
    q1.call({"execute": "migrate", "arguments": {"uri": f"file:{snap_state}"}})
    q1.wait_migrate()
    q1.call({"execute": "quit"})
    q1.close()
    p1.wait(timeout=10)
    procs.remove(p1)
    mem_alloc_kib = os.stat(snap_mem).st_blocks * 512 // 1024
    print(f"Snapshot captured: device.state={os.path.getsize(snap_state)/1024:.1f} KiB, snapshot.mem sparse allocated={fmt_mib(mem_alloc_kib)}")

    # 2. Restore 2 concurrent VMs with MAP_PRIVATE (share=off,readonly=on)
    restored = []
    for i in range(2):
        ovl = os.path.join(work, f"r{i}.qcow2")
        subprocess.run(["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", snap_disk, ovl], check=True, stdout=subprocess.DEVNULL)
        rv = os.path.join(work, f"r{i}_vars.fd")
        shutil.copy2(snap_vars, rv)
        qmpr = os.path.join(work, f"qmp-r{i}.sock")
        tr = time.time()
        pr = subprocess.Popen([
            "qemu-system-x86_64", "-nodefaults", "-display", "none", "-enable-kvm",
            "-machine", "q35,accel=kvm,sata=off,smbus=off,hpet=off,vmport=off,usb=off,i8042=off,graphics=off,smm=on,memory-backend=ram0",
            "-cpu", "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_vpindex,hv_synic,hv_stimer,hv_tlbflush,hv_ipi,hv_time",
            "-smp", "2", "-m", f"{mem_mib}M",
            "-object", f"memory-backend-file,id=ram0,mem-path={snap_mem},size={mem_bytes},share=off,readonly=on,rom=off",
            "-global", "driver=cfi.pflash01,property=secure,value=on",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive", f"if=pflash,format=raw,file={rv}",
            "-vga", "none",
            "-device", "virtio-scsi-pci,id=scsi0",
            "-blockdev", f"driver=qcow2,node-name=osdisk,file.driver=file,file.filename={ovl}",
            "-device", "scsi-hd,id=os0,bus=scsi0.0,lun=0,drive=osdisk,bootindex=1",
            "-device", "virtio-rng-pci",
            "-qmp", f"unix:{qmpr},server=on,wait=off",
            "-incoming", "defer",
        ], stderr=subprocess.PIPE)
        procs.append(pr)
        qr = Qmp(qmpr, pr)
        qr.call({"execute": "migrate-set-capabilities", "arguments": {"capabilities": [{"capability": "x-ignore-shared", "state": True}]}})
        qr.call({"execute": "migrate-incoming", "arguments": {"uri": f"file:{snap_state}"}})
        qr.wait_migrate()
        qr.call({"execute": "cont"})
        dt = time.time() - tr
        print(f"Warm restore #{i+1} resumed in {dt*1000:.0f} ms (pid {pr.pid})")
        restored.append((pr, qr))

    for delay in (2, 13):
        time.sleep(delay)
        elapsed = 2 if delay == 2 else 15
        total_pss = 0
        for i, (pr, qr) in enumerate(restored):
            sm = read_smaps(pr.pid)
            total_pss += sm["Pss"]
            print(
                f"Restored VM #{i+1} @ +{elapsed}s (pid {pr.pid}): "
                f"Rss={fmt_mib(sm['Rss'])}, Pss={fmt_mib(sm['Pss'])}, "
                f"Shared_Clean={fmt_mib(sm['Shared_Clean'])}, "
                f"Private_Clean={fmt_mib(sm['Private_Clean'])}, "
                f"Private_Dirty={fmt_mib(sm['Private_Dirty'])}"
            )
        print(f"Combined PSS @ +{elapsed}s for 2 concurrent Windows Server 2025 VMs: {fmt_mib(total_pss)}")
    for pr, qr in restored:
        qr.call({"execute": "quit"})
        qr.close()
        pr.wait(timeout=10)
        procs.remove(pr)
finally:
    for p in procs:
        p.kill(); p.wait()
    shutil.rmtree(work, ignore_errors=True)
PY
}

if [[ "$SKIP_BUILD" -eq 0 ]]; then
  run_build
fi
if [[ "$BENCHMARK" -eq 1 ]]; then
  run_benchmark
fi
