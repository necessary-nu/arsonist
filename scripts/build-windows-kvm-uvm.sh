#!/usr/bin/env bash
# Headless Linux builder for Arsonist `windows-kvm` Utility VM (UVM) and direct
# Windows VM images.
#
# Installs Windows Server 2025 LTSC Server Core (default, build 26100) or
# another Windows edition from ISO + virtio-win.iso under headless QEMU/KVM,
# installs VirtIO drivers (vioscsi, NetKVM, viosock, viorng), installs
# `arsonist.exe` as the `ArsonistGuest` Windows Service, enables the Windows
# `Containers` feature (vmcompute.dll + wcifs for HvPartition: false), strips
# Defender/WinRE/unused features/services/tasks, runs ResetBase + CompactOS,
# compacts the qcow2 disk, and writes `disk.qcow2`, `windows.json`,
# `ovmf_vars.fd`, and an optional OCI layout tarball (`oci-image.tar`).

set -euo pipefail

SCRIPT_NAME=$(basename "$0")
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)

VIRTIO_STABLE_URL="https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso"
MSFT_SECURE_BOOT_GUID="1734c6e8-3154-4dda-ba5f-a874cc483422"

# Defaults
WINDOWS_ISO=""
VIRTIO_ISO=""
DOWNLOAD_VIRTIO=0
ARSONIST_EXE=""
ARSONIST_EXE_EXPLICIT=0
ALLOW_MISSING_ARSONIST=0
ARROWSLIT_EXE=""
ARROWSLIT_EXE_EXPLICIT=0
OUTPUT_DIR=""
EDITION="Windows Server 2025 SERVERSTANDARDCORE"
IMAGE_INDEX=""
DISK_SIZE="32G"
MEMORY="4096"
CPUS="4"
OS_BUILD="26100"
ENABLE_VTPM=0
OCI_TAR=0
KEEP_WORK=0
DRY_RUN=0

WORK_DIR=""
SWTPM_PID=""
KEY_HELPER_PID=""

log() {
  printf '[%s] %s\n' "$SCRIPT_NAME" "$*"
}

warn() {
  printf '[%s] WARNING: %s\n' "$SCRIPT_NAME" "$*" >&2
}

die() {
  printf '[%s] ERROR: %s\n' "$SCRIPT_NAME" "$*" >&2
  exit 1
}

usage() {
  cat <<EOF
Usage: ${SCRIPT_NAME} --windows-iso <path> (--virtio-iso <path> | --download-virtio) --output-dir <dir> [options]

Headless Linux QEMU/KVM builder for Arsonist windows-kvm images.
Default target: Windows Server 2025 LTSC Server Core (build 26100).

Required arguments:
  --windows-iso <path>        Path to Windows Server 2025 LTSC (or 2022 / Win11) ISO
  --virtio-iso <path>         Path to virtio-win.iso (vioscsi, NetKVM, viosock, viorng)
  --download-virtio           Download Fedora's stable virtio-win.iso instead of --virtio-iso
  --output-dir <dir>          Output directory for disk.qcow2, windows.json, ovmf_vars.fd

Guest binaries:
  --arsonist-exe <path>       Path to Windows arsonist.exe
                              (default: target/x86_64-pc-windows-msvc/release/arsonist.exe)
  --allow-missing-arsonist    Skip copying arsonist.exe with a warning if not found
  --arrowslit-exe <path>      Optional path to Windows arrowslit.exe
                              (default: target/x86_64-pc-windows-msvc/release/arrowslit.exe if present)

Image & VM options:
  --edition <name>            Windows WIM image name (default: "${EDITION}")
                              Example: "Windows Server 2022 SERVERSTANDARDCORE"
  --image-index <N>           Windows WIM image index (overrides --edition in Autounattend.xml)
  --os-build <build>          Windows OS build number for windows.json (default: ${OS_BUILD})
  --disk-size <size>          Virtual disk size for qemu-img (default: ${DISK_SIZE})
  --memory <MB>               VM RAM in MiB during build (default: ${MEMORY})
  --cpus <N>                  VM vCPU count during build (default: ${CPUS})
  --vtpm                      Attach swtpm virtual TPM 2.0 (required for Windows 11)
  --oci-tar                   Also write OCI Image Layout tarball (<output-dir>/oci-image.tar)

Debugging & control:
  --dry-run                   Generate autounattend.iso, windows.json, and print QEMU command without booting
  --keep-work                 Preserve temporary working directory after exit
  -h, --help                  Show this help text and exit

Environment overrides:
  OVMF_CODE                   Explicit path to OVMF code firmware image
  OVMF_VARS                   Explicit path to OVMF NVRAM template image
EOF
}

cleanup() {
  local exit_code=$?
  if [[ -n "${KEY_HELPER_PID}" ]] && kill -0 "${KEY_HELPER_PID}" 2>/dev/null; then
    kill "${KEY_HELPER_PID}" 2>/dev/null || true
    wait "${KEY_HELPER_PID}" 2>/dev/null || true
  fi
  if [[ -n "${SWTPM_PID}" ]] && kill -0 "${SWTPM_PID}" 2>/dev/null; then
    kill "${SWTPM_PID}" 2>/dev/null || true
    wait "${SWTPM_PID}" 2>/dev/null || true
  fi
  if [[ -n "${WORK_DIR}" && -d "${WORK_DIR}" ]]; then
    if [[ "${KEEP_WORK}" -eq 1 ]]; then
      log "Keeping working directory: ${WORK_DIR}"
    else
      rm -rf "${WORK_DIR}"
    fi
  fi
  exit "${exit_code}"
}
trap cleanup EXIT INT TERM

require_arg() {
  local flag="$1"
  local count="$2"
  if [[ "${count}" -lt 2 ]]; then
    die "Missing value for ${flag} (run with --help for usage)"
  fi
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --windows-iso)
        require_arg "$1" "$#"
        WINDOWS_ISO="$2"
        shift 2
        ;;
      --virtio-iso)
        require_arg "$1" "$#"
        VIRTIO_ISO="$2"
        shift 2
        ;;
      --download-virtio)
        DOWNLOAD_VIRTIO=1
        shift
        ;;
      --arsonist-exe)
        require_arg "$1" "$#"
        ARSONIST_EXE="$2"
        ARSONIST_EXE_EXPLICIT=1
        shift 2
        ;;
      --allow-missing-arsonist)
        ALLOW_MISSING_ARSONIST=1
        shift
        ;;
      --arrowslit-exe)
        require_arg "$1" "$#"
        ARROWSLIT_EXE="$2"
        ARROWSLIT_EXE_EXPLICIT=1
        shift 2
        ;;
      --output-dir)
        require_arg "$1" "$#"
        OUTPUT_DIR="$2"
        shift 2
        ;;
      --edition)
        require_arg "$1" "$#"
        EDITION="$2"
        shift 2
        ;;
      --image-index)
        require_arg "$1" "$#"
        IMAGE_INDEX="$2"
        shift 2
        ;;
      --disk-size)
        require_arg "$1" "$#"
        DISK_SIZE="$2"
        shift 2
        ;;
      --memory)
        require_arg "$1" "$#"
        MEMORY="$2"
        shift 2
        ;;
      --cpus)
        require_arg "$1" "$#"
        CPUS="$2"
        shift 2
        ;;
      --os-build)
        require_arg "$1" "$#"
        OS_BUILD="$2"
        shift 2
        ;;
      --vtpm)
        ENABLE_VTPM=1
        shift
        ;;
      --oci-tar)
        OCI_TAR=1
        shift
        ;;
      --keep-work)
        KEEP_WORK=1
        shift
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "Unknown argument: $1 (run with --help for usage)"
        ;;
    esac
  done
}

validate_args() {
  [[ -n "${WINDOWS_ISO}" ]] || die "--windows-iso is required"
  [[ -n "${OUTPUT_DIR}" ]] || die "--output-dir is required"

  if [[ -n "${VIRTIO_ISO}" && "${DOWNLOAD_VIRTIO}" -eq 1 ]]; then
    die "Specify either --virtio-iso or --download-virtio, not both"
  fi
  if [[ -z "${VIRTIO_ISO}" && "${DOWNLOAD_VIRTIO}" -eq 0 ]]; then
    die "Either --virtio-iso <path> or --download-virtio is required"
  fi

  if [[ ! "${MEMORY}" =~ ^[0-9]+$ || "${MEMORY}" -lt 1024 ]]; then
    die "--memory must be an integer >= 1024 (got: ${MEMORY})"
  fi
  if [[ ! "${CPUS}" =~ ^[0-9]+$ || "${CPUS}" -lt 1 ]]; then
    die "--cpus must be a positive integer (got: ${CPUS})"
  fi
  if [[ ! "${OS_BUILD}" =~ ^[0-9]+$ || "${OS_BUILD}" -lt 1 ]]; then
    die "--os-build must be a positive integer (got: ${OS_BUILD})"
  fi
  if [[ -n "${IMAGE_INDEX}" && ( ! "${IMAGE_INDEX}" =~ ^[0-9]+$ || "${IMAGE_INDEX}" -lt 1 ) ]]; then
    die "--image-index must be a positive integer (got: ${IMAGE_INDEX})"
  fi
  if [[ ! "${DISK_SIZE}" =~ ^[0-9]+[KMGTPkmgpt]?$ ]]; then
    die "--disk-size must be a valid qemu-img size like 32G (got: ${DISK_SIZE})"
  fi

  if [[ -f "${WINDOWS_ISO}" ]]; then
    WINDOWS_ISO=$(realpath "${WINDOWS_ISO}")
  elif [[ "${DRY_RUN}" -eq 1 ]]; then
    warn "[dry-run] Windows ISO does not exist on disk: ${WINDOWS_ISO} (continuing for dry-run)"
  else
    die "Windows ISO not found: ${WINDOWS_ISO}"
  fi

  if [[ "${DOWNLOAD_VIRTIO}" -eq 0 ]]; then
    if [[ -f "${VIRTIO_ISO}" ]]; then
      VIRTIO_ISO=$(realpath "${VIRTIO_ISO}")
    elif [[ "${DRY_RUN}" -eq 1 ]]; then
      warn "[dry-run] VirtIO ISO does not exist on disk: ${VIRTIO_ISO} (continuing for dry-run)"
    else
      die "VirtIO ISO not found: ${VIRTIO_ISO}"
    fi
  fi

  # Resolve arsonist.exe
  if [[ "${ARSONIST_EXE_EXPLICIT}" -eq 1 ]]; then
    if [[ -f "${ARSONIST_EXE}" ]]; then
      ARSONIST_EXE=$(realpath "${ARSONIST_EXE}")
    elif [[ "${ALLOW_MISSING_ARSONIST}" -eq 1 ]]; then
      warn "arsonist.exe not found at ${ARSONIST_EXE}; continuing because --allow-missing-arsonist is set"
      ARSONIST_EXE=""
    else
      die "arsonist.exe not found: ${ARSONIST_EXE}"
    fi
  else
    local default_arsonist="${REPO_ROOT}/target/x86_64-pc-windows-msvc/release/arsonist.exe"
    if [[ -f "${default_arsonist}" ]]; then
      ARSONIST_EXE=$(realpath "${default_arsonist}")
    elif [[ -f "target/x86_64-pc-windows-msvc/release/arsonist.exe" ]]; then
      ARSONIST_EXE=$(realpath "target/x86_64-pc-windows-msvc/release/arsonist.exe")
    elif [[ "${ALLOW_MISSING_ARSONIST}" -eq 1 ]]; then
      warn "Default arsonist.exe not found (${default_arsonist}); skipping copy because --allow-missing-arsonist is set"
      ARSONIST_EXE=""
    else
      die "arsonist.exe not found at ${default_arsonist}; pass --arsonist-exe <path> or --allow-missing-arsonist"
    fi
  fi

  # Resolve optional arrowslit.exe
  if [[ "${ARROWSLIT_EXE_EXPLICIT}" -eq 1 ]]; then
    [[ -f "${ARROWSLIT_EXE}" ]] || die "arrowslit.exe not found: ${ARROWSLIT_EXE}"
    ARROWSLIT_EXE=$(realpath "${ARROWSLIT_EXE}")
  else
    local default_arrowslit="${REPO_ROOT}/target/x86_64-pc-windows-msvc/release/arrowslit.exe"
    if [[ -f "${default_arrowslit}" ]]; then
      ARROWSLIT_EXE=$(realpath "${default_arrowslit}")
    elif [[ -f "target/x86_64-pc-windows-msvc/release/arrowslit.exe" ]]; then
      ARROWSLIT_EXE=$(realpath "target/x86_64-pc-windows-msvc/release/arrowslit.exe")
    fi
  fi
}

ISO_TOOL=""
OVMF_CODE_PATH=""
OVMF_VARS_PATH=""
OVMF_SECBOOT=0

discover_ovmf() {
  if [[ -n "${OVMF_CODE:-}" || -n "${OVMF_VARS:-}" ]]; then
    [[ -n "${OVMF_CODE:-}" && -f "${OVMF_CODE}" ]] || die "OVMF_CODE not found: ${OVMF_CODE:-<unset>}"
    [[ -n "${OVMF_VARS:-}" && -f "${OVMF_VARS}" ]] || die "OVMF_VARS not found: ${OVMF_VARS:-<unset>}"
    OVMF_CODE_PATH=$(realpath "${OVMF_CODE}")
    OVMF_VARS_PATH=$(realpath "${OVMF_VARS}")
    if [[ "${OVMF_CODE_PATH}" == *secboot* ]]; then
      OVMF_SECBOOT=1
    fi
    return 0
  fi

  # Prefer Secure Boot firmware pairs first
  local secboot_pairs=(
    "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd:/usr/share/OVMF/OVMF_VARS_4M.ms.fd"
    "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd:/usr/share/OVMF/OVMF_VARS_4M.fd"
    "/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd:/usr/share/edk2/ovmf/OVMF_VARS.secboot.fd"
    "/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd:/usr/share/edk2/x64/OVMF_VARS.4m.fd"
    "/usr/share/OVMF/x64/OVMF_CODE.secboot.4m.fd:/usr/share/OVMF/x64/OVMF_VARS.4m.fd"
    "/usr/share/qemu/OVMF_CODE.secboot.fd:/usr/share/qemu/OVMF_VARS.secboot.fd"
  )
  local pair code vars
  for pair in "${secboot_pairs[@]}"; do
    code="${pair%%:*}"
    vars="${pair#*:}"
    if [[ -f "${code}" && -f "${vars}" ]]; then
      OVMF_CODE_PATH="${code}"
      OVMF_VARS_PATH="${vars}"
      OVMF_SECBOOT=1
      return 0
    fi
  done

  # Fallback to non-Secure-Boot OVMF firmware pairs
  local plain_pairs=(
    "/usr/share/OVMF/OVMF_CODE_4M.fd:/usr/share/OVMF/OVMF_VARS_4M.fd"
    "/usr/share/OVMF/OVMF_CODE.fd:/usr/share/OVMF/OVMF_VARS.fd"
    "/usr/share/edk2/ovmf/OVMF_CODE.fd:/usr/share/edk2/ovmf/OVMF_VARS.fd"
    "/usr/share/edk2/x64/OVMF_CODE.4m.fd:/usr/share/edk2/x64/OVMF_VARS.4m.fd"
    "/usr/share/OVMF/x64/OVMF_CODE.4m.fd:/usr/share/OVMF/x64/OVMF_VARS.4m.fd"
  )
  for pair in "${plain_pairs[@]}"; do
    code="${pair%%:*}"
    vars="${pair#*:}"
    if [[ -f "${code}" && -f "${vars}" ]]; then
      OVMF_CODE_PATH="${code}"
      OVMF_VARS_PATH="${vars}"
      OVMF_SECBOOT=0
      return 0
    fi
  done

  die "OVMF firmware not found. Install the 'ovmf' / 'edk2-ovmf' package or set OVMF_CODE and OVMF_VARS."
}

check_prerequisites() {
  local missing=()

  command -v qemu-system-x86_64 >/dev/null 2>&1 || missing+=("qemu-system-x86_64")
  command -v qemu-img >/dev/null 2>&1 || missing+=("qemu-img")

  if command -v xorriso >/dev/null 2>&1; then
    ISO_TOOL="xorriso"
  elif command -v mkisofs >/dev/null 2>&1; then
    ISO_TOOL="mkisofs"
  elif command -v genisoimage >/dev/null 2>&1; then
    ISO_TOOL="genisoimage"
  else
    missing+=("xorriso (or mkisofs/genisoimage)")
  fi

  if [[ "${ENABLE_VTPM}" -eq 1 ]]; then
    command -v swtpm >/dev/null 2>&1 || missing+=("swtpm")
  fi

  if [[ "${DOWNLOAD_VIRTIO}" -eq 1 && "${DRY_RUN}" -eq 0 ]]; then
    if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
      missing+=("curl (or wget)")
    fi
  fi

  if [[ "${OCI_TAR}" -eq 1 ]]; then
    command -v tar >/dev/null 2>&1 || missing+=("tar")
    command -v sha256sum >/dev/null 2>&1 || missing+=("sha256sum")
  fi

  if [[ "${#missing[@]}" -gt 0 ]]; then
    die "Missing required host tools: ${missing[*]}"
  fi

  discover_ovmf
  log "OVMF firmware: code=${OVMF_CODE_PATH} vars=${OVMF_VARS_PATH} (secboot=${OVMF_SECBOOT})"

  if [[ ! -e /dev/kvm ]]; then
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      warn "[dry-run] /dev/kvm is not present (required for non-dry-run builds)"
    else
      die "/dev/kvm not found; KVM hardware virtualization is required"
    fi
  elif [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      warn "[dry-run] /dev/kvm is not readable/writable by $(id -un) (required for non-dry-run builds)"
    else
      die "/dev/kvm is not readable/writable by $(id -un); add user to the kvm group or run with KVM access"
    fi
  fi
}

xml_escape() {
  local s="$1"
  s="${s//&/&amp;}"
  s="${s//</&lt;}"
  s="${s//>/&gt;}"
  s="${s//\"/&quot;}"
  s="${s//\'/&apos;}"
  printf '%s' "$s"
}

virtio_os_order() {
  local edition_lc="${EDITION,,}"
  if [[ "${edition_lc}" == *"2022"* || "${OS_BUILD}" -eq 20348 ]]; then
    printf '%s\n' "2k22" "2k25" "w11"
  elif [[ "${edition_lc}" == *"windows 11"* || "${ENABLE_VTPM}" -eq 1 && "${edition_lc}" != *"server"* ]]; then
    printf '%s\n' "w11" "2k25" "2k22"
  else
    printf '%s\n' "2k25" "2k22" "w11"
  fi
}

write_autounattend_xml() {
  local dest="$1"
  local install_meta_key install_meta_val
  if [[ -n "${IMAGE_INDEX}" ]]; then
    install_meta_key="/IMAGE/INDEX"
    install_meta_val="${IMAGE_INDEX}"
  else
    install_meta_key="/IMAGE/NAME"
    install_meta_val=$(xml_escape "${EDITION}")
  fi

  local os_dirs=()
  mapfile -t os_dirs < <(virtio_os_order)

  # Pick a single matching OS directory from virtio-win.iso for WinPE.
  # Windows Server 2025 (26100) Setup aborts with 0x80070103 - 0x40031 if
  # PnpCustomizationsWinPE lists multiple versions of vioscsi.inf (e.g. both
  # 2k25 and 2k22) for the same VirtIO SCSI controller. Only vioscsi is needed
  # in WinPE; provision.ps1 stages NetKVM, viosock, and viorng on first boot.
  local winpe_os_dir="${os_dirs[0]}"
  if [[ -f "${VIRTIO_ISO}" ]] && command -v xorriso >/dev/null 2>&1; then
    local iso_vioscsi_dirs=""
    iso_vioscsi_dirs=$(xorriso -indev "${VIRTIO_ISO}" -ls /vioscsi 2>/dev/null || true)
    local cand
    for cand in "${os_dirs[@]}"; do
      if grep -Fq "'${cand}'" <<<"${iso_vioscsi_dirs}"; then
        winpe_os_dir="${cand}"
        break
      fi
    done
  fi
  log "Selected WinPE VirtIO SCSI driver dir: vioscsi\\${winpe_os_dir}\\amd64"

  local driver_paths_xml=""
  local idx=1
  local drive
  for drive in D E F; do
    driver_paths_xml+="          <PathAndCredentials wcm:action=\"add\" wcm:keyValue=\"${idx}\">"$'\n'
    driver_paths_xml+="            <Path>${drive}:\\vioscsi\\${winpe_os_dir}\\amd64</Path>"$'\n'
    driver_paths_xml+="          </PathAndCredentials>"$'\n'
    idx=$((idx + 1))
  done

  cat >"${dest}" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <SetupUILanguage>
        <UILanguage>en-US</UILanguage>
      </SetupUILanguage>
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>

    <component name="Microsoft-Windows-PnpCustomizationsWinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <DriverPaths>
${driver_paths_xml}      </DriverPaths>
    </component>

    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID>
          <WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add">
              <Order>1</Order>
              <Type>EFI</Type>
              <Size>100</Size>
            </CreatePartition>
            <CreatePartition wcm:action="add">
              <Order>2</Order>
              <Type>MSR</Type>
              <Size>16</Size>
            </CreatePartition>
            <CreatePartition wcm:action="add">
              <Order>3</Order>
              <Type>Primary</Type>
              <Extend>true</Extend>
            </CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add">
              <Order>1</Order>
              <PartitionID>1</PartitionID>
              <Format>FAT32</Format>
              <Label>System</Label>
            </ModifyPartition>
            <ModifyPartition wcm:action="add">
              <Order>2</Order>
              <PartitionID>3</PartitionID>
              <Format>NTFS</Format>
              <Label>Windows</Label>
              <Letter>C</Letter>
            </ModifyPartition>
          </ModifyPartitions>
        </Disk>
        <WillShowUI>OnError</WillShowUI>
      </DiskConfiguration>

      <ImageInstall>
        <OSImage>
          <InstallFrom>
            <MetaData wcm:action="add">
              <Key>${install_meta_key}</Key>
              <Value>${install_meta_val}</Value>
            </MetaData>
          </InstallFrom>
          <InstallTo>
            <DiskID>0</DiskID>
            <PartitionID>3</PartitionID>
          </InstallTo>
          <WillShowUI>OnError</WillShowUI>
        </OSImage>
      </ImageInstall>

      <UserData>
        <AcceptEula>true</AcceptEula>
        <FullName>Arsonist</FullName>
        <Organization>Arsonist</Organization>
      </UserData>
    </component>
  </settings>

  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <ComputerName>arsonist-uvm</ComputerName>
      <TimeZone>UTC</TimeZone>
    </component>
    <component name="Microsoft-Windows-TerminalServices-LocalSessionManager" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <fDenyTSConnections>true</fDenyTSConnections>
    </component>
    <component name="Microsoft-Windows-ServerManager-SvrMgrNc" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <DoNotOpenServerManagerAtLogon>true</DoNotOpenServerManagerAtLogon>
    </component>
  </settings>

  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>

    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <NetworkLocation>Work</NetworkLocation>
        <ProtectYourPC>3</ProtectYourPC>
        <SkipMachineOOBE>true</SkipMachineOOBE>
        <SkipUserOOBE>true</SkipUserOOBE>
      </OOBE>
      <UserAccounts>
        <AdministratorPassword>
          <Value>ArsonistBuild!2025</Value>
          <PlainText>true</PlainText>
        </AdministratorPassword>
      </UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled>
        <Username>Administrator</Username>
        <Password>
          <Value>ArsonistBuild!2025</Value>
          <PlainText>true</PlainText>
        </Password>
        <LogonCount>2</LogonCount>
      </AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Description>Run Arsonist UVM provisioning</Description>
          <RequiresUserInput>false</RequiresUserInput>
          <CommandLine>powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "\$d = [System.IO.DriveInfo]::GetDrives() | Where-Object { \$_.IsReady -and (Test-Path (\$_.Name + 'provision.ps1')) } | Select-Object -First 1; if (-not \$d) { throw 'provision.ps1 not found on any volume' }; &amp; (\$d.Name + 'provision.ps1')"</CommandLine>
        </SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
EOF
}

write_provision_ps1() {
  local dest="$1"
  local os_dirs=()
  mapfile -t os_dirs < <(virtio_os_order)
  local ps_os_dirs="'${os_dirs[0]}', '${os_dirs[1]}', '${os_dirs[2]}', 'w10'"

  cat >"${dest}" <<EOF
# Arsonist Windows KVM UVM Provisioner (Phase 1 & Phase 2)
\$ErrorActionPreference = 'Continue'
\$ProgressPreference = 'SilentlyContinue'

\$PhaseFile = 'C:\ProgramData\arsonist-uvm-phase'
\$LocalScript = 'C:\ProgramData\arsonist-provision.ps1'
\$LogFile = 'C:\ProgramData\arsonist-uvm-provision.log'
\$InstallDir = 'C:\Program Files\Arsonist'
\$PreferredOsDirs = @(${ps_os_dirs})

function Write-Log {
  param([string]\$Message)
  \$line = "[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-ddTHH:mm:ssZ'), \$Message
  Write-Host \$line
  try { Add-Content -Path \$LogFile -Value \$line -ErrorAction SilentlyContinue } catch {}
  try {
    if (-not \$script:Com1) {
      \$p = New-Object System.IO.Ports.SerialPort 'COM1', 115200, 'None', 8, 'One'
      \$p.Open()
      \$script:Com1 = \$p
    }
    \$script:Com1.WriteLine(\$line)
  } catch {}
}

function Find-DriveWithFile {
  param([string]\$RelativePath)
  foreach (\$drive in [System.IO.DriveInfo]::GetDrives()) {
    if (\$drive.IsReady) {
      \$candidate = Join-Path \$drive.Name \$RelativePath
      if (Test-Path \$candidate) {
        return \$drive.Name.TrimEnd('\')
      }
    }
  }
  return \$null
}

function Import-DriverSignerCert {
  param([string]\$DriverDir)
  \$signedFile = Get-ChildItem -Path \$DriverDir -Include '*.cat', '*.sys' -File -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not \$signedFile) { return }
  try {
    \$sig = Get-AuthenticodeSignature -FilePath \$signedFile.FullName
    if (\$sig -and \$sig.SignerCertificate) {
      \$store = New-Object System.Security.Cryptography.X509Certificates.X509Store('TrustedPublisher', 'LocalMachine')
      \$store.Open('ReadWrite')
      \$store.Add(\$sig.SignerCertificate)
      \$store.Close()
      Write-Log "Trusted driver publisher certificate from \$(\$signedFile.Name)"
    }
  } catch {
    Write-Log "Warning: could not import signer cert from \$(\$signedFile.Name): \$_"
  }
}

function Install-VirtioDrivers {
  \$virtioDrive = Find-DriveWithFile 'vioscsi'
  if (-not \$virtioDrive) {
    \$virtioDrive = Find-DriveWithFile 'viosock'
  }
  if (-not \$virtioDrive) {
    Write-Log 'WARNING: virtio-win ISO drive not found; skipping VirtIO driver installation'
    return
  }
  Write-Log "Found virtio-win media at \$virtioDrive"

  \$drivers = @('vioscsi', 'NetKVM', 'viosock', 'viorng')
  foreach (\$drv in \$drivers) {
    \$drvDir = \$null
    foreach (\$osDir in \$PreferredOsDirs) {
      \$candidate = Join-Path \$virtioDrive "\$drv\\\$osDir\amd64"
      if (Test-Path \$candidate) {
        \$drvDir = \$candidate
        break
      }
    }
    if (-not \$drvDir) {
      Write-Log "WARNING: Driver directory for \$drv not found on \$virtioDrive"
      continue
    }

    Import-DriverSignerCert -DriverDir \$drvDir
    \$infFiles = Get-ChildItem -Path \$drvDir -Filter '*.inf' -File -ErrorAction SilentlyContinue
    foreach (\$inf in \$infFiles) {
      Write-Log "Installing VirtIO driver: \$(\$inf.FullName)"
      \$proc = Start-Process -FilePath 'pnputil.exe' -ArgumentList @('/add-driver', \$inf.FullName, '/install') -Wait -NoNewWindow -PassThru
      # 0 = success, 3010 = success (reboot required), 259 = staged in DriverStore (no matching device currently attached)
      if (\$proc.ExitCode -notin @(0, 3010, 259)) {
        Write-Log "WARNING: pnputil returned exit code \$(\$proc.ExitCode) for \$(\$inf.Name)"
      } else {
        Write-Log "pnputil succeeded (exit \$(\$proc.ExitCode)) for \$(\$inf.Name)"
      }
    }
  }
}

function Install-ArsonistBinaries {
  param([string]\$UnattendDrive)
  New-Item -ItemType Directory -Path \$InstallDir -Force | Out-Null

  \$arsonistSrc = Join-Path \$UnattendDrive 'arsonist.exe'
  if (Test-Path \$arsonistSrc) {
    \$arsonistDst = Join-Path \$InstallDir 'arsonist.exe'
    Copy-Item -Path \$arsonistSrc -Destination \$arsonistDst -Force
    Write-Log "Installed arsonist.exe to \$arsonistDst"

    # Remove existing service definition if re-running
    Start-Process -FilePath 'sc.exe' -ArgumentList 'delete ArsonistGuest' -Wait -NoNewWindow | Out-Null
    Start-Sleep -Seconds 1

    # Register ArsonistGuest Windows Service
    \$createArgs = 'create ArsonistGuest binPath= "\"C:\Program Files\Arsonist\arsonist.exe\" windows-guest" start= auto DisplayName= "Arsonist Guest Agent"'
    \$pCreate = Start-Process -FilePath 'sc.exe' -ArgumentList \$createArgs -Wait -NoNewWindow -PassThru
    Write-Log "sc.exe create ArsonistGuest exited with \$(\$pCreate.ExitCode)"

    Start-Process -FilePath 'sc.exe' -ArgumentList 'description ArsonistGuest "Arsonist Windows guest agent (viosock and AF_HYPERV)"' -Wait -NoNewWindow | Out-Null
    Start-Process -FilePath 'sc.exe' -ArgumentList 'failure ArsonistGuest reset= 86400 actions= restart/1000/restart/2000/restart/5000' -Wait -NoNewWindow | Out-Null
    Start-Process -FilePath 'sc.exe' -ArgumentList 'failureflag ArsonistGuest 1' -Wait -NoNewWindow | Out-Null
  } else {
    Write-Log 'WARNING: arsonist.exe not present on provisioning media; ArsonistGuest service not registered'
  }

  \$arrowslitSrc = Join-Path \$UnattendDrive 'arrowslit.exe'
  if (Test-Path \$arrowslitSrc) {
    \$arrowslitDst = Join-Path \$InstallDir 'arrowslit.exe'
    Copy-Item -Path \$arrowslitSrc -Destination \$arrowslitDst -Force
    Write-Log "Installed arrowslit.exe to \$arrowslitDst"
  }
}

function Disable-UnneededServices {
  \$services = @(
    'wuauserv',
    'UsoSvc',
    'DiagTrack',
    'BITS',
    'SysMain',
    'WinRM',
    'Spooler',
    'DispBrokerDesktopSvc',
    'LanmanServer',
    'LanmanWorkstation',
    'RemoteRegistry',
    'SharedAccess',
    'nvagent',
    'WinHttpAutoProxySvc',
    'W32Time',
    'wmiApSrv',
    'gpsvc'
  )
  foreach (\$svc in \$services) {
    try {
      \$s = Get-Service -Name \$svc -ErrorAction SilentlyContinue
      if (\$s) {
        if (\$s.Status -ne 'Stopped') {
          Stop-Service -Name \$svc -Force -ErrorAction SilentlyContinue
        }
        Set-Service -Name \$svc -StartupType Disabled -ErrorAction SilentlyContinue
      }
      \$regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\\\$svc"
      if (Test-Path \$regPath) {
        Set-ItemProperty -Path \$regPath -Name 'Start' -Value 4 -Type DWord -ErrorAction SilentlyContinue
      }
      Write-Log "Disabled service: \$svc"
    } catch {
      Write-Log "Warning: could not disable service \${svc}: \$_"
    }
  }
}

function Disable-UnneededScheduledTasks {
  \$taskPaths = @(
    '\Microsoft\Windows\Defrag\',
    '\Microsoft\Windows\Application Experience\',
    '\Microsoft\Windows\Customer Experience Improvement Program\',
    '\Microsoft\Windows\DiskDiagnostic\',
    '\Microsoft\Windows\Diagnosis\',
    '\Microsoft\Windows\Maintenance\',
    '\Microsoft\Windows\TaskScheduler\',
    '\Microsoft\Windows\Autochk\',
    '\Microsoft\Windows\WindowsUpdate\',
    '\Microsoft\Windows\UpdateOrchestrator\'
  )
  foreach (\$path in \$taskPaths) {
    try {
      \$tasks = Get-ScheduledTask -TaskPath \$path -ErrorAction SilentlyContinue
      foreach (\$t in \$tasks) {
        Disable-ScheduledTask -InputObject \$t -ErrorAction SilentlyContinue | Out-Null
      }
    } catch {}
  }
  Write-Log 'Disabled background maintenance, defrag, and telemetry scheduled tasks'
}

function Remove-UnneededFeatures {
  \$features = @(
    'Windows-Defender',
    'Windows-Defender-Features',
    'SMB1Protocol',
    'SMB1Protocol-Client',
    'SMB1Protocol-Server',
    'SMB1Protocol-Deprecation',
    'Printing-Server-Foundation-Features',
    'ServerMediaFoundation',
    'TelnetClient',
    'BitLocker'
  )
  foreach (\$feat in \$features) {
    try {
      \$info = Get-WindowsOptionalFeature -Online -FeatureName \$feat -ErrorAction SilentlyContinue
      if (\$info -and \$info.State -ne 'DisabledWithPayloadRemoved') {
        Write-Log "Removing optional feature: \$feat (current state: \$(\$info.State))"
        Disable-WindowsOptionalFeature -Online -FeatureName \$feat -Remove -NoRestart -ErrorAction SilentlyContinue | Out-Null
      }
    } catch {
      Write-Log "Warning: feature removal skipped for \${feat}: \$_"
    }
  }
}

function Clear-FreeSpaceZeros {
  # With QEMU discard=unmap,detect-zeroes=unmap and scsi-hd rotation_rate=1,
  # NTFS ReTrim issues SCSI UNMAP directly to the host qcow2 so free clusters
  # become sparse holes immediately without ballooning disk-raw.qcow2 with a
  # multi-gigabyte zero-fill file.
  \$trimmed = \$false
  try {
    Write-Log 'Issuing SCSI UNMAP / ReTrim on C: (Optimize-Volume -ReTrim)'
    Optimize-Volume -DriveLetter C -ReTrim -Verbose -ErrorAction Stop
    \$trimmed = \$true
  } catch {
    Write-Log "Optimize-Volume -ReTrim unavailable or failed: \$_"
  }

  if (-not \$trimmed) {
    try {
      Write-Log 'Trying defrag.exe C: /L (SCSI UNMAP / Retrim)'
      \$p = Start-Process -FilePath 'defrag.exe' -ArgumentList 'C: /L' -Wait -PassThru -NoNewWindow
      if (\$p.ExitCode -eq 0) {
        \$trimmed = \$true
      } else {
        Write-Log "defrag.exe C: /L exited with code \$(\$p.ExitCode)"
      }
    } catch {
      Write-Log "defrag.exe C: /L failed: \$_"
    }
  }

  if (\$trimmed) {
    Write-Log 'SCSI UNMAP / ReTrim succeeded; skipping zero-fill file'
    return
  }

  # Fallback if ReTrim is unavailable: prefer sdelete, else single-pass zero writer.
  # QEMU detect-zeroes=unmap still punches holes rather than ballooning host disk.
  \$sdelete = Get-Command 'sdelete64.exe', 'sdelete.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
  if (\$sdelete) {
    Write-Log "Running \$(\$sdelete.Source) -accepteula -z C:"
    & \$sdelete.Source -accepteula -z C:
    return
  }

  Write-Log 'Running single-pass zero-free-space fallback on C:\'
  \$zeroFile = 'C:\arsonist-zero-free.tmp'
  try {
    \$drive = [System.IO.DriveInfo]::new('C')
    \$reserveBytes = 64MB
    \$chunkSize = 16MB
    \$toWrite = [int64]\$drive.AvailableFreeSpace - \$reserveBytes
    if (\$toWrite -gt 0) {
      \$buf = New-Object byte[] \$chunkSize
      \$fs = [System.IO.File]::Open(\$zeroFile, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
      try {
        \$remaining = \$toWrite
        while (\$remaining -gt 0) {
          \$n = [int][Math]::Min(\$remaining, \$chunkSize)
          \$fs.Write(\$buf, 0, \$n)
          \$remaining -= \$n
        }
        \$fs.Flush(\$true)
      } finally {
        \$fs.Dispose()
      }
    }
  } catch {
    Write-Log "Zero-free-space write stopped at disk boundary: \$_"
  } finally {
    Remove-Item -Path \$zeroFile -Force -ErrorAction SilentlyContinue
  }
}

# Determine current phase
\$phase = '1'
if (Test-Path \$PhaseFile) {
  \$phase = (Get-Content -Path \$PhaseFile -Raw -ErrorAction SilentlyContinue).Trim()
}
Write-Log "=== Arsonist UVM provisioning starting (Phase \$phase) ==="

if (\$phase -eq '1') {
  \$unattendDrive = Find-DriveWithFile 'provision.ps1'
  if (-not \$unattendDrive) {
    throw 'Could not locate provisioning ISO containing provision.ps1'
  }
  Write-Log "Found provisioning ISO at \$unattendDrive"

  # 1. Install VirtIO drivers (vioscsi, NetKVM, viosock, viorng)
  Install-VirtioDrivers

  # 2. Install arsonist.exe (+ optional arrowslit.exe) and ArsonistGuest service
  Install-ArsonistBinaries -UnattendDrive \$unattendDrive

  # 3. Disable Server Core sconfig auto-launch if present
  try {
    if (Get-Command Set-SConfig -ErrorAction SilentlyContinue) {
      Set-SConfig -AutoLaunch \$false -ErrorAction SilentlyContinue
    }
  } catch {}

  # 4. Enable Windows Containers optional feature (vmcompute.dll + wcifs)
  Write-Log 'Enabling Windows optional feature: Containers'
  try {
    Enable-WindowsOptionalFeature -Online -FeatureName Containers -All -NoRestart -ErrorAction Stop | Out-Null
    Write-Log 'Containers feature staged (reboot required to finalize)'
  } catch {
    Write-Log "WARNING: Failed to enable Containers feature: \$_"
  }

  # 5. Tier 1 + safe Tier 2 feature/service/task stripping + disable pagefile/hibernation before reboot
  Remove-UnneededFeatures
  Disable-UnneededServices
  Disable-UnneededScheduledTasks
  Write-Log 'Disabling hibernation and pagefile before reboot'
  Start-Process -FilePath 'powercfg.exe' -ArgumentList '/h off' -Wait -NoNewWindow | Out-Null
  try {
    \$cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    if (\$cs -and \$cs.AutomaticManagedPagefile) {
      Set-CimInstance -InputObject \$cs -Property @{ AutomaticManagedPagefile = \$false } -ErrorAction SilentlyContinue
    }
  } catch {}
  \$mmKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
  Set-ItemProperty -Path \$mmKey -Name 'PagingFiles' -Value ([string[]]@()) -ErrorAction SilentlyContinue

  # 6. Persist script & register Phase 2 RunOnce, then reboot to finalize Containers
  Copy-Item -Path (Join-Path \$unattendDrive 'provision.ps1') -Destination \$LocalScript -Force
  Set-Content -Path \$PhaseFile -Value '2' -NoNewline -Force

  \$runOnceKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
  Set-ItemProperty -Path \$runOnceKey -Name 'ArsonistProvisionPhase2' -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \$LocalScript" -Force

  # Ensure AutoLogon executes Phase 2 after reboot
  \$winlogonKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
  Set-ItemProperty -Path \$winlogonKey -Name 'AutoAdminLogon' -Value '1' -Force
  Set-ItemProperty -Path \$winlogonKey -Name 'AutoLogonCount' -Value 1 -Type DWord -Force

  Write-Log 'Phase 1 complete; rebooting into Phase 2...'
  Start-Process -FilePath 'shutdown.exe' -ArgumentList '/r /t 0 /f' -Wait -NoNewWindow
  exit 0
}

# === Phase 2 ===
Write-Log 'Phase 2 active after Containers feature reboot'

# Re-verify disabled services & tasks after servicing reboot
Disable-UnneededServices
Disable-UnneededScheduledTasks

# Delete WinRE (Winre.wim)
Write-Log 'Disabling and deleting WinRE (Winre.wim)'
Start-Process -FilePath 'reagentc.exe' -ArgumentList '/disable' -Wait -NoNewWindow | Out-Null
\$winrePaths = @(
  'C:\Windows\System32\Recovery\Winre.wim',
  'C:\Recovery\WindowsRE\Winre.wim'
)
foreach (\$p in \$winrePaths) {
  if (Test-Path \$p) {
    attrib.exe -s -h -r \$p 2>\$null
    Remove-Item -Path \$p -Force -ErrorAction SilentlyContinue
    Write-Log "Removed \$p"
  }
}

# Remove leftover pagefile/hiberfil now that they are disabled across reboot
foreach (\$pf in @('C:\pagefile.sys', 'C:\hiberfil.sys', 'C:\swapfile.sys')) {
  if (Test-Path \$pf) {
    attrib.exe -s -h -r \$pf 2>\$null
    Remove-Item -Path \$pf -Force -ErrorAction SilentlyContinue
    Write-Log "Removed \$pf"
  }
}

# Clear SoftwareDistribution & temp caches
Write-Log 'Clearing SoftwareDistribution and temp caches'
\$cleanDirs = @(
  'C:\Windows\SoftwareDistribution\Download',
  'C:\Windows\Temp',
  'C:\Windows\Logs\CBS',
  'C:\Windows\Logs\DISM',
  \$env:TEMP
)
foreach (\$dir in \$cleanDirs) {
  if (\$dir -and (Test-Path \$dir)) {
    Get-ChildItem -Path \$dir -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
  }
}

# Component store cleanup (/ResetBase) + CompactOS
Write-Log 'Running DISM /StartComponentCleanup /ResetBase'
\$pDism = Start-Process -FilePath 'dism.exe' -ArgumentList '/Online /Cleanup-Image /StartComponentCleanup /ResetBase' -Wait -NoNewWindow -PassThru
Write-Log "DISM ResetBase exited with \$(\$pDism.ExitCode)"

Write-Log 'Enabling CompactOS (compact /compactos:always)'
\$pCompact = Start-Process -FilePath 'compact.exe' -ArgumentList '/compactos:always' -Wait -NoNewWindow -PassThru
Write-Log "compact /compactos:always exited with \$(\$pCompact.ExitCode)"

try {
  \$vol = Get-Volume -DriveLetter C -ErrorAction SilentlyContinue
  if (\$vol) {
    \$usedMiB = [math]::Round((\$vol.Size - \$vol.SizeRemaining) / 1MB, 1)
    Write-Log "METRIC: C: NTFS used after CompactOS = \${usedMiB} MiB"
  }
  \$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
  if (\$os) {
    \$ramUsedMiB = [math]::Round((\$os.TotalVisibleMemorySize - \$os.FreePhysicalMemory) / 1KB, 1)
    Write-Log "METRIC: Guest OS physical RAM used = \${ramUsedMiB} MiB"
  }
} catch {}

# Remove AutoLogon and RunOnce keys
Write-Log 'Removing AutoLogon and RunOnce registry entries'
\$winlogonKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty -Path \$winlogonKey -Name 'AutoAdminLogon' -Value '0' -ErrorAction SilentlyContinue
Remove-ItemProperty -Path \$winlogonKey -Name 'DefaultPassword' -ErrorAction SilentlyContinue
Remove-ItemProperty -Path \$winlogonKey -Name 'AutoLogonCount' -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' -Name 'ArsonistProvisionPhase2' -ErrorAction SilentlyContinue

# Zero free space & trim
Clear-FreeSpaceZeros

# Clean up provisioning phase files
Remove-Item -Path \$PhaseFile -Force -ErrorAction SilentlyContinue
Remove-Item -Path \$LocalScript -Force -ErrorAction SilentlyContinue

Write-Log 'Phase 2 complete; shutting down cleanly...'
Start-Process -FilePath 'shutdown.exe' -ArgumentList '/s /t 0 /f' -Wait -NoNewWindow
exit 0
EOF
}

build_autounattend_iso() {
  local stage_dir="${WORK_DIR}/unattend-iso"
  local iso_path="$1"
  mkdir -p "${stage_dir}"

  write_autounattend_xml "${stage_dir}/Autounattend.xml"
  write_provision_ps1 "${stage_dir}/provision.ps1"

  if [[ -n "${ARSONIST_EXE}" ]]; then
    cp "${ARSONIST_EXE}" "${stage_dir}/arsonist.exe"
    log "Staged arsonist.exe into autounattend.iso: ${ARSONIST_EXE}"
  fi
  if [[ -n "${ARROWSLIT_EXE}" ]]; then
    cp "${ARROWSLIT_EXE}" "${stage_dir}/arrowslit.exe"
    log "Staged arrowslit.exe into autounattend.iso: ${ARROWSLIT_EXE}"
  fi

  case "${ISO_TOOL}" in
    xorriso)
      xorriso -as mkisofs -quiet -J -R -V "ARSONIST_UNATTEND" -o "${iso_path}" "${stage_dir}"
      ;;
    mkisofs)
      mkisofs -quiet -J -R -V "ARSONIST_UNATTEND" -o "${iso_path}" "${stage_dir}"
      ;;
    genisoimage)
      genisoimage -quiet -J -R -V "ARSONIST_UNATTEND" -o "${iso_path}" "${stage_dir}"
      ;;
    *)
      die "Unsupported ISO builder tool: ${ISO_TOOL}"
      ;;
  esac
  log "Generated secondary ISO: ${iso_path}"
}

write_windows_json() {
  local dest="$1"
  local vtpm_bool="false"
  if [[ "${ENABLE_VTPM}" -eq 1 ]]; then
    vtpm_bool="true"
  fi

  # Matches `crates/arsonist-images/src/windows.rs::Metadata` (`#[serde(deny_unknown_fields)]`).
  if [[ "${OVMF_SECBOOT}" -eq 1 ]]; then
    cat >"${dest}" <<EOF
{
  "secure_boot_template": "${MSFT_SECURE_BOOT_GUID}",
  "enable_vtpm": ${vtpm_bool},
  "enable_ui": false,
  "os_build": ${OS_BUILD}
}
EOF
  else
    cat >"${dest}" <<EOF
{
  "enable_vtpm": ${vtpm_bool},
  "enable_ui": false,
  "os_build": ${OS_BUILD}
}
EOF
  fi
  log "Wrote metadata: ${dest}"
}

download_virtio_iso() {
  local dest="${WORK_DIR}/virtio-win.iso"
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "[dry-run] Would download ${VIRTIO_STABLE_URL} -> ${dest}"
    VIRTIO_ISO="${dest}"
    return 0
  fi

  log "Downloading Fedora stable virtio-win.iso from ${VIRTIO_STABLE_URL}..."
  if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 3 --output "${dest}" "${VIRTIO_STABLE_URL}"
  else
    wget -O "${dest}" "${VIRTIO_STABLE_URL}"
  fi
  VIRTIO_ISO="${dest}"
  log "Downloaded virtio-win.iso: ${VIRTIO_ISO}"
}

build_qemu_cmd() {
  local work_disk="$1"
  local work_ovmf_vars="$2"
  local autounattend_iso="$3"
  local monitor_sock="$4"
  local swtpm_sock="$5"

  QEMU_CMD=(
    qemu-system-x86_64
    -enable-kvm
  )

  if [[ "${OVMF_SECBOOT}" -eq 1 ]]; then
    QEMU_CMD+=(
      -machine q35,smm=on
      -global driver=cfi.pflash01,property=secure,value=on
      -global ICH9-LPC.disable_s3=1
    )
  else
    QEMU_CMD+=(
      -machine q35
    )
  fi

  QEMU_CMD+=(
    -cpu "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_vpindex,hv_synic,hv_stimer,hv_tlbflush,hv_ipi,hv_time"
    -m "${MEMORY}"
    -smp "${CPUS}"
    -vga std
    -display none
    -serial stdio
    -monitor "unix:${monitor_sock},server=on,wait=off"
    -nic none
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE_PATH}"
    -drive "if=pflash,format=raw,file=${work_ovmf_vars}"
    -device virtio-scsi-pci,id=scsi0
    -drive "file=${work_disk},if=none,id=hd0,format=qcow2,cache=writeback,discard=unmap,detect-zeroes=unmap"
    -device "scsi-hd,bus=scsi0.0,drive=hd0,bootindex=1,rotation_rate=1"
    -drive "file=${WINDOWS_ISO},if=none,id=cd_win,media=cdrom,readonly=on"
    -device "ide-cd,bus=ide.0,drive=cd_win,bootindex=2"
    -drive "file=${VIRTIO_ISO},if=none,id=cd_virtio,media=cdrom,readonly=on"
    -device "ide-cd,bus=ide.1,drive=cd_virtio"
    -drive "file=${autounattend_iso},if=none,id=cd_unattend,media=cdrom,readonly=on"
    -device "ide-cd,bus=ide.2,drive=cd_unattend"
    -device virtio-rng-pci
  )

  if [[ "${ENABLE_VTPM}" -eq 1 ]]; then
    QEMU_CMD+=(
      -chardev "socket,id=chrtpm,path=${swtpm_sock}"
      -tpmdev "emulator,id=tpm0,chardev=chrtpm"
      -device "tpm-tis,tpmdev=tpm0"
    )
  fi
}

shell_quote_clean() {
  local s="$1"
  if [[ "$s" =~ ^[a-zA-Z0-9_./:=,@+-]+$ ]]; then
    printf '%s' "$s"
  else
    printf '%q' "$s"
  fi
}

print_qemu_cmd() {
  local i=1
  local n=${#QEMU_CMD[@]}
  printf '%s' "$(shell_quote_clean "${QEMU_CMD[0]}")"
  while ((i < n)); do
    local cur="${QEMU_CMD[$i]}"
    if [[ "${cur}" == -* ]] && ((i + 1 < n)) && [[ "${QEMU_CMD[$((i + 1))]}" != -* ]]; then
      printf ' \\\n  %s %s' "$(shell_quote_clean "${cur}")" "$(shell_quote_clean "${QEMU_CMD[$((i + 1))]}")"
      i=$((i + 2))
    else
      printf ' \\\n  %s' "$(shell_quote_clean "${cur}")"
      i=$((i + 1))
    fi
  done
  printf '\n'
}

start_cd_boot_key_helper() {
  local monitor_sock="$1"
  # Standard Windows UEFI ISOs use efisys.bin ("Press any key to boot from CD or DVD...").
  # Send Space a few times during initial cold boot so unattended setup starts headlessly.
  if command -v python3 >/dev/null 2>&1; then
    (
      python3 - "${monitor_sock}" <<'PY'
import socket, sys, time
sock_path = sys.argv[1]
deadline = time.time() + 18.0
s = None
while time.time() < deadline:
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(sock_path)
        break
    except OSError:
        s.close()
        s = None
        time.sleep(0.25)
if s is None:
    sys.exit(0)
try:
    for _ in range(10):
        time.sleep(1.0)
        s.sendall(b"sendkey spc\n")
except OSError:
    pass
finally:
    s.close()
PY
    ) >/dev/null 2>&1 &
    KEY_HELPER_PID=$!
  elif command -v socat >/dev/null 2>&1; then
    (
      local i
      for i in $(seq 1 10); do
        sleep 1
        [[ -S "${monitor_sock}" ]] || continue
        printf 'sendkey spc\n' | socat - "UNIX-CONNECT:${monitor_sock}" >/dev/null 2>&1 || true
      done
    ) &
    KEY_HELPER_PID=$!
  else
    warn "Neither python3 nor socat found; if your Windows ISO uses efisys.bin it may prompt 'Press any key to boot from CD'"
  fi
}

start_swtpm() {
  local swtpm_dir="${WORK_DIR}/swtpm"
  local swtpm_sock="$1"
  mkdir -p "${swtpm_dir}"
  swtpm socket \
    --tpmstate "dir=${swtpm_dir}" \
    --ctrl "type=unixio,path=${swtpm_sock}" \
    --tpm2 \
    --log level=0 &
  SWTPM_PID=$!

  local i
  for i in $(seq 1 50); do
    [[ -S "${swtpm_sock}" ]] && return 0
    kill -0 "${SWTPM_PID}" 2>/dev/null || die "swtpm exited prematurely"
    sleep 0.1
  done
  die "Timed out waiting for swtpm control socket at ${swtpm_sock}"
}

build_oci_tar() {
  local oci_dir="${WORK_DIR}/oci-layout"
  local blobs_dir="${oci_dir}/blobs/sha256"
  local layer_tar="${WORK_DIR}/layer.tar"
  local oci_tar_out="${OUTPUT_DIR}/oci-image.tar"
  mkdir -p "${blobs_dir}"

  log "Packaging OCI Image Layout tarball: ${oci_tar_out}"
  tar -cf "${layer_tar}" -C "${OUTPUT_DIR}" disk.qcow2 windows.json ovmf_vars.fd
  local layer_sha layer_size
  layer_sha=$(sha256sum "${layer_tar}" | awk '{print $1}')
  layer_size=$(stat -c%s "${layer_tar}")
  mv "${layer_tar}" "${blobs_dir}/${layer_sha}"

  local created
  created=$(date -u +%Y-%m-%dT%H:%M:%SZ)

  local config_file="${WORK_DIR}/oci-config.json"
  cat >"${config_file}" <<EOF
{
  "created": "${created}",
  "architecture": "amd64",
  "os": "windows",
  "os.version": "10.0.${OS_BUILD}",
  "config": {},
  "rootfs": {
    "type": "layers",
    "diff_ids": [
      "sha256:${layer_sha}"
    ]
  }
}
EOF
  local config_sha config_size
  config_sha=$(sha256sum "${config_file}" | awk '{print $1}')
  config_size=$(stat -c%s "${config_file}")
  mv "${config_file}" "${blobs_dir}/${config_sha}"

  local manifest_file="${WORK_DIR}/oci-manifest.json"
  cat >"${manifest_file}" <<EOF
{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.manifest.v1+json",
  "config": {
    "mediaType": "application/vnd.oci.image.config.v1+json",
    "digest": "sha256:${config_sha}",
    "size": ${config_size}
  },
  "layers": [
    {
      "mediaType": "application/vnd.oci.image.layer.v1.tar",
      "digest": "sha256:${layer_sha}",
      "size": ${layer_size}
    }
  ]
}
EOF
  local manifest_sha manifest_size
  manifest_sha=$(sha256sum "${manifest_file}" | awk '{print $1}')
  manifest_size=$(stat -c%s "${manifest_file}")
  mv "${manifest_file}" "${blobs_dir}/${manifest_sha}"

  printf '{"imageLayoutVersion":"1.0.0"}\n' >"${oci_dir}/oci-layout"

  cat >"${oci_dir}/index.json" <<EOF
{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.index.v1+json",
  "manifests": [
    {
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "digest": "sha256:${manifest_sha}",
      "size": ${manifest_size},
      "platform": {
        "architecture": "amd64",
        "os": "windows",
        "os.version": "10.0.${OS_BUILD}"
      }
    }
  ]
}
EOF

  tar -cf "${oci_tar_out}" -C "${oci_dir}" oci-layout index.json blobs
  log "Wrote OCI Image Layout tarball: ${oci_tar_out}"
}

main() {
  parse_args "$@"
  validate_args
  check_prerequisites

  mkdir -p "${OUTPUT_DIR}"
  OUTPUT_DIR=$(realpath "${OUTPUT_DIR}")
  local tmp_root="${TMPDIR:-}"
  if [[ -z "${tmp_root}" ]]; then
    if [[ -d /data && -w /data ]]; then
      tmp_root="/data/tmp"
    else
      tmp_root="/tmp"
    fi
  fi
  mkdir -p "${tmp_root}"
  WORK_DIR=$(mktemp -d "${tmp_root}/arsonist-win-uvm.XXXXXX")
  log "Working directory: ${WORK_DIR}"

  if [[ "${DOWNLOAD_VIRTIO}" -eq 1 ]]; then
    download_virtio_iso
  fi

  local autounattend_iso="${WORK_DIR}/autounattend.iso"
  local work_disk="${WORK_DIR}/disk-raw.qcow2"
  local work_ovmf_vars="${WORK_DIR}/ovmf_vars.fd"
  local monitor_sock="${WORK_DIR}/monitor.sock"
  local swtpm_sock="${WORK_DIR}/swtpm/swtpm.sock"

  build_autounattend_iso "${autounattend_iso}"
  write_windows_json "${OUTPUT_DIR}/windows.json"
  cp "${OVMF_VARS_PATH}" "${work_ovmf_vars}"
  build_qemu_cmd "${work_disk}" "${work_ovmf_vars}" "${autounattend_iso}" "${monitor_sock}" "${swtpm_sock}"

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    cp "${autounattend_iso}" "${OUTPUT_DIR}/autounattend.iso"
    log "[dry-run] Saved autounattend.iso to ${OUTPUT_DIR}/autounattend.iso"
    log "[dry-run] Planned qemu-img create -f qcow2 ${work_disk} ${DISK_SIZE}"
    if [[ "${ENABLE_VTPM}" -eq 1 ]]; then
      log "[dry-run] Planned swtpm socket --tpmstate dir=${WORK_DIR}/swtpm --ctrl type=unixio,path=${swtpm_sock} --tpm2"
    fi
    log "[dry-run] QEMU command:"
    print_qemu_cmd
    log "[dry-run] Post-boot steps skipped: qemu-img convert -c -> ${OUTPUT_DIR}/disk.qcow2, copy ovmf_vars.fd -> ${OUTPUT_DIR}/ovmf_vars.fd"
    if [[ "${OCI_TAR}" -eq 1 ]]; then
      log "[dry-run] Would also package OCI layout tarball -> ${OUTPUT_DIR}/oci-image.tar"
    fi
    return 0
  fi

  log "Creating ${DISK_SIZE} working disk: ${work_disk}"
  qemu-img create -f qcow2 "${work_disk}" "${DISK_SIZE}"

  if [[ "${ENABLE_VTPM}" -eq 1 ]]; then
    log "Starting swtpm virtual TPM 2.0 emulator"
    start_swtpm "${swtpm_sock}"
  fi

  log "Booting headless QEMU/KVM to install and provision Windows (this takes ~15-30 minutes)..."
  print_qemu_cmd
  start_cd_boot_key_helper "${monitor_sock}"

  "${QEMU_CMD[@]}"

  if [[ -n "${KEY_HELPER_PID}" ]] && kill -0 "${KEY_HELPER_PID}" 2>/dev/null; then
    kill "${KEY_HELPER_PID}" 2>/dev/null || true
    wait "${KEY_HELPER_PID}" 2>/dev/null || true
    KEY_HELPER_PID=""
  fi

  log "Guest powered off cleanly; compacting and compressing qcow2 disk..."
  qemu-img convert -f qcow2 -O qcow2 -c "${work_disk}" "${OUTPUT_DIR}/disk.qcow2"
  cp "${work_ovmf_vars}" "${OUTPUT_DIR}/ovmf_vars.fd"

  if [[ "${OCI_TAR}" -eq 1 ]]; then
    build_oci_tar
  fi

  local outputs=("${OUTPUT_DIR}/disk.qcow2" "${OUTPUT_DIR}/windows.json" "${OUTPUT_DIR}/ovmf_vars.fd")
  if [[ "${OCI_TAR}" -eq 1 ]]; then
    outputs+=("${OUTPUT_DIR}/oci-image.tar")
  fi

  log "Build complete! Outputs in ${OUTPUT_DIR}:"
  ls -lh "${outputs[@]}"
}

main "$@"
