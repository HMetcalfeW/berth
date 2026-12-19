package transport

import (
	"fmt"
	"strings"

	"berth.io/berth/internal/config"
)

func renderNFTReloadScript() string {
	return `#!/usr/bin/env bash
set -euo pipefail
umask 077

# Caller holds /run/berth-maint.lock (nftables.service ExecReload via flock).
BERTH_RUN="/run/berth"
DEADLINE_FILE="${BERTH_RUN}/maint.deadline"
MAINT_SETS="${BERTH_RUN}/maint-sets.nft"
LEASE_SETS="${BERTH_RUN}/lease-sets.nft"
NFT_CONF="/etc/nftables.conf"

mkdir -p "${BERTH_RUN}"
touch "${LEASE_SETS}"

tmp_dir="$(mktemp -d "${BERTH_RUN}/.reload-XXXXXX")"
cleanup() {
  rm -rf "${tmp_dir}"
}
trap cleanup EXIT

backup_sets="${tmp_dir}/maint-sets.bak"
backup_table="${tmp_dir}/table-berth.bak"
if [ -f "${MAINT_SETS}" ]; then
  cp -p "${MAINT_SETS}" "${backup_sets}"
else
  : > "${backup_sets}"
fi
/usr/sbin/nft list table inet berth > "${backup_table}" 2>/dev/null || : > "${backup_table}"

new_sets="${tmp_dir}/maint-sets.new"
: > "${new_sets}"

if [ -f "${DEADLINE_FILE}" ]; then
  mode=""
  expiry_mono=""
  if read -r mode expiry_mono _ < "${DEADLINE_FILE}" || [ -n "${mode}" ]; then
    if [[ "${expiry_mono}" =~ ^[0-9]+$ ]]; then
      now_mono="$(cut -d. -f1 /proc/uptime)"
      rem=$((expiry_mono - now_mono))
      if [ "${rem}" -gt 0 ]; then
        if [ "${rem}" -gt 1800 ]; then
          rem=1800
        fi
        case "${mode}" in
          pull)
            {
              printf 'add element inet berth maint_dns_uids { 0 timeout %ds }\n' "${rem}"
              printf 'add element inet berth maint_root_tcp { 443 timeout %ds }\n' "${rem}"
            } > "${new_sets}"
            ;;
          apt)
            apt_uid="$(id -u _apt)"
            {
              printf 'add element inet berth maint_dns_uids { 0 timeout %ds, %s timeout %ds }\n' "${rem}" "${apt_uid}" "${rem}"
              printf 'add element inet berth maint_root_tcp { 80 timeout %ds, 443 timeout %ds }\n' "${rem}" "${rem}"
              printf 'add element inet berth maint_apt_tcp { 80 timeout %ds, 443 timeout %ds }\n' "${rem}" "${rem}"
            } > "${new_sets}"
            ;;
        esac
      fi
    fi
  fi
fi

chmod 0644 "${new_sets}"
mv "${new_sets}" "${MAINT_SETS}"

if ! /usr/sbin/nft -c -f "${NFT_CONF}"; then
  cp -p "${backup_sets}" "${MAINT_SETS}"
  printf 'berth-nft-reload: validation failed for %s\n' "${NFT_CONF}" >&2
  exit 1
fi

if ! /usr/sbin/nft -f "${NFT_CONF}"; then
  cp -p "${backup_sets}" "${MAINT_SETS}"
  if [ -s "${backup_table}" ]; then
    {
      printf 'table inet berth\ndelete table inet berth\n'
      cat "${backup_table}"
    } | /usr/sbin/nft -f - || true
  fi
  printf 'berth-nft-reload: apply failed; restored previous ruleset\n' >&2
  exit 1
fi
`
}

func renderNetSyncScript() string {
	return `#!/usr/bin/env bash
set -euo pipefail
umask 077

mode="runtime"
if [ "$#" -gt 1 ]; then
  printf 'usage: berth-net-sync [--boot]\n' >&2
  exit 2
fi
if [ "$#" -eq 1 ]; then
  if [ "$1" != "--boot" ]; then
    printf 'berth-net-sync: unsupported argument: %s\n' "$1" >&2
    exit 2
  fi
  mode="boot"
fi

BERTH_RUN="/run/berth"
LOCK_FILE="/run/berth-maint.lock"
LEASE_SETS="${BERTH_RUN}/lease-sets.nft"
LEASE_STATE="${BERTH_RUN}/lease.state"

mkdir -p "${BERTH_RUN}"
exec 9>"${LOCK_FILE}"
/usr/bin/flock -x 9

if [ ! -r /sys/class/net/eth0/ifindex ]; then
  printf 'berth-net-sync: eth0 interface missing (%s)\n' "${mode}" >&2
  exit 1
fi
ifindex="$(tr -d '[:space:]' < /sys/class/net/eth0/ifindex)"
lease_file="/run/systemd/netif/leases/${ifindex}"

is_valid_ipv4() {
  local ip="$1"
  local o1 o2 o3 o4
  if [[ ! "${ip}" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
    return 1
  fi
  IFS='.' read -r o1 o2 o3 o4 <<< "${ip}"
  for octet in "${o1}" "${o2}" "${o3}" "${o4}"; do
    if [ "${octet}" -gt 255 ]; then
      return 1
    fi
  done
  return 0
}

mask_to_prefix() {
  local mask="$1"
  local o1 o2 o3 o4 bits=0 val
  IFS='.' read -r o1 o2 o3 o4 <<< "${mask}"
  for val in "${o1}" "${o2}" "${o3}" "${o4}"; do
    case "${val}" in
      255) bits=$((bits + 8)) ;;
      254) bits=$((bits + 7)) ;;
      252) bits=$((bits + 6)) ;;
      248) bits=$((bits + 5)) ;;
      240) bits=$((bits + 4)) ;;
      224) bits=$((bits + 3)) ;;
      192) bits=$((bits + 2)) ;;
      128) bits=$((bits + 1)) ;;
      0) ;;
      *) return 1 ;;
    esac
  done
  printf '%d' "${bits}"
}

calc_network_cidr() {
  local ip="$1"
  local prefix="$2"
  local o1 o2 o3 o4 ip_int mask_int net_int
  IFS='.' read -r o1 o2 o3 o4 <<< "${ip}"
  ip_int=$(( (o1 << 24) | (o2 << 16) | (o3 << 8) | o4 ))
  mask_int=$(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF ))
  net_int=$(( ip_int & mask_int ))
  printf '%d.%d.%d.%d/%d' \
    $(( (net_int >> 24) & 255 )) \
    $(( (net_int >> 16) & 255 )) \
    $(( (net_int >> 8) & 255 )) \
    $(( net_int & 255 )) \
    "${prefix}"
}

read_lease_fields() {
  local attempt=0
  local key val
  vm_ip=""
  vmnet_gw=""
  netmask=""
  while [ "${attempt}" -lt 10 ]; do
    attempt=$((attempt + 1))
    # Ignore transient .#* temp files by reading only the exact numeric ifindex lease.
    if [ -f "${lease_file}" ] && [ ! -L "${lease_file}" ]; then
      vm_ip=""
      vmnet_gw=""
      netmask=""
      while IFS='=' read -r key val || [ -n "${key}" ]; do
        case "${key}" in
          ADDRESS) vm_ip="${val%% *}" ;;
          ROUTER) vmnet_gw="${val%% *}" ;;
          NETMASK) netmask="${val%% *}" ;;
        esac
      done < "${lease_file}"
      if [ -n "${vm_ip}" ] && [ -n "${vmnet_gw}" ]; then
        return 0
      fi
    fi
    sleep 0.2
  done
  return 1
}

vm_ip=""
vmnet_gw=""
netmask=""
if ! read_lease_fields; then
  printf 'berth-net-sync: failed to read valid eth0 lease %s\n' "${lease_file}" >&2
  exit 1
fi

if ! is_valid_ipv4 "${vm_ip}" || ! is_valid_ipv4 "${vmnet_gw}"; then
  printf 'berth-net-sync: malformed IPv4 in lease (ip=%s gw=%s)\n' "${vm_ip}" "${vmnet_gw}" >&2
  exit 1
fi

prefix=""
if [ -n "${netmask}" ] && is_valid_ipv4 "${netmask}"; then
  prefix="$(mask_to_prefix "${netmask}")"
else
  addr_line="$(ip -4 -o addr show dev eth0 scope global | awk 'NR==1 {print $4}')"
  prefix="${addr_line##*/}"
fi

if [[ ! "${prefix}" =~ ^[0-9]+$ ]] || [ "${prefix}" -lt 8 ] || [ "${prefix}" -gt 30 ]; then
  printf 'berth-net-sync: invalid eth0 prefix length: %s\n' "${prefix}" >&2
  exit 1
fi

bridge100_cidr="$(calc_network_cidr "${vm_ip}" "${prefix}")"
tuple="${vm_ip} ${vmnet_gw} ${bridge100_cidr}"

if [ -f "${LEASE_STATE}" ] && [ -s "${LEASE_SETS}" ]; then
  prev_tuple="$(cat "${LEASE_STATE}")"
  if [ "${prev_tuple}" = "${tuple}" ]; then
    exit 0
  fi
fi

tmp_resolv="$(mktemp /etc/.resolv.conf.berth-XXXXXX)"
{
  printf 'nameserver %s\n' "${vmnet_gw}"
  printf 'options edns0\n'
} > "${tmp_resolv}"
chmod 0644 "${tmp_resolv}"
mv "${tmp_resolv}" /etc/resolv.conf

tmp_sets="$(mktemp "${BERTH_RUN}/.lease-sets-XXXXXX")"
{
  printf 'add element inet berth vmnet_gw { %s }\n' "${vmnet_gw}"
  printf 'add element inet berth bridge100_cidr { %s }\n' "${bridge100_cidr}"
} > "${tmp_sets}"
chmod 0644 "${tmp_sets}"
mv "${tmp_sets}" "${LEASE_SETS}"

/usr/sbin/nft -f - <<EOF
flush set inet berth vmnet_gw
flush set inet berth bridge100_cidr
add element inet berth vmnet_gw { ${vmnet_gw} }
add element inet berth bridge100_cidr { ${bridge100_cidr} }
EOF

tmp_state="$(mktemp "${BERTH_RUN}/.lease-state-XXXXXX")"
printf '%s\n' "${tuple}" > "${tmp_state}"
chmod 0644 "${tmp_state}"
mv "${tmp_state}" "${LEASE_STATE}"
`
}

func renderBerthMaintScript(spec *config.ClusterSpec) (string, error) {
	hostVPN, err := spec.HostVPNIP()
	if err != nil {
		return "", err
	}
	clusterDNS, err := spec.ClusterDNSIP()
	if err != nil {
		return "", err
	}
	var mountPaths []string
	for _, vol := range spec.Kubernetes.LocalVolumes {
		mountPaths = append(mountPaths, config.EffectiveVolumeMountPath(vol))
	}
	header := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
umask 077

HOST_VPN_IP=%q
CLUSTER_DNS_IP=%q
PRIVATE_DOMAIN=%q
LOCAL_VOL_MOUNTS=%q
`, hostVPN.String(), clusterDNS.String(), spec.PKI.PrivateDomain, strings.Join(mountPaths, " "))

	return header + berthMaintBody(), nil
}

func berthMaintBody() string {
	return `
BERTH_RUN="/run/berth"
LOCK_FILE="/run/berth-maint.lock"
DEADLINE_FILE="${BERTH_RUN}/maint.deadline"
MAINT_SETS="${BERTH_RUN}/maint-sets.nft"
LEASE_STATE="${BERTH_RUN}/lease.state"
TIMER_UNIT="berth-maint-close.timer"
TIMER_DROPIN_DIR="/run/systemd/system/${TIMER_UNIT}.d"
WG_CONF="/etc/wireguard/wg0.conf"
K3S_BIN="/usr/local/bin/k3s"
K3S_CONFIG="/etc/rancher/k3s/config.yaml"
AUDIT_POLICY="/etc/rancher/k3s/audit-policy.yaml"
PSA_CONFIG="/etc/rancher/k3s/psa-config.yaml"
ADMIN_KUBECONFIG="/etc/rancher/k3s/k3s.yaml"
K3S_TLS_DIR="/var/lib/rancher/k3s/server/tls"
K3S_STATE_DB="/var/lib/rancher/k3s/server/db/state.db"
K3S_STATE_DB_WAL="${K3S_STATE_DB}-wal"
AUDIT_DIR="/var/log/kubernetes"
AUDIT_LOG="${AUDIT_DIR}/audit.log"
KUBELET_PODS_DIR="/var/lib/kubelet/pods"
WG_TMP_DIR=""

cleanup_wg_tmp() {
  if [ -n "${WG_TMP_DIR}" ]; then
    rm -rf "${WG_TMP_DIR}"
  fi
}

now_mono_sec() {
  cut -d. -f1 /proc/uptime
}

write_atomic_file() {
  local target="$1"
  local mode="$2"
  local content="$3"
  local dir tmp
  dir="$(dirname "${target}")"
  mkdir -p "${dir}"
  tmp="$(mktemp "${dir}/.berth-tmp-XXXXXX")"
  if [ -n "${content}" ]; then
    printf '%s\n' "${content%$'\n'}" > "${tmp}"
  else
    : > "${tmp}"
  fi
  chmod "${mode}" "${tmp}"
  mv "${tmp}" "${target}"
}

is_valid_ipv4_host_cidr() {
  local cidr="$1"
  if [[ ! "${cidr}" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/32$ ]]; then
    return 1
  fi
  local o1="${BASH_REMATCH[1]}"
  local o2="${BASH_REMATCH[2]}"
  local o3="${BASH_REMATCH[3]}"
  local o4="${BASH_REMATCH[4]}"
  local octet
  for octet in "${o1}" "${o2}" "${o3}" "${o4}"; do
    if [ $((10#${octet})) -gt 255 ]; then
      return 1
    fi
  done
  return 0
}

flush_maint_sets() {
  /usr/sbin/nft -f - <<'EOF'
flush set inet berth maint_dns_uids
flush set inet berth maint_root_tcp
flush set inet berth maint_apt_tcp
EOF
}

arm_close_timer() {
  local sec="$1"
  if [ "${sec}" -lt 1 ]; then
    sec=1
  fi
  mkdir -p "${TIMER_DROPIN_DIR}"
  write_atomic_file "${TIMER_DROPIN_DIR}/10-ttl.conf" 0644 "$(printf '[Timer]\nOnActiveSec=\nOnActiveSec=%ds\nAccuracySec=1s' "${sec}")"
  systemctl daemon-reload
  systemctl restart "${TIMER_UNIT}"
  systemctl is-active --quiet "${TIMER_UNIT}"
}

render_maint_nft_lines() {
  local mode="$1"
  local rem="$2"
  local apt_uid
  case "${mode}" in
    pull)
      printf 'add element inet berth maint_dns_uids { 0 timeout %ds }\n' "${rem}"
      printf 'add element inet berth maint_root_tcp { 443 timeout %ds }\n' "${rem}"
      ;;
    apt)
      apt_uid="$(id -u _apt)"
      printf 'add element inet berth maint_dns_uids { 0 timeout %ds, %s timeout %ds }\n' "${rem}" "${apt_uid}" "${rem}"
      printf 'add element inet berth maint_root_tcp { 80 timeout %ds, 443 timeout %ds }\n' "${rem}" "${rem}"
      printf 'add element inet berth maint_apt_tcp { 80 timeout %ds, 443 timeout %ds }\n' "${rem}" "${rem}"
      ;;
    *)
      printf 'berth-maint: invalid mode %s\n' "${mode}" >&2
      return 1
      ;;
  esac
}

live_eth0_ip() {
  local ip=""
  if [ -r "${LEASE_STATE}" ]; then
    read -r ip _ < "${LEASE_STATE}" || true
  fi
  if [ -z "${ip}" ]; then
    ip="$(ip -4 -o addr show dev eth0 scope global 2>/dev/null | awk 'NR==1 {split($4,a,"/"); print a[1]}')"
  fi
  printf '%s' "${ip}"
}

cmd_open() {
  local mode=""
  local ttl=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --mode)
        shift
        [ "$#" -gt 0 ] || { printf 'berth-maint: --mode requires a value\n' >&2; exit 2; }
        mode="$1"
        ;;
      --ttl)
        shift
        [ "$#" -gt 0 ] || { printf 'berth-maint: --ttl requires a value\n' >&2; exit 2; }
        ttl="$1"
        ;;
      *)
        printf 'berth-maint: unknown argument: %s\n' "$1" >&2
        exit 2
        ;;
    esac
    shift
  done

  if [ "${mode}" != "pull" ] && [ "${mode}" != "apt" ]; then
    printf 'berth-maint: --mode must be pull or apt\n' >&2
    exit 2
  fi

  if [ -z "${ttl}" ] && [ ! -t 0 ]; then
    IFS= read -r ttl || true
    ttl="${ttl//[[:space:]]/}"
  fi
  if [ -z "${ttl}" ]; then
    ttl=1800
  fi
  if [[ ! "${ttl}" =~ ^[0-9]+$ ]] || [ "${ttl}" -lt 1 ] || [ "${ttl}" -gt 1800 ]; then
    printf 'berth-maint: ttl must be between 1 and 1800 seconds\n' >&2
    exit 2
  fi

  mkdir -p "${BERTH_RUN}"
  exec 9>"${LOCK_FILE}"
  /usr/bin/flock -x 9

  # Step 1: fail-closed clear before computing new deadline.
  rm -f "${DEADLINE_FILE}"
  write_atomic_file "${MAINT_SETS}" 0644 ""
  flush_maint_sets

  # Step 2: compute single upfront monotonic deadline.
  local now_mono deadline_mono rem nft_lines
  now_mono="$(now_mono_sec)"
  deadline_mono=$((now_mono + ttl))

  # Step 3: arm and verify failsafe close timer.
  if ! arm_close_timer "${ttl}"; then
    flush_maint_sets || true
    printf 'berth-maint: failed to arm %s\n' "${TIMER_UNIT}" >&2
    exit 1
  fi

  # Step 4: apply timeout elements atomically.
  now_mono="$(now_mono_sec)"
  rem=$((deadline_mono - now_mono))
  if [ "${rem}" -le 0 ]; then
    systemctl stop "${TIMER_UNIT}" || true
    flush_maint_sets || true
    printf 'berth-maint: deadline expired before apply\n' >&2
    exit 1
  fi
  nft_lines="$(render_maint_nft_lines "${mode}" "${rem}")"
  if ! {
    printf 'flush set inet berth maint_dns_uids\n'
    printf 'flush set inet berth maint_root_tcp\n'
    printf 'flush set inet berth maint_apt_tcp\n'
    printf '%s\n' "${nft_lines}"
  } | /usr/sbin/nft -f -; then
    flush_maint_sets || true
    systemctl stop "${TIMER_UNIT}" || true
    printf 'berth-maint: nft apply failed\n' >&2
    exit 1
  fi

  # Step 5: commit sets and monotonic deadline only after timer + nft succeed.
  write_atomic_file "${MAINT_SETS}" 0644 "${nft_lines}"
  write_atomic_file "${DEADLINE_FILE}" 0644 "$(printf '%s %d' "${mode}" "${deadline_mono}")"
}

cmd_close() {
  local from_timer=0
  if [ "$#" -gt 1 ]; then
    printf 'usage: berth-maint close [--timer]\n' >&2
    exit 2
  fi
  if [ "$#" -eq 1 ]; then
    if [ "$1" != "--timer" ]; then
      printf 'berth-maint: unknown close argument: %s\n' "$1" >&2
      exit 2
    fi
    from_timer=1
  fi

  mkdir -p "${BERTH_RUN}"
  exec 9>"${LOCK_FILE}"
  /usr/bin/flock -x 9

  if [ "${from_timer}" -eq 1 ] && [ -f "${DEADLINE_FILE}" ]; then
    local mode="" expiry_mono="" now_mono rem
    if read -r mode expiry_mono _ < "${DEADLINE_FILE}" || [ -n "${mode}" ]; then
      if [[ "${expiry_mono}" =~ ^[0-9]+$ ]]; then
        now_mono="$(now_mono_sec)"
        if [ "${now_mono}" -lt "${expiry_mono}" ]; then
          rem=$((expiry_mono - now_mono))
          arm_close_timer "${rem}"
          exit 0
        fi
      fi
    fi
  fi

  rm -f "${DEADLINE_FILE}"
  write_atomic_file "${MAINT_SETS}" 0644 ""
  flush_maint_sets
  systemctl stop berth-maint-apt.service 2>/dev/null || true

  local vm_ip
  vm_ip="$(live_eth0_ip)"
  if [ -n "${vm_ip}" ]; then
    ss -t -a -K src "${vm_ip}" dport = :443 2>/dev/null || true
    ss -t -a -K src "${vm_ip}" dport = :80 2>/dev/null || true
    conntrack -D -s "${vm_ip}" -p tcp --dport 443 2>/dev/null || true
    conntrack -D -s "${vm_ip}" -p tcp --dport 80 2>/dev/null || true
  fi
  systemctl stop "${TIMER_UNIT}" 2>/dev/null || true
}

cmd_apt_upgrade() {
  [ "$#" -eq 0 ] || { printf 'berth-maint: apt-upgrade accepts no arguments\n' >&2; exit 2; }
  if [ ! -f "${DEADLINE_FILE}" ]; then
    printf 'berth-maint: apt maintenance window is not open\n' >&2
    exit 1
  fi
  local mode="" expiry_mono="" now_mono
  read -r mode expiry_mono _ < "${DEADLINE_FILE}" || [ -n "${mode}" ]
  now_mono="$(now_mono_sec)"
  if [ "${mode}" != "apt" ] || [[ ! "${expiry_mono}" =~ ^[0-9]+$ ]] || [ "${now_mono}" -ge "${expiry_mono}" ]; then
    printf 'berth-maint: apt maintenance window is not active\n' >&2
    exit 1
  fi
  systemctl start berth-maint-apt.service
}

cmd_wg_peer_replace() {
  [ "$#" -eq 0 ] || { printf 'berth-maint: wg-peer-replace reads peers strictly from stdin\n' >&2; exit 2; }
  mkdir -p "${BERTH_RUN}"
  exec 9>"${LOCK_FILE}"
  /usr/bin/flock -x 9

  local -a keys=()
  local -a ips=()
  local host_seen=0
  local line key ip extra existing
  while IFS= read -r line || [ -n "${line}" ]; do
    [ -n "${line}" ] || continue
    read -r key ip extra <<< "${line}"
    if [ -n "${extra:-}" ] || [ -z "${key}" ] || [ -z "${ip}" ]; then
      printf 'berth-maint: malformed peer line\n' >&2
      exit 2
    fi
    if [[ ! "${key}" =~ ^[A-Za-z0-9+/]{43}=$ ]]; then
      printf 'berth-maint: invalid WireGuard public key\n' >&2
      exit 2
    fi
    if ! is_valid_ipv4_host_cidr "${ip}"; then
      printf 'berth-maint: peer AllowedIPs must be a valid IPv4 /32\n' >&2
      exit 2
    fi
    for existing in "${keys[@]+"${keys[@]}"}"; do
      if [ "${existing}" = "${key}" ]; then
        printf 'berth-maint: duplicate peer public key\n' >&2
        exit 2
      fi
    done
    for existing in "${ips[@]+"${ips[@]}"}"; do
      if [ "${existing}" = "${ip}" ]; then
        printf 'berth-maint: duplicate peer IP %s\n' "${ip}" >&2
        exit 2
      fi
    done
    if [ "${ip}" = "${HOST_VPN_IP}/32" ]; then
      host_seen=1
    fi
    keys+=("${key}")
    ips+=("${ip}")
  done

  if [ "${host_seen}" -ne 1 ]; then
    printf 'berth-maint: host operator peer %s/32 is mandatory\n' "${HOST_VPN_IP}" >&2
    exit 2
  fi

  WG_TMP_DIR="$(mktemp -d "${BERTH_RUN}/.wg-replace-XXXXXX")"
  trap cleanup_wg_tmp EXIT

  local cand_wg="${WG_TMP_DIR}/wg0.conf"
  local stripped="${WG_TMP_DIR}/wg0.stripped"
  awk '/^\[Peer\]/{exit} {print}' "${WG_CONF}" > "${cand_wg}"
  local i
  for i in "${!keys[@]}"; do
    {
      printf '\n[Peer]\n'
      printf 'PublicKey = %s\n' "${keys[$i]}"
      printf 'AllowedIPs = %s\n' "${ips[$i]}"
    } >> "${cand_wg}"
  done
  chmod 0600 "${cand_wg}"

  # Strip candidate config, apply syncconf, and verify dump BEFORE touching wg0.conf.
  wg-quick strip "${cand_wg}" > "${stripped}"
  chmod 0600 "${stripped}"
  wg syncconf wg0 "${stripped}"

  local dump_out actual_count=0
  dump_out="$(wg show wg0 dump)"
  local peer_pub _psk _ep peer_allowed _hs _rx _tx _ka
  while IFS=$'\t' read -r peer_pub _psk _ep peer_allowed _hs _rx _tx _ka; do
    actual_count=$((actual_count + 1))
    local matched=0
    for i in "${!keys[@]}"; do
      if [ "${keys[$i]}" = "${peer_pub}" ] && [ "${ips[$i]}" = "${peer_allowed}" ]; then
        matched=1
        break
      fi
    done
    if [ "${matched}" -ne 1 ]; then
      printf 'berth-maint: wg0 read-back mismatch for peer %s (%s)\n' "${peer_pub}" "${peer_allowed}" >&2
      exit 1
    fi
  done < <(printf '%s\n' "${dump_out}" | tail -n +2)

  if [ "${actual_count}" -ne "${#keys[@]}" ]; then
    printf 'berth-maint: wg0 read-back peer count mismatch (%d != %d)\n' "${actual_count}" "${#keys[@]}" >&2
    exit 1
  fi

  local wg_dir staged_wg
  wg_dir="$(dirname "${WG_CONF}")"
  staged_wg="$(mktemp "${wg_dir}/.wg0.conf-XXXXXX")"
  cp "${cand_wg}" "${staged_wg}"
  chmod 0600 "${staged_wg}"
  mv "${staged_wg}" "${WG_CONF}"

  # Mask interface private key column before emitting dump for host read-back verification.
  printf '%s\n' "${dump_out}" | awk -F'\t' 'BEGIN{OFS="\t"} NR==1{$1="(hidden)"} {print}'
}

is_valid_ipv4() {
  local ip="$1"
  if [[ ! "${ip}" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    return 1
  fi
  local o1="${BASH_REMATCH[1]}"
  local o2="${BASH_REMATCH[2]}"
  local o3="${BASH_REMATCH[3]}"
  local o4="${BASH_REMATCH[4]}"
  local octet
  for octet in "${o1}" "${o2}" "${o3}" "${o4}"; do
    if [ $((10#${octet})) -gt 255 ]; then
      return 1
    fi
  done
  return 0
}

resolve_expected_vmnet_gw() {
  local gw="" key val _ip _cidr ifindex lease_file
  if [ -r "${LEASE_STATE}" ] && [ ! -L "${LEASE_STATE}" ]; then
    read -r _ip gw _cidr < "${LEASE_STATE}" || true
  fi
  if [ -z "${gw}" ] && [ -r /sys/class/net/eth0/ifindex ]; then
    ifindex="$(tr -d '[:space:]' < /sys/class/net/eth0/ifindex)"
    if [[ "${ifindex}" =~ ^[0-9]+$ ]]; then
      lease_file="/run/systemd/netif/leases/${ifindex}"
      if [ -r "${lease_file}" ] && [ ! -L "${lease_file}" ]; then
        while IFS='=' read -r key val || [ -n "${key}" ]; do
          case "${key}" in
            ROUTER)
              val="${val%$'\r'}"
              gw="${val%% *}"
              break
              ;;
          esac
        done < "${lease_file}"
      fi
    fi
  fi
  if [ -z "${gw}" ] && command -v ip >/dev/null 2>&1; then
    gw="$(ip -4 route show default dev eth0 2>/dev/null | awk 'NR==1 {for (i=1; i<=NF; i++) if ($i == "via" && (i+1) <= NF) {print $(i+1); exit}}')"
  fi
  if [ -n "${gw}" ] && is_valid_ipv4 "${gw}"; then
    printf '%s' "${gw}"
    return 0
  fi
  return 1
}

verify_coredns_upstream() {
  local expected_gw="$1"
  local expected_conf="forward . ${expected_gw}:53"
  local cm_conf pods_raw pods_trimmed coredns_pod pod_conf pod_uid kubelet_conf

  if [ ! -f "${ADMIN_KUBECONFIG}" ] || [ -L "${ADMIN_KUBECONFIG}" ]; then
    printf 'berth-maint: required admin kubeconfig missing or symlink: %s\n' "${ADMIN_KUBECONFIG}" >&2
    return 1
  fi

  if ! cm_conf="$("${K3S_BIN}" kubectl --kubeconfig "${ADMIN_KUBECONFIG}" -n kube-system get configmap berth-upstream-dns -o jsonpath='{.data.upstream\.conf}')"; then
    printf 'berth-maint: failed to read kube-system/configmap/berth-upstream-dns\n' >&2
    return 1
  fi
  cm_conf="${cm_conf%$'\r'}"
  if [ "${cm_conf}" != "${expected_conf}" ]; then
    printf 'berth-maint: ConfigMap/berth-upstream-dns mismatch (got %q, want %q)\n' "${cm_conf}" "${expected_conf}" >&2
    return 1
  fi

  if ! pods_raw="$("${K3S_BIN}" kubectl --kubeconfig "${ADMIN_KUBECONFIG}" -n kube-system get pods -l k8s-app=kube-dns --field-selector=status.phase=Running -o go-template='{{range .items}}{{if not .metadata.deletionTimestamp}}{{$name := .metadata.name}}{{range .status.conditions}}{{if and (eq .type "Ready") (eq .status "True")}}{{$name}} {{end}}{{end}}{{end}}{{end}}')"; then
    printf 'berth-maint: failed to locate ready CoreDNS pod\n' >&2
    return 1
  fi
  pods_trimmed="${pods_raw//[[:space:]]/}"
  if [ -z "${pods_trimmed}" ]; then
    printf 'berth-maint: no ready non-terminating CoreDNS pod found in kube-system\n' >&2
    return 1
  fi

  local -a coredns_pods=()
  read -r -a coredns_pods <<< "${pods_raw}"
  for coredns_pod in "${coredns_pods[@]}"; do
    if [[ ! "${coredns_pod}" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]; then
      printf 'berth-maint: invalid CoreDNS pod name: %q\n' "${coredns_pod}" >&2
      return 1
    fi
    if pod_conf="$("${K3S_BIN}" kubectl --kubeconfig "${ADMIN_KUBECONFIG}" -n kube-system exec "${coredns_pod}" -- cat /etc/coredns/upstream/upstream.conf 2>/dev/null)"; then
      :
    else
      # Upstream CoreDNS distroless images omit /bin/cat; fall back to kubelet's
      # bind-mounted ConfigMap volume file on the node when present.
      pod_uid="$("${K3S_BIN}" kubectl --kubeconfig "${ADMIN_KUBECONFIG}" -n kube-system get pod "${coredns_pod}" -o jsonpath='{.metadata.uid}' 2>/dev/null || true)"
      if [[ ! "${pod_uid}" =~ ^[0-9a-fA-F-]+$ ]]; then
        printf 'berth-maint: failed to inspect mounted upstream.conf for CoreDNS pod %s\n' "${coredns_pod}" >&2
        return 1
      fi
      kubelet_conf="${KUBELET_PODS_DIR}/${pod_uid}/volumes/kubernetes.io~configmap/upstream-dns/upstream.conf"
      if [ ! -r "${kubelet_conf}" ]; then
        printf 'berth-maint: CoreDNS mounted upstream.conf unreadable for pod %s\n' "${coredns_pod}" >&2
        return 1
      fi
      pod_conf="$(cat "${kubelet_conf}")"
    fi
    pod_conf="${pod_conf%$'\r'}"
    if [ "${pod_conf}" != "${expected_conf}" ]; then
      printf 'berth-maint: CoreDNS pod %s mounted upstream.conf mismatch (got %q, want %q)\n' "${coredns_pod}" "${pod_conf}" "${expected_conf}" >&2
      return 1
    fi
  done
  return 0
}

dns_query_check() {
  local expect="$1"
  local qname="$2"
  local out answer_lines

  if command -v dig >/dev/null 2>&1; then
    if ! out="$(dig +noall +comments +answer +time=2 +tries=1 "@${CLUSTER_DNS_IP}" "${qname}" A)"; then
      printf 'berth-maint: dig query failed for %s against %s\n' "${qname}" "${CLUSTER_DNS_IP}" >&2
      return 1
    fi
    answer_lines="$(printf '%s\n' "${out}" | awk 'NF && $0 !~ /^[[:space:]]*;/ {print}')"
    if [ "${expect}" = "ok" ]; then
      if [[ "${out}" == *"status: "* ]] && [[ "${out}" != *"status: NOERROR"* ]]; then
        printf 'berth-maint: DNS query for %s did not return NOERROR\n' "${qname}" >&2
        return 1
      fi
      if [ -z "${answer_lines}" ]; then
        printf 'berth-maint: DNS query for %s returned no answer records\n' "${qname}" >&2
        return 1
      fi
      return 0
    fi
    if [ -n "${answer_lines}" ]; then
      printf 'berth-maint: unpermitted domain %s unexpectedly resolved via %s\n' "${qname}" "${CLUSTER_DNS_IP}" >&2
      return 1
    fi
    if [[ "${out}" != *"status: NXDOMAIN"* ]]; then
      printf 'berth-maint: unpermitted domain %s did not return NXDOMAIN via %s\n' "${qname}" "${CLUSTER_DNS_IP}" >&2
      return 1
    fi
    return 0
  fi

  if command -v python3 >/dev/null 2>&1; then
    python3 - "${CLUSTER_DNS_IP}" "${qname}" "${expect}" <<'PY'
import socket, struct, sys

server, name, expect = sys.argv[1], sys.argv[2], sys.argv[3]
txid = 0x4254
labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split(".") if p)
packet = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", 1, 1)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(2.0)
try:
    sock.sendto(packet, (server, 53))
    resp, _ = sock.recvfrom(512)
finally:
    sock.close()

if len(resp) < 12 or struct.unpack("!H", resp[:2])[0] != txid:
    sys.stderr.write("berth-maint: malformed DNS response from %s\n" % server)
    sys.exit(1)

flags, _qd, ancount = struct.unpack("!HHH", resp[2:8])
if (flags & 0x8000) == 0:
    sys.stderr.write("berth-maint: non-response DNS packet from %s\n" % server)
    sys.exit(1)
rcode = flags & 0x0F
if expect == "ok":
    if rcode != 0 or ancount < 1:
        sys.stderr.write("berth-maint: DNS query for %s failed (rcode=%d ancount=%d)\n" % (name, rcode, ancount))
        sys.exit(1)
elif expect == "nxdomain":
    if rcode != 3 or ancount != 0:
        sys.stderr.write("berth-maint: unpermitted domain %s expected NXDOMAIN (rcode=%d ancount=%d)\n" % (name, rcode, ancount))
        sys.exit(1)
else:
    sys.exit(2)
PY
    return $?
  fi

  printf 'berth-maint: dns-probe requires dig or python3\n' >&2
  return 1
}

cmd_dns_probe() {
  [ "$#" -eq 0 ] || { printf 'berth-maint: dns-probe accepts no arguments\n' >&2; exit 2; }
  local expected_gw nonce
  if ! expected_gw="$(resolve_expected_vmnet_gw)"; then
    printf 'berth-maint: dns-probe could not determine expected vmnet gateway\n' >&2
    exit 1
  fi
  if [ ! -r /etc/resolv.conf ] || ! grep -qx "nameserver ${expected_gw}" /etc/resolv.conf; then
    printf 'berth-maint: /etc/resolv.conf missing expected nameserver %s\n' "${expected_gw}" >&2
    exit 1
  fi
  if [ ! -f "${K3S_BIN}" ] || [ -L "${K3S_BIN}" ] || [ ! -x "${K3S_BIN}" ]; then
    printf 'berth-maint: k3s binary missing or invalid: %s\n' "${K3S_BIN}" >&2
    exit 1
  fi
  verify_coredns_upstream "${expected_gw}"
  dns_query_check ok kubernetes.default.svc.cluster.local
  dns_query_check ok "api.${PRIVATE_DOMAIN}"
  nonce="$(openssl rand -hex 6 2>/dev/null || printf '%s-%s' "$(date -u '+%s')" "$$")"
  if [[ ! "${nonce}" =~ ^[A-Za-z0-9-]+$ ]]; then
    nonce="$(date -u '+%s')-$$"
  fi
  dns_query_check nxdomain "probe-${nonce}.unpermitted.berth-probe.invalid"
  printf 'dns-probe: ok gw=%s cluster_dns=%s\n' "${expected_gw}" "${CLUSTER_DNS_IP}"
}

parse_cert_epoch() {
  local ts="$1"
  local epoch="" ts_no_tz
  if epoch="$(LC_ALL=C date -u -d "${ts}" '+%s' 2>/dev/null)" && [[ "${epoch}" =~ ^-?[0-9]+$ ]]; then
    printf '%s' "${epoch}"
    return 0
  fi
  if epoch="$(LC_ALL=C date -u -j -f '%b %e %T %Y %Z' "${ts}" '+%s' 2>/dev/null)" && [[ "${epoch}" =~ ^-?[0-9]+$ ]]; then
    printf '%s' "${epoch}"
    return 0
  fi
  ts_no_tz="${ts% GMT}"
  ts_no_tz="${ts_no_tz% UTC}"
  if epoch="$(LC_ALL=C date -u -j -f '%b %e %T %Y' "${ts_no_tz}" '+%s' 2>/dev/null)" && [[ "${epoch}" =~ ^-?[0-9]+$ ]]; then
    printf '%s' "${epoch}"
    return 0
  fi
  return 1
}

cert_days_remaining() {
  local cert="$1"
  local not_after="$2"
  local now_epoch end_epoch diff days
  now_epoch="$(date -u '+%s')"
  if [ -n "${not_after}" ] && end_epoch="$(parse_cert_epoch "${not_after}")"; then
    diff=$((end_epoch - now_epoch))
    if [ "${diff}" -lt 0 ]; then
      days=$(( (diff - 86399) / 86400 ))
    else
      days=$((diff / 86400))
    fi
    printf '%d' "${days}"
    return 0
  fi
  if ! openssl x509 -in "${cert}" -noout -checkend 0 >/dev/null 2>&1; then
    printf -- '-1'
    return 0
  fi
  local lo=0 hi=7300 mid
  while [ "${lo}" -lt "${hi}" ]; do
    mid=$(( (lo + hi + 1) / 2 ))
    if openssl x509 -in "${cert}" -noout -checkend $((mid * 86400)) >/dev/null 2>&1; then
      lo="${mid}"
    else
      hi=$((mid - 1))
    fi
  done
  printf '%d' "${lo}"
}

summarize_audit_log() {
  if [ ! -r "${AUDIT_LOG}" ] || [ -L "${AUDIT_LOG}" ]; then
    printf 'audit_log=unavailable\n'
    return 0
  fi
  local total_lines total_bytes
  total_lines="$(wc -l < "${AUDIT_LOG}" | tr -d '[:space:]')"
  total_bytes="$(wc -c < "${AUDIT_LOG}" | tr -d '[:space:]')"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "${AUDIT_LOG}" "${total_lines}" "${total_bytes}" <<'PY' || true
import json, os, re, sys

path, total_lines, total_bytes = sys.argv[1], sys.argv[2], sys.argv[3]
max_scan_bytes = 262144
max_sample_lines = 50
max_shown_lines = 20
safe_re = re.compile(r"[^A-Za-z0-9._:@/+-]")

def clean(val, limit=64):
    if not isinstance(val, str):
        val = str(val) if val is not None else "-"
    val = safe_re.sub("_", val.strip())
    return (val[:limit] or "-")

try:
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        if size > max_scan_bytes:
            fh.seek(size - max_scan_bytes)
            fh.readline()
        raw = fh.read(max_scan_bytes)
except OSError:
    print("audit_log=unreadable")
    sys.exit(0)

lines = [ln for ln in raw.decode("utf-8", errors="replace").splitlines() if ln.strip()]
sampled = lines[-max_sample_lines:]
parsed = []
unparsed = 0
for ln in sampled:
    try:
        ev = json.loads(ln)
    except ValueError:
        unparsed += 1
        continue
    if not isinstance(ev, dict):
        unparsed += 1
        continue
    ts = clean(ev.get("stageTimestamp") or ev.get("requestReceivedTimestamp") or "-", 32)
    level = clean(ev.get("level") or "-", 24)
    verb = clean(ev.get("verb") or "-", 24)
    user_obj = ev.get("user")
    user = clean(user_obj.get("username") if isinstance(user_obj, dict) else "-", 64)
    obj_ref = ev.get("objectRef")
    resource = clean(obj_ref.get("resource") if isinstance(obj_ref, dict) else "-", 48)
    ns = clean(obj_ref.get("namespace") if isinstance(obj_ref, dict) else "-", 64)
    resp = ev.get("responseStatus")
    code = resp.get("code") if isinstance(resp, dict) else None
    code_str = str(code) if isinstance(code, int) and not isinstance(code, bool) else "-"
    parsed.append(
        "%s level=%s verb=%s user=%s resource=%s namespace=%s status=%s"
        % (ts, level, verb, user, resource, ns, code_str)
    )

shown = parsed[-max_shown_lines:]
print(
    "audit_log=%s total_lines=%s total_bytes=%s sampled=%d shown=%d unparsed=%d"
    % (path, total_lines, total_bytes, len(sampled), len(shown), unparsed)
)
for row in shown:
    print(row)
PY
    return 0
  fi
  printf 'audit_log=%s total_lines=%s total_bytes=%s\n' "${AUDIT_LOG}" "${total_lines}" "${total_bytes}"
}

cmd_diag() {
  [ "$#" -eq 0 ] || { printf 'berth-maint: diag accepts no arguments\n' >&2; exit 2; }
  printf '=== nftables ===\n'
  /usr/sbin/nft -u list table inet berth || true
  printf '=== cilium-nat ===\n'
  /usr/sbin/nft list chain ip nat CILIUM_POST_nat 2>/dev/null || true
  printf '=== bpftool net ===\n'
  bpftool net || true
  printf '=== wireguard ===\n'
  wg show || true
  printf '=== sockets ===\n'
  ss -tulpn || true
  printf '=== filesystem ===\n'
  df -h / || true
  if [ -n "${LOCAL_VOL_MOUNTS}" ]; then
    local -a mount_paths=()
    local mount_path
    read -r -a mount_paths <<< "${LOCAL_VOL_MOUNTS}"
    for mount_path in "${mount_paths[@]}"; do
      if [ -d "${mount_path}" ]; then
        df -h "${mount_path}" || true
      fi
    done
  fi
  printf '=== cert-expiry ===\n'
  local cert dates_out dates_line not_after days_rem
  for cert in "${K3S_TLS_DIR}"/*.crt; do
    if [ -f "${cert}" ] && [ ! -L "${cert}" ]; then
      if dates_out="$(openssl x509 -in "${cert}" -noout -dates 2>/dev/null)"; then
        not_after="$(awk '/^notAfter=/ {sub(/^notAfter=/, ""); print; exit}' <<< "${dates_out}")"
        days_rem="$(cert_days_remaining "${cert}" "${not_after}")"
        dates_line="$(tr '\n' ' ' <<< "${dates_out}" | sed 's/[[:space:]]*$//')"
        printf '%s: %s days_remaining=%s\n' "${cert}" "${dates_line}" "${days_rem}"
      else
        printf '%s: invalid-certificate days_remaining=unknown\n' "${cert}"
      fi
    fi
  done
  printf '=== audit-summary ===\n'
  summarize_audit_log
}

emit_bounded_file() {
  local label="$1"
  local path="$2"
  local size_bytes
  if [ ! -f "${path}" ] || [ -L "${path}" ] || [ ! -r "${path}" ]; then
    printf 'berth-maint: required regular file missing or symlink: %s\n' "${path}" >&2
    return 1
  fi
  size_bytes="$(wc -c < "${path}" | tr -d '[:space:]')"
  if [[ ! "${size_bytes}" =~ ^[0-9]+$ ]] || [ "${size_bytes}" -gt 16384 ]; then
    printf 'berth-maint: file %s exceeds 16384-byte limit (%s bytes)\n' "${path}" "${size_bytes}" >&2
    return 1
  fi
  printf '=== %s ===\n' "${label}"
  if [ "${size_bytes}" -gt 0 ]; then
    awk '1' "${path}"
  fi
}

cmd_k3s_config_check() {
  [ "$#" -eq 0 ] || { printf 'berth-maint: k3s-config-check accepts no arguments\n' >&2; exit 2; }
  emit_bounded_file "k3s-config" "${K3S_CONFIG}"
  emit_bounded_file "audit-policy" "${AUDIT_POLICY}"
  emit_bounded_file "psa-config" "${PSA_CONFIG}"

  if [ ! -d "${AUDIT_DIR}" ] || [ -L "${AUDIT_DIR}" ]; then
    printf 'berth-maint: audit directory missing or symlink: %s\n' "${AUDIT_DIR}" >&2
    exit 1
  fi
  printf '=== audit-dir-stat ===\n'
  stat "${AUDIT_DIR}"

  if [ ! -f "${AUDIT_LOG}" ] || [ -L "${AUDIT_LOG}" ]; then
    printf 'berth-maint: audit log missing or symlink: %s\n' "${AUDIT_LOG}" >&2
    exit 1
  fi
  printf '=== audit-log-stat ===\n'
  stat "${AUDIT_LOG}"

  printf '=== state-db-secretbox ===\n'
  if [ -L "${K3S_STATE_DB}" ] || [ -L "${K3S_STATE_DB_WAL}" ]; then
    printf 'berth-maint: state db or wal must not be a symlink: %s\n' "${K3S_STATE_DB}" >&2
    exit 1
  fi
  if [ -f "${K3S_STATE_DB}" ] || [ -f "${K3S_STATE_DB_WAL}" ]; then
    if { [ -f "${K3S_STATE_DB}" ] && LC_ALL=C grep -a -q -F 'k8s:enc:secretbox:v1:' "${K3S_STATE_DB}"; } || \
       { [ -f "${K3S_STATE_DB_WAL}" ] && LC_ALL=C grep -a -q -F 'k8s:enc:secretbox:v1:' "${K3S_STATE_DB_WAL}"; }; then
      printf 'secretbox_header_present=yes\n'
    else
      printf 'secretbox_header_present=no\n'
    fi
  else
    printf 'state_db=missing\n'
  fi
}

cmd_nft_list() {
  [ "$#" -eq 0 ] || { printf 'berth-maint: nft-list accepts no arguments\n' >&2; exit 2; }
  /usr/sbin/nft -u list table inet berth
}

cmd_ss_tlnp() {
  [ "$#" -eq 0 ] || { printf 'berth-maint: ss-tlnp accepts no arguments\n' >&2; exit 2; }
  ss -tlnp
}

cmd_wg_dump() {
  [ "$#" -eq 0 ] || { printf 'berth-maint: wg-dump accepts no arguments\n' >&2; exit 2; }
  local dump_out
  dump_out="$(wg show wg0 dump)"
  # Mask interface private key column before emitting dump over SSH.
  printf '%s\n' "${dump_out}" | awk -F'\t' 'BEGIN{OFS="\t"} NR==1{$1="(hidden)"} {print}'
}

if [ "$#" -lt 1 ]; then
  printf 'usage: berth-maint <open|close|apt-upgrade|wg-peer-replace|dns-probe|diag|k3s-config-check|nft-list|ss-tlnp|wg-dump>\n' >&2
  exit 2
fi

subcmd="$1"
shift
case "${subcmd}" in
  open) cmd_open "$@" ;;
  close) cmd_close "$@" ;;
  apt-upgrade) cmd_apt_upgrade "$@" ;;
  wg-peer-replace) cmd_wg_peer_replace "$@" ;;
  dns-probe) cmd_dns_probe "$@" ;;
  diag) cmd_diag "$@" ;;
  k3s-config-check) cmd_k3s_config_check "$@" ;;
  nft-list) cmd_nft_list "$@" ;;
  ss-tlnp) cmd_ss_tlnp "$@" ;;
  wg-dump) cmd_wg_dump "$@" ;;
  *)
    printf 'berth-maint: unsupported subcommand: %s\n' "${subcmd}" >&2
    exit 2
    ;;
esac
`
}

func renderImageImportScript() string {
	return `#!/usr/bin/env bash
set -euo pipefail
umask 077

PIN_DIR="/var/lib/berth/image-pins"
DEADLINE_FILE="/run/berth/maint.deadline"
LOCK_FILE="/run/berth-image.lock"
PIN_LABEL="io.cri-containerd.pinned=pinned"

validate_registry_host() {
  local hp="$1"
  local host="${hp%%:*}"
  local port=""
  if [[ "${hp}" == *":"* ]]; then
    port="${hp#*:}"
    if [[ "${port}" == *":"* ]] || [[ ! "${port}" =~ ^[0-9]{1,5}$ ]]; then
      return 1
    fi
    if [ $((10#${port})) -lt 1 ] || [ $((10#${port})) -gt 65535 ]; then
      return 1
    fi
  fi
  [[ "${host}" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]
}

validate_repo() {
  local repo="$1"
  if [[ -z "${repo}" ]] || [[ "${repo}" == *".."* ]] || [[ "${repo}" == *"//"* ]] || [[ "${repo}" == /* ]] || [[ "${repo}" == */ ]] || [[ "${repo}" == -* ]]; then
    return 1
  fi
  local -a segs=()
  IFS='/' read -r -a segs <<< "${repo}"
  if [ "${#segs[@]}" -eq 1 ]; then
    [[ "${segs[0]}" =~ ^[a-z0-9]+([._-][a-z0-9]+)*$ ]]
    return $?
  fi
  local first="${segs[0]}"
  local start=0
  if [[ "${first}" == "localhost" ]] || [[ "${first}" == *"."* ]] || [[ "${first}" == *":"* ]]; then
    if ! validate_registry_host "${first}"; then
      return 1
    fi
    start=1
  fi
  local i
  for ((i = start; i < ${#segs[@]}; i++)); do
    if [[ ! "${segs[$i]}" =~ ^[a-z0-9]+([._-][a-z0-9]+)*$ ]]; then
      return 1
    fi
  done
  return 0
}

validate_tag_ref() {
  local ref="$1"
  if [[ -z "${ref}" ]] || [[ "${ref}" == *".."* ]] || [[ "${ref}" == *"@"* ]] || [[ "${ref}" == -* ]]; then
    return 1
  fi
  local last_part="${ref##*/}"
  if [[ "${last_part}" != *":"* ]]; then
    return 1
  fi
  local tag="${ref##*:}"
  local repo="${ref%:*}"
  if [[ ! "${tag}" =~ ^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$ ]]; then
    return 1
  fi
  validate_repo "${repo}"
}

validate_digest() {
  local raw="$1"
  local clean="${raw#@}"
  [[ "${clean}" =~ ^sha256:[0-9a-f]{64}$ ]]
}

validate_digest_ref() {
  local ref="$1"
  if [[ -z "${ref}" ]] || [[ "${ref}" == *".."* ]] || [[ "${ref}" != *"@sha256:"* ]] || [[ "${ref}" == -* ]]; then
    return 1
  fi
  local repo="${ref%%@*}"
  local digest="${ref#*@}"
  if [[ "${digest}" == *"@"* ]] || ! validate_digest "${digest}"; then
    return 1
  fi
  validate_repo "${repo}"
}

normalize_repo() {
  local repo="$1"
  local first="${repo%%/*}"
  if [[ "${repo}" != *"/"* ]]; then
    printf 'docker.io/library/%s' "${repo}"
    return
  fi
  if [[ "${first}" == "localhost" ]] || [[ "${first}" == *"."* ]] || [[ "${first}" == *":"* ]]; then
    printf '%s' "${repo}"
    return
  fi
  printf 'docker.io/%s' "${repo}"
}

normalize_tag_ref() {
  local ref="$1"
  local tag="${ref##*:}"
  local repo="${ref%:*}"
  printf '%s:%s' "$(normalize_repo "${repo}")" "${tag}"
}

normalize_digest_ref() {
  local ref="$1"
  local repo="${ref%%@*}"
  local digest="${ref#*@}"
  printf '%s@%s' "$(normalize_repo "${repo}")" "${digest}"
}

record_pin_history() {
  local repo="$1"
  local digest="$2"
  local key file tmp
  mkdir -p "${PIN_DIR}"
  key="$(printf '%s' "${repo}" | sha256sum | awk '{print $1}')"
  file="${PIN_DIR}/${key}.list"
  tmp="$(mktemp "${PIN_DIR}/.pin-XXXXXX")"
  if [ -f "${file}" ]; then
    grep -vxF "${digest}" "${file}" > "${tmp}" || true
  fi
  printf '%s\n' "${digest}" >> "${tmp}"
  chmod 0644 "${tmp}"
  mv "${tmp}" "${file}"
}

cleanup_rejected_refs() {
  local ref
  for ref in "$@"; do
    [ -n "${ref}" ] || continue
    k3s ctr -n k8s.io images label -- "${ref}" io.cri-containerd.pinned= >/dev/null 2>&1 || true
    k3s ctr -n k8s.io images rm -- "${ref}" >/dev/null 2>&1 || true
  done
}

verify_cri_arm64() {
  local ref="$1"
  local inspect_out arch
  inspect_out="$(k3s crictl inspecti -- "${ref}")"
  arch="$(printf '%s\n' "${inspect_out}" | sed -n 's/.*"architecture"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [ "${arch}" != "arm64" ]; then
    printf 'berth-image-import: image %s has unsupported architecture %s (want arm64)\n' "${ref}" "${arch:-<empty>}" >&2
    return 1
  fi
  return 0
}

cmd_import() {
  if [ "$#" -ne 1 ]; then
    printf 'usage: berth-image-import import <tag>\n' >&2
    exit 2
  fi
  local raw_tag="$1"
  if ! validate_tag_ref "${raw_tag}"; then
    printf 'berth-image-import: invalid OCI tag reference: %s\n' "${raw_tag}" >&2
    exit 2
  fi
  local norm_tag repo import_out unique_refs unpack_count digest imported_ref digest_ref
  norm_tag="$(normalize_tag_ref "${raw_tag}")"
  repo="${norm_tag%:*}"

  import_out="$(k3s ctr -n k8s.io images import --digests --base-name "${repo}" -- -)"
  unique_refs="$(printf '%s\n' "${import_out}" | awk '/^unpacking / {if (!seen[$2]++) print $2}')"
  unpack_count="$(printf '%s\n' "${unique_refs}" | awk 'NF {c++} END {print c+0}')"
  if [ "${unpack_count}" -ne 1 ]; then
    printf 'berth-image-import: expected single image in tarball, unpacked %d\n' "${unpack_count}" >&2
    exit 1
  fi
  imported_ref="$(printf '%s\n' "${unique_refs}" | head -n 1)"
  digest="$(printf '%s\n' "${import_out}" | awk '/^unpacking / {print}' | grep -oE 'sha256:[0-9a-f]{64}' | sort -u | head -n 1)"
  if [ -z "${digest}" ]; then
    digest="$(printf '%s\n' "${import_out}" | grep -oE 'sha256:[0-9a-f]{64}' | sort -u | head -n 1)"
  fi
  if [ -z "${digest}" ] || [ -z "${imported_ref}" ]; then
    printf 'berth-image-import: failed to resolve imported digest\n' >&2
    exit 1
  fi

  digest_ref="${repo}@${digest}"
  k3s ctr -n k8s.io images tag --force -- "${imported_ref}" "${norm_tag}" >/dev/null
  k3s ctr -n k8s.io images tag --force -- "${imported_ref}" "${digest_ref}" >/dev/null
  if ! verify_cri_arm64 "${norm_tag}"; then
    cleanup_rejected_refs "${norm_tag}" "${digest_ref}" "${imported_ref}"
    exit 1
  fi
  k3s ctr -n k8s.io images label -- "${norm_tag}" "${PIN_LABEL}" >/dev/null
  k3s ctr -n k8s.io images label -- "${digest_ref}" "${PIN_LABEL}" >/dev/null
  record_pin_history "${repo}" "${digest}"
  printf '%s %s\n' "${norm_tag}" "${digest}"
}

cmd_pre_pull() {
  [ "$#" -eq 1 ] || { printf 'usage: berth-image-import pre-pull <@sha256-ref>\n' >&2; exit 2; }
  local raw_ref="$1"
  if ! validate_digest_ref "${raw_ref}"; then
    printf 'berth-image-import: invalid digest-pinned OCI ref: %s\n' "${raw_ref}" >&2
    exit 2
  fi
  if [ ! -f "${DEADLINE_FILE}" ]; then
    printf 'berth-image-import: pull maintenance window must be open\n' >&2
    exit 1
  fi
  local mode="" expiry_mono="" now_mono
  read -r mode expiry_mono _ < "${DEADLINE_FILE}" || [ -n "${mode}" ]
  now_mono="$(cut -d. -f1 /proc/uptime)"
  if [ "${mode}" != "pull" ] || [[ ! "${expiry_mono}" =~ ^[0-9]+$ ]] || [ "${now_mono}" -ge "${expiry_mono}" ]; then
    printf 'berth-image-import: pull maintenance window is not active\n' >&2
    exit 1
  fi

  local norm_ref repo digest
  norm_ref="$(normalize_digest_ref "${raw_ref}")"
  repo="${norm_ref%%@*}"
  digest="${norm_ref#*@}"

  k3s ctr -n k8s.io images pull -- "${norm_ref}" >/dev/null
  if ! verify_cri_arm64 "${norm_ref}"; then
    cleanup_rejected_refs "${norm_ref}"
    exit 1
  fi
  k3s ctr -n k8s.io images label -- "${norm_ref}" "${PIN_LABEL}" >/dev/null
  record_pin_history "${repo}" "${digest}"
  printf '%s\n' "${norm_ref}"
}

cmd_retag() {
  [ "$#" -eq 2 ] || { printf 'usage: berth-image-import retag <tag> <@sha256>\n' >&2; exit 2; }
  local raw_tag="$1"
  local raw_digest="$2"
  if ! validate_tag_ref "${raw_tag}" || ! validate_digest "${raw_digest}"; then
    printf 'berth-image-import: invalid retag arguments\n' >&2
    exit 2
  fi
  local norm_tag repo digest digest_ref
  norm_tag="$(normalize_tag_ref "${raw_tag}")"
  repo="${norm_tag%:*}"
  digest="${raw_digest#@}"
  digest_ref="${repo}@${digest}"

  k3s ctr -n k8s.io images tag --force -- "${digest_ref}" "${norm_tag}" >/dev/null
  k3s ctr -n k8s.io images label -- "${norm_tag}" "${PIN_LABEL}" >/dev/null
  k3s ctr -n k8s.io images label -- "${digest_ref}" "${PIN_LABEL}" >/dev/null
  verify_cri_arm64 "${norm_tag}"
  record_pin_history "${repo}" "${digest}"
  printf '%s -> %s\n' "${norm_tag}" "${digest_ref}"
}

cmd_reclaim() {
  [ "$#" -eq 0 ] || { printf 'usage: berth-image-import reclaim\n' >&2; exit 2; }
  [ -d "${PIN_DIR}" ] || exit 0
  local list_file total drop_count digest sibling tmp
  for list_file in "${PIN_DIR}"/*.list; do
    [ -f "${list_file}" ] || continue
    total="$(wc -l < "${list_file}" | tr -d '[:space:]')"
    if [ "${total}" -le 2 ]; then
      continue
    fi
    drop_count=$((total - 2))
    while IFS= read -r digest; do
      [ -n "${digest}" ] || continue
      while IFS= read -r sibling; do
        [ -n "${sibling}" ] || continue
        k3s ctr -n k8s.io images label -- "${sibling}" io.cri-containerd.pinned= >/dev/null 2>&1 || true
        k3s ctr -n k8s.io images rm -- "${sibling}" >/dev/null 2>&1 || true
      done < <(k3s ctr -n k8s.io images ls | awk -v d="${digest}" 'NR>1 && $3==d {print $1}')
    done < <(head -n "${drop_count}" "${list_file}")
    tmp="$(mktemp "${PIN_DIR}/.pin-XXXXXX")"
    tail -n 2 "${list_file}" > "${tmp}"
    chmod 0644 "${tmp}"
    mv "${tmp}" "${list_file}"
  done
}

mkdir -p "${PIN_DIR}"
exec 9>"${LOCK_FILE}"
/usr/bin/flock -x 9

if [ "$#" -lt 1 ]; then
  printf 'usage: berth-image-import <import|pre-pull|retag|reclaim>\n' >&2
  exit 2
fi

subcmd="$1"
shift
case "${subcmd}" in
  import) cmd_import "$@" ;;
  pre-pull) cmd_pre_pull "$@" ;;
  retag) cmd_retag "$@" ;;
  reclaim) cmd_reclaim "$@" ;;
  *)
    printf 'berth-image-import: unsupported subcommand: %s\n' "${subcmd}" >&2
    exit 2
    ;;
esac
`
}
