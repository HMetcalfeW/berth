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

cmd_dns_probe() {
  [ "$#" -eq 0 ] || { printf 'berth-maint: dns-probe accepts no arguments\n' >&2; exit 2; }
  local svc_ans api_ans
  svc_ans="$(dig +short +time=2 +tries=1 "@${CLUSTER_DNS_IP}" kubernetes.default.svc.cluster.local)"
  [ -n "${svc_ans}" ]
  api_ans="$(dig +short +time=2 +tries=1 "@${CLUSTER_DNS_IP}" "api.${PRIVATE_DOMAIN}")"
  [ -n "${api_ans}" ]
  if [ -r "${LEASE_STATE}" ]; then
    local _ip gw _cidr
    read -r _ip gw _cidr < "${LEASE_STATE}"
    grep -qx "nameserver ${gw}" /etc/resolv.conf
  fi
}

cmd_diag() {
  [ "$#" -eq 0 ] || { printf 'berth-maint: diag accepts no arguments\n' >&2; exit 2; }
  printf '=== nftables ===\n'
  /usr/sbin/nft list ruleset || true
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
  local cert
  for cert in /var/lib/rancher/k3s/server/tls/*.crt; do
    if [ -f "${cert}" ]; then
      printf '%s: ' "${cert}"
      openssl x509 -in "${cert}" -noout -dates | tr '\n' ' '
      printf '\n'
    fi
  done
  printf '=== audit-tail ===\n'
  if [ -r /var/log/kubernetes/audit.log ]; then
    tail -n 50 /var/log/kubernetes/audit.log || true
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
  printf 'usage: berth-maint <open|close|apt-upgrade|wg-peer-replace|dns-probe|diag|nft-list|ss-tlnp|wg-dump>\n' >&2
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

validate_tarball_path() {
  local path="$1"
  if [[ -z "${path}" ]] || [[ "${path}" != /* ]] || [[ "${path}" == -* ]] || [[ "${path}" == *".."* ]]; then
    return 1
  fi
  [ -f "${path}" ] && [ ! -L "${path}" ]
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
  local raw_tag="" tarball_path=""
  if [ "$#" -eq 1 ]; then
    raw_tag="$1"
  elif [ "$#" -eq 2 ]; then
    tarball_path="$1"
    raw_tag="$2"
    if ! validate_tarball_path "${tarball_path}"; then
      printf 'berth-image-import: invalid tarball path: %s\n' "${tarball_path}" >&2
      exit 2
    fi
  else
    printf 'usage: berth-image-import import [<tarball>] <tag>\n' >&2
    exit 2
  fi
  if ! validate_tag_ref "${raw_tag}"; then
    printf 'berth-image-import: invalid OCI tag reference: %s\n' "${raw_tag}" >&2
    exit 2
  fi
  local norm_tag repo import_out unique_refs unpack_count digest imported_ref digest_ref
  norm_tag="$(normalize_tag_ref "${raw_tag}")"
  repo="${norm_tag%:*}"

  if [ -n "${tarball_path}" ]; then
    import_out="$(k3s ctr -n k8s.io images import --digests --base-name "${repo}" -- - < "${tarball_path}")"
  else
    import_out="$(k3s ctr -n k8s.io images import --digests --base-name "${repo}" -- -)"
  fi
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
