package distro

import (
	"errors"
	"fmt"
	"strings"

	"berth.io/berth/internal/config"
	"berth.io/berth/internal/transport"
)

// RenderDistroGuestFiles generates the deterministic guest artifact bundle for
// k3s CIS configuration, audit policy, k3s SHA-256 pin, audit systemd drop-in,
// and the zero-argument bootstrap and kubeconfig scripts.
func RenderDistroGuestFiles(spec *config.ClusterSpec, k3sSHA256 string) ([]transport.GuestArtifact, error) {
	if spec == nil {
		return nil, errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return nil, fmt.Errorf("invalid cluster spec: %w", err)
	}
	if !isLowerHex64(k3sSHA256) {
		return nil, fmt.Errorf("k3s SHA-256 %q must be 64 lowercase hex characters", k3sSHA256)
	}

	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return nil, err
	}
	k3sConf, err := RenderK3sConfig(spec)
	if err != nil {
		return nil, fmt.Errorf("render k3s config.yaml: %w", err)
	}
	auditPolicy, err := RenderAuditPolicy()
	if err != nil {
		return nil, fmt.Errorf("render audit-policy.yaml: %w", err)
	}

	return []transport.GuestArtifact{
		{Path: K3sConfigPath, Mode: 0o600, Content: k3sConf},
		{Path: AuditPolicyPath, Mode: 0o600, Content: auditPolicy},
		{Path: K3sBinarySHA256Path, Mode: 0o600, Content: k3sSHA256 + "\n"},
		{Path: AuditDropInPath, Mode: 0o644, Content: RenderK3sAuditDropIn()},
		{Path: BootstrapScriptPath, Mode: 0o755, Content: bootstrapK3sScriptBody()},
		{Path: KubeconfigScriptPath, Mode: 0o755, Content: kubeconfigScriptBody(guestVPN.String(), spec.Metadata.Name)},
	}, nil
}

// RenderBootstrapK3sScript renders the strictly zero-argument guest helper
// /usr/local/libexec/berth-bootstrap-k3s.
func RenderBootstrapK3sScript(spec *config.ClusterSpec) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return "", fmt.Errorf("invalid cluster spec: %w", err)
	}
	return bootstrapK3sScriptBody(), nil
}

func bootstrapK3sScriptBody() string {
	return `#!/usr/bin/env bash
set -euo pipefail
umask 077

if [ "$#" -ne 0 ]; then
  printf 'berth-bootstrap-k3s: accepts no arguments\n' >&2
  exit 2
fi

BERTH_RUN="/run/berth"
STAGE_BIN="${BERTH_RUN}/k3s-stage"
SHA_FILE="/etc/rancher/k3s/k3s-arm64.sha256"
K3S_BIN="/usr/local/bin/k3s"
K3S_UNIT="/etc/systemd/system/k3s.service"
K3S_CONFIG="/etc/rancher/k3s/config.yaml"
AUDIT_POLICY="/etc/rancher/k3s/audit-policy.yaml"
PSA_CONFIG="/etc/rancher/k3s/psa-config.yaml"
SERVER_CA="/var/lib/rancher/k3s/server/tls/server-ca.crt"
ADMIN_KUBECONFIG="/etc/rancher/k3s/k3s.yaml"
AUDIT_DIR="/var/log/kubernetes"
AUDIT_LOG="/var/log/kubernetes/audit.log"

for req_file in "${SHA_FILE}" "${K3S_CONFIG}" "${AUDIT_POLICY}" "${PSA_CONFIG}"; do
  if [ ! -f "${req_file}" ] || [ -L "${req_file}" ]; then
    printf 'berth-bootstrap-k3s: required regular file missing: %s\n' "${req_file}" >&2
    exit 1
  fi
done

expected_sha="$(tr -d '[:space:]' < "${SHA_FILE}")"
if [[ ! "${expected_sha}" =~ ^[0-9a-f]{64}$ ]]; then
  printf 'berth-bootstrap-k3s: invalid expected SHA-256 in %s\n' "${SHA_FILE}" >&2
  exit 1
fi

mkdir -p "${BERTH_RUN}"
tmp_dir="$(mktemp -d "${BERTH_RUN}/.bootstrap-k3s-XXXXXX")"
chmod 0700 "${tmp_dir}"
cleanup() {
  rm -rf "${tmp_dir}"
}
trap cleanup EXIT

cand_bin="${tmp_dir}/k3s"
if [ ! -t 0 ]; then
  cat > "${cand_bin}"
fi

if [ ! -s "${cand_bin}" ]; then
  if [ -f "${STAGE_BIN}" ] && [ ! -L "${STAGE_BIN}" ]; then
    cp "${STAGE_BIN}" "${cand_bin}"
  elif [ -f "${K3S_BIN}" ] && [ ! -L "${K3S_BIN}" ]; then
    cp "${K3S_BIN}" "${cand_bin}"
  else
    printf 'berth-bootstrap-k3s: no k3s binary provided on stdin or %s\n' "${STAGE_BIN}" >&2
    exit 1
  fi
fi

actual_sha="$(sha256sum "${cand_bin}" | awk '{print $1}')"
if [ "${actual_sha}" != "${expected_sha}" ]; then
  printf 'berth-bootstrap-k3s: SHA-256 mismatch (got %s, want %s)\n' "${actual_sha}" "${expected_sha}" >&2
  exit 1
fi

install -m 0755 -o root -g root "${cand_bin}" "${K3S_BIN}"

getent group berth-audit >/dev/null || groupadd --system berth-audit
install -d -m 2750 -o root -g berth-audit "${AUDIT_DIR}"
(
  umask 027
  touch "${AUDIT_LOG}"
  chown root:berth-audit "${AUDIT_LOG}"
  chmod 0640 "${AUDIT_LOG}"
)

unit_tmp="${tmp_dir}/k3s.service"
cat > "${unit_tmp}" <<'EOF'
[Unit]
Description=Lightweight Kubernetes (k3s)
Documentation=https://k3s.io
Wants=network-online.target
After=network-online.target

[Service]
Type=notify
KillMode=process
Delegate=yes
LimitNOFILE=1048576
LimitNPROC=infinity
LimitCORE=infinity
TasksMax=infinity
TimeoutStartSec=0
Restart=always
RestartSec=5s
ExecStartPre=-/sbin/modprobe br_netfilter
ExecStartPre=-/sbin/modprobe overlay
ExecStart=/usr/local/bin/k3s server --config /etc/rancher/k3s/config.yaml

[Install]
WantedBy=multi-user.target
EOF
install -m 0644 -o root -g root "${unit_tmp}" "${K3S_UNIT}"

systemctl daemon-reload >&2
systemctl enable k3s.service >&2
systemctl restart k3s.service >&2

ready=0
attempt=0
while [ "${attempt}" -lt 120 ]; do
  attempt=$((attempt + 1))
  if [ -f "${SERVER_CA}" ] && [ ! -L "${SERVER_CA}" ] && [ -s "${SERVER_CA}" ] && [ -f "${ADMIN_KUBECONFIG}" ]; then
    readyz_out="$("${K3S_BIN}" kubectl --kubeconfig "${ADMIN_KUBECONFIG}" get --raw /readyz 2>/dev/null || true)"
    if [ "${readyz_out}" = "ok" ]; then
      ready=1
      break
    fi
  fi
  sleep 1
done

if [ "${ready}" -ne 1 ]; then
  printf 'berth-bootstrap-k3s: timed out waiting for k3s API /readyz and server-ca.crt\n' >&2
  exit 1
fi

"${K3S_BIN}" kubectl --kubeconfig "${ADMIN_KUBECONFIG}" apply -f - >&2 <<'EOF'
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: berth-operator-admin
  labels:
    app.kubernetes.io/managed-by: berth
  annotations:
    berth.io/subject: CN=berth-operator,O=berth:operators
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: User
    name: berth-operator
EOF

cat "${SERVER_CA}"
`
}

// RenderKubeconfigScript renders the strictly zero-argument guest helper
// /usr/local/libexec/berth-kubeconfig, which mints an ephemeral <=8h ECDSA P-256
// client certificate (CN=berth-operator, O=berth:operators) signed by k3s client-ca
// and emits a bounded <=32 KiB kubeconfig YAML to stdout.
func RenderKubeconfigScript(spec *config.ClusterSpec) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return "", fmt.Errorf("invalid cluster spec: %w", err)
	}
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return "", err
	}
	return kubeconfigScriptBody(guestVPN.String(), spec.Metadata.Name), nil
}

func kubeconfigScriptBody(guestVPNIP, clusterName string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `#!/usr/bin/env bash
set -euo pipefail
umask 077

if [ "$#" -ne 0 ]; then
  printf 'berth-kubeconfig: accepts no arguments\n' >&2
  exit 2
fi

GUEST_VPN_IP=%q
CLUSTER_NAME=%q
`, guestVPNIP, clusterName)

	b.WriteString(`BERTH_RUN="/run/berth"
TLS_DIR="/var/lib/rancher/k3s/server/tls"
CLIENT_CA_CRT="${TLS_DIR}/client-ca.crt"
CLIENT_CA_KEY="${TLS_DIR}/client-ca.key"
SERVER_CA_CRT="${TLS_DIR}/server-ca.crt"
MAX_KUBECONFIG_BYTES=32768

for req_file in "${CLIENT_CA_CRT}" "${CLIENT_CA_KEY}" "${SERVER_CA_CRT}"; do
  if [ ! -f "${req_file}" ] || [ -L "${req_file}" ]; then
    printf 'berth-kubeconfig: required TLS file missing: %s\n' "${req_file}" >&2
    exit 1
  fi
done

mkdir -p "${BERTH_RUN}"
tmp_dir="$(mktemp -d "${BERTH_RUN}/.kubeconfig-XXXXXX")"
chmod 0700 "${tmp_dir}"
cleanup() {
  rm -rf "${tmp_dir}"
}
trap cleanup EXIT

ca_dir="${tmp_dir}/ca"
mkdir -p "${ca_dir}"
chmod 0700 "${ca_dir}"
: > "${ca_dir}/index.txt"
printf '01%s\n' "$(openssl rand -hex 15)" > "${ca_dir}/serial"

cat > "${tmp_dir}/openssl.cnf" <<EOF
[req]
distinguished_name = req_dn
prompt = no

[req_dn]
CN = berth-operator
O = berth:operators

[ca]
default_ca = berth_ca

[berth_ca]
dir = ${ca_dir}
database = ${ca_dir}/index.txt
new_certs_dir = ${ca_dir}
serial = ${ca_dir}/serial
default_md = sha256
policy = berth_policy
x509_extensions = client_ext
unique_subject = no
copy_extensions = none

[berth_policy]
commonName = supplied
organizationName = supplied

[client_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = clientAuth
EOF

now_epoch="$(date -u +%s)"
start_epoch=$((now_epoch - 60))
end_epoch=$((now_epoch + 28740))
start_ts="$(date -u -d "@${start_epoch}" +%y%m%d%H%M%SZ 2>/dev/null || date -u -r "${start_epoch}" +%y%m%d%H%M%SZ)"
end_ts="$(date -u -d "@${end_epoch}" +%y%m%d%H%M%SZ 2>/dev/null || date -u -r "${end_epoch}" +%y%m%d%H%M%SZ)"

openssl ecparam -name prime256v1 -genkey -noout -out "${tmp_dir}/client.key" 2>"${tmp_dir}/openssl.err" || {
  cat "${tmp_dir}/openssl.err" >&2
  exit 1
}
chmod 0600 "${tmp_dir}/client.key"

openssl req -new -config "${tmp_dir}/openssl.cnf" -key "${tmp_dir}/client.key" \
  -subj "/CN=berth-operator/O=berth:operators" \
  -out "${tmp_dir}/client.csr" 2>"${tmp_dir}/openssl.err" || {
  cat "${tmp_dir}/openssl.err" >&2
  exit 1
}

openssl ca -batch -notext \
  -config "${tmp_dir}/openssl.cnf" \
  -cert "${CLIENT_CA_CRT}" \
  -keyfile "${CLIENT_CA_KEY}" \
  -startdate "${start_ts}" \
  -enddate "${end_ts}" \
  -in "${tmp_dir}/client.csr" \
  -out "${tmp_dir}/client.crt" >/dev/null 2>"${tmp_dir}/openssl.err" || {
  cat "${tmp_dir}/openssl.err" >&2
  exit 1
}

ca_b64="$(base64 < "${SERVER_CA_CRT}" | tr -d '\r\n')"
cert_b64="$(base64 < "${tmp_dir}/client.crt" | tr -d '\r\n')"
key_b64="$(base64 < "${tmp_dir}/client.key" | tr -d '\r\n')"

out_file="${tmp_dir}/kubeconfig.yaml"
cat > "${out_file}" <<EOF
apiVersion: v1
kind: Config
clusters:
- name: ${CLUSTER_NAME}
  cluster:
    server: https://${GUEST_VPN_IP}:6443
    certificate-authority-data: ${ca_b64}
contexts:
- name: berth-operator
  context:
    cluster: ${CLUSTER_NAME}
    user: berth-operator
current-context: berth-operator
users:
- name: berth-operator
  user:
    client-certificate-data: ${cert_b64}
    client-key-data: ${key_b64}
EOF

out_bytes="$(wc -c < "${out_file}" | tr -d '[:space:]')"
if [ "${out_bytes}" -gt "${MAX_KUBECONFIG_BYTES}" ]; then
  printf 'berth-kubeconfig: rendered kubeconfig (%s bytes) exceeds %d-byte cap\n' "${out_bytes}" "${MAX_KUBECONFIG_BYTES}" >&2
  exit 1
fi

cat "${out_file}"
`)
	return b.String()
}
