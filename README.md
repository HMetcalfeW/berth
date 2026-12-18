# berth

`berth` is a standalone, Apache-2.0 single-node Apple Silicon Kubernetes VM kit.
It provisions a hardened Ubuntu 24.04 LTS ARM64 Linux virtual machine on macOS
using single-NIC `vfkit`, WireGuard host-to-guest transport, reconciled macOS
`pf` and guest `nftables` filtering, hardened `k3s` (SQLite), Cilium eBPF, and
an offline name-constrained edge PKI.

## Scope (WP1.1 Foundation)

- Closed `berth.io/v1alpha1` `ClusterSpec` schema and validator (`internal/config`)
  enforcing strict YAML/JSON unknown-field rejection, 5-prefix plus `bridge100`
  CIDR disjointness, credential-free inputs, and deterministic canonical JSON
  serialization.
- Pinned host and guest component version tuple (`install/versions.env`).
- Repository hygiene gate (`hack/check-hygiene.sh`) enforcing workload-free
  boundaries.

## Build and Verification

```sh
make build     # compile all Go packages
make test      # run unit tests with -race
make coverage  # enforce >= 85% overall test coverage
make lint      # run go mod tidy -diff, golangci-lint, and shellcheck
make hygiene   # verify repository hygiene contract
make check     # run hygiene, lint, build, and coverage gates
```

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
