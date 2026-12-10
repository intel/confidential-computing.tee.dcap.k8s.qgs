# Docker Build Instructions

## Building the Images

Build from the repository root (required for Cargo workspace access):

```bash
# pck-cert-tool + get-platform-info + QGS
docker build -t intel-tdx-qgs:latest -f build/tdx-qgs/Dockerfile .

# the same with the Debian source packages of glibc and gcc-14
docker build --target qgs-sources -t intel-tdx-qgs:latest-sources -f build/tdx-qgs/Dockerfile .

# operator
docker build -t intel-tdx-dcap-operator:latest -f build/operator/Dockerfile .
```

## What's Included

The Docker image contains:
- **pck-cert-tool**: Rust utility for managing PCK certificates and platform data
- **get_platform_info**: C utility for retrieving platform information
- Intel SGX and TDX runtime libraries:
  - libsgx-ae-id-enclave (ID enclave for platform identification)
  - libsgx-ae-pce (PCE enclave for platform certification)
  - libsgx-urts (SGX untrusted runtime)
  - tdx-qgs (TDX Quote Generation Service)
  - libsgx-dcap-ql (DCAP Quote Library)
  - libsgx-dcap-default-qpl (DCAP Quote Provider Library)

## Usage Examples

### Check installed binaries

```bash
docker run --rm intel-tdx-qgs:latest pck-cert-tool --version
docker run --rm intel-tdx-qgs:latest get_platform_info
```

### Run node get-platforms command

This requires access to EFI variables and SGX devices. The runtime masks `/sys/firmware` in
unprivileged containers, so mount the EFI variables elsewhere and point `-e` to them:

```bash
docker run --rm \
  --user 0 \
  --device /dev/sgx_enclave \
  --device /dev/sgx_provision \
  -v /sys/firmware/efi/efivars:/run/efivars:ro \
  -v ~/.kube:/root/.kube:ro \
  --entrypoint pck-cert-tool \
  intel-tdx-qgs:latest \
  node get-platforms -p /usr/local/bin/get_platform_info -e /run/efivars -n default
```

### Run node get-certificates command

```bash
docker run --rm \
  -v /path/to/id:/run/dcap/platform/id:ro \
  -v /path/to/certs:/output \
  -v ~/.kube:/root/.kube:ro \
  intel-tdx-qgs:latest \
  pck-cert-tool node get-certificates -i /run/dcap/platform/id -o /output -n default
```

## Required Permissions

- **For node get-platforms**: Requires read access to the EFI variables and access to the SGX devices
- **For node get-certificates**: Requires Kubernetes API access (via kubeconfig or service account)
- **For collateral generation --watch**: Requires Kubernetes API access and Intel PCS API key
- **SGX devices**: `/dev/sgx_enclave` and `/dev/sgx_provision` must be accessible via `sgx.intel.com/*` device plugin resoures.

NB: Cluster admins are expected to configure Pod Security Admission and Resource Quotas for all namespaces such that unwanted QGS hostPath volume access and/or `sgx.intel.com/*` resource use are blocked.

## Signed Container Images and Helm Chart

The release image and Helm chart are signed with keyless signing using cosign by the
[release workflow](.github/workflows/release.yaml). The signing proof is stored in
[rekor.sigstore.dev](https://rekor.sigstore.dev) in an append-only transparency log.
The signatures are stored as [Sigstore bundles](https://docs.sigstore.dev/about/bundle/) attached
to the image (Docker Hub) and the chart (GHCR) as OCI referrers, not as legacy `.sig` tags, so
verification requires cosign v3 or newer.

Verify the image, replacing `<version>` with the release version (e.g. `0.27.0` for tag `v0.27.0`):

```bash
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/intel/confidential-computing.tee.dcap.k8s.qgs/.github/workflows/release.yaml@refs/tags/v<version> \
  docker.io/intel/intel-tdx-qgs:<version> | jq .
```

Verify the Helm chart the same way, using the chart reference `ghcr.io/intel/intel-tdx-qgs:<chart-version>`.

To enforce the signature in Kubernetes, use a [policy manager](https://docs.sigstore.dev/policy-controller/overview/) that supports Sigstore bundles in OCI referrers (e.g. policy-controller v0.14.0 or newer) with [keyless authorities](https://docs.sigstore.dev/policy-controller/overview/#configuring-keyless-authorities). Without admission-time enforcement, signatures are not checked when pods are created.

The standalone `pck-cert-tool` release binary is signed the same way; see its
[installation instructions](bin/pck-cert-tool/README.md#installation) for verification.
