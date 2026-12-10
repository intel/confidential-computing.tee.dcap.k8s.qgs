# PCK Certificate Tool

A Rust utility for fetching Intel PCS collateral and managing PCK certificates and platform data
in Kubernetes.

## Commands

The commands are grouped by where they run:

- `collateral` fetches collateral from Intel PCS:
  - `collateral generation` fetches the quote generation collateral (PCK certificates, TCB Info
    and Platform Composition Manifest) for platform-data secrets. Fetching PCK certificates also
    registers the platforms with Intel PCS.
  - `collateral verification` fetches the quote verification collateral (TDX TCB Info, TDQE
    identity and CRLs) for FMSPCs.
- `node` holds the per-node helpers run by the QGS DaemonSet: `get-platforms`,
  `get-certificates` and `probe`. They are hidden from `--help`, since they aren't meant to be
  run by hand.

### node get-platforms

Get platform data and create Kubernetes secrets with platform manifest data.

#### Features

- Reads platform manifest from EFI variable `SgxRegistrationServerRequest-304e0796-d515-4698-ac6e-e76cb1a71c28`
  in `/sys/firmware/efi/efivars`, or in the directory given with `--efivars-dir`
- Calls external platform info binary to get SGX platform information (CPU SVN, encrypted PPID, PCE ID, PCE SVN, QE ID)
- Creates or updates Kubernetes secrets with platform data
- If the EFI variable is absent (e.g. hidden by the BIOS after registration), still updates the
  secret but without `platform_manifest`; server-side apply keeps the stored manifest, and the
  update makes the registrar re-request PCK certificates with the current CPU SVN and PCE ID
- Labels secrets with `type=platform-data` for easy identification, and, when `--node-name` is
  given, with `trustedservices.intel.com/node=<node>` to record the node that wrote the secret
- Optionally writes the ID (a QE ID) to a plain-text file (`--id-file`) on a volume shared with
  the `pck-certs-watcher` container, so that container doesn't need SGX enclave/device access
  itself (see [Sharing the ID with get-certificates](#sharing-the-id-with-get-certificates))

### collateral generation

Fetch PCK certificates and TCB Info for platform-data secrets from Intel PCS, which also registers
the platforms. With `--watch`, it runs in the cluster as the registrar.

#### Features

- With `--watch`, watches all secrets labeled with `type=platform-data` in the specified namespace
- Automatically processes new or updated platform-data secrets
- Validates platform-data secrets before use, since any node can write them: the secret name
  must be a 32-character hex QE ID, `cpu_svn` 32 and `pce_id` 4 hex characters, and
  `platform_manifest` must be a non-empty hex encoding of the EFI variable's structure data,
  whose 16-bit size field limits it to 65535 bytes (131070 hex characters)
- Sends platform manifest, PCE ID, and CPU SVN to Intel Provisioning Certification Service (PCS) API
- Retrieves platform-specific PCK certificates from Intel PCS v4 API `/pckcerts/config` endpoint
- Retrieves SGX TCB Info using the FMSPC from the certificate response
- Verifies the PCK certificate issuer chain and each PCK certificate signature
- Verifies the TCB Info ECDSA signature against the `TCB-Info-Issuer-Chain` (which must share
  the PCK issuer chain's Root CA) and that the signed FMSPC matches the requested one
- Creates binary cache files in SGX DCAP QPL format containing:
  - Cache header with 1-year expiration (8760 hours)
  - TCB component (platform-specific CPU SVN from secret data)
  - SGX TCB Info JSON
  - Certificate chain (URL-encoded PEM)
  - PCK certificates JSON array
- Creates new secrets with `-pck` suffix containing base64-encoded cache files
- Labels PCK secrets with `fmspc=<value>` extracted from the SGX-FMSPC response header
- Retrieves the signed Platform Composition Manifest (PCM) from Intel PCS v4 API `/pcm`, verifies
  its signature against the PCM Signing certificate from the `PCM-Issuer-Chain` (which must share
  the PCK issuer chain's Root CA), and records it in a shared `piid-index` secret keyed by QE ID.
  Unlike the PCK/TCB Info collateral (ECDSA P-256/SHA-256), the PCM is signed with ECDSA
  P-384/SHA-384
- Reconciles platform-data secrets with a Kubernetes controller: at most 4 registrations run
  concurrently and updates to the same secret are deduplicated
- Validates platform-data secret contents before sending anything to Intel PCS; invalid secrets
  are not retried until they change
- Doesn't resend platform data that Intel PCS rejected (HTTP 4xx, e.g. an invalid or
  unregistered platform manifest, or an invalid API key) until the platform-data secret is
  updated or the registrar restarts; other failures are retried every 5 minutes
- Honors Intel PCS rate limiting (HTTP 429): pauses all PCS requests for the `Retry-After`
  duration (default 1 minute, capped at 1 hour) instead of retrying
- Uses `update=early` query parameter for TCB Info requests
- Can run once outside the cluster in file mode for air-gapped clusters, see [Offline flow](#offline-flow)

### node get-certificates

Get PCK certificates from a Kubernetes secret and write to a file, continuously watching for updates.

#### Features

- Reads a secret named `<id>-pck`, where `id` comes from either `--id-file` (a file containing
  the real SGX QE ID) or `--id` (a literal value, e.g. `$(NODE_NAME)` in External mode) — see
  [Sharing the ID with get-certificates](#sharing-the-id-with-get-certificates)
- Writes PCK certificate data to `<output_dir>/<cache_id>_0000`, where `cache_id` is the ID itself
  for `--id-file`, or the reserved all-zero ID for `--id`
- Watches the secret for updates and rewrites the file when changes occur
- Continues running and watching until interrupted

## Installation

Each release includes a static Linux x86_64 binary for running the `collateral` commands outside
the cluster, e.g. on a system with Intel PCS access in the [offline flow](#offline-flow). Replace
`<version>` with the release version (e.g. `0.28.0` for tag `v0.28.0`), then download, verify and
extract it:

```bash
base=https://github.com/intel/confidential-computing.tee.dcap.k8s.qgs/releases/download/v<version>
curl -fsSLO "${base}/pck-cert-tool-<version>-x86_64-linux.tar.gz"
curl -fsSLO "${base}/SHA256SUMS"
curl -fsSLO "${base}/SHA256SUMS.sigstore.json"

# Verify the checksums file was signed by the release workflow (cosign v3 or newer),
# then verify the tarball against it.
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/intel/confidential-computing.tee.dcap.k8s.qgs/.github/workflows/release.yaml@refs/tags/v<version> \
  SHA256SUMS
sha256sum -c SHA256SUMS

tar xzf pck-cert-tool-<version>-x86_64-linux.tar.gz
./pck-cert-tool-<version>-x86_64-linux/pck-cert-tool --help
```

To build the utility from the workspace root instead:

```bash
cargo build --release -p pck-cert-tool
```

The binary will be available at `target/release/pck-cert-tool`. To build the release tarball,
run `docker build --target release --output type=local,dest=dist -f build/pck-cert-tool/Dockerfile .`

## Usage

### node get-platforms

Get platform data and create Kubernetes secrets. The secret name is automatically derived from the QE ID.

Basic usage:

```bash
sudo ./target/release/pck-cert-tool node get-platforms --platform-info-binary /path/to/get-platform-info
```

Specify a namespace:

```bash
sudo ./target/release/pck-cert-tool node get-platforms --platform-info-binary /path/to/get-platform-info --namespace my-namespace
```

Short options:

```bash
sudo ./target/release/pck-cert-tool node get-platforms -p /path/to/get-platform-info -n my-namespace
```

Read the EFI variables from another directory. Container runtimes mask `/sys/firmware` in
unprivileged containers, so mount the host's `/sys/firmware/efi/efivars` elsewhere, e.g.
`/run/efivars`:

```bash
pck-cert-tool node get-platforms -p /path/to/get-platform-info -e /run/efivars -n my-namespace
```

### collateral generation

Fetch the quote generation collateral for platform-data secrets, either by watching the cluster
(`--watch`) or from a file of exported platform-data secrets (`--input-file` and `--output-file`).

**Note:** Supply the Intel PCS API subscription key with `--api-key`/`-a` or the `INTEL_PCS_API_KEY` environment variable.

#### Kubernetes watcher mode

With `--watch`, `collateral generation` watches platform-data secrets and creates Kubernetes PCK certificate
secrets. This is how the registrar runs in the cluster:

Basic usage:

```bash
./target/release/pck-cert-tool collateral generation --watch --api-key "YOUR_API_KEY"
```

**Note:** Default namespace is `default`. Use `--namespace`/`-n` to specify a different namespace.

In watcher mode, the command will:
1. Watch for secrets with label `type=platform-data`
2. Extract platform manifest, PCE ID, and CPU SVN from each secret
3. Send a POST request to Intel PCS API `/pckcerts/config` endpoint with platform-specific CPU SVN to retrieve matching PCK certificates
4. Create a new secret named `<original_name>-pck` with the certificate data
5. Label the new secret with `fmspc=<value>` from the API response
6. Retrieve the signed Platform Composition Manifest from Intel PCS `/pcm`, verify its
   ECDSA P-384/SHA-384 signature against the PCM-Issuer-Chain, and store it, keyed by QE ID, in the
   shared `piid-index` secret

#### File mode

With `--input-file`/`-i` and `--output-file`/`-o`, `collateral generation` runs once outside the cluster:
it reads exported platform-data secrets, validates them like watcher mode does (skipping invalid
ones), and writes the resulting `<qe-id>-pck` and `piid-index` Secrets to a YAML file to be applied
with `kubectl`. See [Offline flow](#offline-flow) for the full steps.

### node get-certificates

Get PCK certificates from a Kubernetes secret and write to a file, watching for updates.

Basic usage:

```bash
./target/release/pck-cert-tool node get-certificates --id-file /path/to/id --output-dir /path/to/output
```

Specify a namespace:

```bash
./target/release/pck-cert-tool node get-certificates --id-file /path/to/id --output-dir /path/to/output --namespace my-namespace
```

Short options:

```bash
./target/release/pck-cert-tool node get-certificates -i /path/to/id -o /path/to/output -n my-namespace
```

Or, with a literal ID instead of a file (e.g. in External mode):

```bash
./target/release/pck-cert-tool node get-certificates --id "$NODE_NAME" -o /path/to/output -n my-namespace
```

The command will:
1. Determine the ID, either by reading the given file (`--id-file`) or using the literal value
   (`--id`)
2. Look for a secret named `<id>-pck` in the namespace
3. Extract the `certificate` field from the secret and check that it's a well-formed QPL cache
   file; invalid content is logged and not written
4. Write it to `<output_dir>/<cache_id>_0000`, where `cache_id` is the ID itself if it came from
   `--id-file`, or the reserved all-zero ID if it came from `--id`
5. Continue watching for updates to the secret
6. Rewrite the file whenever the secret is updated with valid content

### collateral verification

Fetch the public Intel PCS v4 quote verification collateral.
The command retrieves TDX TCB Info for each TDX-capable selected FMSPC, the TDQE identity,
processor and platform PCK CRLs, the Intel SGX Root CA CRL, and all associated issuer chains.
PCS signatures, certificate chains, and CRL signatures are verified before the output file is written.

```bash
# Fetch collateral for all available FMSPCs and write to a JSON file.
./target/release/pck-cert-tool collateral verification \
  --output-file platform_collaterals.json

# Fetch collateral for two FMSPCs and write to a JSON file.
./target/release/pck-cert-tool collateral verification \
  --fmspc 00A06D080000 \
  --fmspc 70A06D070000 \
  --output-file platform_collaterals.json
```

`--fmspc` may be repeated or supplied as a comma-separated list.
Values must be exactly 12 hexadecimal characters and are normalized to uppercase.
If `--fmspc` is omitted, the command retrieves all available FMSPCs from PCS.

#### Verification collateral for offline clusters

1. Get the FMSPCs from the offline cluster:
    ```bash
    fmspcs=$(
      kubectl get secrets \
        -n intel-dcap-operator-system \
        -l fmspc \
        -o jsonpath='{range .items[*]}{.metadata.labels.fmspc}{","}{end}' |
      sed 's/,$//'
    )
    ```

2. Fetch the collateral on a node with Intel PCS access and write to a JSON file:
    ```bash
    ./target/release/pck-cert-tool collateral verification \
      --fmspc "$fmspcs" \
      --output-file platform_collaterals.json
    ```

## Secret Data Format

The created secret will be named using the QE ID value and contain the following keys in stringData:

```yaml
metadata:
  name: <qe_id>
  labels:
    type: platform-data
    # Added when --node-name is given (the chart and operator pass the pod's node):
    trustedservices.intel.com/node: <node_name>
stringData:
  cpu_svn: "<CPU security version number from platform info binary>"
  enc_ppid: ""
  pce_id: "<PCE ID from platform info binary>"
  pce_svn: "<PCE security version number from platform info binary>"
  qe_id: "<QE ID from platform info binary>"
  platform_manifest: "<hex-encoded platform manifest structure data>"
```

The `platform_manifest` field contains the structure data from the EFI variable `SgxRegistrationServerRequest`, hex-encoded as a string:
- **Structure data**: StructureHeader (32 bytes GUID + metadata) + manifest body
- **Header skipped**: The 4-byte prefix (version + size) is excluded
- **Storage format**: Text hex string in Kubernetes `stringData`

All values except platform_manifest are extracted from the JSON output of the platform info binary.

The secret is labeled with `type=platform-data` for easy identification and filtering. When
`--node-name` is given, it is also labeled with `trustedservices.intel.com/node=<node>`, recording
the node that wrote it so an admission policy can keep each node to its own platform data.

## PCK Certificate Secret Format

When `collateral generation` processes a platform-data secret, it creates a new secret with `-pck` suffix:

```yaml
metadata:
  name: <id>-pck
  labels:
    fmspc: "<FMSPC value from SGX-FMSPC header>"
  annotations:
    trustedservices.intel.com/platform-data-fingerprint: "sha256:<hex>"
    trustedservices.intel.com/expires-at: "<Unix timestamp>"
data:
  certificate: <base64-encoded cache file>
```

The registrar skips the Intel PCS call for a platform-data secret when its `-pck` secret is not
expired and its `platform-data-fingerprint` matches a SHA-256 fingerprint of the fields sent to
PCS (`platform_manifest`, `pce_id`, `cpu_svn`). Updates to a platform-data secret that don't
change those fields (e.g. label or annotation edits) therefore don't trigger new PCS calls.

The `certificate` field contains a binary cache file in the format used by Intel SGX DCAP Quote Provider Library (QPL). The cache file structure is:

1. **Cache Header** (14 bytes):
   - Version: `u16` (little-endian) = 1
   - Flags: `u32` (little-endian) = 4 (SGX_QPL_CACHE_MULTICERTS)
   - Expiration: `u64` (little-endian) = Unix timestamp + 8760 hours (1 year)

2. **TCB Component** (length-prefixed):
   - Length: `u32` (little-endian)
   - Data: 32-character hex string = platform-specific CPU SVN from secret's `cpu_svn` field

3. **SGX TCB Info** (length-prefixed):
   - Length: `u32` (little-endian)
   - Data: JSON from `/tcb?fmspc=<value>&update=early` endpoint

4. **Certificate Chain** (length-prefixed):
   - Length: `u32` (little-endian)
   - Data: URL-encoded PEM certificate chain from SGX-PCK-Certificate-Issuer-Chain header

5. **PCK Certificates** (length-prefixed):
   - Length: `u32` (little-endian)
   - Data: JSON array from `/pckcerts/config` endpoint response body (certificates matched to platform's CPU SVN)

This format is compatible with the SGX DCAP QPL cache and can be directly consumed by quote verification libraries.

The `fmspc` label contains the Family-Model-Stepping-Platform-Custom SKU value returned by Intel PCS, which identifies the platform's TCB (Trusted Computing Base) level.

## Platform Info Binary

The platform info binary must output a single-line JSON string to stdout with fields `cpu_svn`, `enc_ppid`, `pce_id`, `pce_svn`, and `qe_id` (all hex strings), and exit with code 0 on success. See [bin/get-platform-info/README.md](../get-platform-info/README.md) for the reference implementation and full output specification.

Calling this binary requires SGX enclave/device access (and typically root), since it loads and
calls into the SGX ID and PCE enclaves.

## Sharing the ID with get-certificates

`get-certificates` only needs the ID (to know which `<id>-pck` secret to watch), so it takes it
directly via `--id-file` or `--id` instead of calling the platform info binary.

- `--id-file` reads the ID from a file and requires it to be the real 32-hex-character SGX QE
  ID for this node, since it's also used to name the on-disk cache file (`<id>_0000`), which the
  SGX DCAP Quote Provider Library looks up by the node's actual QE ID. `get-platforms` writes
  this file (also via `--id-file`) onto a volume shared with `get-certificates`.
- `--id` takes the ID as a literal value instead, for cases where there is no real per-node QE
  ID to share (e.g. `$(NODE_NAME)` in External mode, where the operator passes it directly on
  the command line). Since this value isn't guaranteed to be a real QE ID, the cache file is
  always written under the reserved all-zero ID (`00000000000000000000000000000000`) instead,
  while the secret is still looked up as `<id>-pck` using the literal value.

## Examples

### Complete Workflow Example

1. **Create platform data secret:**

```bash
sudo ./target/release/pck-cert-tool node get-platforms -p /usr/local/bin/get_platform_info -n default
```

This creates a secret with name matching the QE ID (e.g., `a1b2c3d4e5f6`) labeled with `type=platform-data`.

2. **Register with Intel PCS (in a separate terminal or as a service):**

```bash
./target/release/pck-cert-tool collateral generation --watch -a YOUR_INTEL_API_KEY -n default
```

This watches for platform-data secrets and automatically:
- Detects the new `a1b2c3d4e5f6` secret
- Sends platform manifest and PCE ID to Intel PCS
- Retrieves PCK certificates
- Retrieves SGX TCB Info using the FMSPC from the certificate response
- Creates binary cache file in SGX DCAP QPL format
- Creates `a1b2c3d4e5f6-pck` secret with base64-encoded cache file
- Labels it with `fmspc=<value>`

3. **Write certificates to filesystem:**

```bash
./target/release/pck-cert-tool node get-certificates -i /run/dcap/platform/id -o /var/lib/certs -n default
```

This reads the `a1b2c3d4e5f6-pck` secret and writes `/var/lib/certs/a1b2c3d4e5f6_0000` (binary cache file compatible with SGX DCAP QPL).

### node get-platforms example

Running:

```bash
sudo ./target/release/pck-cert-tool node get-platforms -p /usr/local/bin/get_platform_info -n default
```

If the platform info binary outputs a QE ID of `a1b2c3d4e5f6`, this will create/update a secret named `a1b2c3d4e5f6` with platform manifest data.

### collateral generation example

Running:

```bash
./target/release/pck-cert-tool collateral generation --watch -a 1234567890abcdef -n default
```

The registrar will:
- Watch for any secret with label `type=platform-data`
- When `a1b2c3d4e5f6` secret is created, automatically process it
- Extract platform-specific CPU SVN from the secret
- Retrieve platform-matched PCK certificates from Intel PCS `/pckcerts/config` endpoint
- Retrieve SGX TCB Info using the FMSPC value
- Create binary cache file in SGX DCAP QPL format with platform's CPU SVN in TCB component
- Create `a1b2c3d4e5f6-pck` secret with base64-encoded cache file
- Continue watching for more platform-data secrets

### node get-certificates example

Running:

```bash
./target/release/pck-cert-tool node get-certificates -i /run/dcap/platform/id -o /var/lib/certs -n default
```

If the ID (a QE ID) is `a1b2c3d4e5f6`:
- Looks for secret named `a1b2c3d4e5f6-pck`
- Writes binary cache file to `/var/lib/certs/a1b2c3d4e5f6_0000`
- Watches for updates and rewrites the file when the secret changes

## Retrieving the Secret

View the secret (assuming QE ID is `a1b2c3d4e5f6`):

```bash
kubectl get secret a1b2c3d4e5f6 -n default -o yaml
```

List all platform data secrets:

```bash
kubectl get secrets -l type=platform-data -n default
```

Decode specific fields:

```bash
kubectl get secret a1b2c3d4e5f6 -n default -o jsonpath='{.data.qe_id}' | base64 -d
kubectl get secret a1b2c3d4e5f6 -n default -o jsonpath='{.data.platform_manifest}' | base64 -d
```

## Offline flow

### Prerequisites

A `pck-cert-tool` binary on a system with Intel PCS access, and a node without Intel PCS access
(e.g., an offline cluster). Use the static binary [from a release](#installation), or
[build it from source](#installation).

### Steps

1. On the offline cluster **without access to PCS**, export the platform-data secrets to a file
   (`platform-data.yaml`):
    ```bash
    kubectl get secret -n intel-dcap-operator-system -l type=platform-data -o yaml > platform-data.yaml
    ```

2. Copy `platform-data.yaml` to a system with Intel PCS access and run `collateral generation` in file mode
   to generate the PCK certificate secrets YAML file (`pck-secrets.yaml`):
    ```bash
    ./pck-cert-tool collateral generation -i platform-data.yaml -o pck-secrets.yaml \
    -n intel-dcap-operator-system -a <PCS_API_KEY>
    ```

3. Copy the generated `pck-secrets.yaml` back to the offline node and apply it:
    ```bash
    cat pck-secrets.yaml | kubectl apply -f -
    ```
