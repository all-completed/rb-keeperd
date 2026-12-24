# rb-keeperd

`rbkeeperd` is the headless Keeper for
[remote-browser-service](https://rb.all-completed.com/).

It runs as a host service on a machine with no person in front of it (a home server,
a NAS, a small VM). After every boot it asks a desktop Keeper for approval to unlock.
Once approved it holds the vault in RAM and silently answers the auto-fills a person
already marked **auto**, and card checkouts on sites a person approved a saved card for.
That way an agent can log into a session, or pay, while every desktop Keeper is closed.

The protocol is **rbkeeper-unlock-v1**, shared with the desktop Keeper
([all-completed/remote-browser-keeper](https://github.com/all-completed/remote-browser-keeper),
`docs/rbkeeper-unlock-v1.md`), with the hybrid post-quantum unlock of **rbkeeper-unlock-v2**
(`docs/rbkeeper-unlock-v2.md` in remote-browser-service; below, "What unlock v2 protects").
The vectors under `tests/vectors/` are synthetic and public.
Security rests on keys and on a person approving each unlock, not on the code being secret.
Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

Deploy: [DEPLOY.md](DEPLOY.md). Every step there is an owner action run as root on the host.
It runs on Linux (x86_64, arm64) and macOS (Apple Silicon, Intel; weaker guarantees, see
"Limits"). Signed release archives for all four are on
[Releases](https://github.com/all-completed/rb-keeperd/releases); verify them as in
DEPLOY.md, "Install from a release":

```sh
cosign verify-blob SHA256SUMS --signature SHA256SUMS.sig --certificate SHA256SUMS.pem \
  --certificate-identity-regexp '^https://github\.com/all-completed/rb-keeperd/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
grep " rbkeeperd-linux-x86_64.tar.gz\$" SHA256SUMS | sha256sum -c -
gh attestation verify rbkeeperd-linux-x86_64.tar.gz -R all-completed/rb-keeperd
```

## Commands

```
rbkeeperd enroll [--identity PATH]   create the Ed25519 identity once (0600, root); print public key + rbk1- fingerprint
rbkeeperd pubkey [--identity PATH]   reprint them
rbkeeperd run --server URL           unlock through a desktop Keeper, then serve auto-fills
```

The identity defaults to `/var/lib/rbkeeperd/identity.key` (macOS:
`/Library/Application Support/rbkeeperd/identity.key`). The commands never print
the private key, and no secret is ever read from argv or the environment.
`RBKEEPERD_LOG=debug|info|warn` sets the log level.

Exit codes:

- `0`: SIGTERM or interrupt, after wiping the keys.
- `78`: the server refused the identity (WebSocket close 1008 other than a stale timestamp,
  a replayed nonce or a refused v2 request), or the host or config is
  wrong (plain swap, a bad identity file, a failed `mlockall`). The unit doesn't restart it.
- `2`: a usage error.

## What `run` does

1. **Hardening, before any secret exists** (logged as `hardening: …`):
   - `RLIMIT_CORE=0`, `PR_SET_DUMPABLE 0` and `mlockall(MCL_CURRENT|MCL_FUTURE)`;
   - it refuses to start if an active swap device is not dm-crypt.
   - macOS: `RLIMIT_CORE=0`, `ptrace(PT_DENY_ATTACH)`, `mlock` on the secret buffers this
     crate owns, and it refuses to start (exit 78) unless `vm.swapusage` says `(encrypted)`.
     The boot id is `kern.bootsessionuuid`, lowercased (Linux: `/proc/sys/kernel/random/boot_id`).
2. **Unlock (spec §4–§6):**
   - It creates two separate ephemeral keys in RAM: X-Wing (ML-KEM-768 + X25519) for v2 and
     X25519 for v1. They are never written anywhere.
   - It signs `unlock_request_v2` (JCS over type, suite, headless_id, boot_id, eph_pub, ts,
     nonce). Its `v1` member offers the X25519 key, with its own signature, to Keepers that
     only know v1. It logs the public comparison code `XXXX-XXXX` of both keys, then waits
     for `unlock_pending {request_id}`.
   - Every nonce ends in the marker `RBKPQ-v2`, in v1 requests too. It is signed, so a v2
     Keeper that receives only a v1 request knows v2 was stripped, and refuses it.
   - It accepts only an `unlock_response` whose `request_id` matches, then HPKE-opens it
     (HKDF-SHA256 / ChaCha20-Poly1305, aad `request_id`): with `"v":2` by the X-Wing key and
     info `rbkeeper-unlock-v2|hid|boot_id`, without `v` by the X25519 key and info
     `rbkeeper-unlock-v1|hid|boot_id`. A version the request did not offer is refused. After
     the first answer both keys are zeroized.
   - A service from before v2 closes the request with 1008 `malformed unlock_request`. The
     daemon then logs a warning and at once sends a plain v1 `unlock_request`. The next
     round starts with v2 again.
   - It waits up to the server's 300 s. On timeout or cancel it retries with a fresh
     nonce and ts. Deny means about 60 min of backoff; 1013 means waiting the hour.
     1008 `stale timestamp` (clock off by more than 120 s) logs `clock is off — check NTP`
     and asks again after 30 s, 60 s, … capped at 5 min; 1008 `replayed nonce` asks again
     at once, and backs off when it repeats. The v1 fallback above does not restart these
     waits. Both use a fresh nonce and ts and keep the same ephemeral keys. Any other 1008
     means stop with exit 78.
3. **Keeper connection:**
   - It connects to `/api/keeper/ws` with the device token from the unlock payload and
     sends `device_info {platform: "headless"}`.
   - It pulls the vault (`aesgcm-sha256-v2` or `aesgcm-pbkdf2-v2`), decrypts it and checks
     `secret_id`. It refreshes the vault on `vault_updated` and every 10 min.
4. **Serving (spec §9)** follows the desktop's silent-fill rule exactly:
   - It answers a `fill_request` only when every requested field has a vault entry
     (`session|host|selector`, with `host` = hostname lowercased, one `www.` stripped)
     marked auto, and no requested field is a one-time `code`.
   - **Cards** follow the desktop's unattended card fill (`src/cards.js`) exactly. A
     request whose every field is a `card-*` kind is answered from the vault's `cards`
     when all of these hold:
     - auto-fill is on (`cardsMeta.autofill` is not `false`);
     - a live card (not a tombstone) is approved for the request host in its `domains`
       (`*`, `*.example.com` or `example.com`, which also covers subdomains). The
       default card (`cardsMeta.default`) is tried first, then the others in order;
     - that card has a value for every requested field. Holder, number, expiry and
       CVV must not be empty, only the billing address may be. A card without a CVV
       can't answer a request that asks for one, because nobody is there to type it.
       Expiry and billing follow the field's `format` as on the desktop (`MM/YY` by
       default; `ZIP,COUNTRY`-style billing tokens). One difference: an expiry whose
       month or year is missing on the card is not answered, where the desktop would
       fill `00` or leave the year out.

     If the first approved card can't answer, no other card is tried. If no card is
     approved for the host, nothing is guessed: the field rule above still applies,
     and otherwise the request stays open for a person. A changed default or a newly
     approved site takes effect on the next vault pull (`vault_updated` or the 10-min
     poll), with no restart.
   - Anything else gets no answer, so the request stays open for a person.
   - It never cancels or denies, and it never writes to the vault, so it can't clobber
     cards or settings another Keeper changed.
5. **Locking:**
   - A revoked token (401 or 1008), a vault key mismatch, or a re-keyed vault wipes the
     token, password and vault, and it asks for a new unlock.
   - SIGTERM wipes everything and exits.

## What unlock v2 protects

The answer to an unlock carries the vault password and a device token, and passes through the
server. With v1 it is sealed to an X25519 key alone, so whoever records it can open it once
X25519 is broken, for example by a future quantum computer. With v2 it stays closed as long as
either ML-KEM-768 or X25519 holds. The log says which one was used: `unlock: approved with V2`.

v2 does **not** protect:

- **answers already sent with v1.** Once the server, this daemon and every desktop Keeper run
  v2, change the vault password and approve each daemon once more;
- **an unlock approved on a Keeper that only knows v1**, or through a server that does. Both
  still work, with v1. While such a Keeper is connected, a dishonest server can show the
  request to that one only;
- **the TLS connections**, which carry the device token and the encrypted vault. They have
  their own protection, see "Post-quantum key exchange" below;
- the Ed25519 signatures. They only have to hold at the moment they are checked.

## Reading of the spec

§9 is titled `secret_request`, but its rules (all fields auto, no code fields, host
normalisation) are about fill fields. The daemon reads it as **`fill_request` only**.
A `secret_request`, like a one-time code, always needs a person, so the headless
Keeper never answers one.

## Post-quantum key exchange

Every TLS connection the daemon makes (HTTPS and WebSocket, both set up in `src/tls.rs`)
offers **X25519MLKEM768** first. It is a hybrid: to read a recorded connection later,
someone has to break both X25519 and ML-KEM-768.

- **Protected**, when the server supports it: everything sent inside those connections, against
  someone who records the traffic today and gets a quantum computer later. That is the
  unlock messages, the device token, the encrypted vault and the filled values.
- **Not protected:**
  - A connection to a server without X25519MLKEM768. It still works, with a classical key
    exchange (X25519, P-256 or P-384), and the daemon does not warn about it.
  - The server itself, or a proxy that ends TLS in front of it, and the connections behind
    it. TLS covers only the hop from the daemon.
  - The unlock answer's own encryption inside TLS. With v2 it is post-quantum too, with v1
    it is not: see "What unlock v2 protects" above.
  - Authentication. Server certificates and the daemon's Ed25519 identity are classical. A
    quantum computer could forge them from then on, but not to read older recordings.
  - Traffic sent by releases before 0.3.1, which was classical.

## Limits (read before trusting it)

- **Card data is held in RAM on the headless host.** Once unlocked, the daemon holds
  every live saved card (number, expiry, CVV, holder name and billing address) for as
  long as it is unlocked, not just the login fields. Anyone who can read the daemon's
  memory (below) gets them. If that host should never pay unattended, turn card
  auto-fill off on a desktop Keeper, or approve the cards for no site. The values are `SecretString`s with a
  `[REDACTED]` `Debug`; they are wiped on lock, reload and exit, and never logged.

- **Root on the host can read the daemon's memory**, for example with a kernel module or
  by replacing the binary before a reboot. `ptrace_scope=3` and the non-dumpable flag
  stop only non-root processes and debuggers. See DEPLOY.md §0.
- **Only buffers this crate owns are zeroized:**
  - Covered: secrets live in `secrecy::SecretString` / `zeroize::Zeroizing`, and nothing
    secret derives a printing `Debug` or `Display`.
  - Not covered: copies inside `tungstenite`, `reqwest`/`hyper`, `rustls` and `serde_json`
    (frame and body buffers). Those pages are still `mlock`ed, never swapped, never in a
    core file.
- **Dependency logs are capped at `warn`** at every level. At TRACE `tungstenite` logs
  the whole HTTP upgrade request, and that includes the `Authorization: Bearer` header.
  `tests/integration.rs` captures the logs of a full unlock+fill run and asserts that no
  secret appears in them.
- **The ephemeral keys are types of `x25519-dalek` and `x-wing`**, which wipe them only with
  their `zeroize` feature. Both are direct dependencies only to keep that feature on, and a
  compile-time check in `unlock.rs` fails the build if it is lost. Copies that these crates
  or `hpke` leave on the stack while generating a key or opening an answer are not covered.

### macOS: weaker guarantees

On a Mac the daemon does what macOS allows, which is less than Linux:

- **No `mlockall`.** macOS has none. Only the buffers this crate owns are `mlock`ed: the
  unlock plaintext, the device token, the vault password, the vault master key, the
  decrypted vault and its values (fields and cards). Copies inside dependencies (`tungstenite`,
  `reqwest`/`hyper`, `rustls`, `serde_json`) and the identity key **can be paged out**.
  They can land only in encrypted swap, since the daemon refuses to run otherwise. A
  failed `mlock` is logged once and is not fatal.
- **`PT_DENY_ATTACH` doesn't stop root.** It stops a debugger attaching to the process, and
  there is no `ptrace_scope` equivalent. Root (or anything that can disable SIP or load a
  kernel extension) can still read the daemon's memory.
- **The binary is not notarized.** It is only ad-hoc signed (`codesign -s -`), which arm64
  needs to run it. Its origin is proven by the cosign signature and the GitHub attestation,
  not by Apple. A browser-downloaded tarball needs `xattr -d com.apple.quarantine rbkeeperd`
  (DEPLOY.md, "macOS").
- **No sandbox and no restart policy.** The launchd plist has nothing like the systemd
  unit's `ProtectSystem` / `CapabilityBoundingSet`, and no `RestartPreventExitStatus`, so
  it runs the daemon once per boot and does not restart it.

## Release integrity

Releases are built by `.github/workflows/release.yml` on a `v*` tag, on GitHub's own runners,
one per target (no cross toolchain, no container image):

- `cargo auditable build --release --locked` with the toolchain pinned in
  `rust-toolchain.toml`, so each binary embeds its dependency list (`cargo audit bin`
  reads it);
- every action pinned by commit SHA; Dependabot (`.github/dependabot.yml`) bumps them
  and the cargo dependencies;
- `SHA256SUMS` signed keyless with cosign (`SHA256SUMS.sig` + `SHA256SUMS.pem`, and the
  same signature as a Sigstore bundle, `SHA256SUMS.sigstore.json`), a
  `actions/attest-build-provenance` attestation for every archive, and the release
  published with the workflow's own `GITHUB_TOKEN`.

CI (`.github/workflows/ci.yml`) runs on every PR and on main, on Linux x86_64/arm64 and
macOS arm64/Intel: `cargo test`, clippy `-D warnings`, a smoke test of the binary
(`ci/smoke.sh`), on Linux also of the static musl build the release ships, and `cargo deny check` (`deny.toml`: advisories, licenses, sources).

## Layout and tests

```
src/identity.rs   Ed25519 identity: file checks (0600, owner, size), headless_id, rbk1- fingerprint
src/unlock.rs     request signing (JCS, v1 and v2), comparison codes, HPKE open of the payload
src/vault.rs      vault pull + decrypt (both formats), secret_id check
src/serve.rs      the silent-fill decision
src/tls.rs        the TLS setup of both connections: key exchange groups, roots
src/daemon.rs     the unlock / connect / serve / lock state machine
src/hardening.rs  rlimit, dumpable/PT_DENY_ATTACH, mlockall/mlock, swap check (Linux and macOS)
src/host.rs       boot id and host name (/proc on Linux, sysctl on macOS)
src/logging.rs    stderr logger with the dependency cap
tests/            the spec's shared vectors + an end-to-end run against a fake server
packaging/        systemd unit and sysctl file; macos/ launchd plist (installed by DEPLOY.md)
ci/smoke.sh       --help / enroll / pubkey / run-hardening smoke test of a built binary
.github/          CI, release workflow, Dependabot
```

```sh
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo deny --locked check
```

## License

MIT, see [LICENSE](LICENSE).
