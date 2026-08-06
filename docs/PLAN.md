# `arca` — implementation plan

Single-file, whole-body-encrypted CLI vault. Spine: the "Minimal Correct Core" proposal. Grafted in: the two-layer sealing structure and honest capability reporting from Turnkey, the BIND digest / capability matrix / audit reservations from redoubt. Every critical and major finding from all three critiques is resolved below or explicitly accepted with a reason.

---

## 1. What changed from the original sketch, and why

| # | Sketch said | Now | Reason |
|---|---|---|---|
| 1 | Argon2id m=64 MiB, t=3, **p=4** | **m=256 MiB, t=3, p=1** (quantized tiers 128/256/512/1024) | `argon2` 0.5.3 — the only stable release — has no `parallel` feature. Lanes run sequentially. Measured: p=4 is *slower* for the defender (208–273 ms) than p=1 (187–218 ms) at the same m/t, while giving a 4-core attacker ~4× per guess. Spend the budget on memory, which is what GPUs are bad at. |
| 2 | Fixed **136-byte** header, 48-byte `wrapped_dek` | 64-byte preamble + **typed length-prefixed stanza list** | An SE ECIES wrap of a 32-byte DEK is ~113 bytes; TPM/DPAPI blobs are larger and variable. A fixed header burns a `format_version` bump on the first planned feature. age/KDBX4/SOPS all chose extensible wrapping sections. |
| 3 | "The **entire header** is the AAD" | Two disjoint spans, specified as byte ranges | Circular: `wrapped_dek` is inside the header and is simultaneously the output of the operation that consumes the header as AAD. Three researchers caught this independently. |
| 4 | Header-as-AAD prevents param downgrade | Also **pre-KDF clamping before any allocation** | AAD is verified *after* Argon2 has already run on the attacker's `m`. A tampered `m=16 GiB` OOMs the process before any tag is checked. age solved this with `set_max_work_factor`. |
| 5 | (nothing) | **BIND digest sealed inside every wrapped plaintext** | `SecKeyCreateEncryptedData`, `TPM2_Unseal` and `CryptProtectData` accept **no AAD**. The downgrade defense would silently not apply to the very stanzas we most want bound. |
| 6 | Envelope so `passwd` rewraps 48 B | `passwd` **and** `rekey`, two commands | The 48-byte rationale is a *performance* benefit sold as a *security* one. The DEK is unchanged, so a passphrase change revokes nothing. gopass documents this failure class explicitly. |
| 7 | (nothing) | **Key commitment per stanza**, checked before AEAD open | Poly1305 is not committing; multiple wraps of one DEK + a password-derived key is the exact Len/Grubbs/Ristenpart partitioning-oracle setting. Also converts a generic AEAD failure into `WrongPassphrase`. |
| 8 | (nothing) | **Padmé padding, no compression, ever** | Unpadded ciphertext length still leaks entry count — the thing the design exists to hide. Compress-then-encrypt is a length side channel under chosen-entry injection (Fábrega et al., USENIX Sec '24). |
| 9 | `rpassword`, `secrecy`, `subtle`, `arboard` in the crate list | All four **dropped** | `rpassword` returns a `String` grown by realloc — that residue trail is what CVE-2023-32784 harvested from `pagefile.sys`. `secrecy`'s `SecretString = SecretBox<str>` forces a `shrink_to_fit` realloc of the master passphrase. Nothing on the core path compares a secret. Clipboard cannot be made correct (X11 broadcast, Universal Clipboard → the user's phone, history managers outliving any timer). |
| 10 | temp → fsync → hardlink backup → rename | `F_FULLFSYNC` on macOS, **decrypt-and-verify before promote**, **copy** backups ×10, pull-before-push, loud non-fallback on FUSE rename failure | macOS `fsync` does not flush the drive cache (Apple's own SQLite gets this wrong). Hardlinks fail on exFAT/network/cloud mounts — exactly where users put vaults. A single backup slot is destroyed by the second save after a silent corruption. |
| 11 | `serde` implied | **minicbor with explicit `#[n(k)]` indices** | Measured: postcard and bincode *hard-error* on old-data/new-struct and *silently drop* trailing bytes in reverse — an older binary loses a newer field on the next save. bincode is permanently unmaintained (RUSTSEC-2025-0141). |
| 12 | (nothing) | **Multi-device declared out of scope; the data model ships anyway** | Whole-body encryption makes concurrent edits a binary conflict. That is why every pass-like tool chose per-entry files despite leaking filenames. UUIDs/HLC/tombstones cost 40 bytes/entry now and are impossible to retrofit. |
| 13 | Secure Enclave, agent broker "planned" | Both deferred, **format reserves them** | SE from a `cargo install` binary is `-34018 errSecMissingEntitlement` — it needs a provisioning profile → an app bundle → Apple Developer Program → notarization. Worse, unsigned `SecItemUpdate` can *succeed with the ACL silently not applied* (fail-open). A CLI with no browser component cannot honestly claim "the agent never sees plaintext." |

---

## 2. Locked decisions

### 2.1 Primitives

| Slot | Choice | Crate (pinned) |
|---|---|---|
| KDF | Argon2id, **m ∈ {131072, 262144, 524288, 1048576} KiB, default 262144 (256 MiB), t=3, p=1** | `argon2 0.5.3`, `default-features=false, features=["alloc","zeroize"]` |
| AEAD | XChaCha20-Poly1305 (192-bit nonce ⇒ random nonces unconditionally safe) | `chacha20poly1305 0.10.1` — **not 0.11**, where `zeroize` became opt-in and non-default |
| KDF-output separation | HKDF-Expand-SHA256 | `hkdf 0.12`, `sha2 0.10`, `hmac 0.12` |
| Body codec | CBOR, explicit field indices | `minicbor 2.3` + `minicbor-derive` |
| Digests | SHA-256 (BIND, commitment), BLAKE3 (file digests) | `sha2`, `blake3` |
| Wipe | `zeroize 1.9`, `memsec 0.7` (guard pages + mlock + canary for 32-byte keys) | |
| CLI | `clap 4`, `default-features=false` (std, derive, help, usage, error-context) | |
| RNG / syscalls | `getrandom`, `libc` | |

Eleven direct dependencies. `Cargo.lock` committed. CI runs `cargo audit`, `cargo deny`, and a `cargo tree -e features` assertion that `zeroize` is active on the AEAD and that no second AEAD generation is linked.

**Parameter policy constants** (compiled in, single source of truth):

```
REJECT_BELOW_M   =  65536 KiB   (64 MiB)   — vault refused outright below this
HEAL_TARGET_M    = 262144 KiB  (256 MiB)   — transparent upgrade on unlock
ABSOLUTE_MAX_M   = 1048576 KiB   (1 GiB)   — no flag can exceed this
T ∈ [1,16]  P ∈ [1,8]  M ≥ 8·P  M ≤ 60% of cgroup/system available RAM
```

`arca init` binary-searches m to a ~500 ms target, then **quantizes to the nearest tier**. Rationale: a binary-searched `m_cost` is a ~20-bit plaintext hardware fingerprint sitting in a file whose product claim is metadata hiding, and it makes cross-machine portability unpredictable. Tiers carry ~2 bits.

There is **no `--param-override`**. If `m` exceeds 60% of available RAM the error is `HeaderMayBeTampered` and the only escape is `--allow-kdf-swap`, which permits swapping but still cannot exceed `ABSOLUTE_MAX_M`. *(Fixes: Turnkey-14 — the old flag converted a clean rejection into the exact OOM the clamp existed to prevent, reachable via an error message the attacker chose to trigger.)*

### 2.2 Key hierarchy

```
  passphrase (Zeroizing, pre-sized 512B, never reallocs)
        │
        ├─ Argon2id(m,t,p,salt[16]) ──► MK  [32B, memsec-locked]
        │                                │
        │        HKDF-Expand(MK,"arca/v1/commit") ──► commit_key ──► HMAC ─► commitment ✔ (constant time, BEFORE any AEAD)
        │        HKDF-Expand(MK,"arca/v1/wrap")   ──► wrap_key
        │                                │
        │   XChaCha20Poly1305.open(wrap_key, nonce_kek, aad=AAD_stanza(i))
        │                                │
        └────────────────────────────────▼
                             DEK[32] ‖ BIND[32]        BIND ✔ recomputed from parsed header
                               │
     ┌─────────────────────────┼─────────────────────────────┐
     │                         │                             │
 HKDF(DEK,"body")        HKDF(DEK,"stanzaset")     HKDF(DEK,"entry"‖uuid)
     │                         │                             │
 body_key                 stanzaset_key                  entry_key[uuid]
     │                         │                             │
 opens padded body       verifies stanza_set_mac      opens Entry.sealed
                          (stored INSIDE body)         (nonce fresh per write)
```

Rules, all enforced by types:

* `MK`, `wrap_key`, `commit_key` are zeroized the moment the DEK is unwrapped.
* `Dek`, `Kek`, `EntryKey` are `memsec`-backed newtypes with no `Clone`, no `Debug` (redacting impl only), and **no `Serialize`/`Encode` impl anywhere**.
* `NonceKek` / `NonceBody` / `EntryNonce` have exactly one constructor, `::generate()`. Parsed bytes deserialize into a distinct `ParsedNonce` type usable only on the *open* path. *(Fixes: arca-2, redoubt-2, Turnkey-15 — the nonce-reuse family. `rekey` reusing (salt, nonce_kek) under an unchanged passphrase leaks `DEK_old ⊕ DEK_new` and the Poly1305 one-time key, yielding arbitrary stanza forgery.)*
* Every write of a stanza's ciphertext — save, `passwd`, `rekey`, KDF self-heal — **regenerates salt (16B) and nonce_kek (24B)**. Format-level MUST.
* `Entry.sealed` is `nonce[24] ‖ AEAD(entry_key, nonce, aad = "arca/v1/entry" ‖ uuid ‖ rev)`. In v1 `entry_key` is deterministic from the DEK and `release_wraps` is empty; when a hardware gate ships, `entry_key` becomes random and is stored in `release_wraps`, one wrap per enrolled gate. **This is the piece that cannot be retrofitted** — sealing each entry separately from day one means adding a per-release hardware ceremony later is a body-schema migration, not a re-encrypt-everything format break. *(Grafted from Turnkey's two-layer hierarchy; its immediate v1 benefit is a fresh per-write nonce per entry, which Turnkey's own spec omitted.)*

### 2.3 File layout

```
┌───────────────────────────────────────────── PREAMBLE, 64 bytes, plaintext ──┐
│ off  len  field             value / note                                     │
│   0    8  magic             b"ARCAVLT\0"                                     │
│   8    2  format_version    u16le = 1                                        │
│  10    2  min_reader_ver    u16le = 1   reader refuses if > its CURRENT       │
│  12    4  header_len        u32le  = 64 + Σ(8 + stanza_len)                   │
│  16    2  aead_id           u16le = 1   any other value → hard reject         │
│  18    2  kdf_suite_id      u16le = 1   any other value → hard reject         │
│  20    4  dek_epoch         u32le  +1 on every rekey                          │
│  24    4  stanza_count      u32le  ≤ 8                                        │
│  28   24  nonce_body        FRESH ON EVERY SAVE                               │
│  52    4  chunk_size        u32le = 0 (single-shot; reserved for streaming)   │
│  56    8  reserved          MUST be zero; non-zero → reject                   │
└──────────────────────────────────────────────────────────────────────────────┘
   NO vault_uuid, NO generation, NO user-derived data in plaintext.

┌────────────────────── STANZA i, repeated stanza_count times ─────────────────┐
│   0    2  stanza_type       u16le                                            │
│   2    2  stanza_flags      u16le  MUST be zero                              │
│   4    4  stanza_len        u32le  ≤ 4096                                    │
│ ─ payload ────────────────────────────────────────────────────────────────── │
│   0   16  stanza_id         random [16], stable for the stanza's life        │
│  16   ..  params            type-specific                                    │
│ ══ param_prefix ends here ═════════════════════════════════════════════════  │
│  ..   32  commitment        HMAC-SHA256(commit_key,"arca/v1/commit"‖stanza_id)│
│  ..   ..  wrapped           AEAD/ECIES/seal of  DEK[32] ‖ BIND[32]           │
└──────────────────────────────────────────────────────────────────────────────┘

  type 0x0001  argon2id-xchacha20poly1305   (v1, mandatory, index 0, never removable)
     payload  0..16   stanza_id
             16..20   m_cost KiB u32le
             20..24   t_cost     u32le
             24..28   p_cost     u32le
             28..44   salt[16]
             44..68   nonce_kek[24]        ← param_prefix = payload[0..68]
             68..100  commitment[32]
            100..180  wrapped[80]  (32 DEK + 32 BIND + 16 tag)
     stanza_len = 180 ; on-disk = 188 ; v1 header_len = 252

  reserved: 0x0002 recovery-code, 0x0003 macos-secure-enclave,
            0x0004 fido2-hmac-secret, 0x0005 tpm2, 0x0006 windows-cng
  Readers MUST skip unknown stanza_type via stanza_len and MUST succeed if any
  known stanza unwraps. An unknown type is never fatal.

┌──────────────────────────── BODY ────────────────────────────────────────────┐
│ XChaCha20Poly1305(body_key, nonce_body, aad = AAD_body) over padded_plaintext │
│ padded_plaintext = u64le(cbor_len) ‖ cbor ‖ zero_fill                        │
│ padded len = max(16384, padme(8 + cbor_len))     no compression, ever        │
└──────────────────────────────────────────────────────────────────────────────┘
```

**The two AAD spans, normative:**

```
AAD_stanza(i) = magic[0..8] ‖ format_version ‖ min_reader_ver ‖ aead_id
                ‖ kdf_suite_id ‖ dek_epoch
                ‖ stanza_type_i ‖ stanza_flags_i ‖ stanza_len_i
                ‖ param_prefix_i

  EXCLUDES header_len, stanza_count, nonce_body, and every other stanza.

AAD_body      = preamble[0..64]

BIND(i)       = SHA-256("arca/v1/bind" ‖ AAD_stanza(i))
```

One definition serves both worlds: AEAD-capable stanzas get header binding via AAD; ECIES/TPM/DPAPI stanzas, which accept no AAD, get the identical bytes via the sealed `BIND` in their wrapped plaintext. Verified with a hand-written constant-time compare after unwrap by *any* path.

Excluding `header_len` and `stanza_count` from `AAD_stanza` is load-bearing. *(Fixes: redoubt-1, Turnkey-6, arca-9 — with them included, enrolling a second gate invalidates the AEAD of every pre-existing stanza, so adding a backup YubiKey silently kills your first one, and a `format_version` bump would require rewrapping keystore stanzas belonging to machines the upgrading machine cannot reach.)*

`AAD_body` covering only the preamble is also load-bearing. *(Fixes: redoubt-10 — with all stanzas in `AAD_body`, one flipped bit in an unused SE stanza makes the body permanently unopenable even for a user holding the printed recovery code.)* Cross-stanza integrity instead lives in `stanza_set_mac = HMAC(stanzaset_key, canonical(all stanzas))`, stored **inside** the encrypted body. Mismatch is `StanzaSetChanged` — a loud, actionable warning, not a fatal error, so the data is still readable.

**Framing clamps, applied in `parse()` before any allocation** *(fixes arca-3)*: `stanza_count ≤ 8`; `stanza_len ≤ 4096`; `header_len ≤ 65536`; `header_len ≤ file_len − 16`; `header_len == 64 + Σ(8 + stanza_len)` exactly, no slack; checked arithmetic on every offset; at most **2** KDF-bearing stanzas attempted per unlock (otherwise nine appended argon2 stanzas turn every command into 4.5 s of Argon2 and the user just thinks "arca got slow").

### 2.4 Body schema

```rust
#[derive(minicbor::Encode, minicbor::Decode, Zeroize, ZeroizeOnDrop)]
struct Body {
    #[n(0)]  schema_version: u32,          // = 1
    #[n(1)]  vault_uuid:     [u8; 16],     // inside the ciphertext, not the header
    #[n(2)]  generation:     u64,          // monotonic; inside the ciphertext
    #[n(3)]  device_id:      [u8; 16],
    #[n(4)]  entries:        Vec<Entry>,
    #[n(5)]  tombstones:     Vec<Tombstone>,
    #[n(6)]  policy:         Policy,       // EMPTY MAP in v1 — reserved, see §5
    #[n(7)]  audit_root:     [u8; 32],     // random at init; reserved for the audit log
    #[n(8)]  stanza_set_mac: [u8; 32],
    #[n(9)]  prev_file_hash: [u8; 32],     // BLAKE3 of the previous generation's file
}

#[derive(minicbor::Encode, minicbor::Decode, Zeroize, ZeroizeOnDrop)]
struct Entry {
    #[n(0)]  uuid: [u8;16],   #[n(1)] rev: u64,      #[n(2)] hlc: (u64, u32),
    #[n(3)]  device_id: [u8;16],
    #[n(4)]  label: String,   #[n(5)] username: Option<String>,
    #[n(6)]  url: Option<String>, #[n(7)] tags: Vec<String>,
    #[n(8)]  created_at: i64, #[n(9)] modified_at: i64,
    #[n(10)] sealed: Vec<u8>,               // nonce[24] ‖ AEAD(entry_key, …)
    #[n(11)] release_wraps: Vec<ReleaseWrap>, // EMPTY in v1
    #[n(12)] actions: Vec<ActionSpec>,        // EMPTY in v1
}

struct Tombstone { #[n(0)] uuid: [u8;16], #[n(1)] deleted_at: i64,
                   #[n(2)] hlc: (u64,u32), #[n(3)] device_id: [u8;16] }
```

`generation` and `vault_uuid` moved *inside* the ciphertext *(fixes arca-5, redoubt-11)*. A plaintext monotonic save counter is behaviour-derived metadata — two stolen snapshots one month apart at generation 812 and 1104 reveal 292 mutations — and its only consumer, the stale-write check, uses a BLAKE3 ciphertext digest, which is strictly stronger. The README sentence "the header contains no data derived from yours" is now true. `dek_epoch` remains plaintext; it leaks the number of rekeys, which is documented and accepted.

`Policy` is an empty CBOR map in v1 and exists solely so that a future broker's origin allowlist and auto-approve flags live **inside the AEAD**. This is CVE-2023-24055 encoded as a data-structure decision: KeePass's trigger config lived in a plaintext sidecar, and an attacker with write access to it exported the whole database in cleartext on the next unlock with no prompt. `~/.config/arca/config.toml` may contain colours, table width, editor, and default vault path — nothing that can cause a secret to leave the process.

### 2.5 On-disk layout and the durable write path

```
~/.local/share/arca/
  vault.arca              the vault
  vault.arca.lock         flock(LOCK_EX|LOCK_NB) target; kernel-released on death
  vault.d/
    anchor.json           {vault_uuid, max_generation_seen, file_digest}  ← tripwire
    bak.01 … bak.10       rotating copies, 0600
```

```
save(&Vault, LoadedState)                          LoadedState is unconstructible
  │                                                outside store.rs ⇒ save() cannot
  │                                                be called without a prior load()
  ├─ flock(vault.arca.lock, LOCK_EX|LOCK_NB)  else VaultBusy
  ├─ serialize into a buffer PRE-SIZED to the padded length (never reallocs)
  ├─ NonceBody::generate()          ← type-enforced freshness
  ├─ seal body, build header, fresh salt+nonce_kek for every rewritten stanza
  ├─ open(temp, O_CREAT|O_EXCL, 0600) in the SAME directory
  ├─ write ─► macOS: fcntl(F_FULLFSYNC)   Linux: sync_all()
  ├─ REOPEN temp, fully decrypt + parse it with the in-memory DEK   ── fail ⇒ abort
  ├─ re-stat target: generation + size + BLAKE3(ciphertext) vs LoadedState
  │      mismatch ⇒ StaleVault, abort, target untouched
  ├─ copy (NOT hardlink) target ─► vault.d/bak.NN, rotate 10
  ├─ rename(temp, target)
  │      EBUSY/EACCES/EPERM ⇒ CloudMountUnsupported, LOUD, never truncate-in-place
  ├─ fsync(parent dir)  ← best-effort; ENOTSUP/EINVAL logged, non-fatal (APFS)
  └─ update vault.d/anchor.json
```

---

## 3. Module layout

```
arca/
├── Cargo.toml                    11 direct deps, lockfile committed
├── docs/
│   ├── FORMAT.md                 normative byte tables + AAD/BIND table
│   └── THREAT-MODEL.md           the table in §6, verbatim
├── tools/
│   └── decrypt_vault.py          ~130 lines. argon2-cffi + a hand-rolled
│                                 HChaCha20 (pyca has no XChaCha20) + pyca
│                                 ChaCha20Poly1305. CI-run against goldens.
├── src/
│   ├── main.rs               ~60  harden() then clap dispatch. Zero logic.
│   ├── cli/
│   │   ├── init.rs add.rs get.rs ls.rs find.rs rm.rs gen.rs
│   │   ├── passwd.rs rekey.rs export.rs import.rs
│   │   └── verify.rs restore.rs info.rs            40–110 LOC each, no crypto
│   ├── vault/
│   │   ├── format.rs        ~320  Header/Stanza codec. parse/serialize.
│   │   │                          aad_stanza(i), aad_body(), bind(i).
│   │   │                          ALL clamps live here. NO crypto calls.
│   │   ├── crypto.rs        ~240  derive_mk, hkdf split, commit, wrap/unwrap,
│   │   │                          seal_body/open_body, seal_entry/open_entry.
│   │   │                          Byte slices in, Zeroizing out. NO file I/O.
│   │   ├── body.rs          ~200  minicbor model, padme(), pad/unpad,
│   │   │                          stanza_set_mac. NO crypto, NO I/O.
│   │   ├── store.rs         ~300  the pipeline above. LoadedState. Anchors.
│   │   └── migrate.rs       ~120  version gate, KDF self-heal, upgrade-on-unlock
│   ├── secret/
│   │   ├── types.rs         ~180  Passphrase, Mk, Dek, EntryKey, Secret.
│   │   │                          memsec-backed. Redacting Debug. No Serialize.
│   │   └── nonce.rs          ~60  NonceKek/NonceBody/EntryNonce: ::generate() only
│   └── os/
│       ├── hardening.rs      ~50  prctl(PR_SET_DUMPABLE,0), RLIMIT_CORE=0,
│       │                          MADV_DONTDUMP|MADV_WIPEONFORK (page-aligned)
│       ├── tty.rs            ~90  termios raw read from /dev/tty into a
│       │                          pre-sized 512B Zeroizing buf. Never grows.
│       ├── fs.rs            ~110  cfg-split full_fsync, fsync_dir,
│       │                          atomic_rename, copy_backup, flock
│       └── term.rs           ~80  is_terminal, alt-screen, recorder detection,
│                                  control-char sanitizer
├── tests/
│   ├── kat.rs                    RFC 9106 + XChaCha20-Poly1305 vectors
│   ├── format.rs                 bit-flip, structural corpus, clamps, splice
│   ├── durability.rs             SIGKILL harness, backup rotation, staleness
│   ├── memory.rs                 canary heap scan (with negative control)
│   ├── golden/v1/*.arca          committed, opened by every future build
│   └── ui.rs                     pty harness: TTY gating, ANSI sanitization
└── fuzz/fuzz_targets/
    ├── parse_header.rs
    └── open_body.rs
```

Boundary that matters: `format.rs + crypto.rs + body.rs` ≈ 760 lines with no I/O — the crypto core a reviewer reads in one sitting. `store.rs` is the other half of the risk and contains no primitives.

---

## 4. Milestones

Total ≈ **5–6 weeks, one developer**. The 5.5-day estimate in the source proposal was fiction; the tests *are* the security argument, and they are the first thing schedule pressure eats. *(Fixes arca-15, redoubt-12, Turnkey-16.)*

### M0 — Secret substrate and process hardening — 3 days

**Deliverable.** `secret/types.rs`, `secret/nonce.rs`, `os/hardening.rs`, `os/tty.rs`. `harden()` at the top of `main()` before a byte of input. A clap skeleton that structurally cannot define a value-taking `--password`.

**Tests.**
- Heap-residue canary: child reads a known 32-byte passphrase through the TTY reader, drops it, then scans `/proc/self/mem` for the canary and every 4-byte substring — zero hits. **Negative control**: the same test against a naive `String::push` implementation must find hits, proving the test detects the bug it exists for.
- Buffer stability: feed 500 chars; assert `as_ptr()` and `capacity()` unchanged and that input past 512 bytes is a clear error, never a grow.
- `PTRACE_ATTACH` from a same-uid sibling ⇒ EPERM. SIGABRT under a `core_pattern` pipe ⇒ no core file.
- mlock tested **as an unprivileged user** against the 8 MiB `RLIMIT_MEMLOCK` default (root/docker hides the failure — CAP_IPC_LOCK bypasses the rlimit): 32-byte lock succeeds; a 16 MiB lock degrades to a warning, never fatal.
- Walk the built clap `Command` tree: no argument named password/passphrase/secret/token accepts a value. Snapshot `--help` for every subcommand so a future PR adding one fails CI. Run under a poisoned env asserting no `*PASS*` variable is read.

### M1 — Format codec + crypto core + spec oracle — 8 days

Merged deliberately: M2's acceptance criteria in the source plan (golden vaults, a Python decryptor, "assert the open fails") were unexecutable before the crypto existed. *(Fixes redoubt-12.)*

**Deliverable.** `format.rs`, `crypto.rs`, `body.rs`, `docs/FORMAT.md` (written and reviewed **first** — the byte table is the contract), `tools/decrypt_vault.py`, committed goldens. No filesystem access anywhere in this milestone.

**Tests.**
- RFC 9106 Argon2id and draft-irtf-cfrg-xchacha known-answer vectors, byte-exact, with non-empty AAD. These are the actual assurance: the only formal audit touching this stack (NCC Group, Feb 2020) predates two full API rewrites and covers no code we ship. **Do not write "audited crypto" in the README.**
- Round-trip 0, 1, 500 entries.
- Bit-flip suite over every header byte (3 bit positions each) asserting the *specific* error variant. **Explicitly not called exhaustive** — it models random corruption, not an adversary. *(arca-12.)*
- **Structural corpus**: truncation at every offset; `header_len` mutated *consistently* with a shortened stanza list; `stanza_len` + `header_len` co-mutated to stay self-consistent; `stanza_count = 0`; duplicate `stanza_type 0x0001`; a stanza whose declared length overlaps the body; `stanza_count = 0xFFFF` with `stanza_len = 0xFFFFFFFF`.
- `cargo-fuzz` targets on `parse_header` and `open_body`, seeded from goldens, 10 M execs nightly, committed corpus. Assert `parse()` never panics and never allocates >8 KiB on any input under 1 MiB (counting global allocator).
- Clamp proof: `m_cost = 0x7FFFFFFF` rejected with **zero bytes allocated and zero Argon2 calls** — asserted with a counting allocator and a call counter, not a timer.
- Splice: vault A's body onto vault B's header ⇒ AEAD failure. Vault A's stanza into vault B's header at a different `stanza_id` ⇒ `BindMismatch` *after* a successful AEAD unwrap, proving BIND is load-bearing.
- **Enrollment-safety**: add a second stanza, then remove a *different* one; assert every remaining stanza still unwraps with its original key. This is the test that catches the `header_len`-in-AAD bug. *(redoubt-1, Turnkey-6.)*
- Nonce freshness as a *compile* property: a trybuild test asserting no path constructs `NonceKek`/`NonceBody`/`EntryNonce` from parsed bytes. Plus 100 `rekey` runs on an unchanged passphrase asserting all (salt, nonce_kek) pairs distinct and no two `wrapped` blobs sharing a 16-byte prefix. *(arca-2, redoubt-2.)*
- Entry nonce: edit an entry twice, assert the nonces differ and no (entry_key, nonce) pair ever repeats across generations. *(Turnkey-15.)*
- Padding: 1 entry and 40 entries both land on Padmé buckets ≥16 KiB; overhead never exceeds 12%.
- Schema evolution: a body carrying extra `#[n(13)]`/`#[n(14)]` fields decodes under v1; `schema_version = 2` opens read-only and `save()` refuses. Checked-in counter-test documenting the postcard/bincode failures.
- **`tools/decrypt_vault.py` must be written from `FORMAT.md` by someone who has not read the Rust.** CI runs it against every golden and diffs its JSON against `arca export --json`. A decryptor derived from the implementation tests nothing. *(Turnkey-16.)*
- A doc test extracts every offset from `FORMAT.md`'s table and asserts it matches `format.rs`, so the spec cannot drift from the code.

### M2 — Durable store — 5 days

**Deliverable.** `store.rs`, `os/fs.rs`, `LoadedState`, flock, anchors, 10-slot copy-based rotation, an `arca-crashtest` binary killable at controlled points.

**Tests.**
- 200 SIGKILLs at randomized offsets within the write; after each, the original vault opens, its generation is unchanged, and its entry set is byte-identical. Runs on ext4 **and** an APFS macOS runner.
- Fault injector flips one byte of the sealed buffer after fsync ⇒ rename never occurs, temp removed, `VerifyFailed`, original intact.
- Backup rotation: 15 saves ⇒ exactly 10 backups, all 0600, all independently openable, all *copies* (assert distinct inodes).
- Mocked `hardlink` → EPERM still completes via copy; mocked `rename` → EBUSY produces `CloudMountUnsupported` with the target's inode and mtime *unchanged*, proving no truncate-in-place path exists.
- Pull-before-push: mutate the file out of band, then save ⇒ `StaleVault`, out-of-band content survives.
- **Lock recovery**: SIGKILL a process holding the flock; the next save succeeds with no operator intervention. Then 20 concurrent `add` invocations ⇒ all 20 entries present. *(arca-13, redoubt-14 — an O_EXCL sentinel would have been permanently stranded by the very crash test above.)*
- Temp file is 0600 from `open()` (racing stat from a second thread proves no 0644 window); `O_EXCL` over an attacker-planted temp path fails rather than truncating.
- Parent-dir fsync returning ENOTSUP/EINVAL is logged and the save still succeeds.
- macOS: assert `F_FULLFSYNC` is the call issued. **Marked non-release-blocking** — linker interposition on a signed binary fights SIP; a source-level assertion plus a manual power-pull smoke test is the release gate.

### M3 — CLI, body model, output hygiene — 5 days

**Deliverable.** `init` (calibrate → quantize → write tier), `add`, `get`, `ls`, `find`, `rm`, `gen`, `info`. Zeroizing discipline end-to-end.

**Tests.**
- **Body memory hygiene** *(fixes arca-7)*: the encode buffer is pre-sized to the padded length before a byte is written, so it never reallocs; the decode plaintext buffer is allocated once at the exact padded size and is `Zeroizing`; `Entry` and `Body` derive `ZeroizeOnDrop`; `Secret` is `Zeroizing<Vec<u8>>`, never `String`. Canary heap scan after `arca ls` on a 60 KB vault finds zero credential fragments. Spending the entire memory budget on 512 bytes of passphrase and none on the 60 KB that actually matter was the original plan's worst inconsistency.
- Non-interactive unlock: `--passphrase-fd N` reads from an inherited fd into the same pre-sized buffer — never argv, never env, invisible in `ps`. `--passphrase-file` requires mode 0600 and caller ownership. *(Fixes arca-4: the "scripting path" `get` was designed for could not run under cron, systemd, Docker `RUN`, or `ssh host 'arca get x'`, because `/dev/tty` returns ENXIO. Users would have routed around it by storing the passphrase in the env var we refused to read. CWE-214 covers argv, not an inherited fd.)*
- stdout gating: piped ⇒ secret + newline. On a TTY ⇒ nothing without `--show`; with `--show`, alt-screen enter/exit bracketing, secret absent from captured primary-buffer scrollback, SIGINT still restores.
- **Recorder detection** *(fixes arca-6)*: if `SCRIPT` is set, or fd 1 resolves to a pipe owned by `script`/`asciinema`, or `TMUX` is set with `pipe-pane` active, print a warning before display. The README claim is narrowed to exactly what is delivered: *"the secret is not written to the primary screen buffer, so it does not enter terminal scrollback. It **is** captured by session recorders and screen sharing, which record the byte stream."*
- **Control-char sanitization** *(grafted from Turnkey-13)*: strip C0/C1, DEL and bidi overrides from labels, usernames, URLs and notes at *storage* and again at render. Test: a label containing `\x1b[4A\x1b[2K` cannot alter any other line of `ls` output, verified under a pty. Imported CSVs are an untrusted source of these bytes.
- Calibration lands on a tier; unlock measures 250–1200 ms on the CI runner; params round-trip through `arca info`, which also prints "this vault requires N MiB of RAM to open."
- End-to-end: init, three entries with unicode labels and a 4 KB note, ls, get each, rm one, reopen in a fresh process, full fidelity, stable ordering.

### M4 — Rotation, migration, import/export, anchors — 5 days

**Deliverable.** `passwd`, `rekey`, `export`, `import`, `verify`, `restore --generation N`, `migrate.rs`, anchor enforcement, importers for pass/gopass and KeePassXC CSV.

**Tests.**
- `passwd`: DEK bytes identical before/after; salt, nonce_kek, commitment, wrapped all changed; `dek_epoch` unchanged. Caveat printed to stderr every time: *"This does not revoke access. Anyone holding a copy of the old vault file and the old passphrase can still read every future version. Run `arca rekey` after a suspected compromise."*
- `rekey`: DEK changed, `dek_epoch` incremented, all entries readable, old passphrase fails, and the pre-rekey DEK does not open the new body.
- **`rekey` and the backups** *(fixes arca-1, redoubt-7 — the most damaging finding in any critique)*: `rekey` re-encrypts every file in `vault.d/` under the new DEK in the same operation, or deletes it, and prints the absolute path of every file it touched. If any backup cannot be rewritten or removed, it fails loudly and lists the paths. Test: after `rekey`, opening *every* `vault.d/bak.*` with the old passphrase fails. It also prints, unconditionally: *"Copies outside this directory — Time Machine, Dropbox history, backup tarballs — remain readable with your old passphrase. arca cannot reach them."* Without this, a user follows the documented remediation and stays fully compromised.
- **Rollback tripwire** *(fixes arca-8, redoubt-3, Turnkey-7)*: on unlock, compare `(generation, BLAKE3)` against `vault.d/anchor.json`. A regression is a **hard refusal** requiring `--accept-rollback` typed at a TTY with a fresh passphrase. The anchor is same-uid-writable, so it is documented as a tripwire, not a control; the real fix needs a hardware monotonic counter and is named as such in the deferred section. `prev_file_hash` inside the body lets any newer copy prove an older one is stale.
- KDF self-heal: a vault at `m` below `HEAL_TARGET` is transparently re-derived, rewrapped and rewritten **on unlock, not on next save** *(fixes redoubt-15 — a read-heavy tool may go months without a write, so save-triggered healing never fires, which is exactly how LastPass ended up with live accounts at 5,000 iterations)*. Below `REJECT_BELOW_M` it is refused outright.
- Golden vaults for every format version open with their documented passphrase and yield byte-exact entry sets; `min_reader_ver > CURRENT` is hard-refused with "upgrade your tool", never best-effort parsed.
- `export`: always re-prompts even twice in one process (assert by counting prompt invocations, and assert no config key can suppress it); creates 0600 via `OpenOptions::mode` **before** a byte is written (racing stat); defaults to an encrypted export; cleartext requires `--format csv --i-understand-this-is-plaintext`. **The sync-root blocklist is dropped** in favour of `realpath` + an unconditional, unsuppressible warning naming the absolute path *(fixes arca-14 — a hardcoded list of five directory names produces confident friction for Dropbox users and silent false assurance for Syncthing, Nextcloud, pCloud, relocated folders, and anyone whose Documents is a symlink into iCloud)*. It never claims secure deletion; SSD wear levelling and APFS snapshots make that a lie.
- `verify` detects a single flipped bit anywhere, reports header vs body, distinct exit codes; `verify --all-backups`.
- Import round-trip preserves ids and timestamps; the source plaintext file is never copied into the vault directory.

### M5 — Spec, threat model, release hygiene — 3 days · **← minimum shippable v1**

**Deliverable.** `FORMAT.md` and `THREAT-MODEL.md` finalized; README leading with the metadata claim, the narrowed security claim, and the single-device declaration; CI matrix (ubuntu + macos, clippy `-D warnings`, MSRV pin, `cargo audit`, `cargo deny`, feature-tree assertion); reproducible binaries for linux-x86_64, linux-aarch64, macos-aarch64.

**Tests.**
- Snapshot-test the direct dependency list so an added crate fails CI.
- A test asserts the README's metadata paragraph and the security-claim paragraph are present verbatim, so nobody weakens them silently while adding a feature.
- Manual, documented: create a vault on APFS, pull power mid-save ten times, confirm it opens every time.

**Ship here.** Everything below is v2+.

### M6 — FIDO2 hmac-secret release gate — 2 weeks *(deferred)*
### M7 — `arca exec` + broker — 3 weeks *(deferred)*
### M8 — three-way merge — 2 weeks *(deferred)*

---

## 5. Deferred, with the reason and the proof that v1 does not preclude it

| Deferred | Reason | v1 accommodation |
|---|---|---|
| **OS keystore wrapping (macOS SE, TPM2, Windows CNG, FIDO2)** | SE from a `cargo install` binary returns `-34018 errSecMissingEntitlement`; it needs a provisioning profile → app bundle → Apple Developer Program → notarization. Worse, unsigned `SecItemUpdate` can succeed while the ACL is **silently not applied** — a fail-open where the code believes Touch ID protects the DEK and nothing does. This is a distribution-model change, not a code change. | Stanza types 0x0003–0x0006 reserved. `BIND` already gives AAD-less backends the identical header binding. `wrapped` is variable-length, so a ~113-byte ECIES blob fits. When added, use `ECIESEncryptionCofactorVariableIVX963SHA256AESGCM` (the sketch's `CofactorX963` variant is Apple-marked legacy and uses an all-zero GCM IV), `.biometryAny \| .privateKeyUsage` with `WhenPasscodeSetThisDeviceOnly` (Teleport chose BiometryAny deliberately; `.biometryCurrentSet` is destroyed by *adding* a fingerprint), and **read the ACL back and hard-fail if absent**. Never shell out to `/usr/bin/security` — that puts `security` in the item ACL and makes the secret readable by any same-uid process with no prompt, the published Claude Code CLI weakness. |
| **Agent broker / daemon / MCP** | A broker on the same host under the same uid provides no confidentiality boundary against the agent it defends against; Infisical's `agent-vault` docs state its guarantee requires a *separate machine*. Every shipped broker (1Password Secure Agentic Autofill, 1Password for Claude) works because the vendor also owns the browser extension performing the fill. | `Policy` (empty CBOR map) reserved inside the AEAD; `Entry.actions` and `Entry.release_wraps` reserved; per-entry sealing already in place. Design constraints recorded now so the v2 spec inherits them: **`exec` argv comes entirely from a stored `ActionSpec.argv_template`** and stdout is not returned by default *(Turnkey-2 — `argv=["/bin/cat","/dev/fd/3"]` launders the secret into the tool result past a type-level "no secret in any Response" invariant)*; **`git-credential` and `ssh-askpass` are degraded actions that print plaintext to the caller by protocol definition** and must be labelled as such, not called "trusted by construction" *(Turnkey-3)*; **`discover` is a query, never a dump** *(Turnkey-12 — returning all labels hands the model the account inventory that whole-body encryption exists to hide)*; **grant and perform are one call**, so the entry key exists only across the syscall that writes it *(redoubt-4, Turnkey-10 — "zeroize at grant, decrypt at perform" is unimplementable as written)*; **unlock is serialized globally with backoff** and total in-flight Argon2 memory is capped *(Turnkey-9 — 20 concurrent unlocks × 256 MiB OOM-kills the daemon)*; **single-use, 60 s, non-refreshing grants**, because rbw's sliding 3600 s timer and 1Password `op`'s auto-refreshing 10-minute session are both defeated by a polling client, which is literally the threat model. |
| **Browser autofill / WebAuthn assertion** | A CLI with no in-page component cannot make "the agent never sees plaintext" true: an autofilled value is readable via `document.querySelector(...).value`. WebAuthn is the structurally correct fix and needs the same extension channel. | No format impact. |
| **Multi-device merge** | Whole-body encryption makes a concurrent two-device edit a binary conflict. | UUID, `rev`, HLC, `device_id`, tombstones all ship in v1 and are impossible to retrofit onto existing entries. Recorded constraint: **merge must re-wrap incoming entries under this replica's key set, or refuse that entry loudly** — never import an inert record that lists in `ls` and fails on every release *(Turnkey-8)*. |
| **Audit log** | Needs the broker to be worth anything. | `audit_root` (random 32 B) ships in the body from v1. Recorded constraints: derive the log key from `audit_root`, **not from the DEK**, and retain prior epochs, so `rekey` — the command run *because* of a suspected compromise — does not destroy the record of it; use **random 24-byte nonces, not counters**, so `restore --generation N` cannot regress the counter and produce two records under one (key, nonce) *(redoubt-6)*; treat records chaining **beyond** the anchored head as rollback evidence, not as an informational tail *(redoubt-3)*. |
| **Clipboard** | Cannot be made correct at any price: X11 has no clipboard access control, macOS `NSPasteboard.general` forwards the password to the user's iPhone via Universal Clipboard, and history managers persist it past any timer — gopass #1014 documents its 45 s clear leaving the password live in CopyQ, and its workaround was to wipe klipper's entire history. | `arca get gh \| wl-copy` is one character longer and makes the exposure the user's explicit choice rather than our false promise. |
| **TOTP, attachments, streaming** | Scope. | `Entry.sealed` already carries an extensible `SecretPayload`. `chunk_size` is reserved in the preamble with the nonce-derivation rule (age's 11-byte BE counter + last-chunk flag) written into `FORMAT.md` as a defined-but-unimplemented mode — four bytes and a paragraph now, versus a body-layout break later. Note `aead` 0.6 removed the STREAM feature, so there is no in-ecosystem chunked mode to adopt. |
| **Recovery-code stanza** | See open question 2. | Type 0x0002 reserved. When added: put the KDF and its params **in the stanza**, and run a moderate Argon2id (m=64 MiB, t=2) over the code regardless — a bare HKDF is fine at 256 bits and becomes brute-forceable the first time a support ticket produces a "memorable" short code, with nothing in the format recording or preventing it. |
| **Windows** | The durable-write path needs `ReplaceFile`, no `prctl`, no `F_FULLFSYNC`. | `os/fs.rs` and `os/hardening.rs` are already cfg-split to receive it. |
| **Compression** | Permanently refused, not deferred. Compress-then-encrypt is a length channel for entries the attacker cannot see, and the roadmap's broker is a chosen-entry injection vector. | `compression_id` deliberately **not** in the format. |

---

## 6. Threat model

| Threat | Status | Notes |
|---|---|---|
| Offline attack on a stolen vault file | **Defended** | Argon2id 256 MiB/t=3, random 16 B salt, key commitment, header authenticated. |
| Account-inventory leak (labels, usernames, URLs, notes, tags) | **Defended** | Whole-body encryption. This is the differentiator: pass, gopass, kbs2, pago, passage and senior all leak your complete list of accounts as plaintext filenames, and gopass concedes it in its own `security.md`. It is what the LastPass 2022 breach monetized. |
| Entry count / vault size | **Partially** | Padmé padding, 16 KiB floor. Size leaks to within ~12%. |
| KDF-parameter downgrade | **Defended** | Params in `AAD_stanza` and in `BIND`; hard floor rejected below 64 MiB; self-heal on unlock. |
| KDF-parameter DoS (hostile `m_cost`) | **Defended** | Clamped before allocation, before Argon2 runs. No override can exceed 1 GiB. |
| Header/stanza tampering, splicing, reordering | **Defended** | Two AAD spans + BIND + `stanza_set_mac` inside the body + framing clamps + fuzzing. |
| Silent corruption / power loss / crash mid-write | **Defended** | `F_FULLFSYNC`, decrypt-and-verify before promote, 10 copy backups, `verify`, `restore`. |
| Concurrent-write clobber (same machine) | **Defended** | `flock` + pull-before-push over a BLAKE3 ciphertext digest. |
| Concurrent-write clobber (two devices, cloud sync) | **Partially** | Detected as `StaleVault`, never silently merged. No merge in v1 — README says single-device on the first screen. |
| Secret in argv, env, shell history | **Defended** | No `--password` exists; passphrase only from `/dev/tty`, `--passphrase-fd`, or a 0600 file. |
| Secret in core dumps | **Defended** | `PR_SET_DUMPABLE=0` (strictly stronger than `RLIMIT_CORE=0`, which `systemd-coredump`'s `core_pattern` pipe can defeat) + `RLIMIT_CORE=0` + `MADV_DONTDUMP`. |
| Passphrase / credential residue on the heap | **Partially** | Pre-sized non-reallocating buffers, `memsec` guard pages for 32-byte keys, `Zeroizing` throughout the body path. `zeroize` cannot reach allocations already freed by third-party code. |
| Secret in swap / hibernation | **NOT defended** | The 256 MiB Argon2 block matrix is a deterministic function of your passphrase and cannot be mlocked under the 8 MiB unprivileged ceiling. Recovering the final block yields the KEK with no guessing. Raising `m` for GPU resistance makes this leak strictly larger. **Use full-disk encryption.** Stated in the README, not buried. |
| Secret in terminal scrollback | **Defended** | No secret to a TTY without `--show`; alt-screen. |
| Secret in `script(1)` / asciinema / tmux `pipe-pane` / screen share | **NOT defended** | These record the byte stream, not the rendered screen. Detected where possible and warned about. |
| Version rollback by an attacker with write access | **Partially** | Anchor file + `prev_file_hash` chain + hard refusal below the anchor. The anchor is same-uid-writable and is a **tripwire, not a control**. A hardware monotonic counter is the real fix and is deferred with the keystore work. |
| Cleartext export left on disk | **Partially** | Always re-prompts, unsuppressible; 0600 at `open()`; unconditional absolute-path warning. We do **not** claim secure deletion — SSD wear levelling, FTL remapping, TRIM and COW snapshots make in-place overwrite meaningless. |
| Passphrase change revoking prior access | **NOT defended by `passwd`** | Rewrap does not rotate the DEK. `rekey` does, and also re-encrypts or deletes local backups. Copies outside the vault directory remain readable with the old passphrase; both commands say so. |
| Malware running as your uid on an unlocked machine | **NOT defended** | It can `ptrace` us (except where `PR_SET_DUMPABLE=0` holds and Yama permits), read the vault file, replace `arca` on `$PATH`, `LD_PRELOAD` us, or keylog the TTY. `PR_SET_DUMPABLE` does not survive root. **This is the adversary from the motivating incident.** v1 makes no claim here. |
| Prompt-injected AI agent | **NOT in scope for v1** | v1 has no agent surface at all. When the broker ships, the claim will be narrowed to *credential theft*: an injected agent confined to the socket cannot obtain reusable plaintext, cannot persist beyond a single-use grant, and cannot reach master-passphrase change or export (structurally absent from the dispatch table). It will explicitly **not** govern the authenticated session a legitimate release produces — control ends at the login event, and that is the strongest published objection to this whole architecture. |
| Hardware-bound "inert on another machine" | **NOT defended** | No keystore wrapping in v1. `arca info` prints `hardware_bound: false`, `enforced_user_presence: false` rather than implying a uniform guarantee. A golden-output test on that matrix exists specifically to fail any future PR that reports `true` on a path that is not genuinely hardware-gated. |

---

## 7. Open questions for you

1. **Argon2 default tier: 256 MiB or 512 MiB?**
   256 MiB is ~300–400 ms on a modern laptop, ~800–900 ms on a slow cloud vCPU. 512 MiB doubles both and doubles the swap-exposure surface in the NOT-defended row above.
   **Recommendation: 256 MiB.** Tiering means a user can opt up with one flag at `init`, and the header carries the choice.

2. **Ship the recovery-code stanza (type 0x0002) in v1, +2 days?**
   A forgotten passphrase is the single most common total-loss event in this category, and the Argon2 stanza is currently the *only* way in.
   **Recommendation: yes.** It is one stanza type, it exercises the multi-stanza path in production rather than only in tests (which is how the `header_len`-in-AAD class of bug gets caught early), and "the recovery path" being singular is a real user risk.

3. **Which hardware gate first in v2: FIDO2 `hmac-secret`, or macOS Secure Enclave?**
   FIDO2 is portable across Linux/macOS/Windows, needs no code signing and no Apple account, and a per-entry salt means one touch releases exactly one entry. SE needs an Apple Developer Program membership, a provisioning profile, an app-shaped bundle, notarization, and a second distribution channel — and `cargo install` users can never have it.
   **Recommendation: FIDO2 first**, and verify before committing that `hmac-secret` is reachable on the macOS *platform* authenticator from a native CTAP client — if it is not, "portable primary gate" is false without a purchased key on half the targets, and the capability matrix must say so. Caveat to internalize either way: neither a FIDO2 touch nor a Touch ID sheet can display *which entry* it is authorizing, so the binding between what the human consented to and what the hardware authorized is always software. Claim hardware-enforced **presence**, never hardware-enforced **intent**.

4. **Accept "single device, use export/import" in the v1 README, or hold v1 for merge?**
   Merge is ~2 weeks and is the single hardest correctness surface in the project; a merge bug loses credentials.
   **Recommendation: declare it.** M2's pull-before-push turns the failure into a loud `StaleVault` rather than silent loss, and the UUID/HLC/tombstone/`device_id` model ships in v1 so merge is a later library addition with no format change. Say it in the first screenful rather than letting users find out through a corrupted sync.