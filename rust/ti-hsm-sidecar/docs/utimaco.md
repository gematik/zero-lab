# Utimaco CryptoServer as the sidecar's token

What Utimaco's CryptoServer simulator does on the sidecar's PKCS#11 path (TASK-389 #8,
2026-12-03). Every statement is an assertion of the suites against a token
(`tests/*_pkcs11.rs`) or a line they print, run with `just hsm-sidecar-utimaco`
([harness](../vendor/utimaco/README.md)). It holds for the version below; a certified firmware
can offer less than its simulator.

## Setup

| | |
|---|---|
| SDK | CryptoServer SDK V4.40.0.2, archive SHA-256 `4479c5ec…a099` |
| Simulator | `bl_sim5`, boot loader 5.01.5.4 of February 2021, model Se-Series Gen2, in HSD mode (several connections) |
| PKCS#11 library | `libcs_pkcs11_R3.so`, "CryptoServer PKCS#11 Library R3 1.3 (PKCS#11 3.0)" by `C_GetInfo`, x86_64, mounted read-only and loaded by its SHA-256; it reaches the simulator over TCP on the container's loopback |
| Host | simulator and `ti-hsm-pkcs11-sidecar` in one container with `--network none`, port 3001 never exposed, in an x86_64 VM emulated by qemu on an M3 Pro; binaries built for linux/amd64 |
| Sidecar | the binary `ti-hsm-pkcs11-sidecar`, unchanged: `HSM_SIDECAR_GCM_IV=random`, the module, its hash and its configuration (`CS_PKCS11_R3_CFG`) as for any other |

No change of the sidecar was needed to load the library, log in, find keys and serve the
interface. Two findings changed the PKCS#11 backend for every token (below).

## What worked as specified

| Area | Finding | Test |
|---|---|---|
| Mechanisms | `CKM_EC_KEY_PAIR_GEN`, `CKM_AES_KEY_GEN`, `CKM_ECDSA`, `CKM_AES_GCM` are listed | `task_389_7_the_token_lists_the_mechanisms_the_interface_needs` |
| Signing key | made sensitive and never extractable, signs only; `CKA_DECRYPT`, `CKA_UNWRAP`, `CKA_DERIVE` false | `task_389_4_a_signing_key_stays_on_the_token_and_only_signs` |
| Key-encryption key | AES-256, sensitive and never extractable, encrypts and decrypts only; its value not given out; signing with it refused with `CKR_KEY_FUNCTION_NOT_PERMITTED` | `task_389_4_a_key_encryption_key_stays_on_the_token_and_only_encrypts_and_decrypts` |
| Unfit keys | a found key that is extractable, of another kind or without its one use is refused | `task_389_4_a_found_key_that_is_not_what_was_asked_is_refused` |
| ECDSA over a digest | P-256 and P-384, r and s of the field length, verified with RustCrypto | `task_389_5_a_signature_over_a_digest_verifies_with_another_implementation` |
| A hash fitted to the curve | SHA-256 on P-384 with zeros in front verifies over the hash | `task_477_a_shorter_hash_fitted_with_zeros_verifies_over_the_hash` |
| brainpoolP256r1 | keys made and signed with; verified with `bp256` | `task_389_5_brainpool_p256r1_is_a_curve_this_token_signs_on` |
| AES-GCM | single-part, 12-byte IV, 128-bit tag; with associated data, without, empty plaintext | `task_389_5_aes_gcm_authenticates_the_associated_data` |
| Public point | `CKA_EC_POINT` DER-wrapped, as PKCS#11 specifies | `task_389_7_the_public_point_is_der_wrapped_and_unwrapped_for_the_caller` |
| Keys made by the provisioning | `C_GenerateKeyPair`, `C_GenerateKey`, and derived keys put on the token with `C_CreateObject`, served by the sidecar | `provision_pkcs11`, `task_389_3_*` |
| Sessions | a pool's sessions used from several threads; a key found through one used through all | `task_389_a_pool_lends_its_sessions_to_callers_on_several_threads` |
| Logout | after the token logs the application out, each operation succeeds again on a new session | `recovery_pkcs11` |
| Interface | the six operations, health, socket mode, TCP with mTLS and accepted plaintext | `http_pkcs11`, `tcp_pkcs11` |

## What differs from SoftHSM2

| Area | Utimaco | SoftHSM2 | Consequence |
|---|---|---|---|
| A ciphertext, tag or associated data that do not authenticate | `CKR_SIGNATURE_INVALID` | `CKR_ENCRYPTED_DATA_INVALID` | The backend took only SoftHSM2's code (and 3.0's `CKR_AEAD_DECRYPT_FAILED`) for the caller's error; with Utimaco a tampered ciphertext was answered INTERNAL, not INVALID_ARGUMENT. Fixed: `Error::not_authentic` holds every token's code |
| A session after a failed `C_Decrypt` | keeps the operation: every later decryption on it fails with `CKR_ARGUMENTS_BAD`; signing and encryption go on | ends it, as PKCS#11 says | One tampered request spoiled a pooled session for every later decryption on it. Fixed: a session an operation failed on is closed and replaced (`Token::unsettled`); closing ends any operation on every token. `task_389_8_a_failed_decryption_does_not_spoil_the_session_for_the_next` fails without the fix |
| A signing key asked to encrypt | refused with `CKR_MECHANISM_INVALID` | `CKR_KEY_FUNCTION_NOT_PERMITTED` | none: refused either way |
| `CKA_ENCRYPT`, `CKA_WRAP` of an EC private key | reported true | not reported | none: PKCS#11 defines them for public and secret keys only; what the key may do is what the token refuses |
| GCM IV | not made by the token: given the all-zero buffer it encrypts under it | the same | `HSM_SIDECAR_GCM_IV=random`; the adapter refuses a ciphertext under the zero IV |
| Initialising a token | `C_InitToken` only with a CryptoServer administrator logged in, or one the library logs in by itself (`AD` in a `[Slot]` section of its configuration) | any caller | provisioning is the vendor's tools' or the harness's; the sidecar initialises nothing |

## The simulator restarting under ti-hsm-pkcs11-sidecar (TASK-480)

The simulator was killed (`SIGKILL`: it ignores `SIGTERM`) and started again under a running
`ti-hsm-pkcs11-sidecar`, as an HSM that crashes and comes back. The library does not reconnect by itself:
every call fails with `CKR_DEVICE_ERROR`, also in new processes, until the module is initialised
again. `ti-hsm-pkcs11-sidecar` logs `the module lost the HSM, which is not back yet` once, keeps trying at
most once a second, and once the simulator answers logs `… is initialised again`, finds its keys
by label and reports SERVING again, in the same process.

The simulator itself could not start again at first: its process for several connections binds
port 3001 without `SO_REUSEADDR` and aborts with `Address already in use` while the connections
of before are in `TIME_WAIT`, up to a minute on Linux (53 s here). The harness waits for that;
an HSM appliance is not expected to share it.

## Not covered

- A real CryptoServer and its certified firmware, FIPS mode, and what an operator's key
  ceremony sets.
- Throughput: the simulator ran under full emulation (the token suite in 77 s against 2 s on
  SoftHSM2 natively); no number here says anything about an HSM.
- P-521, which the simulator lists among its curves and the interface does not name.
