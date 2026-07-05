# Payment Cryptography

Payment Cryptography is a local HSM emulator that mimics the AWS Payment
Cryptography API, built with Kotlin Multiplatform (Android + Desktop JVM). An
embedded Ktor server exposes HTTP endpoints compatible with the AWS Control
Plane / Data Plane protocols, so AWS SDK clients can point at it for development
and testing.

> **Warning — test use only.** Working key material is handled in plain form
> in application memory, as any software emulator must. Never use this project
> to protect real payment keys or process production card data.

## Project structure

- `shared` — KMP module. `jvmCommon` source set holds everything both targets
  share: the crypto engine (BouncyCastle), the Ktor server, and (later) storage.
  `androidMain` / `desktopMain` hold platform key protection and drivers.
- `androidApp` — Android app; runs the server in a foreground service.
- `desktopApp` — Compose Multiplatform desktop app; starts the server on launch.

## Run

Desktop:

```sh
./gradlew :desktopApp:run
curl http://localhost:8080/healthz
```

Android:

```sh
./gradlew :androidApp:assembleDebug
# install, tap "Start server", then from your computer:
adb forward tcp:8080 tcp:8080
curl http://localhost:8080/healthz
```

The health check returns the AES zero-key KCV (`66E94B`) as a crypto self-test.

## Control plane API

AWS JSON 1.0 protocol on `POST /`, operation selected by the `X-Amz-Target`
header (`PaymentCryptographyControlPlane.<Operation>`). Implemented:

- Keys: `CreateKey`, `GetKey`, `DeleteKey`, `RestoreKey`, `ListKeys`,
  `StartKeyUsage`, `StopKeyUsage` (symmetric TDES/AES keys)
- Aliases: `CreateAlias`, `GetAlias`, `UpdateAlias`, `DeleteAlias`, `ListAliases`
- Tags: `TagResource`, `UntagResource`, `ListTagsForResource`

`KeyIdentifier` accepts a key ARN, an alias name (`alias/...`), or an alias ARN.
SigV4 signatures are not verified — any credentials work. Example:

```sh
curl -s -X POST http://localhost:8080/ \
  -H "X-Amz-Target: PaymentCryptographyControlPlane.CreateKey" \
  -H "Content-Type: application/x-amz-json-1.0" \
  -d '{"KeyAttributes":{"KeyAlgorithm":"AES_128","KeyClass":"SYMMETRIC_KEY",
       "KeyUsage":"TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
       "KeyModesOfUse":{"Encrypt":true,"Decrypt":true,"Wrap":true,"Unwrap":true}},
       "Exportable":true}'
```

Desktop state lives in `~/.payment-cryptography/` (SQLite database + PKCS12 KEK).

## Data plane API

REST-JSON protocol (`Content-Type: application/json`); the key identifier in
the path is a URL-encoded key ARN, alias name, or alias ARN. Implemented:

- `POST /keys/{KeyIdentifier}/encrypt` — `EncryptData` (symmetric TDES/AES;
  ECB, CBC, CFB variants, OFB; hex `PlainText`, zero IV by default)
- `POST /keys/{KeyIdentifier}/decrypt` — `DecryptData`
- `POST /keys/{KeyIdentifier}/reencrypt` — `ReEncryptData`
- `POST /mac/generate`, `POST /mac/verify` — `GenerateMac` / `VerifyMac` with
  `ISO9797_ALGORITHM1`, `ISO9797_ALGORITHM3` (retail MAC), `CMAC`,
  `HMAC_SHA224/256/384/512`

DUKPT, EMV, and asymmetric attributes are rejected with `ValidationException`
until implemented. Data plane errors follow AWS status codes
(`ResourceNotFoundException` → 404, `VerificationFailedException` → 400).

### PIN operations

- `POST /pindata/generate` — `GeneratePinData`: IBM 3624 (natural / random /
  from-offset / offset) and Visa PVV generation
- `POST /pindata/verify` — `VerifyPinData`: IBM 3624 offset and Visa PVV
- `POST /pindata/translate` — `TranslatePinData` between ISO 9564 formats/keys

PIN block formats: ISO 0, 1, 3 (TDES PEK) and ISO 4 (AES PEK, two-pass with PAN
diffusion). DUKPT, ECDH, and wrapped-key PIN flows are not implemented yet.

### Card validation data (CVV/CVV2)

- `POST /cardvalidationdata/generate` — `GenerateCardValidationData`
- `POST /cardvalidationdata/verify` — `VerifyCardValidationData`

Supports the Visa CVV algorithm for `CardVerificationValue1` (CVV, uses the
card service code) and `CardVerificationValue2` (CVV2, service code `000`) with
a TDES card verification key. Dynamic (dCVV), cardholder, and AMEX CSC variants
are not implemented yet.

### DUKPT

A base derivation key (BDK, usage `TR31_B0_BASE_DERIVATION_KEY`) is stored; the
per-transaction key is derived from the BDK and the Key Serial Number (KSN). The
scheme is chosen by the BDK algorithm:

- **TDES BDK → X9.24-1 TDES DUKPT**, 10-byte (20-hex) KSN, 21-bit counter.
- **AES BDK → X9.24-3 AES DUKPT**, 12-byte (24-hex) KSN = 8-byte Initial Key ID
  + 4-byte counter. `DukptKeyDerivationType` selects the working key type
  (AES-128/192/256 or 2-/3-key TDES).

Wired into:

- `EncryptData` / `DecryptData` — `Dukpt` attributes (ECB/CBC, data variant)
- `GenerateMac` / `VerifyMac` — `DukptCmac`, `DukptIso9797Algorithm1/3`
- `VerifyPinData` — `DukptAttributes`
- `TranslatePinData` — `IncomingDukptAttributes` / `OutgoingDukptAttributes`
- `ExportKey` — `ExportDukptInitialKey` derives a transient TDES IPEK or AES
  initial key from the BDK and KSN, then exports it using TR-31 or TR-34 without
  persisting the derived key.

Both engines are locked to published known-answer vectors: TDES IPEK against the
X9.24-1 vector (`6AC292FAA1315B4D858AB3A3D7D5933A`), and AES DUKPT against the
ASC X9.24-3-2017 test-vector supplement (initial key, PIN/MAC/data working keys
for counters 1–8, plus AES-256 and cross-type TDEA derivations).

## Key import / export (TR-31 / X9.143)

Symmetric key exchange via TR-31 key blocks. Version D (AES key derivation
binding) and version B (TDEA key derivation binding) are both supported; the
version is selected by the wrapping key's algorithm. Control plane operations:

- `ExportKey` with `Tr31KeyBlock` — wraps a stored key under a KEK/KBPK (usage
  `K0`/`K1`), returning the key block in `WrappedKey.KeyMaterial`. An AES KEK
  produces a version D block; a TDES KEK produces a version B block.
- `ImportKey` with `Tr31KeyBlock` — unwraps a key block under the KEK (version
  auto-detected from the header), deriving the imported key's attributes
  (usage, algorithm, mode) from the block header.

Both codecs are locked to the ANSI X9.143-2022 worked examples and reproduce the
full key block byte-for-byte: version D from section 8.1.2 (`D0144P0AE00E0000…`)
and version B from section 8.3.2.2 (`B0096P0TE00E0000…`), including KBEK/KBAK
derivation, the authenticated ciphertext, and the MAC.

Header **optional blocks** are supported (parsed on import, MAC-covered, and
emittable). Each block is a 2-char ID, a 2-char hex length, and its data; a
trailing `PB` padding block is added automatically so the header is a multiple
of the cipher block size (16 for version D, 8 for version B). Verified against
the section 8.2.1 example with `KS`/`TS`/`PB` blocks
(`D0192C0AVA1N0300KS08VM9ATS1A…`). Extended-length (>255) blocks such as `CT`
certificate chains are not supported yet.

## Asymmetric key exchange (RSA KeyCryptogram)

Initial keys (e.g. a KEK) can be imported using RSA wrap/unwrap:

- `GetParametersForImport` with `KeyMaterialType: KEY_CRYPTOGRAM` and
  `WrappingKeyAlgorithm: RSA_2048 | RSA_3072 | RSA_4096` — the emulator
  generates an RSA wrapping key pair and a short-lived X.509 wrapping
  certificate (signed by an emulator CA), returning an `ImportToken` and the
  certificate/chain as base64-encoded PEM. The wrapping private key is stored
  vault-wrapped, keyed by the import token.
- `ImportKey` with `KeyCryptogram` — the caller wraps the key material with
  RSA-OAEP (`RSA_OAEP_SHA_256` or `RSA_OAEP_SHA_512`) under the wrapping
  certificate and submits the hex cryptogram plus the `ImportToken` and key
  attributes; the emulator unwraps it with the matching private key.
- `ExportKey` with `KeyCryptogram` — wraps an exportable symmetric key with the
  RSA public key from the caller's base64-encoded wrapping certificate, using
  RSA-OAEP SHA-256 or SHA-512, and returns a hex key cryptogram. Export supports
  TDES and AES-128 keys with currently-valid RSA-2048/3072/4096 certificates.

`ReuseLastGeneratedToken: true` reuses a compatible import token when it has at
least seven days of validity remaining; otherwise a new token is generated.

Verified end-to-end with OpenSSL acting as the external key-distribution host:
a key wrapped under the returned certificate imports to a matching KCV.

### TR-34 two-pass key blocks

Initial keys can also be imported using the ANSI X9 TR-34 two-pass protocol:

- `GetParametersForImport` with `KeyMaterialType: TR34_KEY_BLOCK` (`RSA_2048`
  only) — issues the KRD wrapping certificate and import token, as above.
- `ImportKey` with `Tr34KeyBlock` — the token uses the TR-34.2012 two-pass
  non-CMS `SignedData`/`EnvelopedData` encoding: an ephemeral content-encryption
  key, RSA-OAEP-wrapped under the KRD wrapping certificate, encrypts a clear key block
  (`SEQUENCE { version, IssuerAndSerialNumber, key OCTET STRING, header
  attribute }`, per TR-34 Annex B). The emulator verifies the KDH signature
  against the supplied `SigningKeyCertificate`, checks the authenticated
  `randomNonce` attribute against `RandomNonce`, decrypts the envelope with the
  wrapping private key, and stores the recovered key using the X9.143 header.
- `GetParametersForExport` with `TR34_KEY_BLOCK` and `RSA_2048` — issues an
  export token and a short-lived signing certificate. Compatible tokens can be
  reused with `ReuseLastGeneratedToken: true`.
- `ExportKey` with `Tr34KeyBlock` — encrypts the key to the caller's wrapping
  certificate, authenticates the supplied random nonce, and signs the CMS
  token with the private key associated with the export token.

The ASN.1 and cryptographic primitives use BouncyCastle. Import/export round
trips cover signature verification, nonce checks, envelope decryption, and both
AES and TDES content encryption. Import interoperability is also locked to an
offline fixture generated by the official AWS Payment Cryptography TR-34 sample.
Certificate-chain validation to a pre-imported CA is not yet enforced (the
signature is verified directly against the supplied signing certificate).

### ECDH (DiffieHellmanTr31KeyBlock)

Working keys can be imported using ECDH key agreement, where the TR-31 wrapping
key (KBPK) is derived from a shared secret:

- `CreateKey` with an `ECC_NIST_P256 | P384 | P521` key pair (usage `K3`) —
  generates and stores the EC key pair (private key vault-wrapped).
- `GetPublicKeyCertificate` — returns the EC public key as a self-signed
  certificate (base64 PEM) so the other party can run ECDH.
- `ImportKey` with `DiffieHellmanTr31KeyBlock` — the emulator computes the ECDH
  shared secret from its private key and the sender's `PublicKeyCertificate`,
  derives the KBPK with the concatenation KDF (`ANSI_X963` or `NIST_SP800`,
  SHA-256/384/512, over `SharedInformation`), and unwraps the TR-31
  `WrappedKeyBlock` with the derived key.
- `ExportKey` with `DiffieHellmanTr31KeyBlock` — derives the same one-time KBPK
  and returns the selected working key in a TR-31 version B or D key block.

The KDF is locked to the NIST CAVP ANS X9.63 known-answer vector
(`96C05619…` → `443024C3DAE66B95E6F5670601558F71`) and verified end-to-end by a
round trip where the test derives the same KBPK and wraps a working key.

## Requirements

- Gradle runs on JDK 17–21 (`gradle.properties` points `org.gradle.java.home`
  at Android Studio's bundled JBR; adjust for your machine).
- Android SDK 36 for the Android target.
