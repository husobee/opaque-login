// Copyright 2026 The opaque-login Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * OPAQUE aPAKE client implementation (RFC 9807).
 * Ciphersuite: P256-SHA256.
 * Wire format is compatible with bytemare/opaque v0.18.x.
 *
 * The password, exportKey, sessionKey, and OPRF blind never leave this module —
 * the server only ever sees blinded values and MACs, never the password.
 */

import { p256, p256_hasher } from '@noble/curves/nist.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { hmac } from '@noble/hashes/hmac.js'
import { extract, expand } from '@noble/hashes/hkdf.js'
import { createOPRF } from '@noble/curves/abstract/oprf.js'
import { randomBytes } from '@noble/hashes/utils.js'
import { argon2id } from '@noble/hashes/argon2.js'

// ---- Constants (RFC 9807 with P256-SHA256) ----

// Byte lengths
const Noe = 33  // P-256 compressed public key (OPRF element / group element)
const Npk = 33  // P-256 compressed public key
const Nsk = 32  // P-256 private key / scalar
const Nn  = 32  // nonce size
const Nh  = 32  // hash output size (SHA-256)
const Ne  = 64  // envelope size (nonce + auth_tag)

// MUST exactly match the server's contextString (server/opaque/opaque.go) or
// the AKE transcript differs and every login fails the MAC check.
const CONTEXT = new TextEncoder().encode('opaque-login-demo-v1')
const VERSION_TAG = new TextEncoder().encode('OPAQUEv1-')  // bytemare VersionTag, no length prefix

// KSF parameters. p=1 keeps the parameters portable across Argon2 implementations.
const ARGON2_M = 65536
const ARGON2_T = 3
const ARGON2_P = 1

// Zero salt used for OPAQUE KSF (the OPRF output is already pseudo-random).
const KSF_SALT = new Uint8Array(16)

// Key-stretching function: Argon2id over the OPRF output (pure JS via @noble/hashes).
async function ksf(input: Uint8Array): Promise<Uint8Array> {
  return argon2id(input, KSF_SALT, { m: ARGON2_M, t: ARGON2_T, p: ARGON2_P, dkLen: Nh })
}

// OPRF suite instance (P256-SHA256)
const oprfSuite = createOPRF({
  name: 'P256-SHA256',
  Point: p256.Point,
  // Type cast: noble's sha256 returns Uint8Array<ArrayBufferLike> but strict
  // RN/tsc envs expect ArrayBuffer. Runtime behaviour is identical.
  hash: sha256 as unknown as (msg: Uint8Array) => Uint8Array<ArrayBuffer>,
  hashToGroup: p256_hasher.hashToCurve,
  hashToScalar: p256_hasher.hashToScalar,
})
const { blind: oprfBlind, finalize: oprfFinalize } = oprfSuite.oprf

// ---- Types ----

export interface RegistrationState {
  password: string
  blind: Uint8Array      // OPRF blind scalar (32 bytes)
}

export interface LoginState {
  password: string
  blind: Uint8Array          // OPRF blind scalar (32 bytes)
  clientNonce: Uint8Array    // 32-byte nonce included in KE1
  clientEphemeralPriv: Uint8Array  // 32-byte P-256 scalar
  clientEphemeralPub:  Uint8Array  // 33-byte compressed point (in KE1)
  ke1Bytes: Uint8Array       // serialised KE1 (98 bytes), for preamble
}

// ---- Registration ----

/**
 * Step 1: blind the password for OPRF evaluation.
 * Returns a 33-byte blinded element (to send to server) and opaque client state.
 */
export function createRegistrationRequest(password: string): {
  blindedElement: Uint8Array
  state: RegistrationState
} {
  const input = new TextEncoder().encode(password)
  const { blind, blinded } = oprfBlind(input)
  return { blindedElement: blinded, state: { password, blind } }
}

/**
 * Step 2: finalise registration given the server's OPRF evaluation and public key.
 * Returns a 129-byte RegistrationRecord to send to the server.
 *
 * @param state       - RegistrationState from createRegistrationRequest
 * @param evaluatedElement - 33-byte evaluated element from server
 * @param serverPublicKey  - 33-byte server AKE public key
 */
export async function finalizeRegistration(
  state: RegistrationState,
  evaluatedElement: Uint8Array,
  serverPublicKey: Uint8Array,
): Promise<Uint8Array> {
  const input = new TextEncoder().encode(state.password)

  // OPRF finalize → rwd (32 bytes)
  const rwd = oprfFinalize(input, state.blind, evaluatedElement)

  // KSF stretch: rwd → randomized_pwd using Argon2id
  // bytemare uses randomized_pwd directly as HKDF-Expand secret (no HKDF-Extract step)
  const randomizedPwd = await ksf(rwd)

  // Envelope nonce generated first — authKey and seed info are nonce-prefixed (bytemare SuffixString)
  const envelopeNonce = randomBytes(Nn)

  // MaskingKey has no nonce prefix; authKey and seed use envelopeNonce || label
  const maskingKey = expand(sha256, randomizedPwd, new TextEncoder().encode('MaskingKey'), Nh)
  const seed       = expand(sha256, randomizedPwd, concat(envelopeNonce, new TextEncoder().encode('PrivateKey')), Nsk)
  const authKey    = expand(sha256, randomizedPwd, concat(envelopeNonce, new TextEncoder().encode('AuthKey')), Nh)
  const exportKey  = expand(sha256, randomizedPwd, concat(envelopeNonce, new TextEncoder().encode('ExportKey')), Nh)

  // Derive the client's static AKE key pair from seed (matches bytemare DeriveKeyPair)
  const clientPrivKey = derivePrivKeyFromSeed(seed)
  const clientPubKey  = p256.getPublicKey(clientPrivKey, true) // compressed

  // Build cleartext credentials: serverPubKey (raw) || enc2(serverIdentity) || enc2(clientIdentity)
  const cleartext = createCleartextCredentials(clientPubKey, serverPublicKey, null, null)

  // Envelope: nonce || HMAC(authKey, nonce || cleartext_creds)
  const authTagInput = concat(envelopeNonce, cleartext)
  const authTag      = hmac(sha256, authKey, authTagInput)
  const envelope     = concat(envelopeNonce, authTag)  // 64 bytes

  // RegistrationRecord = client_public_key (33) + masking_key (32) + envelope (64) = 129
  void exportKey // explicitly discard (never stored or returned)
  return concat(clientPubKey, maskingKey, envelope)
}

// ---- Login ----

/**
 * Generate KE1 (98 bytes) from password.
 * Returns the KE1 bytes to send to the server and opaque client state for KE3.
 */
export function generateKE1(password: string): {
  ke1: Uint8Array
  state: LoginState
} {
  const input = new TextEncoder().encode(password)
  const { blind, blinded } = oprfBlind(input)  // blinded = 33 bytes

  const clientNonce      = randomBytes(Nn)           // 32 bytes
  const clientEphPriv    = randomBytes(Nsk)           // 32 bytes
  const clientEphPub     = p256.getPublicKey(clientEphPriv, true) // 33 bytes

  // KE1 = blinded_element (33) || client_nonce (32) || client_keyshare (33) = 98
  const ke1Bytes = concat(blinded, clientNonce, clientEphPub)

  return {
    ke1: ke1Bytes,
    state: {
      password,
      blind,
      clientNonce,
      clientEphemeralPriv: clientEphPriv,
      clientEphemeralPub:  clientEphPub,
      ke1Bytes,
    },
  }
}

/**
 * Process KE2, verify server MAC, return KE3 (32 bytes).
 * Also returns sessionKey (exportKey is discarded).
 *
 * @param state           - LoginState from generateKE1
 * @param ke2Bytes        - 259-byte KE2 from server
 * @param clientIdentity  - null (defaults to client public key, matching bytemare server default)
 * @returns ke3 (32 bytes) + sessionKey (32 bytes)
 */
export async function processKE2(
  state:            LoginState,
  ke2Bytes:         Uint8Array,
  clientIdentity:   string | null,
): Promise<{ ke3: Uint8Array; sessionKey: Uint8Array }> {
  if (ke2Bytes.length !== 259) {
    throw new Error(`invalid KE2 length: expected 259, got ${ke2Bytes.length}`)
  }

  // Parse KE2:
  // CredentialResponse (162 bytes):
  //   evaluated_element (33) + masking_nonce (32) + masked_response (97)
  // server_nonce (32) + server_keyshare (33) + server_mac (32)
  let off = 0
  const evaluatedElement = ke2Bytes.slice(off, off + Noe); off += Noe
  const maskingNonce     = ke2Bytes.slice(off, off + Nn);  off += Nn
  const maskedResponse   = ke2Bytes.slice(off, off + Npk + Ne); off += Npk + Ne  // 97
  const serverNonce      = ke2Bytes.slice(off, off + Nn);  off += Nn
  const serverKeyShare   = ke2Bytes.slice(off, off + Npk); off += Npk
  const serverMAC        = ke2Bytes.slice(off, off + Nh)

  const credentialResponse = ke2Bytes.slice(0, Noe + Nn + Npk + Ne) // 162 bytes

  // --- Recover credentials ---
  const input = new TextEncoder().encode(state.password)
  const rwd = oprfFinalize(input, state.blind, evaluatedElement)

  const randomizedPwd = await ksf(rwd)

  // MaskingKey first (no nonce prefix) — needed to unmask the credential response
  const maskingKey = expand(sha256, randomizedPwd, new TextEncoder().encode('MaskingKey'), Nh)

  // Unmask the credential response to recover server_public_key and envelope
  const pad = expand(
    sha256,
    maskingKey,
    concat(maskingNonce, new TextEncoder().encode('CredentialResponsePad')),
    Npk + Ne,
  )
  const unmasked = xorBytes(maskedResponse, pad)
  const recoveredServerPubKey = unmasked.slice(0, Npk)
  const envelope              = unmasked.slice(Npk) // 64 bytes

  const envelopeNonce = envelope.slice(0, Nn)
  const envelopeTag   = envelope.slice(Nn)

  // authKey and seed use envelopeNonce prefix (bytemare SuffixString(nonce, tag))
  const seed      = expand(sha256, randomizedPwd, concat(envelopeNonce, new TextEncoder().encode('PrivateKey')), Nsk)
  const authKey   = expand(sha256, randomizedPwd, concat(envelopeNonce, new TextEncoder().encode('AuthKey')), Nh)
  const exportKey = expand(sha256, randomizedPwd, concat(envelopeNonce, new TextEncoder().encode('ExportKey')), Nh)

  const clientPrivKey = derivePrivKeyFromSeed(seed)
  const clientPubKey  = p256.getPublicKey(clientPrivKey, true)

  // Verify envelope auth tag
  const cleartext = createCleartextCredentials(clientPubKey, recoveredServerPubKey, null, null)
  const expectedTag = hmac(sha256, authKey, concat(envelopeNonce, cleartext))
  if (!timingSafeEqual(expectedTag, envelopeTag)) {
    throw new Error('authentication failed: envelope auth tag mismatch')
  }

  // --- 3DH AKE (bytemare/opaque v0.18 compatible) ---

  // Identities default to public keys — bytemare SetIdentities uses clientPublicKey.Encode() when nil
  const clientIdBytes = clientIdentity ? new TextEncoder().encode(clientIdentity) : clientPubKey
  const serverIdBytes = recoveredServerPubKey

  // Transcript bytes → preamble = SHA-256(transcript)
  const transcriptBytes = buildTranscript(clientIdBytes, state.ke1Bytes, serverIdBytes, credentialResponse, serverNonce, serverKeyShare)
  const preamble = sha256(transcriptBytes)

  // 3DH key material — matches bytemare client Finalize:
  //   e1 = DH(serverKeyShare, clientEphPriv)    — DH(serverEph, clientEph)
  //   e2 = DH(serverStaticPub, clientEphPriv)   — DH(serverStatic, clientEph)
  //   e3 = DH(serverKeyShare, clientStaticPriv) — DH(serverEph, clientStatic)
  const dh1 = p256.getSharedSecret(state.clientEphemeralPriv, serverKeyShare,        true) // 33 bytes
  const dh2 = p256.getSharedSecret(state.clientEphemeralPriv, recoveredServerPubKey, true) // e2
  const dh3 = p256.getSharedSecret(clientPrivKey,              serverKeyShare,        true) // e3
  const ikm = concat(dh1, dh2, dh3) // 99 bytes

  // HKDF-Extract(salt=nil → 32 zeros, ikm)
  const akeprk = extract(sha256, ikm)

  // Key derivation via expandLabel (bytemare deriveKeys)
  const sessionKey      = expandLabel(akeprk, 'SessionKey',      preamble)
  const handshakeSecret = expandLabel(akeprk, 'HandshakeSecret', preamble)
  const serverMacKey    = expandLabel(handshakeSecret, 'ServerMAC', new Uint8Array(0))
  const clientMacKey    = expandLabel(handshakeSecret, 'ClientMAC', new Uint8Array(0))

  // Verify server MAC
  const expectedServerMAC = hmac(sha256, serverMacKey, preamble)
  if (!timingSafeEqual(expectedServerMAC, serverMAC)) {
    throw new Error('authentication failed: server MAC mismatch')
  }

  // KE3 = HMAC(clientMacKey, SHA-256(transcriptBytes || serverMAC))
  const transcript3 = sha256(concat(transcriptBytes, serverMAC))
  const ke3 = hmac(sha256, clientMacKey, transcript3)

  void exportKey // discard (never stored or returned)
  return { ke3, sessionKey }
}

// ---- Helpers ----

function createCleartextCredentials(
  clientPubKey:  Uint8Array,
  serverPubKey:  Uint8Array,
  clientId:      Uint8Array | null,
  serverId:      Uint8Array | null,
): Uint8Array {
  const cId = clientId ?? clientPubKey
  const sId = serverId ?? serverPubKey
  // bytemare: serverPublicKey (raw) || EncodeVector(serverIdentity) || EncodeVector(clientIdentity)
  return concat(serverPubKey, enc2(sId), enc2(cId))
}

// enc2: 2-byte big-endian length prefix (bytemare EncodeVector)
function enc2(data: Uint8Array): Uint8Array {
  return concat(i2osp2(data.length), data)
}

// enc1: 1-byte length prefix (bytemare EncodeVectorLen(..., 1))
function enc1(data: Uint8Array): Uint8Array {
  return concat(new Uint8Array([data.length]), data)
}

// buildTranscript: raw bytes fed into the running SHA-256 in bytemare initTranscript
function buildTranscript(
  clientId:           Uint8Array,
  ke1:                Uint8Array,
  serverId:           Uint8Array,
  credentialResponse: Uint8Array,
  serverNonce:        Uint8Array,
  serverKeyShare:     Uint8Array,
): Uint8Array {
  return concat(
    VERSION_TAG,          // "OPAQUEv1-", no length prefix
    enc2(CONTEXT),
    enc2(clientId),
    ke1,
    enc2(serverId),
    credentialResponse,   // 162 bytes
    serverNonce,          // 32 bytes
    serverKeyShare,       // 33 bytes
  )
}

// expandLabel matches bytemare buildLabel / expandLabel:
//   info = I2OSP(Nh, 2) || enc1("OPAQUE-" + label) || enc1(context)
function expandLabel(secret: Uint8Array, label: string, context: Uint8Array): Uint8Array {
  const prefixedLabel = concat(new TextEncoder().encode('OPAQUE-'), new TextEncoder().encode(label))
  const info = concat(i2osp2(Nh), enc1(prefixedLabel), enc1(context))
  return expand(sha256, secret, info, Nh)
}

/** Encode integer v as a 2-byte big-endian uint. */
function i2osp2(v: number): Uint8Array {
  return new Uint8Array([v >> 8, v & 0xff])
}

function xorBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length)
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i]
  return out
}

function concat(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((s, a) => s + a.length, 0)
  const out = new Uint8Array(total)
  let off = 0
  for (const a of arrays) { out.set(a, off); off += a.length }
  return out
}

/** Constant-time comparison. */
function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]
  return diff === 0
}

/**
 * Derive a P-256 private key from a 32-byte seed, matching bytemare oprf.DeriveKeyPair.
 *
 * bytemare DeriveKey(seed, info):
 *   dst         = "DeriveKeyPair" || "OPRFV1-\x00-P256-SHA256"
 *   deriveInput = seed || enc2(info) || [counter=0]
 *   scalar      = HashToScalar(deriveInput, dst)
 *
 * info = "OPAQUE-DeriveDiffieHellmanKeyPair" (tag.DeriveDiffieHellmanKeyPair)
 */
function derivePrivKeyFromSeed(seed: Uint8Array): Uint8Array {
  const info = new TextEncoder().encode('OPAQUE-DeriveDiffieHellmanKeyPair')
  // dst = "DeriveKeyPair" + "OPRFV1-\x00-" + "P256-SHA256"
  const dst  = new TextEncoder().encode('DeriveKeyPairOPRFV1-\x00-P256-SHA256')
  // deriveInput = seed || enc2(info) || [0]
  const deriveInput = concat(seed, enc2(info), new Uint8Array([0]))
  const scalar: bigint = p256_hasher.hashToScalar(deriveInput, { DST: dst }) as unknown as bigint
  const hex = scalar.toString(16).padStart(64, '0')
  const bytes = new Uint8Array(32)
  for (let i = 0; i < 32; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return bytes
}
