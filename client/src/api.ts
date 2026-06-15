// Copyright 2026 The opaque-login Authors
// SPDX-License-Identifier: Apache-2.0

// Thin fetch wrappers around the server's four OPAQUE endpoints. All binary
// protocol messages are carried as base64 strings.

function b64encode(bytes: Uint8Array): string {
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin)
}

function b64decode(s: string): Uint8Array {
  const bin = atob(s)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

async function post<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    throw new Error((data as { error?: string }).error ?? `HTTP ${res.status}`)
  }
  return data as T
}

export async function registerInit(
  email: string,
  blindedElement: Uint8Array,
): Promise<{ evaluatedElement: Uint8Array; serverPublicKey: Uint8Array }> {
  const r = await post<{ evaluatedElement: string; serverPublicKey: string }>(
    '/api/register/init',
    { email, blindedElement: b64encode(blindedElement) },
  )
  // The server returns the full serialized RegistrationResponse
  // (evaluated_element[33] ‖ server_public_key[33]); finalizeRegistration wants
  // just the 33-byte evaluated element.
  return {
    evaluatedElement: b64decode(r.evaluatedElement).slice(0, 33),
    serverPublicKey: b64decode(r.serverPublicKey),
  }
}

export async function registerFinalize(email: string, record: Uint8Array): Promise<void> {
  await post('/api/register/finalize', { email, registrationRecord: b64encode(record) })
}

export async function loginInit(
  email: string,
  ke1: Uint8Array,
): Promise<{ sessionId: string; ke2: Uint8Array }> {
  const r = await post<{ sessionId: string; ke2: string }>('/api/login/init', {
    email,
    ke1: b64encode(ke1),
  })
  return { sessionId: r.sessionId, ke2: b64decode(r.ke2) }
}

export async function loginVerify(sessionId: string, ke3: Uint8Array): Promise<{ status: string }> {
  return post<{ status: string }>('/api/login/verify', { sessionId, ke3: b64encode(ke3) })
}
