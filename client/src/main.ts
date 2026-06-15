// Copyright 2026 The opaque-login Authors
// SPDX-License-Identifier: Apache-2.0

import {
  createRegistrationRequest,
  finalizeRegistration,
  generateKE1,
  processKE2,
} from './opaque.ts'
import * as api from './api.ts'

const logEl = document.getElementById('log') as HTMLDivElement

type Kind = 'send' | 'recv' | 'ok' | 'err' | 'dim'

function log(kind: Kind, text: string): void {
  const line = document.createElement('div')
  line.className = kind
  line.textContent = text
  logEl.appendChild(line)
  logEl.scrollTop = logEl.scrollHeight
}

function clearLog(): void {
  logEl.replaceChildren()
}

function el<T extends HTMLElement>(id: string): T {
  return document.getElementById(id) as T
}

function withBusy(button: HTMLButtonElement, fn: () => Promise<void>): () => Promise<void> {
  return async () => {
    button.disabled = true
    try {
      await fn()
    } catch (err) {
      log('err', `✗ ${err instanceof Error ? err.message : String(err)}`)
    } finally {
      button.disabled = false
    }
  }
}

async function register(): Promise<void> {
  const email = el<HTMLInputElement>('reg-email').value.trim()
  const password = el<HTMLInputElement>('reg-pass').value
  if (!email || !password) {
    log('err', '✗ email and password are required')
    return
  }

  clearLog()
  log('dim', `Registering ${email} …`)

  // Step 1: blind the password and ask the server to evaluate the OPRF.
  const { blindedElement, state } = createRegistrationRequest(password)
  log('send', `→ register/init   blinded element (${blindedElement.length} B) — password stays local`)

  const { evaluatedElement, serverPublicKey } = await api.registerInit(email, blindedElement)
  log('recv', `← register/init   evaluated element + server public key (${serverPublicKey.length} B)`)

  // Step 2: build the registration record locally and upload it.
  const record = await finalizeRegistration(state, evaluatedElement, serverPublicKey)
  log('send', `→ register/finalize  registration record (${record.length} B)`)

  await api.registerFinalize(email, record)
  log('ok', `✓ registered — the server stored an envelope it cannot open without your password`)
}

async function login(): Promise<void> {
  const email = el<HTMLInputElement>('log-email').value.trim()
  const password = el<HTMLInputElement>('log-pass').value
  if (!email || !password) {
    log('err', '✗ email and password are required')
    return
  }

  clearLog()
  log('dim', `Logging in ${email} …`)

  // KE1: blinded password + client keyshare.
  const { ke1, state } = generateKE1(password)
  log('send', `→ login/init   KE1 (${ke1.length} B)`)

  const { sessionId, ke2 } = await api.loginInit(email, ke1)
  log('recv', `← login/init   KE2 (${ke2.length} B)  session ${sessionId.slice(0, 8)}…`)

  // Process KE2: verifies the server's MAC and produces KE3 + a shared session key.
  const { ke3, sessionKey } = await processKE2(state, ke2, null)
  log('send', `→ login/verify   KE3 (${ke3.length} B)  — derived session key (${sessionKey.length} B) stays local`)

  const res = await api.loginVerify(sessionId, ke3)
  log('ok', `✓ ${res.status} — mutual authentication complete`)
}

el<HTMLButtonElement>('reg-btn').addEventListener(
  'click',
  withBusy(el<HTMLButtonElement>('reg-btn'), register),
)
el<HTMLButtonElement>('log-btn').addEventListener(
  'click',
  withBusy(el<HTMLButtonElement>('log-btn'), login),
)
