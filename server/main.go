// Copyright 2026 The opaque-login Authors
// SPDX-License-Identifier: Apache-2.0

// Command server is a self-contained OPAQUE (RFC 9807) login demo.
//
// It exposes the four-message OPAQUE flow over HTTP and serves the built web
// client from an embedded filesystem, so the whole demo runs as one binary:
//
//	POST /api/register/init      blinded password  -> evaluated element + server pubkey
//	POST /api/register/finalize  registration record (stored)
//	POST /api/login/init         KE1               -> KE2 (+ opaque session id)
//	POST /api/login/verify       KE3               -> authenticated / rejected
//
// Everything is kept in memory (no database) and credentials are never sent to
// the server in cleartext — that is the whole point of OPAQUE.
package main

import (
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"sync"

	bopaque "github.com/bytemare/opaque"

	"opaque-login/server/opaque"
)

//go:embed all:web
var webFS embed.FS

// app holds the OPAQUE server plus the in-memory stores. A production service
// would replace users/sessions with a real database.
type app struct {
	cfg    *bopaque.Configuration
	server *bopaque.Server

	mu       sync.Mutex
	users    map[string][]byte // email -> serialized RegistrationRecord
	sessions map[string][]byte // opaque session id -> expected client MAC
}

func newApp() (*app, error) {
	cfg := opaque.DefaultConfig()
	srv, err := cfg.Server()
	if err != nil {
		return nil, err
	}
	// nil/nil -> deterministic dev keys. Fine for a demo; supply real key
	// material via opaque.LoadOrGenerateServerKeys in any real deployment.
	skm, err := opaque.LoadOrGenerateServerKeys(nil, nil)
	if err != nil {
		return nil, err
	}
	if err := srv.SetKeyMaterial(skm); err != nil {
		return nil, err
	}
	return &app{
		cfg:      cfg,
		server:   srv,
		users:    make(map[string][]byte),
		sessions: make(map[string][]byte),
	}, nil
}

func main() {
	a, err := newApp()
	if err != nil {
		log.Fatalf("init opaque server: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/register/init", a.registerInit)
	mux.HandleFunc("POST /api/register/finalize", a.registerFinalize)
	mux.HandleFunc("POST /api/login/init", a.loginInit)
	mux.HandleFunc("POST /api/login/verify", a.loginVerify)

	// Serve the embedded web client at the root.
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		log.Fatalf("embed web: %v", err)
	}
	mux.Handle("/", http.FileServer(http.FS(sub)))

	addr := ":8080"
	if v := os.Getenv("ADDR"); v != "" {
		addr = v
	}
	log.Printf("opaque-login listening on http://localhost%s", addr)
	log.Fatal(http.ListenAndServe(addr, mux)) //nolint:gosec // demo server
}

// --- Registration ---

func (a *app) registerInit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email          string `json:"email"`
		BlindedElement string `json:"blindedElement"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Email == "" || req.BlindedElement == "" {
		writeErr(w, http.StatusBadRequest, "email and blindedElement are required")
		return
	}

	blinded, err := base64.StdEncoding.DecodeString(req.BlindedElement)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "blindedElement must be base64")
		return
	}
	d, err := a.cfg.Deserializer()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	regReq, err := d.RegistrationRequest(blinded)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid blinded element")
		return
	}

	// Derive a per-user OPRF key from the credential identifier (the email).
	regResp, err := a.server.RegistrationResponse(regReq, []byte(req.Email), nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"evaluatedElement": base64.StdEncoding.EncodeToString(regResp.Serialize()),
		"serverPublicKey":  base64.StdEncoding.EncodeToString(a.server.ServerKeyMaterial.PublicKeyBytes),
	})
}

func (a *app) registerFinalize(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email              string `json:"email"`
		RegistrationRecord string `json:"registrationRecord"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Email == "" || req.RegistrationRecord == "" {
		writeErr(w, http.StatusBadRequest, "email and registrationRecord are required")
		return
	}

	record, err := base64.StdEncoding.DecodeString(req.RegistrationRecord)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "registrationRecord must be base64")
		return
	}
	d, err := a.cfg.Deserializer()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if _, err := d.RegistrationRecord(record); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid registration record")
		return
	}

	a.mu.Lock()
	_, exists := a.users[req.Email]
	if !exists {
		a.users[req.Email] = record
	}
	a.mu.Unlock()
	if exists {
		writeErr(w, http.StatusConflict, "email already registered")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]string{"status": "registered", "email": req.Email})
}

// --- Login ---

func (a *app) loginInit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
		KE1   string `json:"ke1"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Email == "" || req.KE1 == "" {
		writeErr(w, http.StatusBadRequest, "email and ke1 are required")
		return
	}

	ke1Bytes, err := base64.StdEncoding.DecodeString(req.KE1)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "ke1 must be base64")
		return
	}
	d, err := a.cfg.Deserializer()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	ke1, err := d.KE1(ke1Bytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid KE1 message")
		return
	}

	a.mu.Lock()
	record, found := a.users[req.Email]
	a.mu.Unlock()

	var clientRecord *bopaque.ClientRecord
	if !found {
		// Account enumeration resistance: respond to unknown emails with a fake
		// record so the wire response is indistinguishable from a real one. The
		// eventual login simply fails the MAC check, exactly as a wrong password
		// would.
		fake, fakeErr := a.cfg.GetFakeRecord([]byte(req.Email))
		if fakeErr != nil {
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		clientRecord = fake
	} else {
		regRecord, parseErr := d.RegistrationRecord(record)
		if parseErr != nil {
			writeErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		clientRecord = &bopaque.ClientRecord{
			RegistrationRecord:   regRecord,
			CredentialIdentifier: []byte(req.Email),
		}
	}

	ke2, serverOut, err := a.server.GenerateKE2(ke1, clientRecord)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}

	sessionID := newSessionID()
	a.mu.Lock()
	a.sessions[sessionID] = serverOut.ClientMAC
	a.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{
		"sessionId": sessionID,
		"ke2":       base64.StdEncoding.EncodeToString(ke2.Serialize()),
	})
}

func (a *app) loginVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SessionID string `json:"sessionId"`
		KE3       string `json:"ke3"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.SessionID == "" || req.KE3 == "" {
		writeErr(w, http.StatusBadRequest, "sessionId and ke3 are required")
		return
	}

	// Consume the session atomically — an OPAQUE session is single-use.
	a.mu.Lock()
	clientMAC, ok := a.sessions[req.SessionID]
	delete(a.sessions, req.SessionID)
	a.mu.Unlock()
	if !ok {
		writeErr(w, http.StatusUnauthorized, "session not found or already used")
		return
	}

	ke3Bytes, err := base64.StdEncoding.DecodeString(req.KE3)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "ke3 must be base64")
		return
	}
	d, err := a.cfg.Deserializer()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	ke3, err := d.KE3(ke3Bytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid KE3 message")
		return
	}

	// Constant-time client MAC verification. Wrong password (or unknown user via
	// the fake record above) fails here.
	if err := a.server.LoginFinish(ke3, clientMAC); err != nil {
		writeErr(w, http.StatusUnauthorized, "authentication failed")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "authenticated"})
}

// --- helpers ---

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func newSessionID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(errors.New("crypto/rand failed"))
	}
	return hex.EncodeToString(b)
}
