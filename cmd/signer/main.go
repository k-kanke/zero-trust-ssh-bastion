package main

import (
	"crypto/rand"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
)

type issueReq struct {
	PublicKey  string   `json:"public_key"`  // OpenSSH public key string
	Principals []string `json:"principals"`  // usernames/roles
	TTLSeconds int      `json:"ttl_seconds"` // 300-3600
}

type issueResp struct {
	Certificate string `json:"certificate"` // OpenSSH certificate (base64 in authorized_keys format)
	ValidUntil  int64  `json:"valid_until_unix"`
}

func mustEnv(key string) string {
	v := os.Getenv(key)
	if v == "" {
		log.Fatalf("missing env %s", key)
	}
	return v
}

func loadCAPrivate(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(b)
}

func issueHandler(ca ssh.Signer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var req issueReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if req.PublicKey == "" || req.TTLSeconds <= 0 {
			http.Error(w, "missing fields", http.StatusBadRequest)
			return
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.PublicKey))
		if err != nil {
			http.Error(w, "invalid public key", http.StatusBadRequest)
			return
		}
		if len(req.Principals) == 0 {
			req.Principals = []string{"user"}
		}
		ttl := time.Duration(req.TTLSeconds) * time.Second
		now := uint64(time.Now().Unix())

		cert := &ssh.Certificate{
			Key:             pub,
			Serial:          uint64(time.Now().UnixNano()),
			CertType:        ssh.UserCert,
			ValidPrincipals: req.Principals,
			ValidAfter:      now - 5,
			ValidBefore:     uint64(time.Now().Add(ttl).Unix()),
			Permissions:     ssh.Permissions{CriticalOptions: map[string]string{}},
		}
		if err := cert.SignCert(rand.Reader, ca); err != nil {
			http.Error(w, "sign failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		// Authorized_keys style line: "ssh-ed25519-cert-v01@openssh.com AAAAB3..."
		certLine := string(ssh.MarshalAuthorizedKey(cert))
		resp := issueResp{Certificate: certLine, ValidUntil: int64(cert.ValidBefore)}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8081"
	}
	caPath := mustEnv("CA_PRIV_PATH")
	signer, err := loadCAPrivate(caPath)
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/issue", issueHandler(signer))
	addr := ":" + port
	log.Printf("signer listening on %s (CA=%s)", addr, caPath)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}
