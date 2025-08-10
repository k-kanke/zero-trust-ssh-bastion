package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
)

type loginReq struct {
	User string `json:"user"`
}

type loginResp struct {
	User       string   `json:"user"`
	Principals []string `json:"principals"`
	Message    string   `json:"message"`
}

// MVP: mock login. In real life, this would be OIDC callback handler.
func mockLogin(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var req loginReq
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.User == "" {
		req.User = "alice"
	}
	principals := []string{req.User}
	if req.User == "bob" {
		principals = append(principals, "role:sre")
	} else {
		principals = append(principals, "role:dev")
	}
	resp := loginResp{User: req.User, Principals: principals, Message: "mock login ok"}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/mock-login", mockLogin)
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	addr := fmt.Sprintf(":%s", port)
	log.Printf("auth-api (mock) listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}
