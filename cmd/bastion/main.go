package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
)

type envPorts struct {
	dev string
	stg string
	prd string
}

func getEnvPorts() envPorts {
	get := func(k, d string) string {
		v := os.Getenv(k)
		if v == "" {
			return d
		}
		return v
	}
	return envPorts{
		dev: get("PORT_DEV", "2222"),
		stg: get("PORT_STG", "2223"),
		prd: get("PORT_PRD", "2224"),
	}
}

func mustTargetEnvMap() map[string]string {
	m := map[string]string{
		"dev": os.Getenv("TARGET_DEV_HOST"),
		"stg": os.Getenv("TARGET_STG_HOST"),
		"prd": os.Getenv("TARGET_PRD_HOST"),
	}
	// allow empties for dev, but stg/prd should be set ideally
	return m
}

func loadCAPub(path string) (ssh.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	return pub, err
}

func serverConfigForEnv(env string, caPub ssh.PublicKey, target string) (*ssh.ServerConfig, error) {
	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return bytes.Equal(auth.Marshal(), caPub.Marshal())
		},
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			cert, ok := key.(*ssh.Certificate)
			if !ok {
				return nil, fmt.Errorf("certificate required")
			}
			if err := checker.CheckCert(conn.User(), cert); err != nil {
				return nil, fmt.Errorf("cert check failed: %w", err)
			}
			return &ssh.Permissions{}, nil
		},
	}

	// エフェメラルなEd25519ホスト鍵を生成
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		return nil, err
	}
	cfg.AddHostKey(hostSigner)
	return cfg, nil
}

func serve(env, addr, target string, caPub ssh.PublicKey) error {
	cfg, err := serverConfigForEnv(env, caPub, target)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("[bastion] %s listening on %s -> %s", env, addr, target)
	for {
		conn, err := l.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go handleConn(env, conn, cfg, target)
	}
}

func handleConn(env string, raw net.Conn, cfg *ssh.ServerConfig, target string) {
	defer raw.Close()
	sshConn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		log.Printf("[%s] handshake failed: %v", env, err)
		return
	}
	defer sshConn.Close()
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			newCh.Reject(ssh.UnknownChannelType, "only session")
			continue
		}
		ch, reqs, err := newCh.Accept()
		if err != nil {
			log.Printf("channel accept: %v", err)
			continue
		}
		go func() {
			defer ch.Close()
			for req := range reqs {
				switch req.Type {
				case "shell", "exec", "pty-req":
					_ = req.Reply(true, nil)
				default:
					_ = req.Reply(false, nil)
				}
			}
		}()
		// proxy to target SSH
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		d, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
		if err != nil {
			log.Printf("dial target: %v", err)
			return
		}
		defer d.Close()
		// bi-directional copy
		go io.Copy(d, ch)
		io.Copy(ch, d)
	}
}

func main() {
	caPath := os.Getenv("CA_PUB_PATH")
	if caPath == "" {
		caPath = "/secrets/ca_user.pub"
	}
	caPub, err := loadCAPub(caPath)
	if err != nil {
		log.Fatal(err)
	}

	targets := mustTargetEnvMap()
	ports := getEnvPorts()

	// Start three listeners (dev/stg/prd)
	go func() {
		if targets["dev"] == "" {
			targets["dev"] = "localhost:22"
		}
		log.Fatal(serve("dev", ":"+ports.dev, targets["dev"], caPub))
	}()
	go func() {
		if targets["stg"] == "" {
			targets["stg"] = "localhost:22"
		}
		log.Fatal(serve("stg", ":"+ports.stg, targets["stg"], caPub))
	}()
	log.Fatal(serve("prd", ":"+ports.prd, targets["prd"], caPub))
}
