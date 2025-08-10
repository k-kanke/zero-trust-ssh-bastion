# Zero-Trust SSH Bastion (Go) — MVP Starter

This is a minimal, portfolio-ready starter for a Zero-Trust SSH Bastion:
- Mock login -> short-lived SSH certificate (via signer)
- Bastion accepts **only** certificates signed by your CA and proxies based on env (dev/stg/prd)
- Casbin policies (configs/) define who can access which env/host
- Minimal audit can be added later

## Quickstart

```bash
# 0) clone & enter
# git clone ... zt-bastion && cd zt-bastion

# 1) CA keys
scripts/gen_ca_keys.sh

# 2) Trust the CA on your target host(s)
# on target(s), add:
#   TrustedUserCAKeys /etc/ssh/ca_user.pub
# and place the pubkey file there, then restart sshd.

# 3) Build & run
docker compose -f deploy/docker-compose.yml up -d --build

# 4) Mock login
curl -XPOST localhost:8080/mock-login -d '{"user":"alice"}' | jq

# 5) Issue a short-lived cert (provide your own public key)
PUB=$(cat ~/.ssh/id_ed25519.pub)
curl -XPOST localhost:8081/issue -H 'content-type: application/json'   -d "{"public_key":"$PUB","principals":["alice","role:dev"],"ttl_seconds":600}" > /tmp/cert.json
jq -r .certificate /tmp/cert.json > /tmp/alice-cert.pub

# 6) SSH via bastion (stg ok / prd denied for alice by default)
ssh -p 2223 -o CertificateFile=/tmp/alice-cert.pub alice@127.0.0.1
ssh -p 2224 -o CertificateFile=/tmp/alice-cert.pub alice@127.0.0.1  # expect forbidden

# Ports: 2222=dev, 2223=stg, 2224=prd
```

## Config
- `configs/casbin_model.conf` — RBAC+env/host matchers
- `configs/casbin_policy.csv` — sample policies (dev/stg/prd) and user->role mapping

## Security Notes
- Keep `secrets/ca_user` out of git
- Use short TTL (5–15 minutes) for certs
- Targets must trust only your CA (`TrustedUserCAKeys`)

## Next
- Add audit events to Postgres
- Replace mock login with real OIDC (GitHub/Google)
- (Option) K8s manifests
