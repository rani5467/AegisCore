# /opt/cyberai Decommission Runbook (P2 Owner Action)

> **OWNER ACTION — requires root. Do not execute without approval.**
> Verify before/after with the commands below. This document is the runbook;
> the actual `systemctl`/`rm` commands must be run by the system owner.

## 1. Why

`/opt/cyberai/cyberai_backend.py` is a **legacy service outside this repo**,
running as root (systemd unit `cyberai.service`, PID from `pgrep`), listening
on `0.0.0.0:8000`. It predates the P0/P1/P2 security remediation and has none
of it: no exec gate, no SSRF policy, no SafePath, no audit redaction. Keeping
it running on the same host as the hardened app is an unmanaged attack surface
and a port clash with the current stack (8000).

## 2. Pre-flight checks

```bash
systemctl status cyberai.service        # unit state, PID, uptime
ss -tlnp | grep :8000                    # what is bound to 8000
pgrep -af cyberai_backend.py             # processes to expect
ls -la /opt/cyberai                      # inventory files/dirs
grep -n "" /opt/cyberai/backend/.env 2>/dev/null   # no secrets should be retrieved; if any exist, record for rotation
```

## 3. Dependencies (confirm before stopping)

- Any HAProxy / nginx / systemd socket that proxies to `127.0.0.1:8000`
  (check `/etc/nginx/sites-enabled` for `proxy_pass ... :8000`).
- Scheduled jobs or cron entries invoking `/opt/cyberai/*`:
  `crontab -l` and `grep -r cyberai /etc/cron* /etc/systemd/system`.
- Any uptime monitors on port 8000 (will 5xx for a few seconds).

## 4. Decommission sequence

```bash
# 4.1 Stop and disable the unit
sudo systemctl stop cyberai.service
sudo systemctl disable cyberai.service

# 4.2 Remove unit file + reload
sudo rm -f /etc/systemd/system/cyberai.service /etc/systemd/system/cyberai.service.d 2>/dev/null; :
sudo systemctl daemon-reload

# 4.3 Kill any stray process
sudo pkill -f "cyberai_backend.py" || true
ss -tlnp | grep :8000 || echo "port 8000 free"

# 4.4 Archive (do NOT delete immediately)
sudo mkdir -p /var/backups/cyberai-legacy-$(date +%F)
sudo mv /opt/cyberai /var/backups/cyberai-legacy-$(date +%F)/cyberai
# If /opt/cyberai contained credentials, redact/rotate them the same way as §5.

# 4.5 Replace any inbound proxy to 8000 with the hardened app port (8005)
#     e.g. nginx: proxy_pass http://127.0.0.1:8005;

# 4.6 Post-verification
systemctl status cyberai.service || echo "unit gone"
pgrep -af cyberai_backend.py || echo "no legacy process"
ss -tlnp | grep ":8000 " && echo "STILL BOUND - investigate" || echo "8000 free"
```

## 5. Secrets found at /opt/cyberai

If `/opt/cyberai/backend/.env` or similar contains live credentials, treat them
as compromised-by-proximity: rotate before or while decommissioning (same
process as repo secrets — see docs/P2_REMEDIATION_REPORT.md §rotation).

## 6. Rollback

If the hardened app cannot cover a legacy function, restore from the archive:

```bash
sudo mv /var/backups/cyberai-legacy-YYYY-MM-DD/cyberai /opt/cyberai
sudo systemctl enable --now cyberai.service   # only if unit file restored
```

## 7. Ownership

Decommissioned by: `________`  Date: `________`