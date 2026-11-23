# POLEAXE Cloud Hosting & Production Checklist

1. **DNS Setup**: Point an `A` record (e.g., `poleaxe.yourdomain.com`) to your VPS public IPv4 address.
2. **Firewall (UFW)**: Allow only ports `22/tcp` (SSH), `80/tcp`, and `443/tcp`. Keep PostgreSQL (`5432`), Redis (`6379`), FastAPI (`8000`), and MinIO (`9000`) private inside the Docker `control_plane` network.
3. **HTTPS Activation**: In `.env`, set:
   ```env
   POLEAXE_DOMAIN=poleaxe.yourdomain.com
   COOKIE_SECURE=true
   CORS_ORIGINS=https://poleaxe.yourdomain.com
   ```
   Caddy automatically provisions and renews Let's Encrypt TLS certificates.
4. **Egress Allowlisting**: Document your VPS outbound IP for bug bounty programs or enterprise engagements requiring allowlisting.
5. **Automated Backups**: Schedule `./scripts/backup.sh` via cron daily and sync encrypted dumps to off-site storage.
