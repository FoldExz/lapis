# Panduan Instalasi Layanan Permanen, Izin, Upgrade & Rollback LAPIS

Dokumen ini menetapkan tata letak sistem permanen untuk deployment produksi `lapisd.service` dan `lapis-webui.service`, menggantikan unit sementara (`lapis-live.service` / `lapis-webui-local.service`).

---

## 1. Tata Letak Path, Kepemilikan, dan Izin

| Komponen | Lokasi Permanen (`PROFILE=production`) | Pemilik | Mode | Keterangan |
| :--- | :--- | :--- | :--- | :--- |
| **Binary Daemon** | `/usr/local/sbin/lapis_run` | `root:root` | `0755` | Pemilik tunggal objek BPF & rtnetlink |
| **CLI Control** | `/usr/local/sbin/lapisctl` | `root:root` | `0755` | Klien Unix socket (`lapisd.sock`) |
| **Objek eBPF/XDP** | `/usr/local/lib/lapis/lapis.bpf.o` | `root:root` | `0644` | Dikompilasi dengan `PROFILE=production` |
| **Konfigurasi Env** | `/etc/lapis/lapisd.env` | `root:root` | `0640` | Parameter topologi, `--confirm-probe`, `--tcp-observer-cgroup` |
| **Kredensial WebUI** | `/etc/lapis/admin.json` | `root:root` | `0600` | Dibaca systemd via `LoadCredential=admin:/etc/lapis/admin.json` |
| **State & History** | `/var/lib/lapis/` (`config-production`, `.history/`, `backups/`) | `root:root` | `0750` | Konfigurasi persisten, riwayat revisi, snapshot upgrade |
| **BPF Pin Namespace** | `/sys/fs/bpf/lapis/abi10-production` | `root:root` | `0700` | Pin link XDP/TCX & map `bundle_outer`, `tx_ctrl`, `abi_meta` |
| **Logging** | `/var/log/lapis/` (`lapis.jsonl`, `lapisd.audit`) | `root:root` | `0750` | Rotasi internal daemon (event 50 MiB, audit 10 MiB, 4 arsip) |
| **Runtime & Socket** | `/run/lapis/` (`lapisd.sock` `0660 root:lapis-webui`, `tc_lease.json`) | `root:root` | `0755` | Dikelola `RuntimeDirectory=lapis` |
| **Unit Systemd** | `/etc/systemd/system/lapisd.service`, `lapis-webui.service` | `root:root` | `0644` | Hardening capabilities (`CAP_BPF CAP_NET_ADMIN CAP_PERFMON CAP_CHOWN`) |
| **Sysusers & Logrotate** | `/etc/sysusers.d/lapis.conf`, `/etc/logrotate.d/lapis` | `root:root` | `0644` | Akun layanan `lapis-webui` tanpa privilege BPF |

> **Catatan `PROFILE=demo`:** Menggunakan `/var/lib/lapis/config` dan `/sys/fs/bpf/lapis/abi10`. Untuk produksi gunakan selalu `PROFILE=production`.

---

## 2. Instalasi Awal Layanan Permanen

1. **Bangun & instal artefak permanen:**
   ```bash
   make PROFILE=production all
   sudo PROFILE=production bash deploy/lapis-deploy.sh install
   ```
2. **Konfigurasikan `/etc/lapis/lapisd.env`** (izin `0640 root:root`) sesuai topologi node:
   - **Host 1-NIC:** `LAPIS_TOPOLOGY_ARGS="--host eth0"`
   - **Inline 2-NIC:** `LAPIS_TOPOLOGY_ARGS="ens18 ens20"` dan `LAPIS_XDP_MODE_ARGS="--require-native"`
   - **Standby (GUI):** `LAPIS_TOPOLOGY_ARGS="--standby"`
   - **Remote Confirmed-Commit Probe:** `LAPIS_CONFIRM_PROBE_ARGS="--confirm-probe <IP_INGRESS>:<PORT>"`
3. **Buat akun administrator WebUI:**
   ```bash
   sudo install -d -m 0750 /etc/lapis
   sudo python3 /usr/local/share/lapis/lapis_webui.py --init-admin --auth-file /etc/lapis/admin.json
   sudo chmod 0600 /etc/lapis/admin.json
   ```
4. **Aktifkan dan mulai layanan (jika bermigrasi dari unit sementara, hentikan unit sementara lebih dulu):**
   ```bash
   sudo systemctl disable --now lapis-webui-local.service lapis-live.service 2>/dev/null || true
   sudo systemctl enable --now lapisd.service lapis-webui.service
   sudo /usr/local/sbin/lapisctl --socket /run/lapis/lapisd.sock STATUS
   ```

---

## 3. Prosedur Upgrade & Rollback Terkendali

### Upgrade
`deploy/lapis-deploy.sh upgrade` melakukan:
1. Snapshot biner (`lapis_run`, `lapisctl`), objek BPF (`lapis.bpf.o`), unit systemd, dan berkas konfigurasi `/var/lib/lapis/config*` ke `/var/lib/lapis/backups/<UTC_TIMESTAMP>/` serta memperbarui symlink `latest`.
2. Mengkompilasi ulang dan menginstal artefak baru **tanpa** menimpa `/etc/lapis/lapisd.env`.
3. Menjalankan `systemctl daemon-reload`, me-restart `lapisd.service` & `lapis-webui.service`, lalu memeriksa `lapisctl STATUS` dan izin file (`verify-perms`).
   ```bash
   sudo PROFILE=production bash deploy/lapis-deploy.sh upgrade
   ```

### Rollback
Jika versi baru mengalami regresi atau gagal start:
```bash
sudo PROFILE=production bash deploy/lapis-deploy.sh rollback
# Atau ke snapshot tertentu:
sudo PROFILE=production BACKUP_ID=20261127T163000Z bash deploy/lapis-deploy.sh rollback
```
Skrip memulihkan biner, objek BPF, dan unit systemd dari snapshot, menjalankan `systemctl daemon-reload`, me-restart `lapisd.service` dan `lapis-webui.service`, serta memverifikasi `STATUS` dan izin file.

## Exporter Prometheus

`make PROFILE=production install` memasang `lapis-exporter.service`. Unit membaca `/var/log/lapis/lapis.jsonl`, menyimpan checkpoint di `/var/lib/lapis-exporter/tail.json`, dan mendengarkan di `127.0.0.1:9108` secara default. Unit memakai UID root tanpa capability karena daemon membuat log event dengan mode `0600`. Unit membatasi akses ke konfigurasi daemon, socket kontrol, pin BPF, dan log audit di lokasi bawaan.

Untuk scrape jarak jauh, gunakan mutual TLS dan CA klien yang khusus menerbitkan sertifikat untuk scraper. Tambahkan argumen berikut ke `/etc/lapis/lapis-exporter.env`. Ganti alamat contoh dengan alamat manajemen yang tercantum pada sertifikat server.

```ini
LAPIS_EXPORTER_ARGS="--host 192.0.2.10 --tls-cert /etc/lapis-exporter/tls/server.pem --tls-key /etc/lapis-exporter/tls/server.key --tls-client-ca /etc/lapis-exporter/tls/client-ca.pem"
```

Pada Prometheus, setel `scheme: https` dan `tls_config` dengan `ca_file` untuk verifikasi server serta `cert_file` dan `key_file` untuk autentikasi scraper. Aktifkan unit dengan `systemctl enable --now lapis-exporter.service`. Gunakan `systemctl restart lapis-exporter.service` setelah mengganti sertifikat. [Konfigurasi TLS Prometheus](https://prometheus.io/docs/prometheus/latest/configuration/configuration/#tls_config)
