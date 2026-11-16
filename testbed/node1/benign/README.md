# Probe benign di LAPIS

Modul ini menyediakan HTTP, HTTPS, SSH, DNS, UDP, ICMP, dan ARP.
Source Python lokal berada dalam paket ini dengan impor relatif. Patch validasi
rate dan durasi sudah diterapkan langsung.

Uji impor dari root LAPIS:

```bash
python3 -c 'from generator.benign import probes; print(probes.KINDS)'
```

API Python yang tersedia adalah launch(cfg), finish(handle), dan report(rows, phases).
Konfigurasi layanan, sertifikat TLS, identitas SSH, dan known_hosts tetap harus
disediakan oleh pemanggil. Perintah sistem ssh, ping, dan arping diperlukan untuk
probe terkait. Nama executable arping dapat diatur melalui konfigurasi.

Modul ini belum dihubungkan ke pengendali kampanye lama. Pengendali lama masih
memiliki referensi checkout sebelumnya. Migrasi pengendali seluruh profil
belum selesai. Uji lokal paket ini mencakup impor dan validasi, sedangkan
pengiriman probe ke tiga node belum diuji.
