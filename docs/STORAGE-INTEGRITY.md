# Integritas konfigurasi dan model

Startup juga memeriksa [benturan path dan namespace penyimpanan](STORAGE-NAMESPACES.md) sebelum writer dibuka.

[Pengujian kehabisan inode, kapasitas dan kuota](STORAGE-EXHAUSTION.md) mencakup COMMIT/CONFIRM serta diagnostik kegagalan persistensi pada WebUI.

File kosong atau terpotong pada batas baris sebelumnya dapat diterima sebagai konfigurasi parsial. Field yang hilang diwarisi dari nilai awal pemanggil. Pada cold startup, kebijakan Enforce bisa berubah menjadi default Observe. Validator model lama juga tidak mendeteksi perubahan parameter yang tetap berada dalam batas nilai yang diizinkan.

## Rancangan dan implementasi

Konfigurasi baru memakai header `storage_format=2` dan baris terakhir `record_crc32=<8 digit hex>`. CRC32 mencakup seluruh byte sebelum trailer, termasuk header dan newline. Running, jurnal generation dan snapshot history memakai format ini.

Reader membatasi konfigurasi menjadi 1 MiB, menolak file kosong, NUL, framing tidak lengkap dan checksum salah. Parser membaca buffer yang sama dengan pemeriksaan checksum, sehingga validasi tidak diikuti pembacaan ulang isi file yang mungkin berbeda. Pembukaan file tetap memakai `O_NOFOLLOW`, `O_NONBLOCK` dan pemeriksaan regular file. Field `version`, `mode`, `window_ms` dan `revision` wajib ada tepat satu kali. Konfigurasi, service dan metadata pemanggil baru berubah setelah seluruh pemeriksaan berhasil.

Metadata revision tree dan referensi model untuk garbage collection juga memakai reader tersebut. Snapshot dengan checksum rusak tidak ditampilkan sebagai revisi valid. Kegagalan pemindaian referensi menghentikan pruning generation.

Model baru berisi magic V2, schema hash profil, generation, bank model dan CRC32. Reader memeriksa panjang tepat, EOF, checksum, skema, generation dan validator model yang sudah ada. Writer memeriksa struktur agar tidak ada padding tambahan di luar byte format yang ditulis.

Urutan persistensi tetap temporary file pada direktori tujuan, flush, fsync file, rename dan fsync direktori. Writer menghitung CRC dari byte temporary file yang sudah di-flush melalui `pread`, lalu menambahkan trailer dan melakukan flush/fsync. Bootstrap generation baru memerlukan penulisan model/jurnal yang berhasil. COMMIT tidak boleh mengaktifkan kandidat ketika persistensi jurnal gagal. Perubahan ini hanya menyentuh control plane dan tidak menambah instruksi BPF pada jalur paket.

## Kompatibilitas dan batas perlindungan

Konfigurasi lama tanpa header/trailer tetap dibaca bila field dasarnya lengkap. Dukungan ABI konfigurasi 8, 9 dan ABI saat ini tetap ada. Unknown field tetap diabaikan untuk kompatibilitas. Field framing yang tersisa tanpa framing valid ditolak. Model lama dengan schema/generation yang sesuai dan panjang tepat tetap didukung. Penulisan berikutnya menghasilkan format baru; restart tidak menjanjikan migrasi semua arsip.

File lama tidak memiliki checksum. Pemeriksaan field dasar tidak mendeteksi semua pemotongan bagian akhir atau perubahan nilai pada format lama. Gunakan WebUI/control CLI untuk perubahan kebijakan. Edit langsung pada file baru membatalkan checksum. Binary lama tidak mendukung model V2; downgrade memerlukan backup format lama yang sesuai.

CRC32 mendeteksi kerusakan data biasa, bukan autentikasi terhadap penulis yang dapat menghitung ulang CRC. Izin direktori/file dan akses root tetap menjadi batas kepercayaan. Tidak ada jaminan mendeteksi setiap kemungkinan perubahan multi-byte.

Bundle kernel yang valid dapat menjadi sumber kebijakan pada warm recovery. Model disk tidak selalu dibaca ulang bila bundle itu sudah memuat model yang valid. Jika running hilang atau menunjuk generation berbeda, recovery memerlukan jurnal dan model generation yang dipilih. File tidak valid pada jalur tersebut menyebabkan startup gagal. Program lama yang dipin tetap terpasang.

Cold startup dengan konfigurasi yang ada tetapi rusak gagal sebelum attachment. File yang memang belum ada tetap merupakan first startup yang sah. File rusak tidak memicu fallback otomatis ke Observe.

## Pengujian dan reproduksi

Host regression pada profil demo dan production menguji 108 prefix yang terpotong pada batas baris, perubahan mode yang tetap valid, header/trailer rusak, byte tambahan, field dasar hilang/duplikat, ukuran berlebih, round trip dan kompatibilitas lama. Perubahan threshold model yang tetap sah secara batas nilai harus ditolak oleh checksum. Snapshot dengan header rusak tidak muncul dalam daftar revisi.

Matriks Native XDP memakai veth, client/server namespace terpisah dan bpffs dalam private mount namespace. Daemon fixture dimatikan dengan SIGKILL setelah kebijakan dikonfirmasi. Enam belas startup yang harus gagal mencakup kerusakan running, jurnal/model hilang atau rusak, cold startup dan injeksi fsync `EIO`/`ENOSPC`. Setiap kasus memeriksa ID kedua program XDP tetap sama, UDP 9000 diterima, UDP 9999 diblokir, HTTP 8080 dan DNS 53 berhasil. Terakhir, running yang hilang dipulihkan dari jurnal/model utuh.

Ini fault injection terisolasi, bukan disk penuh sungguhan, kehilangan daya, benchmark DDoS atau uji NIC fisik. Hasil: `build/storage-native-final/report.json` dan `build/storage-integrity-verification/report.json`.

```sh
cc -shared -fPIC -O2 -Wall -Wextra -Werror tests/fault_storage_sync.c -o build/fault_storage_sync.so -ldl
cc -shared -fPIC -O2 -Wall -Wextra -Werror tests/stall_config_sync.c -o build/stall_config_sync.so -ldl
make PROFILE=production install DESTDIR="$PWD/build/staging-storage/rootfs"
# Hanya sebagai root di network namespace kosong dan private mount namespace:
python3 -B tests/io_stall_live.py build/staging-storage/rootfs \
  --preload build/stall_config_sync.so --pinned --storage-faults \
  --storage-preload build/fault_storage_sync.so --artifacts build/storage-native-repro
```

## Dasar bukti

- [Linux fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html) membedakan sinkronisasi file/direktori serta mendokumentasikan `EIO` dan `ENOSPC`. Urutan persistensi dan penolakan aktivasi adalah keputusan rekayasa LAPIS.
- [RFC 1952 §2.3.1](https://www.rfc-editor.org/rfc/rfc1952.html#section-2.3.1) menggunakan CRC32 untuk mendeteksi korupsi gzip. RFC ini Informational. Format internal LAPIS tidak mengklaim kompatibilitas gzip.
- [RFC 6241 §8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4) mendefinisikan confirmed commit NETCONF. LAPIS mengadaptasi tujuan rollback tanpa menyediakan protokol NETCONF.
- [Rebello et al., USENIX ATC 2020](https://www.usenix.org/conference/atc20/presentation/rebello) meneliti kegagalan fsync pada filesystem dan aplikasi. Sumber sebelum 2021 ini dipilih karena langsung membahas kegagalan yang diuji. Hasil paper tidak membuktikan semua kegagalan filesystem sudah ditangani LAPIS.
- [LeBlanc et al., EuroSys 2023 §1](https://www.cs.utexas.edu/~vijay/papers/chipmunk-eurosys23.pdf) membahas crash consistency persistent-memory filesystem. Scope itu berbeda dari filesystem disk dan simulasi proses ini. LAPIS tidak menjalankan Chipmunk.
- [eBPF Docs: pinning](https://docs.ebpf.io/linux/concepts/pinning/) menjelaskan reference melalui bpffs. Pin bertahan pada lifetime kernel yang sama dan tidak menggantikan file persistensi setelah reboot.

Format penyimpanan ini tidak didasarkan pada klaim vendor NGFW. Tidak ada klaim kesetaraan mekanisme internal dengan produk tertentu.
