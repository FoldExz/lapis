# Inode, kapasitas dan kuota penyimpanan

## Temuan dan perubahan

Pengujian membuktikan bahwa COMMIT yang gagal menulis jurnal tidak mengaktifkan kandidat. CONFIRM yang sudah diterima kernel mempertahankan kebijakan baru dan mengulang penyimpanan file. Namun pelaporan storage hanya memakai kapasitas filesystem dan status logger. Kegagalan penulis konfigurasi tidak ikut dihitung.

Pada reproduksi kuota sebelum patch, COMMIT berstatus `failed`, tetapi storage konfigurasi hanya `warning` dengan 16.666.624 byte dan 246 inode masih tersedia. Error kuota tidak tersedia di API. Pemeriksaan checksum dan kapasitas tidak cukup untuk menjelaskan kegagalan penulisan tersebut.

Worker COMMIT dan CONFIRM sekarang memublikasikan errno dari transaksi file terakhir melalui satu variabel atomik. Error tidak dihapus ketika retry dimulai. Error baru dihapus setelah keseluruhan pekerjaan file berikutnya berhasil. Logger dan jalur paket tidak membaca state worker yang mutable. Loop kontrol membaca nilai atomik dan memformat respons API.

`GET storage json` menambahkan dua field pada record `config`:

```json
{"state":"error","persistence_errno":122,"persistence_error":"quota_exceeded"}
```

| Error | Nilai diagnostik | Pesan operator |
| --- | --- | --- |
| `EDQUOT` | `quota_exceeded` | Kuota penyimpanan terlampaui |
| `ENOSPC` | `no_space` | Kapasitas atau inode habis |
| `EROFS` | `read_only` | Filesystem hanya baca |
| `EACCES`, `EPERM` | `permission_denied` | Akses ditolak |
| `EIO` | `io_error` | Kegagalan I/O storage |
| Error lain | `write_failed` | Penulisan gagal |
| Berhasil | `none`, errno 0 | Tidak ada kegagalan transaksi file terakhir |

Error persistensi membuat state storage konfigurasi dan state agregat menjadi `error`, walaupun sampel kapasitas masih menunjukkan ruang kosong. Error terakhir bertahan selama masa hidup proses sampai pekerjaan file berikutnya berhasil. Tidak ada klaim bahwa perubahan kuota dapat diketahui sebelum penulisan dilakukan, atau bahwa histori error bertahan setelah proses diganti.

WebUI memvalidasi pasangan errno dan enum diagnostik. Angka boolean, errno di luar rentang, pasangan yang tidak cocok dan string bebas ditolak. Backend lama tanpa field baru tetap didukung. Respons tidak menyertakan path file atau pesan error bebas dari daemon.

Overview menampilkan penyebab pada baris Configuration. Halaman Commit menambahkan penyebab pada pesan persiapan gagal dan penyimpanan yang mengulang. Status Save retrying tetap terpisah dari Policy saved. Penambahan ini tidak mengubah urutan aktivasi, rollback, otorisasi atau logika retry.

## Pengujian

Empat fixture memakai Native XDP pada veth dengan client/server network namespace terpisah. Hanya konfigurasi yang ditempatkan pada mount tmpfs privat berukuran 16 MiB dengan maksimum 256 inode. Event log, audit, socket, artefak uji dan trigger fault berada di luar mount tersebut. Ini memisahkan kegagalan persistensi konfigurasi dari logger dan memungkinkan pemeriksaan status selama kegagalan.

| Skenario | Cara mencapai kegagalan | Pemeriksaan sebelum COMMIT dan CONFIRM |
| --- | --- | --- |
| Inode | Membuat file kosong sampai kernel mengembalikan `ENOSPC` | Inode tersedia 0, kapasitas byte masih ada |
| Kapasitas | Menulis filler sampai tmpfs mengembalikan `ENOSPC` | Kapasitas byte 0, inode masih ada |
| Kuota saat create | Interposisi `mkstemp` mengembalikan `EDQUOT` pada temporary konfigurasi | Kapasitas dan inode tetap tersedia |
| Kuota saat sync | Interposisi `fsync` mengembalikan `EDQUOT` pada temporary konfigurasi/model | Kapasitas dan inode tetap tersedia |

Kuota merupakan simulasi errno pada path fixture, bukan pengaturan atau pengukuran kuota per-user pada filesystem production. Inode dan kapasitas diuji dengan kegagalan kernel tmpfs yang nyata. Tidak ada mount host yang diisi atau diremount.

Setiap fixture memeriksa urutan berikut:

1. Kandidat menghapus UDP 9000 dan mengubah window 1000 menjadi 1200 ms.
2. COMMIT pada storage gagal berakhir `failed`, tanpa trial, perubahan generation atau perubahan running file. UDP 9000 masih diterima.
3. Setelah resource dipulihkan, operator mengulang COMMIT secara eksplisit dan kandidat aktif. Daemon tidak mengulang COMMIT gagal secara otomatis.
4. Resource dihabiskan kembali sebelum CONFIRM. Kernel mempertahankan kebijakan baru, sementara running file tetap lama dan API menunjukkan pending persistence beserta errno.
5. HTTP/DNS tetap berhasil, UDP 9999 tetap ditolak dan UDP 9000 mengikuti kebijakan pada fase tersebut.
6. Setelah resource tersedia, CONFIRM tersimpan otomatis. Error diagnostik menjadi 0 setelah penulisan berhasil. Storage dapat tetap `warning` karena mount kecil masih berada di bawah ambang kapasitas normal.
7. Proses fixture dimatikan dan dimulai lagi dengan pin yang sama. Kebijakan tersimpan pulih dengan window 1200 dan UDP 9000 tetap ditolak.

Empat fixture menghasilkan 32 transaksi HTTP dan 32 DNS yang berhasil. Test browser memeriksa Overview, Commit gagal, Save retrying dan pemulihan pada lebar 1280 dan 320 piksel. Regresi host, parser API dan ASan/UBSan/LeakSanitizer melengkapi pengujian tersebut.

Hasil gabungan tersedia di `build/storage-exhaustion-verification/report.json`, dengan laporan masing-masing fixture di `build/exhaustion-{inodes,bytes,quota-create,quota-sync}/report.json`. File pada mount tmpfs hilang setelah unmount; snapshot API dan laporan tetap tersimpan di luar mount. Pengujian ini tidak mengukur NIC fisik, kehilangan daya, persistensi tmpfs setelah reboot atau kegagalan gabungan konfigurasi dan audit pada volume yang sama.

## Reproduksi

Build interposer uji dan paket production:

```sh
cc -shared -fPIC -O2 -Wall -Wextra -Werror tests/fault_storage_sync.c -o build/fault_exhaustion.so -ldl
make PROFILE=production install DESTDIR="$PWD/build/staging-exhaustion/rootfs"
```

Dalam network namespace kosong dan private mount namespace, sebagai root:

```sh
python3 -B tests/io_stall_live.py build/staging-exhaustion/rootfs \
  --preload build/fault_exhaustion.so --pinned --exhaustion inodes \
  --artifacts build/exhaustion-inodes-repro
```

Ganti `inodes` dengan `bytes`, `quota-create` atau `quota-sync` untuk fixture lain. Helper menolak namespace yang memiliki interface/rute tambahan sebelum mulai. Interposer hanya digunakan oleh daemon fixture, melalui `LD_PRELOAD` dan prefix path konfigurasi khusus uji.

## Dasar bukti

[Dokumentasi kernel Linux 6.8 untuk tmpfs](https://docs.kernel.org/6.8/filesystems/tmpfs.html) mendokumentasikan batas `size` dan `nr_inodes` serta lifetime data di memori. Batas kecil dipilih agar pengujian terisolasi mempunyai biaya memori terbatas. Hasil tmpfs tidak dipakai sebagai bukti durability media disk.

[Linux write(2)](https://man7.org/linux/man-pages/man2/write.2.html) menjelaskan penulisan parsial serta `EDQUOT`/`ENOSPC`. [Linux open(2)](https://man7.org/linux/man-pages/man2/open.2.html) menjelaskan kegagalan pembuatan file. [Linux fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html) mendokumentasikan error sinkronisasi, termasuk alokasi yang tertunda. Karena itu pemeriksaan kapasitas bukan pengganti hasil operasi file.

[Rebello et al., USENIX ATC 2020](https://www.usenix.org/conference/atc20/presentation/rebello) meneliti respons filesystem dan aplikasi terhadap fsync yang gagal. Sumber sebelum 2021 ini dipakai karena langsung membahas kelas kegagalannya. Pengujian LAPIS tidak mereplikasi seluruh studi tersebut. Publikasi errno sampai sukses berikutnya dan pesan WebUI adalah keputusan rekayasa LAPIS.

[RFC 6241 §8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4) menjadi rujukan tujuan pemulihan confirmed commit. LAPIS memakai transaksi internal dan tidak menyediakan protokol NETCONF. Tidak ada perubahan format paket atau evaluasi model ML dalam patch ini.
