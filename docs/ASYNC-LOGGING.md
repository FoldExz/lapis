# Penulisan log asinkron

## Masalah dan batas perubahan

Pengujian sebelumnya menahan satu `fflush` selama 20 detik. XDP dan rollback kernel tetap bekerja, tetapi loop kontrol ikut tertahan. Kini worker audit memiliki antrean, wakeup, rotasi, dan sampel filesystem sendiri. Worker event menangani I/O event dan sampel filesystem konfigurasi. Loop kontrol memformat record ke buffer memori dengan ukuran tetap dan memasukkannya ke antrean.

Perubahan ini mencakup event log, audit log, rotasi, reopen, serta pengukuran filesystem untuk API storage. Pembukaan awal log dan I/O startup tetap sinkron. [Persiapan COMMIT](ASYNC-COMMIT.md) serta [finalisasi CONFIRM](ASYNC-CONFIRMATION.md) memakai worker tersendiri. Jaminan responsivitas logger berlaku setelah startup. Gangguan filesystem seluruh sistem memerlukan pengujian tersendiri.

## Kepemilikan dan kapasitas

| Bagian | Pemilik | Batas |
| --- | --- | --- |
| Pemformatan record | Loop kontrol | 8.192 byte per record |
| Antrean event | Satu produsen dan satu konsumen | 256 record, termasuk record yang sedang ditulis |
| Antrean audit | Satu produsen dan satu konsumen | 128 record, termasuk record yang sedang ditulis |
| Penulisan dan metadata filesystem | Worker | Satu record audit lalu satu event setiap iterasi |
| Cache statistik | Worker menulis, loop kontrol membaca | Salinan tetap untuk tiga sumber storage |

Payload antrean memakai 3 MiB. Metadata, dua buffer pemformatan dan stack worker memiliki biaya tambahan. Kapasitas dan ambang waktu dalam dokumen ini merupakan keputusan rekayasa LAPIS.

Loop kontrol tidak memperluas antrean ketika konsumen lambat. Slot tetap terpakai sampai worker selesai memproses record, sehingga produsen tidak dapat menimpa record yang masih berada dalam syscall. FIFO berlaku pada masing-masing antrean. Urutan global antara file event dan audit tidak dijanjikan.

Produsen menerbitkan head dengan release setelah menyalin payload. Konsumen membaca head dengan acquire dan baru menerbitkan tail setelah I/O selesai. Desain ini membutuhkan satu produsen, yaitu loop kontrol daemon. [Draf C11 N1570, §7.17.3 dan §7.17.7](https://www.open-std.org/jtc1/sc22/wg14/www/docs/n1570.pdf)

Stream pemformatan memakai `fopencookie` tanpa buffer stdio tambahan. Callback hanya menyalin ke buffer tetap. Record yang melebihi batas dibuang seluruhnya dan dihitung satu kali. Callback write mengembalikan nol saat gagal, sesuai kontrak GNU. [fopencookie(3)](https://man7.org/linux/man-pages/man3/fopencookie.3.html)

Worker menerima pemberitahuan melalui `eventfd` nonblocking dan memeriksa pekerjaan setiap paling lama 250 ms. EAGAIN pada pemberitahuan tidak memblokir produsen. Worker juga memeriksa antrean sebelum menunggu kembali. [eventfd(2)](https://man7.org/linux/man-pages/man2/eventfd.2.html)

## Audit dan kehilangan record

Record audit menyimpan UID, PID, waktu, aksi dan hasil saat loop kontrol memformatnya. Worker tidak membaca konteks actor yang sudah berubah. Antrean audit memiliki kapasitas sendiri sehingga event yang memenuhi antrean tidak memakai slot audit.

SET, STAGE, COMMIT, CONFIRM, ATTACH, DELETE-REVISION dan VALIDATE memerlukan worker yang merespons, metadata audit yang tersedia, storage audit tanpa error, serta sedikitnya sembilan slot audit kosong. Delapan slot disisakan untuk operasi internal dan pemulihan. Penolakan terjadi sebelum operasi dijalankan.

Pembacaan status dan perintah pemulihan tetap tersedia. ROLLBACK, DETACH, DISCARD, BLOCK dan UNBLOCK dapat berjalan saat audit tertunda. Perintah pemulihan yang sangat banyak masih dapat memenuhi antrean audit; kehilangan record tetap dihitung. Kapasitas berbatas tidak menjamin penyimpanan tanpa kehilangan saat gangguan berlangsung tanpa batas.

Penerimaan record ke antrean menyatakan penerimaan ke memori. Penerimaan tersebut tidak menyatakan bahwa record sudah ditulis atau telah dipersistensikan dengan fsync. Persistensi konfigurasi tetap mengikuti transaksi yang ada.

`dropped_records` menggabungkan kehilangan pada produsen dan kegagalan penulisan pada worker. Counter tetap kumulatif setelah pemulihan. Health record membaca salinan counter yang sama dengan API, sehingga evaluasi tidak mengabaikan kehilangan pada antrean. Shutdown menghasilkan status gagal jika antrean pernah membuang record, termasuk record terakhir yang mungkin tidak sempat dilaporkan melalui log.

Kehilangan pada konsumen disk juga diingat sampai shutdown, meskipun reopen sudah berhasil dan cache storage kembali sehat. Callback record melaporkan loss langsung ke logger; pemeriksaan akhir tidak bergantung pada interval sampling. Lihat [pengujian volume bersama](SHARED-STORAGE-RECOVERY.md) untuk reproduksi exit 0 yang salah sebelum perbaikan dan hasil setelahnya.

## Kesehatan dan WebUI

Setiap worker memublikasikan snapshot sink miliknya sekitar sekali per detik. Mutex melindungi penyalinan snapshot dan tidak mencakup I/O. Loop kontrol memakai trylock dan dapat memakai salinan sebelumnya. Pemeriksaan kesiapan audit memakai umur sampel, keterlambatan worker, dan kapasitas antrean audit. Stall pada filesystem event atau konfigurasi tidak mengubah kesiapan audit selama filesystem audit tetap responsif.

API storage menambahkan `queued_records`, `queue_capacity`, `worker_lag_ms` dan `sample_age_ms`. Umur snapshot menyertai angka kapasitas agar cache yang lama terlihat. Worker yang tidak membuat kemajuan selama dua detik menghasilkan `logging=degraded`. Antrean penuh menghasilkan storage error. XDP health tetap dinilai secara terpisah.

WebUI memperlihatkan jumlah record yang dibuffer, keterlambatan writer dan umur sampel. API tetap menyediakan counter paket ketika logger tertunda. Setelah worker pulih, antrean dikosongkan dan state kembali normal. Counter kehilangan tetap tersedia.

## Reopen, rotasi dan shutdown

SIGHUP menjadwalkan reopen pada worker. Audit mencatat permintaan sebagai queued. Hasil operasinya terlihat pada counter dan status storage. Setiap worker membuka dan merotasi log relatif ke direktori yang dibuka saat startup. Pemeriksaan regular file, hard link, dan identitas inode tetap berlaku. Pemindahan nama atau penggantian symlink direktori log perlu restart agar daemon membuka direktori baru. Batas ukuran tetap 50 MiB untuk event dan 10 MiB untuk audit, dengan empat arsip masing-masing.

Saat shutdown, daemon menghentikan produsen paket dan melepaskan attachment sesuai lifecycle yang ada. Kedua worker berbagi deadline dua detik untuk mengosongkan antrean dan menutup stream. Jika salah satu worker belum selesai, daemon melanjutkan cleanup lalu memakai `_Exit`, sehingga cleanup stdio pada main thread tidak menunggu lock worker. Waktu berhenti untuk kegagalan kernel yang uninterruptible belum dijamin oleh pengujian ini.

Deadline trial dan rollback kernel tetap bekerja saat worker tertahan. Penerapan confirmed commit pada LAPIS merupakan pilihan implementasi yang mengikuti tujuan pemulihan konfigurasi pada [RFC 6241 §8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4).

## Pengujian

- `tests/async_log_test.c` memeriksa FIFO, batas dua antrean, overflow, record terlalu panjang, flush berulang, reopen, kegagalan close dan deadline shutdown.
- `tests/io_stall_live.py` menahan flush event selama 20 detik pada Inline native XDP. API harus merespons kurang dari satu detik, transaksi HTTP/DNS berhasil, perubahan tanpa audit ditolak, BLOCK dan UNBLOCK tetap bekerja, serta rollback kernel memulihkan trial.
- Opsi `--overflow` menahan flush selama 45 detik. Antrean event harus penuh tanpa bertambah ukurannya. Kehilangan event harus terlihat, audit tetap utuh, dan proses mengembalikan status gagal saat shutdown karena kehilangan antrean.
- `tests/staging_live.py` memeriksa kegagalan tulis, rotasi, recovery, transaksi dan WebUI pada paket production.
- Pemeriksaan browser mencakup buffer logging dan pemulihan pada lebar 1280 serta 320 piksel.

Hasil namespace menunjukkan fungsi pada kernel dan beban yang diuji. Hasil tersebut tidak mengukur kapasitas NIC fisik. ThreadSanitizer tidak dapat berjalan pada layout memori lingkungan ini. Keterbatasan tersebut tetap dicatat bersama hasil pemeriksaan memori dan UB.
