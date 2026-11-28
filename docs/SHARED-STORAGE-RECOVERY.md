# Pemulihan volume bersama dan kehilangan log

## Temuan

Logger sebelumnya mengembalikan status gagal ketika antrean produsen membuang record atau close stream gagal. Kegagalan penulisan pada konsumen tidak ikut menentukan hasil akhir jika stream sudah pulih sebelum shutdown.

Reproduksi awal kehilangan 88 event dan proses tetap keluar 0. Pada pengulangan dengan beban audit lebih besar, 107 event dan 101 audit record hilang; proses lama juga keluar 0. Counter kehilangan tersedia, tetapi kode exit menyatakan sukses.

## Perubahan

Callback record worker sekarang mengembalikan hasil pemrosesan record. Kegagalan memulai record, fwrite atau flush dicatat dalam flag atomik yang bertahan sampai lifecycle logger berakhir. Rotasi dapat mengganti dan menutup FILE lama, sehingga pemeriksaan setelah flush memakai counter kehilangan milik worker, bukan mengakses FILE yang mungkin sudah ditutup.

Shutdown yang berhasil mengosongkan antrean dan menutup file tetap mengembalikan `EIO` jika konsumen pernah kehilangan record. Daemon menerjemahkannya menjadi exit status 1 melalui jalur cleanup yang sudah ada. Kehilangan di antrean tetap diperiksa. Lifecycle logger baru dimulai tanpa histori flag proses sebelumnya.

Ini tidak membuat daemon berhenti segera saat log gagal. Logger tetap mencoba reopen, kebijakan tetap bekerja, dan operasi baru kembali diizinkan setelah audit pulih. Counter kehilangan tetap kumulatif; pemulihan tidak menciptakan kembali record yang hilang. Tidak ada tambahan instruksi BPF, perubahan format JSON API atau perubahan UI dalam patch ini.

## Pengujian volume bersama

`tests/io_stall_live.py --shared-storage --exhaustion bytes` menempatkan running config, history, jurnal/model, event log dan audit pada satu mount tmpfs privat 16 MiB. Socket kontrol, lease, WebUI dan laporan uji berada di luar mount. Opsi `inodes` menghabiskan batas 256 inode pada mount yang sama.

Kedua fixture menguji:

1. Kandidat menghapus UDP 9000 dan memakai window 1200 ms. Kebijakan awal mengizinkan UDP tersebut dan memakai window 1000 ms.
2. Volume dihabiskan setelah trial aktif. API storage harus menampilkan audit error. CONFIRM dan perubahan kebijakan baru ditolak karena audit tidak siap.
3. Pembacaan status, counter trafik, BLOCK/UNBLOCK dan ROLLBACK tetap tersedia. Dalam fase kedua, trial dibiarkan timeout untuk menguji rollback otomatis pada kondisi yang sama.
4. Rollback memulihkan service UDP 9000 dan window 1000 ms tanpa mengganti running file yang sudah valid. UDP 9999 tetap ditolak.
5. Setelah filler dibuang, logger pulih otomatis. DISCARD menghasilkan audit JSON baru yang valid. COMMIT/CONFIRM berikutnya berhasil menyimpan kebijakan baru dengan window 1300 ms.
6. HTTP/DNS berhasil sepanjang lima fase pengamatan. Kode exit harus sesuai kehilangan yang benar-benar terjadi.

Hasil akhir pada kernel `6.8.0-149-generic`:

| Skenario | Event hilang | Audit hilang | Exit |
| --- | ---: | ---: | ---: |
| Kapasitas penuh | 110 | 101 | 1 |
| Inode penuh | 0 | 0 | 0 |

Jumlah kehilangan bergantung pada durasi kegagalan dan bukan ukuran performa. Inode penuh tidak otomatis menggagalkan append pada file yang sudah terbuka. Karena itu fixture inode tidak dipaksa menghasilkan kehilangan atau exit gagal. Penolakan perubahan saat audit filesystem penuh tetap berlaku.

Dua fixture menghasilkan total 20 transaksi HTTP dan 20 DNS yang berhasil. Paket production juga lulus 16 alur integrasi, termasuk status shutdown setelah fault logging yang disengaja. Unit logger mengisolasi kehilangan pada event dan audit secara terpisah, dengan cache metadata sehat dan tanpa antrean overflow. ASan/UBSan/LeakSanitizer memeriksa unit serta regresi control plane.

Laporan gabungan: `build/shared-storage-verification/report.json`. Laporan Native XDP: `build/shared-{bytes,inodes}-final/report.json`. Reproduksi sebelum patch: `build/shared-baseline2-bytes/report.json`. Hasil baseline memang `FAIL` karena menunjukkan celah yang kemudian ditutup.

## Cakupan dan batas

Pengujian menggunakan Native XDP, veth, network namespace kosong dan private mount namespace. Kondisi penuh berasal dari kernel tmpfs, tanpa memenuhi disk host. Data pada tmpfs hilang setelah unmount; snapshot dan laporan berada di luar mount. Pengujian tidak membuktikan durability disk fisik, kehilangan daya atau kapasitas NIC.

Percobaan tambahan `mount -o remount,ro` pada volume fixture ditolak dengan `EBUSY` karena ada file yang terbuka untuk menulis. Ini batas metode pengujian, bukan hasil PASS untuk transisi read-only. Log percobaan dipertahankan dalam laporan gabungan; opsi fixture yang disediakan hanya inode dan kapasitas penuh. Tidak ada pemaksaan remount atau perubahan mount host.

API dapat mengetahui kegagalan audit setelah sampling atau percobaan penulisan. Audit yang diterima antrean memori bukan bukti persistensi disk. Patch ini tidak menjanjikan zero loss atau audit yang durable sebelum setiap perubahan. Lihat [kontrak logging asinkron](ASYNC-LOGGING.md) dan [kegagalan konfigurasi terpisah](STORAGE-EXHAUSTION.md).

## Dasar teknis

[fflush(3)](https://man7.org/linux/man-pages/man3/fflush.3.html) mendokumentasikan kegagalan flush dan menjelaskan bahwa keberhasilan flush buffer libc belum berarti fsync ke media. [ferror(3)](https://man7.org/linux/man-pages/man3/clearerr.3.html) menjelaskan indikator error stream. Mengganti stream dapat memulihkan penulisan berikutnya; keputusan mempertahankan histori kehilangan untuk exit status adalah rancangan LAPIS.

[RFC 5424 §8.5](https://www.rfc-editor.org/rfc/rfc5424.html#section-8.5) membahas tradeoff blocking dan kehilangan log yang perlu diketahui penerima/operator. LAPIS memakai JSONL lokal, bukan protokol syslog. [RFC 6241 §8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4) menjadi rujukan tujuan rollback saat confirmed commit tidak dikonfirmasi; LAPIS tidak menyediakan NETCONF.

[mount(2), EBUSY](https://man7.org/linux/man-pages/man2/mount.2.html) mendokumentasikan penolakan remount read-only saat file masih terbuka untuk menulis. Temuan ini membatasi klaim metode pengujian read-only di atas.
