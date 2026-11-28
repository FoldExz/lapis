# Penyimpanan konfirmasi asinkron

## Masalah dan cakupan

CONFIRM sebelumnya menjalankan penulisan konfigurasi, fsync dan penyimpanan snapshot revisi pada loop kontrol. Ketika fsync tertahan, status dan perintah berikutnya ikut menunggu. Perubahan ini memindahkan finalisasi file CONFIRM ke satu worker dengan satu pekerjaan yang aktif.

Persiapan jurnal COMMIT sebelum aktivasi sekarang memakai [worker persiapan COMMIT](ASYNC-COMMIT.md). I/O startup, pembacaan daftar revisi dan alokasi revisi masih sinkron. Responsivitas yang diuji dalam dokumen ini berlaku saat fsync file konfigurasi pada CONFIRM tertunda. Gangguan filesystem seluruh sistem belum diuji.

## Dasar rancangan

[RFC 6241 §8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4) menjelaskan confirmed commit dan pemulihan konfigurasi ketika konfirmasi tidak diterima. LAPIS memakai transaksi kernel dengan tujuan pemulihan serupa. LAPIS tidak menyediakan protokol NETCONF. Pemisahan konfirmasi kernel dari status penyimpanan merupakan keputusan rekayasa LAPIS.

Linux dapat memblokir pemanggil fsync sampai perangkat melaporkan penyelesaian. Persistensi entri direktori membutuhkan fsync direktori secara terpisah. [fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html)

Penggantian nama file dengan rename mengganti tujuan secara atomik terhadap pembaca nama file. Rancangan LAPIS mempertahankan urutan file sementara, fsync file, rename, lalu fsync direktori. Atomic rename sendiri tidak membuktikan seluruh transaksi tahan terhadap kehilangan daya. [rename(2)](https://man7.org/linux/man-pages/man2/rename.2.html), [fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html)

## Urutan dan kepemilikan

1. COMMIT menyiapkan jurnal sebelum memasang trial. Status persiapannya dijelaskan dalam [kontrak COMMIT](ASYNC-COMMIT.md).
2. CONFIRM memeriksa transaksi, kesehatan attachment dan kebutuhan TCP probe sebagaimana sebelumnya. Kernel menetapkan transaksi menjadi confirmed.
3. Loop kontrol menonaktifkan deadline konfirmasi dan membuat salinan tetap konfigurasi, service, metadata revisi dan generation ID.
4. Worker menulis konfigurasi dari salinan tersebut. Worker juga menyimpan snapshot revisi bila diperlukan dan menjalankan retensi history dengan nomor revisi yang dilindungi secara eksplisit.
5. Loop kontrol mengambil hasil worker tanpa blocking join. Sebelum menerbitkan metadata aktif, loop memeriksa bahwa generation ID, transaction ID dan state confirmed masih cocok dengan pekerjaan tersebut.
6. Setelah file berhasil disimpan dan metadata aktif berhasil diperbarui, loop menghapus pending confirmation serta memperbarui versi draft.

Worker hanya mengakses file dan salinan pekerjaannya. Worker tidak memanggil BPF dan tidak membaca konfigurasi running yang dapat berubah. Path konfigurasi ditetapkan saat startup dan tetap selama daemon berjalan. Atomik release/acquire menerbitkan penyelesaian. Loop tidak menulis ulang payload sampai worker selesai dan berhasil di-join.

Satu pekerjaan membatasi penggunaan memori dan jumlah thread. Tidak ada antrean pekerjaan konfigurasi yang dapat tumbuh ketika disk lambat. Worker log memakai thread tersendiri sehingga fsync konfigurasi yang tertahan tidak menahan penulisan log pada fixture pengujian ini.

## Kontrak CLI dan WebUI

| Hasil atau field | Arti |
| --- | --- |
| `OK confirmed persistence=pending` | Kernel menerima konfirmasi. Penyimpanan belum selesai. |
| `pending_confirm=1 confirm_recovery=saving` | Finalisasi konfigurasi masih berlangsung, termasuk ketika deadline sudah nol. |
| `persistence=writing` | Worker sedang menyimpan file. |
| `persistence=finishing` | Penulisan selesai dan hasilnya sedang diselesaikan oleh loop kontrol. |
| `persistence=retrying` | Penyimpanan gagal dan percobaan ulang diperlukan. |
| `pending_confirm=0 persistence=idle` | Penyimpanan dan publikasi metadata aktif selesai. |
| `persistence_age_ms` | Umur percobaan penyimpanan saat ini, bukan umur total seluruh retry. |

Klien yang memerlukan hasil tersimpan harus menunggu `pending_confirm=0`. Respons penerimaan CONFIRM dengan `persistence=pending` belum menjadi bukti persistensi file. WebUI menampilkan “Saving configuration” dan pesan retry bila perlu. Pesan “Policy saved” muncul setelah status pending selesai dengan generation yang sama.

SET, STAGE, COMMIT, ATTACH, DELETE-REVISION dan DISCARD ditolak selama penyimpanan pending. Penolakan mencegah pekerjaan lama tercampur dengan revisi atau draft baru. Pembacaan status dan BLOCK/UNBLOCK tetap dapat berjalan. Pembatasan transaksi yang sudah ada tetap berlaku pada DETACH dan ROLLBACK. Konfirmasi kernel yang sudah terminal tidak diubah menjadi trial baru ketika penulisan gagal.

## Gagal, retry dan shutdown

Kegagalan file atau pembuatan thread mempertahankan status pending. Percobaan ulang memiliki jeda sedikitnya satu detik setelah kegagalan dikumpulkan. Frekuensi permintaan status tidak dapat membuat percobaan tanpa jeda. Percobaan ulang memakai konfigurasi confirmed yang sama karena mutasi konfigurasi ditolak selama pending.

Kegagalan publikasi metadata kernel juga mempertahankan pending. Loop mencoba menyelesaikannya tanpa menulis ulang file yang sudah berhasil disimpan. Hasil pekerjaan untuk transaction atau generation yang berbeda ditolak dengan ESTALE.

Saat shutdown, worker mendapat waktu dua detik untuk selesai. Timeout atau penyimpanan yang belum selesai menghasilkan exit gagal. Daemon menyelesaikan cleanup lalu memakai `_Exit` pada jalur gagal, sehingga cleanup stdio tidak menunggu lock I/O worker. Batas tersebut tidak menjanjikan penghentian task kernel yang uninterruptible. Recovery startup tetap menggunakan jurnal transaksi yang sudah ada.

## Pengujian dan batas bukti

- `tests/control_plane_host.c` menguji kegagalan snapshot history, retry, penolakan mutasi selama pending, dan penolakan completion dengan transaction ID yang berubah.
- `tests/io_stall_live.py --confirmation` memakai native XDP di namespace terisolasi. Fixture `tests/stall_config_sync.c` menahan satu fsync file konfigurasi sementara selama 20 detik.
- Uji tersebut memeriksa respons CONFIRM dan API kurang dari satu detik, pointer konfigurasi lama tetap utuh sebelum fsync selesai, HTTP/DNS tetap berhasil, port yang ditolak tetap ditolak, dan kebijakan confirmed tetap aktif setelah deadline trial semula lewat.
- Setelah pending selesai, daemon dihentikan dan proses baru memuat file yang sama. Konfigurasi, HTTP/DNS dan penolakan port diperiksa lagi.
- Opsi `--confirmation --stop-while-saving` mengirim SIGTERM sebelum fsync dilepas. Exit harus gagal dalam waktu kurang dari lima detik, pointer konfigurasi lama tetap utuh, dan attachment XDP dilepas. Run `build/confirmation-shutdown-01/report.json` berhenti sekitar 2,02 detik dengan exit 1 sesuai harapan.
- `tests/confirmation_browser.py` memeriksa status menunggu, menyimpan, retry dan tersimpan pada lebar 1280 dan 320 piksel, tanpa horizontal overflow atau error JavaScript.

Run `build/confirmation-sync-stall-01/report.json` menghasilkan ACK CONFIRM sekitar 2,4 ms dan snapshot WebUI sekitar 3,1 ms selama penahanan fsync 20 detik. Sebanyak 40 transaksi HTTP dan 40 DNS berhasil, termasuk pemeriksaan setelah restart. Lima probe port yang dilarang ditolak, dan daemon berhenti dengan status nol. Hasil verifikasi gabungan ada di `build/confirmation-persistence-verification/report.json`.

Restart pada run tersebut dilakukan setelah penyimpanan selesai. [Pengujian crash recovery](CRASH-RECOVERY.md) kini mencakup SIGKILL ketika fsync konfigurasi atau history tertahan. Kehilangan daya nyata, seluruh kombinasi filesystem gagal, kapasitas NIC fisik dan beban produksi belum tercakup. Hasil ini tidak menjadi klaim bahwa seluruh I/O konfigurasi sudah asinkron.
