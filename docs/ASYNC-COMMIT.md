# Persiapan jurnal COMMIT asinkron

## Masalah dan tujuan

COMMIT sebelumnya menulis jurnal model dan konfigurasi sebelum aktivasi pada loop kontrol. Fsync yang lambat menahan status dan perintah operator. Worker menulis jurnal dan menyiapkan slot yang belum aktif. Kebijakan running tetap aktif sampai loop kontrol menyelesaikan pemeriksaan dan menjalankan ARM.

Perubahan mencakup COMMIT setelah startup. Pembacaan history untuk memilih revisi, alokasi nomor revisi, validasi awal, ATTACH dan I/O startup masih sinkron. Gangguan filesystem seluruh sistem tetap berada di luar jaminan responsivitas yang diuji.

## Dasar dan batas rujukan

| Jenis bukti | Dasar yang dipakai | Penerapan pada LAPIS |
| --- | --- | --- |
| Standar | [RFC 6241 §8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4) menjelaskan confirmed commit dan rollback ketika konfirmasi tidak diterima. | Timer LAPIS dimulai ketika trial diaktifkan, setelah jurnal tersimpan. LAPIS tidak mengimplementasikan protokol NETCONF. |
| Dokumentasi Linux | [fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html) menjelaskan blocking dan kebutuhan fsync direktori untuk entri nama file. | Worker mempertahankan fsync file, rename dan fsync direktori pada jalur jurnal yang sudah ada. |
| Dokumentasi kernel | [Linux 6.8 map-in-map](https://docs.kernel.org/6.8/bpf/map_of_maps.html) menjelaskan pembaruan outer map dari userspace. | Pembuatan/publikasi map serta perintah ARM tetap dimiliki loop kontrol. Worker tidak mengakses BPF. |
| Dokumentasi vendor | PAN-OS mendokumentasikan commit sebagai pekerjaan dengan status dan identitas, serta pembatalan melalui Task Manager. [Commit configuration changes](https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/use-the-cli/commit-configuration-changes), [Task Manager, PAN-OS 11.1](https://docs.paloaltonetworks.com/ngfw/help/11-1/web-interface-basics/task-manager) | LAPIS menyediakan satu pekerjaan persiapan dan pembatalan yang terikat generation draft. Kapasitas antrean maupun implementasi vendor tidak disalin atau diasumsikan. |
| Penelitian primer | [LeBlanc et al., Chipmunk, EuroSys 2023, §1](https://www.cs.utexas.edu/~vijay/papers/chipmunk-eurosys23.pdf) membedakan asumsi crash consistency filesystem disk dan persistent memory, serta menguji state pemulihan. | Ini mendasari pembatasan klaim pengujian. LAPIS belum diuji dengan Chipmunk atau perangkat persistent memory. Keberhasilan syscall dan restart proses tidak membuktikan seluruh perilaku saat kehilangan daya. |

Satu worker, batas persiapan 60 detik, penolakan mutasi selama persiapan dan tidak adanya retry otomatis COMMIT merupakan keputusan rekayasa LAPIS.

## State dan urutan operasi

1. Loop memeriksa sintaks, generation draft, kebutuhan TCP probe, konfigurasi dan kesehatan runtime. Loop memilih metadata revisi yang diusulkan menggunakan history yang ada.
2. Metadata running dipertahankan. Loop menyalin kandidat, service kandidat, konfigurasi running, service running, metadata lama dan baru, model generation serta transaksi kernel ke satu payload tetap.
3. Setelah thread berhasil dimulai, generation draft dinaikkan untuk mengidentifikasi pekerjaan ini. COMMIT mengembalikan `OK preparing-commit`.
4. Worker membersihkan jurnal yang tidak diperlukan secara best effort dengan generation yang dilindungi secara eksplisit. Worker menyimpan snapshot running bila belum ada, menyiapkan model/bundle dari salinannya, lalu menyimpan file jurnal model dan konfigurasi.
5. Worker membaca ulang route kernel. Jika masih cocok, worker menahan FD bundle dan inner block lama, menunggu pembaca yang memakai slot lama, lalu menyiapkan map di slot staging. Loop mengambil hasil dengan `pthread_tryjoin_np`.
6. Jika dibatalkan, kedaluwarsa atau gagal, loop tidak mengaktifkan slot. Kandidat tetap tersedia untuk diperiksa dan dicoba ulang melalui COMMIT baru.
7. Untuk pekerjaan yang berhasil, loop memeriksa generation draft/running, kesehatan runtime, kapasitas audit dan transaksi kernel. Transaction ID, state, active/fallback generation, current/fallback/retired slot dan route harus masih cocok dengan snapshot awal.
8. Loop merekonsiliasi service, memeriksa attachment, kemudian menjalankan ARM dengan deadline baru. Durasi trial dihitung mulai dari aktivasi tersebut.
9. Setelah ARM dan TCP probe berhasil, metadata running serta status trial diperbarui. Operator kemudian dapat melakukan CONFIRM atau membiarkan trial rollback.

CONFIRM tetap memakai [worker finalisasi tersendiri](ASYNC-CONFIRMATION.md). Persiapan dan finalisasi konfigurasi tidak berjalan bersamaan karena mutasi baru ditolak selama masing-masing fase pending. Worker logger tetap terpisah.

Worker memakai payload, FD map, dan path konfigurasi yang disalin atau ditetapkan sebelum thread dimulai. Setelah join, loop mengambil FD yang ditahan dan melepaskannya setelah rebalancing atau saat shutdown. Audit penerimaan dan hasil akhir menyimpan konteks UID/PID permintaan awal. Permintaan status yang kebetulan mengambil hasil worker tidak menjadi actor commit.

Tidak ada perubahan pada parser paket atau jumlah lookup dataplane. Pernyataan ini menjelaskan lingkup kode, bukan hasil benchmark throughput.

## Kontrak status dan pembatalan

| Respons atau field | Arti |
| --- | --- |
| `OK preparing-commit` | Persiapan diterima. Trial belum dinyatakan aktif. |
| `commit_preparing=1 commit_preparation=writing` | Worker sedang menyiapkan jurnal. |
| `commit_preparation=cancelling` | Pembatalan diterima. Worker sedang diselesaikan tanpa aktivasi. |
| `commit_generation` | Generation draft yang mengidentifikasi pekerjaan persiapan. |
| `commit_preparation_age_ms` | Umur persiapan saat masih pending. |
| `commit_preparing=0 commit_preparation=failed` | Persiapan atau pemeriksaan aktivasi gagal. Kebijakan running sebelumnya tetap berlaku. |
| `commit_preparation=cancelled` atau `timeout` | Pekerjaan berakhir tanpa aktivasi karena dibatalkan atau melewati batas waktu. |
| `pending_confirm=1` | Trial sudah aktif. Field `confirm_remaining_s` sekarang merupakan sisa waktu konfirmasi. |

Klien harus menunggu `pending_confirm=1` sebelum menganggap trial aktif. Respons sinkron lama `OK committed-confirmed` tetap dapat muncul pada fixture host yang tidak mengaktifkan worker. Helper pengujian menerima kedua respons dan menunggu status aktivasi.

`CANCEL-COMMIT IF <commit_generation>` membatalkan pekerjaan yang sesuai. WebUI memakai bentuk ini agar halaman lama tidak membatalkan pekerjaan berikutnya. CLI root juga dapat memakai `CANCEL-COMMIT` langsung. Pembatalan diterima sebelum pengambilan completion pada dispatch perintah tersebut. Trial yang sudah diaktifkan memerlukan ROLLBACK.

Pembatalan tidak memaksa thread keluar dari syscall file. State tetap cancelling sampai worker di-join. Kandidat tidak akan diaktifkan sesudahnya. Jika umur persiapan mencapai 60 detik sebelum aktivasi, pekerjaan juga ditandai batal. Mutasi tetap dibatasi selama writer masih hidup.

SET, STAGE, COMMIT, ATTACH, DETACH, DELETE-REVISION dan DISCARD ditolak selama persiapan. Status, counter dan BLOCK/UNBLOCK tetap dapat digunakan. Kegagalan COMMIT tidak dicoba ulang otomatis karena aktivasi jauh setelah permintaan awal dapat mengejutkan operator. CONFIRM memiliki kontrak retry tersendiri untuk kebijakan yang sudah dikonfirmasi kernel.

WebUI menampilkan Preparing dan tombol Cancel preparation. UI tidak menampilkan countdown atau tombol CONFIRM sebelum aktivasi. Panel juga membedakan cancelling, cancelled, failed dan trial aktif. Editor kandidat menunggu persiapan berakhir.

## Shutdown dan pemulihan

Shutdown tidak mengaktifkan pekerjaan yang belum selesai. Worker mendapat waktu dua detik. Jika belum selesai, daemon melepas attachment, mengembalikan status gagal dan memakai `_Exit`. Lock konfigurasi dipertahankan sampai proses keluar jika writer mungkin masih berjalan.

Jurnal yang belum di-ARM tidak menjadi kebijakan running hanya karena file model atau file sementara sudah dibuat. Recovery menggunakan pointer konfigurasi confirmed dan protokol jurnal yang sudah ada. File orphan dapat dibersihkan pada persiapan atau startup berikutnya.

## Verifikasi

- Tes host memeriksa pembatalan terikat generation, kegagalan input model di worker, penolakan completion untuk transaksi kernel yang berubah dan deadline trial yang dimulai setelah aktivasi.
- Native XDP dengan veth terisolasi menahan fsync jurnal konfigurasi selama 20 detik. Status harus merespons kurang dari satu detik, service lama tetap berjalan, port yang dilarang tetap ditolak dan timer belum dimulai.
- Setelah fsync selesai, trial lima detik harus memperoleh sedikitnya 3,5 detik sisa waktu pada pengamatan pertama, kemudian rollback.
- Varian cancellation dan EIO harus berakhir tanpa mengaktifkan kandidat. HTTP dan DNS terus diperiksa selama masing-masing run.
- Varian `--preparation --timeout-preparation` menahan fsync 65 detik. Pada detik ke-61 state harus cancelling, dan sesudah writer selesai state harus timeout tanpa aktivasi. HTTP/DNS diperiksa selama 80 detik.
- Varian SIGTERM saat writer tertahan harus berhenti dalam kurang dari lima detik dengan exit gagal, melepas XDP dan memuat kebijakan confirmed ketika daemon baru dimulai.
- Browser memeriksa preparing, cancelling, cancelled, failed dan transisi ke trial pada 1280 dan 320 piksel. Regresi CONFIRM dan tes API juga dijalankan.

Hasil gabungan disimpan di `build/commit-journal-verification/report.json`. Uji ini tidak mengukur kapasitas NIC fisik, kehilangan daya nyata, seluruh kegagalan filesystem atau task kernel uninterruptible. Pemeriksaan ASan/UBSan/LSan tidak menggantikan pemeriksaan race; ThreadSanitizer belum dapat berjalan pada layout memori lingkungan ini.
