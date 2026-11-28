# Pemulihan proses dan attachment Inline

Pemeriksaan file kosong, terpotong atau rusak pada jalur ini dijelaskan dalam [integritas penyimpanan](STORAGE-INTEGRITY.md).

## Temuan dan perubahan

Uji SIGKILL menemukan dua masalah. File sementara konfigurasi dan history tertinggal setelah restart. Pada Inline, link XDP yang hanya dimiliki proses juga lepas ketika daemon mati, sehingga probe port terlarang lolos sebelum proses pengganti berjalan.

Ada pula kesalahan urutan startup. Permintaan dengan pasangan interface tertukar dapat menerbitkan startup override sebelum pemulihan menolak binding tersebut. Reproducer mengubah window menjadi 1800 ms walaupun pasangan interface ditolak. Validasi binding sekarang mendahului pemulihan generation dan publikasi override.

Launcher lokal sekarang memakai `--pin-dir /sys/fs/bpf/lapis/local-abi10`. Namespace ini terpisah dari service production dan dapat diatur melalui `LAPIS_LOCAL_PIN_DIR`. Kedua link Inline dipin ketika `--pin-dir` digunakan. Proses baru memvalidasi dan mengadopsi link yang masih melindungi trafik. Startup juga membersihkan file sementara yang ditinggalkan proses sebelumnya.

## Dasar rancangan

Lifetime objek BPF bergantung pada reference yang masih menahannya. Pin di bpffs menambahkan reference agar objek dapat digunakan oleh proses berikutnya. [Linux bpf(2)](https://man7.org/linux/man-pages/man2/bpf.2.html), [eBPF Docs: pinning](https://docs.ebpf.io/linux/concepts/pinning/)

Adopsi LAPIS memakai `BPF_LINK_UPDATE` dengan program lama yang diharapkan, melalui `BPF_F_REPLACE` dan `old_prog_fd`. Kontrak field tersebut diperiksa pada [header UAPI terpasang](/usr/include/linux/bpf.h:1713). Skema map dan ABI tetap diperiksa oleh jalur reuse yang sudah ada. Tidak ada lookup atau instruksi tambahan pada dataplane dari perubahan ini.

Tujuan rollback mengikuti confirmed commit pada [RFC 6241 §8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4). LAPIS tidak menyediakan protokol NETCONF. Pemilihan snapshot dan perilaku first attach merupakan keputusan rekayasa LAPIS.

Fsync file dan fsync direktori mempunyai cakupan berbeda. SIGKILL proses juga berbeda dari kehilangan daya. [fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html) menjelaskan kebutuhan fsync direktori. [Chipmunk, EuroSys 2023, §1](https://www.cs.utexas.edu/~vijay/papers/chipmunk-eurosys23.pdf) membedakan kontrak crash consistency filesystem disk dan persistent memory. Pengujian LAPIS di sini tidak menjalankan Chipmunk atau mensimulasikan kerusakan perangkat penyimpanan.

## Pemilihan konfigurasi setelah SIGKILL

Dalam pengujian, kebijakan lama memakai window 1000 ms dan mengizinkan UDP 9000. Kandidat memakai window 1200 ms dan menghapus service UDP tersebut. UDP 9999 tetap dilarang pada kebijakan lama maupun baru.

| Titik proses dimatikan | Tanpa pins | Dengan pins pada kernel yang sama |
| --- | --- | --- |
| COMMIT menulis jurnal, sebelum ARM | Kebijakan lama | Kebijakan lama |
| Kernel menerima CONFIRM, fsync file running belum selesai | File running lama | Kebijakan confirmed baru dari generation dan jurnal |
| File running sudah diganti, fsync snapshot history tertahan | Kebijakan baru dan history diperbaiki | Kebijakan baru dan history diperbaiki |

Respons `OK confirmed persistence=pending` belum menjanjikan konfigurasi tersimpan. Pins memperkuat pemulihan pada kernel yang sama. Pins tidak menggantikan persistensi file ketika mesin reboot atau kehilangan daya.

## Lifetime dan adopsi pasangan link

1. Setelah kedua attachment diperiksa, daemon memublikasikan reference link melalui direktori `inline_links_staging`, lalu mengganti namanya menjadi `inline_links`. Setiap direktori menyimpan link `outside` dan `inside`.
2. Link dipin sebelum konfirmasi transaksi first attach. Jika daemon mati sebelum konfirmasi pertama, deadline trial tetap berlaku dan kernel kembali ke fallback pasif. Kebijakan pertama yang belum dikonfirmasi tidak dikunci tanpa batas waktu.
3. Pada warm startup, pasangan interface dan mode yang diminta diperiksa sebelum generation atau startup override dapat dipublikasikan. Pemeriksaan juga berlaku pada binding XDP Host.
4. Adopsi Inline memeriksa jenis link, ifindex, program yang benar-benar terpasang, mode Native/Generic dan identitas interface pada konfigurasi. Fallback first attach yang pasif boleh belum mempunyai ifindex dalam konfigurasi. Identitas kedua link tetap harus cocok.
5. Program pada masing-masing link diganti dengan compare/replace. Jika update kedua gagal, update pertama dicoba dikembalikan. Pin tetap menahan attachment selama kegagalan dan restart berikutnya.
6. Pasangan yang sudah diperbarui diperiksa sebelum timer dimulai atau fallback pasif dipromosikan. Status attachment baru diterbitkan setelah adopsi berhasil.
7. DETACH dan penghentian normal menghapus pins link, lalu menutup FD. Pin map tetap tersedia untuk pemulihan berikutnya sesuai lifecycle yang sudah ada.

Dua update link bukan satu operasi atomik lintas-interface. Selama transisi dapat ada program lama dan baru yang memakai map kebijakan yang sama. Uji mencakup proses mati setelah update pertama dan restart yang mengadopsi pasangan campuran tersebut. Pengujian tidak menetapkan konsistensi semantik untuk setiap kombinasi versi program BPF yang mungkin dibuat di masa depan.

Pasangan tertukar, mode tidak cocok, program tidak sesuai, atau satu link yang kehilangan interface ditolak. Link milik program lain tidak dilepas untuk memaksakan startup. Binding yang ditolak tidak boleh menerbitkan startup override. Recovery memakai pasangan interface yang sama. Startup standby ditolak ketika masih ada pins link Inline. Operator harus memberikan pasangan interface agar daemon mengadopsi link sebelum membuka control plane. Pembatasan ini mencegah status detached yang keliru dan perubahan kebijakan tanpa pemeriksaan management probe pada link yang masih melindungi trafik.

Persistensi link Inline memerlukan dukungan `bpf_link`. Jika dukungan itu tidak tersedia saat pins diminta, attachment ditolak. Mode tanpa `--pin-dir` tetap bersifat sementara dan tidak mendapat jaminan lifetime ini.

## Pembersihan file sementara

Pembersihan berjalan setelah daemon berhasil mengambil flock konfigurasi dan sebelum worker dibuat. Proses kedua yang gagal mendapatkan lock tidak boleh membersihkan file milik writer yang masih hidup.

Hanya dua namespace berikut yang dikenali:

- `<config>.tmp.<enam karakter alfanumerik>` pada direktori konfigurasi.
- `rev-<revisi positif>.conf.tmp.<enam karakter alfanumerik>` dalam `<config>.history`.

File harus regular, dimiliki effective UID daemon dan mempunyai satu hard link. Symlink, hard link, UID lain, nama yang mirip, file final dan file milik store lain dilewati. File event, audit, TC lease dan objek BPF yang dikonfigurasi juga dilindungi berdasarkan inode, walaupun namanya kebetulan cocok dengan pola temp. Direktori history dibuka dengan `O_NOFOLLOW`. Pembersihan tidak menelusuri symlink history. Direktori yang berubah di-fsync.

Kegagalan pembersihan menghasilkan warning startup dan tidak dipakai untuk menghapus file yang tidak memenuhi pemeriksaan. Ini adalah garbage collection file yang belum dipublikasikan. Pemulihan konfigurasi tetap memakai pointer running, jurnal generation dan state transaksi yang tervalidasi.

## Pengujian

- `tests/control_plane_host.c` memeriksa pencocokan namespace, file final, symlink, hard link, UID lain, symlink direktori history dan lock writer.
- `tests/test_local_launcher.py` mengeksekusi cabang daemon launcher dengan pencatat argv. Tes memeriksa pins default dan override sebagai satu argumen literal.
- `tests/io_stall_live.py --crash` menjalankan tiga checkpoint dengan dan tanpa pins pada Native XDP. Masing-masing memeriksa konfigurasi, snapshot history, delapan transaksi HTTP, delapan DNS, dan probe port yang dilarang.
- Varian pinned memeriksa keberadaan XDP dan penolakan port saat daemon mati. Varian fault menguji kegagalan update kedua, SIGKILL setelah update pertama, serta pasangan interface tertukar dengan startup override.
- `tests/lifecycle_recovery_live.py` memeriksa Generic XDP, deadline first attach, fallback pasif, PMTUD, rollback ketika daemon berhenti, SIGKILL saat TX_PENDING dan interface hilang.
- `tests/host_tc_egress_live.py` memeriksa Host TCX, scope update, pinned restart dan ownership clsact. Paket production juga diuji melalui staging dan API WebUI.

Artefak gabungan ada di `build/crash-recovery-verification/report.json`. Probe downtime adalah observasi pada titik tertentu, bukan benchmark kontinu atau jaminan terhadap semua gangguan. Uji tidak mencakup kehilangan daya, reboot, seluruh kegagalan filesystem, penghapusan pins oleh root atau kapasitas NIC fisik. Audit/log yang masih berada dalam antrean memori dapat hilang karena SIGKILL. Perubahan ini tidak menambah jaminan durabilitas audit.
