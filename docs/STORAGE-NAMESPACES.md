# Pemisahan path penyimpanan saat startup

## Temuan

Daemon sebelumnya membuka event log sebelum memuat konfigurasi. Jika event log dan `--config` menunjuk file yang sama, `--replace-log` mengosongkan konfigurasi sebelum startup gagal. Reproduksi pada fixture tanpa privilege mengubah kebijakan 50 byte menjadi 0 byte. Kegagalan pemuatan BPF setelahnya tidak mengembalikan isi file. Pemeriksaan checksum saja tidak mencegah kehilangan ini.

Path yang memakai namespace jurnal juga berbahaya. Writer generation dan garbage collector mengenali nama milik store. Rotasi log mempunyai empat nama arsip. Jika role lain memakai nama tersebut, penulisan atau pemeliharaan salah satu role bisa mengganti atau menghapus file role lain.

## Perubahan

`validate_storage_paths` berjalan setelah parsing CLI dan sebelum pembukaan objek BPF, claim control socket/configuration lock, pembukaan log atau garbage collection. Preflight hanya melakukan pembacaan metadata dan resolusi path. Path yang bertabrakan ditolak dengan exit status 2 dan pesan yang menyebut role terkait.

Preflight memeriksa:

- Objek BPF, event log, audit log, running config, control socket dan TC lease.
- Lock konfigurasi, control socket dan TC lease, termasuk ketika lease belum digunakan dalam mode Inline.
- Empat tujuan arsip event dan audit yang juga dipakai rotasi. Jumlah arsip memakai konstanta bersama dengan logger.
- Namespace konfigurasi `config.lock`, `config.tmp.*`, `config.staging-*` serta `config.history` dan semua turunannya. Prefix `config.staging-` dicadangkan seluruhnya agar generation mendatang tidak berbenturan.
- Direktori pin BPF dan seluruh isinya. File runtime juga tidak boleh menjadi ancestor direktori pin atau file runtime lain.

Nama parent diresolusikan dengan `realpath`, sehingga path relatif, `..`, slash berulang dan alias symlink direktori dapat dibandingkan. Nama leaf dipertahankan untuk pemeriksaan namespace. Jika file sudah ada, pasangan device/inode diperiksa untuk mendeteksi hard link dan alias symlink leaf. Preflight mendukung satu parent yang belum ada, sesuai kontrak `ensure_parent_dir` yang membuat satu direktori. Pemeriksaan itu tidak membuat direktori.

Direktori history yang sudah ada harus benar-benar direktori dan bukan symlink. Ini mencegah startup mengarahkan pembacaan, penulisan atau pruning history ke store lain melalui symlink. Pin directory yang sudah ada boleh berupa alias direktori; pemeriksaan memakai lokasi hasil resolusinya. Trailing slash pada pin directory tetap didukung.

Nama yang hanya mirip tetap dibolehkan, misalnya `configurable`, `config.history2` atau `config.tmp-other`. Format kebijakan/model, API transaksi, batas 64 revisi dan perilaku rotasi tidak diubah oleh patch ini. Guard ada di startup control plane dan tidak menambahkan operasi pada jalur paket BPF.

## Batas kepercayaan

Preflight memeriksa keadaan filesystem saat startup. Direktori induk tetap harus dilindungi dari penulis yang tidak dipercaya. Pemeriksaan ini tidak menjanjikan perlindungan terhadap administrator yang mengganti parent atau mount secara bersamaan. Pemeriksaan inode, `O_NOFOLLOW`, regular file dan hard link yang sudah ada pada operasi file tetap dipertahankan.

Menempatkan konfigurasi dan log dalam direktori yang sama tetap didukung; nama serta namespace turunannya harus terpisah. Startup yang sengaja memakai history symlink kini ditolak. Tidak ada migrasi, penghapusan atau perbaikan isi file otomatis dalam preflight.

## Pengujian

`tests/storage_paths_test.c` memeriksa penerimaan path valid, parent belum ada tanpa efek tulis, nama yang mirip, alias inode/parent, lock alias, pin directory alias dan root, serta store yang dinonaktifkan.

`tests/test_storage_paths.py` menjalankan binary daemon asli dalam delapan grup dan 25 skenario. Setiap startup yang ditolak harus mempertahankan semua nama, isi dan inode fixture. Kasus mencakup replace/append log, tabrakan konfigurasi, jurnal, lock, history, objek BPF dan arsip, serta hard link/symlink. Tes ini tidak memerlukan pemuatan BPF.

`tests/io_stall_live.py --storage-faults --path-faults` menguji 13 benturan path bersama 16 fault file/fsync yang sudah ada. Filter Native XDP dipin setelah kebijakan dikonfirmasi dan proses fixture dimatikan dengan SIGKILL. Startup yang ditolak harus mempertahankan kedua ID program, UDP allow/drop, HTTP dan DNS. Untuk kasus path, isi, inode dan mtime file store tidak boleh berubah. Objek BPF dalam kasus destruktif selalu salinan privat fixture.

Hasil tersedia di `build/path-native-final/report.json` dan laporan gabungan `build/path-namespace-verification/report.json`. Uji menggunakan veth pada network namespace kosong dan bpffs privat. Ini tidak mengukur throughput NIC fisik atau perlindungan terhadap perubahan filesystem oleh root secara bersamaan.

## Dasar teknis

[Linux open(2)](https://man7.org/linux/man-pages/man2/open.2.html) mendokumentasikan efek truncation, append dan batas `O_NOFOLLOW`. Flag itu hanya menolak symlink pada komponen terakhir. LAPIS tetap memerlukan pemeriksaan parent dan pemisahan nama sebelum writer memakai path. Urutan preflight merupakan keputusan rekayasa LAPIS.

[Linux realpath(3)](https://man7.org/linux/man-pages/man3/realpath.3.html) mendefinisikan resolusi symlink dan komponen `.`/`..`. Dukungan parent yang belum ada di atas adalah kebijakan implementasi LAPIS; bukan jaminan `realpath` terhadap path yang belum ada.

[Linux unlink(2)](https://man7.org/linux/man-pages/man2/unlink.2.html) menjelaskan bahwa file yang sudah dihapus namanya masih dapat hidup selama FD terbuka. Ini menjadi alasan untuk menolak log dalam namespace garbage collection, sebelum file log dibuka.

[RFC 8342 §5](https://www.rfc-editor.org/rfc/rfc8342.html#section-5) membedakan datastore konfigurasi dan state operasional. Pemisahan path disk untuk kebijakan dan telemetry adalah keputusan implementasi, bukan persyaratan format filesystem dalam RFC.

Patch ini memakai kontrak filesystem yang langsung menjawab temuan. Tidak ada klaim bahwa hasilnya setara dengan mekanisme penyimpanan vendor NGFW atau bahwa uji ini menilai model ML. Lihat [integritas record](STORAGE-INTEGRITY.md) untuk checksum dan [pemulihan proses](CRASH-RECOVERY.md) untuk lifetime pin BPF.
