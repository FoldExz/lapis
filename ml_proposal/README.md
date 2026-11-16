# LAPIS — Pipeline 2 (`ml_proposal/`): Raw PCAP $\rightarrow$ 9-Feature Multiclass Dataset $\rightarrow$ C Headers & eBPF Verifier Certification

Pipeline **9-Fitur Multikelas (6-Kelas)** sesuai rancangan **Proposal Bab 3 / `academic_resource`** dan modul **`LAPIS+A` (`bpf/amod.h`, `lapis_model_a`)**. Pipeline ini membaca langsung file `.pcap` mentah (baik dari 288 PCAP kampanye *testbed* maupun PCAP CIC-DDoS2019 / TRex), mengekstraksi jendela kontinu 1 detik dengan 9 fitur trafik + estimator kardinalitas HyperLogLog ($m=256, b=8$), melatih 3 keluarga model multikelas (`DT`, `RF`, `Quantized Q14 MLP`), mengekspor header C (`dt_final.h`, `rf_final.h`, `mlp_final.h` serta `lapis_model_a` di `models/models.h`), dan mensertifikasi ketiganya pada **Linux 6.8 eBPF Verifier** (`xdp_model_stub.c` + `bpftool prog load`).

---

## 1. Spesifikasi 9 Fitur & 6 Kelas Target (Acuan Proposal & RFC)

### Vektor 9 Fitur (`__u64 features[9]`, Jendela 1 Detik):
| Indeks | Nama Fitur | Definisi & Acuan Standar |
| :---: | :--- | :--- |
| `0` | `packet_rate` | Total paket per detik (PPS) pada jendela pengamatan 1 detik. |
| `1` | `byte_rate` | Total byte pada kabel (*wire bytes*) per detik. |
| `2` | `arp_count` | Jumlah frame ARP (`EtherType 0x0806`, **RFC 826**). |
| `3` | `syn_count` | Jumlah segmen TCP `SYN` tanpa `ACK` (`(tcp_flags & 0x12) == 0x02`, **RFC 9293 / RFC 4987**). |
| `4` | `udp_count` | Jumlah paket UDP non-DNS (`proto == 17`, `sport != 53 && dport != 53`, **RFC 768**). |
| `5` | `icmp_count` | Jumlah paket ICMP (`proto == 1`, **RFC 792**). |
| `6` | `dns_count` | Jumlah paket UDP DNS (`proto == 17`, `sport == 53 || dport == 53`, **RFC 1035 / RFC 5452**). |
| `7` | `avg_packet_size` | Rata-rata ukuran paket integer (`byte_rate // packet_rate`). |
| `8` | `unique_src_ip` | Estimasi jumlah sumber unik menggunakan **HyperLogLog ($m=256, b=8$, Flajolet et al. 2007)** dengan *hash* Murmur3-32 dan *linear counting fallback*. |

### 6 Kelas Target Multikelas (`0..5`):
- `0`: **Normal** (Trafik *benign* HTTP/HTTPS/SSH/DNS/ICMP/UDP/ARP)
- `1`: **ARP Flood**
- `2`: **ICMP Flood**
- `3`: **SYN Flood**
- `4`: **UDP Flood**
- `5`: **DNS Amplification**

---

## 2. Perbaikan & Peningkatan dari `academic_resource` Lama

Berdasarkan audit pada `/home/fxz/lapis/academic_resource/docs/catatan_evaluasi_arsitektur_ebpf.md`:
1. **Eliminasi Bug `emlearn` (`int16_t` Overflow & Float Threshold Truncation)**:
   - Pohon keputusan (`DT` dan `RF`) diekspor langsung dari AST `sklearn.tree_` menggunakan tipe `__u64` dan batas `int(np.floor(threshold))`, menghasilkan **100.0000% paritas numerik C-vs-Python** untuk seluruh rentang trafik (termasuk `byte_rate > 32767`).
2. **Kuantisasi *Fixed-Point* Q14 (`>> 14`) dengan *Clamping* Aman**:
   - MLP (`9 -> 16 -> 6`) dikuantisasi ke `int64_t`/`int32_t` dalam domain *fixed-point* Q14 dengan batas *clip* persentil 99,9% (`MLP_CLIP_MAX[9]`) sehingga bebas dari *integer overflow* pada `byte_rate` tinggi dan bebas instruksi *floating-point* SSE/AVX.
3. **Integrasi Ganda (`xdp_model_stub.c` & `models/models.h`)**:
   - Menghasilkan `ml_proposal/models/{dt_final.h, rf_final.h, mlp_final.h}` untuk arsitektur *single-head* XDP (`academic_resource/xdp_model_stub.c`) **sekaligus** memperbarui fungsi `lapis_model_a(const __u64 *f)` di `/home/fxz/lapis/models/models.h`.

---

## 3. Cara Menjalankan Pipeline 2

```bash
# Jalankan seluruh Pipeline 2 (PCAP -> 9-Feat CSV -> Training -> C Headers -> Paritas & eBPF Verifier)
make ml-proposal

# Atau jalankan per tahap:
python3 ml_proposal/pcap_to_9feat.py
python3 ml_proposal/train_and_export_9feat.py

# Ekstraksi 9-fitur dari satu file PCAP mandiri:
python3 ml_proposal/pcap_to_9feat.py \
  --from-pcap runs-20261113-100937/lapis-1001-dns-r1/lapis/ingress.pcap \
  --pcap-label 5 \
  --out-csv ml_proposal/data/sample_dns_9feat.csv
```

