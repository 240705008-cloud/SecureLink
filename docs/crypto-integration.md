# Review integrasi Cryptography Engine — Anggota 1 (Khadavi)

## Ruang lingkup

Melanjutkan tugas Anggota 1 setelah integrasi simulasi pada commit `9095fc0`.
Modul `simulation/` dan `main.py` tidak diubah di branch review ini.
Nama fungsi, format key, return value, dan pemakaian salt HKDF tetap kompatibel
dengan implementasi Anggota 2. Tidak ada perubahan di repo aplikasi KPA.

Baseline sebelum review: **32 test lulus** (24 crypto dan 8 simulasi).

Hasil review pada 12 Desember 2026: **121 passed, 4 xfailed**, sama pada
Python 3.11.16 dan Python 3.14.10. Empat `xfail` adalah kasus bug simulasi
yang diketahui, bukan empat test lulus. Semua test simulasi awal tetap lulus.
Hasil yang sama juga diperoleh dengan batas minimum dependensi di
`requirements.txt`: `cryptography==44.0.0` dan `pytest==8.0.0` pada Python 3.11.

## Perubahan pada mesin kriptografi

- `crypto/encryption.py`: memvalidasi tipe seluruh field `EncryptedMessage`
  sebelum memproses AES-GCM; `nonce` harus 12 byte dan tag 16 byte. Input
  `bytearray` disalin menjadi `bytes` agar konsisten antarversi pustaka.
- `crypto/key_exchange.py`: public key X25519 low-order ditolak dengan
  `ValueError` yang jelas; tidak pernah menggantinya dengan secret nol.
  Penolakan kriptografisnya sudah dilakukan pustaka sebelumnya; perubahan
  ini memperjelas error dan menambahkan pengujian regresi.
- Nonce tetap dibuat menggunakan CSPRNG `os.urandom(12)` untuk setiap enkripsi.
  Uji keunikan pada sampel bukan bukti bahwa tabrakan mustahil. Ini simulator
  bervolume kecil, bukan protokol produksi atau mekanisme anti-replay.

## Kontrak yang dipakai Anggota 2 dan 3

| Operasi | Kontrak |
| --- | --- |
| Generate ECDH | `generate_ephemeral_keypair()` → `(private_key, public_key)` X25519 |
| Serialisasi | `serialize_ecdh_public_key()` / `deserialize_ecdh_public_key()`; 32 byte mentah |
| ECDH | `derive_shared_secret(private_key, peer_public_key)` → secret lokal; `ValueError` jika peer low-order |
| Identitas | `generate_identity_keypair()` → key Ed25519; public key Bob ditetapkan secara tepercaya sebelum handshake |
| Signature | `sign_transcript(key, transcript)` → 64 byte; `verify_transcript(...)` → `True` / `False` |
| HKDF | `derive_session_key(secret, transcript, salt=DEFAULT_SALT)` → 32 byte; konteks/salt kedua pihak wajib identik |
| AES-GCM | `encrypt(key, plaintext, associated_data=None)` → `EncryptedMessage(nonce, ciphertext, tag)` |
| Dekripsi | `decrypt(key, packet, associated_data=None)` → plaintext; `InvalidTag` jika autentikasi gagal |
| Format salah | `TypeError` untuk tipe salah, `ValueError` untuk ukuran/nilai tidak valid |

Transcript yang dipakai sekarang adalah output `simulation.build_transcript()`
(field dengan prefix panjang), bukan contoh konkatenasi string dari tahap awal.
Signature harus diverifikasi **sebelum Alice menghitung ECDH/HKDF**. Bob sudah
menghitung key saat membalas ClientHello; jangan mengklaim tidak ada key di
kedua pihak ketika Alice menolak MITM.

Private key, shared secret, dan session key mentah tidak boleh dicetak atau
diekspos. Fingerprint pada hasil KDI adalah hash untuk demonstrasi lokal,
bukan pengganti mekanisme trust dan bukan alasan menserialisasi objek Alice/Bob
ke respons API. Untuk UI/API, gunakan whitelist metadata publik.

## Pengujian tambahan

- Vektor acuan publik X25519 RFC 7748, Ed25519 RFC 8032, HKDF RFC 5869, dan
  AES-256-GCM (key nol, plaintext kosong/satu blok).
- Penolakan key low-order, ukuran/tipenya salah, field paket rusak, signature
  berubah, pesan kosong/Unicode/biner, dan buffer `bytearray`.
- Transcript kanonis dipakai untuk signature dan HKDF pada Alice/Bob.
- Perubahan identitas, random, algoritma, atau public key membatalkan signature
  dan mengubah hasil HKDF pada input secret sama.
- Seluruh empat mode MITM menghentikan Alice sebelum derivasi key.
- Manipulasi ciphertext, nonce, tag, dan AAD ditolak dalam kedua arah.
- Key dan transcript berubah pada handshake baru; pesan sesi lama ditolak
  ketika key baru sudah aktif. Ini tidak mengimplementasikan anti-replay
  dalam satu sesi yang sama.
- Hasil simulasi/output tidak memuat representasi bytes, hex, atau Base64
  private key, shared secret, dan session key yang dilacak selama pengujian.

## Temuan untuk koordinasi dengan Anggota 2

Temuan berikut **belum diperbaiki** karena berada di implementasi simulasi.
Regression test bertanda `xfail(strict=True, raises=AssertionError)` mencatat empat kasus yang masih
gagal (dua kasus untuk temuan pertama). `xfail` bukan kelulusan keamanan;
hapus tanda tersebut setelah perbaikan dan review. Perbaikan yang membuat test
lulus akan muncul sebagai `XPASS(strict)` agar tanda tidak terlupakan.

1. **KDI-CRYPTO-01 — state sesi lama tetap aktif setelah ECDH gagal.**
   Lokasi: `simulation/alice.py` dan `simulation/bob.py`.
   Setelah sesi sukses, `Bob.respond_to_client_hello()` dengan key low-order
   melempar `ValueError`, tetapi flag secure channel dan key sesi sebelumnya
   masih ada. Hal serupa terjadi di Alice saat menerima ServerHello bertanda
   tangan valid tetapi memiliki key low-order. Kasus Alice dibuat dengan key
   fixture Bob, bukan signature palsu Mallory. Bersihkan state saat memulai
   pemrosesan handshake dan ketika error, lalu kembalikan penolakan terkontrol.
2. **KDI-CRYPTO-02 — daftar algoritma parsial masih diterima.**
   Lokasi: negosiasi di `simulation/bob.py` dan validasi di `simulation/alice.py`.
   Alice yang hanya mengiklankan `("X25519",)` masih diterima, padahal program
   tetap menggunakan Ed25519, HKDF-SHA256, dan AES-256-GCM. Bob/Alice perlu
   memastikan suite wajib lengkap, konsisten dengan algoritma yang benar-benar
   dipakai, dan tidak menerima pilihan yang tidak didukung.
3. **KDI-CRYPTO-03 — daftar algoritma berkoma punya encoding ambigu.**
   Lokasi: `build_transcript()` pada `simulation/handshake.py`.
   `("X25519,Ed25519",)` dan `("X25519", "Ed25519")` menghasilkan byte transcript
   yang sama. Tidak berdampak pada konstanta algoritma default yang saat ini
   dipakai demo, tetapi berbahaya jika hello menerima identifier bebas.
   Whitelist identifier atau encode setiap item beserta jumlah/panjangnya.

## Menjalankan pengujian

Dari direktori repository KDI (bukan repo KPA):

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q -rx
```

Virtual environment yang sudah ada dapat langsung dipakai tanpa instal ulang:

```bash
.venv/bin/python -m pytest -q -rx
```

Review ini tidak menyelesaikan integrasi menu terminal: `main.py` masih menu
awal, dan penghubungan ke helper simulasi tetap pekerjaan Anggota 3.

## Referensi vektor uji

- [RFC 7748 §6.1 — X25519](https://www.rfc-editor.org/rfc/rfc7748#section-6.1)
- [RFC 8032 §7.1 — Ed25519, TEST 2](https://www.rfc-editor.org/rfc/rfc8032#section-7.1)
- [RFC 5869 Appendix A.1 — HKDF-SHA256](https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1)
  (API mengambil prefix 32 byte dari output 42 byte pada vektor).
- [NIST CAVP — GCM test vectors](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes#GCMVS)
  (AES-256, IV 96 bit, tanpa AAD, key/IV nol).

Semua nilai key tetap di file vektor uji adalah contoh publik, bukan secret
pengguna. SecureLink tetap simulator pembelajaran, bukan pengganti TLS.
