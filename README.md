perubahan setelah hayyan

File	Perubahan
crypto/encryption.py	Menambahkan validasi tipe nonce, ciphertext, dan tag; memastikan dukungan bytearray konsisten; memperjelas penanganan error AES-GCM.
crypto/key_exchange.py	Memperjelas pesan penolakan public key X25519 low-order. Penolakannya sebelumnya sudah dilakukan pustaka; sekarang ditangani dan diuji secara eksplisit.
tests/test_crypto.py	Menambahkan pengujian input salah, ukuran key/paket, signature rusak, pesan kosong/Unicode, serta sumber nonce acak.
tests/test_crypto_vectors.py	Menambahkan pengujian menggunakan vektor acuan RFC/NIST, agar pembuktian tidak hanya mengandalkan enkripsi–dekripsi dengan implementasi sendiri.
tests/test_crypto_integration.py	Menguji mesin kriptografi bersama Alice/Bob, empat mode MITM, integritas pesan dua arah, pergantian sesi, dan kebocoran material key mentah.
docs/crypto-integration.md	Mendokumentasikan kontrak fungsi, hasil pengujian, batasan, dan temuan untuk anggota lain.
