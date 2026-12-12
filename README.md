# SecureLink

Simulasi Python untuk secure handshake dan deteksi Man-in-the-Middle (MITM)
mata kuliah KDI.

## Algoritma

- **X25519 ECDH:** pertukaran kunci ephemeral Alice dan Bob.
- **Ed25519:** identitas Bob dan tanda tangan transcript handshake.
- **HKDF-SHA256:** penurunan session key 32 byte dari shared secret dan transcript.
- **AES-256-GCM:** enkripsi serta autentikasi pesan.
- **SHA-256:** fingerprint untuk tampilan edukatif.

Public key identitas Bob dipercaya Alice sejak awal. Shared secret dan private
key tidak ditampilkan atau dikirim ke jaringan simulasi.

## Instalasi

Gunakan Python 3.11 atau lebih baru.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Menjalankan Demo

Dari root proyek:

```powershell
python main.py
```

Menu menyediakan:

1. **Normal Handshake:** Alice dan Bob membentuk session key yang sama,
   mengenkripsi pesan, lalu memverifikasi dan mendekripsinya.
2. **MITM Attack Simulation:** Mallory mengganti public key ECDH Bob.
   Alice memverifikasi transcript, mendeteksi tanda tangan tidak valid, dan
   membatalkan handshake.

## Menjalankan Pengujian

```powershell
python -m pytest -q
```

Pengujian mencakup primitif kriptografi, kesamaan session key, keunikan nonce,
penolakan ciphertext/tag yang diubah, handshake normal, manipulasi MITM, dan
penolakan pesan yang dimodifikasi.

## Struktur Proyek

```text
crypto/       mesin kriptografi
simulation/   Alice, Bob, Mallory, dan struktur handshake
tests/        pengujian kriptografi dan skenario MITM
main.py       entry point demo
requirements.txt
```
