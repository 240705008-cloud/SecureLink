```text
SecureLink/
├── .github/workflows/ci.yml   # CI/CD: lint & test otomatis saat push/PR
├── src/
│   ├── config/env.ts          # Validasi env variable & konfigurasi
│   ├── controllers/
│   │   └── link.controller.ts # Handler request & response HTTP
│   ├── middlewares/
│   │   ├── rateLimiter.ts     # Pembatas request (anti-abuse)
│   │   └── errorHandler.ts    # Penanganan error terpusat
│   ├── services/
│   │   ├── linkSecurity.ts    # Validasi, enkripsi, atau cek keamanan URL
│   │   └── tokenService.ts    # Pembuatan, verifikasi, & expiry token
│   ├── routes/link.routes.ts  # Definisi endpoint API
│   ├── utils/crypto.ts        # Helper hashing & enkripsi
│   └── app.ts                 # Inisialisasi aplikasi & server
├── tests/link.test.ts         # Unit & integration test
├── .env.example               # Contoh variabel lingkungan
├── .gitignore                 # File/folder yang diabaikan Git
├── package.json               # Dependensi & skrip proyek
└── README.md                  # Dokumentasi proyek
```
