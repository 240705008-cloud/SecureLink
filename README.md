SecureLink/
├── .github/
│   └── workflows/
│       └── ci.yml              # Menjalankan lint & test otomatis saat push/PR
├── src/
│   ├── config/
│   │   └── env.ts              # Validasi environment variable & konfigurasi
│   ├── controllers/
│   │   └── link.controller.ts  # Menangani request & response HTTP
│   ├── middlewares/
│   │   ├── rateLimiter.ts      # Membatasi request (anti-brute force / abuse)
│   │   └── errorHandler.ts     # Penanganan error terpusat
│   ├── services/
│   │   ├── linkSecurity.ts     # Logika validasi, enkripsi, atau cek keamanan URL
│   │   └── tokenService.ts     # Pembuatan & verifikasi token / expiration
│   ├── routes/
│   │   └── link.routes.ts      # Definisi endpoint API
│   ├── utils/
│   │   └── crypto.ts           # Helper hashing / enkripsi
│   └── app.ts                  # Inisialisasi aplikasi & server
├── tests/
│   └── link.test.ts            # Unit & integration test
├── .env.example                # Contoh variabel lingkungan (tanpa secret asli)
├── .gitignore                  # Mengabaikan node_modules, .env, build output
├── package.json                # Dependensi & skrip proyek
└── README.md                   # Dokumentasi proyek
