SecureLink/                               # Repositori utama proyek SecureLink
├── .github/                              # Konfigurasi otomatisasi GitHub
│   └── workflows/                        # Kumpulan workflow CI/CD
│       └── ci.yml                        # Menjalankan lint & test otomatis saat push/PR
├── src/                                  # Direktori utama kode sumber aplikasi
│   ├── config/                           # Pengaturan & konfigurasi aplikasi
│   │   └── env.ts                        # Validasi environment variable & konfigurasi
│   ├── controllers/                      # Pengatur alur request dan response HTTP
│   │   └── link.controller.ts            # Endpoint handler untuk pembuatan & akses tautan
│   ├── middlewares/                      # Fungsi perantara sebelum/sesudah request diproses
│   │   ├── rateLimiter.ts                # Membatasi jumlah request (anti-brute force / abuse)
│   │   └── errorHandler.ts               # Penanganan error terpusat & format respons error
│   ├── services/                         # Logika bisnis utama aplikasi
│   │   ├── linkSecurity.ts               # Logika validasi, enkripsi, atau cek keamanan URL
│   │   └── tokenService.ts               # Pembuatan, verifikasi, & masa berlaku token
│   ├── routes/                           # Pendaftaran & pemetaan endpoint API
│   │   └── link.routes.ts                # Definisi rute API terkait tautan
│   ├── utils/                            # Fungsi bantuan (helper) yang dapat dipakai ulang
│   │   └── crypto.ts                     # Helper hashing, token acak, atau enkripsi
│   └── app.ts                            # Titik masuk inisialisasi aplikasi & server
├── tests/                                # Direktori pengujian otomatis
│   └── link.test.ts                      # Unit test & integration test fitur tautan
├── .env.example                          # Template variabel lingkungan (tanpa secret asli)
├── .gitignore                            # Daftar file/folder yang diabaikan Git (node_modules, .env)
├── package.json                          # Daftar dependensi, metadata, & skrip npm
└── README.md                             # Dokumentasi utama proyek
