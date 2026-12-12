"""Entry point demonstrasi SecureLink."""

from __future__ import annotations

from simulation import run_mitm_simulation, run_normal_handshake


def _print_steps(result) -> None:
    """Menampilkan langkah-langkah hasil skenario secara ringkas."""
    for step in result.steps:
        print(f"[{step.stage}] {step.actor}: {step.detail}")


def run_normal_scenario() -> bool:
    """Menjalankan handshake Alice-Bob dan pertukaran pesan normal."""
    print("\n=== Skenario Normal ===")
    result = run_normal_handshake("Halo Bob, pesan ini aman.")
    _print_steps(result)
    if not result.handshake_succeeded or not result.message_delivered:
        print(f"    GAGAL: {result.reason}")
        return False

    print("    Berhasil: session key Alice dan Bob identik.")
    print("    Berhasil: pesan berhasil diterima.")
    print("HASIL: HANDSHAKE NORMAL BERHASIL")
    return True


def run_mitm_scenario() -> bool:
    """Menjalankan simulasi Mallory yang mengganti public key ECDH Bob."""
    print("\n=== Skenario MITM ===")
    result = run_mitm_simulation("replace_server_key")
    _print_steps(result)
    if result.handshake_succeeded:
        print("    GAGAL: manipulasi tidak terdeteksi.")
        return False

    print(f"    Terdeteksi: {result.reason}")
    print(f"    Secure channel terbentuk: {result.secure_channel_established}")
    print("HASIL: SERANGAN MITM TERDETEKSI, HANDSHAKE DIBATALKAN")
    return False


def main() -> None:
    """Menampilkan menu dan menjalankan skenario pilihan pengguna."""
    print("=" * 52)
    print("           SECURELINK SIMULATION")
    print("     Secure Handshake & MITM Detection")
    print("=" * 52)

    while True:
        print("\nPilih skenario simulasi:")
        print("[1] Normal Handshake")
        print("[2] MITM Attack Simulation")
        print("[0] Keluar")

        choice = input("Pilihan: ").strip()
        if choice == "1":
            run_normal_scenario()
        elif choice == "2":
            run_mitm_scenario()
        elif choice == "0":
            print("Keluar dari SecureLink.")
            return
        else:
            print("Pilihan tidak valid.")


if __name__ == "__main__":
    main()
