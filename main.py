"""Entry point demonstrasi SecureLink."""

from __future__ import annotations

from simulation import Alice, Bob, Mallory


def run_normal_scenario() -> bool:
    """Menjalankan handshake Alice-Bob dan pertukaran pesan normal."""
    print("\n=== Skenario Normal ===")
    bob = Bob()
    alice = Alice(bob.identity_public_key)

    print("[1] Alice membuat ClientHello dengan ECDH ephemeral.")
    client_hello = alice.create_client_hello()

    print("[2] Bob membuat ServerHello dan menandatangani transcript.")
    server_hello = bob.create_server_hello(client_hello)

    print("[3] Alice memverifikasi tanda tangan Bob.")
    alice_result = alice.process_server_hello(client_hello, server_hello)
    if not alice_result.success:
        print(f"    GAGAL: {alice_result.reason}")
        return False
    print("    Berhasil: tanda tangan valid.")

    print("[4] Bob menurunkan session key dari shared secret.")
    bob_result = bob.complete_handshake(client_hello, server_hello)
    if not bob_result.success:
        print(f"    GAGAL: {bob_result.reason}")
        return False

    if alice_result.session_key != bob_result.session_key:
        print("    GAGAL: session key Alice dan Bob berbeda.")
        return False
    print("    Berhasil: session key Alice dan Bob identik.")

    print("[5] Alice mengenkripsi pesan dengan AES-256-GCM.")
    plaintext = b"Halo Bob, pesan ini aman."
    message = alice.send_message(plaintext)

    print("[6] Bob memverifikasi tag dan mendekripsi pesan.")
    received = bob.receive_message(message)
    if received != plaintext:
        print("    GAGAL: plaintext hasil dekripsi tidak sesuai.")
        return False

    print("    Berhasil: pesan berhasil diterima.")
    print("HASIL: HANDSHAKE NORMAL BERHASIL")
    return True


def run_mitm_scenario() -> bool:
    """Menjalankan simulasi Mallory yang mengganti public key ECDH Bob."""
    print("\n=== Skenario MITM ===")
    bob = Bob()
    alice = Alice(bob.identity_public_key)
    mallory = Mallory()

    print("[1] Alice membuat ClientHello.")
    client_hello = alice.create_client_hello()

    print("[2] Bob membuat ServerHello yang ditandatangani.")
    original_server_hello = bob.create_server_hello(client_hello)

    print("[3] Mallory mengganti public key ECDH Bob.")
    tampered_server_hello = mallory.replace_ecdh_public_key(original_server_hello)

    print("[4] Alice memverifikasi transcript yang diterima.")
    result = alice.process_server_hello(client_hello, tampered_server_hello)
    if result.success:
        print("    GAGAL: manipulasi tidak terdeteksi.")
        return False

    print(f"    Terdeteksi: {result.reason}")
    print(f"    Secure channel terbentuk: {alice.channel_established}")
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
