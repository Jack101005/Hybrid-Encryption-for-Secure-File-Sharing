"""Demo for Attack 3 and Attack 4.

Owner: Tri

Attack 3: Trudy swaps Bob's public key (man in the middle).
Attack 4: Trudy pretends to be Alice (fake sender).

Each attack is shown twice: first WITHOUT the defense (the attack works),
then WITH the defense (the attack is stopped). If a result is not what we
expect, the script stops with "DEMO ERROR".

Run from the repo root:
    python3 demo/attack_3_4_demo.py                 both attacks
    python3 demo/attack_3_4_demo.py attack3         only attack 3
    python3 demo/attack_3_4_demo.py attack4         only attack 4
    python3 demo/attack_3_4_demo.py pause           wait for Enter between steps (live demo)

All files go to demo/out_3_4/ (ignored by git, so no private key is ever committed).
"""
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from digitalSignature import signature
from hybridcrypto import crypto, keyInfo, rsa_oaep

WORK = REPO / "demo" / "out_3_4"
PAUSE = False


def step(text):
    if PAUSE:
        input("\n(press Enter) ")
    print(f"\n  {text}")


def expect(condition, what):
    if not condition:
        print(f"\nDEMO ERROR: {what}")
        sys.exit(1)


def setup():
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    (WORK / ".gitignore").write_text("*\n")
    for name in ("alice", "bob", "trudy"):
        (WORK / name).mkdir()
        priv, pub = rsa_oaep.generate_keypair(3072)
        rsa_oaep.save_private_key(priv, str(WORK / name / "private.pem"))
        rsa_oaep.save_public_key(pub, str(WORK / name / "public.pem"))
    print("[SETUP] Generated an RSA 3072 keypair for Alice, Bob and Trudy.")


def try_decrypt(hyb, priv, out):
    """Run the real decrypt_file. Return the plaintext, or None if it fails."""
    try:
        crypto.decrypt_file(str(hyb), str(out), str(priv))
        return Path(out).read_bytes()
    except Exception:
        return None


def attack3():
    print("\n" + "=" * 70)
    print("[ATTACK 3] Trudy swaps Bob's public key (man in the middle)")
    print("=" * 70)
    alice, bob, trudy = WORK / "alice", WORK / "bob", WORK / "trudy"
    msg = b"Hello Bob, this is Alice. The safe code is 2711."
    (alice / "message.txt").write_bytes(msg)

    step("Bob sends his public key to Alice. Trudy intercepts it and sends HER key instead.")
    received = alice / "bob_public_received.pem"
    shutil.copy(trudy / "public.pem", received)
    print(f"    Alice now holds: {received.relative_to(REPO)} (really Trudy's key)")

    # ---------- without defense ----------
    print("\n  --- WITHOUT defense: Alice does not check the fingerprint ---")
    step("Alice encrypts her message with the key she received.")
    crypto.encrypt_file(str(alice / "message.txt"), str(alice / "to_bob.hyb"), str(received))

    step("Trudy catches the file and opens it with HER private key.")
    stolen = try_decrypt(alice / "to_bob.hyb", trudy / "private.pem", trudy / "stolen.txt")
    expect(stolen == msg, "Trudy should be able to read the message")
    print(f"    Trudy reads: {stolen.decode()}")

    step("Trudy encrypts the same message again with Bob's REAL public key and forwards it.")
    crypto.encrypt_file(str(trudy / "stolen.txt"), str(trudy / "forward_to_bob.hyb"), str(bob / "public.pem"))
    bob_read = try_decrypt(trudy / "forward_to_bob.hyb", bob / "private.pem", bob / "received.txt")
    expect(bob_read == msg, "Bob should read the forwarded message")
    print(f"    Bob reads:   {bob_read.decode()}")
    print("    [RESULT] Trudy read everything, and Bob got a normal message. Nobody noticed.")

    # ---------- with defense ----------
    print("\n  --- WITH defense: Alice checks the fingerprint BEFORE encrypting ---")
    step("Bob calls Alice and reads the fingerprint of his real public key.")
    bob_fp = keyInfo.fingerprint_file(str(bob / "public.pem"))
    print(f"    Bob says on the phone: {bob_fp}")

    step("Alice computes the fingerprint of the key she received and compares (keyInfo.py).")
    got_fp = keyInfo.fingerprint_file(str(received))
    print(f"    Key Alice received:    {got_fp}")
    if keyInfo.keyCompare(str(received), bob_fp):
        expect(False, "the swapped key should NOT match Bob's fingerprint")
    else:
        print("    [RESULT] Fingerprints do not match. Alice throws this key away and encrypts nothing.")

    step("For comparison: Bob's real key does match, so Alice can use it safely.")
    expect(keyInfo.keyCompare(str(bob / "public.pem"), bob_fp), "Bob's real key should match")
    print("    [RESULT] Fingerprints match. Only now does Alice encrypt for Bob.")


def attack4():
    print("\n" + "=" * 70)
    print("[ATTACK 4] Trudy pretends to be Alice (fake sender)")
    print("=" * 70)
    alice, bob, trudy = WORK / "alice", WORK / "bob", WORK / "trudy"

    step("Everyone has Bob's public key, so Trudy writes a fake message 'from Alice' for Bob.")
    fake = b"Hello Bob, this is Alice. Please send the safe code to Trudy."
    (trudy / "fake.txt").write_bytes(fake)
    crypto.encrypt_file(str(trudy / "fake.txt"), str(trudy / "fake.hyb"), str(bob / "public.pem"))
    signature.sign_file(rsa_oaep.load_private_key(str(trudy / "private.pem")),
                        str(trudy / "fake.hyb"), str(trudy / "fake.hyb.sig"))
    print("    Trudy sends fake.hyb and a signature made with HER private key.")

    # ---------- without defense ----------
    print("\n  --- WITHOUT defense: Bob does not check the signature ---")
    step("Bob decrypts the file with his private key.")
    bob_read = try_decrypt(trudy / "fake.hyb", bob / "private.pem", bob / "fake_read.txt")
    expect(bob_read == fake, "Bob should be able to decrypt Trudy's file")
    print(f"    Bob reads: {bob_read.decode()}")
    print("    [RESULT] The file decrypts fine, so Bob believes Alice sent it.")

    # ---------- with defense ----------
    print("\n  --- WITH defense: Bob checks the signature with ALICE's public key first ---")
    alice_pub = rsa_oaep.load_public_key(str(alice / "public.pem"))
    step("Bob verifies Trudy's file (signature.py).")
    if signature.verify_file(alice_pub, str(trudy / "fake.hyb"), str(trudy / "fake.hyb.sig")):
        expect(False, "Trudy's signature should NOT verify with Alice's public key")
    else:
        print("    [RESULT] Signature is NOT Alice's. Bob rejects the file without decrypting it.")

    step("For comparison: the real Alice sends a signed file.")
    real = b"Hello Bob, this is really Alice. See you at 7pm."
    (alice / "real.txt").write_bytes(real)
    crypto.encrypt_file(str(alice / "real.txt"), str(alice / "real.hyb"), str(bob / "public.pem"))
    signature.sign_file(rsa_oaep.load_private_key(str(alice / "private.pem")),
                        str(alice / "real.hyb"), str(alice / "real.hyb.sig"))
    ok = signature.verify_file(alice_pub, str(alice / "real.hyb"), str(alice / "real.hyb.sig"))
    expect(ok, "Alice's real signature should verify")
    got = try_decrypt(alice / "real.hyb", bob / "private.pem", bob / "real_read.txt")
    expect(got == real, "Bob should decrypt Alice's real file")
    print(f"    [RESULT] Signature is valid, so Bob decrypts it: {got.decode()}")


if __name__ == "__main__":
    args = [a.lower() for a in sys.argv[1:]]
    PAUSE = "pause" in args
    run3 = "attack3" in args or "attack4" not in args
    run4 = "attack4" in args or "attack3" not in args
    setup()
    if run3:
        attack3()
    if run4:
        attack4()
    print("\nDemo finished. Files are in demo/out_3_4/")
