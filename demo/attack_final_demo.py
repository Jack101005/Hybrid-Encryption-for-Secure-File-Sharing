"""Demo of the 4 attacks by Trudy, and how the program stops each one.

Owners: Khoi (attack 1 and 2), Tri (attack 3 and 4)

Attack 1: Trudy changes the file on the way              -> aes_gcm.py / rsa_oaep.py
Attack 2: Trudy uses her own private key                 -> rsa_oaep.py
Attack 3: Trudy swaps Bob's public key (man in the middle) -> keyInfo.py
Attack 4: Trudy pretends to be Alice                     -> signature.py

Every step prints what happens. If a result is not what we expect, the
script stops with "DEMO ERROR".

Run from the repo root:
    python3 demo/attack_final_demo.py                    all 4 attacks
    python3 demo/attack_final_demo.py attack1            only attack 1 (also attack2, attack3, attack4)
    python3 demo/attack_final_demo.py attack1 attack2    several attacks
    python3 demo/attack_final_demo.py pause              wait for Enter between steps (live demo)

All files go to demo/out_attack/ (ignored by git, so no private key is ever committed).
"""
import secrets
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from cryptography.exceptions import InvalidTag

from digitalSignature import signature
from hybridcrypto import aes_gcm, container, crypto, keyInfo, rsa_oaep

WORK = REPO / "demo" / "out_attack"
KEYS = WORK / "keys"
MESSAGE = b"Hi Bob, the safe code is 2468. Don't tell anyone! Alice"
PAUSE = False


# ---------------------------------------------------------------- helpers
def step(text):
    if PAUSE:
        input("\n(press Enter) ")
    print(f"\n  {text}")


def expect(condition, what):
    if not condition:
        print(f"\nDEMO ERROR: {what}")
        sys.exit(1)


def key(person, kind):
    """Path of a key file, for example key("bob", "public")."""
    return KEYS / person / f"{kind}.pem"


def title(text):
    print("\n" + "=" * 70)
    print(text)
    print("=" * 70)


def setup():
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    (WORK / ".gitignore").write_text("*\n")
    for person in ("alice", "bob", "trudy"):
        (KEYS / person).mkdir(parents=True)
        priv, pub = rsa_oaep.generate_keypair(3072)
        rsa_oaep.save_private_key(priv, str(key(person, "private")))
        rsa_oaep.save_public_key(pub, str(key(person, "public")))
    print("[SETUP] Generated an RSA 3072 keypair for Alice, Bob and Trudy.")


def folder(name):
    path = WORK / name
    path.mkdir(exist_ok=True)
    return path


def try_decrypt(hyb, priv, out):
    """Run the real decrypt_file. Return (plaintext, None) or (None, reason)."""
    out = Path(out)
    try:
        crypto.decrypt_file(str(hyb), str(out), str(priv))
        return out.read_bytes(), None
    except InvalidTag:
        return None, "InvalidTag: the GCM tag (the seal) does not match, the file was changed"
    except ValueError:
        return None, "ValueError: could not unwrap the AES key (wrong private key, or the wrapped key was changed)"


def encrypt(text, plain_path, hyb_path, public_key):
    Path(plain_path).write_bytes(text)
    crypto.encrypt_file(str(plain_path), str(hyb_path), str(public_key))


def flip_byte(src, dst, index):
    data = bytearray(Path(src).read_bytes())
    old = data[index]
    data[index] ^= 0x01
    Path(dst).write_bytes(bytes(data))
    return old, data[index]


# ---------------------------------------------------------------- attack 1
def attack1():
    title("[ATTACK 1] Trudy changes the file on the way")
    d = folder("attack1")

    step("Alice encrypts her message for Bob with Bob's public key.")
    hyb = d / "message.hyb"
    encrypt(MESSAGE, d / "message.txt", hyb, key("bob", "public"))
    print(f"    message.txt: {len(MESSAGE)} bytes  ->  message.hyb: {hyb.stat().st_size} bytes")
    print("    Layout: header 7 | wrapped AES key 384 | nonce 12 | encrypted message 55 | tag 16")

    step("Trudy catches the file. She cannot read it, so she changes ONE byte of the encrypted message.")
    old, new = flip_byte(hyb, d / "changed_message.hyb", 413)
    print(f"    byte 413: 0x{old:02x} -> 0x{new:02x}   (inside the encrypted message part)")

    step("Bob receives the changed file and decrypts it (aes_gcm.py checks the tag).")
    got, why = try_decrypt(d / "changed_message.hyb", key("bob", "private"), d / "bob_from_changed_message.txt")
    expect(got is None, "the changed file should NOT decrypt")
    expect(not (d / "bob_from_changed_message.txt").exists(), "no output file should be written")
    print(f"    {why}")
    print("    [RESULT] Bob's program stops and writes no file. Trudy's change is caught.")

    step("Trudy tries again and changes ONE byte of the wrapped AES key instead.")
    old, new = flip_byte(hyb, d / "changed_key.hyb", 100)
    print(f"    byte 100: 0x{old:02x} -> 0x{new:02x}   (inside the wrapped AES key part)")
    got, why = try_decrypt(d / "changed_key.hyb", key("bob", "private"), d / "bob_from_changed_key.txt")
    expect(got is None, "the file with a changed key should NOT decrypt")
    expect(not (d / "bob_from_changed_key.txt").exists(), "no output file should be written")
    print(f"    {why}")
    print("    [RESULT] Stopped again, this time at the RSA OAEP step (rsa_oaep.py).")

    step("For comparison: Bob decrypts the ORIGINAL file that nobody touched.")
    got, why = try_decrypt(hyb, key("bob", "private"), d / "bob_reads.txt")
    expect(got == MESSAGE, "the original file should decrypt")
    print(f"    Bob reads: {got.decode()}")
    print("    [RESULT] Untouched file opens normally.")


# ---------------------------------------------------------------- attack 2
def attack2():
    title("[ATTACK 2] Trudy uses her own private key")
    d = folder("attack2")

    step("Alice encrypts her message for Bob with Bob's public key.")
    hyb = d / "message.hyb"
    encrypt(MESSAGE, d / "message.txt", hyb, key("bob", "public"))
    print("    The AES key inside message.hyb is locked with BOB's public key.")

    step("Trudy steals message.hyb and tries to open it with HER private key.")
    got, why = try_decrypt(hyb, key("trudy", "private"), d / "trudy_stolen.txt")
    expect(got is None, "Trudy's private key should NOT open the file")
    expect(not (d / "trudy_stolen.txt").exists(), "no output file should be written")
    print(f"    {why}")
    print("    [RESULT] Trudy's key does not fit Bob's lock. She gets nothing.")

    step("Trudy tries to guess the AES key instead: 1,000 random 32 byte keys.")
    c = container.unpack(hyb.read_bytes())
    hits = 0
    for _ in range(1000):
        try:
            aes_gcm.decrypt(secrets.token_bytes(32), c.nonce, c.ciphertext)
            hits += 1
        except InvalidTag:
            pass
    expect(hits == 0, "a random AES key should never work")
    print(f"    Keys that worked: {hits} out of 1,000")
    print("    [RESULT] There are 2^256 (about 1.2 x 10^77) possible AES keys. Guessing is hopeless.")

    step("For comparison: Bob opens the same file with HIS private key.")
    got, why = try_decrypt(hyb, key("bob", "private"), d / "bob_reads.txt")
    expect(got == MESSAGE, "Bob should be able to decrypt")
    print(f"    Bob reads: {got.decode()}")
    print("    [RESULT] Only Bob's private key opens the file.")


# ---------------------------------------------------------------- attack 3
def attack3():
    title("[ATTACK 3] Trudy swaps Bob's public key (man in the middle)")
    d = folder("attack3")

    step("Bob sends his public key to Alice. Trudy intercepts it and sends HER key instead.")
    received = d / "bob_public_received.pem"
    shutil.copy(key("trudy", "public"), received)
    print(f"    Alice now holds: {received.relative_to(REPO)} (really Trudy's key)")

    print("\n  --- WITHOUT defense: Alice does not check the fingerprint ---")
    step("Alice encrypts her message with the key she received.")
    encrypt(MESSAGE, d / "message.txt", d / "to_bob.hyb", received)

    step("Trudy catches the file and opens it with HER private key.")
    stolen, why = try_decrypt(d / "to_bob.hyb", key("trudy", "private"), d / "trudy_stolen.txt")
    expect(stolen == MESSAGE, "Trudy should be able to read the message")
    print(f"    Trudy reads: {stolen.decode()}")

    step("Trudy encrypts the same message again with Bob's REAL public key and forwards it.")
    crypto.encrypt_file(str(d / "trudy_stolen.txt"), str(d / "forward_to_bob.hyb"), str(key("bob", "public")))
    bob_read, why = try_decrypt(d / "forward_to_bob.hyb", key("bob", "private"), d / "bob_reads.txt")
    expect(bob_read == MESSAGE, "Bob should read the forwarded message")
    print(f"    Bob reads:   {bob_read.decode()}")
    print("    [RESULT] Trudy read everything, and Bob got a normal message. Nobody noticed.")

    print("\n  --- WITH defense: Alice checks the fingerprint BEFORE encrypting ---")
    step("Bob calls Alice and reads the fingerprint of his real public key.")
    bob_fp = keyInfo.fingerprint_file(str(key("bob", "public")))
    print(f"    Bob says on the phone: {bob_fp}")

    step("Alice computes the fingerprint of the key she received and compares (keyInfo.py).")
    print(f"    Key Alice received:    {keyInfo.fingerprint_file(str(received))}")
    if keyInfo.keyCompare(str(received), bob_fp):
        expect(False, "the swapped key should NOT match Bob's fingerprint")
    else:
        print("    [RESULT] Fingerprints do not match. Alice throws this key away and encrypts nothing.")

    step("For comparison: Bob's real key does match, so Alice can use it safely.")
    expect(keyInfo.keyCompare(str(key("bob", "public")), bob_fp), "Bob's real key should match")
    print("    [RESULT] Fingerprints match. Only now does Alice encrypt for Bob.")


# ---------------------------------------------------------------- attack 4
def attack4():
    title("[ATTACK 4] Trudy pretends to be Alice (fake sender)")
    d = folder("attack4")
    alice_pub = rsa_oaep.load_public_key(str(key("alice", "public")))

    step("Everyone has Bob's public key, so Trudy writes a fake message 'from Alice' for Bob.")
    fake = b"Hi Bob, this is Alice. Please send the safe code to Trudy."
    encrypt(fake, d / "fake.txt", d / "fake.hyb", key("bob", "public"))
    signature.sign_file(rsa_oaep.load_private_key(str(key("trudy", "private"))),
                        str(d / "fake.hyb"), str(d / "fake.hyb.sig"))
    print("    Trudy sends fake.hyb and a signature made with HER private key.")

    print("\n  --- WITHOUT defense: Bob does not check the signature ---")
    step("Bob decrypts the file with his private key.")
    got, why = try_decrypt(d / "fake.hyb", key("bob", "private"), d / "bob_reads_fake.txt")
    expect(got == fake, "Bob should be able to decrypt Trudy's file")
    print(f"    Bob reads: {got.decode()}")
    print("    [RESULT] The file decrypts fine, so Bob believes Alice sent it.")

    print("\n  --- WITH defense: Bob checks the signature with ALICE's public key first ---")
    step("Bob verifies Trudy's file (signature.py).")
    if signature.verify_file(alice_pub, str(d / "fake.hyb"), str(d / "fake.hyb.sig")):
        expect(False, "Trudy's signature should NOT verify with Alice's public key")
    else:
        print("    [RESULT] Signature is NOT Alice's. Bob rejects the file without decrypting it.")

    step("For comparison: the real Alice sends a signed file.")
    real = b"Hi Bob, this is really Alice. See you at 7pm."
    encrypt(real, d / "real.txt", d / "real.hyb", key("bob", "public"))
    signature.sign_file(rsa_oaep.load_private_key(str(key("alice", "private"))),
                        str(d / "real.hyb"), str(d / "real.hyb.sig"))
    expect(signature.verify_file(alice_pub, str(d / "real.hyb"), str(d / "real.hyb.sig")),
           "Alice's real signature should verify")
    got, why = try_decrypt(d / "real.hyb", key("bob", "private"), d / "bob_reads_real.txt")
    expect(got == real, "Bob should decrypt Alice's real file")
    print(f"    [RESULT] Signature is valid, so Bob decrypts it: {got.decode()}")


# ---------------------------------------------------------------- main
ATTACKS = {
    "attack1": (attack1, "Trudy changes the file on the way", "aes_gcm.py (tag) and rsa_oaep.py"),
    "attack2": (attack2, "Trudy uses her own private key", "rsa_oaep.py"),
    "attack3": (attack3, "Trudy swaps Bob's public key", "keyInfo.py (fingerprint)"),
    "attack4": (attack4, "Trudy pretends to be Alice", "signature.py"),
}

if __name__ == "__main__":
    args = [a.lower() for a in sys.argv[1:]]
    PAUSE = "pause" in args
    chosen = [name for name in ATTACKS if name in args] or list(ATTACKS)
    setup()
    for name in chosen:
        ATTACKS[name][0]()

    title("SUMMARY: every attack was stopped")
    for name in chosen:
        _, what, blocked_by = ATTACKS[name]
        print(f"  {name.replace('attack', 'Attack ')}: {what:<36} blocked by {blocked_by}")
    print("\nFiles are in demo/out_attack/")
