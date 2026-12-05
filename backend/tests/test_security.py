from app.security import hash_password, verify_password, token_digest, random_token

def test_password_hash_verifies_and_is_not_plaintext():
    raw = "Correct horse battery staple 2026!"
    hashed = hash_password(raw)
    assert hashed != raw
    assert verify_password(hashed, raw)
    assert not verify_password(hashed, "wrong password")

def test_random_tokens_are_unique_and_digest_is_one_way():
    first, second = random_token(), random_token()
    assert first != second
    assert len(token_digest(first)) == 64
    assert token_digest(first) != first
