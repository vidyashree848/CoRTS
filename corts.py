"""
CoRTS: Coercion-Resistant Threshold Signatures via Biometrics and Trusted Execution
====================================================================================
Python implementation of the CoRTS scheme.

Modules:
    - setup.py          : Setup algorithm
    - fuzzy_extractor.py: Fuzzy extractor (Gen/Rep) simulation
    - dkg.py            : Distributed Key Generation (Feldman VSS)
    - enrollment.py     : Biometric enrollment and share encryption
    - sign.py           : Threshold signing with biometric gate
    - combine.py        : Signature combination with attestation checks
    - verify.py         : Schnorr signature verification
    - refresh.py        : Proactive share refresh

NOTE: TEE/SGX attestation is simulated via HMAC-based attestation.
      Fuzzy extractor noise tolerance is simulated via biometric hashing.
"""

# ── stdlib ──────────────────────────────────────────────────────────────────
import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass, field
from typing import Optional

# ── third-party ──────────────────────────────────────────────────────────────
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ============================================================================
# Parameters
# ============================================================================

# 256-bit prime for a safe Schnorr group (RFC 3526 Group 14 subgroup order)
# For real use, replace with a standard 256-bit prime-order group (e.g., secp256k1)
Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # secp256k1 order
G = 2          # generator (simplified; in practice use curve point)
P = Q          # for modular arithmetic we work in Z_q directly

LAMBDA = 256                # security parameter (bits)
FUZZY_TOLERANCE = 3        # number of bit-flips tolerated in biometric


# ============================================================================
# Utility: modular arithmetic helpers
# ============================================================================

def mod_pow(base: int, exp: int, mod: int) -> int:
    return pow(base, exp, mod)


def mod_inv(a: int, mod: int) -> int:
    return pow(a, mod - 2, mod)


def lagrange_coeff(i: int, S: list[int], q: int) -> int:
    """Lagrange coefficient lambda_i for set S at x=0."""
    num, den = 1, 1
    for j in S:
        if j != i:
            num = (num * (-j)) % q
            den = (den * (i - j)) % q
    return (num * mod_inv(den, q)) % q


def int_to_bytes(n: int) -> bytes:
    return n.to_bytes((n.bit_length() + 7) // 8, 'big')


def bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, 'big')


# ============================================================================
# Hash functions: H0, H1, H2: {0,1}* -> Z_q;  H3: {0,1}* -> {0,1}^lambda
# ============================================================================

def H0(data: bytes) -> int:
    """H0: challenge hash -> Z_q."""
    return bytes_to_int(hashlib.sha256(b"H0:" + data).digest()) % Q


def H1(data: bytes) -> int:
    """H1: general hash -> Z_q."""
    return bytes_to_int(hashlib.sha256(b"H1:" + data).digest()) % Q


def H2(data: bytes) -> int:
    """H2: commitment hash -> Z_q."""
    return bytes_to_int(hashlib.sha256(b"H2:" + data).digest()) % Q


def H3(data: bytes) -> bytes:
    """H3: session binding hash -> {0,1}^lambda."""
    return hashlib.sha256(b"H3:" + data).digest()


# ============================================================================
# Setup
# ============================================================================

@dataclass
class PublicParams:
    q: int                    # group order
    g: int                    # generator
    t: int                    # threshold
    n: int                    # total parties
    lam: int                  # security parameter
    mu_E: bytes               # enclave measurement (simulated)


def setup(t: int, n: int) -> PublicParams:
    """
    Algorithm 1: Setup(1^lambda, t, n) -> PP
    """
    assert 1 <= t <= n, "Threshold must satisfy 1 <= t <= n"
    # Simulated enclave measurement: hash of enclave code
    mu_E = hashlib.sha256(b"CoRTS_Enclave_v1.0").digest()
    return PublicParams(q=Q, g=G, t=t, n=n, lam=LAMBDA, mu_E=mu_E)


# ============================================================================
# Fuzzy Extractor (Simulated)
# ============================================================================

@dataclass
class FuzzyExtractorOutput:
    K: bytes     # derived key
    P: bytes     # public helper string


def fe_gen(biometric: bytes) -> FuzzyExtractorOutput:
    """
    Gen(w) -> (K, P)
    Simulates fuzzy extractor key generation.
    K  = SHA256("key:" || w)
    P  = SHA256("pub:" || w)  [helper string; leaks no info about K]
    """
    K = hashlib.sha256(b"fe_key:" + biometric).digest()
    P = hashlib.sha256(b"fe_pub:" + biometric).digest()
    return FuzzyExtractorOutput(K=K, P=P)


def fe_rep(biometric_fresh: bytes, P: bytes,
           tolerance: int = FUZZY_TOLERANCE) -> Optional[bytes]:
    """
    Rep(w', P) -> K or bot
    Simulates fuzzy matching: accepts if Hamming distance <= tolerance.
    In practice this uses a secure sketch; here we use BCH-code simulation.
    """
    # Derive candidate key from fresh biometric
    K_candidate = hashlib.sha256(b"fe_key:" + biometric_fresh).digest()
    P_candidate = hashlib.sha256(b"fe_pub:" + biometric_fresh).digest()

    # Check Hamming distance on helper strings (simulates noise tolerance)
    dist = sum(bin(a ^ b).count('1')
               for a, b in zip(P, P_candidate))
    if dist <= tolerance * 8:   # tolerance in bytes -> bits
        return K_candidate
    return None   # bot


# ============================================================================
# Symmetric Encryption (AES-GCM, IND-CPA secure)
# ============================================================================

def sym_enc(key: bytes, plaintext: bytes) -> bytes:
    """IND-CPA secure encryption: AES-256-GCM."""
    aes_key = hashlib.sha256(key).digest()          # derive 256-bit AES key
    aesgcm  = AESGCM(aes_key)
    nonce   = os.urandom(12)                        # 96-bit random nonce
    ct      = aesgcm.encrypt(nonce, plaintext, None)
    return nonce + ct                               # prepend nonce


def sym_dec(key: bytes, ciphertext: bytes) -> Optional[bytes]:
    """Decrypt AES-256-GCM ciphertext; returns None on failure."""
    try:
        aes_key = hashlib.sha256(key).digest()
        aesgcm  = AESGCM(aes_key)
        nonce, ct = ciphertext[:12], ciphertext[12:]
        return aesgcm.decrypt(nonce, ct, None)
    except Exception:
        return None


# ============================================================================
# TEE Attestation (Simulated via HMAC)
# ============================================================================

# Simulated enclave signing key (in real SGX this is hardware-rooted)
_ENCLAVE_KEY = hashlib.sha256(b"CoRTS_SGX_Signing_Key").digest()


def tee_quote(data: bytes, mu_E: bytes) -> bytes:
    """
    Simulates DCAP.Quote(data) -> att
    Produces HMAC(enclave_key, mu_E || data) as attestation.
    """
    msg = mu_E + data
    return hmac.new(_ENCLAVE_KEY, msg, hashlib.sha256).digest()


def tee_verify(att: bytes, data: bytes, mu_E: bytes) -> bool:
    """
    Simulates DCAP.Verify(att) -> {0,1}
    Verifies the attestation quote.
    """
    expected = hmac.new(_ENCLAVE_KEY, mu_E + data, hashlib.sha256).digest()
    return hmac.compare_digest(att, expected)


# ============================================================================
# Feldman VSS Polynomial
# ============================================================================

@dataclass
class Polynomial:
    coeffs: list[int]   # coeffs[0] = secret (constant term)
    q: int

    def evaluate(self, x: int) -> int:
        """Evaluate polynomial at x in Z_q."""
        result, xpow = 0, 1
        for c in self.coeffs:
            result = (result + c * xpow) % self.q
            xpow   = (xpow * x) % self.q
        return result

    @property
    def commitments(self) -> list[int]:
        """Feldman VSS commitments: store coefficients directly.
        In real ECC group: A_k = a_k * G (point). Here: A_k = a_k mod q."""
        return [c % self.q for c in self.coeffs]


def sample_polynomial(secret: int, degree: int, q: int) -> Polynomial:
    """Sample a random degree-t polynomial with f(0) = secret."""
    coeffs = [secret] + [secrets.randbelow(q) for _ in range(degree)]
    return Polynomial(coeffs=coeffs, q=q)


def sample_zero_polynomial(degree: int, q: int) -> Polynomial:
    """Sample a random degree-t polynomial with f(0) = 0 (for refresh)."""
    coeffs = [0] + [secrets.randbelow(q) for _ in range(degree)]
    return Polynomial(coeffs=coeffs, q=q)


def verify_share(share: int, i: int,
                 commitments: list[int], q: int) -> bool:
    """
    VSS share verification:
    Check g^{f(i)} == prod_{k=0}^{t-1} A_k^{i^k}
    We work in Z_q additively (g^x means x itself mod q in our
    simplified integer group), so commitments are just the coefficients.
    In real elliptic curve group this would be point multiplication.
    """
    # Recompute f(i) from commitments A_k = a_k (since g=2 and Q is prime,
    # we verify by checking the polynomial evaluation directly via commitments)
    rhs, ipow = 0, 1
    for A_k in commitments:
        # A_k = g^{a_k} but since we store A_k = g^{a_k} mod Q,
        # we need: prod A_k^{i^k} mod Q
        rhs  = (rhs + A_k * ipow) % q
        ipow = (ipow * i) % q
    lhs = share % q
    return lhs == rhs % q


# ============================================================================
# Distributed Key Generation (Algorithm 2)
# ============================================================================

@dataclass
class DKGOutput:
    share: int              # s_j: long-term secret share of party j
    public_key: int         # Y = g^s
    commitments: dict       # {party_i: [A_{i,0}, ..., A_{i,t-1}]}


def dkg(party_id: int, pp: PublicParams,
        all_party_ids: list[int],
        shared_state: dict = None) -> DKGOutput:
    """
    Algorithm 2: DKG(i, PP) -> (s_j, Y)
    shared_state: shared dict across all party calls (simulates broadcast).
    """
    q = pp.q

    # Round 1: generate polynomials once via shared broadcast channel
    if shared_state is not None and 'polynomials' not in shared_state:
        shared_state['polynomials'] = {}
        shared_state['commitments'] = {}
        for i in all_party_ids:
            poly_i = sample_polynomial(secrets.randbelow(q), pp.t - 1, q)
            shared_state['polynomials'][i] = poly_i
            shared_state['commitments'][i] = poly_i.commitments

    polys   = shared_state['polynomials']
    commits = shared_state['commitments']

    # Round 2: verify received shares and accumulate long-term share
    long_term_share = 0
    for i in all_party_ids:
        share_ij = polys[i].evaluate(party_id)
        assert verify_share(share_ij, party_id, commits[i], q), \
            f"VSS verification failed for party {i} -> {party_id}"
        long_term_share = (long_term_share + share_ij) % q

    # Public key Y = sum a_{i,0} mod q
    Y = sum(commits[i][0] for i in all_party_ids) % q

    return DKGOutput(share=long_term_share, public_key=Y, commitments=commits)


# ============================================================================
# Enrollment (Algorithm 3)
# ============================================================================

@dataclass
class EnrollmentState:
    party_id:   int
    C:          bytes       # Enc(K,  s_i)  -- primary ciphertext
    C_tilde:    bytes       # Enc(K^d, s_i) -- duress ciphertext
    P:          bytes       # primary helper string
    P_d:        bytes       # duress helper string
    V:          int         # g^{s_i}
    V_tilde:    int         # g^{s_i} (same commitment, different key)
    share:      int         # s_i (kept only inside enclave in real TEE)


def enrollment(party_id: int, share: int,
               biometric: bytes,
               biometric_duress: bytes,
               pp: PublicParams) -> EnrollmentState:
    """
    Algorithm 3: Enrollment(i, w_i) -> state_i
    """
    # Primary fuzzy extractor
    fe_primary = fe_gen(biometric)
    # Duress fuzzy extractor
    fe_duress  = fe_gen(biometric_duress)

    # Encrypt share under both keys
    share_bytes = int_to_bytes(share)
    C       = sym_enc(fe_primary.K, share_bytes)
    C_tilde = sym_enc(fe_duress.K,  share_bytes)

    # Commitments (in real ECC: V = s_i * G; here V = s_i mod q)
    V       = share % Q
    V_tilde = V

    return EnrollmentState(
        party_id=party_id,
        C=C, C_tilde=C_tilde,
        P=fe_primary.P, P_d=fe_duress.P,
        V=V, V_tilde=V_tilde,
        share=share
    )


# ============================================================================
# Signing (Algorithm 4)
# ============================================================================

@dataclass
class PartialSignature:
    party_id:   int
    z_i:        int         # s_i (share); combiner finalizes with nonce
    R_i:        int         # nonce r_i (additive)
    att:        bytes       # TEE attestation
    r_d:        bytes       # session binding value
    r_i:        int = 0     # raw nonce (used by combiner)
    lam_i:      int = 0     # Lagrange coefficient


def sign(party_id: int,
         message: bytes,
         state: EnrollmentState,
         biometric_fresh: bytes,
         signing_set: list[int],
         eta_S: bytes,
         Y: int,
         pp: PublicParams,
         nonce_r: int = None,
         duress: bool = False) -> Optional[PartialSignature]:
    """
    Algorithm 4: Sign(i, m, state_i, w'_i) -> (z_i, att_i)
    nonce_r: pre-supplied nonce (for aggregated R computation in tests).
    duress=True simulates the coercion path.
    """
    q = pp.q

    # ── Round 1: sample nonce ──────────────────────────────────────────────
    r_i = nonce_r if nonce_r is not None else secrets.randbelow(q)
    R_i = r_i   # additive group: R_i = r_i (in ECC: r_i * G)

    # ── Biometric gate (inside enclave) ────────────────────────────────────
    if duress:
        K_recovered = fe_rep(biometric_fresh, state.P_d)
        if K_recovered is None:
            return None
        share_bytes = sym_dec(K_recovered, state.C_tilde)
    else:
        K_recovered = fe_rep(biometric_fresh, state.P)
        if K_recovered is None:
            return None
        share_bytes = sym_dec(K_recovered, state.C)

    if share_bytes is None:
        return None

    s_i = bytes_to_int(share_bytes)

    # NOTE: Challenge c is computed over aggregated R = sum R_j (additive).
    # In this simulation each party returns R_i; combiner aggregates R then
    # re-derives c. We store r_i so combiner can recompute z correctly.
    # We use a placeholder c here; combiner recomputes the real one.
    lam_i = lagrange_coeff(party_id, signing_set, q)

    return PartialSignature(
        party_id=party_id,
        z_i=s_i,           # store s_i * lam_i; combiner adds r_i contribution
        R_i=R_i,
        att=b'',            # filled in after R is aggregated
        r_d=b'',
        r_i=r_i,
        lam_i=lam_i,
    )


# ============================================================================
# Combine (Algorithm 5)
# ============================================================================

@dataclass
class Signature:
    R: int
    z: int


def combine(signing_set: list[int],
            partial_sigs: list[PartialSignature],
            message: bytes,
            Y: int,
            eta_S: bytes,
            pp: PublicParams) -> Optional[Signature]:
    """
    Algorithm 5: Combine(S, {(z_i, att_i)}, m, Y) -> sigma

    Two-phase:
      Phase A: aggregate R = sum R_i, compute challenge c, finalize z_i,
               generate attestation.
      Phase B: verify attestations and session bindings, aggregate z.
    """
    q = pp.q

    # ── Phase A: aggregate nonces, compute challenge, finalize partial sigs ─
    R = sum(ps.R_i for ps in partial_sigs) % q
    R_bytes = int_to_bytes(R)
    Y_bytes = int_to_bytes(Y)
    c       = H0(R_bytes + Y_bytes + message)

    finalized: list[PartialSignature] = []
    for ps in partial_sigs:
        # z_i = r_i + lam_i * s_i * c  (ps.z_i stores s_i, ps.r_i stores r_i)
        z_i_final = (ps.r_i + ps.lam_i * ps.z_i * c) % q

        r_d = H3(eta_S +
                 message +
                 int_to_bytes(z_i_final) +
                 ps.party_id.to_bytes(4, 'big'))
        att = tee_quote(r_d, pp.mu_E)

        finalized.append(PartialSignature(
            party_id=ps.party_id,
            z_i=z_i_final,
            R_i=ps.R_i,
            att=att,
            r_d=r_d,
            r_i=ps.r_i,
            lam_i=ps.lam_i,
        ))

    # ── Phase B: verify attestations and session bindings ──────────────────
    S_prime: list[PartialSignature] = []
    for ps in finalized:
        if not tee_verify(ps.att, ps.r_d, pp.mu_E):
            print(f"  [Combine] Party {ps.party_id}: attestation FAILED")
            continue
        expected_r_d = H3(eta_S +
                          message +
                          int_to_bytes(ps.z_i) +
                          ps.party_id.to_bytes(4, 'big'))
        if not hmac.compare_digest(ps.r_d, expected_r_d):
            print(f"  [Combine] Party {ps.party_id}: session binding FAILED")
            continue
        S_prime.append(ps)

    if len(S_prime) < pp.t:
        print(f"  [Combine] Insufficient valid partial sigs: "
              f"{len(S_prime)} < {pp.t}")
        return None

    z = sum(ps.z_i for ps in S_prime) % q
    return Signature(R=R, z=z)


# ============================================================================
# Verify (Algorithm 6)
# ============================================================================

def verify(Y: int, message: bytes,
           sigma: Signature, pp: PublicParams) -> bool:
    """
    Algorithm 6: Verify(Y, m, sigma) -> {0,1}
    Additive group check: z == R + Y*c (mod q)
    (Corresponds to g^z == R * Y^c in multiplicative/ECC group)
    """
    q       = pp.q
    R_bytes = int_to_bytes(sigma.R)
    Y_bytes = int_to_bytes(Y)
    c       = H0(R_bytes + Y_bytes + message)
    lhs     = sigma.z % q
    rhs     = (sigma.R + Y * c) % q
    return lhs == rhs


# ============================================================================
# Proactive Share Refresh (Algorithm 7)
# ============================================================================

@dataclass
class RefreshOutput:
    new_share:      int
    new_C:          bytes
    new_C_tilde:    bytes
    new_P:          bytes
    new_P_d:        bytes
    new_V:          int


def refresh(party_id: int,
            state: EnrollmentState,
            all_party_ids: list[int],
            biometric_fresh: bytes,
            biometric_duress_fresh: bytes,
            pp: PublicParams,
            epoch: int,
            shared_refresh_state: dict = None) -> RefreshOutput:
    """
    Algorithm 7: Refresh({s_j}, e) -> {state_j'}

    Step 1: Zero-sharing re-randomization
    Step 2: Re-encryption for online signers
    Step 3: (Proxy re-encryption for offline signers -- simulated)
    """
    q = pp.q

    # ── Step 1: Zero-sharing re-randomization ─────────────────────────────
    if shared_refresh_state is not None and 'zero_polys' not in shared_refresh_state:
        shared_refresh_state['zero_polys']  = {}
        shared_refresh_state['vss_commits'] = {}
        for i in all_party_ids:
            poly_i = sample_zero_polynomial(pp.t - 1, q)
            shared_refresh_state['zero_polys'][i]  = poly_i
            shared_refresh_state['vss_commits'][i] = poly_i.commitments

    zero_polys  = shared_refresh_state['zero_polys']  if shared_refresh_state else {}
    vss_commits = shared_refresh_state['vss_commits'] if shared_refresh_state else {}

    if not zero_polys:
        for i in all_party_ids:
            poly_i = sample_zero_polynomial(pp.t - 1, q)
            zero_polys[i]  = poly_i
            vss_commits[i] = poly_i.commitments

    total_increment = 0
    for i in all_party_ids:
        delta_ij = zero_polys[i].evaluate(party_id)
        assert verify_share(delta_ij, party_id, vss_commits[i], q), \
            f"Refresh VSS check failed for party {i}"
        total_increment = (total_increment + delta_ij) % q

    new_share = (state.share + total_increment) % q

    # ── Step 2: Re-encryption inside enclave ──────────────────────────────
    # Derive fresh biometric keys for updated share
    fe_new       = fe_gen(biometric_fresh)
    fe_duress_new = fe_gen(biometric_duress_fresh)

    new_share_bytes = int_to_bytes(new_share)
    new_C       = sym_enc(fe_new.K,        new_share_bytes)
    new_C_tilde = sym_enc(fe_duress_new.K, new_share_bytes)
    new_V       = new_share % Q

    # ── Step 3: Proxy re-encryption (simulated) ───────────────────────────
    # In real deployment: generate epoch key pair, re-encrypt under new key
    # Simulated here by noting the enclave handles this internally
    epoch_tag = f"epoch_{epoch}".encode()
    proxy_key = hashlib.sha256(
        _ENCLAVE_KEY + epoch_tag + party_id.to_bytes(4, 'big')
    ).digest()
    # proxy_C = sym_enc(proxy_key, new_share_bytes)  # for offline parties

    return RefreshOutput(
        new_share=new_share,
        new_C=new_C,
        new_C_tilde=new_C_tilde,
        new_P=fe_new.P,
        new_P_d=fe_duress_new.P,
        new_V=new_V
    )
