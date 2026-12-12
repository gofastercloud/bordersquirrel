package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultDPoPMaxAge is the default maximum age of a DPoP proof.
	DefaultDPoPMaxAge = 5 * time.Minute
	// DefaultDPoPClockSkew is the default allowed clock skew for DPoP proofs.
	DefaultDPoPClockSkew = 30 * time.Second
)

var (
	ErrInvalidDPoP        = errors.New("invalid DPoP proof")
	ErrDPoPReplay         = errors.New("DPoP proof jti replay detected")
	ErrDPoPKeyMismatch    = errors.New("DPoP JWK thumbprint does not match token cnf.jkt")
	ErrDPoPMethodMismatch = errors.New("DPoP htm does not match HTTP method")
	ErrDPoPURIMismatch    = errors.New("DPoP htu does not match target URI")
	ErrDPoPATHMismatch    = errors.New("DPoP ath does not match access token hash")
	ErrDPoPExpired        = errors.New("DPoP proof iat is outside freshness window")
)

// Ed25519JWK represents an OKP Ed25519 JSON Web Key.
type Ed25519JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
}

// ComputeJWKThumbprint computes the RFC 7638 SHA-256 JWK thumbprint for an Ed25519 public key.
func ComputeJWKThumbprint(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("%w: invalid Ed25519 public key length", ErrInvalidDPoP)
	}
	// RFC 7638 requires lexicographically ordered members: crv, kty, x.
	x := base64.RawURLEncoding.EncodeToString(pub)
	canonical := fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":%q}`, x)
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// AccessTokenHash computes the RFC 9449 ath claim: base64url(sha256(token)).
func AccessTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// DPoPKey is an ephemeral Ed25519 keypair used to mint RFC 9449 DPoP proofs.
type DPoPKey struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	jkt  string
}

// GenerateDPoPKey creates a fresh ephemeral Ed25519 DPoP keypair.
func GenerateDPoPKey() (*DPoPKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate DPoP key: %w", err)
	}
	return NewDPoPKey(pub, priv)
}

// NewDPoPKey wraps an existing Ed25519 keypair as a DPoPKey.
func NewDPoPKey(pub ed25519.PublicKey, priv ed25519.PrivateKey) (*DPoPKey, error) {
	if len(pub) != ed25519.PublicKeySize || len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 keypair size")
	}
	jkt, err := ComputeJWKThumbprint(pub)
	if err != nil {
		return nil, err
	}
	return &DPoPKey{pub: pub, priv: priv, jkt: jkt}, nil
}

// Thumbprint returns the RFC 7638 SHA-256 JWK thumbprint (jkt).
func (k *DPoPKey) Thumbprint() string {
	return k.jkt
}

// JWK returns the public key as an Ed25519JWK.
func (k *DPoPKey) JWK() Ed25519JWK {
	return Ed25519JWK{
		Kty: "OKP",
		Crv: "Ed25519",
		X:   base64.RawURLEncoding.EncodeToString(k.pub),
	}
}

// DPoPClaims represents the payload of an RFC 9449 DPoP proof JWT.
type DPoPClaims struct {
	JTI string `json:"jti"`
	HTM string `json:"htm"`
	HTU string `json:"htu"`
	IAT int64  `json:"iat"`
	ATH string `json:"ath,omitempty"`
}

type dpopHeader struct {
	Typ string     `json:"typ"`
	Alg string     `json:"alg"`
	JWK Ed25519JWK `json:"jwk"`
}

// MintProof creates a signed RFC 9449 dpop+jwt proof bound to method, targetURI, and accessToken.
func (k *DPoPKey) MintProof(method, targetURI, accessToken string, now time.Time) (string, error) {
	htu, err := normalizeHTU(targetURI)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(method) == "" {
		return "", fmt.Errorf("%w: HTTP method is required", ErrInvalidDPoP)
	}
	jti, err := randomHexID(16)
	if err != nil {
		return "", err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	hdrBytes, err := json.Marshal(dpopHeader{
		Typ: "dpop+jwt",
		Alg: "EdDSA",
		JWK: k.JWK(),
	})
	if err != nil {
		return "", fmt.Errorf("marshal DPoP header: %w", err)
	}
	claims := DPoPClaims{
		JTI: jti,
		HTM: strings.ToUpper(strings.TrimSpace(method)),
		HTU: htu,
		IAT: now.UTC().Unix(),
	}
	if accessToken != "" {
		claims.ATH = AccessTokenHash(accessToken)
	}
	payBytes, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal DPoP claims: %w", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
	sig := ed25519.Sign(k.priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// DPoPVerifyRequest specifies the expected request context when verifying a DPoP proof.
type DPoPVerifyRequest struct {
	Method      string
	TargetURI   string
	AccessToken string
	ExpectedJKT string
}

// DPoPVerifier verifies RFC 9449 DPoP proofs and enforces single-use jti replay protection.
type DPoPVerifier struct {
	MaxAge    time.Duration
	ClockSkew time.Duration
	Now       func() time.Time

	mu   sync.Mutex
	seen map[string]int64
}

// NewDPoPVerifier constructs a DPoPVerifier with default freshness and replay settings.
func NewDPoPVerifier() *DPoPVerifier {
	return &DPoPVerifier{
		MaxAge:    DefaultDPoPMaxAge,
		ClockSkew: DefaultDPoPClockSkew,
		Now:       time.Now,
		seen:      make(map[string]int64),
	}
}

// VerifyProof validates proofJWT against req and records its jti in the replay cache.
func (v *DPoPVerifier) VerifyProof(proofJWT string, req DPoPVerifyRequest) (DPoPClaims, error) {
	parts := strings.Split(proofJWT, ".")
	if len(parts) != 3 {
		return DPoPClaims{}, fmt.Errorf("%w: malformed JWT", ErrInvalidDPoP)
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return DPoPClaims{}, fmt.Errorf("%w: invalid header encoding", ErrInvalidDPoP)
	}
	var hdr dpopHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return DPoPClaims{}, fmt.Errorf("%w: invalid header JSON", ErrInvalidDPoP)
	}
	if !strings.EqualFold(hdr.Typ, "dpop+jwt") {
		return DPoPClaims{}, fmt.Errorf("%w: invalid typ %q", ErrInvalidDPoP, hdr.Typ)
	}
	if hdr.Alg != "EdDSA" {
		return DPoPClaims{}, fmt.Errorf("%w: unsupported alg %q", ErrInvalidDPoP, hdr.Alg)
	}
	if hdr.JWK.Kty != "OKP" || hdr.JWK.Crv != "Ed25519" {
		return DPoPClaims{}, fmt.Errorf("%w: unsupported JWK %s/%s", ErrInvalidDPoP, hdr.JWK.Kty, hdr.JWK.Crv)
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(hdr.JWK.X)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return DPoPClaims{}, fmt.Errorf("%w: invalid Ed25519 JWK x", ErrInvalidDPoP)
	}
	pub := ed25519.PublicKey(pubBytes)

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return DPoPClaims{}, fmt.Errorf("%w: invalid signature encoding", ErrInvalidDPoP)
	}
	signingInput := parts[0] + "." + parts[1]
	if !ed25519.Verify(pub, []byte(signingInput), sig) {
		return DPoPClaims{}, fmt.Errorf("%w: signature verification failed", ErrInvalidDPoP)
	}

	jkt, err := ComputeJWKThumbprint(pub)
	if err != nil {
		return DPoPClaims{}, err
	}
	if req.ExpectedJKT != "" && jkt != req.ExpectedJKT {
		return DPoPClaims{}, fmt.Errorf("%w: got %s, want %s", ErrDPoPKeyMismatch, jkt, req.ExpectedJKT)
	}

	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return DPoPClaims{}, fmt.Errorf("%w: invalid payload encoding", ErrInvalidDPoP)
	}
	var claims DPoPClaims
	if err := json.Unmarshal(payBytes, &claims); err != nil {
		return DPoPClaims{}, fmt.Errorf("%w: invalid payload JSON", ErrInvalidDPoP)
	}
	if strings.TrimSpace(claims.JTI) == "" {
		return DPoPClaims{}, fmt.Errorf("%w: jti is required", ErrInvalidDPoP)
	}

	wantHTM := strings.ToUpper(strings.TrimSpace(req.Method))
	if wantHTM != "" && claims.HTM != wantHTM {
		return DPoPClaims{}, fmt.Errorf("%w: got %q, want %q", ErrDPoPMethodMismatch, claims.HTM, wantHTM)
	}

	if req.TargetURI != "" {
		wantHTU, err := normalizeHTU(req.TargetURI)
		if err != nil {
			return DPoPClaims{}, err
		}
		if claims.HTU != wantHTU {
			return DPoPClaims{}, fmt.Errorf("%w: got %q, want %q", ErrDPoPURIMismatch, claims.HTU, wantHTU)
		}
	}

	if req.AccessToken != "" {
		wantATH := AccessTokenHash(req.AccessToken)
		if claims.ATH != wantATH {
			return DPoPClaims{}, fmt.Errorf("%w: token hash mismatch", ErrDPoPATHMismatch)
		}
	}

	nowFn := v.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC().Unix()
	maxAge := v.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultDPoPMaxAge
	}
	skew := v.ClockSkew
	if skew < 0 {
		skew = 0
	}
	earliest := now - int64(maxAge.Seconds()) - int64(skew.Seconds())
	latest := now + int64(skew.Seconds())
	if claims.IAT < earliest || claims.IAT > latest {
		return DPoPClaims{}, fmt.Errorf("%w: iat=%d outside [%d, %d]", ErrDPoPExpired, claims.IAT, earliest, latest)
	}

	if err := v.recordJTI(claims.JTI, now, int64(maxAge.Seconds())+int64(skew.Seconds())); err != nil {
		return DPoPClaims{}, err
	}

	return claims, nil
}

func (v *DPoPVerifier) recordJTI(jti string, nowUnix, retentionSeconds int64) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.seen == nil {
		v.seen = make(map[string]int64)
	}
	for k, exp := range v.seen {
		if nowUnix > exp {
			delete(v.seen, k)
		}
	}
	if _, exists := v.seen[jti]; exists {
		return fmt.Errorf("%w: %s", ErrDPoPReplay, jti)
	}
	v.seen[jti] = nowUnix + retentionSeconds
	return nil
}

func normalizeHTU(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("%w: invalid target URI %q", ErrInvalidDPoP, raw)
	}
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return u.String(), nil
}
