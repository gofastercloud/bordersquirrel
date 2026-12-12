package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
)

const (
	// MaxDelegationDepth bounds the nested RFC 8693 act chain depth.
	MaxDelegationDepth = 16

	NetworkPolicyNone      = "none"
	NetworkPolicyLoopback  = "loopback"
	NetworkPolicyAllowlist = "allowlist"
)

var (
	ErrInvalidToken        = errors.New("invalid delegation token")
	ErrTokenExpired        = errors.New("delegation token expired")
	ErrAudienceMismatch    = errors.New("delegation token audience mismatch (RFC 8707)")
	ErrPrivilegeEscalation = errors.New("delegation token exchange attempted privilege escalation (RFC 8693/9396)")
	ErrActorChainTooDeep   = errors.New("delegation actor chain exceeds maximum depth")
)

// ActorClaim represents an RFC 8693 nested delegation actor chain.
type ActorClaim struct {
	Sub     string      `json:"sub"`
	Role    string      `json:"role,omitempty"`
	Project string      `json:"project,omitempty"`
	Act     *ActorClaim `json:"act,omitempty"`
}

// ConfirmationClaim represents RFC 7800 / RFC 9449 proof-of-possession key binding.
type ConfirmationClaim struct {
	JKT string `json:"jkt"`
}

// AuthorizationDetail represents an RFC 9396 Rich Authorization Request (RAR)
// capability object aligned with WorktreeGrant v2.
type AuthorizationDetail struct {
	Type            string   `json:"type"`
	Project         string   `json:"project,omitempty"`
	Role            string   `json:"role,omitempty"`
	Actions         []string `json:"actions,omitempty"`
	OwnedPaths      []string `json:"owned_paths,omitempty"`
	AllowedTools    []string `json:"allowed_tools,omitempty"`
	AllowedBinaries []string `json:"allowed_binaries,omitempty"`
	NetworkPolicy   string   `json:"network_policy,omitempty"`
	EgressAllowlist []string `json:"egress_allowlist,omitempty"`
}

// DelegationClaims represents the JWT payload for a BorderSquirrel delegation token.
type DelegationClaims struct {
	JTI                  string                `json:"jti"`
	Iss                  string                `json:"iss"`
	Sub                  string                `json:"sub"`
	Act                  *ActorClaim           `json:"act,omitempty"`
	Aud                  string                `json:"aud"`
	Iat                  int64                 `json:"iat"`
	Exp                  int64                 `json:"exp"`
	RootSessionID        string                `json:"root_session_id"`
	RootGrantID          string                `json:"root_grant_id"`
	Cnf                  *ConfirmationClaim    `json:"cnf,omitempty"`
	AuthorizationDetails []AuthorizationDetail `json:"authorization_details"`
}

// ExchangeRequest specifies the parameters for an RFC 8693 multi-hop token exchange.
type ExchangeRequest struct {
	Actor                ActorClaim
	Audience             string
	TTL                  time.Duration
	Exp                  int64
	Confirmation         *ConfirmationClaim
	AuthorizationDetails []AuthorizationDetail
}

// VerifyDelegationOptions configures delegation token verification.
type VerifyDelegationOptions struct {
	ExpectedAudience string
	Revocations      *RevocationStore
	Now              func() time.Time
	ClockSkew        time.Duration
}

// TokenAuthority mints, exchanges, and verifies Ed25519 (EdDSA) delegation JWTs.
type TokenAuthority struct {
	Issuer string
	KeyID  string
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	now    func() time.Time
}

// GenerateTokenAuthority creates a new TokenAuthority with a fresh ephemeral Ed25519 keypair.
func GenerateTokenAuthority(issuer string) (*TokenAuthority, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate token authority key: %w", err)
	}
	return NewTokenAuthority(issuer, pub, priv)
}

// NewTokenAuthority constructs a TokenAuthority from an existing Ed25519 keypair.
func NewTokenAuthority(issuer string, pub ed25519.PublicKey, priv ed25519.PrivateKey) (*TokenAuthority, error) {
	if strings.TrimSpace(issuer) == "" {
		return nil, errors.New("token authority issuer is required")
	}
	if len(pub) != ed25519.PublicKeySize || len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 keypair size")
	}
	kidBytes := make([]byte, 8)
	if _, err := rand.Read(kidBytes); err != nil {
		return nil, fmt.Errorf("generate key ID: %w", err)
	}
	return &TokenAuthority{
		Issuer: issuer,
		KeyID:  hex.EncodeToString(kidBytes),
		pub:    pub,
		priv:   priv,
		now:    time.Now,
	}, nil
}

// SetClock overrides the clock used by TokenAuthority (primarily for tests).
func (ta *TokenAuthority) SetClock(now func() time.Time) {
	if now != nil {
		ta.now = now
	}
}

// PublicKey returns the Ed25519 public key used to verify tokens.
func (ta *TokenAuthority) PublicKey() ed25519.PublicKey {
	return ta.pub
}

// MintDelegation validates claims and signs an EdDSA JWT.
func (ta *TokenAuthority) MintDelegation(claims DelegationClaims) (string, DelegationClaims, error) {
	now := ta.now().UTC()
	if claims.Iss == "" {
		claims.Iss = ta.Issuer
	}
	if claims.JTI == "" {
		jti, err := randomHexID(16)
		if err != nil {
			return "", DelegationClaims{}, err
		}
		claims.JTI = jti
	}
	if claims.Iat == 0 {
		claims.Iat = now.Unix()
	}
	if claims.Exp == 0 {
		claims.Exp = claims.Iat + int64(DefaultSVIDTTL.Seconds())
	}
	if err := validateDelegationClaims(claims); err != nil {
		return "", DelegationClaims{}, err
	}
	signed, err := ta.signJWT(claims)
	if err != nil {
		return "", DelegationClaims{}, err
	}
	return signed, claims, nil
}

// ExchangeToken performs an RFC 8693 token exchange with strict monotonic attenuation.
func (ta *TokenAuthority) ExchangeToken(parentToken string, req ExchangeRequest) (string, DelegationClaims, error) {
	parent, err := ta.VerifyDelegation(parentToken, VerifyDelegationOptions{
		ExpectedAudience: "*", // Exchange verifies signature/expiry/revocation; caller may re-target aud.
	})
	if err != nil {
		return "", DelegationClaims{}, err
	}

	if strings.TrimSpace(req.Actor.Sub) == "" {
		return "", DelegationClaims{}, fmt.Errorf("%w: exchange actor.sub is required", ErrInvalidToken)
	}
	if req.Actor.Act != nil {
		return "", DelegationClaims{}, fmt.Errorf("%w: exchange actor must not supply nested act", ErrPrivilegeEscalation)
	}
	if actorDepth(parent.Act)+1 > MaxDelegationDepth {
		return "", DelegationClaims{}, ErrActorChainTooDeep
	}

	now := ta.now().UTC().Unix()
	childExp := parent.Exp
	if req.Exp > 0 {
		if req.Exp > parent.Exp {
			return "", DelegationClaims{}, fmt.Errorf("%w: requested exp %d exceeds parent exp %d", ErrPrivilegeEscalation, req.Exp, parent.Exp)
		}
		childExp = req.Exp
	} else if req.TTL > 0 {
		cand := now + int64(req.TTL.Seconds())
		if cand > parent.Exp {
			return "", DelegationClaims{}, fmt.Errorf("%w: requested TTL exceeds parent exp %d", ErrPrivilegeEscalation, parent.Exp)
		}
		childExp = cand
	}

	aud := strings.TrimSpace(req.Audience)
	if aud == "" {
		aud = parent.Aud
	}

	cnf := req.Confirmation
	if cnf == nil {
		cnf = parent.Cnf
	}

	details := req.AuthorizationDetails
	if len(details) == 0 {
		details = cloneDetails(parent.AuthorizationDetails)
	} else {
		if err := verifyRARAttenuation(parent.AuthorizationDetails, details); err != nil {
			return "", DelegationClaims{}, err
		}
	}

	jti, err := randomHexID(16)
	if err != nil {
		return "", DelegationClaims{}, err
	}

	newAct := &ActorClaim{
		Sub:     req.Actor.Sub,
		Role:    req.Actor.Role,
		Project: req.Actor.Project,
		Act:     parent.Act,
	}

	child := DelegationClaims{
		JTI:                  jti,
		Iss:                  ta.Issuer,
		Sub:                  parent.Sub,
		Act:                  newAct,
		Aud:                  aud,
		Iat:                  now,
		Exp:                  childExp,
		RootSessionID:        parent.RootSessionID,
		RootGrantID:          parent.RootGrantID,
		Cnf:                  cnf,
		AuthorizationDetails: details,
	}
	if err := validateDelegationClaims(child); err != nil {
		return "", DelegationClaims{}, err
	}
	signed, err := ta.signJWT(child)
	if err != nil {
		return "", DelegationClaims{}, err
	}
	return signed, child, nil
}

// VerifyDelegation verifies the EdDSA signature, expiry, RFC 8707 audience,
// RAR validity, and cascading revocation status of tokenStr.
func (ta *TokenAuthority) VerifyDelegation(tokenStr string, opts VerifyDelegationOptions) (DelegationClaims, error) {
	claims, err := ta.parseAndVerifySignature(tokenStr)
	if err != nil {
		return DelegationClaims{}, err
	}
	if err := validateDelegationClaims(claims); err != nil {
		return DelegationClaims{}, err
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = ta.now
	}
	now := nowFn().UTC().Unix()
	skew := int64(opts.ClockSkew.Seconds())

	if now-skew > claims.Exp {
		return DelegationClaims{}, fmt.Errorf("%w: expired at %d (now=%d)", ErrTokenExpired, claims.Exp, now)
	}
	if claims.Iat > now+skew+60 {
		return DelegationClaims{}, fmt.Errorf("%w: issued in the future (%d > %d)", ErrInvalidToken, claims.Iat, now)
	}

	if opts.ExpectedAudience != "*" {
		if strings.TrimSpace(opts.ExpectedAudience) == "" || claims.Aud != opts.ExpectedAudience {
			return DelegationClaims{}, fmt.Errorf("%w: got %q, want %q", ErrAudienceMismatch, claims.Aud, opts.ExpectedAudience)
		}
	}

	if opts.Revocations != nil {
		if err := opts.Revocations.CheckDelegation(claims); err != nil {
			return DelegationClaims{}, err
		}
	}

	return claims, nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
}

func (ta *TokenAuthority) signJWT(claims DelegationClaims) (string, error) {
	hdrBytes, err := json.Marshal(jwtHeader{
		Alg: "EdDSA",
		Typ: "JWT",
		Kid: ta.KeyID,
	})
	if err != nil {
		return "", fmt.Errorf("marshal JWT header: %w", err)
	}
	payBytes, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal JWT claims: %w", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
	sig := ed25519.Sign(ta.priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (ta *TokenAuthority) parseAndVerifySignature(tokenStr string) (DelegationClaims, error) {
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		return DelegationClaims{}, fmt.Errorf("%w: malformed JWT", ErrInvalidToken)
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return DelegationClaims{}, fmt.Errorf("%w: invalid header encoding", ErrInvalidToken)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return DelegationClaims{}, fmt.Errorf("%w: invalid header JSON", ErrInvalidToken)
	}
	if hdr.Alg != "EdDSA" {
		return DelegationClaims{}, fmt.Errorf("%w: unsupported alg %q", ErrInvalidToken, hdr.Alg)
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return DelegationClaims{}, fmt.Errorf("%w: invalid signature encoding", ErrInvalidToken)
	}
	signingInput := parts[0] + "." + parts[1]
	if !ed25519.Verify(ta.pub, []byte(signingInput), sig) {
		return DelegationClaims{}, fmt.Errorf("%w: signature verification failed", ErrInvalidToken)
	}

	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return DelegationClaims{}, fmt.Errorf("%w: invalid payload encoding", ErrInvalidToken)
	}
	var claims DelegationClaims
	if err := json.Unmarshal(payBytes, &claims); err != nil {
		return DelegationClaims{}, fmt.Errorf("%w: invalid payload JSON", ErrInvalidToken)
	}
	return claims, nil
}

func validateDelegationClaims(c DelegationClaims) error {
	if strings.TrimSpace(c.JTI) == "" {
		return fmt.Errorf("%w: jti is required", ErrInvalidToken)
	}
	if strings.TrimSpace(c.Iss) == "" {
		return fmt.Errorf("%w: iss is required", ErrInvalidToken)
	}
	if strings.TrimSpace(c.Sub) == "" {
		return fmt.Errorf("%w: sub is required", ErrInvalidToken)
	}
	if strings.TrimSpace(c.Aud) == "" {
		return fmt.Errorf("%w: aud is required", ErrInvalidToken)
	}
	if strings.TrimSpace(c.RootSessionID) == "" {
		return fmt.Errorf("%w: root_session_id is required", ErrInvalidToken)
	}
	if strings.TrimSpace(c.RootGrantID) == "" {
		return fmt.Errorf("%w: root_grant_id is required", ErrInvalidToken)
	}
	if c.Exp <= c.Iat {
		return fmt.Errorf("%w: exp must be after iat", ErrInvalidToken)
	}
	if actorDepth(c.Act) > MaxDelegationDepth {
		return ErrActorChainTooDeep
	}
	if err := validateActor(c.Act); err != nil {
		return err
	}
	if len(c.AuthorizationDetails) == 0 {
		return fmt.Errorf("%w: authorization_details must be non-empty", ErrInvalidToken)
	}
	for i, d := range c.AuthorizationDetails {
		if err := validateAuthDetail(d); err != nil {
			return fmt.Errorf("%w: authorization_details[%d]: %v", ErrInvalidToken, i, err)
		}
	}
	return nil
}

func validateActor(a *ActorClaim) error {
	for cur := a; cur != nil; cur = cur.Act {
		if strings.TrimSpace(cur.Sub) == "" {
			return fmt.Errorf("%w: actor sub is required", ErrInvalidToken)
		}
	}
	return nil
}

func actorDepth(a *ActorClaim) int {
	depth := 0
	for cur := a; cur != nil; cur = cur.Act {
		depth++
		if depth > MaxDelegationDepth+1 {
			return depth
		}
	}
	return depth
}

func validateAuthDetail(d AuthorizationDetail) error {
	if strings.TrimSpace(d.Type) == "" {
		return errors.New("type is required")
	}
	if d.NetworkPolicy != "" && networkPolicyRank(d.NetworkPolicy) < 0 {
		return fmt.Errorf("invalid network_policy %q", d.NetworkPolicy)
	}
	for _, p := range d.OwnedPaths {
		if !isSafeOwnedPath(p) {
			return fmt.Errorf("unsafe owned_path %q", p)
		}
	}
	return nil
}

func verifyRARAttenuation(parents, children []AuthorizationDetail) error {
	for _, child := range children {
		if err := validateAuthDetail(child); err != nil {
			return fmt.Errorf("%w: %v", ErrPrivilegeEscalation, err)
		}
		matched := false
		for _, parent := range parents {
			if detailAttenuates(parent, child) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%w: child authorization_detail %q/%q/%q exceeds parent capabilities", ErrPrivilegeEscalation, child.Type, child.Project, child.Role)
		}
	}
	return nil
}

func detailAttenuates(parent, child AuthorizationDetail) bool {
	if parent.Type != child.Type {
		return false
	}
	if parent.Project != "" && child.Project != parent.Project {
		return false
	}
	if parent.Role != "" && child.Role != parent.Role {
		return false
	}
	if !isSubset(child.Actions, parent.Actions) {
		return false
	}
	if !isSubset(child.AllowedTools, parent.AllowedTools) {
		return false
	}
	if !isSubset(child.AllowedBinaries, parent.AllowedBinaries) {
		return false
	}
	if !pathsAttenuated(parent.OwnedPaths, child.OwnedPaths) {
		return false
	}
	parentRank := networkPolicyRank(parent.NetworkPolicy)
	childRank := networkPolicyRank(child.NetworkPolicy)
	if parentRank < 0 {
		parentRank = 0 // empty defaults to most restrictive ("none")
	}
	if childRank < 0 {
		childRank = 0
	}
	if childRank > parentRank {
		return false
	}
	if childRank == 2 { // allowlist
		if !isSubset(child.EgressAllowlist, parent.EgressAllowlist) {
			return false
		}
	} else if len(child.EgressAllowlist) > 0 {
		return false
	}
	return true
}

func networkPolicyRank(p string) int {
	switch p {
	case "", NetworkPolicyNone:
		return 0
	case NetworkPolicyLoopback:
		return 1
	case NetworkPolicyAllowlist:
		return 2
	default:
		return -1
	}
}

func isSubset(child, parent []string) bool {
	for _, item := range child {
		if !slices.Contains(parent, item) {
			return false
		}
	}
	return true
}

func pathsAttenuated(parentPaths, childPaths []string) bool {
	if len(childPaths) == 0 {
		return true
	}
	if len(parentPaths) == 0 {
		return false
	}
	for _, cp := range childPaths {
		if !isSafeOwnedPath(cp) {
			return false
		}
		covered := false
		for _, pp := range parentPaths {
			if isPathContained(cp, pp) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func isSafeOwnedPath(p string) bool {
	if strings.TrimSpace(p) == "" || strings.Contains(p, "\\") || strings.Contains(p, "..") {
		return false
	}
	if strings.HasPrefix(p, "/") {
		return false
	}
	return true
}

func isPathContained(child, parent string) bool {
	if !isSafeOwnedPath(child) || !isSafeOwnedPath(parent) {
		return false
	}
	c := path.Clean(strings.TrimSuffix(child, "/"))
	p := path.Clean(strings.TrimSuffix(parent, "/"))
	if c == p {
		return true
	}
	// Handle recursive glob suffix "dir/**" or "dir/*"
	if strings.HasSuffix(p, "/**") {
		prefix := strings.TrimSuffix(p, "/**")
		return c == prefix || strings.HasPrefix(c, prefix+"/")
	}
	if strings.HasSuffix(p, "/*") {
		prefix := strings.TrimSuffix(p, "/*")
		if !strings.HasPrefix(c, prefix+"/") {
			return false
		}
		rest := strings.TrimPrefix(c, prefix+"/")
		return !strings.Contains(rest, "/") && !strings.Contains(rest, "**")
	}
	// Directory containment: parent "internal/identity" contains "internal/identity/spiffe.go"
	if strings.HasSuffix(parent, "/") {
		return strings.HasPrefix(c, p+"/")
	}
	return false
}

func cloneDetails(in []AuthorizationDetail) []AuthorizationDetail {
	out := make([]AuthorizationDetail, len(in))
	for i, d := range in {
		out[i] = AuthorizationDetail{
			Type:            d.Type,
			Project:         d.Project,
			Role:            d.Role,
			Actions:         slices.Clone(d.Actions),
			OwnedPaths:      slices.Clone(d.OwnedPaths),
			AllowedTools:    slices.Clone(d.AllowedTools),
			AllowedBinaries: slices.Clone(d.AllowedBinaries),
			NetworkPolicy:   d.NetworkPolicy,
			EgressAllowlist: slices.Clone(d.EgressAllowlist),
		}
	}
	return out
}

func randomHexID(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate random ID: %w", err)
	}
	return hex.EncodeToString(b), nil
}
