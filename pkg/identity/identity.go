// Package identity provides a thin, stable, zero-external-dependency public API
// for SPIFFE/WIMSE workload identities, short-lived Ed25519/X.509 mTLS SVIDs,
// RFC 8693/8707/9396 delegation tokens, RFC 9449 DPoP proofs, and cascading revocation.
package identity

import (
	"crypto/ed25519"
	"crypto/x509"
	"time"

	internalid "github.com/gofastercloud/bordersquirrel/internal/identity"
)

const (
	DefaultSVIDTTL         = internalid.DefaultSVIDTTL
	MaxSVIDTTL             = internalid.MaxSVIDTTL
	MaxDelegationDepth     = internalid.MaxDelegationDepth
	DefaultDPoPMaxAge      = internalid.DefaultDPoPMaxAge
	DefaultDPoPClockSkew   = internalid.DefaultDPoPClockSkew
	NetworkPolicyNone      = internalid.NetworkPolicyNone
	NetworkPolicyLoopback  = internalid.NetworkPolicyLoopback
	NetworkPolicyAllowlist = internalid.NetworkPolicyAllowlist

	RevocationRootSession = internalid.RevocationRootSession
	RevocationRootGrant   = internalid.RevocationRootGrant
	RevocationToken       = internalid.RevocationToken
	RevocationWorkload    = internalid.RevocationWorkload
)

var (
	ErrInvalidWorkloadID   = internalid.ErrInvalidWorkloadID
	ErrSVIDExpired         = internalid.ErrSVIDExpired
	ErrUntrustedDomain     = internalid.ErrUntrustedDomain
	ErrMissingSPIFFESAN    = internalid.ErrMissingSPIFFESAN
	ErrMultipleSPIFFESANs  = internalid.ErrMultipleSPIFFESANs
	ErrSVIDRevoked         = internalid.ErrSVIDRevoked
	ErrUnexpectedPeerID    = internalid.ErrUnexpectedPeerID
	ErrInvalidToken        = internalid.ErrInvalidToken
	ErrTokenExpired        = internalid.ErrTokenExpired
	ErrAudienceMismatch    = internalid.ErrAudienceMismatch
	ErrPrivilegeEscalation = internalid.ErrPrivilegeEscalation
	ErrActorChainTooDeep   = internalid.ErrActorChainTooDeep
	ErrInvalidDPoP         = internalid.ErrInvalidDPoP
	ErrDPoPReplay          = internalid.ErrDPoPReplay
	ErrDPoPKeyMismatch     = internalid.ErrDPoPKeyMismatch
	ErrDPoPMethodMismatch  = internalid.ErrDPoPMethodMismatch
	ErrDPoPURIMismatch     = internalid.ErrDPoPURIMismatch
	ErrDPoPATHMismatch     = internalid.ErrDPoPATHMismatch
	ErrDPoPExpired         = internalid.ErrDPoPExpired
	ErrTokenRevoked        = internalid.ErrTokenRevoked
)

type (
	WorkloadID              = internalid.WorkloadID
	Authority               = internalid.Authority
	AuthorityOption         = internalid.AuthorityOption
	TLSConfigOptions        = internalid.TLSConfigOptions
	ActorClaim              = internalid.ActorClaim
	ConfirmationClaim       = internalid.ConfirmationClaim
	AuthorizationDetail     = internalid.AuthorizationDetail
	DelegationClaims        = internalid.DelegationClaims
	ExchangeRequest         = internalid.ExchangeRequest
	VerifyDelegationOptions = internalid.VerifyDelegationOptions
	TokenAuthority          = internalid.TokenAuthority
	Ed25519JWK              = internalid.Ed25519JWK
	DPoPKey                 = internalid.DPoPKey
	DPoPClaims              = internalid.DPoPClaims
	DPoPVerifyRequest       = internalid.DPoPVerifyRequest
	DPoPVerifier            = internalid.DPoPVerifier
	RevocationKind          = internalid.RevocationKind
	RevocationEntry         = internalid.RevocationEntry
	RevocationStore         = internalid.RevocationStore
)

func NewWorkloadID(trustDomain, project, role, agentID string) (WorkloadID, error) {
	return internalid.NewWorkloadID(trustDomain, project, role, agentID)
}

func ParseWorkloadID(raw string) (WorkloadID, error) {
	return internalid.ParseWorkloadID(raw)
}

func WithAuthorityClock(now func() time.Time) AuthorityOption {
	return internalid.WithAuthorityClock(now)
}

func NewAuthority(trustDomain string, opts ...AuthorityOption) (*Authority, error) {
	return internalid.NewAuthority(trustDomain, opts...)
}

func ExtractWorkloadID(cert *x509.Certificate) (WorkloadID, error) {
	return internalid.ExtractWorkloadID(cert)
}

func GenerateTokenAuthority(issuer string) (*TokenAuthority, error) {
	return internalid.GenerateTokenAuthority(issuer)
}

func NewTokenAuthority(issuer string, pub ed25519.PublicKey, priv ed25519.PrivateKey) (*TokenAuthority, error) {
	return internalid.NewTokenAuthority(issuer, pub, priv)
}

func ComputeJWKThumbprint(pub ed25519.PublicKey) (string, error) {
	return internalid.ComputeJWKThumbprint(pub)
}

func AccessTokenHash(token string) string {
	return internalid.AccessTokenHash(token)
}

func GenerateDPoPKey() (*DPoPKey, error) {
	return internalid.GenerateDPoPKey()
}

func NewDPoPKey(pub ed25519.PublicKey, priv ed25519.PrivateKey) (*DPoPKey, error) {
	return internalid.NewDPoPKey(pub, priv)
}

func NewDPoPVerifier() *DPoPVerifier {
	return internalid.NewDPoPVerifier()
}

func NewRevocationStore() *RevocationStore {
	return internalid.NewRevocationStore()
}

func OpenRevocationStore(path string) (*RevocationStore, error) {
	return internalid.OpenRevocationStore(path)
}
