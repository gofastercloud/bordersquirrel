// Package identity provides pure-Go 1.24 stdlib agent workload identity primitives:
// SPIFFE/WIMSE workload IDs, short-lived Ed25519/X.509 SVIDs with TLS 1.3 mTLS,
// RFC 8693/8707/9396 delegation tokens with monotonic attenuation, RFC 9449 DPoP
// proof-of-possession, and thread-safe cascading revocation.
package identity

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ErrInvalidWorkloadID is returned when a SPIFFE workload URI fails parsing or validation.
var ErrInvalidWorkloadID = errors.New("invalid SPIFFE workload ID")

// WorkloadID represents a validated BorderSquirrel SPIFFE workload identity:
// spiffe://<trust-domain>/project/<project>/role/<role>[/agent/<id>].
type WorkloadID struct {
	TrustDomain string
	Project     string
	Role        string
	AgentID     string
}

// NewWorkloadID constructs and validates a WorkloadID from its components.
func NewWorkloadID(trustDomain, project, role, agentID string) (WorkloadID, error) {
	w := WorkloadID{
		TrustDomain: trustDomain,
		Project:     project,
		Role:        role,
		AgentID:     agentID,
	}
	if err := w.Validate(); err != nil {
		return WorkloadID{}, err
	}
	return w, nil
}

// ParseWorkloadID parses and strictly validates a SPIFFE workload URI.
func ParseWorkloadID(raw string) (WorkloadID, error) {
	if raw == "" {
		return WorkloadID{}, fmt.Errorf("%w: empty URI", ErrInvalidWorkloadID)
	}
	if strings.ContainsAny(raw, "?#\\ \t\r\n") || strings.Contains(raw, "%") {
		return WorkloadID{}, fmt.Errorf("%w: forbidden characters in %q", ErrInvalidWorkloadID, raw)
	}
	if !strings.HasPrefix(raw, "spiffe://") {
		return WorkloadID{}, fmt.Errorf("%w: scheme must be spiffe://", ErrInvalidWorkloadID)
	}

	u, err := url.Parse(raw)
	if err != nil {
		return WorkloadID{}, fmt.Errorf("%w: %v", ErrInvalidWorkloadID, err)
	}
	if u.Scheme != "spiffe" {
		return WorkloadID{}, fmt.Errorf("%w: invalid scheme %q", ErrInvalidWorkloadID, u.Scheme)
	}
	if u.User != nil {
		return WorkloadID{}, fmt.Errorf("%w: userinfo is forbidden", ErrInvalidWorkloadID)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return WorkloadID{}, fmt.Errorf("%w: query and fragment are forbidden", ErrInvalidWorkloadID)
	}
	if strings.Contains(u.Host, ":") {
		return WorkloadID{}, fmt.Errorf("%w: port is forbidden in trust domain", ErrInvalidWorkloadID)
	}
	if !strings.HasPrefix(u.Path, "/") || strings.HasSuffix(u.Path, "/") {
		return WorkloadID{}, fmt.Errorf("%w: invalid path %q", ErrInvalidWorkloadID, u.Path)
	}

	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) != 4 && len(parts) != 6 {
		return WorkloadID{}, fmt.Errorf("%w: expected /project/<p>/role/<r>[/agent/<id>], got %q", ErrInvalidWorkloadID, u.Path)
	}
	if parts[0] != "project" || parts[2] != "role" {
		return WorkloadID{}, fmt.Errorf("%w: expected /project/<p>/role/<r>, got %q", ErrInvalidWorkloadID, u.Path)
	}
	w := WorkloadID{
		TrustDomain: u.Host,
		Project:     parts[1],
		Role:        parts[3],
	}
	if len(parts) == 6 {
		if parts[4] != "agent" {
			return WorkloadID{}, fmt.Errorf("%w: expected /agent/<id> suffix, got %q", ErrInvalidWorkloadID, u.Path)
		}
		w.AgentID = parts[5]
		if w.AgentID == "" {
			return WorkloadID{}, fmt.Errorf("%w: empty agent ID", ErrInvalidWorkloadID)
		}
	}
	if err := w.Validate(); err != nil {
		return WorkloadID{}, err
	}
	return w, nil
}

// Validate checks that all fields of WorkloadID conform to SPIFFE and path-safety rules.
func (w WorkloadID) Validate() error {
	if err := validateTrustDomain(w.TrustDomain); err != nil {
		return err
	}
	if err := validateSegment("project", w.Project); err != nil {
		return err
	}
	if err := validateSegment("role", w.Role); err != nil {
		return err
	}
	if w.AgentID != "" {
		if err := validateSegment("agent", w.AgentID); err != nil {
			return err
		}
	}
	return nil
}

// String returns the canonical SPIFFE URI string.
func (w WorkloadID) String() string {
	base := "spiffe://" + w.TrustDomain + "/project/" + w.Project + "/role/" + w.Role
	if w.AgentID != "" {
		return base + "/agent/" + w.AgentID
	}
	return base
}

// URI returns the WorkloadID as a *url.URL suitable for x509.Certificate.URIs.
func (w WorkloadID) URI() *url.URL {
	u, _ := url.Parse(w.String())
	return u
}

// Equal reports whether two WorkloadIDs are identical.
func (w WorkloadID) Equal(other WorkloadID) bool {
	return w.TrustDomain == other.TrustDomain &&
		w.Project == other.Project &&
		w.Role == other.Role &&
		w.AgentID == other.AgentID
}

// MarshalText implements encoding.TextMarshaler.
func (w WorkloadID) MarshalText() ([]byte, error) {
	if err := w.Validate(); err != nil {
		return nil, err
	}
	return []byte(w.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (w *WorkloadID) UnmarshalText(text []byte) error {
	parsed, err := ParseWorkloadID(string(text))
	if err != nil {
		return err
	}
	*w = parsed
	return nil
}

func validateTrustDomain(td string) error {
	if td == "" || len(td) > 255 {
		return fmt.Errorf("%w: trust domain length must be 1..255", ErrInvalidWorkloadID)
	}
	if strings.HasPrefix(td, ".") || strings.HasSuffix(td, ".") ||
		strings.HasPrefix(td, "-") || strings.HasSuffix(td, "-") ||
		strings.Contains(td, "..") {
		return fmt.Errorf("%w: malformed trust domain %q", ErrInvalidWorkloadID, td)
	}
	for i := 0; i < len(td); i++ {
		c := td[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isPunct := c == '.' || c == '-' || c == '_'
		if !isLower && !isDigit && !isPunct {
			return fmt.Errorf("%w: invalid character %q in trust domain %q", ErrInvalidWorkloadID, c, td)
		}
	}
	return nil
}

func validateSegment(label, seg string) error {
	if seg == "" || len(seg) > 128 {
		return fmt.Errorf("%w: %s segment length must be 1..128", ErrInvalidWorkloadID, label)
	}
	if seg == "." || seg == ".." || strings.Contains(seg, "..") {
		return fmt.Errorf("%w: %s segment %q contains traversal", ErrInvalidWorkloadID, label, seg)
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		isPunct := c == '.' || c == '-' || c == '_'
		if !isAlpha && !isDigit && !isPunct {
			return fmt.Errorf("%w: invalid character %q in %s segment %q", ErrInvalidWorkloadID, c, label, seg)
		}
	}
	return nil
}
