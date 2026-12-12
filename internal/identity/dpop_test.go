package identity

import (
	"errors"
	"testing"
	"time"
)

func TestDPoP_MintVerifyAndNegativeCases(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	k1, err := GenerateDPoPKey()
	if err != nil {
		t.Fatalf("GenerateDPoPKey: %v", err)
	}
	k2, err := GenerateDPoPKey()
	if err != nil {
		t.Fatalf("GenerateDPoPKey 2: %v", err)
	}

	verifier := NewDPoPVerifier()
	verifier.Now = func() time.Time { return now }

	accessToken := "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJodW1hbjpkYXZlIn0.sig"
	target := "https://fleet.bsq.local/v1/board/post?foo=bar#frag"

	proof, err := k1.MintProof("POST", target, accessToken, now)
	if err != nil {
		t.Fatalf("MintProof: %v", err)
	}

	// Valid verification
	claims, err := verifier.VerifyProof(proof, DPoPVerifyRequest{
		Method:      "POST",
		TargetURI:   "https://fleet.bsq.local/v1/board/post",
		AccessToken: accessToken,
		ExpectedJKT: k1.Thumbprint(),
	})
	if err != nil {
		t.Fatalf("VerifyProof: %v", err)
	}
	if claims.HTM != "POST" || claims.HTU != "https://fleet.bsq.local/v1/board/post" {
		t.Fatalf("unexpected DPoP claims: %+v", claims)
	}

	// Replay rejected
	if _, err := verifier.VerifyProof(proof, DPoPVerifyRequest{
		Method:      "POST",
		TargetURI:   "https://fleet.bsq.local/v1/board/post",
		AccessToken: accessToken,
		ExpectedJKT: k1.Thumbprint(),
	}); !errors.Is(err, ErrDPoPReplay) {
		t.Fatalf("expected ErrDPoPReplay, got %v", err)
	}

	// Wrong key (jkt mismatch) rejected
	freshProof, _ := k1.MintProof("POST", target, accessToken, now)
	if _, err := verifier.VerifyProof(freshProof, DPoPVerifyRequest{
		Method:      "POST",
		TargetURI:   "https://fleet.bsq.local/v1/board/post",
		AccessToken: accessToken,
		ExpectedJKT: k2.Thumbprint(),
	}); !errors.Is(err, ErrDPoPKeyMismatch) {
		t.Fatalf("expected ErrDPoPKeyMismatch, got %v", err)
	}

	// Method tampering rejected
	pMethod, _ := k1.MintProof("GET", target, accessToken, now)
	if _, err := verifier.VerifyProof(pMethod, DPoPVerifyRequest{
		Method:      "POST",
		TargetURI:   "https://fleet.bsq.local/v1/board/post",
		AccessToken: accessToken,
		ExpectedJKT: k1.Thumbprint(),
	}); !errors.Is(err, ErrDPoPMethodMismatch) {
		t.Fatalf("expected ErrDPoPMethodMismatch, got %v", err)
	}

	// URI tampering rejected
	pURI, _ := k1.MintProof("POST", "https://fleet.bsq.local/v1/other", accessToken, now)
	if _, err := verifier.VerifyProof(pURI, DPoPVerifyRequest{
		Method:      "POST",
		TargetURI:   "https://fleet.bsq.local/v1/board/post",
		AccessToken: accessToken,
		ExpectedJKT: k1.Thumbprint(),
	}); !errors.Is(err, ErrDPoPURIMismatch) {
		t.Fatalf("expected ErrDPoPURIMismatch, got %v", err)
	}

	// ATH tampering rejected
	pATH, _ := k1.MintProof("POST", target, "different-token", now)
	if _, err := verifier.VerifyProof(pATH, DPoPVerifyRequest{
		Method:      "POST",
		TargetURI:   "https://fleet.bsq.local/v1/board/post",
		AccessToken: accessToken,
		ExpectedJKT: k1.Thumbprint(),
	}); !errors.Is(err, ErrDPoPATHMismatch) {
		t.Fatalf("expected ErrDPoPATHMismatch, got %v", err)
	}

	// Expired proof rejected
	pOld, _ := k1.MintProof("POST", target, accessToken, now.Add(-10*time.Minute))
	if _, err := verifier.VerifyProof(pOld, DPoPVerifyRequest{
		Method:      "POST",
		TargetURI:   "https://fleet.bsq.local/v1/board/post",
		AccessToken: accessToken,
		ExpectedJKT: k1.Thumbprint(),
	}); !errors.Is(err, ErrDPoPExpired) {
		t.Fatalf("expected ErrDPoPExpired, got %v", err)
	}
}
