package jwt

import (
	"encoding/base64"
	"encoding/json/v2"
	"strings"
	"testing"
	"time"
)

// createTestJWT creates a simple unsigned JWT with the given claims for testing.
func createTestJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("failed to marshal claims: %v", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(claimsJSON)
	return header + "." + payload + "."
}

func TestParseJWT_ValidToken(t *testing.T) {
	expTime := time.Now().Add(1 * time.Hour).Unix()
	token := createTestJWT(t, map[string]any{
		"aud": "https://example.com",
		"exp": float64(expTime),
	})

	aud, exp, err := ParseJWT(token)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if aud != "https://example.com" {
		t.Errorf("expected audience 'https://example.com', got %q", aud)
	}
	if exp.Unix() != expTime {
		t.Errorf("expected exp %d, got %d", expTime, exp.Unix())
	}
}

func TestParseJWT_InvalidInputs(t *testing.T) {
	futureExp := float64(time.Now().Add(1 * time.Hour).Unix())

	tests := []struct {
		name           string
		token          string
		wantErrContain string
	}{
		{
			name:           "missing aud",
			token:          createTestJWT(t, map[string]any{"exp": futureExp}),
			wantErrContain: "exp or aud claim not found or invalid",
		},
		{
			name:           "missing exp",
			token:          createTestJWT(t, map[string]any{"aud": "https://example.com"}),
			wantErrContain: "exp or aud claim not found or invalid",
		},
		{
			name:           "both claims missing",
			token:          createTestJWT(t, map[string]any{"sub": "user123"}),
			wantErrContain: "exp or aud claim not found or invalid",
		},
		{
			name:           "exp not numeric",
			token:          createTestJWT(t, map[string]any{"aud": "https://example.com", "exp": "not-a-number"}),
			wantErrContain: "exp or aud claim not found or invalid",
		},
		{
			name:           "aud not string",
			token:          createTestJWT(t, map[string]any{"aud": 12345, "exp": futureExp}),
			wantErrContain: "exp or aud claim not found or invalid",
		},
		{
			name:  "invalid token format",
			token: "not-a-valid-jwt",
		},
		{
			name:  "empty token",
			token: "",
		},
		{
			name:  "invalid base64",
			token: "header.!!!invalid-base64!!!.signature",
		},
		{
			name: "invalid JSON payload",
			token: base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." +
				base64.RawURLEncoding.EncodeToString([]byte(`not-json`)) + ".",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := ParseJWT(tt.token)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if tt.wantErrContain != "" && !strings.Contains(err.Error(), tt.wantErrContain) {
				t.Errorf("error = %q, want substring %q", err.Error(), tt.wantErrContain)
			}
		})
	}
}
