package token

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/UnitVectorY-Labs/authzgcpk8stokeninjector/internal/config"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func withMockTransport(t *testing.T, fn roundTripFunc) {
	t.Helper()
	oldTransport := http.DefaultTransport
	http.DefaultTransport = fn
	t.Cleanup(func() { http.DefaultTransport = oldTransport })
}

func TestTokenJSON(t *testing.T) {
	cfg := &config.Config{ProjectNumber: "123", WorkloadIdentityPool: "pool", WorkloadProvider: "provider", ServiceAccountEmail: "account@example.com"}
	tests := []struct {
		name, response, wantBody, wantToken string
		sts, wantError                      bool
	}{
		{"STS valid", `{"access_token":"access","expires_in":3600,"token_type":"Bearer"}`, `{"grant_type":"urn:ietf:params:oauth:grant-type:token-exchange","audience":"//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/providers/provider","scope":"https://www.googleapis.com/auth/cloud-platform","requested_token_type":"urn:ietf:params:oauth:token-type:access_token","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","subject_token":"subject"}`, "access", true, false},
		{"IAM valid", `{"token":"identity"}`, `{"audience":"audience","includeEmail":true}`, "identity", false, false},
		{"STS duplicate key", `{"access_token":"first","access_token":"second"}`, "", "", true, true},
		{"IAM duplicate key", `{"token":"first","token":"second"}`, "", "", false, true},
		{"STS invalid UTF-8", "{\"access_token\":\"\xff\"}", "", "", true, true},
		{"IAM invalid UTF-8", "{\"token\":\"\xff\"}", "", "", false, true},
		{"STS case mismatch", `{"ACCESS_TOKEN":"access"}`, "", "", true, true},
		{"IAM case mismatch", `{"Token":"identity"}`, "", "", false, true},
		{"STS trailing value", `{"access_token":"access"} {}`, "", "", true, true},
		{"IAM trailing value", `{"token":"identity"} {}`, "", "", false, true},
	}
	oldTransport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = oldTransport })
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatal(err)
				}
				if tt.wantBody != "" && string(body) != tt.wantBody {
					t.Errorf("request body = %s, want %s", body, tt.wantBody)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tt.response)), Header: make(http.Header)}, nil
			})
			var got string
			var err error
			if tt.sts {
				got, err = exchangeToken(cfg, "subject")
			} else {
				got, err = generateIdentityToken(cfg, "access", "audience")
			}
			if (err != nil) != tt.wantError {
				t.Fatalf("error = %v, want error %v", err, tt.wantError)
			}
			if got != tt.wantToken {
				t.Errorf("token = %q, want %q", got, tt.wantToken)
			}
		})
	}
}

func TestExchangeToken_RequestAndErrors(t *testing.T) {
	cfg := &config.Config{
		ProjectNumber:        "123456789",
		WorkloadIdentityPool: "test-pool",
		WorkloadProvider:     "test-provider",
	}

	t.Run("verifies request metadata", func(t *testing.T) {
		withMockTransport(t, func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodPost {
				t.Errorf("method = %s, want POST", r.Method)
			}
			if r.URL.String() != stsUrl {
				t.Errorf("url = %s, want %s", r.URL.String(), stsUrl)
			}
			if got := r.Header.Get("Content-Type"); got != "application/json" {
				t.Errorf("Content-Type = %q, want application/json", got)
			}
			var req STSRequest
			if err := json.UnmarshalRead(r.Body, &req); err != nil {
				t.Fatalf("failed to decode STS request: %v", err)
			}
			if req.GrantType != grantType {
				t.Errorf("grant_type = %q, want %q", req.GrantType, grantType)
			}
			if req.SubjectToken != "test-k8s-token" {
				t.Errorf("subject_token = %q, want test-k8s-token", req.SubjectToken)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"access_token":"test-access-token","expires_in":3600,"token_type":"Bearer"}`)),
				Header:     make(http.Header),
			}, nil
		})

		got, err := exchangeToken(cfg, "test-k8s-token")
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if got != "test-access-token" {
			t.Errorf("token = %q, want test-access-token", got)
		}
	})

	t.Run("server error", func(t *testing.T) {
		withMockTransport(t, func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusInternalServerError,
				Status:     "500 Internal Server Error",
				Body:       io.NopCloser(strings.NewReader("internal server error")),
				Header:     make(http.Header),
			}, nil
		})

		_, err := exchangeToken(cfg, "test-k8s-token")
		if err == nil || !strings.Contains(err.Error(), "STS returned non-OK status") {
			t.Fatalf("expected non-OK status error, got: %v", err)
		}
	})

	t.Run("empty access token", func(t *testing.T) {
		withMockTransport(t, func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"access_token":"","expires_in":3600,"token_type":"Bearer"}`)),
				Header:     make(http.Header),
			}, nil
		})

		_, err := exchangeToken(cfg, "test-k8s-token")
		if err == nil || !strings.Contains(err.Error(), "empty access token") {
			t.Fatalf("expected empty access token error, got: %v", err)
		}
	})

	t.Run("invalid JSON", func(t *testing.T) {
		withMockTransport(t, func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("not-valid-json")),
				Header:     make(http.Header),
			}, nil
		})

		_, err := exchangeToken(cfg, "test-k8s-token")
		if err == nil || !strings.Contains(err.Error(), "failed to decode STS response") {
			t.Fatalf("expected decode error, got: %v", err)
		}
	})

	t.Run("transport error", func(t *testing.T) {
		withMockTransport(t, func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("connection refused")
		})

		_, err := exchangeToken(cfg, "test-k8s-token")
		if err == nil || !strings.Contains(err.Error(), "failed to call STS") {
			t.Fatalf("expected call error, got: %v", err)
		}
	})
}

func TestGenerateIdentityToken_RequestAndErrors(t *testing.T) {
	cfg := &config.Config{
		ServiceAccountEmail: "test@test-project.iam.gserviceaccount.com",
	}

	t.Run("verifies request metadata", func(t *testing.T) {
		withMockTransport(t, func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodPost {
				t.Errorf("method = %s, want POST", r.Method)
			}
			wantURL := "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/test@test-project.iam.gserviceaccount.com:generateIdToken"
			if r.URL.String() != wantURL {
				t.Errorf("url = %s, want %s", r.URL.String(), wantURL)
			}
			if got := r.Header.Get("Authorization"); got != "Bearer test-access-token" {
				t.Errorf("Authorization = %q, want Bearer test-access-token", got)
			}
			if got := r.Header.Get("Content-Type"); got != "application/json" {
				t.Errorf("Content-Type = %q, want application/json", got)
			}
			var req IAMRequest
			if err := json.UnmarshalRead(r.Body, &req); err != nil {
				t.Fatalf("failed to decode IAM request: %v", err)
			}
			if req.Audience != "https://example.com" {
				t.Errorf("audience = %q, want https://example.com", req.Audience)
			}
			if !req.IncludeEmail {
				t.Error("expected includeEmail to be true")
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"token":"test-identity-token"}`)),
				Header:     make(http.Header),
			}, nil
		})

		got, err := generateIdentityToken(cfg, "test-access-token", "https://example.com")
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if got != "test-identity-token" {
			t.Errorf("token = %q, want test-identity-token", got)
		}
	})

	t.Run("server error", func(t *testing.T) {
		withMockTransport(t, func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Status:     "403 Forbidden",
				Body:       io.NopCloser(strings.NewReader("forbidden")),
				Header:     make(http.Header),
			}, nil
		})

		_, err := generateIdentityToken(cfg, "test-access-token", "https://example.com")
		if err == nil || !strings.Contains(err.Error(), "IAM returned non-OK status") {
			t.Fatalf("expected non-OK status error, got: %v", err)
		}
	})

	t.Run("empty identity token", func(t *testing.T) {
		withMockTransport(t, func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"token":""}`)),
				Header:     make(http.Header),
			}, nil
		})

		_, err := generateIdentityToken(cfg, "test-access-token", "https://example.com")
		if err == nil || !strings.Contains(err.Error(), "empty identity token") {
			t.Fatalf("expected empty identity token error, got: %v", err)
		}
	})

	t.Run("invalid JSON", func(t *testing.T) {
		withMockTransport(t, func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("not-valid-json")),
				Header:     make(http.Header),
			}, nil
		})

		_, err := generateIdentityToken(cfg, "test-access-token", "https://example.com")
		if err == nil || !strings.Contains(err.Error(), "failed to decode IAM response") {
			t.Fatalf("expected decode error, got: %v", err)
		}
	})

	t.Run("transport error", func(t *testing.T) {
		withMockTransport(t, func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("connection refused")
		})

		_, err := generateIdentityToken(cfg, "test-access-token", "https://example.com")
		if err == nil || !strings.Contains(err.Error(), "failed to call IAM") {
			t.Fatalf("expected call error, got: %v", err)
		}
	})
}

func TestGetIdentityToken(t *testing.T) {
	t.Run("file not found", func(t *testing.T) {
		cfg := &config.Config{
			K8STokenPath: filepath.Join(t.TempDir(), "nonexistent-token"),
		}

		_, err := GetIdentityToken(cfg, "https://example.com")
		if err == nil || !strings.Contains(err.Error(), "failed to read JWT") {
			t.Fatalf("expected read error, got: %v", err)
		}
	})

	t.Run("end to end success", func(t *testing.T) {
		tokenPath := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(tokenPath, []byte("test-k8s-jwt-token"), 0o600); err != nil {
			t.Fatalf("failed to write token file: %v", err)
		}

		withMockTransport(t, func(r *http.Request) (*http.Response, error) {
			switch r.URL.String() {
			case stsUrl:
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"access_token":"test-access-token","expires_in":3600,"token_type":"Bearer"}`)),
					Header:     make(http.Header),
				}, nil
			case "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/test@test-project.iam.gserviceaccount.com:generateIdToken":
				if got := r.Header.Get("Authorization"); got != "Bearer test-access-token" {
					t.Errorf("Authorization = %q, want Bearer test-access-token", got)
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"token":"test-identity-token"}`)),
					Header:     make(http.Header),
				}, nil
			default:
				t.Fatalf("unexpected request URL: %s", r.URL.String())
				return nil, nil
			}
		})

		cfg := &config.Config{
			K8STokenPath:         tokenPath,
			ProjectNumber:        "123456789",
			WorkloadIdentityPool: "test-pool",
			WorkloadProvider:     "test-provider",
			ServiceAccountEmail:  "test@test-project.iam.gserviceaccount.com",
		}

		got, err := GetIdentityToken(cfg, "https://example.com")
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if got != "test-identity-token" {
			t.Errorf("token = %q, want test-identity-token", got)
		}
	})

	t.Run("propagates STS error", func(t *testing.T) {
		tokenPath := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(tokenPath, []byte("test-k8s-jwt-token"), 0o600); err != nil {
			t.Fatalf("failed to write token file: %v", err)
		}

		withMockTransport(t, func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusUnauthorized,
				Status:     "401 Unauthorized",
				Body:       io.NopCloser(strings.NewReader("unauthorized")),
				Header:     make(http.Header),
			}, nil
		})

		cfg := &config.Config{
			K8STokenPath:         tokenPath,
			ProjectNumber:        "123456789",
			WorkloadIdentityPool: "test-pool",
			WorkloadProvider:     "test-provider",
			ServiceAccountEmail:  "test@test-project.iam.gserviceaccount.com",
		}

		_, err := GetIdentityToken(cfg, "https://example.com")
		if err == nil || !strings.Contains(err.Error(), "failed to exchange token") {
			t.Fatalf("expected exchange error, got: %v", err)
		}
	})

	t.Run("propagates IAM error", func(t *testing.T) {
		tokenPath := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(tokenPath, []byte("test-k8s-jwt-token"), 0o600); err != nil {
			t.Fatalf("failed to write token file: %v", err)
		}

		withMockTransport(t, func(r *http.Request) (*http.Response, error) {
			if r.URL.String() == stsUrl {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"access_token":"test-access-token","expires_in":3600,"token_type":"Bearer"}`)),
					Header:     make(http.Header),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Status:     "403 Forbidden",
				Body:       io.NopCloser(strings.NewReader("forbidden")),
				Header:     make(http.Header),
			}, nil
		})

		cfg := &config.Config{
			K8STokenPath:         tokenPath,
			ProjectNumber:        "123456789",
			WorkloadIdentityPool: "test-pool",
			WorkloadProvider:     "test-provider",
			ServiceAccountEmail:  "test@test-project.iam.gserviceaccount.com",
		}

		_, err := GetIdentityToken(cfg, "https://example.com")
		if err == nil || !strings.Contains(err.Error(), "failed to generate identity token") {
			t.Fatalf("expected generate identity token error, got: %v", err)
		}
	})
}
