package cache

import (
	"encoding/base64"
	"encoding/json/v2"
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

func TestNewJwtCache(t *testing.T) {
	c := NewJwtCache()
	if c == nil {
		t.Fatal("expected non-nil cache")
	}
	if c.JwtMap == nil {
		t.Fatal("expected non-nil JwtMap")
	}
	if len(c.JwtMap) != 0 {
		t.Errorf("expected empty JwtMap, got %d entries", len(c.JwtMap))
	}
}

func TestAddJwt_ValidToken(t *testing.T) {
	c := NewJwtCache()
	before := time.Now()
	expTime := before.Add(1 * time.Hour).Unix()
	token := createTestJWT(t, map[string]any{
		"aud": "https://example.com",
		"exp": float64(expTime),
	})

	c.AddJwt(token)
	after := time.Now()

	if len(c.JwtMap) != 1 {
		t.Fatalf("expected 1 entry in cache, got %d", len(c.JwtMap))
	}

	info, ok := c.JwtMap["https://example.com"]
	if !ok {
		t.Fatal("expected entry for 'https://example.com'")
	}
	if info.Jwt != token {
		t.Error("stored JWT does not match input token")
	}
	if info.ExpirationTime.Unix() != expTime {
		t.Errorf("expected expiration %d, got %d", expTime, info.ExpirationTime.Unix())
	}
	if info.AddedAt.Before(before) || info.AddedAt.After(after) {
		t.Errorf("expected AddedAt between %v and %v, got %v", before, after, info.AddedAt)
	}
}

func TestAddJwt_InvalidToken(t *testing.T) {
	c := NewJwtCache()
	c.AddJwt("invalid-token")

	if len(c.JwtMap) != 0 {
		t.Errorf("expected empty cache after adding invalid token, got %d entries", len(c.JwtMap))
	}
}

func TestAddJwt_MissingClaims(t *testing.T) {
	c := NewJwtCache()

	token := createTestJWT(t, map[string]any{
		"exp": float64(time.Now().Add(1 * time.Hour).Unix()),
	})

	c.AddJwt(token)

	if len(c.JwtMap) != 0 {
		t.Errorf("expected empty cache after adding token with missing aud, got %d entries", len(c.JwtMap))
	}
}

func TestAddJwt_MultipleAudiences(t *testing.T) {
	c := NewJwtCache()
	expTime := time.Now().Add(1 * time.Hour).Unix()

	token1 := createTestJWT(t, map[string]any{
		"aud": "https://api1.example.com",
		"exp": float64(expTime),
	})
	token2 := createTestJWT(t, map[string]any{
		"aud": "https://api2.example.com",
		"exp": float64(expTime),
	})

	c.AddJwt(token1)
	c.AddJwt(token2)

	if len(c.JwtMap) != 2 {
		t.Fatalf("expected 2 entries in cache, got %d", len(c.JwtMap))
	}
}

func TestAddJwt_OverwriteExisting(t *testing.T) {
	c := NewJwtCache()
	audience := "https://example.com"

	token1 := createTestJWT(t, map[string]any{
		"aud": audience,
		"exp": float64(time.Now().Add(1 * time.Hour).Unix()),
	})
	token2 := createTestJWT(t, map[string]any{
		"aud": audience,
		"exp": float64(time.Now().Add(2 * time.Hour).Unix()),
	})

	c.AddJwt(token1)
	c.AddJwt(token2)

	if len(c.JwtMap) != 1 {
		t.Fatalf("expected 1 entry in cache, got %d", len(c.JwtMap))
	}
	if c.JwtMap[audience].Jwt != token2 {
		t.Error("expected cache to contain the second token")
	}
}

func TestGetJwt_ValidNonExpired(t *testing.T) {
	c := NewJwtCache()
	expTime := time.Now().Add(1 * time.Hour).Unix()
	token := createTestJWT(t, map[string]any{
		"aud": "https://example.com",
		"exp": float64(expTime),
	})

	c.AddJwt(token)

	result, found := c.GetJwt("https://example.com")
	if !found {
		t.Fatal("expected to find token in cache")
	}
	if result != token {
		t.Error("retrieved token does not match stored token")
	}
}

func TestGetJwt_NotFound(t *testing.T) {
	c := NewJwtCache()

	_, found := c.GetJwt("https://nonexistent.example.com")
	if found {
		t.Error("expected token not to be found")
	}
}

func TestGetJwt_ExpirationThresholds(t *testing.T) {
	now := time.Now()

	tests := []struct {
		name           string
		addedAt        time.Time
		expirationTime time.Time
		wantFound      bool
	}{
		{
			name:           "well within lifetime",
			addedAt:        now,
			expirationTime: now.Add(2 * time.Hour),
			wantFound:      true,
		},
		{
			name:           "under 75 percent elapsed",
			addedAt:        now.Add(-44 * time.Minute),
			expirationTime: now.Add(16 * time.Minute),
			wantFound:      true,
		},
		{
			name:           "at 75 percent elapsed",
			addedAt:        now.Add(-45 * time.Minute),
			expirationTime: now.Add(15 * time.Minute),
			wantFound:      false,
		},
		{
			name:           "over 75 percent elapsed",
			addedAt:        now.Add(-50 * time.Minute),
			expirationTime: now.Add(10 * time.Minute),
			wantFound:      false,
		},
		{
			name:           "already expired",
			addedAt:        now.Add(-1 * time.Hour),
			expirationTime: now.Add(-1 * time.Minute),
			wantFound:      false,
		},
		{
			name:           "expired before added",
			addedAt:        now.Add(-5 * time.Minute),
			expirationTime: now.Add(-10 * time.Minute),
			wantFound:      false,
		},
		{
			name:           "added after expiration with future exp",
			addedAt:        now.Add(2 * time.Hour),
			expirationTime: now.Add(1 * time.Hour),
			wantFound:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewJwtCache()
			c.JwtMap["https://example.com"] = JwtInfo{
				Jwt:            "test-token",
				ExpirationTime: tt.expirationTime,
				AddedAt:        tt.addedAt,
			}

			got, found := c.GetJwt("https://example.com")
			if found != tt.wantFound {
				t.Fatalf("GetJwt() found = %v, want %v", found, tt.wantFound)
			}
			if tt.wantFound && got != "test-token" {
				t.Errorf("GetJwt() token = %q, want %q", got, "test-token")
			}
			if !tt.wantFound && got != "" {
				t.Errorf("GetJwt() token = %q, want empty string", got)
			}
		})
	}
}
