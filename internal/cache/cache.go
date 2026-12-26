package cache

import (
	"time"

	jwtparser "github.com/UnitVectorY-Labs/authzgcpk8stokeninjector/internal/jwt"
)

type JwtCache struct {
	// Map of JWTs based on the audience
	JwtMap map[string]JwtInfo
}

type JwtInfo struct {
	// The JWT
	Jwt string
	// The expiration time of the JWT
	ExpirationTime time.Time
	// The time the JWT was added to the cache
	AddedAt time.Time
}

// NewJwtCache creates a new JwtCache
func NewJwtCache() *JwtCache {
	return &JwtCache{
		JwtMap: make(map[string]JwtInfo),
	}
}

// AddJwt adds a JWT to the cache
func (c *JwtCache) AddJwt(jwt string) {
	aud, exp, err := jwtparser.ParseJWT(jwt)
	if err != nil {
		return
	}

	c.JwtMap[aud] = JwtInfo{
		Jwt:            jwt,
		ExpirationTime: exp,
		AddedAt:        time.Now(),
	}
}

// GetJwt gets a JWT from the cache
func (c *JwtCache) GetJwt(audience string) (string, bool) {
	jwtInfo, ok := c.JwtMap[audience]
	if !ok {
		return "", false
	}

	// Check if the token is expired or 75% expired
	remainingDuration := time.Until(jwtInfo.ExpirationTime)
	totalDuration := jwtInfo.ExpirationTime.Sub(jwtInfo.AddedAt)
	if remainingDuration <= 0 || totalDuration <= 0 || remainingDuration <= totalDuration/4 {
		return "", false
	}

	return jwtInfo.Jwt, true
}
