package main

import (
	"context"
	"testing"
	"time"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	pb "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	envoy_type "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/types/known/structpb"

	authz_cache "github.com/UnitVectorY-Labs/authzgcpk8stokeninjector/internal/cache"
)

func TestCreateErrorResponse(t *testing.T) {
	response := createErrorResponse()
	if response == nil {
		t.Fatal("expected non-nil response")
	}
	if response.Status == nil {
		t.Fatal("expected non-nil status")
	}
	if response.Status.Code != 13 {
		t.Errorf("expected status code 13 (Internal), got %d", response.Status.Code)
	}
	if response.Status.Message != "Internal server error" {
		t.Errorf("expected message 'Internal server error', got %q", response.Status.Message)
	}

	denied, ok := response.HttpResponse.(*pb.CheckResponse_DeniedResponse)
	if !ok {
		t.Fatal("expected DeniedResponse")
	}
	if denied.DeniedResponse.Status.Code != envoy_type.StatusCode(500) {
		t.Errorf("expected HTTP status 500, got %d", denied.DeniedResponse.Status.Code)
	}
	if denied.DeniedResponse.Body != "Failed to request token" {
		t.Errorf("expected body 'Failed to request token', got %q", denied.DeniedResponse.Body)
	}
}

func TestExtractMetadataClaims_WithValidMetadata(t *testing.T) {
	req := &pb.CheckRequest{
		Attributes: &pb.AttributeContext{
			RouteMetadataContext: &core.Metadata{
				FilterMetadata: map[string]*structpb.Struct{
					metadataNamespace: {
						Fields: map[string]*structpb.Value{
							"audience": structpb.NewStringValue("https://example.com"),
						},
					},
				},
			},
		},
	}

	claims := extractMetadataClaims(req, metadataNamespace)
	if len(claims) != 1 {
		t.Fatalf("expected 1 claim, got %d", len(claims))
	}
	if claims["audience"] != "https://example.com" {
		t.Errorf("expected audience 'https://example.com', got %q", claims["audience"])
	}
}

func TestExtractMetadataClaims_MissingNamespace(t *testing.T) {
	req := &pb.CheckRequest{
		Attributes: &pb.AttributeContext{
			RouteMetadataContext: &core.Metadata{
				FilterMetadata: map[string]*structpb.Struct{
					"other.namespace": {
						Fields: map[string]*structpb.Value{
							"audience": structpb.NewStringValue("https://example.com"),
						},
					},
				},
			},
		},
	}

	claims := extractMetadataClaims(req, metadataNamespace)
	if len(claims) != 0 {
		t.Errorf("expected 0 claims for missing namespace, got %d", len(claims))
	}
}

func TestExtractMetadataClaims_EmptyMetadata(t *testing.T) {
	req := &pb.CheckRequest{
		Attributes: &pb.AttributeContext{
			RouteMetadataContext: &core.Metadata{
				FilterMetadata: map[string]*structpb.Struct{},
			},
		},
	}

	claims := extractMetadataClaims(req, metadataNamespace)
	if len(claims) != 0 {
		t.Errorf("expected 0 claims for empty metadata, got %d", len(claims))
	}
}

func TestExtractMetadataClaims_MultipleFields(t *testing.T) {
	req := &pb.CheckRequest{
		Attributes: &pb.AttributeContext{
			RouteMetadataContext: &core.Metadata{
				FilterMetadata: map[string]*structpb.Struct{
					metadataNamespace: {
						Fields: map[string]*structpb.Value{
							"audience": structpb.NewStringValue("https://example.com"),
							"extra":    structpb.NewStringValue("extra-value"),
						},
					},
				},
			},
		},
	}

	claims := extractMetadataClaims(req, metadataNamespace)
	if len(claims) != 2 {
		t.Fatalf("expected 2 claims, got %d", len(claims))
	}
	if claims["audience"] != "https://example.com" {
		t.Errorf("expected audience 'https://example.com', got %q", claims["audience"])
	}
	if claims["extra"] != "extra-value" {
		t.Errorf("expected extra 'extra-value', got %q", claims["extra"])
	}
}

func TestExtractMetadataClaims_NilRouteMetadataAndAttributes(t *testing.T) {
	t.Run("nil route metadata", func(t *testing.T) {
		req := &pb.CheckRequest{
			Attributes: &pb.AttributeContext{},
		}
		if claims := extractMetadataClaims(req, metadataNamespace); len(claims) != 0 {
			t.Errorf("expected 0 claims for nil route metadata, got %d", len(claims))
		}
	})

	t.Run("nil attributes", func(t *testing.T) {
		req := &pb.CheckRequest{}
		if claims := extractMetadataClaims(req, metadataNamespace); len(claims) != 0 {
			t.Errorf("expected 0 claims for nil attributes, got %d", len(claims))
		}
	})
}

func TestAuthServerCheck_MissingAudience(t *testing.T) {
	srv := &authServer{
		jwtCache: *authz_cache.NewJwtCache(),
	}

	resp, err := srv.Check(context.Background(), &pb.CheckRequest{
		Attributes: &pb.AttributeContext{},
	})
	if err != nil {
		t.Fatalf("expected nil gRPC error, got: %v", err)
	}
	if resp.Status.Code != 13 {
		t.Errorf("expected status code 13, got %d", resp.Status.Code)
	}
}

func TestAuthServerCheck_CacheHit(t *testing.T) {
	cache := authz_cache.NewJwtCache()
	cache.JwtMap["https://example.com"] = authz_cache.JwtInfo{
		Jwt:            "cached-jwt-token",
		ExpirationTime: time.Now().Add(1 * time.Hour),
		AddedAt:        time.Now(),
	}

	srv := &authServer{
		jwtCache: *cache,
	}

	req := &pb.CheckRequest{
		Attributes: &pb.AttributeContext{
			RouteMetadataContext: &core.Metadata{
				FilterMetadata: map[string]*structpb.Struct{
					metadataNamespace: {
						Fields: map[string]*structpb.Value{
							"audience": structpb.NewStringValue("https://example.com"),
						},
					},
				},
			},
		},
	}

	resp, err := srv.Check(context.Background(), req)
	if err != nil {
		t.Fatalf("expected nil error, got: %v", err)
	}
	if resp.Status.Code != 0 {
		t.Fatalf("expected status code 0, got %d", resp.Status.Code)
	}
	okResp, ok := resp.HttpResponse.(*pb.CheckResponse_OkResponse)
	if !ok {
		t.Fatal("expected OkResponse")
	}
	if len(okResp.OkResponse.Headers) != 1 {
		t.Fatalf("expected 1 header, got %d", len(okResp.OkResponse.Headers))
	}
	hdr := okResp.OkResponse.Headers[0].Header
	if hdr.Key != "Authorization" || hdr.Value != "Bearer cached-jwt-token" {
		t.Errorf("header = %q: %q, want Authorization: Bearer cached-jwt-token", hdr.Key, hdr.Value)
	}
}
