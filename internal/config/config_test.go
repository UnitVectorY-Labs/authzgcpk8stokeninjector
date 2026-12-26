package config

import (
	"os"
	"strings"
	"testing"
)

func setRequiredEnvVars(t *testing.T) {
	t.Helper()
	t.Setenv("K8S_TOKEN_PATH", "/var/run/secrets/token")
	t.Setenv("PROJECT_NUMBER", "123456789")
	t.Setenv("WORKLOAD_IDENTITY_POOL", "test-pool")
	t.Setenv("WORKLOAD_PROVIDER", "test-provider")
	t.Setenv("SERVICE_ACCOUNT_EMAIL", "test@test-project.iam.gserviceaccount.com")
}

// unsetEnv removes key from the environment for the duration of the test and restores its prior state on cleanup.
func unsetEnv(t *testing.T, key string) {
	t.Helper()
	t.Setenv(key, "")
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("failed to unset %s: %v", key, err)
	}
}

func TestLoadConfig_AllSet(t *testing.T) {
	setRequiredEnvVars(t)
	t.Setenv("PORT", "8080")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if cfg.K8STokenPath != "/var/run/secrets/token" {
		t.Errorf("expected K8STokenPath '/var/run/secrets/token', got %q", cfg.K8STokenPath)
	}
	if cfg.ProjectNumber != "123456789" {
		t.Errorf("expected ProjectNumber '123456789', got %q", cfg.ProjectNumber)
	}
	if cfg.WorkloadIdentityPool != "test-pool" {
		t.Errorf("expected WorkloadIdentityPool 'test-pool', got %q", cfg.WorkloadIdentityPool)
	}
	if cfg.WorkloadProvider != "test-provider" {
		t.Errorf("expected WorkloadProvider 'test-provider', got %q", cfg.WorkloadProvider)
	}
	if cfg.ServiceAccountEmail != "test@test-project.iam.gserviceaccount.com" {
		t.Errorf("expected ServiceAccountEmail 'test@test-project.iam.gserviceaccount.com', got %q", cfg.ServiceAccountEmail)
	}
	if cfg.Port != "8080" {
		t.Errorf("expected Port '8080', got %q", cfg.Port)
	}
}

func TestLoadConfig_DefaultPort(t *testing.T) {
	t.Run("empty PORT", func(t *testing.T) {
		setRequiredEnvVars(t)
		t.Setenv("PORT", "")

		cfg, err := LoadConfig()
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if cfg.Port != "50051" {
			t.Errorf("expected default port '50051', got %q", cfg.Port)
		}
	})

	t.Run("unset PORT", func(t *testing.T) {
		setRequiredEnvVars(t)
		unsetEnv(t, "PORT")

		cfg, err := LoadConfig()
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if cfg.Port != "50051" {
			t.Errorf("expected default port '50051', got %q", cfg.Port)
		}
	})
}

func TestLoadConfig_MissingRequiredVar(t *testing.T) {
	requiredVars := []string{
		"K8S_TOKEN_PATH",
		"PROJECT_NUMBER",
		"WORKLOAD_IDENTITY_POOL",
		"WORKLOAD_PROVIDER",
		"SERVICE_ACCOUNT_EMAIL",
	}

	for _, envVar := range requiredVars {
		t.Run("missing "+envVar, func(t *testing.T) {
			setRequiredEnvVars(t)
			unsetEnv(t, envVar)

			_, err := LoadConfig()
			if err == nil {
				t.Fatalf("expected error for missing %s, got nil", envVar)
			}
			if !strings.Contains(err.Error(), envVar) {
				t.Errorf("error should mention %s: %v", envVar, err)
			}
		})
	}
}

func TestLoadConfig_AllMissing(t *testing.T) {
	requiredVars := []string{
		"K8S_TOKEN_PATH",
		"PROJECT_NUMBER",
		"WORKLOAD_IDENTITY_POOL",
		"WORKLOAD_PROVIDER",
		"SERVICE_ACCOUNT_EMAIL",
	}
	for _, envVar := range requiredVars {
		unsetEnv(t, envVar)
	}

	_, err := LoadConfig()
	if err == nil {
		t.Fatal("expected error when all required vars missing, got nil")
	}

	for _, envVar := range requiredVars {
		if !strings.Contains(err.Error(), envVar) {
			t.Errorf("error should mention %s: %v", envVar, err)
		}
	}
}
