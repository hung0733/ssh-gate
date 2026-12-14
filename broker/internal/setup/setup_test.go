package setup

import (
	"strings"
	"testing"
)

func TestBuildSetupScript(t *testing.T) {
	script, err := BuildSetupScript(
		[]string{"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBLtest android-ca"},
		"ubuntu",
		"llm@prod-1",
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	requiredSnippets := []string{
		"/etc/ssh/sshd_config.sshgate.bak",
		"/etc/ssh/sshgate_user_ca.pub",
		"/etc/ssh/auth_principals",
		"TrustedUserCAKeys /etc/ssh/sshgate_user_ca.pub",
		"AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u",
		"PermitRootLogin prohibit-password",
		"ROOT_PRINCIPALS_FILE=",
		"sshd -t",
		"rollback",
		"llm@prod-1",
		"llm-root@prod-1",
		"synosystemctl",
	}
	for _, s := range requiredSnippets {
		if !strings.Contains(script, s) {
			t.Fatalf("generated script missing %q", s)
		}
	}
	if strings.Contains(script, `>> "${SSHD_CONFIG}"`) {
		t.Fatalf("script must prepend rather than append to sshd_config so Match blocks do not shadow directives")
	}
}

func TestValidateTargetFields_RejectsInjection(t *testing.T) {
	if err := ValidateTargetFields("prod;rm -rf /", "10.0.0.1", 22, "ubuntu"); err == nil {
		t.Fatalf("expected rejection of invalid server_id")
	}
	if err := ValidateTargetFields("prod-1", "10.0.0.1", 22, "root;id"); err == nil {
		t.Fatalf("expected rejection of invalid target_linux_user")
	}
	if err := ValidateTargetFields("prod-1", "10.0.0.1;id", 22, "ubuntu"); err == nil {
		t.Fatalf("expected rejection of invalid host")
	}
}

func TestZeroBytes(t *testing.T) {
	secret := []byte("super-secret-password")
	zeroBytes(secret)
	for i, b := range secret {
		if b != 0 {
			t.Fatalf("byte %d not zeroed", i)
		}
	}
}

func TestBuildSyncCAsScript(t *testing.T) {
	script, err := BuildSyncCAsScript([]string{
		"ecdsa-sha2-nistp256 AAAAtest1 android",
		"ecdsa-sha2-nistp256 AAAAtest2 macos",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"/etc/ssh/sshgate_user_ca.pub",
		"AAAAtest1",
		"AAAAtest2",
		"sshd -t",
		"SSHGATE_CA_SYNC_OK count=2",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("sync script missing %q", want)
		}
	}
}
