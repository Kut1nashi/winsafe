//go:build windows

package token

import (
	"testing"

	"github.com/Kut1nashi/winsafe/internal/winapi"
)

func TestCreateLowIntegrityRestrictedToken(t *testing.T) {
	tok, err := CreateLowIntegrityRestrictedToken()
	if err != nil {
		t.Fatalf("CreateLowIntegrityRestrictedToken failed: %v", err)
	}
	defer winapi.CloseHandle(tok)

	sid, err := GetTokenIntegritySID(tok)
	if err != nil {
		t.Fatalf("GetTokenIntegritySID failed: %v", err)
	}
	if sid != LowIntegritySID {
		t.Fatalf("expected integrity SID %s, got %s", LowIntegritySID, sid)
	}
	t.Logf("Verified non-elevated restricted token integrity SID = %s", sid)
}
