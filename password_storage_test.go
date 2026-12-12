//go:build linux

package ironport

import (
	"crypto/sha256"
	"testing"
)

func TestPasswordStorage(t *testing.T) {
	original := revisionUser(t, nil)
	users := map[string]UserInfo{"alice": original}
	s := NewServer(&Config{Users: users})
	if users["alice"].Password != original.Password {
		t.Fatal("NewServer changed the caller's password")
	}

	before := checkStoredPassword(t, s, "alice", original.Password, "wrong")
	s.AddUser("alice", original)
	if checkStoredPassword(t, s, "alice", original.Password) != before {
		t.Fatal("equivalent password changed the revision")
	}
	replacement := original
	replacement.Password = "replacement"
	s.AddUser("alice", replacement)
	if checkStoredPassword(t, s, "alice", replacement.Password, original.Password) == before {
		t.Fatal("password replacement kept the old revision")
	}

	_, key := testClientKey(t)
	s.AddUserKey("alice", key)
	checkStoredPassword(t, s, "alice", replacement.Password)
	s.RemoveUserKey("alice", key)
	checkStoredPassword(t, s, "alice", replacement.Password)

	replacement.Password = ""
	s.AddUser("alice", replacement)
	checkStoredPassword(t, s, "alice", "", "replacement")
	s.AddUser("bob", original)
	checkStoredPassword(t, s, "bob", original.Password)
}

func checkStoredPassword(t *testing.T, s *Server, username, password string, rejected ...string) uint64 {
	t.Helper()
	if s.users[username].Password != "" {
		t.Fatalf("server retained plaintext for %q", username)
	}
	u, revision, ok := s.userSnapshot(username)
	if !ok || u.Password != "" {
		t.Fatalf("missing or uncleared snapshot for %q", username)
	}
	if u.passwordEnabled != (password != "") || u.checkPassword("") {
		t.Fatalf("incorrect password enablement or empty password accepted for %q", username)
	}
	if u.passwordHash != sha256.Sum256([]byte(password)) || u.checkPassword(password) != (password != "") {
		t.Fatalf("incorrect password verifier for %q", username)
	}
	for _, invalid := range rejected {
		if u.checkPassword(invalid) {
			t.Fatalf("incorrect password accepted for %q", username)
		}
	}
	return revision
}
