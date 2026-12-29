package main

import (
	"os"
	"testing"
	"time"
)

// GitHub's runner has keys in its environment and no profile. The aws command that reads
// them here contacts nobody.
func TestKeysFromTheEnvironment(t *testing.T) {
	for name, value := range map[string]string{
		"AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
		"AWS_ACCESS_KEY_ID": "AKIDEXAMPLE", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_SESSION_TOKEN": "token",
		"AWS_REGION": "us-east-1", "AWS_PROFILE": "", "AWS_CREDENTIAL_EXPIRATION": "",
	} {
		t.Setenv(name, value) // puts the old value back at the end
	}
	for _, name := range []string{"AWS_PROFILE", "AWS_CREDENTIAL_EXPIRATION"} {
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := (&session{}).exportKeys(); err == nil {
		t.Error("keys without an end time were accepted")
	}

	ends := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	t.Setenv("AWS_CREDENTIAL_EXPIRATION", ends.Format("2006-01-02T15:04:05.000Z")) // as the login action writes it
	s := &session{}
	if err := s.exportKeys(); err != nil || !s.ends.Equal(ends) {
		t.Errorf("the login ends at %s, %v, want %s", s.ends, err, ends)
	}
}
