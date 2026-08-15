// (C) Copyright 2019-2026 Francois Pesce. All rights reserved.
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file.

package des_crypt

import (
	"testing"

	"github.com/GehirnInc/crypt"
)

func TestDESCryptGenerate(t *testing.T) {
	c := New()

	tests := []struct {
		key      string
		salt     string
		expected string
	}{
		{"foob", "ar", "arlEKn0OzVJn."},
		{"test", "PQ", "PQl1.p7BcJRuM"},
		{"much lon", "xx", "xxtHrOGVa3182"},
		{"much longer password", "xx", "xxtHrOGVa3182"}, // Key truncated to first 8 bytes
		{"foob", "arlEKn0OzVJn.", "arlEKn0OzVJn."},      // Full hash passed as salt
	}

	for _, tt := range tests {
		hash, err := c.Generate([]byte(tt.key), []byte(tt.salt))
		if err != nil {
			t.Fatalf("Generate(%q, %q) returned error: %v", tt.key, tt.salt, err)
		}
		if hash != tt.expected {
			t.Errorf("Generate(%q, %q) = %q; expected %q", tt.key, tt.salt, hash, tt.expected)
		}
	}
}

func TestDESCryptGenerateRandomSalt(t *testing.T) {
	c := New()
	hash, err := c.Generate([]byte("password"), nil)
	if err != nil {
		t.Fatalf("Generate with nil salt returned error: %v", err)
	}
	if len(hash) != 13 {
		t.Fatalf("Expected hash length 13, got %d (%q)", len(hash), hash)
	}
	if !Validate(hash) {
		t.Errorf("Generated hash %q failed validation", hash)
	}
	// Verify that password verifies against generated hash
	if err := c.Verify(hash, []byte("password")); err != nil {
		t.Errorf("Verify failed for auto-generated hash: %v", err)
	}
}

func TestDESCryptInvalidSalts(t *testing.T) {
	c := New()

	// Salt too short
	if _, err := c.Generate([]byte("password"), []byte("a")); err == nil {
		t.Errorf("Expected error for 1-byte salt, got nil")
	}

	// Salt contains invalid character
	if _, err := c.Generate([]byte("password"), []byte("a!")); err == nil {
		t.Errorf("Expected error for invalid salt char, got nil")
	}
}

func TestDESCryptValidate(t *testing.T) {
	validHashes := []string{
		"arlEKn0OzVJn.",
		"PQl1.p7BcJRuM",
		"xxtHrOGVa3182",
		"aaXXXXXXXXXX.",
	}
	for _, h := range validHashes {
		if !Validate(h) {
			t.Errorf("Validate(%q) = false; expected true", h)
		}
	}

	invalidHashes := []string{
		"arlEKn0OzVJn",   // 12 chars (too short)
		"arlEKn0OzVJn..", // 14 chars (too long)
		"arlEKn0OzVJ!",   // Invalid char '!'
		"$1$foobar$xxxx", // MD5 format
		// Last char constraint violation:
		// in ascii64Bytes, '.' is 0 (000000b), '/' is 1 (000001b, lower 2 bits != 0).
		// Replacing valid '.' at index 12 with '/' violates 2-bit zero mask
		"arlEKn0OzVJn/",
	}
	for _, h := range invalidHashes {
		if Validate(h) {
			t.Errorf("Validate(%q) = true; expected false", h)
		}
	}
}

func TestDESCryptVerify(t *testing.T) {
	c := New()

	// Correct password
	if err := c.Verify("arlEKn0OzVJn.", []byte("foob")); err != nil {
		t.Errorf("Verify failed for valid key: %v", err)
	}

	// Password truncation works in Verify (> 8 bytes)
	if err := c.Verify("xxtHrOGVa3182", []byte("much longer password")); err != nil {
		t.Errorf("Verify failed for long password: %v", err)
	}

	// Incorrect password
	if err := c.Verify("arlEKn0OzVJn.", []byte("wrong")); err != crypt.ErrKeyMismatch {
		t.Errorf("Expected ErrKeyMismatch for wrong key, got: %v", err)
	}

	// Invalid hash format
	if err := c.Verify("invalidhash", []byte("foob")); err != crypt.ErrKeyMismatch {
		t.Errorf("Expected ErrKeyMismatch for invalid hash, got: %v", err)
	}
}

func TestDESCryptCost(t *testing.T) {
	c := New()
	cost, err := c.Cost("arlEKn0OzVJn.")
	if err != nil {
		t.Fatalf("Cost returned error: %v", err)
	}
	if cost != RoundsDefault {
		t.Errorf("Cost = %d; expected %d", cost, RoundsDefault)
	}
}

func BenchmarkGenerate(b *testing.B) {
	c := New()
	key := []byte("password")
	salt := []byte("ar")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = c.Generate(key, salt)
	}
}

func BenchmarkVerify(b *testing.B) {
	c := New()
	key := []byte("foob")
	hash := "arlEKn0OzVJn."
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = c.Verify(hash, key)
	}
}
