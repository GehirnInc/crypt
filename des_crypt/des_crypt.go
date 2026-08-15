// (C) Copyright 2019-2026 Francois Pesce. All rights reserved.
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file.

// Package des_crypt implements the traditional Unix DES crypt(3) password hashing algorithm.
package des_crypt

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"

	"github.com/GehirnInc/crypt"
	"github.com/GehirnInc/crypt/common"
)

func init() {
	crypt.RegisterCrypt(crypt.DES, New, "")
	crypt.RegisterFallback(crypt.DES, New, Validate)
}

const (
	SaltLenMin    = 2
	SaltLenMax    = 2
	RoundsDefault = 25
	RoundsMin     = 25
	RoundsMax     = 25
	HashLen       = 13
)

var (
	ErrSaltLength = errors.New("des_crypt: salt must be at least 2 bytes")
)

type crypter struct {
	Salt common.Salt
}

// New returns a new crypt.Crypter computing the traditional DES crypt(3) password hashing.
func New() crypt.Crypter {
	return &crypter{
		Salt: common.Salt{
			MagicPrefix:   []byte(""),
			SaltLenMin:    SaltLenMin,
			SaltLenMax:    SaltLenMax,
			RoundsDefault: RoundsDefault,
			RoundsMin:     RoundsMin,
			RoundsMax:     RoundsMax,
		},
	}
}

// Validate checks if a string is a valid 13-character DES crypt(3) hash.
// It verifies the exact length, characters in the 64-symbol alphabet,
// and the 2-bit zero-mask on the 13th character.
func Validate(hash string) bool {
	if len(hash) != HashLen {
		return false
	}
	for i := 0; i < HashLen; i++ {
		b := hash[i]
		if !((b >= '.' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')) {
			return false
		}
	}
	if ascii_to_bin[hash[12]]&0x03 != 0 {
		return false
	}
	return true
}

func (c *crypter) Generate(key, salt []byte) (string, error) {
	var s [2]byte
	if len(salt) == 0 {
		var randBytes [2]byte
		if _, err := rand.Read(randBytes[:]); err != nil {
			return "", err
		}
		s[0] = ascii64Bytes[randBytes[0]&0x3f]
		s[1] = ascii64Bytes[randBytes[1]&0x3f]
	} else if len(salt) < 2 {
		return "", ErrSaltLength
	} else {
		for i := 0; i < 2; i++ {
			b := salt[i]
			if !((b >= '.' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')) {
				return "", common.ErrSaltFormat
			}
		}
		s[0] = salt[0]
		s[1] = salt[1]
	}

	var k [8]byte
	keyLen := len(key)
	if keyLen > 8 {
		keyLen = 8
	}
	copy(k[:], key[:keyLen])

	return DESCrypt(k, s), nil
}

func (c *crypter) Verify(hashedKey string, key []byte) error {
	if !Validate(hashedKey) {
		return crypt.ErrKeyMismatch
	}
	newHash, err := c.Generate(key, []byte(hashedKey))
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(newHash), []byte(hashedKey)) != 1 {
		return crypt.ErrKeyMismatch
	}
	return nil
}

func (c *crypter) Cost(hashedKey string) (int, error) {
	return RoundsDefault, nil
}

func (c *crypter) SetSalt(salt common.Salt) {
	c.Salt = salt
}
