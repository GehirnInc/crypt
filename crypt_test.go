package crypt_test

import (
	"testing"

	"github.com/GehirnInc/crypt"
	_ "github.com/GehirnInc/crypt/apr1_crypt"
	_ "github.com/GehirnInc/crypt/des_crypt"
	"github.com/stretchr/testify/assert"
)

func TestIsHashSupported(t *testing.T) {
	apr1 := crypt.IsHashSupported("$apr1$salt$hash")
	assert.True(t, apr1)
	other := crypt.IsHashSupported("$unknown$salt$hash")
	assert.False(t, other)

	des := crypt.IsHashSupported("arlEKn0OzVJn.")
	assert.True(t, des)

	desInvalid := crypt.IsHashSupported("arlEKn0OzVJn/")
	assert.False(t, desInvalid)
}

func TestNewFromHashDES(t *testing.T) {
	c := crypt.NewFromHash("arlEKn0OzVJn.")
	assert.NotNil(t, c)
	err := c.Verify("arlEKn0OzVJn.", []byte("foob"))
	assert.NoError(t, err)
}

func TestNewDES(t *testing.T) {
	assert.True(t, crypt.DES.Available())
	c := crypt.DES.New()
	assert.NotNil(t, c)

	hash, err := c.Generate([]byte("foob"), []byte("ar"))
	assert.NoError(t, err)
	assert.Equal(t, "arlEKn0OzVJn.", hash)
}
