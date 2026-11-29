package auth

import "strings"

const sealedPrefix = "enc:v1:"

// Seal encrypts a value for the database. Empty values stay empty.
func Seal(plain string, key []byte) (string, error) {
	if plain == "" {
		return "", nil
	}
	enc, err := EncryptSecret([]byte(plain), key)
	if err != nil {
		return "", err
	}
	return sealedPrefix + enc, nil
}

// Unseal reads a value written by Seal. Values from before encryption are returned as they are.
func Unseal(stored string, key []byte) (string, error) {
	enc, ok := strings.CutPrefix(stored, sealedPrefix)
	if !ok {
		return stored, nil
	}
	plain, err := DecryptSecret(enc, key)
	return string(plain), err
}

// IsSealed reports whether a value was written by Seal.
func IsSealed(stored string) bool {
	return strings.HasPrefix(stored, sealedPrefix)
}
