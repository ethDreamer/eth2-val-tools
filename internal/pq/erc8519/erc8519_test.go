package erc8519

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ethpandaops/eth2-val-tools/internal/pq/erc8517"
	"github.com/ethpandaops/eth2-val-tools/internal/pq/vrf"
	"github.com/ethpandaops/eth2-val-tools/internal/pq/xmss"
)

const (
	testSalt   = "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
	testIV     = "264daa3f303d7259501c93d997d84fe6"
	testSecret = "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1"
	testPubkey = "a981d7cfc5f9ca875237a6beb0db78ecc00eb892783b39ff49d3bd750b317fb11a4c1b5d14cf2666"
	testRoot   = "e22c4092384937850e5376b7976d1455e58a0cd8d7c11f6cdd175c6576fc4149cb2332a32d9582eb"
	testPath   = "m/5326/3600/1/0/0"
)

func testBinding(t *testing.T) Binding {
	t.Helper()
	return Binding{
		ChainID: 1,
		Role:    erc8517.RoleValidator,
		Pubkey:  [xmss.PublicKeySize]byte(mustHex(t, testPubkey)),
		VRFRoot: (*vrf.Value)(mustHex(t, testRoot)),
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}

// fastKDF is a PBKDF2 module with a single iteration, for tests that are not about the KDF.
func fastKDF(t *testing.T) Module {
	t.Helper()

	kdf := PBKDF2(mustHex(t, testSalt))
	kdf.Params["c"] = 1

	return kdf
}

func TestKeystoreVectors(t *testing.T) {
	// Public test vectors from https://eips.ethereum.org/EIPS/eip-8519#test-cases
	for _, name := range []string{"scrypt", "pbkdf2", "builder"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", name+".json"))
			require.NoError(t, err)
			password := []byte("𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑")
			role := erc8517.RoleValidator
			secret := testSecret
			if name == "builder" {
				role = erc8517.RoleBuilder
				secret = "c7e588290de2bacb01c12a2fdab2e5cb7d92d3eaa0ca7dd4964cc5dadc0004c6"
			}
			got, err := Open(data, password, 1, role)
			require.NoError(t, err)
			assert.Equal(t, [32]byte(mustHex(t, secret)), got.AccountSeed)
			var vector Keystore
			require.NoError(t, json.Unmarshal(data, &vector))
			iv := mustHex(t, vector.Crypto.Cipher.Params["iv"].(string))
			written, err := Encrypt(got.AccountSeed, password, vector.Crypto.KDF, iv, got.Binding, vector.Path, uuid.MustParse(vector.UUID), vector.Description)
			require.NoError(t, err)
			out, err := json.Marshal(written)
			require.NoError(t, err)
			assert.JSONEq(t, string(data), string(out))
		})
	}
}

func TestPBKDF2(t *testing.T) {
	salt := mustHex(t, testSalt)

	assert.Equal(t, Module{
		Function: "pbkdf2",
		Params: map[string]any{
			"dklen": 64, "c": 262144, "prf": "hmac-sha256", "salt": testSalt,
		},
		Message: "",
	}, PBKDF2(salt))
}

func TestNew(t *testing.T) {
	secret := [32]byte(mustHex(t, testSecret))
	binding := testBinding(t)
	path := erc8517.AccountPath(1, erc8517.RoleValidator, 0)

	ks, err := New(secret, "password", binding, path)
	require.NoError(t, err)

	assert.Equal(t, Version, ks.Version)
	assert.Equal(t, Scheme, ks.Scheme)
	assert.Equal(t, testPubkey, ks.Pubkey)
	assert.Equal(t, "0x"+testPubkey, ks.Description)
	assert.Equal(t, testPath, ks.Path)

	id, err := uuid.Parse(ks.UUID)
	require.NoError(t, err)
	assert.Equal(t, uuid.Version(4), id.Version())

	salt, ok := ks.Crypto.KDF.Params["salt"].(string)
	require.True(t, ok)
	assert.Len(t, salt, 64)
	assert.NotEqual(t, hex.EncodeToString(make([]byte, 32)), salt)

	iv, ok := ks.Crypto.Cipher.Params["iv"].(string)
	require.True(t, ok)
	assert.Len(t, iv, 32)
	assert.NotEqual(t, hex.EncodeToString(make([]byte, 16)), iv)

	kdf := PBKDF2(mustHex(t, salt))
	assert.Equal(t, kdf, ks.Crypto.KDF)
	assert.Equal(t, "sha256", ks.Crypto.Checksum.Function)
	assert.Equal(t, Cipher, ks.Crypto.Cipher.Function)
	assert.NotEqual(t, testSecret, ks.Crypto.Cipher.Message)

	data, err := json.Marshal(ks)
	require.NoError(t, err)

	got, err := Open(data, []byte("password"), 1, erc8517.RoleValidator)
	require.NoError(t, err)
	assert.Equal(t, secret, got.AccountSeed)
}

func TestEncryptRejects(t *testing.T) {
	iv := mustHex(t, testIV)

	tests := []struct {
		name    string
		kdf     func(kdf Module) Module
		iv      []byte
		wantErr string
	}{
		{
			name:    "short iv",
			iv:      iv[:15],
			wantErr: "iv must be 16 bytes",
		},
		{
			name:    "unknown kdf",
			kdf:     func(kdf Module) Module { kdf.Function = "argon2"; return kdf },
			wantErr: `unsupported kdf "argon2"`,
		},
		{
			name:    "missing dklen",
			kdf:     func(kdf Module) Module { delete(kdf.Params, "dklen"); return kdf },
			wantErr: `kdf param "dklen" is missing`,
		},
		{
			name:    "dklen of 32",
			kdf:     func(kdf Module) Module { kdf.Params["dklen"] = 32; return kdf },
			wantErr: "dklen must be 64, got 32",
		},
		{
			name:    "salt is not hex",
			kdf:     func(kdf Module) Module { kdf.Params["salt"] = "zz"; return kdf },
			wantErr: "bad salt: encoding/hex: invalid byte: U+007A 'z'",
		},
		{
			name:    "missing pbkdf2 iterations",
			kdf:     func(kdf Module) Module { delete(kdf.Params, "c"); return kdf },
			wantErr: `kdf param "c" is missing`,
		},
		{
			name:    "fractional pbkdf2 iterations",
			kdf:     func(kdf Module) Module { kdf.Params["c"] = 1.5; return kdf },
			wantErr: `kdf param "c" is not an integer`,
		},
		{
			name:    "unknown prf",
			kdf:     func(kdf Module) Module { kdf.Params["prf"] = "hmac-sha512"; return kdf },
			wantErr: `unsupported prf "hmac-sha512"`,
		},
		{
			name: "missing scrypt n",
			kdf: func(kdf Module) Module {
				kdf.Function = "scrypt"
				kdf.Params["r"], kdf.Params["p"] = 8, 1

				return kdf
			},
			wantErr: `kdf param "n" is missing`,
		},
		{
			name: "missing scrypt r",
			kdf: func(kdf Module) Module {
				kdf.Function = "scrypt"
				kdf.Params["n"], kdf.Params["p"] = 2, 1

				return kdf
			},
			wantErr: `kdf param "r" is missing`,
		},
		{
			name: "missing scrypt p",
			kdf: func(kdf Module) Module {
				kdf.Function = "scrypt"
				kdf.Params["n"], kdf.Params["r"] = 2, 8

				return kdf
			},
			wantErr: `kdf param "p" is missing`,
		},
		{
			name: "scrypt n is not a power of two",
			kdf: func(kdf Module) Module {
				kdf.Function = "scrypt"
				kdf.Params["n"], kdf.Params["r"], kdf.Params["p"] = 3, 8, 1

				return kdf
			},
			wantErr: "failed to derive the decryption key with scrypt: " +
				"scrypt: N must be > 1 and a power of 2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kdf := fastKDF(t)
			if tt.kdf != nil {
				kdf = tt.kdf(kdf)
			}

			useIV := iv
			if tt.iv != nil {
				useIV = tt.iv
			}

			ks, err := Encrypt([32]byte(mustHex(t, testSecret)), []byte("password"), kdf, useIV, testBinding(t),
				testPath, uuid.Nil, "")
			require.EqualError(t, err, tt.wantErr)
			assert.Nil(t, ks)
		})
	}
}

func TestOpenRejects(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(ks *Keystore)
		wantErr string
	}{
		{
			name:    "version 4",
			mutate:  func(ks *Keystore) { ks.Version = 4 },
			wantErr: "unsupported keystore version 4",
		},
		{
			name:    "other scheme",
			mutate:  func(ks *Keystore) { ks.Scheme = "bls" },
			wantErr: `unknown scheme "bls"`,
		},
		{
			name:    "other cipher",
			mutate:  func(ks *Keystore) { ks.Crypto.Cipher.Function = "aes-128-ctr" },
			wantErr: `unsupported cipher "aes-128-ctr"`,
		},
		{
			name:    "unknown kdf",
			mutate:  func(ks *Keystore) { ks.Crypto.KDF.Function = "argon2" },
			wantErr: `unsupported kdf "argon2"`,
		},
		{
			name:    "kdf without params",
			mutate:  func(ks *Keystore) { ks.Crypto.KDF.Params = nil },
			wantErr: `kdf param "dklen" is missing`,
		},
		{
			name:    "dklen as a string",
			mutate:  func(ks *Keystore) { ks.Crypto.KDF.Params["dklen"] = "64" },
			wantErr: `kdf param "dklen" is missing`,
		},
		{
			name:    "fractional dklen",
			mutate:  func(ks *Keystore) { ks.Crypto.KDF.Params["dklen"] = 64.5 },
			wantErr: `kdf param "dklen" is not an integer`,
		},
		{
			name:    "public key is not hex",
			mutate:  func(ks *Keystore) { ks.Pubkey = "zz" + ks.Pubkey[2:] },
			wantErr: "bad public key",
		},
		{
			name:    "public key of 39 bytes",
			mutate:  func(ks *Keystore) { ks.Pubkey = ks.Pubkey[2:] },
			wantErr: "bad public key",
		},
		{
			name:    "public key of 41 bytes",
			mutate:  func(ks *Keystore) { ks.Pubkey += "00" },
			wantErr: "bad public key",
		},
		{
			name:    "changed public key",
			mutate:  func(ks *Keystore) { ks.Pubkey = "00" + ks.Pubkey[2:] },
			wantErr: ErrInvalidPassword.Error(),
		},
		{
			name:    "cipher message is not hex",
			mutate:  func(ks *Keystore) { ks.Crypto.Cipher.Message = "zz" },
			wantErr: "bad cipher message",
		},
		{
			name: "cipher message of 31 bytes",
			mutate: func(ks *Keystore) {
				ks.Crypto.Cipher.Message = ks.Crypto.Cipher.Message[2:]
			},
			wantErr: "bad cipher message",
		},
		{
			name: "changed cipher message",
			mutate: func(ks *Keystore) {
				ks.Crypto.Cipher.Message = "00" + ks.Crypto.Cipher.Message[2:]
			},
			wantErr: ErrInvalidPassword.Error(),
		},
		{
			name: "changed checksum",
			mutate: func(ks *Keystore) {
				ks.Crypto.Checksum.Message = "00" + ks.Crypto.Checksum.Message[2:]
			},
			wantErr: ErrInvalidPassword.Error(),
		},
		{
			name:    "iv is not hex",
			mutate:  func(ks *Keystore) { ks.Crypto.Cipher.Params["iv"] = "zz" },
			wantErr: "bad iv",
		},
		{
			name:    "iv of 15 bytes",
			mutate:  func(ks *Keystore) { ks.Crypto.Cipher.Params["iv"] = testIV[2:] },
			wantErr: "bad iv",
		},
		{
			name:    "missing iv",
			mutate:  func(ks *Keystore) { ks.Crypto.Cipher.Params = nil },
			wantErr: "bad iv",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ks, err := Encrypt([32]byte(mustHex(t, testSecret)), []byte("password"), fastKDF(t), mustHex(t, testIV),
				testBinding(t), testPath, uuid.Nil, "")
			require.NoError(t, err)

			tt.mutate(ks)

			data, err := json.Marshal(ks)
			require.NoError(t, err)

			got, err := Open(data, []byte("password"), 1, erc8517.RoleValidator)
			require.EqualError(t, err, tt.wantErr)
			assert.Equal(t, Opened{}, got)
		})
	}

	t.Run("not json", func(t *testing.T) {
		_, err := Open([]byte("{"), []byte("password"), 1, erc8517.RoleValidator)
		require.ErrorContains(t, err, "failed to decode the keystore: ")
	})
}

func TestChecksumAndContext(t *testing.T) {
	seed := [32]byte(mustHex(t, testSecret))
	binding := testBinding(t)
	kdf := fastKDF(t)
	password := []byte("𝔱𝔢𝔰𝔱\x00\u007f\u0080𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑")
	normalized := []byte("testpassword🔑")
	ks, err := Encrypt(seed, password, kdf, mustHex(t, testIV), binding, testPath, uuid.Nil, "")
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		change func(*Keystore)
		chain  uint64
		role   erc8517.Role
		want   string
	}{
		{"unknown path", func(ks *Keystore) { ks.Path = "" }, 1, 0, ""},
		{"bad password before network", func(ks *Keystore) { ks.Crypto.Cipher.Params["iv"] = "264daa3f303d7259501c93d997d84fe7" }, 2, 0, ErrInvalidPassword.Error()},
		{"changed VRF root", func(ks *Keystore) { ks.VRFRoot = "e3" + ks.VRFRoot[2:] }, 1, 0, ErrInvalidPassword.Error()},
		{"changed chain", func(ks *Keystore) { ks.Path, ks.ChainID = "", 2 }, 2, 0, ErrInvalidPassword.Error()},
		{"changed role", func(ks *Keystore) { ks.Path, ks.Role, ks.VRFRoot = "", 1, "" }, 1, 1, ErrInvalidPassword.Error()},
		{"wrong network", func(*Keystore) {}, 2, 0, "unexpected network or role"},
		{"wrong role", func(*Keystore) {}, 1, 1, "unexpected network or role"},
		{"path network", func(ks *Keystore) { ks.Path = "m/5326/3600/2/0/0" }, 1, 0, "conflicting network or role"},
		{"path role", func(ks *Keystore) { ks.Path = "m/5326/3600/1/1/0" }, 1, 0, "conflicting network or role"},
		{"path index", func(ks *Keystore) { ks.Path = "m/5326/3600/1/0/2147483648" }, 1, 0, "invalid account index"},
		{"path prefix", func(ks *Keystore) { ks.Path = "m/12381/3600/1/0/0" }, 1, 0, "invalid ERC-8517 account path"},
		{"missing validator root", func(ks *Keystore) { ks.VRFRoot = "" }, 1, 0, "missing validator VRF root"},
		{"unknown role", func(ks *Keystore) { ks.Role = 2 }, 1, 0, "unsupported role"},
		{"invalid chain ID", func(ks *Keystore) { ks.ChainID = 1 << 31 }, 1, 0, "invalid chain ID"},
		{"verified checksum with wrong parameter", func(ks *Keystore) {
			other := binding
			other.Pubkey[0] ^= 1
			ks.Pubkey = hex.EncodeToString(other.Pubkey[:])
			dk, err := decryptionKey(normalized, &kdf)
			require.NoError(t, err)
			ks.Crypto.Checksum.Message = other.checksum(dk, mustHex(t, testIV), mustHex(t, ks.Crypto.Cipher.Message))
		}, 1, 0, "public parameter does not match"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := json.Marshal(ks)
			require.NoError(t, err)
			var changed Keystore
			require.NoError(t, json.Unmarshal(wire, &changed))
			tc.change(&changed)
			data, err := json.Marshal(changed)
			require.NoError(t, err)
			got, err := Open(data, normalized, tc.chain, tc.role)
			if tc.want == "" {
				require.NoError(t, err)
				assert.Equal(t, seed, got.AccountSeed)
				return
			}
			require.ErrorContains(t, err, tc.want)
			assert.Zero(t, got)
		})
	}
}

func TestRequiredFields(t *testing.T) {
	for _, name := range []string{"pbkdf2", "builder"} {
		data, err := os.ReadFile(filepath.Join("testdata", name+".json"))
		require.NoError(t, err)
		for _, field := range []string{"role", "path", "chain_id", "vrf_root"} {
			var fields map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(data, &fields))
			if name == "builder" && field == "vrf_root" {
				fields[field] = json.RawMessage("null")
			} else {
				delete(fields, field)
			}
			changed, err := json.Marshal(fields)
			require.NoError(t, err)
			role := erc8517.RoleValidator
			if name == "builder" {
				role = erc8517.RoleBuilder
			}
			_, err = Open(changed, []byte("testpassword🔑"), 1, role)
			require.Error(t, err, "%s %s", name, field)
		}
	}
}
