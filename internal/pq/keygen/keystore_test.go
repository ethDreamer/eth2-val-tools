package keygen

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ethpandaops/eth2-val-tools/internal/pq"
	"github.com/ethpandaops/eth2-val-tools/internal/pq/erc8517"
	"github.com/ethpandaops/eth2-val-tools/internal/pq/erc8519"
	"github.com/ethpandaops/eth2-val-tools/internal/pq/vrf"
)

// fileMode is the mode a file gets that is created with the given permissions, which
// the umask of the test process may narrow.
func fileMode(t *testing.T, perm os.FileMode) os.FileMode {
	t.Helper()

	probe := filepath.Join(t.TempDir(), "probe")
	require.NoError(t, os.WriteFile(probe, nil, perm))

	info, err := os.Stat(probe)
	require.NoError(t, err)

	return info.Mode()
}

func mustPubkey(t *testing.T, s string) [pubkeySize]byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	require.Len(t, b, pubkeySize)

	return [pubkeySize]byte(b)
}

func TestWriteKeystore(t *testing.T) {
	accountSeed := mustHex32(t, testAccountSeed)
	const fullKey = "a981d7cfc5f9ca875237a6beb0db78ecc00eb892783b39ff49d3bd750b317fb11a4c1b5d14cf2666"
	pubkey := mustPubkey(t, fullKey)
	binding := erc8519.Binding{ChainID: 1, Role: erc8517.RoleValidator, Pubkey: pubkey, VRFRoot: new(vrf.Value)}
	pubHex := "0x" + fullKey

	t.Run("writes the password and the keystore", func(t *testing.T) {
		out := keystoreDir(t)
		keystorePath := filepath.Join(out, "keys", pubHex, "voting-keystore.json")
		secretPath := filepath.Join(out, "secrets", pubHex)

		require.NoError(t, writeKeystore(out, accountSeed, binding, testPath))

		keystoreJSON := readFile(t, keystorePath)
		password := readFile(t, secretPath)

		// 32 random bytes as URL-safe base64.
		entropy, err := base64.URLEncoding.DecodeString(string(password))
		require.NoError(t, err)
		assert.Len(t, entropy, 32)
		assert.NotEqual(t, make([]byte, 32), entropy)

		decrypted, err := erc8519.Open(keystoreJSON, password, 1, erc8517.RoleValidator)
		require.NoError(t, err)
		assert.Equal(t, accountSeed, decrypted.AccountSeed)

		_, err = erc8519.Open(keystoreJSON, append([]byte("x"), password...), 1, erc8517.RoleValidator)
		require.ErrorIs(t, err, erc8519.ErrInvalidPassword)

		var parsed erc8519.Keystore

		require.NoError(t, json.Unmarshal(keystoreJSON, &parsed))
		assert.Equal(t, testPath, parsed.Path)
		assert.Equal(t, fullKey, parsed.Pubkey)
		assert.Equal(t, pubHex, parsed.Description)
		assert.Equal(t, erc8519.Scheme, parsed.Scheme)
		assert.Equal(t, erc8519.Version, parsed.Version)

		// The keystore file is the plain JSON encoding of the keystore.
		encoded, err := json.Marshal(&parsed)
		require.NoError(t, err)
		assert.JSONEq(t, string(encoded), string(keystoreJSON))
		assert.NotContains(t, string(keystoreJSON), "\n")
		assert.NotContains(t, string(keystoreJSON), testAccountSeed)
		assert.NotContains(t, string(keystoreJSON), string(password))

		// Passwords are for the owner only, keystores for everybody.
		secretInfo, err := os.Stat(secretPath)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), secretInfo.Mode())

		keystoreInfo, err := os.Stat(keystorePath)
		require.NoError(t, err)
		assert.Equal(t, fileMode(t, 0o644), keystoreInfo.Mode())
		assert.Zero(t, keystoreInfo.Mode().Perm()&0o111)

		dirProbe := filepath.Join(t.TempDir(), "a", "b")
		require.NoError(t, os.MkdirAll(dirProbe, os.ModePerm))

		wantDir, err := os.Stat(dirProbe)
		require.NoError(t, err)

		for _, dir := range []string{filepath.Join(out, "keys"), filepath.Join(out, "keys", pubHex)} {
			info, err := os.Stat(dir)
			require.NoError(t, err)
			assert.Equal(t, wantDir.Mode(), info.Mode(), dir)
		}
	})

	t.Run("every keystore has its own password", func(t *testing.T) {
		first, second := keystoreDir(t), keystoreDir(t)

		require.NoError(t, writeKeystore(first, accountSeed, binding, testPath))
		require.NoError(t, writeKeystore(second, accountSeed, binding, testPath))

		assert.NotEqual(t, readFile(t, filepath.Join(first, "secrets", pubHex)),
			readFile(t, filepath.Join(second, "secrets", pubHex)))
	})

	t.Run("leaves an existing keystore and its password alone", func(t *testing.T) {
		out := keystoreDir(t)
		keystorePath := filepath.Join(out, "keys", pubHex, "voting-keystore.json")
		secretPath := filepath.Join(out, "secrets", pubHex)

		require.NoError(t, writeKeystore(out, accountSeed, binding, testPath))

		keystoreJSON := readFile(t, keystorePath)
		password := readFile(t, secretPath)

		require.NoError(t, writeKeystore(out, accountSeed, binding, testPath))

		assert.Equal(t, keystoreJSON, readFile(t, keystorePath))
		assert.Equal(t, password, readFile(t, secretPath))
	})

	t.Run("refuses an unverified existing keystore", func(t *testing.T) {
		out := keystoreDir(t)
		require.NoError(t, writeKeystore(out, accountSeed, binding, testPath))
		file, _ := keystorePaths(out, pubkey)
		require.NoError(t, os.WriteFile(file, []byte("{}"), 0o644))
		require.ErrorContains(t, writeKeystore(out, accountSeed, binding, testPath), "unsupported keystore version")
		assert.Equal(t, "{}", string(readFile(t, file)))
	})
	t.Run("resumes after writing the password", func(t *testing.T) {
		out := keystoreDir(t)
		_, pwFile := keystorePaths(out, pubkey)
		password := base64.URLEncoding.EncodeToString(make([]byte, 32))
		require.NoError(t, os.WriteFile(pwFile, []byte(password), 0o600))
		require.NoError(t, writeKeystore(out, accountSeed, binding, testPath))
		assert.Equal(t, password, string(readFile(t, pwFile)))
	})

	t.Run("writes no keystore without its password", func(t *testing.T) {
		out := t.TempDir() // no secrets directory

		err := writeKeystore(out, accountSeed, binding, testPath)
		require.ErrorIs(t, err, os.ErrNotExist)
		require.ErrorContains(t, err, "secrets")

		assert.NoFileExists(t, filepath.Join(out, "keys", pubHex, "voting-keystore.json"))
	})

	t.Run("fails when the keystore cannot be looked at", func(t *testing.T) {
		// keys is a file: the keystore path is neither there nor missing.
		out := keystoreDir(t)
		require.NoError(t, os.WriteFile(filepath.Join(out, "keys"), nil, 0o644))

		require.Error(t, writeKeystore(out, accountSeed, binding, testPath))
		assert.NoFileExists(t, filepath.Join(out, "secrets", pubHex))
	})
}

// Resume finished key records so the export and registration paths run in CI
// without generating 2^32 leaves. The repeated VRF nodes are synthetic.
func TestExportFullRangeKeystores(t *testing.T) {
	requireXMSS(t)
	for _, role := range []erc8517.Role{erc8517.RoleBuilder, erc8517.RoleValidator} {
		t.Run(role.String(), func(t *testing.T) {
			cfg := validConfig(t.TempDir())
			cfg.Role, cfg.Leaves, cfg.VRFSlots = role, pq.FullRange, pq.FullRange
			cfg.Keystores, cfg.XMSSCache, cfg.AccountMax = true, false, 1
			pubkeyHex := "a981d7cfc5f9ca875237a6beb0db78ecc00eb892783b39ff49d3bd750b317fb11a4c1b5d14cf2666"
			if role == erc8517.RoleBuilder {
				pubkeyHex = "c926d2c206749afa76419c5a9a52358d1aba17822543a38bf1ecc73c0422a3042f0e4cf087c1f198"
			}
			pubkey := mustPubkey(t, pubkeyHex)
			base := filepath.Join(cfg.OutDir, FileBase(cfg.Seed, cfg.ChainID, role))
			require.NoError(t, writeParams(base, cfg.params()))
			require.NoError(t, os.WriteFile(base+keyFileExt, pubkey[:], 0o644))

			var root vrf.Value
			if role == erc8517.RoleValidator {
				for range 16 {
					root = vrf.HashPair(root, root)
				}
				state := make([]byte, rootSize+vrf.CacheSize(pq.FullRange))
				copy(state, root[:])
				binary.LittleEndian.PutUint32(state[rootSize+4:], pq.FullRange.Last)
				require.NoError(t, os.WriteFile(base+vrfFileExt, state, 0o644))
			}
			log, _ := logrustest.NewNullLogger()
			gen, err := New(log, cfg, nil, nil)
			require.NoError(t, err)
			_, err = gen.Run(t.Context())
			require.NoError(t, err)
			file, pwFile := keystorePaths(cfg.OutDir, pubkey)
			opened, err := erc8519.Open(readFile(t, file), readFile(t, pwFile), cfg.ChainID, role)
			require.NoError(t, err)
			assert.Equal(t, pubkey, opened.Pubkey)
			cachePath := filepath.Join(filepath.Dir(file), "voting-keystore.vrfcache")
			if role == erc8517.RoleBuilder {
				assert.Nil(t, opened.VRFRoot)
				assert.NoFileExists(t, cachePath)
			} else {
				require.Equal(t, &root, opened.VRFRoot)
				cache := readFile(t, cachePath)
				require.Len(t, cache, 2+(1<<16)*vrf.ValueSize)
				assert.Equal(t, []byte{1, 16}, cache[:2])
				require.Equal(t, make([]byte, len(cache)-2), cache[2:])
			}
			stored, err := OpenStored(cfg.OutDir, cfg.Seed, cfg.ChainID, role)
			require.NoError(t, err)
			defer stored.Close()
			got, err := stored.RegistrationBinding(0, opened.AccountSeed, cfg.ChainID, role)
			require.NoError(t, err)
			assert.Equal(t, opened.Binding, got)
			_, err = stored.RegistrationBinding(0, [32]byte{}, cfg.ChainID, role)
			require.ErrorContains(t, err, "seed does not match")
			if role == erc8517.RoleValidator {
				wrong := root
				wrong[0] ^= 1
				require.NoError(t, os.WriteFile(base+keyFileExt, append(pubkey[:], wrong[:]...), 0o644))
				_, err = stored.RegistrationBinding(0, opened.AccountSeed, cfg.ChainID, role)
				require.ErrorContains(t, err, "VRF root does not match")
				state := readFile(t, base+vrfFileExt)
				state[rootSize+8] ^= 1
				require.NoError(t, os.WriteFile(base+vrfFileExt, state, 0o644))
				_, err = gen.Run(t.Context())
				require.ErrorContains(t, err, "VRF cache root does not match")
			}
		})
	}
}
