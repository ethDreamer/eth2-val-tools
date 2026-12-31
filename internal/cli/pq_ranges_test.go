package cli

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ethpandaops/eth2-val-tools/internal/pq/erc8519"
)

func TestPQLogLifetimeCommands(t *testing.T) {
	requireLeanXMSS(t)
	out := t.TempDir()
	common := []string{"--mnemonic", testMnemonic, "--chain-id", strconv.Itoa(testChainID), "--source-max", "1"}
	run := func(command string, options ...string) (string, string, int) {
		args := append([]string{command}, common...)
		return runCLI(t.Context(), append(args, options...)...)
	}

	_, stderr, code := run("pq-keys", "--xmss-log-lifetime=2", "--vrf-log-lifetime=0", "--devnet-pruning", "--gpu=off", "--out-loc", out)
	require.Equal(t, 0, code, stderr)
	want, stderr, code := run("pq-registration", "--xmss-leaves=0:3", "--vrf-slots=0:0")
	require.Equal(t, 0, code, stderr)

	// Stored and freshly derived keys must produce the same signed registration.
	for _, args := range [][]string{
		{"--xmss-log-lifetime=2", "--vrf-log-lifetime=0"},
		{"--xmss-log-lifetime=2", "--vrf-slots=0:0", "--keys-loc", out, "--devnet-pruning"},
		{"--xmss-leaves=0:3", "--vrf-log-lifetime=0", "--keys-loc", out, "--devnet-pruning"},
	} {
		got, stderr, code := run("pq-registration", args...)
		require.Equal(t, 0, code, stderr)
		require.Equal(t, want, got)
	}

	reg := parseRegistrations(t, want)[0]
	data := requireFile(t, filepath.Join(out, "keys", reg.XMSSPubkey, "voting-keystore.json"))
	var ks erc8519.Keystore
	require.NoError(t, json.Unmarshal(data, &ks))
	require.NotNil(t, ks.XMSSLogLifetime)
	require.NotNil(t, ks.VRFLogLifetime)
	assert.EqualValues(t, 2, *ks.XMSSLogLifetime)
	assert.Zero(t, *ks.VRFLogLifetime)

	for _, tc := range []struct{ option, message string }{
		{"--xmss-log-lifetime=1", "over the leaves 0:3"},
		{"--vrf-log-lifetime=1", "over the slots 0:0"},
	} {
		stdout, stderr, code := run("pq-registration", tc.option, "--keys-loc", out, "--devnet-pruning")
		require.NotZero(t, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, tc.message)
	}

	_, stderr, code = run("pq-registration", "--xmss-log-lifetime=2", "--vrf-log-lifetime=0", "--keys-loc", out)
	require.NotZero(t, code)
	assert.Contains(t, stderr, "--devnet-pruning")

	// A builder needs only its XMSS lifetime.
	builder, stderr, code := run("pq-registration", "--role=builder", "--xmss-log-lifetime=0")
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, parseRegistrations(t, builder)[0].VRFData)
}

func TestPQLogLifetimeErrors(t *testing.T) {
	requireLeanXMSS(t)
	for _, command := range []string{"pq-keys", "pq-registration"} {
		for _, tc := range []struct {
			name    string
			flags   []string
			message string
		}{
			{"two XMSS forms", []string{"--xmss-leaves=0:3", "--xmss-log-lifetime=2"}, "none of the others can be"},
			{"two VRF forms", []string{"--xmss-log-lifetime=0", "--vrf-slots=0:7", "--vrf-log-lifetime=2"}, "none of the others can be"},
			{"negative XMSS", []string{"--xmss-log-lifetime=-1"}, "bad --xmss-log-lifetime"},
			{"VRF above 32", []string{"--xmss-log-lifetime=0", "--vrf-log-lifetime=33"}, "bad --vrf-log-lifetime"},
			{"fractional XMSS", []string{"--xmss-log-lifetime=2.5"}, "bad --xmss-log-lifetime"},
			{"empty VRF", []string{"--xmss-leaves=0:0", "--vrf-log-lifetime="}, "bad --vrf-log-lifetime"},
		} {
			t.Run(command+"/"+tc.name, func(t *testing.T) {
				args := []string{command, "--mnemonic", testMnemonic, "--chain-id", "1"}
				stdout, stderr, code := runCLI(t.Context(), append(args, tc.flags...)...)
				require.NotZero(t, code)
				assert.Empty(t, stdout)
				assert.Contains(t, stderr, tc.message)
			})
		}
	}
}
