package config

import (
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnableTCPResetOnDenyFlag(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want bool
	}{
		{"off by default", nil, false},
		{"enabled", []string{"--enable-tcp-reset-on-deny=true"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := pflag.NewFlagSet("agent", pflag.ContinueOnError)
			var cfg ControllerConfig
			cfg.BindFlags(fs)
			require.NoError(t, fs.Parse(tt.args))
			assert.Equal(t, tt.want, cfg.EnableTCPResetOnDeny)
		})
	}
}

func parseEnablePolicyEventLogs(t *testing.T, args ...string) (cfg ControllerConfig, rest []string, err error) {
	t.Helper()
	fs := pflag.NewFlagSet("agent", pflag.ContinueOnError)
	cfg.BindFlags(fs)
	rest, err = ParseArgs(fs, args)
	return cfg, rest, err
}

// Every value the flag took before deny-only existed must keep its meaning, since the Helm
// chart and the managed add-on pass these strings.
func TestEnablePolicyEventLogsFlagBoolValues(t *testing.T) {
	for _, v := range []string{"true", "True", "TRUE", "t", "T", "1"} {
		cfg, _, err := parseEnablePolicyEventLogs(t, "--enable-policy-event-logs="+v)
		require.NoError(t, err, v)
		assert.True(t, cfg.EnablePolicyEventLogs, v)
		assert.False(t, cfg.PolicyEventLogsDenyOnly, v)
	}
	for _, v := range []string{"false", "False", "FALSE", "f", "F", "0"} {
		cfg, _, err := parseEnablePolicyEventLogs(t, "--enable-policy-event-logs="+v)
		require.NoError(t, err, v)
		assert.False(t, cfg.EnablePolicyEventLogs, v)
		assert.False(t, cfg.PolicyEventLogsDenyOnly, v)
	}
}

func TestEnablePolicyEventLogsFlagDefaultAndBare(t *testing.T) {
	cfg, _, err := parseEnablePolicyEventLogs(t)
	require.NoError(t, err)
	assert.False(t, cfg.EnablePolicyEventLogs, "off by default")
	assert.False(t, cfg.PolicyEventLogsDenyOnly)

	cfg, rest, err := parseEnablePolicyEventLogs(t, "--enable-policy-event-logs")
	require.NoError(t, err)
	assert.True(t, cfg.EnablePolicyEventLogs, "a bare flag means true, as for a bool flag")
	assert.False(t, cfg.PolicyEventLogsDenyOnly)
	assert.Empty(t, rest)
}

func TestEnablePolicyEventLogsFlagDenyOnly(t *testing.T) {
	for _, v := range []string{"deny-only", "Deny-Only", "DENY-ONLY"} {
		cfg, _, err := parseEnablePolicyEventLogs(t, "--enable-policy-event-logs="+v)
		require.NoError(t, err, v)
		assert.True(t, cfg.EnablePolicyEventLogs, "deny-only turns logging on: %s", v)
		assert.True(t, cfg.PolicyEventLogsDenyOnly, v)
	}
}

func TestEnablePolicyEventLogsFlagLastValueWins(t *testing.T) {
	cfg, _, err := parseEnablePolicyEventLogs(t, "--enable-policy-event-logs=deny-only", "--enable-policy-event-logs=true")
	require.NoError(t, err)
	assert.True(t, cfg.EnablePolicyEventLogs)
	assert.False(t, cfg.PolicyEventLogsDenyOnly, "a later true clears deny-only")

	cfg, _, err = parseEnablePolicyEventLogs(t, "--enable-policy-event-logs=deny-only", "--enable-policy-event-logs=false")
	require.NoError(t, err)
	assert.False(t, cfg.EnablePolicyEventLogs)
	assert.False(t, cfg.PolicyEventLogsDenyOnly, "a later false clears deny-only")
}

// An unknown value must fail the parse: main builds the flag set with ExitOnError, so the
// agent exits at startup instead of running with a setting nobody chose.
func TestEnablePolicyEventLogsFlagRejectsOtherValues(t *testing.T) {
	for _, v := range []string{"dney", "deny", "deny_only", "all", "accept", "yes", "on", "", " deny-only", "deny-only "} {
		_, _, err := parseEnablePolicyEventLogs(t, "--enable-policy-event-logs="+v)
		assert.Error(t, err, "value %q should be rejected", v)
	}
}

// The value must follow "=". With a space, pflag would read a bare flag (true) and leave
// the word as a positional argument, so ParseArgs rejects it instead of logging ACCEPT
// and DENY. That includes a mistyped value.
func TestEnablePolicyEventLogsFlagNeedsEquals(t *testing.T) {
	for _, v := range []string{"deny-only", "true", "false", "dney"} {
		_, _, err := parseEnablePolicyEventLogs(t, "--enable-policy-event-logs", v)
		assert.Error(t, err, "space-separated value %q should be rejected", v)
	}
	_, _, err := parseEnablePolicyEventLogs(t, "--log-level=info", "--enable-policy-event-logs", "deny-only", "--enable-ipv6=false")
	assert.Error(t, err, "rejected wherever the flag appears")
}

// A bare flag followed by another flag is still true, and other leftover arguments are
// returned rather than rejected, so deployments that pass them keep starting.
func TestParseArgsLeftoverArguments(t *testing.T) {
	cfg, rest, err := parseEnablePolicyEventLogs(t, "--enable-policy-event-logs", "--log-level=info")
	require.NoError(t, err)
	assert.True(t, cfg.EnablePolicyEventLogs)
	assert.False(t, cfg.PolicyEventLogsDenyOnly)
	assert.Equal(t, "info", cfg.LogLevel)
	assert.Empty(t, rest)

	cfg, rest, err = parseEnablePolicyEventLogs(t, "--enable-tcp-reset-on-deny=true", "stray")
	require.NoError(t, err)
	assert.True(t, cfg.EnableTCPResetOnDeny)
	assert.Equal(t, []string{"stray"}, rest)

	cfg, rest, err = parseEnablePolicyEventLogs(t, "--enable-policy-event-logs=deny-only")
	require.NoError(t, err)
	assert.True(t, cfg.PolicyEventLogsDenyOnly)
	assert.Empty(t, rest)
}

// The flag is ignored, but a configuration that sets it must still parse.
func TestMaxConcurrentReconcilesFlagIsAccepted(t *testing.T) {
	fs := pflag.NewFlagSet("agent", pflag.ContinueOnError)
	var cfg ControllerConfig
	cfg.BindFlags(fs)
	require.NoError(t, fs.Parse([]string{"--max-concurrent-reconciles=4"}))
}
