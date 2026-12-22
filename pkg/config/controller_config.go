package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/aws/aws-network-policy-agent/pkg/logger"

	"github.com/spf13/pflag"
)

const (
	flagLogLevel                       = "log-level"
	flagLogFile                        = "log-file"
	flagLogFileMaxSize                 = "log-file-max-size"
	flagLogFileMaxBackups              = "log-file-max-backups"
	flagMaxConcurrentReconciles        = "max-concurrent-reconciles"
	defaultLogLevel                    = "debug"
	defaultLogFile                     = "/var/log/aws-routed-eni/network-policy-agent.log"
	defaultLogFileMaxSize              = logger.DEFAULT_LOG_FILE_MAX_SIZE
	defaultLogFileMaxBackups           = logger.DEFAULT_LOG_FILE_MAX_BACKUPS
	defaultMaxConcurrentReconciles     = 3
	defaultConntrackCacheCleanupPeriod = 300
	defaultConntrackCacheTableSize     = 512 * 1024
	flagEnablePolicyEventLogs          = "enable-policy-event-logs"
	flagEnableCloudWatchLogs           = "enable-cloudwatch-logs"
	flagEnableIPv6                     = "enable-ipv6"
	flagEnableNetworkPolicy            = "enable-network-policy"
	flagConntrackCacheCleanupPeriod    = "conntrack-cache-cleanup-period"
	flagConntrackCacheTableSize        = "conntrack-cache-table-size"
	flagEnableProfiling                = "enable-profiling"
	flagEnableTCPResetOnDeny           = "enable-tcp-reset-on-deny"
	policyEventLogsDenyOnly            = "deny-only"
)

// ControllerConfig contains the controller configuration
type ControllerConfig struct {
	// Log level for the controller logs
	LogLevel string
	// Local log file for Network Policy Agent
	LogFile string
	// Network Policy Agent local log file max size
	LogFileMaxSize int
	// Count of rotated Network Policy Agent local log files
	LogFileMaxBackups int
	// MaxConcurrentReconciles is accepted so that configurations that set it keep starting, but
	// nothing reads it. Each policy controller programs pod identifiers' eBPF maps on one worker
	// (programmingWorkerCount in controllers/programming.go).
	MaxConcurrentReconciles int
	// Enable Policy decision logs. Set by --enable-policy-event-logs for true and deny-only.
	EnablePolicyEventLogs bool
	// PolicyEventLogsDenyOnly limits Policy decision logs to DENY verdicts. Set by
	// --enable-policy-event-logs=deny-only, which also sets EnablePolicyEventLogs.
	PolicyEventLogsDenyOnly bool
	// Enable Policy decision logs streaming to CloudWatch
	EnableCloudWatchLogs bool
	// Enable IPv6 mode
	EnableIPv6 bool
	// Enable Network Policy
	EnableNetworkPolicy bool
	// ConntrackCacheCleanupPeriod specifies the cleanup period
	ConntrackCacheCleanupPeriod int
	// ConntrackTableSize specifies the conntrack table size for the agent
	ConntrackCacheTableSize int
	// Configurations for the Controller Runtime
	RuntimeConfig RuntimeConfig
	// Configuration for enabling profiling
	EnableProfiling bool
	// EnableTCPResetOnDeny answers a TCP SYN that a policy denies with a RST
	// instead of dropping it silently. Off by default: a RST tells the
	// client that the address is reachable and the port is blocked by
	// policy, and spoofed SYNs would make the node send RSTs to the spoofed
	// addresses.
	EnableTCPResetOnDeny bool
}

func (cfg *ControllerConfig) BindFlags(fs *pflag.FlagSet) {
	fs.StringVar(&cfg.LogLevel, flagLogLevel, defaultLogLevel,
		"Set the controller log level - info, debug")
	fs.StringVar(&cfg.LogFile, flagLogFile, defaultLogFile, ""+
		"Set the controller log file - if not specified logs are written to stdout")
	fs.IntVar(&cfg.LogFileMaxSize, flagLogFileMaxSize, defaultLogFileMaxSize, ""+
		"Set the controller log file max size in megabytes before it gets rotated")
	fs.IntVar(&cfg.LogFileMaxBackups, flagLogFileMaxBackups, defaultLogFileMaxBackups, ""+
		"Set the controller maximum number of rotated log files to retain")
	fs.IntVar(&cfg.MaxConcurrentReconciles, flagMaxConcurrentReconciles, defaultMaxConcurrentReconciles, ""+
		"Ignored: each policy controller programs eBPF maps on one worker")
	// A bare --enable-policy-event-logs means true, like a bool flag. Other values need the
	// = form. ParseArgs rejects "--enable-policy-event-logs deny-only", which would
	// otherwise parse as true and leave deny-only as an ignored argument.
	fs.VarPF(newPolicyEventLogsValue(&cfg.EnablePolicyEventLogs, &cfg.PolicyEventLogsDenyOnly), flagEnablePolicyEventLogs, "", ""+
		"If enabled, policy decision logs will be collected & logged. Accepts true, false or deny-only. "+
		"With deny-only, only DENY decisions are logged: the datapath does not emit ACCEPT events, so there are "+
		"no ACCEPT flow lines or CloudWatch events. Any other value makes the agent exit at startup").NoOptDefVal = "true"
	fs.BoolVar(&cfg.EnableCloudWatchLogs, flagEnableCloudWatchLogs, false, "If enabled, policy decision logs will be streamed to CloudWatch, requires \"enable-policy-event-logs=true\"")
	fs.BoolVar(&cfg.EnableIPv6, flagEnableIPv6, false, "If enabled, Network Policy agent will operate in IPv6 mode")
	fs.BoolVar(&cfg.EnableNetworkPolicy, flagEnableNetworkPolicy, false, "If enabled, Network Policy agent will initialize BPF maps and start reconciler")
	fs.BoolVar(&cfg.EnableProfiling, flagEnableProfiling, false, "If enabled, Network Policy agent will enable profiling")
	fs.BoolVar(&cfg.EnableTCPResetOnDeny, flagEnableTCPResetOnDeny, false, ""+
		"If enabled, a TCP connection attempt denied by policy is answered with a RST instead of being dropped silently. "+
		"This frees connection tracking state on the client and in EC2 at once, but tells the client that the port is blocked")
	fs.IntVar(&cfg.ConntrackCacheCleanupPeriod, flagConntrackCacheCleanupPeriod, defaultConntrackCacheCleanupPeriod, ""+
		"Cleanup interval for network policy agent conntrack cache")
	fs.IntVar(&cfg.ConntrackCacheTableSize, flagConntrackCacheTableSize, defaultConntrackCacheTableSize, ""+
		"Table size for network policy agent conntrack cache")

	cfg.RuntimeConfig.BindFlags(fs)
}

// Validate controller flags
func (cfg *ControllerConfig) ValidControllerFlags() error {
	// Validate conntrack cache table size
	if cfg.ConntrackCacheTableSize < (32*1024) || cfg.ConntrackCacheTableSize > (1024*1024) {
		return errors.New("Invalid conntrack cache table size, should be between 32K and 1024K")
	}
	return nil
}

// ParseArgs parses the agent's command-line arguments (without the program name) into fs
// and returns any arguments left after the flags.
//
// It fails when a bare --enable-policy-event-logs is followed by a separate word, as in
// "--enable-policy-event-logs deny-only". pflag would read that as true and leave the word
// as a positional argument, so the agent would log ACCEPT and DENY instead of what was
// asked for. Other leftover arguments are returned, not rejected, so the caller can warn
// without failing deployments that pass them today.
func ParseArgs(fs *pflag.FlagSet, args []string) ([]string, error) {
	bare := "--" + flagEnablePolicyEventLogs
	for i, a := range args {
		if a == "--" {
			break
		}
		if a == bare && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			return nil, fmt.Errorf("%s needs its value after =: use %s=%s, not a separate argument", bare, bare, args[i+1])
		}
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return fs.Args(), nil
}

// policyEventLogsValue is the value of --enable-policy-event-logs. It accepts every
// value a bool flag accepts (strconv.ParseBool) and also "deny-only", which turns logging
// on for DENY events only. Any other value is a flag parse error, so the agent exits
// at startup instead of guessing what a typo meant.
type policyEventLogsValue struct {
	enable   *bool
	denyOnly *bool
}

func newPolicyEventLogsValue(enable, denyOnly *bool) *policyEventLogsValue {
	*enable, *denyOnly = false, false
	return &policyEventLogsValue{enable: enable, denyOnly: denyOnly}
}

func (v *policyEventLogsValue) Set(s string) error {
	if strings.EqualFold(s, policyEventLogsDenyOnly) {
		*v.enable, *v.denyOnly = true, true
		return nil
	}
	enable, err := strconv.ParseBool(s)
	if err != nil {
		return fmt.Errorf("%q is not a valid value, use true, false or %s", s, policyEventLogsDenyOnly)
	}
	*v.enable, *v.denyOnly = enable, false
	return nil
}

func (v *policyEventLogsValue) String() string {
	switch {
	case *v.denyOnly:
		return policyEventLogsDenyOnly
	case *v.enable:
		return "true"
	default:
		return "false"
	}
}

func (v *policyEventLogsValue) Type() string { return "string" }
