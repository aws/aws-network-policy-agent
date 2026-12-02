package logger

import (
	"github.com/go-logr/logr"
	"github.com/go-logr/zapr"
	"go.uber.org/zap"
)

var log Logger

type Fields map[string]interface{}

type Logger interface {
	Debugf(format string, args ...interface{})
	Debug(msg string)
	Infof(format string, args ...interface{})
	Info(msg string)
	Warnf(format string, args ...interface{})
	Warn(msg string)
	Errorf(format string, args ...interface{})
	Error(msg string)
	Fatalf(format string, args ...interface{})
	Panicf(format string, args ...interface{})
	WithFields(keyValues Fields) Logger
}

const (
	DEFAULT_LOG_LEVEL            = "info"
	DEFAULT_LOG_LOCATION         = "/var/log/aws-routed-eni/network-policy-agent.log"
	DEFAULT_FLOW_LOG_LOCATION    = "/var/log/aws-routed-eni/network-policy-agent-flow.log"
	DEFAULT_LOG_FILE_MAX_SIZE    = 200
	DEFAULT_LOG_FILE_MAX_BACKUPS = 8
)

func New(logLevel string, logLocation string, logFileMaxSize int, logFileMaxBackups int) Logger {
	inputLogConfig := &Configuration{
		LogLevel:          logLevel,
		LogLocation:       logLocation,
		LogFileMaxSize:    logFileMaxSize,
		LogFileMaxBackups: logFileMaxBackups,
	}
	log = inputLogConfig.newZapLogger()
	return log
}

func Get() Logger {
	if log == nil {
		log = New(DEFAULT_LOG_LEVEL, DEFAULT_LOG_LOCATION,
			DEFAULT_LOG_FILE_MAX_SIZE, DEFAULT_LOG_FILE_MAX_BACKUPS)
		log.Warn("Logger was not initialized explicitly, using default logger.")
	}
	return log
}

func GetControllerRuntimeLogger() logr.Logger {
	inputLogConfig := &Configuration{
		LogLevel:          DEFAULT_LOG_LEVEL,
		LogLocation:       DEFAULT_LOG_LOCATION,
		LogFileMaxSize:    DEFAULT_LOG_FILE_MAX_SIZE,
		LogFileMaxBackups: DEFAULT_LOG_FILE_MAX_BACKUPS,
	}
	return zapr.NewLogger(inputLogConfig.newZapLoggerForControllerRuntime())
}

// NewFlowEventLogger returns a *zap.Logger that always writes at info level to
// DEFAULT_FLOW_LOG_LOCATION, independent of the agent's --log-level. Caller
// annotation is disabled (consistent with GetFlowLogger) since flow lines are
// preformatted strings where the caller field has no diagnostic value.
// Use for customer-facing policy flow events that must always be visible.
func NewFlowEventLogger() *zap.Logger {
	return NewFlowEventLoggerAt(DEFAULT_FLOW_LOG_LOCATION)
}

// NewFlowEventLoggerAt is like NewFlowEventLogger but writes to path.
// Intended for tests that need to redirect flow events to a readable temp file.
func NewFlowEventLoggerAt(path string) *zap.Logger {
	cfg := &Configuration{
		LogLevel:          "info",
		LogLocation:       path,
		LogFileMaxSize:    DEFAULT_LOG_FILE_MAX_SIZE,
		LogFileMaxBackups: DEFAULT_LOG_FILE_MAX_BACKUPS,
	}
	return zap.New(cfg.buildZapCore(), zap.WithCaller(false))
}

// GetFlowLogger returns a plain zap logger that shares the default logger's
// core (same file writer, rotation and level) but with caller annotation
// disabled. Intended for hot paths emitting preformatted lines at high rates
// (e.g. policy flow events), where caller capture is comparatively expensive
// and records the logging wrapper rather than the call site.
func GetFlowLogger() *zap.Logger {
	if sl, ok := Get().(*structuredLogger); ok {
		return sl.zapLogger.Desugar().WithOptions(zap.WithCaller(false))
	}
	// Only structuredLogger implements Logger today; fall back to a nop
	// logger for any other implementation.
	return zap.NewNop()
}
