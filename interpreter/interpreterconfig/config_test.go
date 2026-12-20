// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package interpreterconfig

import (
	"reflect"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNoInterpreters(t *testing.T) {
	cfg := reflect.ValueOf(NoInterpreters())
	cfgType := cfg.Type()

	for i := range cfg.NumField() {
		field := cfg.Field(i)
		fieldType := cfgType.Field(i)

		interpreter, ok := reflect.TypeAssert[interface{ IsDisabled() bool }](field)
		require.Truef(t, ok, "Config.%s does not implement IsDisabled", fieldType.Name)
		require.Truef(t, interpreter.IsDisabled(), "Config.%s is enabled", fieldType.Name)
	}
}

func TestSupported(t *testing.T) {
	cfg := AllInterpreters().Supported()

	switch runtime.GOARCH {
	case "amd64", "arm64":
		require.Equal(t, AllInterpreters(), cfg)
	default:
		require.Empty(t, cfg.Loaders())
		require.True(t, cfg.Go.IsLabelsDisabled())
	}
}

func TestCustomized(t *testing.T) {
	require.Empty(t, AllInterpreters().Customized())
	require.Empty(t, NoInterpreters().Customized())

	cfg := AllInterpreters()
	cfg.Python.Disabled = true
	require.Empty(t, cfg.Customized())

	// Disabled features ask for nothing.
	cfg.Go.Labels.Disabled = true
	cfg.Go.Symbolization.Disabled = true
	require.Empty(t, cfg.Customized())

	cfg.Ruby.SkipNativeResume = true
	require.Equal(t, []string{"ruby"}, cfg.Customized())

	cfg.Ruby.Disabled = true
	require.Empty(t, cfg.Customized())
}
