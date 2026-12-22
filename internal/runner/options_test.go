package runner

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfigureQueryOptionsReconResponseMode(t *testing.T) {
	t.Run("recon enables resp by default", func(t *testing.T) {
		options := &Options{QueryAll: true}
		options.configureQueryOptions()

		require.True(t, options.Response)
		require.False(t, options.ResponseOnly)
		require.True(t, options.A)
		require.True(t, options.AAAA)
		require.False(t, options.ANY)
	})

	t.Run("recon with resp-only does not enable resp", func(t *testing.T) {
		options := &Options{QueryAll: true, ResponseOnly: true}
		options.configureQueryOptions()

		require.False(t, options.Response)
		require.True(t, options.ResponseOnly)
		require.True(t, options.A)
		require.True(t, options.AAAA)
		require.False(t, options.ANY)
	})

	t.Run("recon preserves explicit resp and resp-only conflict", func(t *testing.T) {
		options := &Options{QueryAll: true, Response: true, ResponseOnly: true}
		options.configureQueryOptions()

		require.True(t, options.Response)
		require.True(t, options.ResponseOnly)
	})
}
