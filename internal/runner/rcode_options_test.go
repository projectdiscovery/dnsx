package runner

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfigureRcodes(t *testing.T) {
	valid := map[string][]int{
		"noerror,nxdomain":     {0, 3},
		"noerror, nxdomain":    {0, 3},
		" servfail ,\trefused": {2, 5},
		"NXDOMAIN":             {3},
		"3, 5":                 {3, 5},
		"noerror,,nxdomain,":   {0, 3},
		"0":                    {0},
		"4095":                 {4095},
	}
	for input, want := range valid {
		t.Run("valid/"+input, func(t *testing.T) {
			options := &Options{RCode: input}
			require.NoError(t, options.configureRcodes())
			require.Len(t, options.rcodes, len(want))
			for _, rc := range want {
				require.Contains(t, options.rcodes, rc)
			}
		})
	}

	for _, input := range []string{"bogus", "noerror,bogus", "-1", "4096", "99999999999999999999"} {
		t.Run("invalid/"+input, func(t *testing.T) {
			options := &Options{RCode: input}
			err := options.configureRcodes()
			require.Error(t, err)
			require.Contains(t, err.Error(), "invalid rcode value")
		})
	}

	t.Run("invalid value is named", func(t *testing.T) {
		options := &Options{RCode: "noerror,bogus"}
		require.ErrorContains(t, options.configureRcodes(), `"bogus"`)
	})
}
