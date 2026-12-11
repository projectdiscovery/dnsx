package dnsx

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// QueryOne indexes QuestionTypes[0]; with no question types configured it
// panics. Trace already rejects this case with an error, so QueryOne must
// behave the same way.
func TestQueryOneRequiresQuestionTypes(t *testing.T) {
	d, err := New(Options{
		BaseResolvers: DefaultResolvers,
		MaxRetries:    1,
		Timeout:       time.Second,
	})
	require.NoError(t, err)
	require.Empty(t, d.Options.QuestionTypes)

	require.NotPanics(t, func() {
		_, _ = d.QueryOne("example.com")
	})
	_, err = d.QueryOne("example.com")
	require.Error(t, err, "QueryOne with no question types must return an error, not panic")
}
