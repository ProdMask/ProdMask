package preset

import (
	"slices"
	"strings"
	"testing"
)

// TestLiveSettingsHoldALiveWord checks that each setting liveMode reads holds
// one of the words the statements ask for, so none is left out of what they
// read.
func TestLiveSettingsHoldALiveWord(t *testing.T) {
	for _, k := range slices.Concat(testSettings, modeSettings) {
		if !slices.ContainsFunc(liveWords, func(w string) bool { return strings.Contains(k, w) }) {
			t.Errorf("%s holds none of %q", k, liveWords)
		}
	}
	const want = "c LIKE '%mode%' OR c LIKE '%sandbox%' OR c LIKE '%environment%'"
	if got := holdsLiveWord("c"); got != want {
		t.Errorf("the condition is %q, want %q", got, want)
	}
}
