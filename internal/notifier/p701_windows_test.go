//go:build windows

package notifier

import (
	"context"
	"fmt"
	"os"
	"testing"
)

// Scratch probe for issue #701. Never merged.
func TestP701Local(t *testing.T) {
	if os.Getenv("P701") != "local" {
		t.Skip("probe only")
	}
	f, err := os.OpenFile(os.Getenv("P701_OUT"), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fmt.Fprintf(f, "PI GATE local terminal: %v (WT_SESSION=%q)\n", HasLocalTerminalContext(context.Background()), os.Getenv("WT_SESSION"))
}
