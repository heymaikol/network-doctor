package diagnostic

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

func TestEvidenceCommands(t *testing.T) {
	if os.Getenv("EVIDENCE") == "" {
		t.Skip()
	}
	for name, table := range map[string]map[string][]string{"links": showLinks, "routes": showRoutes, "neighbors": showNeighbors, "resolvers": showResolvers, "clock": showClock, "mtu": showMTU} {
		args := commandFor(table, runtime.GOOS)
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		fmt.Printf("\n### %s: %s\n=> %v\n", name, strings.Join(args, " "), err)
		lines := strings.Split(strings.ReplaceAll(string(out), "\r", ""), "\n")
		for i, l := range lines {
			if i > 22 {
				fmt.Println("   ...")
				break
			}
			fmt.Println("   " + l)
		}
	}
}
