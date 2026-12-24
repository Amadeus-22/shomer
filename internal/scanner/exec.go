package scanner

import (
	"bytes"
	"context"
	"os/exec"
	"strconv"
)

// toolAvailable reports whether a binary is on PATH. Every CLI-backed scanner
// answers Available() with it, so the check lives in one place.
func toolAvailable(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}

// runTool runs bin with args, feeding no stdin, and returns stdout. A scanner
// that reports findings through its exit code (Trivy, Gitleaks both exit
// non-zero when they find something) is not an error here: the caller parses
// stdout regardless, so only a failure to start or produce output is returned.
// Separating "run the tool" from "parse its output" keeps each scanner's
// parser a pure function that tests can drive with a fixture.
func runTool(ctx context.Context, bin string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if stdout.Len() == 0 && err != nil {
		// No output and a real failure (binary missing, killed, bad flag).
		return nil, &toolError{bin: bin, err: err, stderr: stderr.String()}
	}
	return stdout.Bytes(), nil
}

type toolError struct {
	bin    string
	err    error
	stderr string
}

func (e *toolError) Error() string {
	msg := e.bin + ": " + e.err.Error()
	if e.stderr != "" {
		msg += ": " + e.stderr
	}
	return msg
}

// location formats a file and line into "file:line", or just the file when the
// line is unknown (0). Several scanners anchor to a file and line, so the
// formatting lives here rather than in each one.
func location(file string, line int) string {
	if file == "" {
		return ""
	}
	if line <= 0 {
		return file
	}
	return file + ":" + strconv.Itoa(line)
}
