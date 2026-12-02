package runner

// Exit codes from the design. Kubernetes only needs zero/non-zero, but the
// distinct values make logs and pod descriptions actionable.
const (
	ExitOK       = 0
	ExitInternal = 1
	ExitConfig   = 2
	ExitAuth     = 3
	ExitSave     = 4
	ExitReboot   = 5
	ExitVerify   = 6
)
