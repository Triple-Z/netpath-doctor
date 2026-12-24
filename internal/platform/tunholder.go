package platform

// TUNHolder is deterministic evidence that a process owns a TUN/TAP device:
// the kernel itself names the interface in /proc/<pid>/fdinfo/<fd>.
//
// Only collectors that can read that file produce it (Linux, and only for
// processes the caller is allowed to inspect). Everywhere else interface
// ownership stays a heuristic, which is why the field is optional everywhere
// it is consumed.
type TUNHolder struct {
	// PID is the process holding the descriptor.
	PID int `json:"pid"`
	// Comm is /proc/<pid>/comm, empty when it could not be read.
	Comm string `json:"comm,omitempty"`
	// Source is the fdinfo file the evidence came from.
	Source string `json:"source"`
}
