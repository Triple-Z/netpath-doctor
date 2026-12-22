package render

import (
	"encoding/json"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// JSON renders the report as machine-readable JSON. The attribution block is
// merged into the report so that consumers do not need a second structure.
func JSON(r *model.Report, attribution any) ([]byte, error) {
	type envelope struct {
		*model.Report
		Attribution any `json:"attribution,omitempty"`
	}
	return json.MarshalIndent(envelope{Report: r, Attribution: attribution}, "", "  ")
}
