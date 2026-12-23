package cli

import (
	"flag"

	"github.com/Triple-Z/netpath-doctor/internal/diagnose"
	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/redact"
)

// registerRedactFlags adds the share-safe output switch (and its --share alias)
// to the flag set. Both flags write the same option field.
func registerRedactFlags(fs *flag.FlagSet, o *Options, lang i18n.Lang) {
	fs.BoolVar(&o.Redact, "redact", false, i18n.T(lang, i18n.MsgFlagRedact))
	fs.BoolVar(&o.Redact, "share", false, i18n.T(lang, i18n.MsgFlagShare))
}

// applyRedaction is the single redaction entry point used by Run. It always
// applies layer 1 (credential scrubbing) to the finished report and, when
// --redact / --share was given, layer 2 (share-safe redaction) as well.
//
// The egress attribution lives outside the report but is rendered next to it,
// so it is registered with the same Redactor to keep the numbering consistent.
func applyRedaction(rep *model.Report, attr *diagnose.Attribution, opts *Options) {
	if rep == nil {
		return
	}
	share := opts != nil && opts.Redact
	r := redact.New(share)
	if attr != nil {
		r.AddText(attr.Owner)
		r.AddText(attr.Basis)
	}
	r.Apply(rep)
	if attr != nil {
		attr.Owner = r.Text(attr.Owner)
		attr.Basis = r.Text(attr.Basis)
	}
}

// ApplyRedaction exposes applyRedaction to other packages (and tests) so that a
// report can be redacted exactly the way Run does it.
func ApplyRedaction(rep *model.Report, attr *diagnose.Attribution, opts *Options) {
	applyRedaction(rep, attr, opts)
}
