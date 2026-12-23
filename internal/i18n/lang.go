// Package i18n is NetPath-Doctor's zero-dependency bilingual (English /
// Simplified Chinese) message catalogue.
//
// Everything a user can read — CLI flag help, the usage banner, terminal
// section titles, diagnosis findings, probe notes — is looked up here through a
// strongly typed MsgID and a template with *named* placeholders
// (`{port}`, `{host}`, …). Named placeholders matter: Chinese and English
// rarely agree on argument order, so positional fmt.Sprintf would silently
// scramble sentences.
//
// Language selection (highest priority first):
//
//  1. the explicit `--lang en|zh` command line flag (pre-scanned before the
//     flag.FlagSet is built, so even `--help` and flag parse errors are
//     localised);
//  2. the dedicated NETPATH_LANG environment variable;
//  3. the POSIX locale variables LC_ALL > LC_MESSAGES > LANG (empty, "C",
//     "C.UTF-8" and "POSIX" count as "not specified" and fall through);
//  4. the built-in default, LangEN — so a container or CI runner with no
//     locale renders clean ASCII instead of mojibake, while a Chinese desktop
//     (LANG=zh_CN.UTF-8) still gets Chinese out of the box.
package i18n

import (
	"errors"
	"strings"
)

// Lang is a supported output language.
type Lang string

// The supported languages.
const (
	// LangEN is English.
	LangEN Lang = "en"
	// LangZH is Simplified Chinese.
	LangZH Lang = "zh"
)

// Default is the built-in fallback language, used when neither the command
// line, nor NETPATH_LANG, nor the POSIX locale variables say anything usable.
const Default = LangEN

// EnvLang is the dedicated environment variable, checked before the POSIX
// locale variables.
const EnvLang = "NETPATH_LANG"

// localeVars are the POSIX locale variables, in decreasing precedence.
var localeVars = []string{"LC_ALL", "LC_MESSAGES", "LANG"}

// Parse normalises a language tag and reports whether it is one we support.
//
// It is deliberately forgiving about spelling: case, the region/script subtag
// and the encoding/modifier suffix are all discarded, so "zh", "ZH", "zh-CN",
// "zh_CN.UTF-8", "zh-Hans" and "zh-TW" all yield LangZH, and "en", "en-US" and
// "en_GB.UTF-8" all yield LangEN.
func Parse(raw string) (Lang, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	// Drop the encoding (".UTF-8") and the modifier ("@euro").
	if i := strings.IndexAny(s, ".@"); i >= 0 {
		s = s[:i]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	// Keep only the primary subtag ("zh" out of "zh-CN" / "zh_CN").
	if i := strings.IndexAny(s, "-_"); i >= 0 {
		s = s[:i]
	}
	switch s {
	case string(LangEN):
		return LangEN, true
	case string(LangZH):
		return LangZH, true
	}
	return "", false
}

// Valid reports whether l is one of the supported languages.
func Valid(l Lang) bool {
	_, ok := Parse(string(l))
	return ok
}

// OrDefault normalises an arbitrary language value, falling back to Default.
func OrDefault(l Lang) Lang {
	if parsed, ok := Parse(string(l)); ok {
		return parsed
	}
	return Default
}

// String renders the language as its wire value ("en" / "zh").
func (l Lang) String() string { return string(OrDefault(l)) }

// isNeutralLocale reports whether a POSIX locale value means "no real locale"
// — the empty string, "C", "C.UTF-8" and "POSIX".
func isNeutralLocale(v string) bool {
	s := strings.TrimSpace(v)
	if s == "" {
		return true
	}
	if i := strings.IndexAny(s, ".@"); i >= 0 {
		s = s[:i]
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "c", "posix":
		return true
	}
	return false
}

// DetectEnv resolves the language from the environment alone, following the
// documented precedence: NETPATH_LANG, then LC_ALL > LC_MESSAGES > LANG, then
// Default.
//
// An unusable NETPATH_LANG is an error (the user asked for something we cannot
// honour); an unusable *locale* variable simply falls through, because a
// machine legitimately runs with locales we do not translate.
func DetectEnv(getenv func(string) string) (Lang, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if raw := strings.TrimSpace(getenv(EnvLang)); raw != "" {
		l, ok := Parse(raw)
		if !ok {
			return Default, errLangUnknown(EnvLang, raw)
		}
		return l, nil
	}
	for _, key := range localeVars {
		raw := getenv(key)
		if isNeutralLocale(raw) {
			continue
		}
		if l, ok := Parse(raw); ok {
			return l, nil
		}
	}
	return Default, nil
}

// LangFlagValue pre-scans args for an explicit `--lang` / `-lang` flag and
// returns its raw value. found is false when the flag is absent.
//
// The scan stops at the "--" terminator, and understands every spelling the
// flag package accepts: `--lang zh`, `--lang=zh`, `-lang zh`, `-lang=zh`.
//
// This runs *before* flag.FlagSet is constructed so that `--help` and flag
// parse errors can be printed in the requested language.
func LangFlagValue(args []string) (value string, found bool, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		name, inline, hasInline := splitFlag(a)
		if name != "lang" {
			continue
		}
		if hasInline {
			return inline, true, validateLangFlagValue(inline)
		}
		if i+1 >= len(args) {
			return "", true, errLangMissing()
		}
		v := args[i+1]
		return v, true, validateLangFlagValue(v)
	}
	return "", false, nil
}

// splitFlag splits one command line token into a flag name and its inline
// value, ignoring anything that is not a `-`/`--` prefixed flag.
func splitFlag(arg string) (name, value string, hasValue bool) {
	if !strings.HasPrefix(arg, "-") || arg == "-" || arg == "--" {
		return "", "", false
	}
	body := strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-")
	if body == "" {
		return "", "", false
	}
	if i := strings.Index(body, "="); i >= 0 {
		return body[:i], body[i+1:], true
	}
	return body, "", false
}

func validateLangFlagValue(v string) error {
	if strings.TrimSpace(v) == "" {
		return errLangMissing()
	}
	if _, ok := Parse(v); !ok {
		return errLangUnknown("--lang", v)
	}
	return nil
}

// errLangUnknown reports an unusable language value for the given source
// (a flag name or an environment variable).
func errLangUnknown(source, value string) error {
	return errors.New(T(Default, MsgErrLangUnknown, Vars{"source": source, "value": value}))
}

// errLangMissing reports a `--lang` flag that was given without a value.
func errLangMissing() error {
	return errors.New(T(Default, MsgErrLangMissing))
}

// Detect resolves the output language for one invocation: the pre-scanned
// `--lang` flag wins, then the environment, then Default.
//
// A malformed `--lang` value is reported as an error so the caller can print a
// clear message and exit.
func Detect(args []string, getenv func(string) string) (Lang, error) {
	raw, found, err := LangFlagValue(args)
	if err != nil {
		return Default, err
	}
	if found {
		l, ok := Parse(raw)
		if !ok {
			return Default, errLangUnknown("--lang", raw)
		}
		return l, nil
	}
	return DetectEnv(getenv)
}
