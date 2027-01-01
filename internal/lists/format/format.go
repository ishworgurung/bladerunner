// Package format turns the bytes of a blocklist into candidate entries.
//
// To add a format, implement Format (or write one function and wrap it in Lines) and
// register it in an init function. Nothing else changes: the config accepts the new name,
// and the address parsing, safety rules and whole-list checks apply to every format.
package format

import (
	"bytes"
	"encoding/json"

	"github.com/ishworgurung/bladerunner/internal/registry"
)

// Format reads one list format. The data is untrusted and may be anything.
type Format interface {
	// Decode calls emit once for each place where the format has an entry, with the
	// text found there. If that text cannot be read, emit "" so that it counts as a bad
	// entry: a list with too many of those is refused.
	//
	// declared is the number of entries the list itself says it has, or Unknown. A list
	// that holds a different number is refused as incomplete.
	Decode(data []byte, emit func(entry string)) (declared int)
}

// Unknown is returned by Decode when a list does not say how many entries it has.
const Unknown = -1

var formats registry.Registry[Format]

// Register makes a format available under the name used for `format:` in the config.
func Register(name string, f Format) { formats.Register(name, f) }

// Get returns a registered format.
func Get(name string) (Format, error) { return formats.Get(name) }

// Lines makes a Format from a function that handles one non-empty, trimmed line.
type Lines func(line []byte) Line

// Line is what one line holds.
type Line struct {
	Skip     bool   // a comment or other line without an entry
	Entry    string // otherwise the entry, or "" if it cannot be read
	Declared *int   // set if the line says how many entries the list has
}

// Decode implements Format.
func (fn Lines) Decode(data []byte, emit func(string)) int {
	declared := Unknown
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")) // UTF-8 byte order mark
	for len(data) > 0 {
		var line []byte
		line, data, _ = bytes.Cut(data, []byte("\n"))
		if line = bytes.TrimSpace(line); len(line) == 0 {
			continue
		}
		l := fn(line)
		if l.Declared != nil {
			declared = *l.Declared
		}
		if !l.Skip {
			emit(l.Entry)
		}
	}
	return declared
}

func init() {
	Register("text", Lines(textLine))
	Register("ndjson", Lines(ndjsonLine))
}

// textLine reads the first word. Anything after # or ; is a comment. This covers FireHOL
// .netset and .ipset files and most plain lists.
func textLine(line []byte) Line {
	if i := bytes.IndexAny(line, "#;"); i >= 0 {
		line = line[:i]
	}
	f := bytes.Fields(line)
	if len(f) == 0 {
		return Line{Skip: true}
	}
	return Line{Entry: string(f[0])}
}

// ndjsonLine reads the cidr field of a JSON object, as in Spamhaus DROP, whose last line
// is a metadata object with the number of records.
func ndjsonLine(line []byte) Line {
	var rec struct {
		CIDR    string `json:"cidr"`
		Records *int   `json:"records"`
		Type    string `json:"type"`
	}
	if json.Unmarshal(line, &rec) != nil {
		return Line{}
	}
	if rec.CIDR == "" && (rec.Records != nil || rec.Type == "metadata") {
		return Line{Skip: true, Declared: rec.Records}
	}
	return Line{Entry: rec.CIDR}
}
